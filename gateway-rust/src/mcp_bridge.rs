// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! The bridge to EXTERNAL MCP servers.
//!
//! An agent sees an external tool as `mcp_<server>_<tool>` in the same list
//! as the compiled-in tools, and calls it the same way. This module is the
//! seam: it decides WHICH external tools a caller may see (the server's
//! audience, in the knowledge-base vocabulary), turns a call on such a name
//! into a request to the node that hosts the server (`POST
//! /api/mcp/{server}/call` on the node agent, phase B), and records who
//! called what. Nothing here speaks MCP to the server itself — the hosting
//! node does; the gateway never grows an MCP client.
//!
//! Identity rides a task-local, [`CALLER`], set by the coordinator around
//! each tool execution: the tool executor has no argument for "who is
//! running", and threading one through every call site would touch code
//! that has nothing to do with this. `None` is an internal run (heartbeat,
//! research) and is treated as operator-tier, the same as everywhere else
//! a cluster caller has no person behind it.

use crate::audit::{AuditEvent, AuditKind};
use std::str::FromStr;
use std::time::Duration;

use serde_json::{json, Value};

use crate::auth::Role;
use crate::state::AppState;

tokio::task_local! {
    /// The canonical username the current tool call runs for, when a
    /// person is behind it. Set by the agent loop around `execute_tool`.
    pub static CALLER: Option<String>;
    /// The credential class the current tool call arrived on
    /// when it is not the gateway's own loop: `node:<id>` on the
    /// harness rail. Set by `routes::harness` around `execute_tool`; unset
    /// in process, where the loop is the controller's own.
    pub static HARNESS: Option<String>;
    /// The conversation the current tool call belongs to. Set by the loop
    /// around `execute_tool` and by the harness rail from the token's
    /// `conv` claim; `noo_task_done` finds its task through it.
    pub static CONVERSATION: Option<String>;
}

/// The conversation behind the current tool call, if the loop set one.
pub fn current_conversation() -> Option<String> {
    CONVERSATION.try_with(|c| c.clone()).unwrap_or(None)
}

/// The credential class behind the current tool call, if a remote one.
pub fn current_harness() -> Option<String> {
    HARNESS.try_with(|h| h.clone()).unwrap_or(None)
}

/// The username behind the current call, if the loop set one.
pub fn current_caller() -> Option<String> {
    CALLER.try_with(|c| c.clone()).unwrap_or(None)
}

pub const PREFIX: &str = "mcp_";

/// One tool the registry knows, on a server that is enabled and placed.
#[derive(Debug, Clone, PartialEq)]
pub struct ExternalTool {
    pub server: String,
    pub kind: String,
    pub name: String,
    pub description: String,
    pub input_schema: Value,
}

impl ExternalTool {
    pub fn full_name(&self) -> String {
        full_name(&self.server, &self.name)
    }
    /// The shape the coordinator hands the model (OpenAI function format,
    /// same as `config/tools.json`). The description is prefixed with the
    /// server so the model can tell two servers' `search` apart.
    pub fn llm_schema(&self) -> Value {
        json!({
            "type": "function",
            "function": {
                "name": self.full_name(),
                "description": format!("[{}] {}", self.server, self.description),
                "parameters": self.input_schema,
            },
            "tags": ["external", self.kind],
        })
    }
    /// The shape the MCP doors list.
    pub fn mcp_tool(&self) -> Value {
        json!({
            "name": self.full_name(),
            "description": format!("[{}] {}", self.server, self.description),
            "inputSchema": self.input_schema,
        })
    }
}

pub fn full_name(server: &str, tool: &str) -> String {
    format!("{PREFIX}{server}_{tool}")
}

/// Split `mcp_<server>_<tool>` against the registered ids. Server ids may
/// contain `_` and so may tool names, so the split is by LONGEST registered
/// id, never by the first underscore.
pub fn split_name(name: &str, ids: &[String]) -> Option<(String, String)> {
    let rest = name.strip_prefix(PREFIX)?;
    let mut best: Option<(&String, &str)> = None;
    for id in ids {
        if let Some(tool) = rest.strip_prefix(id.as_str()).and_then(|r| r.strip_prefix('_')) {
            if !tool.is_empty() && best.is_none_or(|(b, _)| id.len() > b.len()) {
                best = Some((id, tool));
            }
        }
    }
    best.map(|(id, tool)| (id.clone(), tool.to_string()))
}

/// The audience rule, pure. Empty audience = operators only. A person sees
/// a server when the audience names `company`, `system`, their own
/// `user:<name>`, or a `team:<t>` they hold. Operator and above see all;
/// so does an internal caller (no person).
pub fn audience_permits(audience: &[String], user: Option<&str>, role: Option<Role>, kb_roles: &[String]) -> bool {
    let Some(user) = user else { return true };
    if role.is_some_and(|r| r >= Role::Operator) {
        return true;
    }
    audience.iter().any(|a| {
        a == "company"
            || a == "system"
            || a.strip_prefix("user:") == Some(user)
            || (a.starts_with("team:") && kb_roles.iter().any(|r| r == a))
    })
}

fn audience_of(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
        .unwrap_or_default()
}

/// The role a call acts with: the live role, lowered by an active
/// perspective ("View as"), never raised. The audience rule and the caller
/// assertion both read it here, so a narrowed view is narrowed in both.
pub(crate) fn narrowed_role(live: Option<Role>) -> Option<Role> {
    crate::perspective::clamp(live, crate::perspective::current().as_ref())
}

/// A person's role and knowledge-base roles, for the audience rule. An
/// unreadable role or grant is an ERROR naming which (i460), never "no role"
/// or "no audience": the caller withholds external tools AND says why.
///
/// i538: inside a chat turn submitted under a perspective, the role is
/// min(live role, the turn's snapshot), so a `user` view is shown the
/// external tools a user is shown.
pub(crate) async fn identity(db: &sqlx::PgPool, user: Option<&str>) -> Result<(Option<Role>, Vec<String>), String> {
    let Some(u) = user else { return Ok((None, Vec::new())) };
    let role: Option<String> = crate::repo::users::enabled_role(db, u)
        .await
        .map_err(|e| format!("cannot read {u}'s role for the MCP audience rule: {e}"))?;
    let role = role.and_then(|r| Role::from_str(&r).ok());
    let role = narrowed_role(role);
    let kb = crate::repo::kb_grants::get_roles(db, u)
        .await
        .map_err(|e| format!("cannot read {u}'s knowledge-base roles for the MCP audience rule: {e}"))?
        .map(|v| audience_of(&v))
        .unwrap_or_default();
    Ok((role, kb))
}

/// Every external tool this caller may see: enabled servers with a
/// `running` placement and a discovered catalog, filtered by audience.
pub async fn catalog_for(state: &AppState, user: Option<&str>) -> Vec<ExternalTool> {
    let rows: Vec<(String, String, Value, String, String, Value)> = match sqlx::query_as(
        "SELECT s.id, s.kind, s.audience, t.name, t.description, t.input_schema \
         FROM noo_mcp_servers s JOIN noo_mcp_server_tools t ON t.server_id = s.id \
         WHERE s.enabled AND EXISTS ( \
             SELECT 1 FROM noo_mcp_server_placements p \
             WHERE p.server_id = s.id AND p.desired_state = 'running') \
         ORDER BY s.id, t.name",
    )
    .fetch_all(&state.db)
    .await
    {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "mcp_bridge_catalog_query_failed");
            return Vec::new();
        }
    };
    if rows.is_empty() {
        return Vec::new();
    }
    let (role, kb) = match identity(&state.db, user).await {
        Ok(id) => id,
        Err(e) => {
            // Fail closed (no external tools), but loudly and with the cause:
            // the tools are withheld because the caller could not be read,
            // not because there are none.
            tracing::error!(error = %e, "mcp_bridge_identity_unreadable: external MCP tools withheld for this caller");
            return Vec::new();
        }
    };
    visible(rows, user, role, &kb)
}

/// One catalogue row: server id, kind, audience, tool name, description,
/// input schema.
pub(crate) type CatalogRow = (String, String, Value, String, String, Value);

/// The rows a caller may see, in row order. Pure, so what a caller is listed
/// (and so what its session's list-changed notice compares) is testable
/// without a database.
pub(crate) fn visible(rows: Vec<CatalogRow>, user: Option<&str>, role: Option<Role>, kb: &[String]) -> Vec<ExternalTool> {
    rows.into_iter()
        .filter(|(_, _, aud, _, _, _)| audience_permits(&audience_of(aud), user, role, kb))
        .map(|(server, kind, _, name, description, input_schema)| ExternalTool { server, kind, name, description, input_schema })
        .collect()
}

/// The LLM-facing schemas for a run.
pub async fn llm_schemas_for(state: &AppState, user: Option<&str>) -> Vec<Value> {
    catalog_for(state, user).await.iter().map(ExternalTool::llm_schema).collect()
}

/// The enabled MCP server ids, to split a `mcp_<server>_<tool>` name. An
/// unreadable list is an ERROR (i460): the call is answered with it, rather
/// than the tool reading as unknown, which named the wrong cause.
pub async fn server_ids(state: &AppState) -> Result<Vec<String>, String> {
    server_ids_in(&state.db).await
}

async fn server_ids_in(db: &sqlx::PgPool) -> Result<Vec<String>, String> {
    sqlx::query_scalar("SELECT id FROM noo_mcp_servers WHERE enabled")
        .fetch_all(db)
        .await
        .map_err(|e| format!("external MCP tools are unavailable: the server list could not be read: {e}"))
}

/// The image types a bridged tool's reply may carry to the caller. Raster
/// formats only: an SVG is a document that can hold script, so it is never
/// passed through.
pub const IMAGE_MIME_TYPES: [&str; 4] = ["image/png", "image/jpeg", "image/webp", "image/gif"];

/// The most one image may weigh, decoded. 1 MiB is about fifteen times a
/// typical 40-70 KB screenshot, and it keeps what a client model ingests
/// from one block bounded.
pub const MAX_IMAGE_BYTES: usize = 1 << 20;

/// The most the images of one reply may weigh together, decoded. It bounds a
/// door answer's memory and stays well under the node's 16 MiB reply limit
/// (base64 adds a third on the wire: about 5.4 MiB).
pub const MAX_IMAGES_BYTES: usize = 4 << 20;

/// What a bridged tool's reply holds for the caller: MCP content blocks, in
/// the server's order. A text block carries the texts around it joined by a
/// newline; an image block carries the server's own base64 and mimeType.
#[derive(Debug, Clone)]
pub struct BridgedReply {
    pub content: Vec<Value>,
    images: usize,
    image_bytes: usize,
}

impl BridgedReply {
    /// The reply as text, for a caller that reads text only: an image reads
    /// as `[image <type> <size>]`, never as its data.
    pub fn text(&self) -> String {
        let parts: Vec<String> = self
            .content
            .iter()
            .map(|c| match c.get("type").and_then(Value::as_str) {
                Some("image") => {
                    let mime = c.get("mimeType").and_then(Value::as_str).unwrap_or_default();
                    let size = c.get("data").and_then(Value::as_str).map_or(0, decoded_len);
                    format!("[image {mime} {}]", human_size(size))
                }
                _ => c.get("text").and_then(Value::as_str).unwrap_or_default().to_string(),
            })
            .collect();
        parts.join("\n")
    }

    /// How many content blocks the reply has.
    pub fn blocks(&self) -> usize {
        self.content.len()
    }

    /// How many images passed, and their decoded size together.
    pub fn image_totals(&self) -> (usize, usize) {
        (self.images, self.image_bytes)
    }
}

/// What a door answers for a bridged tool that ran: the reply's blocks. Both
/// doors call this one function so the shape cannot differ between them.
pub fn door_result(reply: &BridgedReply) -> Value {
    json!({ "content": reply.content, "isError": false })
}

/// The decoded size of a base64 string, read from its length alone.
fn decoded_len(data: &str) -> usize {
    let pad = data.bytes().rev().take(2).filter(|b| *b == b'=').count();
    (data.len() / 4 * 3 + (data.len() % 4) * 3 / 4).saturating_sub(pad)
}

/// A size for a note: KiB under 1 MiB, else MiB with one decimal.
fn human_size(bytes: usize) -> String {
    if bytes >= 1 << 20 {
        format!("{:.1} MiB", bytes as f64 / f64::from(1u32 << 20))
    } else {
        format!("{} KiB", (bytes + 512) >> 10)
    }
}

fn text_block(text: String) -> Value {
    json!({ "type": "text", "text": text })
}

/// Close the run of text pieces gathered so far into one text block.
fn flush_text(content: &mut Vec<Value>, pending: &mut Vec<String>) {
    if !pending.is_empty() {
        content.push(text_block(pending.join("\n")));
        pending.clear();
    }
}

/// Decide one `image` block: the block to pass on, or the note that stands
/// in for it. `total` is the decoded size of the images passed so far.
fn pass_image(c: &Value, total: usize) -> Result<(Value, usize), String> {
    let mime = c.get("mimeType").and_then(Value::as_str).ok_or("[image omitted: no mimeType]")?;
    let kind = mime.trim().to_ascii_lowercase();
    if !IMAGE_MIME_TYPES.contains(&kind.as_str()) {
        let shown: String = kind.chars().take(64).collect();
        return Err(format!("[image omitted: type {shown} is not passed through]"));
    }
    let data = c.get("data").and_then(Value::as_str).ok_or("[image omitted: data is not valid base64]")?;
    // The size comes from the length, before anything is decoded.
    let size = decoded_len(data);
    if size > MAX_IMAGE_BYTES {
        return Err(format!("[image omitted: {} exceeds the {} MiB limit]", human_size(size), MAX_IMAGE_BYTES >> 20));
    }
    use base64::Engine as _;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(data)
        .map_err(|_| "[image omitted: data is not valid base64]".to_string())?;
    if total + decoded.len() > MAX_IMAGES_BYTES {
        return Err(format!("[image omitted: the reply's images exceed the {} MiB total]", MAX_IMAGES_BYTES >> 20));
    }
    Ok((json!({ "type": "image", "data": data, "mimeType": mime }), decoded.len()))
}

/// Read an MCP `tools/call` result into what the caller gets. Text blocks
/// stay text; an `image` block of an allowed type within the size limits is
/// passed on as it came; every other block becomes a one-line note. With no
/// image passed the content is one text block, the texts joined by a newline.
/// `isError: true` is a tool execution error (the model may retry): the
/// text rendering is the error.
pub fn reply_content(v: &Value) -> Result<BridgedReply, String> {
    let mut content: Vec<Value> = Vec::new();
    let mut pending: Vec<String> = Vec::new();
    let (mut images, mut image_bytes) = (0usize, 0usize);
    for c in v.get("content").and_then(Value::as_array).into_iter().flatten() {
        match c.get("type").and_then(Value::as_str) {
            Some("text") => {
                if let Some(t) = c.get("text").and_then(Value::as_str) {
                    pending.push(t.to_string());
                }
            }
            Some("image") => match pass_image(c, image_bytes) {
                Ok((block, n)) => {
                    flush_text(&mut content, &mut pending);
                    content.push(block);
                    images += 1;
                    image_bytes += n;
                }
                Err(note) => pending.push(note),
            },
            Some(other) => pending.push(format!("[{other} content omitted]")),
            None => {}
        }
    }
    if images == 0 {
        let mut text = pending.join("\n");
        if text.is_empty() {
            if let Some(sc) = v.get("structuredContent") {
                text = sc.to_string();
            }
        }
        content.push(text_block(text));
    } else {
        flush_text(&mut content, &mut pending);
    }
    let reply = BridgedReply { content, images, image_bytes };
    if v.get("isError").and_then(Value::as_bool).unwrap_or(false) {
        let text = reply.text();
        return Err(if text.is_empty() { "tool reported an error".into() } else { text });
    }
    Ok(reply)
}

/// The text rendering of a result, as the model reads it.
#[cfg(test)]
pub fn flatten_result(v: &Value) -> Result<String, String> {
    reply_content(v).map(|r| r.text())
}

/// Where a call came from, as far as the call site knows. Nothing here is
/// request input: the door is the call site's own, the consumer is the name
/// of the key the door already authenticated.
#[derive(Debug, Clone, Copy)]
pub struct Origin<'a> {
    pub door: crate::caller_assertion::Door,
    /// The name of the key the call arrived with (the user door); `None`
    /// where the call site does not hold one.
    pub consumer: Option<&'a str>,
}

/// Whether a registration's `forward_identity` asks for a signed caller
/// assertion. `none` forwards nothing; `signed` forwards one. Anything else,
/// including the reserved `headers`, is refused rather than read as `none`.
pub(crate) fn forwards_identity(mode: &str) -> Result<bool, String> {
    match mode {
        "none" => Ok(false),
        "signed" => Ok(true),
        other => Err(format!("forward_identity_not_built: this server's forward_identity is '{other}', which this gateway does not build; use none or signed")),
    }
}

/// What the audit row and event say about one call. No token text.
pub(crate) struct CallMeta {
    pub(crate) request_id: String,
    pub(crate) door: &'static str,
    pub(crate) mode: &'static str,
    pub(crate) forwarded_sub: Option<String>,
    pub(crate) kid: Option<String>,
}

/// The request body for the hosting node. A `none` server gets exactly the
/// body it always got; a `signed` one adds the mode and the token.
pub(crate) fn node_body(tool: &str, args: &Value, signed: Option<&crate::caller_assertion::Signed>) -> Value {
    match signed {
        None => json!({ "tool": tool, "arguments": args }),
        Some(t) => json!({ "tool": tool, "arguments": args, "forward_identity": "signed", "caller_assertion": t.expose() }),
    }
}

/// The registry row `call` reads: audience, whether the tool was discovered,
/// and the registration's identity mode. A constant so a database-backed test
/// runs the very statement.
pub(crate) const SERVER_ROW_SQL: &str = "SELECT s.audience, EXISTS(SELECT 1 FROM noo_mcp_server_tools t WHERE t.server_id = s.id AND t.name = $2), s.forward_identity \
     FROM noo_mcp_servers s WHERE s.id = $1 AND s.enabled";

/// Run one external tool for `user`: audience check, then the hosting node.
/// Returns the reply's content blocks (`BridgedReply`; `.text()` for a text
/// rendering), or the call's error, which says so when the tool may have run.
/// `try_nodes` decides which hosting node runs it.
///
/// A server registered `forward_identity = signed` is called only with a
/// caller assertion (`caller_assertion`) signed for it, and only on a node
/// that says it forwards one; when either cannot be had the call is refused
/// here, before anything is sent.
pub async fn call(state: &AppState, user: Option<&str>, server: &str, tool: &str, args: &Value, origin: &Origin<'_>) -> Result<BridgedReply, String> {
    let started = std::time::Instant::now();
    // The server must be enabled, the tool discovered, and the caller in
    // the audience — a model that guesses a name it was never shown gets
    // the same answer as one it was.
    let row: Option<(Value, bool, String)> = sqlx::query_as(SERVER_ROW_SQL)
    .bind(server)
    .bind(tool)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| format!("registry: {e}"))?;
    let Some((audience, has_tool, forward_mode)) = row else {
        return Err(format!("no enabled MCP server '{server}'"));
    };
    if !has_tool {
        return Err(format!("'{server}' has no discovered tool '{tool}'"));
    }
    // An unreadable caller is the call's error, with its cause, never a
    // "not in your audience" verdict (i460).
    let (role, kb) = identity(&state.db, user).await?;
    let mut meta = CallMeta {
        request_id: uuid::Uuid::new_v4().to_string(),
        door: if user.is_some() { origin.door.as_str() } else { crate::caller_assertion::Door::Internal.as_str() },
        mode: "none",
        forwarded_sub: None,
        kid: None,
    };
    if !audience_permits(&audience_of(&audience), user, role, &kb) {
        record(state, server, tool, user, false, started, &meta).await;
        return Err(format!("'{server}' is not in your audience"));
    }
    let signed = match forwards_identity(&forward_mode) {
        Ok(s) => s,
        Err(e) => {
            record(state, server, tool, user, false, started, &meta).await;
            return Err(e);
        }
    };
    // The person the assertion names comes ONLY from the identity read above
    // (the authenticated caller, the role after any narrowing, the
    // knowledge-base roles): never from the arguments.
    let subject = match (signed, user) {
        (true, Some(u)) => match crate::caller_assertion::Subject::from_identity(u, role, &kb) {
            Ok(s) => Some(s),
            Err(r) => {
                record(state, server, tool, user, false, started, &meta).await;
                return Err(r.to_string());
            }
        },
        _ => None,
    };
    if signed {
        meta.mode = "signed";
        meta.forwarded_sub = subject.as_ref().map(|s| s.account.clone());
    }
    let nodes: Vec<String> = sqlx::query_scalar(
        "SELECT node_id FROM noo_mcp_server_placements WHERE server_id = $1 AND desired_state = 'running' ORDER BY node_id",
    )
    .bind(server)
    .fetch_all(&state.db)
    .await
    .map_err(|e| format!("placements: {e}"))?;
    if nodes.is_empty() {
        return Err(format!("'{server}' is not placed on any node"));
    }
    // One id and one identity for the call, whichever node takes it.
    let for_call = crate::caller_assertion::Call {
        server,
        tool,
        door: origin.door,
        who: subject.as_ref(),
        consumer: origin.consumer,
        jti: &meta.request_id,
    };
    let to_node = NodeCall { server, tool, args, signed, wait: NODE_WAIT };
    let tried = try_nodes(
        &to_node,
        &nodes,
        move |node: String| async move { crate::node_link::NodeLink::for_node(state, &node).await },
        || crate::caller_assertion::mint(&for_call),
    )
    .await;
    meta.kid = tried.kid;
    let NodeAnswer { node, link, resp } = match tried.outcome {
        Ok(a) => a,
        Err(e) => {
            record(state, server, tool, user, false, started, &meta).await;
            return Err(e);
        }
    };
    // Not retried on the next node, whatever the read below says: the call ran.
    // The reply counts against `mcp_bridge.in_flight_mib` as it arrives (each
    // chunk is held before it is kept) until this call returns; a reply that
    // would pass it ends the read with `bridge_busy` saying the tool ran.
    let mut held = crate::mcp_inflight::gate(&state.config.mcp_bridge).hold();
    let parsed = crate::upstream_body::json_2xx_capped_with(resp, &format!("'{server}' on {node}"), crate::mcp_size::REPLY_READ_CAP, |total| held.grow_to(total).map_err(|busy| busy.message())).await;
    // A file the server named becomes a handle in the caller's storage before
    // the result is flattened to text.
    let out = match parsed {
        Ok(body) => {
            let body = crate::mcp_files::adopt_links(&crate::mcp_files::Settings::current(state), &link, user, server, body).await;
            let reply = reply_content(&body);
            if let Ok(r) = &reply {
                let (images, image_bytes) = r.image_totals();
                tracing::debug!(blocks = r.blocks(), images, image_bytes, "mcp_bridge_reply");
            }
            reply
        }
        Err(e) => Err(e),
    };
    record(state, server, tool, user, out.is_ok(), started, &meta).await;
    out
}

/// How long the node agent lets a call run when the request names no
/// `timeout_secs`, as every call from here does (`defaultCallTimeout` in
/// `node-agent-go/internal/api/handlers_mcp.go`).
pub(crate) const NODE_DEADLINE: Duration = Duration::from_secs(120);

/// How long the gateway waits for the node: its deadline and a margin for the
/// request and the answer to travel, so the node's own error, which names the
/// server, the tool and the limit, is what arrives.
pub(crate) const NODE_WAIT: Duration = Duration::from_secs(NODE_DEADLINE.as_secs() + 10);

/// One tool call, as [`try_nodes`] offers it to the hosting nodes.
#[derive(Clone, Copy)]
pub(crate) struct NodeCall<'a> {
    pub(crate) server: &'a str,
    pub(crate) tool: &'a str,
    pub(crate) args: &'a Value,
    /// The registration forwards a signed caller assertion.
    pub(crate) signed: bool,
    /// How long to wait for one node's answer.
    pub(crate) wait: Duration,
}

/// The node that ran the call, and its 2xx answer, body not yet read.
pub(crate) struct NodeAnswer {
    pub(crate) node: String,
    pub(crate) link: crate::node_link::NodeLink,
    pub(crate) resp: reqwest::Response,
}

/// What offering a call to its nodes came to.
pub(crate) struct Tried {
    /// The key the last token sent was signed under, for the audit row.
    pub(crate) kid: Option<String>,
    /// The answer, or the call's error.
    pub(crate) outcome: Result<NodeAnswer, String>,
}

/// Offer the call to each hosting node in turn. The next node is tried only
/// when the call certainly did not start on this one: no link or connection to
/// it, or an answer that says so ([`not_started`]). Anything else (a deadline,
/// a connection lost once the request was on its way, an error from the server
/// itself) may have run the tool, so it is the call's error and no other node
/// is asked.
pub(crate) async fn try_nodes<L, F, E, M>(call: &NodeCall<'_>, nodes: &[String], link_for: L, mut mint: M) -> Tried
where
    L: Fn(String) -> F,
    F: std::future::Future<Output = Result<crate::node_link::NodeLink, E>>,
    E: std::fmt::Display,
    M: FnMut() -> Result<crate::caller_assertion::Signed, crate::caller_assertion::Refusal>,
{
    let NodeCall { server, tool, args, signed, wait } = *call;
    let mut sent_kid: Option<String> = None;
    let mut last_err = String::new();
    let mut refused: Option<String> = None;
    let mut incapable: Vec<&str> = Vec::new();
    for node in nodes {
        let link = match link_for(node.clone()).await {
            Ok(l) => l,
            Err(e) => {
                last_err = format!("{node}: {e}");
                continue;
            }
        };
        // An agent that does not say it forwards the assertion would drop
        // it: skip it, never call it without one. `node_step` decides.
        let body = match node_step(signed, link.forwards_signed_identity(), tool, args, &mut mint) {
            NodeStep::Skip => {
                incapable.push(node);
                continue;
            }
            NodeStep::Refuse(e) => return Tried { kid: sent_kid, outcome: Err(e) },
            NodeStep::Send { body, kid } => {
                if kid.is_some() {
                    sent_kid = kid;
                }
                body
            }
        };
        let req = link
            .request(reqwest::Method::POST, &format!("/api/mcp/{server}/call"))
            .json(&body)
            .timeout(wait);
        let why = match req.send().await {
            Ok(resp) if resp.status().is_success() => {
                return Tried { kid: sent_kid, outcome: Ok(NodeAnswer { node: node.clone(), link, resp }) };
            }
            Ok(resp) => {
                let st = resp.status();
                let text = resp.text().await.unwrap_or_default();
                match size_refusal(&text) {
                    // The tool ran and its reply is over a limit: that is the
                    // call's answer. Another node would run it again.
                    Some(SizeRefusal::Reply(e)) => return Tried { kid: sent_kid, outcome: Err(e) },
                    // Nothing ran: a node with a wider path may still take it.
                    Some(SizeRefusal::Request(e)) => {
                        refused = Some(e);
                        continue;
                    }
                    None => {}
                }
                if not_started(st, &text) {
                    last_err = format!("{node}: HTTP {st}: {}", node_error(&text).unwrap_or_else(|| relayed(&text)));
                    continue;
                }
                node_error(&text).unwrap_or_else(|| format!("HTTP {st}: {}", relayed(&text)))
            }
            Err(e) if crate::node_link::nothing_sent(&e) => {
                last_err = format!("{node}: {}", crate::node_link::send_error_text(e));
                continue;
            }
            Err(e) if crate::node_link::timed_out(&e) => format!("no answer from the node within {}s", wait.as_secs()),
            Err(e) => crate::node_link::send_error_text(e),
        };
        return Tried { kid: sent_kid, outcome: Err(may_have_run(tool, node, &why)) };
    }
    let e = refused.unwrap_or_else(|| no_node_error(server, signed, &incapable, nodes.len(), &last_err));
    Tried { kid: sent_kid, outcome: Err(e) }
}

/// The error of a call that may have run: what the node said, and that no
/// other node was asked.
fn may_have_run(tool: &str, node: &str, why: &str) -> String {
    format!("{node}: {why}. '{tool}' may have run there, so the call was not sent to another node")
}

/// The `error` (or `detail`) text of a node agent's JSON answer, as [`relayed`].
fn node_error(text: &str) -> Option<String> {
    let v: Value = serde_json::from_str(text).ok()?;
    v.get("error").or_else(|| v.get("detail")).and_then(Value::as_str).map(relayed)
}

/// Text from a node or a bridged server as the caller may read it: without
/// the quoted addresses an HTTP client's error names (`Post "http://…": why`),
/// because an address can carry a token; control characters escaped; at most
/// 400 characters.
fn relayed(text: &str) -> String {
    let mut plain = String::new();
    let mut rest = text;
    while let Some(at) = ["\"http://", "\"https://"].iter().filter_map(|m| rest.find(m)).min() {
        plain.push_str(rest[..at].trim_end());
        // Past the closing quote, or past the end when the text was cut short.
        let mut escaped = false;
        let close = rest[at + 1..].char_indices().find(|&(_, c)| {
            let closes = c == '"' && !escaped;
            escaped = c == '\\' && !escaped;
            closes
        });
        rest = close.map_or("", |(i, _)| &rest[at + 1 + i + 1..]);
    }
    plain.push_str(rest);
    let mut out = String::new();
    for c in plain.chars() {
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out.chars().take(400).collect()
}

/// Does a node's non-2xx answer say the call certainly did not start there?
/// The node agent says so itself (`started`). An answer without that field is
/// a refusal made before the call handler, or an older agent's: a status only
/// such a refusal has, or an error text only a call that was never handed to
/// the server has. Everything else may have run.
pub(crate) fn not_started(status: reqwest::StatusCode, text: &str) -> bool {
    let answer: Option<Value> = serde_json::from_str(text).ok();
    if let Some(started) = answer.as_ref().and_then(|v| v.get("started")).and_then(Value::as_bool) {
        return !started;
    }
    // The agent answers a call that reached the server with 200 or 502, never
    // with one of these: a malformed or unauthorised request, a wrong node, no
    // such route, a size limit, too many calls, no supervisor.
    if matches!(status.as_u16(), 400 | 401 | 403 | 404 | 405 | 413 | 421 | 429 | 503) {
        return true;
    }
    let error = answer.as_ref().and_then(|v| v.get("error")).and_then(Value::as_str).unwrap_or_default();
    error.starts_with("no MCP server ")
        || (error.starts_with("MCP server ") && error.contains(" is not running:"))
        || error.starts_with("initialize: ")
        // The agent could not connect to the server's address. An agent that
        // sends no `started` writes the same text when the server answered
        // with a redirect to an address it could not connect to; the text does
        // not tell the two apart. One that sends the field does.
        || error.strip_prefix("Post \"").and_then(|r| r.split_once("\": ")).is_some_and(|(_, why)| why.starts_with("dial "))
}

/// A node's refusal of a call for its size, by its stable name.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SizeRefusal {
    /// `request_too_large`: nothing ran.
    Request(String),
    /// `reply_too_large`: the tool ran; its reply is over a limit.
    Reply(String),
}

/// Read a node's non-2xx answer for a size refusal: its `error` text when it
/// begins `request_too_large:` or `reply_too_large:` (the node agent's own
/// limits, and the bus limit on a node reached over the bus only).
pub(crate) fn size_refusal(text: &str) -> Option<SizeRefusal> {
    let v: Value = serde_json::from_str(text).ok()?;
    let e = v.get("error")?.as_str()?;
    let e: String = e.chars().take(400).collect();
    if e.starts_with("reply_too_large:") {
        Some(SizeRefusal::Reply(e))
    } else if e.starts_with("request_too_large:") {
        Some(SizeRefusal::Request(e))
    } else {
        None
    }
}

/// What `call` does with one hosting node, decided before anything is sent.
pub(crate) enum NodeStep {
    /// The server forwards the caller's identity and this node does not say it
    /// can: try the next node, never call this one.
    Skip,
    /// No token could be had: the call ends with this text, nothing is sent.
    Refuse(String),
    /// Send `body`; `kid` is the key a token in it was signed under.
    Send { body: Value, kid: Option<String> },
}

/// The one decision for a node. `mint` runs only for a server that forwards
/// the caller's identity, and only on a node that says it can carry the token.
pub(crate) fn node_step(
    signed: bool,
    node_forwards: bool,
    tool: &str,
    args: &Value,
    mint: impl FnOnce() -> Result<crate::caller_assertion::Signed, crate::caller_assertion::Refusal>,
) -> NodeStep {
    if !signed {
        return NodeStep::Send { body: node_body(tool, args, None), kid: None };
    }
    if !node_forwards {
        return NodeStep::Skip;
    }
    match mint() {
        Ok(t) => NodeStep::Send { body: node_body(tool, args, Some(&t)), kid: Some(t.kid.clone()) },
        Err(r) => NodeStep::Refuse(r.to_string()),
    }
}

/// The error when no node ran the call: every node unable to forward the
/// identity of a `signed` server, or the last node's failure.
pub(crate) fn no_node_error(server: &str, signed: bool, incapable: &[&str], nodes: usize, last_err: &str) -> String {
    if signed && incapable.len() == nodes {
        return format!("node_cannot_forward_identity: '{server}' forwards the caller's identity, and {incapable:?} do not advertise that; update the node agent");
    }
    format!("no node could run '{server}': {last_err}")
}

/// The one INSERT of the call record. Its own function so a database-backed
/// test runs the very statement `record` runs.
pub(crate) async fn insert_call_row(db: &sqlx::PgPool, server: &str, tool: &str, user: Option<&str>, ok: bool, ms: i32, meta: &CallMeta) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO noo_mcp_calls (server_id, tool, user_uuid, ok, ms, request_id, door, forward_mode, forwarded_sub) \
         VALUES ($1, $2, (SELECT user_uuid FROM noo_users WHERE username = $3), $4, $5, $6::text::uuid, $7, $8, $9)",
    )
    .bind(server)
    .bind(tool)
    .bind(user)
    .bind(ok)
    .bind(ms)
    .bind(&meta.request_id)
    .bind(meta.door)
    .bind(meta.mode)
    .bind(&meta.forwarded_sub)
    .execute(db)
    .await
    .map(|_| ())
}

/// One row per call (`noo_mcp_calls`, migration 066) plus an audit event,
/// so "who used which external tool, and did it work" is answerable.
async fn record(state: &AppState, server: &str, tool: &str, user: Option<&str>, ok: bool, started: std::time::Instant, meta: &CallMeta) {
    let ms = started.elapsed().as_millis() as i32;
    if let Err(e) = insert_call_row(&state.db, server, tool, user, ok, ms, meta).await {
        tracing::warn!(error = %e, "mcp_call_record_failed");
    }
    crate::audit::record(
        &state.db,
        AuditEvent::new(AuditKind::McpExternalCall, user.unwrap_or("internal"), &full_name(server, tool))
            .outcome(if ok { crate::audit::Outcome::Ok } else { crate::audit::Outcome::Error })
            .details(json!({
                "server": server,
                "tool": tool,
                "ms": ms,
                "request_id": meta.request_id,
                "door": meta.door,
                "forward_mode": meta.mode,
                "kid": meta.kid,
            })),
    )
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    /// Ids and tool names both allow `_`; the split is by the longest
    /// registered id, so `git_hub` + `status` beats `git` + `hub_status`.
    #[test]
    fn split_prefers_the_longest_registered_id() {
        let ids = s(&["git", "git_hub", "lab-scope"]);
        assert_eq!(split_name("mcp_git_hub_status", &ids), Some(("git_hub".into(), "status".into())));
        assert_eq!(split_name("mcp_git_status", &ids), Some(("git".into(), "status".into())));
        assert_eq!(split_name("mcp_lab-scope_read_sensor", &ids), Some(("lab-scope".into(), "read_sensor".into())));
        assert_eq!(split_name("mcp_unknown_x", &ids), None);
        assert_eq!(split_name("noo_status", &ids), None, "not an external name");
        assert_eq!(split_name("mcp_git_", &ids), None, "empty tool name");
        assert_eq!(full_name("git", "status"), "mcp_git_status");
    }

    #[test]
    fn audience_rule_matrix() {
        let aud = s(&["team:lab", "user:alice"]);
        // Internal caller and operators see everything, including an empty audience.
        assert!(audience_permits(&[], None, None, &[]));
        assert!(audience_permits(&[], Some("bob"), Some(Role::Operator), &[]));
        assert!(audience_permits(&[], Some("bob"), Some(Role::Admin), &[]));
        // A user sees what names them, their team, or the company tiers.
        assert!(audience_permits(&aud, Some("alice"), Some(Role::User), &[]));
        assert!(audience_permits(&aud, Some("bob"), Some(Role::User), &s(&["team:lab"])));
        assert!(!audience_permits(&aud, Some("bob"), Some(Role::User), &s(&["team:ops"])));
        assert!(audience_permits(&s(&["company"]), Some("bob"), Some(Role::User), &[]));
        assert!(audience_permits(&s(&["system"]), Some("bob"), Some(Role::User), &[]));
        // Empty audience = operators only: a user is refused.
        assert!(!audience_permits(&[], Some("bob"), Some(Role::User), &[]));
        // An account with no role (unknown/disabled) is never an operator: it
        // still sees company-wide tools, but nothing operator-only.
        assert!(audience_permits(&s(&["company"]), Some("ghost"), None, &[]));
        assert!(!audience_permits(&[], Some("ghost"), None, &[]));
    }

    #[test]
    fn schemas_carry_the_server_and_the_prefix() {
        let t = ExternalTool {
            server: "git".into(),
            kind: "tool".into(),
            name: "status".into(),
            description: "Repo status".into(),
            input_schema: json!({"type": "object", "properties": {"repo": {"type": "string"}}}),
        };
        let llm = t.llm_schema();
        assert_eq!(llm["function"]["name"], "mcp_git_status");
        assert_eq!(llm["function"]["description"], "[git] Repo status");
        assert_eq!(llm["function"]["parameters"]["properties"]["repo"]["type"], "string");
        assert_eq!(llm["tags"], json!(["external", "tool"]));
        let mcp = t.mcp_tool();
        assert_eq!(mcp["name"], "mcp_git_status");
        assert!(mcp.get("inputSchema").is_some());
    }

    #[test]
    fn results_flatten_to_text_and_errors_stay_errors() {
        assert_eq!(
            flatten_result(&json!({"content": [{"type": "text", "text": "a"}, {"type": "audio", "data": "…"}, {"type": "text", "text": "b"}], "isError": false})).unwrap(),
            "a\n[audio content omitted]\nb"
        );
        assert_eq!(flatten_result(&json!({"content": [], "structuredContent": {"k": 1}})).unwrap(), r#"{"k":1}"#);
        let e = flatten_result(&json!({"content": [{"type": "text", "text": "bad date"}], "isError": true})).unwrap_err();
        assert_eq!(e, "bad date");
        assert_eq!(flatten_result(&json!({"isError": true})).unwrap_err(), "tool reported an error");
    }
}

/// The caller assertion at the bridge: which registrations get one, what the
/// node is sent, the narrowed role, and what the call path may not do.
#[cfg(test)]
mod caller_assertion_tests {
    use super::*;

    fn own() -> String {
        crate::test_src::own_code(include_str!("mcp_bridge.rs"))
    }

    /// `none` forwards nothing, `signed` forwards one, and everything else
    /// (the reserved `headers`, an unknown value) is refused, never read as
    /// `none`. Mutation: map `headers` or an unknown value to `Ok(false)`.
    #[test]
    fn only_none_and_signed_are_built() {
        assert_eq!(forwards_identity("none"), Ok(false));
        assert_eq!(forwards_identity("signed"), Ok(true));
        for bad in ["headers", "", "SIGNED", "plain"] {
            let e = forwards_identity(bad).unwrap_err();
            assert!(e.starts_with("forward_identity_not_built"), "{bad}: {e}");
        }
    }

    /// A server that did not opt in is sent exactly the body it always was:
    /// no new field, no token. Mutation: add a field to the `none` body.
    #[test]
    fn a_none_server_gets_the_old_body_byte_for_byte() {
        let args = json!({"a": 1});
        let body = node_body("t", &args, None);
        assert_eq!(serde_json::to_string(&body).unwrap(), r#"{"arguments":{"a":1},"tool":"t"}"#);
        assert!(body.get("caller_assertion").is_none() && body.get("forward_identity").is_none());
    }

    /// A `signed` server is sent the mode and the token, and the arguments
    /// are untouched. Mutation: leave the token out, or alter the arguments.
    #[test]
    fn a_signed_server_gets_the_mode_and_the_token() {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let key = crate::jwks::parse(&kp.serialize_pem()).unwrap();
        let who = crate::caller_assertion::Subject::from_identity("alice", Some(Role::User), &[]).unwrap();
        let call = crate::caller_assertion::Call {
            server: "srv_a",
            tool: "t",
            door: crate::caller_assertion::Door::User,
            who: Some(&who),
            consumer: None,
            jti: "11111111-2222-4333-8444-555555555555",
        };
        let t = crate::caller_assertion::mint_with(Some(&key), 1, &call).unwrap();
        let args = json!({"account": "mallory"});
        let body = node_body("t", &args, Some(&t));
        assert_eq!(body["forward_identity"], "signed");
        assert_eq!(body["caller_assertion"], t.expose());
        assert_eq!(body["arguments"], args);
    }

    /// A view narrowed to `user` yields the narrowed role in the identity
    /// the assertion is built from, never the wider live one. Mutation:
    /// skip the clamp in `narrowed_role`.
    #[tokio::test]
    async fn a_narrowed_view_is_narrowed_in_the_assertion() {
        use crate::perspective::{Perspective, RequesterPerspective};
        let view = RequesterPerspective {
            id: "view_a".into(),
            dims: Perspective { role_cap: Some(Role::User), ..Default::default() },
        };
        let narrowed = crate::perspective::scope(Some(view), async { narrowed_role(Some(Role::Admin)) }).await;
        assert_eq!(narrowed, Some(Role::User));
        let who = crate::caller_assertion::Subject::from_identity("alice", narrowed, &[]).unwrap();
        assert_eq!(who.role, Role::User);
        // Outside a view the live role stands, and a view never raises it.
        assert_eq!(narrowed_role(Some(Role::Admin)), Some(Role::Admin));
        let wide = RequesterPerspective { id: "view_b".into(), dims: Perspective { role_cap: Some(Role::Admin), ..Default::default() } };
        assert_eq!(crate::perspective::scope(Some(wide), async { narrowed_role(Some(Role::User)) }).await, Some(Role::User));
    }

    /// `identity()`, which feeds the assertion, reads the role through
    /// `narrowed_role`. Mutation: read the live role directly.
    #[test]
    fn identity_reads_the_role_through_the_narrowing() {
        let src = own();
        let body = crate::test_src::fn_body(&src, "pub(crate) async fn identity(");
        assert!(body.contains("narrowed_role(role)"));
        assert!(!body.contains("perspective::clamp"));
    }

    fn test_call<'a>(who: Option<&'a crate::caller_assertion::Subject>) -> crate::caller_assertion::Call<'a> {
        crate::caller_assertion::Call {
            server: "srv_a",
            tool: "t",
            door: crate::caller_assertion::Door::User,
            who,
            consumer: None,
            jti: "11111111-2222-4333-8444-555555555555",
        }
    }

    /// The call path runs the decision and the final error through the two
    /// functions the tests below drive. Mutation: inline either again.
    #[test]
    fn the_call_routes_through_the_decision() {
        let src = own();
        let body = crate::test_src::fn_body(&src, "pub async fn call(");
        let nodes = crate::test_src::fn_body(&src, "async fn try_nodes<");
        assert!(nodes.contains("node_step(signed, link.forwards_signed_identity(),"));
        assert!(nodes.contains("no_node_error(server, signed, &incapable, nodes.len(), &last_err)"));
        assert!(body.contains("try_nodes("), "the call offers itself to its nodes in one place");
        assert!(body.contains("forwards_identity(&forward_mode)"), "the registration's mode decides");
    }

    /// When signing fails nothing is sent: no key and an oversized identity
    /// are each a refusal carrying their code. Mutation: let a mint failure
    /// become a send, or change the refusal text.
    #[test]
    fn a_failed_signing_sends_nothing() {
        let who = crate::caller_assertion::Subject::from_identity("user_a", Some(Role::User), &[]).unwrap();
        let call = test_call(Some(&who));
        match node_step(true, true, "t", &json!({}), || crate::caller_assertion::mint_with(None, 1, &call)) {
            NodeStep::Refuse(e) => assert!(e.starts_with("identity_mint_failed"), "{e}"),
            _ => panic!("a failed signing must refuse"),
        }
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let key = crate::jwks::parse(&kp.serialize_pem()).unwrap();
        let teams: Vec<String> = (0..400).map(|i| format!("team-number-{i:04}-with-a-long-name")).collect();
        let big = crate::caller_assertion::Subject { account: "user_a".into(), role: Role::User, teams };
        let big_call = test_call(Some(&big));
        match node_step(true, true, "t", &json!({}), || crate::caller_assertion::mint_with(Some(&key), 1, &big_call)) {
            NodeStep::Refuse(e) => assert!(e.starts_with("identity_too_large"), "{e}"),
            _ => panic!("an oversized identity must refuse"),
        }
    }

    /// A node that does not advertise the capability is skipped and no token
    /// is minted for it; when every node is skipped the call says so, and when
    /// a capable node failed it says that instead. Mutation: drop the
    /// capability check, or compare the counts the wrong way.
    #[test]
    fn a_node_that_cannot_forward_is_skipped() {
        assert!(matches!(
            node_step(true, false, "t", &json!({}), || panic!("minted for a node that cannot forward")),
            NodeStep::Skip
        ));
        let all = no_node_error("srv_a", true, &["n1", "n2"], 2, "n1: down");
        assert!(all.starts_with("node_cannot_forward_identity"), "{all}");
        let some = no_node_error("srv_a", true, &["n1"], 2, "n2: HTTP 500");
        assert!(some.starts_with("no node could run 'srv_a'") && some.contains("n2: HTTP 500"), "{some}");
        let unsigned = no_node_error("srv_a", false, &[], 2, "n2: down");
        assert!(unsigned.starts_with("no node could run"), "{unsigned}");
    }

    /// A server that did not opt in gets no token even on a node that can
    /// forward one, and nothing is minted. Mutation: mint for every server.
    #[test]
    fn a_server_that_did_not_opt_in_gets_no_token() {
        let args = json!({"a": 1});
        match node_step(false, true, "t", &args, || panic!("minted for a server that did not opt in")) {
            NodeStep::Send { body, kid } => {
                assert!(body.get("caller_assertion").is_none() && body.get("forward_identity").is_none());
                assert_eq!(body["arguments"], args);
                assert!(kid.is_none());
            }
            _ => panic!("an unsigned server is sent its call"),
        }
    }

    /// A signed server on a capable node with a working key is sent the mode
    /// and the token, and the key id is reported for the audit row. Mutation:
    /// send without the token, or drop the key id.
    #[test]
    fn a_signed_server_on_a_capable_node_is_sent_the_token() {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let key = crate::jwks::parse(&kp.serialize_pem()).unwrap();
        let who = crate::caller_assertion::Subject::from_identity("user_a", Some(Role::User), &[]).unwrap();
        let call = test_call(Some(&who));
        // Signatures are not repeatable, so the token the decision minted is
        // the one kept for the comparison.
        let minted = std::cell::RefCell::new(String::new());
        let step = node_step(true, true, "t", &json!({}), || {
            let t = crate::caller_assertion::mint_with(Some(&key), 1, &call)?;
            *minted.borrow_mut() = t.expose().to_string();
            Ok(t)
        });
        match step {
            NodeStep::Send { body, kid } => {
                assert!(!minted.borrow().is_empty());
                assert_eq!(body["forward_identity"], "signed");
                assert_eq!(body["caller_assertion"], minted.borrow().as_str());
                assert_eq!(kid, Some(key.kid.clone()));
            }
            _ => panic!("a signed server on a capable node is sent its call"),
        }
    }

    /// The subject comes from the authenticated identity, not the arguments:
    /// `args` is never an input to the subject or the mint. Mutation: build
    /// the subject from the arguments.
    #[test]
    fn the_subject_never_reads_the_arguments() {
        let src = own();
        let body = crate::test_src::fn_body(&src, "pub async fn call(");
        let from = body.find("Subject::from_identity(").expect("subject");
        let line = &body[from..from + body[from..].find(')').unwrap()];
        assert!(line.contains("(u, role, &kb"), "{line}");
        let mint = body.find("let for_call").expect("call struct");
        let block = &body[mint..mint + body[mint..].find("};").unwrap()];
        assert!(!block.contains("args"), "{block}");
    }

    /// The token is never in a log line, an error or the record: in the
    /// functions that handle it no `tracing::` line names it. Mutation:
    /// log the token.
    #[test]
    fn no_log_line_names_the_token() {
        let src = own();
        for marker in ["pub async fn call(", "async fn try_nodes<", "async fn record("] {
            let body = crate::test_src::fn_body(&src, marker);
            for line in body.lines().filter(|l| l.contains("tracing::")) {
                for word in ["assertion", "token", "expose", "assert"] {
                    assert!(!line.contains(word), "a log line in {marker} names the token: {line}");
                }
            }
        }
        let rec = crate::test_src::fn_body(&src, "async fn record(");
        assert!(!rec.contains("expose") && !rec.contains("caller_assertion"), "the audit row and event carry no token");
        assert!(rec.contains("meta.request_id") && rec.contains("meta.kid"));
    }

    /// The audit row's `request_id` is the token's `jti`: both come from the
    /// one `meta.request_id`. Mutation: mint a second id for either.
    #[test]
    fn the_audit_request_id_is_the_tokens_jti() {
        let src = own();
        let body = crate::test_src::fn_body(&src, "pub async fn call(");
        assert!(body.contains("jti: &meta.request_id"));
        assert_eq!(body.matches("Uuid::new_v4()").count(), 1, "one id per call");
        let rec = crate::test_src::fn_body(&src, "async fn record(");
        let ins = crate::test_src::fn_body(&src, "async fn insert_call_row(");
        assert!(ins.contains(".bind(&meta.request_id)") && rec.contains("insert_call_row("));
    }
}

/// An unreadable caller or server list is an error with its cause (i460),
/// never "no role", "no audience" or "no servers".
#[cfg(test)]
mod db_read_error_tests {
    fn dead_pool() -> sqlx::PgPool {
        sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(200))
            .connect_lazy("postgres://nobody@127.0.0.1:1/nothing")
            .expect("lazy pool")
    }

    #[tokio::test]
    async fn an_unreadable_role_is_an_error_not_an_empty_identity() {
        match super::identity(&dead_pool(), Some("alice")).await {
            Err(m) => assert!(m.contains("cannot read alice's role"), "{m}"),
            Ok(id) => panic!("an unreadable role must not answer an identity, got {id:?}"),
        }
        // No person: nothing is read, so nothing can fail.
        assert!(super::identity(&dead_pool(), None).await.is_ok());
    }

    #[tokio::test]
    async fn an_unreadable_server_list_is_an_error_not_no_servers() {
        match super::server_ids_in(&dead_pool()).await {
            Err(m) => assert!(m.contains("server list could not be read"), "{m}"),
            Ok(ids) => panic!("an unreadable list must not answer servers, got {ids:?}"),
        }
    }
}

/// Image content in a bridged tool's reply: what passes, what is replaced by
/// a note, and what the text-only callers and the logs never see.
#[cfg(test)]
mod image_content_tests {
    use super::*;
    use base64::Engine as _;

    fn b64(n: usize) -> String {
        base64::engine::general_purpose::STANDARD.encode(vec![7u8; n])
    }

    fn image(data: &str, mime: &str) -> Value {
        json!({"type": "image", "data": data, "mimeType": mime})
    }

    fn reply(blocks: Vec<Value>) -> Result<BridgedReply, String> {
        reply_content(&json!({"content": blocks, "isError": false}))
    }

    fn own() -> String {
        crate::test_src::own_code(include_str!("mcp_bridge.rs"))
    }

    /// A passing image keeps its base64 and mimeType byte for byte and its
    /// place between the texts. Mutation: re-encode, or move images last.
    #[test]
    fn an_image_within_limits_passes_in_place() {
        let data = b64(48 * 1024);
        let r = reply(vec![json!({"type": "text", "text": "a"}), image(&data, "image/png"), json!({"type": "text", "text": "b"})]).unwrap();
        assert_eq!(r.content.len(), 3);
        assert_eq!(r.content[0], json!({"type": "text", "text": "a"}));
        assert_eq!(r.content[1], json!({"type": "image", "data": data, "mimeType": "image/png"}));
        assert_eq!(r.content[2], json!({"type": "text", "text": "b"}));
        assert_eq!(r.image_totals(), (1, 48 * 1024));
    }

    /// The type check trims and lowercases, and the original string is kept.
    #[test]
    fn the_mime_type_is_read_trimmed_and_lowercased_and_kept_as_sent() {
        let data = b64(10);
        let r = reply(vec![image(&data, " Image/PNG ")]).unwrap();
        assert_eq!(r.content[0]["mimeType"], " Image/PNG ");
    }

    /// Without an image the content is the one text block it always was.
    #[test]
    fn a_text_only_reply_is_one_text_block() {
        let r = reply(vec![json!({"type": "text", "text": "a"}), json!({"type": "audio"}), json!({"type": "text", "text": "b"}), json!({"text": "no type"})]).unwrap();
        assert_eq!(r.content, vec![json!({"type": "text", "text": "a\n[audio content omitted]\nb"})]);
        let empty = reply_content(&json!({"content": [], "structuredContent": {"k": 1}})).unwrap();
        assert_eq!(empty.content, vec![json!({"type": "text", "text": r#"{"k":1}"#})]);
        assert_eq!(reply_content(&json!({})).unwrap().content, vec![json!({"type": "text", "text": ""})]);
    }

    /// Notes sit with the texts around them. Mutation: drop a note.
    #[test]
    fn notes_join_the_text_pieces_between_images() {
        let data = b64(10);
        let r = reply(vec![json!({"type": "text", "text": "a"}), json!({"type": "audio"}), image(&data, "image/gif"), json!({"type": "resource"}), json!({"type": "text", "text": "z"})]).unwrap();
        assert_eq!(r.content.len(), 3);
        assert_eq!(r.content[0]["text"], "a\n[audio content omitted]");
        assert_eq!(r.content[2]["text"], "[resource content omitted]\nz");
    }

    /// An image over the per-block cap becomes a note naming its size,
    /// before it is decoded. Mutation: drop the per-block cap.
    #[test]
    fn an_oversize_image_is_a_note_with_its_size() {
        let r = reply(vec![image(&b64(MAX_IMAGE_BYTES + 1), "image/png")]).unwrap();
        assert_eq!(r.content, vec![json!({"type": "text", "text": "[image omitted: 1.0 MiB exceeds the 1 MiB limit]"})]);
        let r = reply(vec![image(&b64(MAX_IMAGE_BYTES), "image/png")]).unwrap();
        assert_eq!(r.content[0]["type"], "image");
        let r = reply(vec![image(&b64(2_411_725), "image/png")]).unwrap();
        assert_eq!(r.content[0]["text"], "[image omitted: 2.3 MiB exceeds the 1 MiB limit]");
    }

    /// Data that is not base64 is a note. Mutation: pass the string on
    /// without decoding it.
    #[test]
    fn bad_base64_is_a_note() {
        for bad in ["not base64 !!", "abc", "ab=c"] {
            let r = reply(vec![image(bad, "image/png")]).unwrap();
            assert_eq!(r.content, vec![json!({"type": "text", "text": "[image omitted: data is not valid base64]"})], "{bad}");
        }
        let r = reply(vec![json!({"type": "image", "mimeType": "image/png"})]).unwrap();
        assert_eq!(r.content[0]["text"], "[image omitted: data is not valid base64]");
    }

    /// Only the raster allow-list passes; an SVG never does. Mutation: drop
    /// the allow-list check.
    #[test]
    fn only_the_allow_listed_types_pass() {
        let data = b64(10);
        let r = reply(vec![image(&data, "image/svg+xml")]).unwrap();
        assert_eq!(r.content, vec![json!({"type": "text", "text": "[image omitted: type image/svg+xml is not passed through]"})]);
        let r = reply(vec![image(&data, "text/html")]).unwrap();
        assert!(r.content[0]["text"].as_str().unwrap().contains("text/html is not passed through"));
        let r = reply(vec![json!({"type": "image", "data": data})]).unwrap();
        assert_eq!(r.content[0]["text"], "[image omitted: no mimeType]");
        for ok in IMAGE_MIME_TYPES {
            assert_eq!(reply(vec![image(&data, ok)]).unwrap().content[0]["type"], "image", "{ok}");
        }
    }

    /// The images of one reply pass up to the total; the one past it is a
    /// note. Mutation: drop the total cap.
    #[test]
    fn the_replys_images_are_capped_together() {
        let data = b64(MAX_IMAGE_BYTES);
        let r = reply((0..5).map(|_| image(&data, "image/jpeg")).collect()).unwrap();
        assert_eq!(r.content.len(), 5);
        assert!(r.content[..4].iter().all(|c| c["type"] == "image"));
        assert_eq!(r.content[4], json!({"type": "text", "text": "[image omitted: the reply's images exceed the 4 MiB total]"}));
        assert_eq!(r.image_totals(), (4, MAX_IMAGES_BYTES));
    }

    /// A text-only caller reads an image as its type and size, never its data.
    #[test]
    fn text_renders_an_image_as_type_and_size() {
        let data = b64(48 * 1024);
        let r = reply(vec![json!({"type": "text", "text": "a"}), image(&data, "image/png")]).unwrap();
        assert_eq!(r.text(), "a\n[image image/png 48 KiB]");
        assert!(!r.text().contains(&data));
        let big = reply(vec![image(&b64(MAX_IMAGE_BYTES), "image/png")]).unwrap();
        assert_eq!(big.text(), "[image image/png 1.0 MiB]");
        assert_eq!(flatten_result(&json!({"content": [{"type": "text", "text": "x"}]})).unwrap(), "x");
    }

    /// An error stays an error, and its text carries no image data.
    #[test]
    fn an_error_result_stays_an_error() {
        let data = b64(10);
        let e = reply_content(&json!({"content": [{"type": "text", "text": "boom"}, image(&data, "image/png")], "isError": true})).unwrap_err();
        assert_eq!(e, "boom\n[image image/png 0 KiB]");
        assert_eq!(reply_content(&json!({"isError": true})).unwrap_err(), "tool reported an error");
    }

    /// Both doors answer through the one helper, and it is the reply's blocks.
    #[test]
    fn both_doors_answer_through_door_result() {
        for (name, src) in [("mcp_external.rs", include_str!("mcp_external.rs")), ("mcp_local.rs", include_str!("mcp_local.rs"))] {
            let at = src.find("mcp_bridge::call(").unwrap_or_else(|| panic!("{name} calls the bridge"));
            let arm = src[at..].split("Err(e)").next().unwrap_or_default();
            assert!(arm.contains("mcp_bridge::door_result(&reply)"), "{name} builds the bridged answer by hand");
        }
        let r = reply(vec![image(&b64(10), "image/png")]).unwrap();
        assert_eq!(door_result(&r), json!({"content": r.content, "isError": false}));
    }

    /// The chat path stores the text rendering, not the blocks. Mutation:
    /// store the blocks.
    #[test]
    fn the_chat_path_stores_the_text_rendering() {
        let src = include_str!("tools.rs");
        let at = src.find("mcp_bridge::call(").expect("tools.rs calls the bridge");
        let arm = src[at..].split("Err(e)").next().unwrap_or_default();
        assert!(arm.contains("output: reply.text()"), "{arm}");
    }

    /// No `tracing::` line in the reply path names the content. Mutation:
    /// log the data.
    #[test]
    fn no_log_line_names_the_image_data() {
        let src = own();
        for marker in ["pub async fn call(", "async fn record(", "pub fn reply_content(", "fn pass_image("] {
            let body = crate::test_src::fn_body(&src, marker);
            for line in body.lines().filter(|l| l.contains("tracing::")) {
                for word in ["data", "content", "text", "base64", "block\"", "decoded", "body"] {
                    assert!(!line.contains(word), "a log line in {marker} names the content: {line}");
                }
            }
        }
        let body = crate::test_src::fn_body(&src, "pub async fn call(");
        assert!(body.contains("blocks = r.blocks(), images, image_bytes"), "the one counting line");
    }
}

#[cfg(test)]
mod size_refusal_tests {
    use super::*;

    /// The node agent's own refusals (its HTTPS route) and the bus limit on a
    /// node reached over the bus only are read by name; anything else is
    /// not a size refusal. Mutation: read `detail`, drop the colon, or swap
    /// the two kinds.
    #[test]
    fn a_size_refusal_is_read_by_its_name() {
        let node_reply = r#"{"error":"reply_too_large: the bridged server's reply exceeds the 16 MiB limit","server":"s","tool":"t"}"#;
        assert_eq!(
            size_refusal(node_reply),
            Some(SizeRefusal::Reply("reply_too_large: the bridged server's reply exceeds the 16 MiB limit".into()))
        );
        let node_request = r#"{"error":"request_too_large: the call request exceeds the 17825792-byte limit"}"#;
        assert!(matches!(size_refusal(node_request), Some(SizeRefusal::Request(e)) if e.ends_with("17825792-byte limit")));
        let bus = crate::node_rpc::BUS_BODY_LIMIT;
        let bus_reply = json!({"error": format!("reply_too_large: the reply is over the 900 KiB ({bus} bytes) one bus message carries"), "limit_bytes": bus}).to_string();
        assert!(matches!(size_refusal(&bus_reply), Some(SizeRefusal::Reply(_))));
        for other in [
            r#"{"detail":"reply exceeds the bus message limit; read it over HTTPS"}"#,
            r#"{"error":"MCP server \"s\" is not running: exited"}"#,
            r#"{"error":"reply_too_large"}"#,
            r#"{"error":"the reply_too_large: case"}"#,
            "reply_too_large: not JSON",
            "",
        ] {
            assert_eq!(size_refusal(other), None, "{other}");
        }
    }
}

/// Which node runs a call, driven with stand-in nodes: another node is asked
/// only when the call certainly did not start on the one before.
#[cfg(test)]
mod node_choice_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    const DEADLINE: &str = "deadline exceeded: MCP server \"srv_a\" did not answer tool \"render\" within 2m0s (the tool may still be running)";

    /// A hosting node, and how many calls reached it.
    struct Node {
        base: String,
        calls: Arc<AtomicUsize>,
        /// Keeps the port of a node that refuses connections taken.
        _held: Option<tokio::net::TcpSocket>,
    }

    impl Node {
        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    /// A node that answers every call with `status` and `body` after `delay`.
    async fn slow_node(delay: Duration, status: u16, body: Value) -> Node {
        let calls = Arc::new(AtomicUsize::new(0));
        let (seen, text) = (calls.clone(), body.to_string());
        let app = axum::Router::new().fallback(move |_request: axum::body::Bytes| {
            let (seen, text) = (seen.clone(), text.clone());
            async move {
                seen.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(delay).await;
                (axum::http::StatusCode::from_u16(status).unwrap(), [("content-type", "application/json")], text)
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Node { base, calls, _held: None }
    }

    async fn node(status: u16, body: Value) -> Node {
        slow_node(Duration::ZERO, status, body).await
    }

    /// A node on which the tool answers.
    async fn working() -> Node {
        node(200, json!({"content": [{"type": "text", "text": "done"}]})).await
    }

    /// A node that refuses connections: its port is bound, so nothing else
    /// can take it, and never listened on.
    fn nobody() -> Node {
        let held = tokio::net::TcpSocket::new_v4().unwrap();
        held.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        Node { base: format!("http://{}", held.local_addr().unwrap()), calls: Arc::new(AtomicUsize::new(0)), _held: Some(held) }
    }

    /// Offer one call of `render` to `node_a`, then `node_b`.
    async fn offer_for(wait: Duration, a: &Node, b: &Node) -> Result<String, String> {
        let nodes = vec!["node_a".to_string(), "node_b".to_string()];
        let args = json!({"scene": 1});
        let call = NodeCall { server: "srv_a", tool: "render", args: &args, signed: false, wait };
        let (base_a, base_b) = (a.base.clone(), b.base.clone());
        let link_for = move |n: String| {
            let base = if n == "node_a" { base_a.clone() } else { base_b.clone() };
            std::future::ready(Ok::<_, String>(crate::node_link::NodeLink::for_test_server(&base, &n, &json!({}))))
        };
        try_nodes(&call, &nodes, link_for, || panic!("minted for a server that did not opt in")).await.outcome.map(|r| r.node)
    }

    async fn offer(a: &Node, b: &Node) -> Result<String, String> {
        offer_for(Duration::from_secs(20), a, b).await
    }

    /// `node_a` ended the call: the error is its own and says the tool may
    /// have run, and `node_b` was never asked.
    async fn ends_at_the_first(a: Node, want: &str) {
        let b = working().await;
        let e = offer(&a, &b).await.expect_err("the first node's error is the call's");
        assert!(e.starts_with("node_a: ") && e.contains(want) && e.contains("'render' may have run there"), "{e}");
        assert_eq!((a.calls(), b.calls()), (1, 0), "{e}");
    }

    /// `node_a` did not start the call, so `node_b` ran it.
    async fn moves_to_the_second(a: Node, what: &str) {
        let b = working().await;
        assert_eq!(offer(&a, &b).await.as_deref(), Ok("node_b"), "{what}");
        assert_eq!(b.calls(), 1, "{what}");
    }

    /// Mutation: end the call at a failed connection.
    #[tokio::test]
    async fn a_node_with_no_connection_is_passed_over() {
        moves_to_the_second(nobody(), "nothing listens").await;
    }

    /// A node the gateway has no link to is passed over too. Mutation: end
    /// the call when a link cannot be had.
    #[tokio::test]
    async fn a_node_with_no_link_is_passed_over() {
        let b = working().await;
        let nodes = vec!["node_a".to_string(), "node_b".to_string()];
        let args = json!({});
        let call = NodeCall { server: "srv_a", tool: "render", args: &args, signed: false, wait: Duration::from_secs(20) };
        let base = b.base.clone();
        let link_for = move |n: String| {
            std::future::ready(if n == "node_a" { Err("no address".to_string()) } else { Ok(crate::node_link::NodeLink::for_test_server(&base, &n, &json!({}))) })
        };
        let tried = try_nodes(&call, &nodes, link_for, || panic!("minted for a server that did not opt in")).await;
        assert_eq!(tried.outcome.map(|r| r.node).as_deref(), Ok("node_b"));
    }

    /// Mutation: go on to the next node after any non-2xx answer.
    #[tokio::test]
    async fn a_call_past_the_nodes_deadline_ends_there() {
        ends_at_the_first(node(502, json!({"error": DEADLINE, "server": "srv_a", "tool": "render", "started": true})).await, DEADLINE).await;
    }

    /// An agent that does not send `started`: its deadline, its HTTP client's
    /// timeout and an error the server answered all may have run. Mutation:
    /// read a missing `started` as "did not start".
    #[tokio::test]
    async fn an_older_agents_mid_call_failure_ends_there() {
        for (error, said) in [
            (DEADLINE, DEADLINE),
            ("context deadline exceeded", "context deadline exceeded"),
            (
                "Post \"http://127.0.0.1:9000/mcp\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)",
                "Post: context deadline exceeded (Client.Timeout exceeded while awaiting headers)",
            ),
            ("server closed the stream before answering", "server closed the stream before answering"),
            ("rpc -32000: render failed", "rpc -32000: render failed"),
        ] {
            ends_at_the_first(node(502, json!({"error": error, "server": "srv_a", "tool": "render"})).await, said).await;
        }
    }

    /// Mutation: ignore `started: false`.
    #[tokio::test]
    async fn a_node_that_says_the_call_did_not_start_is_passed_over() {
        moves_to_the_second(node(502, json!({"error": "any text", "started": false})).await, "started: false").await;
    }

    /// The same from an older agent, read from its texts. Mutation: drop any
    /// one of the texts `not_started` reads.
    #[tokio::test]
    async fn an_older_agents_refusal_is_passed_over() {
        for error in [
            "no MCP server \"srv_a\" is placed on this node",
            "MCP server \"srv_a\" is not running: exited",
            "initialize: context deadline exceeded",
            "Post \"http://127.0.0.1:9000/mcp\": dial tcp 127.0.0.1:9000: connect: connection refused",
        ] {
            moves_to_the_second(node(502, json!({"error": error, "server": "srv_a", "tool": "render"})).await, error).await;
        }
    }

    /// The gateway's own wait ran out: the node has the request. Mutation: go
    /// on to the next node after any transport error.
    #[tokio::test]
    async fn a_node_that_does_not_answer_in_time_ends_the_call() {
        let a = slow_node(Duration::from_secs(30), 200, json!({"content": []})).await;
        let b = working().await;
        let e = offer_for(Duration::from_secs(2), &a, &b).await.expect_err("no answer came");
        assert!(e.contains("no answer from the node within 2s") && e.contains("may have run there"), "{e}");
        assert_eq!((a.calls(), b.calls()), (1, 0));
    }

    /// The connection was made and dropped with the request on its way: it may
    /// have been read. Mutation: treat every send error as "nothing was sent".
    #[tokio::test]
    async fn a_connection_lost_mid_call_ends_the_call() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let a = Node { base: format!("http://{}", listener.local_addr().unwrap()), calls: calls.clone(), _held: None };
        tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            while let Ok((mut sock, _)) = listener.accept().await {
                calls.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
            }
        });
        ends_at_the_first(a, "error sending request").await;
    }

    /// No failed call shows a node's or a server's address. Mutation: relay
    /// the send error or the node's text as it came.
    #[tokio::test]
    async fn a_failed_call_names_no_address() {
        let e = offer(&nobody(), &nobody()).await.expect_err("no node takes connections");
        assert_eq!(e, "no node could run 'srv_a': node_b: no connection to the node could be made");
        let posted = "Post \"http://127.0.0.1:9000/mcp?key=secret\": ";
        for (why, started) in [("EOF", true), ("dial tcp: connection refused", false)] {
            let answer = json!({"error": format!("{posted}{why}"), "started": started});
            let e = offer(&nobody(), &node(502, answer).await).await.expect_err("neither node ran it");
            assert!(e.contains(&format!("Post: {why}")) && !e.contains("http://") && !e.contains("secret"), "{e}");
        }
        // The connection drops with the request on its way.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let a = Node { base: format!("http://{addr}"), calls: Arc::new(AtomicUsize::new(0)), _held: None };
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                drop(sock);
            }
        });
        let e = offer(&a, &nobody()).await.expect_err("the connection was dropped");
        assert!(e.starts_with("node_a: ") && !e.contains(&addr) && !e.contains("/api/mcp/"), "{e}");
    }

    /// Relayed text: quoted addresses out wherever they stand, also one cut
    /// short; control characters escaped; at most 400 characters. Mutation:
    /// drop any one of the three.
    #[test]
    fn relayed_text_has_no_address_and_no_control_characters() {
        for (text, want) in [
            ("Post \"http://h/mcp?key=k\": EOF", "Post: EOF"),
            ("initialize: Post \"https://h/mcp?key=k\": EOF", "initialize: Post: EOF"),
            (r#"Get "http://h/a\"b?key=k": EOF"#, "Get: EOF"),
            ("Post \"http://a/\": Get \"https://b/\": EOF", "Post: Get: EOF"),
            ("Post \"http://h/mcp?key=k", "Post"),
            ("MCP server \"srv_a\" is not running: x", "MCP server \"srv_a\" is not running: x"),
            ("a\nb\u{1b}[31mc", "a\\nb\\u{1b}[31mc"),
        ] {
            assert_eq!(relayed(text), want, "{text}");
        }
        assert_eq!(relayed(&"é".repeat(500)).chars().count(), 400);
    }

    /// A reply over a limit ends the call at that node by its name: the tool
    /// ran. A request over one lets the next node try, and is the call's error
    /// when none takes it. Mutation: let a reply refusal fall through to the
    /// next node, or answer "no node could run" when a node refused the
    /// request by name.
    #[tokio::test]
    async fn a_reply_refusal_ends_the_call_and_a_request_refusal_is_its_error() {
        let a = node(502, json!({"error": "reply_too_large: over the limit"})).await;
        let b = working().await;
        assert_eq!(offer(&a, &b).await, Err("reply_too_large: over the limit".to_string()));
        assert_eq!(b.calls(), 0);
        let request = json!({"error": "request_too_large: over the limit"});
        moves_to_the_second(node(413, request.clone()).await, "a request refusal").await;
        assert_eq!(offer(&node(413, request).await, &nobody()).await, Err("request_too_large: over the limit".to_string()));
    }

    /// The statuses of a refusal made before the call handler, and those that
    /// say nothing. `started` decides over either. Mutation: read every
    /// status as a refusal, or none.
    #[test]
    fn a_status_alone_says_not_started_only_for_a_refusal() {
        let st = |n: u16| reqwest::StatusCode::from_u16(n).unwrap();
        for n in [400, 401, 403, 404, 405, 413, 421, 429, 503] {
            assert!(not_started(st(n), r#"{"detail":"refused"}"#), "{n}");
            assert!(!not_started(st(n), r#"{"error":"x","started":true}"#), "{n}");
        }
        for n in [408, 500, 502, 504] {
            for body in ["", "not JSON", r#"{"detail":"control op failed on the node"}"#] {
                assert!(!not_started(st(n), body), "{n} {body}");
            }
            assert!(not_started(st(n), r#"{"error":"x","started":false}"#), "{n}");
        }
        // The texts are read where the agent puts them, not anywhere.
        for error in ["rpc -32000: initialize: again", "rpc -32000: MCP server \"b\" is not running: x", "HTTP 500: Post \"http://h\": dial tcp"] {
            assert!(!not_started(st(502), &json!({"error": error}).to_string()), "{error}");
        }
    }

    /// The gateway outwaits the node's own deadline, so the node's named error
    /// is what arrives, and `call` uses that wait. Mutation: wait for no
    /// longer than the node does, or pass another wait.
    #[test]
    fn the_gateway_outwaits_the_nodes_deadline() {
        assert_eq!(NODE_DEADLINE, Duration::from_secs(120), "defaultCallTimeout of the node agent");
        assert!(NODE_WAIT >= NODE_DEADLINE + Duration::from_secs(10));
        let src = crate::test_src::own_code(include_str!("mcp_bridge.rs"));
        assert!(crate::test_src::fn_body(&src, "pub async fn call(").contains("wait: NODE_WAIT"));
    }
}
