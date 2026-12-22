// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! `/api/mcp/servers*` — the registry of EXTERNAL MCP servers.
//!
//! Third-party tool servers and MHS device drivers arrive through the same
//! door, so the cluster keeps ONE record of them: what a server is
//! (`noo_mcp_servers`), where it runs (`noo_mcp_server_placements`, one
//! row per node, in the same shape as backend placements), and what it
//! offers (`noo_mcp_server_tools`, filled from what the hosting node
//! reports). This module is the record and its operator surface; nothing
//! here starts a server or calls a tool — a node starts what is placed on
//! it when it next reconciles, and the bridge calls the tools.
//!
//! Rules that hold at the write boundary rather than in prose:
//!
//! - **The id is a tool-name prefix.** Discovered tools become
//!   `mcp_<id>_<tool>`, so the id is held to the MCP tool-name charset.
//! - **No secret is ever stored here.** A `spec.env` / `spec.headers` value
//!   for a secret-looking key must be a `$NAME` reference; the hosting node
//!   resolves it from its own `/etc/noo/mcp-secrets.env` (never the
//!   controller's store, never the agent's env). A literal is refused,
//!   naming the key and that file.
//! - **Audience is the knowledge-base vocabulary.** `company`, `system`,
//!   `generated`, `team:<name>` (the team must exist), `user:<username>`.
//!   Empty means "operators only" — the safe default for a server that
//!   was just registered.
//! - **Registration is cluster-wide; placement is per node.** Any caller in
//!   the audience reaches the tools through the gateway; the placement only says which node hosts the process (stdio)
//!   or dials the endpoint (http).
//! - **Owner is a uuid**, resolved from the caller's name at insert;
//!   never a name column.
//! - **A changed tool list waits for an operator.** What the doors serve is
//!   the server's approved list; a node's report of a different list is held
//!   as pending until `POST /api/mcp/servers/{id}/upgrade` confirms or
//!   rejects that exact list (`mcp_approval`). The first list of a new
//!   registration is approved by registering it.

use crate::audit::{AuditEvent, AuditKind};
use std::sync::Arc;

use axum::{
    extract::{Path, State},
    routing::{get, put},
    Extension, Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;

use crate::auth::AuthActor;
use crate::authz::Operator;
use crate::routes::{AppError, AppResult};
use crate::state::AppState;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/mcp/servers", get(servers_list).post(server_create))
        .route(
            "/api/mcp/servers/{id}",
            get(server_get).put(server_update).delete(server_delete),
        )
        // Confirm or reject the changed tool list waiting for a server.
        .route("/api/mcp/servers/{id}/upgrade", axum::routing::post(server_upgrade))
        .route(
            "/api/mcp/servers/{id}/placements/{node}",
            put(placement_put).delete(placement_delete),
        )
        // Node rail: the hosting node reports what it discovered.
        .route("/api/cluster/nodes/{node}/mcp/{id}/tools", axum::routing::post(node_tools_report))
}

// ───────────────────────────── validation ─────────────────────────────

/// The registry still KNOWS the stdio transport — the table's check
/// constraint allows it and legacy rows may carry it — but nothing may
/// write one any more, and no node will start one. See
/// docs/security/node-agent.md.
pub const TRANSPORTS: &[&str] = &["stdio", "streamable_http"];

/// Why a stdio server cannot be registered or placed from here.
///
/// A stdio spec is a command, its arguments, its working directory and its
/// environment, which the node would EXECUTE. Shipping that from a
/// controller row made "place an MCP server" a remote-code-execution verb
/// against every node in the fleet, and no validation of the row fixes it:
/// the row is written by the side whose compromise the node's wall exists
/// to contain. So stdio servers are declared on the node, in a root-owned
/// file the controller cannot write, and the controller's half of the job
/// — which node, running or stopped — is all it keeps.
pub const STDIO_IS_NODE_LOCAL: &str = "stdio MCP servers are declared on the node, not from here: the spec is a command the node would execute, so it comes from a root-owned file on that host (/etc/noo/mcp-servers.json — see docs/security/node-agent.md), never from the controller. Register this server as `--transport http` with a URL the node dials, or add it to that file and restart its agent.";
pub const KINDS: &[&str] = &["tool", "device"];
pub const DESIRED_STATES: &[&str] = &["running", "stopped"];
const BUILTIN_AUDIENCES: &[&str] = &["company", "system", "generated"];

/// `^[a-z0-9][a-z0-9_-]{0,63}$` — lowercase so the derived tool name
/// `mcp_<id>_<tool>` stays inside the MCP tool-name charset and cannot
/// collide with a compiled-in `noo_*` tool.
pub fn valid_server_id(id: &str) -> bool {
    let b = id.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-'))
}

/// Keys whose value is a credential. A literal under one of these is
/// refused; a `$NAME` reference is what belongs here.
fn secret_looking(key: &str) -> bool {
    let k = key.to_ascii_uppercase();
    ["TOKEN", "SECRET", "PASSWORD", "PASSWD", "API_KEY", "APIKEY", "AUTHORIZATION", "BEARER", "CREDENTIAL", "PRIVATE"]
        .iter()
        .any(|m| k.contains(m))
        || k == "KEY"
        || k.ends_with("_KEY")
}

fn is_store_ref(v: &str) -> bool {
    let Some(rest) = v.strip_prefix('$') else { return false };
    let b = rest.as_bytes();
    !b.is_empty()
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

fn validate_kv_map(map: &Value, what: &str) -> Result<(), String> {
    let Some(obj) = map.as_object() else {
        return Err(format!("spec.{what} must be an object of string values"));
    };
    for (k, v) in obj {
        let Some(s) = v.as_str() else {
            return Err(format!("spec.{what}.{k} must be a string"));
        };
        if secret_looking(k) && !is_store_ref(s) {
            return Err(format!(
                "spec.{what}.{k} looks like a credential and is a literal — reference it as \"${k}\" and write {k}=<value> into /etc/noo/mcp-secrets.env on the node that dials this server (the controller never holds it)"
            ));
        }
        // A value that IS a credential under an innocent key.
        let low = s.to_ascii_lowercase();
        if low.starts_with("noo-sk-") || low.starts_with("bearer ") || low.starts_with("$2b$") || low.starts_with("sk-") {
            return Err(format!("spec.{what}.{k} is a literal credential — reference the secret store as \"$NAME\" instead"));
        }
    }
    Ok(())
}

/// The transport-specific shape of `spec`. Pure; the tests pin every branch.
pub fn validate_spec(transport: &str, spec: &Value) -> Result<(), String> {
    // Before the spec is even looked at: the TRANSPORT is what is refused,
    // so the answer does not depend on the shape of what came with it.
    // Checking the object shape first made a malformed stdio spec reply
    // "spec must be an object", which reads as "fix your JSON" — and an
    // operator who fixed it would meet the real refusal on the next try.
    if transport == "stdio" {
        return Err(STDIO_IS_NODE_LOCAL.into());
    }
    let Some(obj) = spec.as_object() else {
        return Err("spec must be an object".into());
    };
    match transport {
        "streamable_http" => {
            let url = obj.get("url").and_then(Value::as_str).unwrap_or("");
            if !(url.starts_with("http://") || url.starts_with("https://")) {
                return Err("streamable_http transport needs spec.url (http:// or https://)".into());
            }
            if let Some(h) = obj.get("headers") {
                validate_kv_map(h, "headers")?;
                // The caller assertion is set by the gateway per call; a
                // registration may not name its header, in any mode.
                if let Some(k) = h.as_object().and_then(|m| m.keys().find(|k| k.eq_ignore_ascii_case(crate::caller_assertion::HEADER))) {
                    return Err(format!("reserved_header: spec.headers.{k} is the caller assertion header, which the gateway sets itself"));
                }
            }
            for k in obj.keys() {
                if !matches!(k.as_str(), "url" | "headers") {
                    return Err(format!("spec.{k} is not a streamable_http key (url, headers)"));
                }
            }
        }
        other => return Err(format!("transport '{other}' is not one of {TRANSPORTS:?}")),
    }
    Ok(())
}

/// The modes a registration's `forward_identity` may be set to. `headers` is
/// reserved for a later change and refused here.
pub const FORWARD_IDENTITY_MODES: &[&str] = &["none", "signed"];

/// What the operator is told when a server is registered `signed`.
pub const SIGNED_WARNING: &str = "This server will learn the account name, role and team names of every person who calls it. Turn this on only for a server you trust with that. It cannot tell the server anything the gateway did not sign, and the server must verify the token (see docs/development/bridged-servers.md).";

/// `forward_identity` at the write boundary. Pure: `es256` is whether this
/// gateway holds an ES256 signing key, so a `signed` registration is refused
/// when the token could not be signed.
pub fn check_forward_identity(mode: &str, es256: bool) -> Result<(), String> {
    match mode {
        "none" => Ok(()),
        "signed" if es256 => Ok(()),
        "signed" => Err("forward_identity_needs_es256: signed identity needs an ES256 signing key on this gateway (NOO_JWT_SIGNING_KEY); only a symmetric secret is set, and sharing it would let the server forge any account".into()),
        "headers" => Err("forward_identity_not_built: plain-header identity is reserved and not built; use signed".into()),
        other => Err(format!("forward_identity_invalid: '{other}' is not one of {FORWARD_IDENTITY_MODES:?}")),
    }
}

/// Audience entries against the knowledge-base vocabulary. Team existence
/// is checked by the caller against the DB; this is the pure half.
pub fn validate_audience_shape(audience: &[String]) -> Result<Vec<String>, String> {
    let mut teams = Vec::new();
    for a in audience {
        if BUILTIN_AUDIENCES.contains(&a.as_str()) {
            continue;
        }
        if let Some(t) = a.strip_prefix("team:") {
            if !valid_server_id(t) {
                return Err(format!("audience '{a}': team names are [a-z0-9][a-z0-9_-]*"));
            }
            teams.push(t.to_string());
            continue;
        }
        if let Some(u) = a.strip_prefix("user:") {
            if u.is_empty() || u.len() > 128 {
                return Err(format!("audience '{a}': empty username"));
            }
            continue;
        }
        return Err(format!(
            "audience '{a}' is not company | system | generated | team:<name> | user:<username>"
        ));
    }
    Ok(teams)
}

// ───────────────────────────── auth helpers ─────────────────────────────

// Operator-only, on reads too (a read-scope user must not enumerate the
// servers, their env keys or their placements). Cluster-HMAC callers carry no
// `RequesterCtx` and pass, as everywhere on `/api/security/*`: every handler
// below takes `Operator` for that policy.

fn actor_label(actor: &Option<Extension<AuthActor>>) -> String {
    actor.as_ref().map(|Extension(a)| a.0.clone()).unwrap_or_else(|| "cluster".into())
}

// ───────────────────────────── reply notes ─────────────────────────────

const REGISTER_NOTE: &str = "registered; place it with `noo mcp place <id> <node>` — its tools are listed once that node has started it (`noo mcp server show <id>`). The first tool list the node reports is approved by this registration; a later change waits for `noo mcp server upgrade <id>`";

/// What a placement reply tells the operator will happen next. A node starts
/// a `running` placement when it next reconciles and reports the tools it
/// discovered; a `stopped` one is recorded and nothing starts.
fn place_note(desired: &str) -> &'static str {
    if desired == "running" {
        "recorded; the node starts it when it next reconciles and reports its tools — `noo mcp server show <id>` lists them"
    } else {
        "recorded as not running; the node starts nothing until the placement is set to running"
    }
}

/// Ask each node in `nodes` to reconcile now, so a change to what it is
/// asked to run starts, stops or restarts within seconds rather than at its
/// next periodic pass. The same fire-and-forget nudge a backend placement
/// write sends: the change is stored either way, and the periodic pass is
/// the fallback for a node that cannot be reached.
fn nudge_hosting_nodes(state: &Arc<AppState>, server: &str, nodes: Vec<String>) {
    for node in nodes {
        tracing::debug!(server = %server, node = %node, "mcp_placement_nudge");
        super::cluster::nudge_reconcile(state.clone(), node);
    }
}

/// The nodes that host `id`, for a nudge. A failed read costs the nudge and
/// nothing else: the write it follows has already been stored.
async fn hosting_nodes_for_nudge(state: &Arc<AppState>, id: &str) -> Vec<String> {
    match crate::repo::mcp_placements::hosting_nodes(&state.db, id).await {
        Ok(nodes) => nodes,
        Err(e) => {
            tracing::info!(server = %id, error = %e, "mcp_placement_nudge_skipped");
            Vec::new()
        }
    }
}

// ───────────────────────────── handlers ─────────────────────────────

async fn servers_list(
    State(state): State<Arc<AppState>>,
    _op: Operator,
) -> AppResult {
    let rows = sqlx::query(
        "SELECT s.id, s.transport, s.kind, s.enabled, s.audience, s.note, s.created_at, s.updated_at, \
                s.forward_identity, u.username AS owner, \
                (SELECT COUNT(*) FROM noo_mcp_server_placements p WHERE p.server_id = s.id) AS placements, \
                (SELECT COUNT(*) FROM noo_mcp_server_placements p WHERE p.server_id = s.id AND p.desired_state = 'running') AS running_placements, \
                (SELECT COUNT(*) FROM noo_mcp_server_tools t WHERE t.server_id = s.id) AS tools \
         FROM noo_mcp_servers s LEFT JOIN noo_users u ON u.user_uuid = s.owner_uuid \
         ORDER BY s.id",
    )
    .fetch_all(&state.db)
    .await?;
    // How many tools each server's pending change touches.
    let pending: std::collections::HashMap<String, (usize, String)> = crate::repo::mcp_approvals::all(&state.db)
        .await?
        .into_iter()
        .filter_map(|(id, a)| {
            let digest = a.pending_digest.clone()?;
            let n = pending_diff(&a).map(|d| d.total()).unwrap_or(0);
            Some((id, (n, digest)))
        })
        .collect();
    let servers: Vec<Value> = rows
        .iter()
        .map(|r| {
            let id = r.get::<String, _>("id");
            let (pending_changes, pending_digest) = match pending.get(&id) {
                Some((n, d)) => (*n, Some(d.clone())),
                None => (0, None),
            };
            json!({
                "id": r.get::<String, _>("id"),
                "transport": r.get::<String, _>("transport"),
                "kind": r.get::<String, _>("kind"),
                "enabled": r.get::<bool, _>("enabled"),
                "audience": r.get::<Value, _>("audience"),
                "note": r.get::<Option<String>, _>("note"),
                "owner": r.get::<Option<String>, _>("owner"),
                "forward_identity": r.get::<String, _>("forward_identity"),
                "placements": r.get::<i64, _>("placements"),
                "running_placements": r.get::<i64, _>("running_placements"),
                "tools": r.get::<i64, _>("tools"),
                "pending_changes": pending_changes,
                "pending_digest": pending_digest,
                "created_at": r.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
                "updated_at": r.get::<chrono::DateTime<chrono::Utc>, _>("updated_at"),
            })
        })
        .collect();
    Ok(Json(json!({ "servers": servers, "count": servers.len() })))
}

#[derive(Deserialize)]
struct CreateBody {
    id: String,
    transport: String,
    #[serde(default)]
    spec: Value,
    #[serde(default = "default_kind")]
    kind: String,
    #[serde(default)]
    audience: Vec<String>,
    #[serde(default)]
    note: Option<String>,
    #[serde(default = "default_true")]
    enabled: bool,
    /// `none` (the default) or `signed`.
    #[serde(default = "default_forward_identity")]
    forward_identity: String,
}
fn default_forward_identity() -> String {
    "none".into()
}
fn default_kind() -> String {
    "tool".into()
}
fn default_true() -> bool {
    true
}

async fn check_teams(db: &sqlx::PgPool, teams: &[String]) -> Result<(), AppError> {
    if teams.is_empty() {
        return Ok(());
    }
    let known = crate::repo::kb_grants::existing_team_names(db, teams).await?;
    let missing: Vec<String> = teams.iter().filter(|t| !known.contains(t)).map(|t| format!("team:{t}")).collect();
    if !missing.is_empty() {
        return Err(AppError::BadRequest(format!(
            "unregistered team(s) in audience: {missing:?} — create first with: noo security team create <name>"
        )));
    }
    Ok(())
}

async fn server_create(
    State(state): State<Arc<AppState>>,
    op: Operator,
    actor: Option<Extension<AuthActor>>,
    Json(body): Json<CreateBody>,
) -> AppResult {
    if !valid_server_id(&body.id) {
        return Err(AppError::BadRequest(
            "id must match [a-z0-9][a-z0-9_-]{0,63} — it becomes the tool-name prefix mcp_<id>_<tool>".into(),
        ));
    }
    if !TRANSPORTS.contains(&body.transport.as_str()) {
        return Err(AppError::BadRequest(format!("transport must be one of {TRANSPORTS:?}")));
    }
    if !KINDS.contains(&body.kind.as_str()) {
        return Err(AppError::BadRequest(format!("kind must be one of {KINDS:?}")));
    }
    validate_spec(&body.transport, &body.spec).map_err(AppError::BadRequest)?;
    check_forward_identity(&body.forward_identity, crate::jwks::signing_key().is_some()).map_err(AppError::BadRequest)?;
    let teams = validate_audience_shape(&body.audience).map_err(AppError::BadRequest)?;
    check_teams(&state.db, &teams).await?;

    let owner = Some(op.sub().to_string());
    let res = sqlx::query(
        "INSERT INTO noo_mcp_servers (id, transport, spec, kind, owner_uuid, audience, note, enabled, forward_identity) \
         VALUES ($1, $2, $3, $4, (SELECT user_uuid FROM noo_users WHERE username = $5), $6, $7, $8, $9) \
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(&body.id)
    .bind(&body.transport)
    .bind(&body.spec)
    .bind(&body.kind)
    .bind(owner.as_deref())
    .bind(Value::Array(body.audience.iter().map(|a| Value::String(a.clone())).collect()))
    .bind(&body.note)
    .bind(body.enabled)
    .bind(&body.forward_identity)
    .execute(&state.db)
    .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::BadRequest(format!("server '{}' already exists — `noo mcp server show {}` or update it", body.id, body.id)));
    }
    crate::audit::record(
        &state.db,
        AuditEvent::new(AuditKind::McpServerRegister, &actor_label(&actor), &body.id)
            .details(json!({ "transport": body.transport, "kind": body.kind, "audience": body.audience, "forward_identity": body.forward_identity })),
    )
    .await;
    let mut reply = json!({ "status": "ok", "id": body.id, "forward_identity": body.forward_identity, "note": REGISTER_NOTE });
    if body.forward_identity == "signed" {
        reply["warning"] = json!(SIGNED_WARNING);
    }
    Ok(Json(reply))
}

async fn server_get(
    State(state): State<Arc<AppState>>,
    _op: Operator,
    Path(id): Path<String>,
) -> AppResult {
    let Some(r) = sqlx::query(
        "SELECT s.id, s.transport, s.spec, s.kind, s.enabled, s.audience, s.note, s.created_at, s.updated_at, s.forward_identity, u.username AS owner \
         FROM noo_mcp_servers s LEFT JOIN noo_users u ON u.user_uuid = s.owner_uuid WHERE s.id = $1",
    )
    .bind(&id)
    .fetch_optional(&state.db)
    .await?
    else {
        return Err(AppError::NotFound(format!("no MCP server '{id}'")));
    };
    let placements: Vec<Value> = sqlx::query("SELECT node_id, desired_state, updated_at FROM noo_mcp_server_placements WHERE server_id = $1 ORDER BY node_id")
        .bind(&id)
        .fetch_all(&state.db)
        .await?
        .iter()
        .map(|p| json!({ "node_id": p.get::<String, _>("node_id"), "desired_state": p.get::<String, _>("desired_state"), "updated_at": p.get::<chrono::DateTime<chrono::Utc>, _>("updated_at") }))
        .collect();
    let tools: Vec<Value> = sqlx::query("SELECT name, description, discovered_at FROM noo_mcp_server_tools WHERE server_id = $1 ORDER BY name")
        .bind(&id)
        .fetch_all(&state.db)
        .await?
        .iter()
        .map(|t| json!({ "name": t.get::<String, _>("name"), "description": t.get::<String, _>("description"), "discovered_at": t.get::<chrono::DateTime<chrono::Utc>, _>("discovered_at") }))
        .collect();
    let approval = approval_json(crate::repo::mcp_approvals::get(&state.db, &id).await?.as_ref()).map_err(AppError::Internal)?;
    Ok(Json(json!({
        "id": r.get::<String, _>("id"),
        "transport": r.get::<String, _>("transport"),
        "spec": r.get::<Value, _>("spec"),
        "kind": r.get::<String, _>("kind"),
        "enabled": r.get::<bool, _>("enabled"),
        "audience": r.get::<Value, _>("audience"),
        "note": r.get::<Option<String>, _>("note"),
        "owner": r.get::<Option<String>, _>("owner"),
        "forward_identity": r.get::<String, _>("forward_identity"),
        "jwks_path": crate::jwks::JWKS_PATH,
        "kid": crate::jwks::signing_key().map(|k| k.kid.clone()),
        "created_at": r.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
        "updated_at": r.get::<chrono::DateTime<chrono::Utc>, _>("updated_at"),
        "placements": placements,
        "tools": tools,
        "approval": approval,
    })))
}

/// The pending change of a stored gate, against its approved list. `None`
/// when nothing is pending.
fn pending_diff(a: &crate::repo::mcp_approvals::ApprovalRow) -> Option<crate::mcp_approval::Diff> {
    let pending = crate::mcp_approval::tools_from_json(a.pending_tools.as_ref()?).ok()?;
    let approved = crate::mcp_approval::tools_from_json(&a.approved_tools).ok()?;
    Some(crate::mcp_approval::diff(&approved, &pending))
}

/// The `approval` object of `GET /api/mcp/servers/{id}`: the approved list's
/// digest, who approved it and when, and the change waiting for an operator,
/// with its difference. `approved: false` for a registration whose first
/// list has not arrived.
fn approval_json(row: Option<&crate::repo::mcp_approvals::ApprovalRow>) -> Result<Value, String> {
    let Some(a) = row else {
        return Ok(json!({ "approved": false, "pending": Value::Null }));
    };
    let approved = crate::mcp_approval::tools_from_json(&a.approved_tools)?;
    let pending = match (&a.pending_digest, &a.pending_tools) {
        (Some(digest), Some(tools)) => {
            let d = crate::mcp_approval::diff(&approved, &crate::mcp_approval::tools_from_json(tools)?);
            json!({ "digest": digest, "since": a.pending_since, "changes": d.total(), "diff": d.to_json() })
        }
        _ => Value::Null,
    };
    Ok(json!({
        "approved": true,
        "digest": crate::mcp_approval::digest(&approved),
        "tools": approved.len(),
        "approved_at": a.approved_at,
        "approved_by": a.approved_by,
        "pending": pending,
        "rejected_digest": a.rejected_digest,
    }))
}

#[derive(Deserialize)]
struct UpdateBody {
    #[serde(default)]
    spec: Option<Value>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    audience: Option<Vec<String>>,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    forward_identity: Option<String>,
}

async fn server_update(
    State(state): State<Arc<AppState>>,
    _op: Operator,
    actor: Option<Extension<AuthActor>>,
    Path(id): Path<String>,
    Json(body): Json<UpdateBody>,
) -> AppResult {
    let Some((transport, old_forward)): Option<(String, String)> =
        sqlx::query_as("SELECT transport, forward_identity FROM noo_mcp_servers WHERE id = $1")
            .bind(&id)
            .fetch_optional(&state.db)
            .await?
    else {
        return Err(AppError::NotFound(format!("no MCP server '{id}'")));
    };
    if let Some(mode) = &body.forward_identity {
        check_forward_identity(mode, crate::jwks::signing_key().is_some()).map_err(AppError::BadRequest)?;
    }
    if let Some(spec) = &body.spec {
        validate_spec(&transport, spec).map_err(AppError::BadRequest)?;
    }
    if let Some(k) = &body.kind {
        if !KINDS.contains(&k.as_str()) {
            return Err(AppError::BadRequest(format!("kind must be one of {KINDS:?}")));
        }
    }
    if let Some(a) = &body.audience {
        let teams = validate_audience_shape(a).map_err(AppError::BadRequest)?;
        check_teams(&state.db, &teams).await?;
    }
    let audience_json = body.audience.as_ref().map(|a| Value::Array(a.iter().map(|x| Value::String(x.clone())).collect()));
    sqlx::query(
        "UPDATE noo_mcp_servers SET \
            spec = COALESCE($2, spec), kind = COALESCE($3, kind), audience = COALESCE($4, audience), \
            note = COALESCE($5, note), enabled = COALESCE($6, enabled), \
            forward_identity = COALESCE($7, forward_identity), updated_at = now() \
         WHERE id = $1",
    )
    .bind(&id)
    .bind(&body.spec)
    .bind(&body.kind)
    .bind(&audience_json)
    .bind(&body.note)
    .bind(body.enabled)
    .bind(&body.forward_identity)
    .execute(&state.db)
    .await?;
    // The spec, kind and enabled flag are what the hosting nodes run.
    let nodes = hosting_nodes_for_nudge(&state, &id).await;
    nudge_hosting_nodes(&state, &id, nodes);
    crate::mcp_session::bridged_catalogue_moved();
    crate::audit::record(
        &state.db,
        AuditEvent::new(AuditKind::McpServerUpdate, &actor_label(&actor), &id)
            .details(json!({
                "spec": body.spec.is_some(),
                "kind": body.kind,
                "audience": body.audience,
                "enabled": body.enabled,
                "forward_identity": { "old": old_forward, "new": body.forward_identity },
            })),
    )
    .await;
    let mut reply = json!({ "status": "ok", "id": id });
    if body.forward_identity.as_deref() == Some("signed") {
        reply["warning"] = json!(SIGNED_WARNING);
    }
    Ok(Json(reply))
}

async fn server_delete(
    State(state): State<Arc<AppState>>,
    _op: Operator,
    actor: Option<Extension<AuthActor>>,
    Path(id): Path<String>,
) -> AppResult {
    // Read before the delete: the placements go with the server.
    let nodes = hosting_nodes_for_nudge(&state, &id).await;
    let res = sqlx::query("DELETE FROM noo_mcp_servers WHERE id = $1").bind(&id).execute(&state.db).await?;
    if res.rows_affected() == 0 {
        return Err(AppError::NotFound(format!("no MCP server '{id}'")));
    }
    nudge_hosting_nodes(&state, &id, nodes);
    crate::mcp_session::bridged_catalogue_moved();
    crate::audit::record(
        &state.db,
        AuditEvent::new(AuditKind::McpServerRemove, &actor_label(&actor), &id),
    ).await;
    Ok(Json(json!({ "status": "ok", "id": id, "removed": true })))
}

#[derive(Deserialize, Default)]
struct PlacementBody {
    #[serde(default)]
    desired_state: Option<String>,
}

async fn placement_put(
    State(state): State<Arc<AppState>>,
    _op: Operator,
    actor: Option<Extension<AuthActor>>,
    Path((id, node)): Path<(String, String)>,
    body: Option<Json<PlacementBody>>,
) -> AppResult {
    let desired = body.and_then(|Json(b)| b.desired_state).unwrap_or_else(|| "running".into());
    if !DESIRED_STATES.contains(&desired.as_str()) {
        return Err(AppError::BadRequest(format!("desired_state must be one of {DESIRED_STATES:?}")));
    }
    let existing: Option<(String, String)> =
        sqlx::query_as("SELECT id, transport FROM noo_mcp_servers WHERE id = $1")
            .bind(&id)
            .fetch_optional(&state.db)
            .await?;
    let Some((_, transport)) = existing else {
        return Err(AppError::NotFound(format!("no MCP server '{id}'")));
    };
    // A row that predates the wall can still be stdio. Placing it would
    // send the node a command to run, which it now refuses on arrival —
    // so refuse here, where the operator is standing, rather than letting
    // them discover it in a heartbeat refusal an hour later.
    if transport.eq_ignore_ascii_case("stdio") {
        return Err(AppError::BadRequest(format!("'{id}' is a stdio server — {STDIO_IS_NODE_LOCAL}")));
    }
    // The node must be in the gateway REGISTRY — never a name we have not
    // seen, or the placement waits forever for an agent that does not exist.
    let known = crate::repo::cluster::all_nodes(&state.db).await?;
    if !known.iter().any(|(nid, _, _)| nid.eq_ignore_ascii_case(&node)) {
        return Err(AppError::BadRequest(format!("'{node}' is not a registered node — `noo cluster status` lists the fleet")));
    }
    sqlx::query(
        "INSERT INTO noo_mcp_server_placements (server_id, node_id, desired_state) VALUES ($1, $2, $3) \
         ON CONFLICT (server_id, node_id) DO UPDATE SET desired_state = EXCLUDED.desired_state, updated_at = now()",
    )
    .bind(&id)
    .bind(&node)
    .bind(&desired)
    .execute(&state.db)
    .await?;
    nudge_hosting_nodes(&state, &id, vec![node.clone()]);
    crate::mcp_session::bridged_catalogue_moved();
    crate::audit::record(
        &state.db,
        AuditEvent::new(AuditKind::McpServerPlace, &actor_label(&actor), &id)
            .details(json!({ "node": node, "desired_state": desired })),
    )
    .await;
    Ok(Json(json!({ "status": "ok", "id": id, "node": node, "desired_state": desired,
        "note": place_note(&desired) })))
}

async fn placement_delete(
    State(state): State<Arc<AppState>>,
    _op: Operator,
    actor: Option<Extension<AuthActor>>,
    Path((id, node)): Path<(String, String)>,
) -> AppResult {
    let res = sqlx::query("DELETE FROM noo_mcp_server_placements WHERE server_id = $1 AND node_id = $2")
        .bind(&id)
        .bind(&node)
        .execute(&state.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::NotFound(format!("'{id}' is not placed on '{node}'")));
    }
    nudge_hosting_nodes(&state, &id, vec![node.clone()]);
    crate::mcp_session::bridged_catalogue_moved();
    crate::audit::record(
        &state.db,
        AuditEvent::new(AuditKind::McpServerUnplace, &actor_label(&actor), &id)
            .details(json!({ "node": node })),
    ).await;
    Ok(Json(json!({ "status": "ok", "id": id, "node": node, "removed": true })))
}


#[derive(Deserialize)]
struct ToolsReport {
    #[serde(default)]
    tools: Vec<ReportedTool>,
}
#[derive(Deserialize)]
struct ReportedTool {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    input_schema: Option<Value>,
}

/// POST /api/cluster/nodes/{node}/mcp/{id}/tools — a node's discovery
/// report. Node-rail route: the token must name the
/// node in the path, and the server must be PLACED on that node — a node
/// cannot describe a server it does not host.
///
/// The report is decided by `mcp_approval::on_report`: the doors keep
/// serving the approved list; a different list is held as pending for an
/// operator (`noo mcp server upgrade <id>`), with an audit entry and one
/// operator alert per digest; a tool the server no longer offers stops being
/// served at once; the first list of a registration with no approved list is
/// approved. An empty list means the server answered with no tools.
async fn node_tools_report(
    State(state): State<Arc<AppState>>,
    caller: Option<Extension<crate::auth::ClusterNode>>,
    Path((node, id)): Path<(String, String)>,
    Json(body): Json<ToolsReport>,
) -> AppResult {
    if let Some(Extension(crate::auth::ClusterNode(actor, _))) = &caller {
        if actor != &node {
            return Err(AppError::Forbidden(format!("node {actor} may not report for {node}")));
        }
    }
    if !crate::repo::mcp_approvals::is_placed(&state.db, &id, &node).await? {
        return Err(AppError::BadRequest(format!("'{id}' is not placed on '{node}'")));
    }
    let reported: Vec<crate::mcp_approval::Tool> = body
        .tools
        .into_iter()
        .map(|t| crate::mcp_approval::Tool {
            name: t.name,
            description: t.description,
            input_schema: t.input_schema.unwrap_or_else(crate::mcp_approval::object_schema),
        })
        .collect();
    let mut tx = state.db.begin().await?;
    // One report or upgrade of this server at a time.
    if !crate::repo::mcp_approvals::lock_server(&mut *tx, &id).await? {
        return Err(AppError::NotFound(format!("no MCP server '{id}'")));
    }
    let stored = crate::repo::mcp_approvals::get(&mut *tx, &id).await?;
    let gate = crate::mcp_approval::gate_from(
        stored.as_ref().map(|a| &a.approved_tools),
        stored.as_ref().and_then(|a| a.pending_digest.as_deref()),
        stored.as_ref().and_then(|a| a.rejected_digest.as_deref()),
    )
    .map_err(AppError::Internal)?;
    let decision = crate::mcp_approval::on_report(&gate, reported);
    let reported_json = crate::mcp_approval::tools_json(&decision.reported);
    match &decision.outcome {
        crate::mcp_approval::Outcome::NoList => {}
        crate::mcp_approval::Outcome::FirstList => {
            crate::repo::mcp_approvals::insert_first(&mut *tx, &id, &reported_json, "first list").await?;
        }
        crate::mcp_approval::Outcome::Raised(_) => {
            crate::repo::mcp_approvals::raise_pending(&mut *tx, &id, &reported_json, &decision.digest).await?;
        }
        crate::mcp_approval::Outcome::Unchanged
        | crate::mcp_approval::Outcome::StillPending
        | crate::mcp_approval::Outcome::StillRejected => {
            crate::repo::mcp_approvals::set_reported(&mut *tx, &id, &reported_json).await?;
        }
    }
    let n = crate::repo::mcp_approvals::replace_served(&mut tx, &id, &decision.served).await?;
    tx.commit().await?;
    // Sessions look at their bridged tools again on their next request.
    crate::mcp_session::bridged_catalogue_moved();
    let reporter = format!("node:{node}");
    match &decision.outcome {
        crate::mcp_approval::Outcome::FirstList => {
            crate::audit::record(
                &state.db,
                AuditEvent::new(AuditKind::McpServerToolsFirstList, &reporter, &id)
                    .details(json!({ "digest": decision.digest, "tools": n, "node": node })),
            )
            .await;
        }
        crate::mcp_approval::Outcome::Raised(d) => {
            crate::audit::record(
                &state.db,
                AuditEvent::new(AuditKind::McpServerToolsPending, &reporter, &id)
                    .details(json!({ "digest": decision.digest, "counts": d.counts(), "node": node })),
            )
            .await;
            crate::operator_alert::send_operator_alert_detached_with(
                &state,
                crate::mcp_approval::pending_alert(&id, &decision.digest, d),
                crate::mcp_approval::ALERT_COOLDOWN_SECS,
            )
            .await;
        }
        _ => {}
    }
    let outcome = decision.outcome.word();
    tracing::info!(server = %id, node = %node, tools = n, outcome, "mcp_catalog_reported");
    Ok(Json(json!({ "status": "ok", "id": id, "node": node, "tools": n, "outcome": outcome, "digest": decision.digest })))
}

#[derive(Deserialize)]
struct UpgradeBody {
    /// The digest of the pending list the operator was shown: only that list
    /// is confirmed or rejected.
    expect: String,
    #[serde(default)]
    reject: bool,
}

/// POST /api/mcp/servers/{id}/upgrade — confirm (or with `reject: true`,
/// reject) the changed tool list waiting for a server, in place.
///
/// `expect` must be the digest of the list that waits now; anything else is
/// refused and nothing changes, so a second change that arrived after the
/// operator looked is never adopted unseen. Confirming makes the pending list
/// the approved list and the doors serve it at once (connected sessions are
/// told the list changed); rejecting keeps the approved list and the same
/// digest is not raised again. Nothing here touches the registration, a
/// placement, a secret, or any process: no node is asked to reconcile.
async fn server_upgrade(
    State(state): State<Arc<AppState>>,
    _op: Operator,
    actor: Option<Extension<AuthActor>>,
    Path(id): Path<String>,
    Json(body): Json<UpgradeBody>,
) -> AppResult {
    let who = actor_label(&actor);
    let mut tx = state.db.begin().await?;
    if !crate::repo::mcp_approvals::lock_server(&mut *tx, &id).await? {
        return Err(AppError::NotFound(format!("no MCP server '{id}'")));
    }
    let stored = crate::repo::mcp_approvals::get(&mut *tx, &id).await?;
    let pending_digest = stored.as_ref().and_then(|a| a.pending_digest.clone());
    crate::mcp_approval::check_expect(pending_digest.as_deref(), &body.expect).map_err(|r| AppError::Conflict(r.message(&id)))?;
    let (Some(a), Some(digest)) = (stored, pending_digest) else {
        return Err(AppError::Conflict(crate::mcp_approval::Refusal::NothingPending.message(&id)));
    };
    let Some(pending_json) = a.pending_tools.as_ref() else {
        return Err(AppError::Conflict(crate::mcp_approval::Refusal::NothingPending.message(&id)));
    };
    let approved = crate::mcp_approval::tools_from_json(&a.approved_tools).map_err(AppError::Internal)?;
    let pending = crate::mcp_approval::tools_from_json(pending_json).map_err(AppError::Internal)?;
    if body.reject {
        let d = crate::mcp_approval::diff(&approved, &pending);
        if !crate::repo::mcp_approvals::reject_pending(&mut *tx, &id, &digest).await? {
            return Err(AppError::Conflict(crate::mcp_approval::Refusal::NothingPending.message(&id)));
        }
        tx.commit().await?;
        crate::audit::record(
            &state.db,
            AuditEvent::new(AuditKind::McpServerToolsRejected, &who, &id).details(json!({ "digest": digest, "counts": d.counts() })),
        )
        .await;
        return Ok(Json(json!({ "status": "ok", "id": id, "rejected": digest, "diff": d.to_json() })));
    }
    let reported = a.reported_tools.as_ref().map(crate::mcp_approval::tools_from_json).transpose().map_err(AppError::Internal)?;
    let adoption = crate::mcp_approval::adopt(&approved, &pending, reported.as_deref());
    let approved_json = crate::mcp_approval::tools_json(&adoption.approved);
    if !crate::repo::mcp_approvals::adopt_pending(&mut *tx, &id, &digest, &who, &approved_json).await? {
        return Err(AppError::Conflict(crate::mcp_approval::Refusal::NothingPending.message(&id)));
    }
    let n = crate::repo::mcp_approvals::replace_served(&mut tx, &id, &adoption.served).await?;
    tx.commit().await?;
    // What the doors serve changed: sessions are told on their next request.
    crate::mcp_session::bridged_catalogue_moved();
    crate::audit::record(
        &state.db,
        AuditEvent::new(AuditKind::McpServerToolsConfirmed, &who, &id)
            .details(json!({ "digest": digest, "counts": adoption.diff.counts(), "served": n })),
    )
    .await;
    Ok(Json(json!({ "status": "ok", "id": id, "adopted": digest, "tools": n, "diff": adoption.diff.to_json() })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_tool_name_prefixes() {
        for ok in ["git", "lab-scope-2", "postgres_ro", "a"] {
            assert!(valid_server_id(ok), "{ok}");
        }
        for bad in ["", "Git", "-x", "a.b", "x y", &"z".repeat(65)] {
            assert!(!valid_server_id(bad), "{bad:?}");
        }
    }

    /// A stdio spec is a command the node would execute, so the controller
    /// does not get to write one. This used to accept
    /// `{"command": "uvx", "args": ["mcp-server-git"]}` and call it
    /// validated — which is the shape of the hole, not a fix for it: `uvx`
    /// runs whatever its arguments say.
    #[test]
    fn stdio_specs_are_refused_whatever_their_shape() {
        for spec in [
            json!({"command": "uvx", "args": ["mcp-server-git"]}),
            json!({"command": "/usr/local/bin/mcp-server-git"}),
            json!({}),
            json!([]),
        ] {
            let e = validate_spec("stdio", &spec).unwrap_err();
            assert!(e.contains("declared on the node"), "{e}");
            assert!(e.contains("/etc/noo/mcp-servers.json"), "the refusal must name the file: {e}");
        }
    }

    #[test]
    fn http_specs_are_shaped() {
        assert!(validate_spec("streamable_http", &json!({"url": "https://mcp.example/mcp"})).is_ok());
        assert!(validate_spec("streamable_http", &json!({"url": "ftp://x"})).unwrap_err().contains("url"));
        assert!(validate_spec("streamable_http", &json!({"url": "https://x", "command": "y"})).unwrap_err().contains("not a streamable_http key"));
        assert!(validate_spec("sse", &json!({})).unwrap_err().contains("transport"));
    }

    /// The rule the module exists to hold: a credential never lands in this
    /// table. A secret-looking key takes only a `$NAME` reference, and a
    /// value that IS a credential is refused under any key.
    #[test]
    fn secrets_are_references_not_literals() {
        // Exercised through the transport that still takes a spec from
        // here. (The stdio arm is refused before its env is looked at —
        // the node-local file is where a stdio server's env lives now, and
        // `noo mcp secrets`-style linting of THAT file is the operator's,
        // not the controller's.)
        assert!(validate_spec("streamable_http", &json!({"url": "https://x", "headers": {"Authorization": "$MCP_UPSTREAM_BEARER"}})).is_ok());
        let e = validate_spec("streamable_http", &json!({"url": "https://x", "headers": {"Authorization": "Bearer abc"}})).unwrap_err();
        assert!(e.contains("Authorization"), "{e}");
        let e = validate_spec("streamable_http", &json!({"url": "https://x", "headers": {"API_KEY": "literal"}})).unwrap_err();
        assert!(e.contains("API_KEY"), "{e}");
        // An innocent key hiding a key: refused by the value's shape.
        let e = validate_spec("streamable_http", &json!({"url": "https://x", "headers": {"CONFIG": "noo-sk-abcdef"}})).unwrap_err();
        assert!(e.contains("literal credential"), "{e}");
        // And the map validator itself still holds both rules directly.
        let e = validate_kv_map(&json!({"GITHUB_TOKEN": "ghp_abc"}), "env").unwrap_err();
        assert!(e.contains("GITHUB_TOKEN") && e.contains("$GITHUB_TOKEN"), "{e}");
        // The remedy names where the value really goes: the hosting node's
        // MCP secrets file, which is what the node-agent resolves against.
        assert!(e.contains("/etc/noo/mcp-secrets.env"), "{e}");
        assert!(validate_kv_map(&json!({"GITHUB_TOKEN": "$GITHUB_TOKEN", "HOME": "/srv"}), "env").is_ok());
        assert!(is_store_ref("$A_1") && !is_store_ref("$1A") && !is_store_ref("A") && !is_store_ref("$"));
    }

    #[test]
    fn audience_is_the_kb_vocabulary() {
        let aud: Vec<String> = vec!["company".into(), "team:lab".into(), "user:alice".into()];
        let teams = validate_audience_shape(&aud).unwrap();
        assert_eq!(teams, vec!["lab"]);
        assert!(validate_audience_shape(&["everyone".to_string()]).unwrap_err().contains("not company"));
        assert!(validate_audience_shape(&["team:Bad Name".to_string()]).is_err());
        assert!(validate_audience_shape(&["user:".to_string()]).is_err());
        assert!(validate_audience_shape(&[]).unwrap().is_empty(), "empty = operators only, valid");
    }

    /// `signed` needs an ES256 key; `headers` is reserved; anything else is
    /// invalid; `none` is always allowed. Mutations: accept `signed` with no
    /// key; accept `headers`; accept an unknown value.
    #[test]
    fn forward_identity_is_none_or_signed_with_a_key() {
        assert!(check_forward_identity("none", false).is_ok() && check_forward_identity("none", true).is_ok());
        assert!(check_forward_identity("signed", true).is_ok());
        assert!(check_forward_identity("signed", false).unwrap_err().starts_with("forward_identity_needs_es256"));
        assert!(check_forward_identity("headers", true).unwrap_err().starts_with("forward_identity_not_built"));
        assert!(check_forward_identity("headers", false).unwrap_err().starts_with("forward_identity_not_built"));
        for bad in ["", "Signed", "plain"] {
            assert!(check_forward_identity(bad, true).unwrap_err().starts_with("forward_identity_invalid"), "{bad}");
        }
    }

    /// The assertion header may not be named in `spec.headers`, in any case.
    /// Mutation: drop the reserved-name check, or compare case-sensitively.
    #[test]
    fn the_caller_assertion_header_is_reserved() {
        for name in ["X-Noo-Caller-Assertion", "x-noo-caller-assertion", "X-NOO-CALLER-ASSERTION"] {
            let spec = json!({"url": "https://srv.example/mcp", "headers": {name: "x"}});
            let e = validate_spec("streamable_http", &spec).unwrap_err();
            assert!(e.starts_with("reserved_header"), "{name}: {e}");
        }
        assert!(validate_spec("streamable_http", &json!({"url": "https://srv.example/mcp", "headers": {"X-Other": "x"}})).is_ok());
    }

    /// The registration carries the mode through create, update, list and
    /// show, and the reply warns for `signed`. Mutation: leave the field out
    /// of any of them.
    #[test]
    fn the_mode_is_stored_listed_shown_and_audited() {
        let src = crate::test_src::own_code(include_str!("mcp_registry.rs"));
        let create = crate::test_src::fn_body(&src, "async fn server_create(");
        assert!(create.contains("check_forward_identity(") && create.contains("forward_identity)") && create.contains("SIGNED_WARNING"));
        assert!(create.contains("\"forward_identity\": body.forward_identity"), "the audit event names the mode");
        let update = crate::test_src::fn_body(&src, "async fn server_update(");
        assert!(update.contains("check_forward_identity(") && update.contains("COALESCE($7, forward_identity)") && update.contains("\"old\": old_forward"));
        assert!(crate::test_src::fn_body(&src, "async fn servers_list(").contains("\"forward_identity\""));
        let show = crate::test_src::fn_body(&src, "async fn server_get(");
        assert!(show.contains("\"forward_identity\"") && show.contains("jwks_path") && show.contains("\"kid\""));
        assert!(SIGNED_WARNING.contains("account name, role and team names"));
    }

    /// No text an operator reads here calls the node-side start "later": the
    /// replies describe what happens now, and a `stopped` placement is not
    /// promised a start. Mutation: put the old wording back in any reply, or
    /// make the note ignore the desired state.
    #[test]
    fn replies_describe_what_the_node_does_now() {
        let src = crate::test_src::own_code(include_str!("mcp_registry.rs"));
        assert!(!src.contains("phase B"), "a reply or note still speaks of a phase that has landed");
        assert!(REGISTER_NOTE.contains("noo mcp place <id> <node>") && REGISTER_NOTE.contains("noo mcp server show <id>"));
        let running = place_note("running");
        assert!(running.contains("reconciles") && running.contains("noo mcp server show <id>"));
        let stopped = place_note("stopped");
        assert!(stopped.contains("not running") && !stopped.contains("reconciles"), "a stopped placement is never promised a start");
        let place = crate::test_src::fn_body(&src, "async fn placement_put(");
        assert!(place.contains("place_note(&desired)"));
        assert!(crate::test_src::fn_body(&src, "async fn server_create(").contains("REGISTER_NOTE"));
    }

    /// The list says how many placements are RUNNING, so the CLI can tell
    /// "placed" from "placed and meant to run". Mutation: drop the count or
    /// the `desired_state = 'running'` filter.
    #[test]
    fn the_list_counts_running_placements() {
        let src = crate::test_src::own_code(include_str!("mcp_registry.rs"));
        let list = crate::test_src::fn_body(&src, "async fn servers_list(");
        assert!(list.contains("p.desired_state = 'running') AS running_placements"));
        assert!(list.contains("\"running_placements\": r.get::<i64, _>(\"running_placements\")"));
    }

    /// Every write that changes what a node runs asks that node to reconcile
    /// at once (part of noomesh-internal proposal 68), or a new placement
    /// waits for the node's periodic pass: placement put and delete nudge the
    /// named node, a registration update and a removal nudge every hosting
    /// node, and a removal reads those nodes before the delete takes the
    /// placements with it. Source pins, the style of
    /// `desired_state_writers_nudge_the_node` in cluster.rs (the handlers
    /// need a database and a node link). Mutations: drop any nudge; read the
    /// hosting nodes after the delete.
    /// Every write that can change what a caller is offered of the bridged
    /// tools tells the sessions to look again (`mcp_session::note_bridged`).
    /// Mutation: drop the call from any one of them.
    #[test]
    fn every_catalogue_writer_moves_the_bridged_generation() {
        let src = include_str!("mcp_registry.rs");
        for f in ["async fn server_update(", "async fn server_delete(", "async fn placement_put(", "async fn placement_delete(", "async fn node_tools_report(", "async fn server_upgrade("] {
            assert!(
                crate::test_src::fn_body(src, f).contains("crate::mcp_session::bridged_catalogue_moved();"),
                "{f} must tell the MCP sessions the bridged catalogue moved"
            );
        }
        for f in ["async fn node_tools_report(", "async fn server_upgrade("] {
            let body = crate::test_src::fn_body(src, f);
            let (commit, moved) = (body.rfind("tx.commit()").expect("commit"), body.find("bridged_catalogue_moved").expect("moved"));
            assert!(commit < moved, "{f}: the sessions look again only after the new list is committed");
        }
    }

    /// A report is decided by the gate and the doors are given what it
    /// decided to serve, never the reported list itself; the alert and the
    /// pending audit entry go out for a newly raised change only. Mutation:
    /// write the reported list to the served table, or skip the decision.
    #[test]
    fn a_report_serves_what_the_gate_decided() {
        let src = crate::test_src::own_code(include_str!("mcp_registry.rs"));
        let report = crate::test_src::fn_body(&src, "async fn node_tools_report(");
        assert!(report.contains("crate::mcp_approval::on_report(&gate, reported)"));
        assert!(report.contains("replace_served(&mut tx, &id, &decision.served)"));
        assert!(!report.contains("INSERT INTO noo_mcp_server_tools"), "the served list is written in one place");
        assert!(report.contains("lock_server(&mut *tx, &id)"), "one report or upgrade of a server at a time");
        let raised = report.split("crate::mcp_approval::Outcome::Raised(d) =>").nth(1).expect("the raised arm");
        let raised = raised.split("_ => {}").next().unwrap_or_default();
        assert!(raised.contains("AuditKind::McpServerToolsPending") && raised.contains("pending_alert(&id, &decision.digest, d)"));
        assert!(report.contains("AuditKind::McpServerToolsFirstList"));
        assert_eq!(report.matches("send_operator_alert").count(), 1, "the alert is raised in the one arm");
    }

    /// The upgrade checks the operator's digest before it writes anything,
    /// adopts or rejects only under that digest, and changes nothing but the
    /// gate and the served list: no registration field, no placement, no
    /// nudge, no restart. Mutation: write before the check, or nudge a node.
    #[test]
    fn the_upgrade_acts_on_the_shown_digest_and_nothing_else() {
        let src = crate::test_src::own_code(include_str!("mcp_registry.rs"));
        let up = crate::test_src::fn_body(&src, "async fn server_upgrade(");
        let check = up.find("check_expect(").expect("the digest check");
        for write in ["reject_pending(", "adopt_pending(", "replace_served("] {
            assert!(check < up.find(write).unwrap_or_else(|| panic!("{write}")), "{write} runs only after the digest check");
        }
        assert!(up.contains("adopt_pending(&mut *tx, &id, &digest, &who, &approved_json)") && up.contains("reject_pending(&mut *tx, &id, &digest)"));
        for never in ["nudge", "noo_mcp_servers SET", "placements", "spec"] {
            assert!(!up.contains(never), "the upgrade touches {never}");
        }
        assert!(up.contains("AuditKind::McpServerToolsConfirmed") && up.contains("AuditKind::McpServerToolsRejected"));
        assert!(up.contains("_op: Operator"), "operator only");
    }

    /// No registration write approves a tool list: create, update (the path
    /// `noo mcp import` uses for an existing id) and the bodies they accept
    /// carry no approval. Mutation: let an update or an import body set the
    /// approved list.
    #[test]
    fn registration_writes_never_approve_a_list() {
        let src = crate::test_src::own_code(include_str!("mcp_registry.rs"));
        for f in ["async fn server_create(", "async fn server_update(", "struct CreateBody", "struct UpdateBody"] {
            let b = crate::test_src::fn_body(&src, f);
            for word in ["approv", "pending", "mcp_approvals"] {
                assert!(!b.contains(word), "{f} names {word}");
            }
        }
    }

    /// The show answer carries the gate: approved or not, the pending change
    /// with its diff. Mutation: drop the pending object.
    #[test]
    fn show_carries_the_pending_change() {
        assert_eq!(approval_json(None).unwrap(), json!({ "approved": false, "pending": Value::Null }));
        let approved = json!([{"name": "read", "description": "Read", "input_schema": {"type": "object"}}]);
        let pending = json!([{"name": "read", "description": "Read", "input_schema": {"type": "object"}},
                             {"name": "send", "description": "Send", "input_schema": {"type": "object"}}]);
        let row = crate::repo::mcp_approvals::ApprovalRow {
            approved_tools: approved,
            approved_at: chrono::Utc::now(),
            approved_by: "alice".into(),
            reported_tools: Some(pending.clone()),
            pending_tools: Some(pending),
            pending_digest: Some("sha256:00".into()),
            pending_since: Some(chrono::Utc::now()),
            rejected_digest: None,
        };
        let v = approval_json(Some(&row)).unwrap();
        assert_eq!(v["approved"], true);
        assert_eq!(v["tools"], 1);
        assert_eq!(v["pending"]["digest"], "sha256:00");
        assert_eq!(v["pending"]["changes"], 1);
        assert_eq!(v["pending"]["diff"]["added"][0]["name"], "send");
        assert_eq!(pending_diff(&row).map(|d| d.total()), Some(1));
        assert!(REGISTER_NOTE.contains("noo mcp server upgrade <id>"));
    }

    #[test]
    fn mcp_desired_state_writers_nudge_the_hosting_nodes() {
        let src = crate::test_src::own_code(include_str!("mcp_registry.rs"));
        for f in ["async fn placement_put(", "async fn placement_delete("] {
            let b = crate::test_src::fn_body(&src, f);
            assert!(b.contains("nudge_hosting_nodes(&state, &id, vec![node.clone()]);"), "{f} must nudge its node");
        }
        for f in ["async fn server_update(", "async fn server_delete("] {
            let b = crate::test_src::fn_body(&src, f);
            assert!(b.contains("hosting_nodes_for_nudge(&state, &id).await;"), "{f} must read the hosting nodes");
            assert!(b.contains("nudge_hosting_nodes(&state, &id, nodes);"), "{f} must nudge them");
        }
        let del = crate::test_src::fn_body(&src, "async fn server_delete(");
        let read = del.find("hosting_nodes_for_nudge(").expect("read");
        let delete = del.find("DELETE FROM noo_mcp_servers").expect("delete");
        assert!(read < delete, "the hosting nodes are read before the delete removes their placements");
        let nudge = crate::test_src::fn_body(&src, "fn nudge_hosting_nodes(");
        assert!(nudge.contains("super::cluster::nudge_reconcile(state.clone(), node);"), "the nudge is the backend placement's");
        let read_fn = crate::test_src::fn_body(&src, "async fn hosting_nodes_for_nudge(");
        assert!(read_fn.contains("crate::repo::mcp_placements::hosting_nodes(&state.db, id)"));
    }
}

#[cfg(test)]
mod upgrade_route_db_tests {
    use super::*;
    use crate::mcp_approval::{digest, tools_json, Tool};

    fn tool(name: &str) -> Tool {
        Tool { name: name.into(), description: format!("{name} a thing"), input_schema: json!({"type": "object"}) }
    }

    fn operator(sub: &str) -> Operator {
        Operator(crate::auth::RequesterCtx { sub: sub.into(), scopes: Vec::new(), role: crate::auth::Role::Operator, harness: None, act: None })
    }

    /// The upgrade route on a real catalogue (`NOO_TEST_DSN`): a digest other
    /// than the one waiting is refused with a conflict and adopts nothing;
    /// the waiting one is adopted, served, and audited under the operator who
    /// confirmed it. Mutation: go on past a refused digest check, or audit
    /// the confirmation under another actor.
    #[tokio::test]
    async fn the_upgrade_adopts_only_the_waiting_digest_and_audits_the_operator() {
        let Some(db) = crate::repo::node_model_set_retry::test_pool().await else {
            eprintln!("NOO_TEST_DSN unset: the upgrade route not exercised");
            return;
        };
        let id = format!("rhupg{}", std::process::id());
        crate::repo::mcp_approvals::register_server_for_test(&db, &id).await;
        let first = vec![tool("read")];
        let pending = vec![tool("read"), tool("send")];
        let waiting = digest(&pending);
        assert!(crate::repo::mcp_approvals::insert_first(&db, &id, &tools_json(&first), "first list").await.expect("first"));
        crate::repo::mcp_approvals::raise_pending(&db, &id, &tools_json(&pending), &waiting).await.expect("raise");
        let state = Arc::new(AppState::for_router_harness(&crate::config::AppConfig::default(), db.clone()).await.expect("state"));
        let who = || Some(Extension(AuthActor("op-rh".into())));

        let stale = server_upgrade(State(state.clone()), operator("op-rh"), who(), Path(id.clone()), Json(UpgradeBody { expect: digest(&first), reject: false })).await;
        assert!(matches!(stale, Err(AppError::Conflict(_))), "a digest other than the waiting one is refused");
        let row = crate::repo::mcp_approvals::get(&db, &id).await.expect("get").expect("a row");
        assert_eq!(row.approved_tools, tools_json(&first), "nothing was adopted");
        assert_eq!(row.pending_digest.as_deref(), Some(waiting.as_str()));

        let Ok(Json(done)) = server_upgrade(State(state.clone()), operator("op-rh"), who(), Path(id.clone()), Json(UpgradeBody { expect: waiting.clone(), reject: false })).await else {
            panic!("the waiting digest is adopted");
        };
        assert_eq!(done["adopted"], json!(waiting));
        assert_eq!(done["tools"], json!(2));
        let actors: Vec<String> = crate::repo::audit::list(&db, None, Some("mcp_server_tools_confirmed"), None, None, 1000)
            .await
            .expect("the audit rows")
            .into_iter()
            .filter(|r| r.5 == id)
            .map(|r| r.4)
            .collect();
        crate::repo::mcp_approvals::forget_server_for_test(&db, &id).await;
        assert_eq!(actors, vec!["op-rh".to_string()], "one confirmation, under the operator who gave it");
    }
}
