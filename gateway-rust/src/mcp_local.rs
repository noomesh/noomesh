// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! The operator MCP door — `/mcp/operator` on the gateway's HTTPS port.
//!
//! Until stack-v0.2.40 this module also bound its own plain-HTTP listener
//! (`NOO_MCP_HOST:NOO_MCP_PORT`, published on the controller's loopback)
//! where the token was OPTIONAL because "the binding is the boundary". It
//! was not one: every process on the controller (the CI runners included)
//! and every container on the cluster network could reach it and hold the
//! full operator catalog with no credential and no audit row —.
//! That listener is gone; this door has one path, one listener, and a
//! credential on every request.
//!
//! Differences from the user door (`mcp_external.rs`), and nothing else:
//!
//! - **Catalog**: the FULL ToolDef registry (`mcp-tools-local.json`), not
//!   the curated user subset. Same generated shape, same drift gate.
//! - **Auth**: a named service key carrying the `mcp:operator` scope and
//!   bound to an account that holds the admin role NOW — see
//!   [`OPERATOR_SCOPE`] — so several people can hold the operator toolset
//!   without sharing one string, and every call is attributed. Nothing
//!   else: the shared `NOO_MCP_TOKEN` bearer was retired on 2026-09-30
//!   (24 h of live logs: every operator-door call already carried a
//!   per-admin key, none the token). A gateway that still finds it
//!   configured says so once at boot ([`warn_retired_token`]) and never
//!   compares a bearer against it.
//! - **Identity**: each tool call runs as the admin who holds the key — a
//!   five-minute JWT minted for that account, so the gateway scopes, audits
//!   and charges the call to them. There is no cluster-HMAC identity: the
//!   caller-less `mcp-local` path that signed with the controller secret
//!   went with the loopback listener.
//!
//! Dispatch, path templating and the JSON-RPC surface are shared with the
//! external door — WHO calls is each door's decision, HOW is not.

use crate::audit::{AuditEvent, AuditKind};
use std::sync::{Arc, LazyLock};

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Router,
};
use serde_json::{json, Map, Value};

use crate::mcp_external::{
    rpc_error, rpc_http_error, Manifest, ToolSpec, EXPECTED_MANIFEST_VERSION,
};
use crate::door_signin::NO_SIGN_IN;
use crate::mcp_protocol::{self, Envelope};

/// Server name reported in `serverInfo`. Unchanged from the Python hub.
const SERVER_NAME: &str = "mesh-hub";

static MANIFEST: LazyLock<Manifest> = LazyLock::new(|| {
    let raw = include_str!("../mcp-tools-local.json");
    let mut m: Manifest = serde_json::from_str(raw).expect(
        "mcp-tools-local.json is malformed — regenerate with scripts/build-mcp-manifest.py",
    );
    assert_eq!(
        m.version, EXPECTED_MANIFEST_VERSION,
        "mcp-tools-local.json version {} != expected {} — regenerate it",
        m.version, EXPECTED_MANIFEST_VERSION
    );
    merge_extra_manifest(&mut m);
    m
});

/// Add-on tool delivery: an add-on overlay may mount a
/// manifest FRAGMENT and name it in NOO_MCP_EXTRA_MANIFEST (the evolve
/// overlay ships mcp-tools-evolve.json this way — built by that repo's
/// scripts/build-mcp-fragment.py). Merged into the LOCAL catalog only; the
/// external door's surface is a security decision and stays compiled-in.
///
/// Deliberately tolerant where the compiled-in manifest asserts: a broken
/// or version-skewed fragment must degrade to "pro tools not advertised"
/// (the addon contract's explained-503 routes still work), never take the
/// gateway down. Duplicate names keep the compiled-in tool and warn.
fn merge_extra_manifest(m: &mut Manifest) {
    let Some(path) = std::env::var("NOO_MCP_EXTRA_MANIFEST")
        .ok()
        .filter(|p| !p.trim().is_empty())
    else {
        return;
    };
    let raw = match std::fs::read_to_string(&path) {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(%path, error = %e, "mcp_extra_manifest_unreadable");
            return;
        }
    };
    let extra: Manifest = match serde_json::from_str(&raw) {
        Ok(x) => x,
        Err(e) => {
            tracing::warn!(%path, error = %e, "mcp_extra_manifest_malformed");
            return;
        }
    };
    if extra.version != EXPECTED_MANIFEST_VERSION {
        tracing::warn!(
            %path,
            fragment_version = extra.version,
            expected = EXPECTED_MANIFEST_VERSION,
            "mcp_extra_manifest_version_skew — not merged; regenerate the fragment"
        );
        return;
    }
    let mut added = 0usize;
    for t in extra.tools {
        if m.tools.iter().any(|have| have.name == t.name) {
            tracing::warn!(tool = %t.name, "mcp_extra_manifest_duplicate_tool_skipped");
            continue;
        }
        m.tools.push(t);
        added += 1;
    }
    tracing::info!(%path, added, "mcp_extra_manifest_merged");
}

fn tool(name: &str) -> Option<&'static ToolSpec> {
    MANIFEST.tools.iter().find(|t| t.name == name)
}

/// The operator door on the gateway listener: reachable over **HTTPS** with
/// the certificate the gateway already has — no second port to publish, no
/// plaintext hop, nothing to bind. A credential is ALWAYS required: this
/// port is reachable by anything that can reach the gateway, so nothing
/// but the credential is a boundary. ONE kind opens it — a per-person
/// `mcp:operator` service key bound to an admin (`authenticate_over_tls`).
///
/// `/mcp/operator` is the name that says what this door IS: every caller
/// acts with the OPERATOR identity and gets the full tool catalog. The
/// plain `/mcp` name lived only on the removed loopback listener.
pub fn shared_router() -> Router<Arc<crate::state::AppState>> {
    Router::new()
        .route(
            "/mcp/operator",
            post(handle_over_tls)
                .get(mcp_protocol::method_not_allowed)
                .delete(mcp_protocol::method_not_allowed),
        )
}

/// Every name under which the retired shared token could still reach
/// this process: the plain variable, the `NOO_SECRET_` indirection, the
/// file path compose delivered from #559 until its retirement, and the
/// rotation grace value. None is READ for its value — only for presence.
pub(crate) const RETIRED_TOKEN_VARS: &[&str] = &[
    "NOO_MCP_TOKEN",
    "NOO_SECRET_NOO_MCP_TOKEN",
    "NOO_MCP_TOKEN_FILE",
    "NOO_MCP_TOKEN_PREVIOUS",
];

/// The retired names that are set (non-empty) under `get`. Pure over the
/// lookup so the boot warning is testable without touching the process
/// environment.
pub(crate) fn retired_token_vars_set(get: impl Fn(&str) -> Option<String>) -> Vec<&'static str> {
    RETIRED_TOKEN_VARS
        .iter()
        .copied()
        .filter(|k| get(k).is_some_and(|v| !v.trim().is_empty()))
        .collect()
}

/// The one boot-time line for an install whose store (or compose file)
/// still carries the shared operator token. It is IGNORED — the door
/// compares no bearer against it — and this says so, once, naming what to
/// remove and what to use instead. Called from `main` before the listener
/// binds.
pub fn warn_retired_token() {
    let set = retired_token_vars_set(|k| std::env::var(k).ok());
    if set.is_empty() {
        return;
    }
    tracing::warn!(
        vars = %set.join(","),
        "NOO_MCP_TOKEN is retired and ignored — remove it from the store \
         (`noo security secrets tidy` drops it from secrets/env.sops) and give each \
         /mcp/operator client its own key: {MINT_HINT}"
    );
}

/// The command that mints the only credential this door accepts. Named in
/// every refusal so a client still configured with the retired shared
/// token is told what replaces it, not just that it failed.
pub const MINT_HINT: &str =
    "noo security service-key issue <you>-mcp --scopes mcp:operator --user <admin>";

/// What this door lists to the operator: the full manifest and, after it,
/// every enabled, placed external MCP server's tools. ONE builder for
/// `tools/list` and `noo_tool_search`, so the search covers exactly what
/// the door serves.
async fn operator_catalog(state: &crate::state::AppState) -> Value {
    operator_catalog_with(operator_bridged(state).await)
}

/// The bridged half of [`operator_catalog`]: every enabled, placed server's
/// tools (the operator door is in every audience).
async fn operator_bridged(state: &crate::state::AppState) -> Vec<Value> {
    crate::mcp_bridge::catalog_for(state, None).await.iter().map(crate::mcp_bridge::ExternalTool::mcp_tool).collect()
}

/// The manifest, then `bridged`.
fn operator_catalog_with(bridged: Vec<Value>) -> Value {
    let mut tools = tools_list();
    if let Some(arr) = tools.as_array_mut() {
        arr.extend(bridged);
    }
    tools
}

/// A `native` tool's in-process answer on this door. A native this door
/// does not answer is refused by name, never proxied.
async fn native_answer(state: &crate::state::AppState, name: &str, args: &Map<String, Value>) -> Result<String, String> {
    match name {
        "noo_tool_search" => {
            let query = args.get("query").and_then(Value::as_str).filter(|q| !q.trim().is_empty()).ok_or("query required")?;
            let max = args.get("max_results").and_then(Value::as_u64).unwrap_or(5) as usize;
            Ok(crate::mcp_external::search_tools(&operator_catalog(state).await, query, max))
        }
        _ => Err(format!("{name} is answered by the door itself, and this door does not answer it")),
    }
}

fn tools_list() -> Value {
    let tools: Vec<Value> = MANIFEST
        .tools
        .iter()
        .map(|t| {
            json!({
                "name": t.name,
                "description": t.description,
                "inputSchema": t.input_schema,
            })
        })
        .collect();
    Value::Array(tools)
}

/// Service-key scope that opens the operator door. Deliberately NOT the
/// user door's `mcp`: that scope is self-issuable and inherits the bound
/// account's tier, whereas a key with this scope acts as THE OPERATOR for
/// every tool in the full catalog. So issuing is operator-only
/// (`routes::users::service_key_issue` refuses it from the self-service
/// path), the key must be bound to a user, and that user must currently
/// hold the `admin` role — checked live on every call, like the user door,
/// so demoting or disabling the account closes the door within the key
/// cache TTL. What that buys over the retired shared token: per-person
/// revoke, a per-key rate cap, and an audit row naming who ran what.
pub const OPERATOR_SCOPE: &str = "mcp:operator";

/// Who opened the HTTPS operator door: the consumer (key) name and the
/// admin account behind it. There is no anonymous caller any more — the
/// shared-token variant went with the token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OperatorCaller {
    pub(crate) consumer: String,
    pub(crate) user: String,
}

impl OperatorCaller {
    /// Audit/log label: `key:<consumer>:<admin>`.
    fn actor(&self) -> String {
        crate::audit::key_actor(&self.consumer, &self.user)
    }
}

/// The pure decision for a resolved key: scope + bound admin, nothing else.
/// Split out so it is testable without a database.
pub(crate) fn operator_key_check(
    consumer: &crate::service_keys::Consumer,
) -> Result<OperatorCaller, (StatusCode, String)> {
    if !consumer.has_scope(OPERATOR_SCOPE) {
        return Err((
            StatusCode::FORBIDDEN,
            format!("key lacks the '{OPERATOR_SCOPE}' scope — this is the operator door; a plain 'mcp' key belongs on /mcp/user"),
        ));
    }
    let Some(user) = consumer.user.clone() else {
        return Err((
            StatusCode::FORBIDDEN,
            "this key is not bound to a user; an operator key must name the admin it acts for".to_string(),
        ));
    };
    if consumer.user_role != Some(crate::auth::Role::Admin) {
        return Err((
            StatusCode::FORBIDDEN,
            format!("account '{user}' no longer holds the admin role, so its operator key is refused"),
        ));
    }
    Ok(OperatorCaller { consumer: consumer.name.clone(), user })
}

/// HTTPS operator door auth: the bearer must resolve to an active service
/// key that passes [`operator_key_check`]. Anything else is 401/403 with the
/// mint command — in particular a client still presenting the retired
/// shared `NOO_MCP_TOKEN` gets "not an active service key", because that is
/// exactly what it is, even when the value is still configured here.
///
/// Takes the pool and cache rather than `AppState` so the refusal is
/// testable with a lazy pool and no server.
async fn authenticate_over_tls(
    db: &sqlx::PgPool,
    redis: Option<&crate::cache::RedisCache>,
    headers: &HeaderMap,
) -> Result<OperatorCaller, Response> {
    let presented = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            rpc_http_error(
                StatusCode::UNAUTHORIZED,
                &format!(
                    "missing bearer. {NO_SIGN_IN} This door takes an '{OPERATOR_SCOPE}' service key bound to an admin — mint one with `{MINT_HINT}`"
                ),
            )
        })?;

    // An unreadable key store is a 503 naming it, not "invalid bearer" (i437).
    let found = crate::service_keys::resolve(db, presented)
        .await
        .map_err(|u| rpc_http_error(StatusCode::SERVICE_UNAVAILABLE, &u.message()))?;
    let Some(consumer) = found else {
        return Err(rpc_http_error(
            StatusCode::UNAUTHORIZED,
            &format!(
                "invalid bearer: not an active service key. {NO_SIGN_IN} The shared NOO_MCP_TOKEN is retired; \
                 this door takes only an '{OPERATOR_SCOPE}' key bound to an admin — mint one with `{MINT_HINT}`"
            ),
        ));
    };
    // The door checks its own key: tell the request trace who called (see
    // mcp_external::authenticate).
    crate::request_trace::note_principal(&crate::bus_principal::for_consumer(&consumer));
    // Metered per consumer even without a cap of its own (see
    // `service_keys::door_rpm`); in-process when Redis is absent or erroring.
    let limit = crate::service_keys::door_rpm(&consumer);
    let over = match redis {
        Some(redis) => match redis.check_consumer_quota(&consumer.name, limit).await {
            Ok(crate::cache::RateResult::Limited { retry_after }) => Some(retry_after),
            Ok(_) => None,
            Err(_) => crate::service_keys::local_quota_exceeded(&consumer.name, limit),
        },
        None => crate::service_keys::local_quota_exceeded(&consumer.name, limit),
    };
    if let Some(retry_after) = over {
        return Err(crate::auth::consumer_quota_exceeded(&consumer.name, retry_after));
    }
    operator_key_check(&consumer).map_err(|(code, msg)| {
        tracing::warn!(consumer = %consumer.name, %msg, "mcp_operator_key_refused");
        rpc_http_error(code, &msg)
    })
}

/// Operator door on the shared HTTPS listener: a credential is mandatory.
async fn handle_over_tls(
    State(state): State<Arc<crate::state::AppState>>,
    headers: HeaderMap,
    body: axum::body::Body,
) -> Response {
    // The key is checked first; only a caller with one is admitted to the
    // bridged-call capacity (`mcp_inflight`) and has a body read for it, up
    // to the size rule in `mcp_size`: 256 KiB, except a `tools/call` to a
    // bridged server. The ticket holds what it reserved until the answer is
    // built.
    let (caller, body, mut ticket) = match crate::mcp_size::keyed_read(&state, &headers, body, authenticate_over_tls(&state.db, state.redis.as_ref(), &headers), |c: &OperatorCaller| c.consumer.clone()).await {
        Ok(read) => read,
        Err(resp) => return resp,
    };
    // A session opened under another tool catalogue is told to re-list
    // (i277f).
    let resp = dispatch(mcp_protocol::Door::Tls, &headers, &body, &state, caller, &mut ticket).await;
    crate::mcp_session::with_list_changed(&headers, resp).await
}

/// The JSON-RPC surface. The caller is mandatory: the door has one
/// listener and it authenticates every request, so there is no caller-less
/// dispatch — and no cluster-HMAC identity to fall back to (the design:
/// the `mcp-local` controller-secret self-call was reachable only from the
/// loopback listener removed in stack-v0.2.40). Every tool call writes a
/// `mcp_tool_call` audit row naming the operator caller, matching what the
/// user door does.
async fn dispatch(
    door: mcp_protocol::Door,
    headers: &HeaderMap,
    body: &[u8],
    state: &crate::state::AppState,
    caller: OperatorCaller,
    ticket: &mut crate::mcp_inflight::Ticket,
) -> Response {
    let env: Envelope = match mcp_protocol::parse(door, headers, body) {
        Ok(e) => e,
        Err(resp) => return resp,
    };
    let req = &env.req;

    // a keyed operator is a person with windows; each
    // window is its own session.
    let consumer = caller.consumer.as_str();
    let db = &state.db;
    let session = match crate::mcp_session::from_headers(db, headers, &format!("operator:{consumer}")).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    // As on the user door: a session whose bridged tools moved is told on
    // this answer; `tools/list` records what it lists.
    if req.method != "tools/list" {
        crate::mcp_session::note_bridged(state, headers, None).await;
    }

    match req.method.as_str() {
        "initialize" => {
            let client_name = req.params.pointer("/clientInfo/name").and_then(Value::as_str);
            match crate::mcp_session::open(db, &caller.user, &format!("operator:{consumer}"), client_name).await {
                Some((id, _)) => crate::mcp_session::attach(env.initialize(SERVER_NAME, &instructions()), &id),
                None => env.initialize(SERVER_NAME, &instructions()),
            }
        }

        m if m.starts_with("notifications/") => StatusCode::ACCEPTED.into_response(),

        "ping" => env.ping(),

        "server/discover" => env.discover(SERVER_NAME, &instructions()),

        "tools/list" => {
            let bridged = operator_bridged(state).await;
            crate::mcp_session::bridged_listed(headers, &bridged);
            env.tools_list(operator_catalog_with(bridged), SERVER_NAME)
        }

        "tools/call" => {
            let started = std::time::Instant::now();
            let name = req.params.get("name").and_then(Value::as_str).unwrap_or_default();
            let empty = Map::new();
            let args = req
                .params
                .get("arguments")
                .and_then(Value::as_object)
                .unwrap_or(&empty);

            // The mailbox this call speaks for, and the one mail-notice step
            // every tool result passes, as on the user door.
            let mailbox_consumer = format!("operator:{consumer}");
            let mut seat = session.clone();
            let result: Value = 'call: {
            // External MCP tool.
            if name.starts_with(crate::mcp_bridge::PREFIX) {
                let ids = match crate::mcp_bridge::server_ids(state).await {
                    Ok(ids) => ids,
                    Err(e) => break 'call json!({ "content": [{"type": "text", "text": e}], "isError": true }),
                };
                if let Some((server, tool_name)) = crate::mcp_bridge::split_name(name, &ids) {
                    // One of this key's bridged calls in flight
                    // (`mcp_bridge.calls_per_key`), or `bridge_busy`.
                    if let Err(busy) = ticket.bridged_call() {
                        return busy.response(req.id.clone());
                    }
                    let user = Some(caller.user.as_str());
                    let argv = Value::Object(args.clone());
                    break 'call match crate::mcp_bridge::call(state, user, &server, &tool_name, &argv, &crate::mcp_bridge::Origin { door: crate::caller_assertion::Door::Operator, consumer: None }).await {
                        Ok(reply) => crate::mcp_bridge::door_result(&reply),
                        Err(e) => json!({ "content": [{"type": "text", "text": e}], "isError": true }),
                    };
                }
            }
            let Some(spec) = tool(name) else {
                return rpc_error(req.id.clone(), -32602, &format!("unknown tool: {name}"));
            };

            // The agent mailbox (0.6.24), as on the user door.
            let (args, mailbox, note) = match crate::agent_mailbox::door_step(
                db, &caller.user, &mailbox_consumer, headers, session.as_deref(), name, args,
            )
            .await
            {
                crate::agent_mailbox::DoorStep::Run { args, label, note } => (args, label, note),
                crate::agent_mailbox::DoorStep::Done(r) => {
                    let (text, is_error) = match r {
                        Ok(v) => (mcp_protocol::compact(&v), false),
                        Err(e) => (e, true),
                    };
                    break 'call json!({ "content": [{"type": "text", "text": text}], "isError": is_error });
                }
            };
            let args = &args;
            // A one-shot mailbox (the step left a note) is this send's
            // alone: the caller stated none.
            if note.is_none() {
                seat.clone_from(&mailbox);
            }

            // WHO the self-call runs as. The caller is a named admin: mint
            // their own five-minute JWT (as the user door does) so the
            // gateway scopes, audits and CHARGES the call to that account —
            // an admin JWT reaches everything the operator identity does,
            // so nothing is lost and attribution is gained. Fail closed
            // rather than sending an unauthenticated self-call that 401s
            // confusingly. There is no other identity: never the
            // controller secret.
            let auth = match crate::mcp_external::mint_caller_jwt(
                &caller.user,
                crate::auth::Role::Admin,
                &[],
                &format!("operator:{consumer}"),
                mailbox.as_deref(),
            ) {
                Some(t) => ("Authorization".to_string(), format!("Bearer {t}")),
                None => {
                    break 'call json!({
                        "content": [{"type": "text", "text":
                            "cannot mint caller credential (NOO_JWT_SECRET unset?)"}],
                        "isError": true,
                    });
                }
            };

            let actor = caller.actor();
            tracing::info!(tool = %name, %actor, era = env.era.as_str(), "mcp_local_tool_call");
            crate::audit::record(
                &state.db,
                AuditEvent::new(AuditKind::McpToolCall, &actor, name)
                    .details(json!({ "door": "operator", "actor": actor, "tool": name, "era": env.era.as_str(), "mailbox": mailbox })),
            )
            .await;

            if spec.native {
                let (text, is_error) = match native_answer(state, name, args).await {
                    Ok(t) => (t, false),
                    Err(e) => (e, true),
                };
                break 'call json!({ "content": [{"type": "text", "text": text}], "isError": is_error });
            }
            match crate::door_limits::execute_bounded(spec, args, auth)
                .await
                .map(|(v, cut)| (crate::agent_mailbox::with_note(v, note), cut))
            {
                Ok((v, cut)) => crate::door_limits::content(&v, cut.as_ref()),
                Err(e) => json!({
                    "content": [{"type": "text", "text": e}],
                    "isError": true,
                }),
            }
            };
            let call = crate::mail_notice::Call {
                account: &caller.user,
                consumer: &mailbox_consumer,
                mailbox: seat.as_deref(),
                tool: name,
            };
            let result = crate::mail_notice::attach(db, &call, result).await;
            env.tool_result(started, result, SERVER_NAME)
        }

        _ => env.method_not_found(),
    }
}

/// What this door tells every client (`server/discover`, legacy
/// `initialize`): what it is, then how agent mail works, which a client
/// with no hook can learn nowhere else.
fn instructions() -> String {
    format!(
        "{} {} {}",
        "noomesh operator door: the full tool catalog, run with operator authority.",
        "No door tool places models or runs verify: use the noo CLI on the controller (`noo cluster place <node> <backend> <model>`, then `noo --json cluster verify --wait`, exit 0 = healthy). To add a machine, call noo_mint_bootstrap_token; a person runs its enroll command on that machine.",
        crate::agent_mailbox::MAILBOX_INSTRUCTIONS
    )
}

#[cfg(test)]
mod tests {
    use super::*;


    /// Every `native` tool in this door's manifest is answered in process
    /// by `native_answer`, and dispatch answers a native BEFORE the self-call:
    /// a native the door forgot would be proxied to a path no route serves
    /// (`noo_tool_search` -> `GET /api/tools/search` 404, 2026-11-15).
    #[test]
    fn every_native_tool_is_answered_by_this_door_before_any_self_call() {
        let src = include_str!("mcp_local.rs");
        let answer = crate::test_src::fn_body(src, "async fn native_answer(");
        let natives: Vec<&str> = MANIFEST.tools.iter().filter(|t| t.native).map(|t| t.name.as_str()).collect();
        assert!(natives.contains(&"noo_tool_search"), "{natives:?}");
        for n in &natives {
            assert!(answer.contains(&format!("\"{n}\" =>")), "{n} is native but this door does not answer it");
        }
        let d = crate::test_src::fn_body(src, "async fn dispatch(");
        let (intercept, call) = (d.find("if spec.native {").expect("native intercept"), d.find("execute_bounded(spec").expect("self-call"));
        assert!(intercept < call, "the native answer must come before the self-call");
    }

    /// The operator door's search covers this door's own manifest (the same
    /// builder as `tools/list`).
    #[test]
    fn tool_search_finds_tools_in_this_doors_manifest() {
        let out = crate::mcp_external::search_tools(&tools_list(), "tool search", 5);
        assert!(out.lines().nth(2).is_some_and(|l| l.trim() == "noo_tool_search"), "{out}");
        let src = include_str!("mcp_local.rs");
        let answer = crate::test_src::fn_body(src, "async fn native_answer(");
        assert!(answer.contains("operator_catalog(state)"), "the search must cover what tools/list lists");
        assert!(crate::test_src::fn_body(src, "async fn operator_catalog(").contains("operator_catalog_with(operator_bridged(state).await)"));
        assert!(crate::test_src::fn_body(src, "async fn dispatch(").contains("env.tools_list(operator_catalog_with(bridged)"));
    }

    #[test]
    fn local_manifest_parses_and_is_full_registry() {
        // 129 at the time of the port, 109 after the pro tools left for the
        // evolve add-on's fragment; assert a floor, not
        // equality, so adding a tool is a manifest regen, not a Rust edit.
        assert!(
            MANIFEST.tools.len() >= 100,
            "local manifest suspiciously small: {} tools",
            MANIFEST.tools.len()
        );
        assert_eq!(MANIFEST.version, EXPECTED_MANIFEST_VERSION);
    }

    #[test]
    fn local_catalog_supersets_external() {
        // Every tool the curated external door serves must exist here too —
        // the local door is the operator's full view.
        let ext: Manifest = serde_json::from_str(include_str!("../mcp-tools.json")).unwrap();
        for t in &ext.tools {
            assert!(
                tool(&t.name).is_some(),
                "external tool {} missing from the local manifest",
                t.name
            );
        }
    }

    fn consumer(scopes: &[&str], user: Option<&str>, role: Option<crate::auth::Role>) -> crate::service_keys::Consumer {
        crate::service_keys::Consumer {
            name: "k".into(),
            scopes: scopes.iter().map(|s| s.to_string()).collect(),
            rpm_limit: None,
            user: user.map(str::to_string),
            user_scopes: Vec::new(),
            user_role: role,
            key_id: None,
            account_disabled: false,
        }
    }

    #[test]
    fn operator_key_needs_scope_binding_and_admin() {
        use crate::auth::Role;
        // A plain user-door key never opens this door, whatever the account.
        let e = operator_key_check(&consumer(&["mcp"], Some("root"), Some(Role::Admin))).unwrap_err();
        assert_eq!(e.0, StatusCode::FORBIDDEN);
        assert!(e.1.contains(OPERATOR_SCOPE), "{}", e.1);
        // Right scope, no bound user: refused — nothing to attribute to.
        let e = operator_key_check(&consumer(&[OPERATOR_SCOPE], None, None)).unwrap_err();
        assert!(e.1.contains("not bound"), "{}", e.1);
        // Bound, but the account was demoted after issue: refused live.
        for r in [Role::User, Role::Operator] {
            let e = operator_key_check(&consumer(&[OPERATOR_SCOPE], Some("bob"), Some(r))).unwrap_err();
            assert!(e.1.contains("admin"), "{}", e.1);
        }
        // Disabled account resolves with user = None (service_keys LEFT JOIN).
        assert!(operator_key_check(&consumer(&[OPERATOR_SCOPE], None, Some(Role::Admin))).is_err());
        // The one shape that opens the door.
        assert_eq!(
            operator_key_check(&consumer(&[OPERATOR_SCOPE], Some("root"), Some(Role::Admin))).unwrap(),
            OperatorCaller { consumer: "k".into(), user: "root".into() }
        );
    }

    /// `mcp:operator` acts for an admin over the whole catalogue, and no
    /// inference tool here asks for an inference scope: `noo_decide` is listed
    /// and found like the others, and the user door's table is not read.
    #[test]
    fn an_operator_key_needs_no_inference_scope_for_noo_decide() {
        let key = consumer(&[OPERATOR_SCOPE], Some("root"), Some(crate::auth::Role::Admin));
        assert!(operator_key_check(&key).is_ok());
        let list = operator_catalog_with(Vec::new());
        for name in ["noo_inference", "noo_decide"] {
            assert!(list.as_array().unwrap().iter().any(|t| t["name"] == name), "{name}");
            assert!(crate::mcp_external::search_tools(&list, name, 5).contains(name), "{name}");
        }
        assert!(!crate::test_src::own_code(include_str!("mcp_local.rs")).contains("mcp_tool_access"));
    }

    #[test]
    fn operator_caller_actor_labels() {
        assert_eq!(
            OperatorCaller { consumer: "alice-laptop".into(), user: "alice".into() }.actor(),
            "key:alice-laptop:alice"
        );
        // Never the actor of an operator certificate, whatever the key is called.
        let cert = crate::operator_auth::Admission::Operator { account: "alice".into(), thumbprint: "t".into() }.audit_actor();
        assert_ne!(OperatorCaller { consumer: "operator".into(), user: "alice".into() }.actor(), cert);
        // Both doors write it through the one function.
        let user_door = crate::test_src::own_code(include_str!("mcp_external.rs"));
        assert!(user_door.contains("AuditEvent::new(AuditKind::McpToolCall, &crate::audit::key_actor(&caller.consumer, &caller.user), name)"));
    }

    /// A pool that is never reachable: `service_keys::resolve` fails its
    /// query and, with no recent key snapshot, answers "store unavailable"
    /// (a 503, i437) — with no database in the test.
    fn unreachable_pool() -> sqlx::PgPool {
        sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(300))
            .connect_lazy("postgres://nobody@127.0.0.1:1/nothing")
            .expect("lazy pool")
    }

    fn bearer(v: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(axum::http::header::AUTHORIZATION, format!("Bearer {v}").parse().unwrap());
        h
    }

    async fn refusal_text(resp: Response) -> (StatusCode, String) {
        let status = resp.status();
        let body = axum::body::to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
        (status, String::from_utf8_lossy(&body).into_owned())
    }

    /// THE retirement. The shared token is still configured here (an
    /// install that has not tidied its store yet), the client presents it
    /// byte for byte, and the door refuses it — naming the key it takes
    /// instead. If the token compare comes back, this returns Ok before the
    /// key lookup and the test fails. With no database the lookup cannot
    /// judge the key, so the refusal is the 503 naming the key store (i437),
    /// never an admission.
    #[tokio::test]
    async fn the_shared_token_is_refused_even_while_configured() {
        crate::service_keys::invalidate_cache();
        // SAFETY: test-local env mutation; only this test touches these names.
        std::env::set_var("NOO_MCP_TOKEN", "sekrit-shared");
        std::env::set_var("NOO_MCP_TOKEN_PREVIOUS", "sekrit-old");
        let db = unreachable_pool();
        for presented in ["sekrit-shared", "sekrit-old"] {
            let err = authenticate_over_tls(&db, None, &bearer(presented))
                .await
                .expect_err("the retired shared token must not open the operator door");
            let (status, text) = refusal_text(err).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{text}");
            assert!(text.contains("service-key store could not be read"), "{text}");
            assert!(text.contains("not an unknown or revoked key"), "{text}");
        }
        std::env::remove_var("NOO_MCP_TOKEN");
        std::env::remove_var("NOO_MCP_TOKEN_PREVIOUS");
    }

    #[tokio::test]
    async fn no_bearer_is_refused_with_the_mint_command() {
        let err = authenticate_over_tls(&unreachable_pool(), None, &HeaderMap::new())
            .await
            .expect_err("no credential, no door");
        let (status, text) = refusal_text(err).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(text.contains("service-key issue"), "{text}");
    }

    #[tokio::test]
    async fn the_operator_doors_401_says_there_is_no_sign_in_and_adds_no_www_authenticate() {
        let err = authenticate_over_tls(&unreachable_pool(), None, &HeaderMap::new())
            .await
            .expect_err("no credential, no door");
        assert!(err.headers().get("www-authenticate").is_none());
        let (status, text) = refusal_text(err).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(text.contains(NO_SIGN_IN), "{text}");
        assert!(text.contains("service-key issue"), "{text}");
    }

    /// The mint hint names the scope this door checks. That it is a real
    /// CLI verb is pinned from the Python side
    /// (`tests/test_mcp_token_and_kiosk_key_lane_retired.py`): the CLI's
    /// usage table is outside this crate's Docker build context.
    #[test]
    fn the_mint_hint_names_this_doors_scope() {
        assert!(MINT_HINT.starts_with("noo security service-key issue "), "{MINT_HINT}");
        assert!(MINT_HINT.contains(&format!("--scopes {OPERATOR_SCOPE}")), "{MINT_HINT}");
        assert!(MINT_HINT.contains("--user"), "{MINT_HINT}");
    }

    #[test]
    fn a_leftover_token_is_noticed_under_every_name_it_could_arrive_by() {
        let none = retired_token_vars_set(|_| None);
        assert!(none.is_empty());
        let blank = retired_token_vars_set(|_| Some("  ".into()));
        assert!(blank.is_empty(), "a blank slot is not a configured token");
        for name in RETIRED_TOKEN_VARS {
            let got = retired_token_vars_set(|k| (k == *name).then(|| "x".to_string()));
            assert_eq!(got, vec![*name]);
        }
    }

    /// Nothing in the door reads the retired value any more — presence is
    /// checked by `retired_token_vars_set`, and no code path compares it.
    #[test]
    fn nothing_reads_the_retired_token_value() {
        let src = include_str!("mcp_local.rs");
        let code: String = src.lines().filter(|l| !l.trim_start().starts_with("//")).collect::<Vec<_>>().join("\n");
        let needle_a = ["secret_or_empty(\"NOO_MCP_", "TOKEN\")"].concat();
        let needle_b = ["env::var(\"NOO_MCP_", "TOKEN"].concat();
        assert!(!code.contains(&needle_a), "the shared token is read again");
        assert!(!code.contains(&needle_b), "the shared token is read again");
    }

    /// the operator door has no caller-less path, so there
    /// is nothing left to sign as `mcp-local` with the controller secret —
    /// and no gateway code mints a controller-secret HMAC for a self-call.
    /// `dispatch` takes the authenticated caller by value, never an Option.
    #[test]
    fn no_gateway_code_signs_a_self_call_with_the_controller_secret() {
        let strip = |src: &str| -> String {
            src.lines().filter(|l| !l.trim_start().starts_with("//")).collect::<Vec<_>>().join("\n")
        };
        let body = &crate::test_src::own_code(include_str!("mcp_local.rs"));
        let sig = &body[body.find("async fn dispatch(").expect("dispatch")..];
        let sig = &sig[..sig.find(") -> Response").expect("dispatch signature")];
        assert!(sig.contains("caller: OperatorCaller"), "dispatch must take its caller by value:\n{sig}");
        assert!(!sig.contains("Option<"), "a caller-less dispatch is back:\n{sig}");
        let actor = ["\"mcp", "-local\""].concat();
        for forbidden in [actor.as_str(), "cluster_hmac", "controller_secret", "mint_cluster_token", "NOO_CLUSTER_SECRET"] {
            assert!(!body.contains(forbidden), "mcp_local.rs contains `{forbidden}` — the operator door signs nothing with a shared secret");
        }

        let helper = ["cluster_hmac_auth", "_header("].concat();
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let (mut scanned, mut offenders) = (0usize, Vec::new());
        let mut stack = vec![root];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).unwrap().flatten() {
                let p = entry.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().is_some_and(|e| e == "rs") {
                    scanned += 1;
                    if strip(&std::fs::read_to_string(&p).unwrap()).contains(&helper) {
                        offenders.push(p.display().to_string());
                    }
                }
            }
        }
        assert!(scanned > 50, "scanned only {scanned} files");
        assert!(offenders.is_empty(), "a controller-secret self-call header is minted at: {offenders:?}");
    }
}

#[cfg(test)]
mod bridged_call_limit_tests {
    use super::*;

    /// A bridged `tools/call` at the operator door takes one of its key's
    /// calls (`mcp_bridge.calls_per_key`) before anything runs: with the
    /// key's one call already in flight, the next is answered `bridge_busy`
    /// naming that limit, under its own id. On a real catalogue
    /// (`NOO_TEST_DSN`): the door reads the registered servers to know the
    /// call is bridged.
    #[tokio::test]
    async fn a_bridged_call_past_its_keys_limit_is_refused_busy_at_the_operator_door() {
        let Some(db) = crate::repo::node_model_set_retry::test_pool().await else {
            eprintln!("NOO_TEST_DSN unset: the operator door's per-key bridged call limit not exercised");
            return;
        };
        let server = format!("rhbusyo{}", std::process::id());
        crate::repo::mcp_approvals::register_server_for_test(&db, &server).await;
        let state = crate::state::AppState::for_router_harness(&crate::config::AppConfig::default(), db.clone()).await.expect("state");
        let gate = crate::mcp_inflight::Gate::new(&crate::config::McpBridgeConfig { calls_per_key: 1, ..Default::default() });
        let (door, most) = (256 << 10, 16 << 20);
        let mut first = gate.admit("svc:k2", Some(100), door, most).expect("a small request");
        first.bridged_call().expect("the key's one call");
        let mut ticket = gate.admit("svc:k2", Some(100), door, most).expect("a small request");
        let caller = OperatorCaller { consumer: "svc:k2".into(), user: "alice".into() };
        let mut headers = HeaderMap::new();
        headers.insert(axum::http::header::CONTENT_TYPE, "application/json".parse().unwrap());
        let body = json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": format!("mcp_{server}_t"), "arguments": {}}}).to_string();
        let resp = dispatch(mcp_protocol::Door::Tls, &headers, body.as_bytes(), &state, caller, &mut ticket).await;
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        crate::repo::mcp_approvals::forget_server_for_test(&db, &server).await;
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["id"], json!(9), "{v}");
        assert_eq!(v["error"]["code"], json!(crate::mcp_inflight::ERR_BRIDGE_BUSY), "{v}");
        assert_eq!(v["error"]["data"]["limit"], json!("calls_per_key"), "{v}");
        drop(first);
    }
}
