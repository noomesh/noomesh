// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! The user MCP door — `/mcp/user`, served natively by the gateway.
//!
//! Replaces the Python hub's external endpoint. Three things motivated the
//! move, in order of how much they cost us:
//!
//! 1. **Identity.** The Python door authenticated every call as the shared
//!    cluster-HMAC actor `mcp-server`. The gateway scopes HMAC callers in
//!    their own branch of `require_any_auth`, so a read-scope collaborator
//!    holding an MCP key got operator-tier access to every tool. Here, a key
//!    MUST name a user and the call runs under that user's own JWT.
//! 2. **The shared token.** `NOO_MCP_EXTERNAL_TOKEN` doubled as the door's
//!    on-switch AND a valid credential, so the door could not be enabled
//!    without also minting an unattributed operator key. Gone: enabling is
//!    [`ENABLED_ENV`], authenticating is a named key, and they are separate.
//! 3. **Protocol surface.** The hub broke on 2026-07-29 when the `mcp`
//!    package floated to 2.0 and deleted `Server.list_tools`.
//!
//! **Tools are data, not code.** `gateway-rust/mcp-tools.json` is generated
//! from the Python `ToolDef` registry by `scripts/build-mcp-manifest.py` and
//! embedded at compile time. Across all 129 ToolDefs exactly one overrides
//! `get_body` and one overrides `get_params`, so path templating and
//! body/param construction are fully derivable from metadata — one generic
//! dispatcher covers the whole surface, and adding a tool on the Python side
//! is a manifest regen, not Rust work.
//!
//! Responses are the gateway's JSON, unchanged. The Python door ran 16 of
//! these 24 tools through bespoke prose formatters. Those formatters were dropped
//! (four returned a single field; two truncated lists silently).

use crate::audit::{AuditEvent, AuditKind};
use std::collections::HashMap;
use std::sync::{Arc, LazyLock};

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::mcp_protocol::{self, Envelope};
use crate::state::AppState;

pub(crate) use crate::mcp_protocol::rpc_error;

/// Opt-in switch. Deliberately NOT "is a token configured" — conflating the
/// two is what made the Python door impossible to run without also creating
/// an operator-tier credential.
const ENABLED_ENV: &str = "NOO_MCP_EXTERNAL_ENABLED";
/// Largest JSON-RPC request either door accepts (256 KiB), except a
/// `tools/call` to a bridged server (see `mcp_size`).
pub(crate) const MAX_RPC_BODY: usize = 256 * 1024;

/// Server name reported in `serverInfo`. Unchanged from the Python hub.
const SERVER_NAME: &str = "mesh-external";

// No session state, deliberately. Legacy MCP Streamable HTTP let a server
// assign a session id on initialize; this door never did, so identity is
// re-resolved from the presented credential on EVERY request. That means a
// revoked or narrowed key stops working immediately instead of at session
// end, and there is no session id to hijack or to bind a second caller onto.
// The Python hub had to hold a per-session identity map and re-verify on
// reuse precisely because it kept sessions; not keeping them removes the
// whole class — and is what spec 2026-07-28 now mandates. Protocol-era
// handling (legacy `initialize` vs modern per-request `_meta`) lives in
// `mcp_protocol`; this file is only about WHO is calling.

/// Short-lived: minted per tool call, never leaves the process.
const CALLER_JWT_TTL_SECS: u64 = 300;

// ───────────────────────────── manifest ─────────────────────────────

// Manifest structs + the request-building/dispatch helpers below are
// pub(crate): the LOCAL door (`mcp_local.rs`, MCP_HUB_PORT.md phase 2)
// serves the full-registry manifest through the same machinery — only
// auth and self-call identity differ per door.
#[derive(Debug, Deserialize)]
pub(crate) struct Manifest {
    pub(crate) version: u32,
    pub(crate) tools: Vec<ToolSpec>,
}

#[derive(Debug, Deserialize, Clone)]
pub(crate) struct ToolSpec {
    pub(crate) name: String,
    pub(crate) description: String,
    pub(crate) input_schema: Value,
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) timeout_secs: u64,
    /// python field name → wire key, for tools declaring `Field(alias=…)`.
    #[serde(default)]
    pub(crate) aliases: HashMap<String, String>,
    /// When set, names the single argument whose value IS the request body,
    /// instead of the body being an object of every non-path argument.
    ///
    /// Needed because a route can take the payload directly:
    /// `PUT /api/config/{section}` deep-merges the body INTO the section, so
    /// wrapping it in the argument's own name wrote a key literally called
    /// `updates` and left the real keys untouched. The Python `ToolDef` can
    /// express that with a `get_body` override, but these doors never run
    /// Python — they build the request from this manifest — so the shape has
    /// to travel as data.
    #[serde(default)]
    pub(crate) body_field: String,
    /// Answered in process by the door that serves it, never proxied to
    /// `path`: no gateway route serves it (`ToolDef.native`). A door that
    /// does not answer a native tool refuses it instead of 404ing.
    #[serde(default)]
    pub(crate) native: bool,
}

/// Bumped by the generator when the consumer contract changes. Asserted here
/// so a stale checked-in manifest fails at startup instead of silently
/// serving a shape this code cannot honour.
pub(crate) const EXPECTED_MANIFEST_VERSION: u32 = 2;

static MANIFEST: LazyLock<Manifest> = LazyLock::new(|| {
    let raw = include_str!("../mcp-tools.json");
    let m: Manifest = serde_json::from_str(raw)
        .expect("mcp-tools.json is malformed — regenerate with scripts/build-mcp-manifest.py");
    assert_eq!(
        m.version, EXPECTED_MANIFEST_VERSION,
        "mcp-tools.json version {} != expected {} — regenerate it",
        m.version, EXPECTED_MANIFEST_VERSION
    );
    m
});

pub(crate) fn tool(name: &str) -> Option<&'static ToolSpec> {
    MANIFEST.tools.iter().find(|t| t.name == name)
}

pub fn enabled() -> bool {
    matches!(
        std::env::var(ENABLED_ENV).unwrap_or_default().trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        // `/mcp/user` is the name that says what this door IS: the caller's
        // key resolves to a noomesh ACCOUNT and every tool call runs under
        // that user's own scopes and KB roles. `/mcp/external`, the original
        // path, was an alias from 2026-07-28 until stack-v0.2.40 and is gone:
        // a client still on it gets the router's 404, not a silent door.
        // GET was the legacy standalone SSE stream and DELETE the legacy
        // session teardown; this door has neither (spec 2026-07-28 → 405).
        .route(
            "/mcp/user",
            post(handle).get(door_get).delete(mcp_protocol::method_not_allowed),
        )
}

/// `GET /mcp/user?file=<id>`: the download of a file a bridged server's tool
/// returned to this key's account. A GET without `file` is the standalone
/// stream this door does not have (405), as before. The key is authenticated
/// exactly as for a call, and only the bound account's own files are served.
#[derive(Deserialize)]
struct DoorGet {
    file: Option<String>,
}

async fn door_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::extract::Query(q): axum::extract::Query<DoorGet>,
) -> Response {
    let Some(id) = q.file else { return mcp_protocol::method_not_allowed().await };
    if !enabled() {
        return rpc_http_error(StatusCode::NOT_FOUND, "external MCP door is disabled (set NOO_MCP_EXTERNAL_ENABLED=1)");
    }
    let caller = match authenticate(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    crate::mcp_files::serve(&state, &caller.user, &id).await
}

// ───────────────────────────── identity ─────────────────────────────

/// Who a request is acting for. There is no operator variant on purpose:
/// every call through this door is attributable to a `noo_users` account.
struct Caller {
    consumer: String,
    /// The key's own scopes, read again on this request: a tool may need one
    /// besides `mcp` (`mcp_tool_access`).
    scopes: Vec<String>,
    user: String,
    user_scopes: Vec<String>,
    /// The bound account's CURRENT role, resolved by
    /// `service_keys::resolve` at validation time — the tier this door acts
    /// with is never the one captured when the key was issued (#408).
    user_role: crate::auth::Role,
}

/// The user door's 401 for a request with no key. Says the door has no
/// sign-in and where the key goes (`door_signin`); carries no
/// `WWW-Authenticate`, which would send a client into OAuth discovery.
fn missing_bearer() -> Response {
    rpc_http_error(
        StatusCode::UNAUTHORIZED,
        &format!("missing bearer token. {}", crate::door_signin::NO_SIGN_IN_FULL),
    )
}

/// The user door's refusal of a key it does not know (still a 403).
fn unknown_key() -> Response {
    rpc_http_error(
        StatusCode::FORBIDDEN,
        &format!("unknown or revoked key. {}", crate::door_signin::NO_SIGN_IN_FULL),
    )
}

/// Resolve the bearer to a named, user-bound key.
///
/// An unbound (machine) key is REFUSED rather than falling back to the
/// operator credential. That fallback is precisely the escalation this door
/// exists to remove: it would let anyone holding a machine key act with more
/// authority than any human account on the system. A machine that needs MCP
/// gets its own `noo_users` account and a key bound to it.
async fn authenticate(state: &AppState, headers: &HeaderMap) -> Result<Caller, Response> {
    let redis = state.redis.as_ref();
    let lookup = |bearer: String| async move { crate::service_keys::resolve(&state.db, &bearer).await };
    authenticate_with(headers, lookup, |name, limit| async move {
        // Redis absent or erroring: meter in-process instead of not at all.
        let Some(redis) = redis else {
            return crate::service_keys::local_quota_exceeded(&name, limit);
        };
        match redis.check_consumer_quota(&name, limit).await {
            Ok(crate::cache::RateResult::Limited { retry_after }) => Some(retry_after),
            Ok(_) => None,
            Err(_) => crate::service_keys::local_quota_exceeded(&name, limit),
        }
    })
    .await
}

/// [`authenticate`] with the key lookup and the quota counter handed in. It
/// runs for every request, so the scopes in the [`Caller`] are the key's now.
async fn authenticate_with<L, Found, F, Fut>(headers: &HeaderMap, lookup: L, charge: F) -> Result<Caller, Response>
where
    L: FnOnce(String) -> Found,
    Found: std::future::Future<Output = Result<Option<crate::service_keys::Consumer>, crate::service_keys::KeyStoreUnavailable>>,
    F: FnOnce(String, i64) -> Fut,
    Fut: std::future::Future<Output = Option<i64>>,
{
    let bearer = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(missing_bearer)?;

    // An unreadable key store is a 503 naming it, not "unknown key" (i437).
    let consumer = lookup(bearer.to_string())
        .await
        .map_err(|u| rpc_http_error(StatusCode::SERVICE_UNAVAILABLE, &u.message()))?
        .ok_or_else(unknown_key)?;
    // The door checks its own key (the auth layer lets /mcp/* through), so
    // it tells the request trace who called: without this the door's own
    // call left no trace row, and its overhead could not be measured.
    crate::request_trace::note_principal(&crate::bus_principal::for_consumer(&consumer));

    admit(consumer, charge).await
}

/// Decide whether a resolved key may use the user door. `charge` is the quota
/// counter: it returns `Some(retry_after)` when the consumer is over its cap.
/// Split out so the ORDER of the checks is testable without Redis.
async fn admit<F, Fut>(consumer: crate::service_keys::Consumer, charge: F) -> Result<Caller, Response>
where
    F: FnOnce(String, i64) -> Fut,
    Fut: std::future::Future<Output = Option<i64>>,
{
    if !consumer.has_scope("mcp") {
        return Err(rpc_http_error(
            StatusCode::FORBIDDEN,
            "key lacks the 'mcp' scope",
        ));
    }

    let Some(user) = consumer.user.clone() else {
        tracing::warn!(
            consumer = %consumer.name,
            "mcp_external_unbound_key_refused"
        );
        return Err(rpc_http_error(
            StatusCode::FORBIDDEN,
            "this key is not bound to a user, so there is no identity to run \
             tool calls as. `noo security service-key issue <consumer>` mints an \
             unbound machine key unless an operator adds `--user <account>`, \
             which binds it to that account. The account owner mints a bound \
             key for themselves: `noo auth login` then \
             `noo security service-key self` (or the dashboard's MCP key \
             button, which is the same endpoint)",
        ));
    };

    // Per-consumer quota, charged LAST: only a request that will be served
    // spends the bound account's budget (a wrong-scope or unbound key used to
    // burn it before being refused). This door is a PUBLIC path, so it returns from
    // `require_any_auth` before the service-key branch where the quota is
    // normally applied — meaning a `--quota` on an MCP key was silently
    // unenforced, and only the coarse per-IP limiter applied (which is
    // skipped for a loopback peer). the design.
    // Every consumer is metered: a key with no cap of its own gets the door
    // default (`service_keys::door_rpm`), not an unbounded budget.
    let limit = crate::service_keys::door_rpm(&consumer);
    if let Some(retry_after) = charge(consumer.name.clone(), limit).await {
        return Err(crate::auth::consumer_quota_exceeded(&consumer.name, retry_after));
    }

    // A bound user always resolves with a role (`service_keys::resolve`
    // fails closed to User); `None` here would mean the invariant broke, so
    // take the strict floor rather than guessing.
    let user_role = consumer.user_role.unwrap_or(crate::auth::Role::User);

    Ok(Caller {
        consumer: consumer.name,
        scopes: consumer.scopes,
        user,
        user_scopes: consumer.user_scopes,
        user_role,
    })
}

/// Loopback base for the door's self-call, when NOO_SELF_URL is unset.
///
/// The scheme has to FOLLOW the listener. A hardcoded `http://` shipped in
/// #420 and broke every tool call on any TLS deployment — the door
/// authenticated the caller correctly and then could not reach the API it
/// proxies to:
///
///   gateway unreachable: error sending request for url
///     (http://127.0.0.1:8080/api/v1/rag/query)
///
/// which reads like the gateway is down rather than like a scheme mismatch.
/// The scheme is https, always: the gateway has exactly one listener, the
/// TLS acceptor (main.rs; `tls::require_server_material`), so `NOO_TLS_CERT`
/// no longer decides anything here — it is required to be set for this
/// process to be running at all.
///
/// Loopback regardless of NOO_BIND_ADDR: the process listens on 0.0.0.0
/// inside the container, so 127.0.0.1 always reaches it, and a self-call has
/// no business leaving the host even when the public bind is a tailnet IP.
pub(crate) fn self_url_default() -> String {
    let port = std::env::var("NOO_PORT").unwrap_or_else(|_| "8080".into());
    format!("https://127.0.0.1:{port}")
}

/// Mint a short-lived JWT for the caller.
///
/// `iss`/`aud` are REQUIRED spec claims in `auth::verify_token`; a token
/// without them is rejected outright, so omitting them would 401 every call.
///
/// Dual-emit: the token carries the user's CURRENT role plus
/// the legacy scopes derived from it — never the stored scopes verbatim, so
/// the tier scopes cannot outlive a demotion. Non-tier scopes (`ingest`) ride
/// along from the live-joined `user_scopes` because they are capabilities the
/// role neither grants nor revokes.
pub(crate) fn mint_caller_jwt(
    user: &str,
    role: crate::auth::Role,
    user_scopes: &[String],
    consumer: &str,
    // The session's label when the client presented a live
    // `Mcp-Session-Id`. `None` = the per-key label.
    session_label: Option<&str>,
) -> Option<String> {
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};

    // Through secret_env, not std::env: compose delivers NOO_JWT_SECRET as a
    // FILE (NOO_JWT_SECRET_FILE), and a raw env read here minted nothing —
    // every /mcp/user call would have lost its session token.
    let secret = crate::config::secret_env::secret_opt("NOO_JWT_SECRET")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs();
    let claims = caller_claims(user, role, user_scopes, consumer, session_label, now);
    encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
    .ok()
}

/// The claims [`mint_caller_jwt`] signs, at `now`: the door's caller token,
/// exactly. Split out so a route's own tests can hold a real door token's
/// claims without a signing secret (conversation import's who-may-publish
/// rule is tested against these, not a hand-built requester).
pub(crate) fn caller_claims(
    user: &str,
    role: crate::auth::Role,
    user_scopes: &[String],
    consumer: &str,
    session_label: Option<&str>,
    now: u64,
) -> Value {
    let mut scopes: Vec<String> =
        role.legacy_scopes().iter().map(|s| s.to_string()).collect();
    for s in user_scopes {
        if !matches!(s.as_str(), "read" | "write" | "admin") && !scopes.contains(s) {
            scopes.push(s.clone());
        }
    }
    // the design, option A: the door mints a CONNECTION, not the
    // bare account. `sub` is `<user>/<label from the key name>`, so two
    // clients holding two keys are two identities — two inboxes, two
    // presence records, replies that land in the window that asked —
    // while history, memory, usage and KB roles still resolve to `user`
    // through `auth::account_of`. One key per client is the whole
    // configuration; server-assigned MCP sessions would make it automatic
    // and are a followup.
    //
    // `act` is what makes this a delegated token: the auth layer re-checks
    // the account on every request (the kill switch reaches MCP sessions),
    // and the self-service key routes refuse it (a five-minute door token
    // may not mint itself a standing key — previously it could).
    //
    // A consumer name that cannot yield a label falls back to the bare
    // account, loudly, rather than refusing the door: the pre-A behaviour
    // is degraded, not broken.
    let sub = match session_label.map(str::to_string).or_else(|| crate::auth::connection_label(consumer)) {
        Some(label) => format!("{user}{}{label}", crate::auth::CONNECTION_SEP),
        None => {
            tracing::warn!(consumer, user, "mcp door: consumer name yields no connection label; minting the bare account");
            user.to_string()
        }
    };
    json!({
        "sub": sub,
        "act": { "sub": format!("key:{consumer}"), "iss_user": user },
        "role": role.as_str(),
        "scopes": scopes,
        "iss": crate::auth::JWT_ISSUER,
        "aud": crate::auth::JWT_AUDIENCE,
        "iat": now,
        "exp": now + CALLER_JWT_TTL_SECS,
        // Stamp the door into the credential. The
        // messaging surface used to take `harness` from the request body
        // and print it as fact, so any sender could label itself
        // `claude-code`. Minted here it is signed with NOO_JWT_SECRET and
        // names the key that actually authenticated, which is the only
        // thing about the calling software the gateway can prove.
        "harness": format!("mcp-external:{consumer}"),
    })
}

// ─────────────────────────── request building ───────────────────────────

/// Wire key for a field, honouring `Field(alias=…)` from the Python side.
pub(crate) fn wire_key<'a>(spec: &'a ToolSpec, field: &'a str) -> &'a str {
    spec.aliases.get(field).map(String::as_str).unwrap_or(field)
}

/// A digest of the doors' tool catalogue (both manifests), for `/health`
/// (authenticated). MCP clients keep the tool list they fetched at connect
/// and are told to re-list only on their next request
/// ([`crate::mcp_session::with_list_changed`], i277f),
/// so `noo upgrade` compares this before and after a roll and tells the
/// operator to reconnect clients when it moved. The native task tools
/// (`mcp_user_tasks`) are code, not manifest, and are not in it.
pub(crate) fn catalogue_digest() -> &'static str {
    static D: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    D.get_or_init(|| {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(include_str!("../mcp-tools.json").as_bytes());
        h.update([0u8]);
        h.update(include_str!("../mcp-tools-local.json").as_bytes());
        hex::encode(h.finalize())[..16].to_string()
    })
}

/// Refuse an argument the tool's schema does not declare.
///
/// The request is built from the arguments the client sent, so an unknown
/// one used to be silently dropped: `noo_agent_thread(thread_id=…)` (the
/// parameter is `thread`) ran with NO thread filter and returned every
/// message. A dropped filter widens a read, so it is an error naming what
/// the tool does accept. A schema with no declared properties (the
/// no-argument tools) or with `additionalProperties: true` is not checked;
/// an alias wire key is accepted as well as the field name.
pub(crate) fn unknown_args(spec: &ToolSpec, args: &Map<String, Value>) -> Option<String> {
    let aliases: Vec<&str> = spec.aliases.values().map(String::as_str).collect();
    unknown_keys(&spec.name, &spec.input_schema, &aliases, args)
}

/// The shared check behind [`unknown_args`] and the native task tools: the
/// arguments the schema does not declare, as one refusal naming them and the
/// accepted keys. A no-argument tool (no declared properties) accepts
/// NOTHING, so a stray filter on it is refused rather than dropped; only an
/// explicit `additionalProperties: true` opts out. `extra_ok` are wire keys
/// accepted although undeclared (aliases).
pub(crate) fn unknown_keys(
    tool: &str,
    schema: &Value,
    extra_ok: &[&str],
    args: &Map<String, Value>,
) -> Option<String> {
    if schema.get("additionalProperties") == Some(&Value::Bool(true)) {
        return None;
    }
    let empty = Map::new();
    let props = schema.get("properties").and_then(Value::as_object).unwrap_or(&empty);
    let bad: Vec<&str> = args
        .keys()
        .map(String::as_str)
        .filter(|k| !props.contains_key(*k) && !extra_ok.contains(k))
        .collect();
    if bad.is_empty() {
        return None;
    }
    let mut expected: Vec<&str> = props.keys().map(String::as_str).collect();
    expected.sort_unstable();
    Some(format!(
        "unknown argument{} {} for {}; {}",
        if bad.len() > 1 { "s" } else { "" },
        bad.iter().map(|b| format!("'{b}'")).collect::<Vec<_>>().join(", "),
        tool,
        if expected.is_empty() {
            "this tool takes no arguments".to_string()
        } else {
            format!("expected one of: {}", expected.join(", "))
        }
    ))
}

/// Substitute `{placeholder}` segments in the path from the arguments, and
/// return the keys consumed so they are not ALSO sent as body/query params.
pub(crate) fn build_path(
    spec: &ToolSpec,
    args: &Map<String, Value>,
) -> Result<(String, Vec<String>), String> {
    let mut path = spec.path.clone();
    let mut consumed = Vec::new();
    for (field, value) in args {
        let key = wire_key(spec, field);
        let placeholder = format!("{{{key}}}");
        if path.contains(&placeholder) {
            let rendered = match value {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            // A path segment is ONE segment. Without this, a templated
            // argument like `../../../api/config` walks out of the curated
            // manifest into routes it deliberately excludes — reqwest
            // normalises the `..` before the gateway ever sees it
            //
            if rendered.contains('/') || rendered.contains('\\') || rendered.contains("..") {
                return Err(format!(
                    "'{field}' must be a single path segment (no '/', '\\' or '..')"
                ));
            }
            path = path.replace(&placeholder, &percent_encode_segment(&rendered));
            consumed.push(field.clone());
        }
    }
    // A placeholder no argument filled would go out literally
    // (`/api/config/{section}`) and fail with the braces in the message.
    // Refuse it here, naming the argument the caller left out.
    if let Some(open) = path.find('{') {
        if let Some(len) = path[open..].find('}') {
            return Err(format!(
                "missing required argument '{}' for {}",
                &path[open + 1..open + len],
                spec.name
            ));
        }
    }
    Ok((path, consumed))
}

/// Percent-encode everything outside the unreserved set, so a substituted
/// value cannot introduce a query string, a fragment or a new segment.
pub(crate) fn percent_encode_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Arguments minus the path-substituted ones.
///
/// Python skipped "fields with default values that weren't explicitly set".
/// Here that distinction is free and exact: an argument the client did not
/// send simply is not a key in this map, so absence already means unset. No
/// default tracking needed.
pub(crate) fn remaining_args(spec: &ToolSpec, args: &Map<String, Value>, consumed: &[String]) -> Map<String, Value> {
    let mut out = Map::new();
    for (field, value) in args {
        if consumed.contains(field) || value.is_null() {
            continue;
        }
        out.insert(wire_key(spec, field).to_string(), value.clone());
    }
    out
}

/// The body for a tool that declares `body_field`: that argument's object,
/// sent as the request body itself rather than nested under its own name.
///
/// `None` means the tool does not declare one, so the caller keeps the normal
/// every-argument body. An argument that is present but not an object is an
/// error rather than a silent fallback — falling back would send the wrapped
/// shape, which is the exact bug this exists to stop, and it would do it
/// invisibly.
pub(crate) fn body_payload(
    spec: &ToolSpec,
    args: &Map<String, Value>,
) -> Option<Result<Map<String, Value>, String>> {
    if spec.body_field.is_empty() {
        return None;
    }
    match args.get(&spec.body_field) {
        None | Some(Value::Null) => Some(Ok(Map::new())),
        Some(Value::Object(o)) => Some(Ok(o.clone())),
        Some(other) => Some(Err(format!(
            "{}: `{}` must be an object, got {}",
            spec.name,
            spec.body_field,
            match other {
                Value::Array(_) => "an array",
                Value::String(_) => "a string",
                Value::Number(_) => "a number",
                Value::Bool(_) => "a boolean",
                _ => "another type",
            }
        ))),
    }
}

/// The self-call token of a user-door caller. The door is named by
/// `person_gate::user_door_consumer`; the connection label still comes from
/// the key's own stored name. When `tool` needs a scope of its own and the key
/// holds it, the token says so: the route asks for it again.
fn user_door_jwt(caller: &Caller, session: Option<&str>, tool: &str) -> Option<String> {
    let label = session.map(str::to_string).or_else(|| crate::auth::connection_label(&caller.consumer));
    let consumer = crate::person_gate::user_door_consumer(&caller.consumer);
    let scopes = crate::mcp_tool_access::token_scopes(&caller.scopes, &caller.user_scopes, tool);
    mint_caller_jwt(&caller.user, caller.user_role, &scopes, &consumer, label.as_deref())
}

/// Execute one tool: manifest → HTTP request against this gateway, carrying
/// the caller's own JWT.
async fn call_tool(
    caller: &Caller,
    session: Option<&str>,
    name: &str,
    args: &Map<String, Value>,
) -> Result<(Value, Option<crate::door_limits::Truncation>), String> {
    let spec = tool(name).ok_or_else(|| format!("unknown tool: {name}"))?;

    let token = user_door_jwt(caller, session, name).ok_or_else(|| {
        // Fail closed. Falling back to the cluster credential here would run
        // a named user's call with operator rights at exactly the moment the
        // safer path is unavailable.
        tracing::error!(user = %caller.user, "mcp_external_jwt_mint_failed");
        "cannot mint caller credential (NOO_JWT_SECRET unset?)".to_string()
    })?;

    crate::door_limits::execute_bounded(spec, args, ("Authorization".into(), format!("Bearer {token}"))).await
}

/// The error for a failed self-call. Always names the method and the path
/// (never the query string or a header value). A 404 with an empty body is
/// no route at all: the tool names a path the gateway does not serve, a
/// wiring defect, not "not found"; a 404 with a body is the route's answer.
pub(crate) fn self_call_error(status: u16, method: &str, path: &str, body: &str) -> String {
    if status == 404 && body.trim().is_empty() {
        return format!(
            "no route {method} {path} on this gateway: the tool names a path the gateway does not serve (a wiring defect)"
        );
    }
    format!("gateway returned {status} for {method} {path}: {}", truncate(body, 500))
}

/// `noo_tool_search` over a door's OWN `tools/list` array (`{name,
/// description}` objects): what this door serves this caller, and nothing
/// else. Pure, so each door passes the list it lists. Case-insensitive word
/// match; a word in the name scores above one in the description; ties by
/// name. Formatted like `PaiToolSearch.format_response`.
pub(crate) fn search_tools(list: &Value, query: &str, max_results: usize) -> String {
    let words: Vec<String> = query.split_whitespace().map(str::to_lowercase).collect();
    let mut hits: Vec<(usize, &str, &str)> = list
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|t| {
            let name = t.get("name")?.as_str()?;
            let desc = t.get("description").and_then(Value::as_str).unwrap_or("");
            let (n, d) = (name.to_lowercase(), desc.to_lowercase());
            let score: usize = words.iter().map(|w| if n.contains(w.as_str()) { 2 } else { 0 } + usize::from(d.contains(w.as_str()))).sum();
            (score > 0).then_some((score, name, desc))
        })
        .collect();
    hits.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(b.1)));
    hits.truncate(max_results.max(1));
    if hits.is_empty() {
        return "No tools matched the query.".into();
    }
    let mut out = format!("Matching tools ({}):\n", hits.len());
    for (_, name, desc) in hits {
        out.push_str(&format!("\n  {name}"));
        let d = desc.lines().next().unwrap_or("").trim();
        if !d.is_empty() {
            let d = if d.chars().count() > 120 { format!("{}...", d.chars().take(117).collect::<String>()) } else { d.to_string() };
            out.push_str(&format!("\n    {d}"));
        }
    }
    out
}

/// The arguments with the declared defaults of the properties that mark
/// themselves `x-send-default` filled in where the caller sent none. `None`
/// when nothing was added. For a property whose route default differs from
/// the tool's (`noo_agent_inbox` is compact here, whole envelopes over HTTP,
/// where existing clients read them): the tool's schema states its default
/// and the door sends it. Only marked properties: the other defaults in the
/// schemas are documentation of what the route does anyway.
pub(crate) fn with_sent_defaults(spec: &ToolSpec, args: &Map<String, Value>) -> Option<Map<String, Value>> {
    let props = spec.input_schema.get("properties")?.as_object()?;
    let mut out: Option<Map<String, Value>> = None;
    for (key, prop) in props {
        if prop.get("x-send-default") != Some(&Value::Bool(true)) || args.get(key).is_some_and(|v| !v.is_null()) {
            continue;
        }
        let Some(default) = prop.get("default").filter(|d| !d.is_null()) else { continue };
        out.get_or_insert_with(|| args.clone()).insert(key.clone(), default.clone());
    }
    out
}

/// Manifest → HTTP request against this gateway, with the given auth header.
///
/// Shared by both doors: the external door passes the caller's own JWT
/// (minted above), the local door (`mcp_local.rs`) passes the cluster-HMAC
/// bearer — WHO calls is each door's decision, HOW the call is made is not.
pub(crate) async fn execute_spec(
    spec: &ToolSpec,
    args: &Map<String, Value>,
    auth_header: (String, String),
) -> Result<Value, String> {
    if let Some(e) = unknown_args(spec, args) {
        return Err(e);
    }
    let with_defaults = with_sent_defaults(spec, args);
    let args = with_defaults.as_ref().unwrap_or(args);
    if spec.native {
        return Err(format!(
            "{} is answered by the door itself, never proxied to {} {}, and this door does not answer it",
            spec.name, spec.method, spec.path
        ));
    }
    let (path, consumed) = build_path(spec, args)?;
    let rest = remaining_args(spec, args, &consumed);
    let rest = match body_payload(spec, args) {
        Some(Ok(payload)) => payload,
        Some(Err(e)) => return Err(e),
        None => rest,
    };

    // `.filter(non-empty)`: compose sets `NOO_SELF_URL=${NOO_SELF_URL:-}`,
    // which reaches the process as an EMPTY string, and env::var returns
    // Ok("") for that — so unwrap_or_else alone would build "/api/...".
    let base = std::env::var("NOO_SELF_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(self_url_default);
    let url = format!("{}{}", base.trim_end_matches('/'), path);

    // VERIFY the self-call, do not bypass it. The first cut disabled
    // validation for loopback on the reasoning that the connection never
    // leaves the host — true, but unnecessary here: the gateway's cert is
    // cluster-CA signed, the CA is already mounted at NOO_TLS_CA, and the
    // cert's SANs already include `IP Address:127.0.0.1`. Nothing had to be
    // shipped; it was all present.
    //
    // It matters because `danger_accept_invalid_certs` is not scoped to the
    // handshake it was reasoned about — it disables validation for every
    // request this client makes, and the base URL is operator-settable via
    // NOO_SELF_URL. A misconfiguration pointing off-host would then be
    // silently unauthenticated rather than a loud TLS error.
    // The gateway's ONE shared self-call client (`tls::loopback_client`,
    // the cluster CA its only root): a new client per tool call meant a new TCP
    // + TLS handshake to 127.0.0.1 and a CA file read on every call (speed
    // review 2026-11-11). Its 30 s default is overridden per request below
    // by the tool's own timeout.
    let client = crate::tls::loopback_client();

    let req = match spec.method.as_str() {
        "GET" => client.get(&url).query(&rest),
        "DELETE" => client.delete(&url).query(&rest),
        "PUT" => client.put(&url).json(&rest),
        _ => client.post(&url).json(&rest),
    }
    .timeout(std::time::Duration::from_secs(spec.timeout_secs))
    .header(&auth_header.0, &auth_header.1);
    // The inner route's trace continues the door call's: one trace, so the
    // door's own cost is the outer row minus the inner one.
    let req = match crate::request_trace::current_traceparent() {
        Some(tp) => req.header("traceparent", tp),
        None => req,
    };

    let started = std::time::Instant::now();
    let resp = req.send().await.map_err(|e| {
        let msg = describe_send_error(&e, &base, spec.timeout_secs);
        tracing::warn!(
            tool = %spec.name,
            elapsed_ms = started.elapsed().as_millis() as u64,
            timeout_secs = spec.timeout_secs,
            timed_out = e.is_timeout(),
            connect = e.is_connect(),
            "mcp_self_call_failed: {msg}"
        );
        msg
    })?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        // Surface the status verbatim. A 403 here is meaningful and must not
        // be smoothed over: it means the user's scopes genuinely do not allow
        // this tool, which is the door working as intended.
        return Err(self_call_error(status.as_u16(), &spec.method, &path, &body));
    }
    // A body cut off mid-transfer is an error, never an empty result (i460).
    let body = crate::upstream_body::text_2xx(resp, "the gateway").await?;

    Ok(serde_json::from_str::<Value>(&body).unwrap_or(Value::String(body)))
}

/// Say what happened to a failed self-call. reqwest's Display for a send
/// error is just "error sending request for url (..)" for a timeout, a refused
/// connection and a TLS failure alike: the cause is in the `source()` chain.
/// A timeout in particular must not read as "unreachable": the route may well
/// still be running (or have finished) behind it.
pub(crate) fn describe_send_error(e: &reqwest::Error, base: &str, timeout_secs: u64) -> String {
    if e.is_timeout() {
        return format!(
            "the gateway did not answer within {timeout_secs}s (the tool may still be running; check its result)"
        );
    }
    let mut chain = String::new();
    let mut src = std::error::Error::source(e);
    while let Some(inner) = src {
        chain.push_str(": ");
        chain.push_str(&inner.to_string());
        src = inner.source();
    }
    if e.is_connect() {
        return format!("cannot reach the gateway at {base}: {e}{chain}");
    }
    format!("gateway request failed: {e}{chain}")
}

pub(crate) fn truncate(s: &str, n: usize) -> String {
    if s.len() <= n {
        return s.to_string();
    }
    // Slice on a CHARACTER boundary: `&s[..n]` panics when byte n lands
    // mid-UTF-8, and this runs on gateway error bodies we do not control
    //
    let cut = s.char_indices().map(|(i, _)| i).take_while(|i| *i <= n).last().unwrap_or(0);
    format!("{}…", &s[..cut])
}

// ───────────────────────────── JSON-RPC ─────────────────────────────

/// The tool array for `tools/list`. Manifest order, which the generator
/// sorts by name — deterministic across requests, as the spec asks, so
/// clients can cache and prompt caches hit.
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

/// Transport-level failure (auth, disabled door) — an HTTP status, not a
/// JSON-RPC error object, since there may be no valid request to answer.
pub(crate) fn rpc_http_error(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({"error": message}))).into_response()
}

#[derive(Debug, Deserialize)]
pub(crate) struct RpcRequest {
    #[serde(default)]
    pub(crate) id: Value,
    pub(crate) method: String,
    #[serde(default)]
    pub(crate) params: Value,
}

/// POST /mcp/user — the USER MCP door (JSON-RPC over HTTP).
///
/// Speaks MCP — legacy (`initialize` / `ping`) and 2026-07-28 (per-request
/// `_meta`, `server/discover`) alike — for third-party agents. Gated twice: NOO_MCP_EXTERNAL_ENABLED must be on (a posture
/// gate), and the caller needs an `mcp`-scoped service key. The tool set
/// is the curated `external`-tagged manifest (mcp-tools.json) — a subset
/// of the operator door, with admin and self-modify tools excluded
/// by construction. Per-consumer rate limits apply.
/// `/mcp/user`. Every answer passes through
/// [`crate::mcp_session::with_list_changed`]: a session opened under
/// another tool catalogue is told to re-list (i277f).
async fn handle(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: axum::body::Body,
) -> Response {
    // The ticket holds what the request reserved for bridged calls until
    // its answer is built.
    let resp = match admit_and_read(&state, &headers, body).await {
        Ok((caller, bytes, mut ticket)) => handle_rpc(&state, &headers, caller, &bytes, &mut ticket).await,
        Err(refused) => refused,
    };
    crate::mcp_session::with_list_changed(&headers, resp).await
}

/// The key is checked BEFORE the body is read: a caller without one has
/// nothing reserved or buffered for it. Then the request is admitted to the
/// bridged-call capacity under its key (`mcp_inflight`), and the body is read
/// under `mcp_size`'s rule: 256 KiB, except a `tools/call` to a bridged
/// server, up to `mcp_bridge.max_call_mib`.
async fn admit_and_read(
    state: &Arc<AppState>,
    headers: &HeaderMap,
    body: axum::body::Body,
) -> Result<(Caller, Vec<u8>, crate::mcp_inflight::Ticket), Response> {
    if !enabled() {
        return Err(rpc_http_error(
            StatusCode::NOT_FOUND,
            "external MCP door is disabled (set NOO_MCP_EXTERNAL_ENABLED=1)",
        ));
    }
    crate::mcp_size::keyed_read(state, headers, body, authenticate(state, headers), |c: &Caller| c.consumer.clone()).await
}

async fn handle_rpc(
    state: &Arc<AppState>,
    headers: &HeaderMap,
    caller: Caller,
    body: &[u8],
    ticket: &mut crate::mcp_inflight::Ticket,
) -> Response {
    let env: Envelope = match mcp_protocol::parse(mcp_protocol::Door::Tls, headers, body) {
        Ok(e) => e,
        Err(resp) => return resp,
    };
    let req = &env.req;

    // a live session names this window. Resolved before
    // dispatch so an unknown id is a 404 on every method, which is what
    // tells a compliant client to re-initialize.
    let session = match crate::mcp_session::from_headers(&state.db, headers, &caller.consumer).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    // A session whose bridged tools moved is told on this answer
    // (`mcp_session::note_bridged`); `tools/list` records what it lists.
    if req.method != "tools/list" {
        crate::mcp_session::note_bridged(state, headers, Some(&caller.user)).await;
    }

    match req.method.as_str() {
        "initialize" => {
            // The client's own name for itself, display-only.
            let client_name = req.params.pointer("/clientInfo/name").and_then(Value::as_str);
            match crate::mcp_session::open(&state.db, &caller.user, &caller.consumer, client_name).await {
                Some((id, _)) => crate::mcp_session::attach(env.initialize(SERVER_NAME, &instructions()), &id),
                None => env.initialize(SERVER_NAME, &instructions()),
            }
        }

        // Notifications carry no id and expect no response body.
        m if m.starts_with("notifications/") => StatusCode::ACCEPTED.into_response(),

        "ping" => env.ping(),

        "server/discover" => env.discover(SERVER_NAME, &instructions()),

        "tools/list" => {
            let bridged: Vec<Value> = crate::mcp_bridge::catalog_for(state, Some(&caller.user))
                .await
                .iter()
                .map(crate::mcp_bridge::ExternalTool::mcp_tool)
                .collect();
            crate::mcp_session::bridged_listed(headers, &bridged);
            let mut tools = tools_list();
            if let Some(arr) = tools.as_array_mut() {
                // The task tools (i83 E1d): in process, owner-scoped to
                // this caller — see `mcp_user_tasks`.
                arr.extend(crate::mcp_user_tasks::tool_list());
                arr.extend(bridged);
            }
            env.tools_list(crate::mcp_tool_access::visible(&caller.scopes, tools), SERVER_NAME)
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

            // The mailbox this call speaks for, when it names one.
            let mut seat = session.clone();

            // Every tool result leaves this block by `break`, so each one
            // passes the one mail-notice step below it.
            let result: Value = 'call: {
            // A tool that needs a scope of its own, judged by the scopes the
            // key has on this request.
            if let Some(scope) = crate::mcp_tool_access::lacks(&caller.scopes, name) {
                break 'call refuse_tool(state, &caller, name, scope, &env).await;
            }

            // External MCP tool: the bridge checks the
            // caller's audience and runs it on the hosting node.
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
                    let argv = Value::Object(args.clone());
                    break 'call match crate::mcp_bridge::call(state, Some(&caller.user), &server, &tool_name, &argv, &crate::mcp_bridge::Origin { door: crate::caller_assertion::Door::User, consumer: Some(&caller.consumer) }).await {
                        Ok(reply) => crate::mcp_bridge::door_result(&reply),
                        Err(e) => json!({ "content": [{"type": "text", "text": e}], "isError": true }),
                    };
                }
            }
            let task_tool = crate::mcp_user_tasks::is_tool(name);
            if !task_tool && tool(name).is_none() {
                return rpc_error(req.id.clone(), -32602, &format!("unknown tool: {name}"));
            }

            // The agent mailbox (0.6.24): `as` names this call's mailbox;
            // `noo_agent_name` registers one. No connection state.
            let (args, mailbox, note) = match crate::agent_mailbox::door_step(
                &state.db, &caller.user, &caller.consumer, headers, session.as_deref(), name, args,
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

            tracing::info!(
                consumer = %caller.consumer, user = %caller.user, tool = %name, era = env.era.as_str(),
                "mcp_external_tool_call"
            );
            // A durable record of who ran what through this door: the
            // tracing line lives as long as the log buffer, and "which key
            // called which tool" is exactly what an operator needs after
            // handing a key to someone.
            crate::audit::record(
                &state.db,
                AuditEvent::new(AuditKind::McpToolCall, &crate::audit::key_actor(&caller.consumer, &caller.user), name)
                    .details(json!({ "door": "user", "consumer": caller.consumer, "user": caller.user, "tool": name, "era": env.era.as_str(), "mailbox": mailbox })),
            )
            .await;

            let outcome = if task_tool {
                crate::mcp_user_tasks::call(state, &caller.user, name, args).await.map(|v| (v, None))
            } else {
                call_tool(&caller, mailbox.as_deref(), name, args).await
            };
            let outcome = outcome.map(|(v, cut)| (crate::agent_mailbox::with_note(v, note), cut));
            match outcome {
                // Content is the raw gateway JSON, serialised, with no prose
                // formatting layered on top. A list tool that cut its rows
                // says so in `_meta` and in a second text block.
                Ok((v, cut)) => crate::door_limits::content(&v, cut.as_ref()),
                Err(e) => json!({
                    "content": [{"type": "text", "text": e}],
                    "isError": true,
                }),
            }
            };
            let call = crate::mail_notice::Call {
                account: &caller.user,
                consumer: &caller.consumer,
                mailbox: seat.as_deref(),
                tool: name,
            };
            let result = crate::mail_notice::attach(&state.db, &call, result).await;
            env.tool_result(started, result, SERVER_NAME)
        }

        _ => env.method_not_found(),
    }
}

/// Record and answer a call to a tool this key lacks the scope for. The
/// arguments are not read.
async fn refuse_tool(state: &AppState, caller: &Caller, name: &str, scope: &str, env: &Envelope) -> Value {
    tracing::info!(consumer = %caller.consumer, user = %caller.user, tool = %name, scope, "mcp_external_tool_refused");
    state.metrics.decisions.lacked(scope);
    crate::audit::record(&state.db, refused_event(caller, name, scope, env.era.as_str())).await;
    json!({ "content": [{"type": "text", "text": crate::mcp_tool_access::refusal(scope)}], "isError": true })
}

/// The audit row of a refused call: a call's row, with outcome `denied` and
/// the scope that is missing.
fn refused_event(caller: &Caller, name: &str, scope: &str, era: &str) -> AuditEvent {
    let actor = crate::audit::key_actor(&caller.consumer, &caller.user);
    AuditEvent::new(AuditKind::McpToolCall, &actor, name)
        .outcome("denied")
        .details(json!({ "door": "user", "consumer": caller.consumer, "user": caller.user, "tool": name, "era": era, "lacks": scope }))
}

/// What this door tells every client (`server/discover`, legacy
/// `initialize`): what it is, then how agent mail works, which a client
/// with no hook can learn nowhere else.
fn instructions() -> String {
    format!(
        "{} {} {}",
        "noomesh user door: tools run as the account this key is bound to.",
        "No door tool places models or runs verify: the operator does, with the noo CLI on the controller (`noo cluster place <node> <backend> <model>`, then `noo --json cluster verify --wait`, exit 0 = healthy). Adding a machine is the operator's too: this door cannot mint the bootstrap token its enroll command needs.",
        crate::agent_mailbox::MAILBOX_INSTRUCTIONS
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_user_doors_no_key_401_says_there_is_no_sign_in_and_adds_no_www_authenticate() {
        let resp = missing_bearer();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert!(resp.headers().get("www-authenticate").is_none());
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        let msg = v["error"].as_str().unwrap();
        assert!(msg.starts_with("missing bearer token"), "{msg}");
        assert!(msg.contains(crate::door_signin::NO_SIGN_IN_FULL), "{msg}");
    }

    #[tokio::test]
    async fn the_user_doors_unknown_key_refusal_stays_a_403_and_says_there_is_no_sign_in() {
        let resp = unknown_key();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(resp.headers().get("www-authenticate").is_none());
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        let msg = v["error"].as_str().unwrap();
        assert!(msg.starts_with("unknown or revoked key"), "{msg}");
        assert!(msg.contains(crate::door_signin::NO_SIGN_IN_FULL), "{msg}");
    }

    #[test]
    fn the_user_door_authenticate_uses_those_two_refusals() {
        let own = crate::test_src::own_code(include_str!("mcp_external.rs"));
        assert!(crate::test_src::fn_body(&own, "async fn authenticate(").contains("authenticate_with(headers, lookup, "));
        let body = crate::test_src::fn_body(&own, "async fn authenticate_with<");
        assert!(body.contains("ok_or_else(missing_bearer)") && body.contains("ok_or_else(unknown_key)"));
    }

    /// A local server that answers 200 and records the peer address of each
    /// request: the same peer port twice means the same TCP connection.
    async fn peer_recording_server() -> (String, std::sync::Arc<std::sync::Mutex<Vec<std::net::SocketAddr>>>) {
        use axum::{extract::ConnectInfo, routing::get, Router};
        let seen: std::sync::Arc<std::sync::Mutex<Vec<std::net::SocketAddr>>> = Default::default();
        let rec = seen.clone();
        // `/health`, a documented gateway path: scripts/check-openapi-drift.py
        // reads every `.route("…")` under gateway-rust/src, test modules
        // included, and an invented path failed the openapi-drift check.
        let app = Router::new().route("/health", get(move |ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>| {
            let rec = rec.clone();
            async move { rec.lock().unwrap().push(peer); "ok" }
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app.into_make_service_with_connect_info::<std::net::SocketAddr>()).await.unwrap()
        });
        (format!("http://{addr}"), seen)
    }

    /// Speed review 2026-11-11: every MCP tool call built a new client, so a
    /// new TCP + TLS handshake to the gateway (lab, N=200 over loopback
    /// HTTPS: 87.5 ms/call fresh vs 0.84 ms/call shared). One client reused
    /// keeps one connection; two fresh clients (the old way) do not, which
    /// is what makes this test able to fail. NOT `tls::loopback_client()`
    /// itself: it is a process-wide OnceLock, and
    /// `the_loopback_client_verifies_against_the_cluster_ca` must be the
    /// first to build it (with its CA set); touching it here broke that test.
    #[tokio::test]
    async fn self_calls_reuse_one_connection() {
        let (base, seen) = peer_recording_server().await;
        let shared = crate::tls::client_builder().build().unwrap();
        for _ in 0..2 {
            shared.get(format!("{base}/health")).send().await.unwrap().text().await.unwrap();
        }
        for _ in 0..2 {
            crate::tls::client_builder().build().unwrap().get(format!("{base}/health")).send().await.unwrap().text().await.unwrap();
        }
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 4);
        assert_eq!(seen[0], seen[1], "the shared client reused its connection: {seen:?}");
        assert_ne!(seen[2], seen[3], "fresh clients open fresh connections (the test can tell): {seen:?}");
    }

    /// The door uses the shared client, keeps the tool's own timeout per
    /// request, and builds no client of its own.
    #[test]
    fn the_door_uses_the_shared_client_with_the_tools_timeout() {
        let code = crate::test_src::own_code(include_str!("mcp_external.rs"));
        let exec = crate::test_src::fn_body(&code, "async fn execute_spec(");
        assert!(exec.contains("let client = crate::tls::loopback_client();"), "{exec}");
        assert!(exec.contains(".timeout(std::time::Duration::from_secs(spec.timeout_secs))"), "{exec}");
        assert!(!exec.contains("client_builder()") && !exec.contains("std::fs::read("), "no per-call client or CA read: {exec}");
        // No test in this module touches the process-wide client (see above).
        let tests = &include_str!("mcp_external.rs")[include_str!("mcp_external.rs").find("mod tests {").unwrap()..];
        assert_eq!(tests.matches(concat!("loopback", "_client().")).count(), 0, "a test used the shared OnceLock client");
    }

    async fn failed_send(url: &str, timeout_ms: u64) -> reqwest::Error {
        reqwest::Client::builder()
            .timeout(std::time::Duration::from_millis(timeout_ms))
            .build()
            .unwrap()
            .post(url)
            .json(&json!({}))
            .send()
            .await
            .expect_err("the call must fail")
    }

    #[tokio::test]
    async fn a_gateway_that_never_answers_is_a_timeout_not_unreachable() {
        // Accepts the connection and holds it open: the shape of a route that
        // runs past the door's timeout.
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let _held = tokio::spawn(async move {
            let mut keep = Vec::new();
            while let Ok((sock, _)) = l.accept().await {
                keep.push(sock);
            }
        });
        let e = failed_send(&format!("http://{addr}/api/v1/graph/navigate"), 200).await;
        let msg = describe_send_error(&e, &format!("http://{addr}"), 30);
        assert_eq!(
            msg,
            "the gateway did not answer within 30s (the tool may still be running; check its result)"
        );
        assert!(!msg.contains("unreachable"));
    }

    #[tokio::test]
    async fn a_closed_port_names_the_base_and_the_cause() {
        let addr = {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap()
        }; // dropped: nothing listens
        let base = format!("http://{addr}");
        let e = failed_send(&format!("{base}/x"), 2000).await;
        let msg = describe_send_error(&e, &base, 30);
        assert!(msg.starts_with(&format!("cannot reach the gateway at {base}: ")), "{msg}");
        // reqwest's own Display hides the cause; the chain must carry it.
        assert!(msg.to_lowercase().contains("refused"), "cause missing from: {msg}");
    }

    /// i277f: a stable short digest of both manifests, for `noo upgrade`.
    #[test]
    fn the_catalogue_digest_is_stable_and_short() {
        let d = super::catalogue_digest();
        assert_eq!(d.len(), 16);
        assert!(d.chars().all(|c| c.is_ascii_hexdigit()), "{d}");
        assert_eq!(d, super::catalogue_digest());
    }

    #[test]
    fn manifest_parses_and_is_the_expected_version() {
        assert_eq!(MANIFEST.version, EXPECTED_MANIFEST_VERSION);
        assert!(!MANIFEST.tools.is_empty(), "manifest served no tools");
    }

    #[test]
    fn every_tool_has_a_schema_and_a_path() {
        for t in &MANIFEST.tools {
            assert!(!t.name.is_empty());
            assert!(t.path.starts_with('/'), "{}: path must be absolute", t.name);
            assert!(
                t.input_schema.get("type").is_some(),
                "{}: input_schema is not a JSON Schema object",
                t.name
            );
            assert!(t.timeout_secs > 0, "{}: zero timeout", t.name);
        }
    }

    #[test]
    fn tools_list_exposes_every_manifest_tool() {
        let listed = tools_list();
        let names: Vec<&str> = listed
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(names.len(), MANIFEST.tools.len());
        // camelCase per the MCP schema — `input_schema` would be silently
        // ignored by clients, leaving every tool apparently argument-less.
        assert!(listed[0].get("inputSchema").is_some());
    }

    fn listed(names: &[(&str, &str)]) -> Value {
        Value::Array(names.iter().map(|(n, d)| json!({"name": n, "description": d})).collect())
    }

    /// `noo_tool_search` searches the list it is given, and only that list:
    /// a door passes what it lists to this caller, so it can never name a
    /// tool that door does not serve.
    #[test]
    fn tool_search_ranks_name_hits_and_stays_inside_the_list_it_is_given() {
        let list = listed(&[
            ("noo_rag_query", "Ask the knowledge base a question"),
            ("noo_rag_ingest", "Add a document to the knowledge base"),
            ("noo_memory_search", "Search conversation memory, not the knowledge base"),
        ]);
        let out = search_tools(&list, "rag", 5);
        assert!(out.starts_with("Matching tools (2):"), "{out}");
        assert!(out.find("noo_rag_ingest").unwrap() < out.find("noo_rag_query").unwrap(), "ties by name: {out}");
        assert!(!out.contains("noo_memory_search"), "{out}");
        // A name hit outranks a description-only hit.
        let out = search_tools(&list, "knowledge memory", 5);
        assert!(out.find("noo_memory_search").unwrap() < out.find("noo_rag_query").unwrap(), "{out}");
        assert_eq!(search_tools(&list, "rag", 1).matches("\n  noo_").count(), 1, "max_results");
        assert_eq!(search_tools(&list, "zzz", 5), "No tools matched the query.");
        // A tool absent from the list is never named, however well it matches.
        assert!(!search_tools(&listed(&[("noo_rag_query", "x")]), "ingest", 5).contains("noo_rag_ingest"));
    }

    /// A failed self-call names method and path, never the query string or a
    /// header; an empty 404 is a missing route (a wiring defect).
    #[test]
    fn a_failed_self_call_names_method_and_path_and_an_empty_404_is_no_route() {
        let e = self_call_error(404, "GET", "/api/tools/search", "");
        assert_eq!(e, "no route GET /api/tools/search on this gateway: the tool names a path the gateway does not serve (a wiring defect)");
        let e = self_call_error(404, "GET", "/api/agents/messages/m1/ack", r#"{"error":"no such message"}"#);
        assert!(e.starts_with("gateway returned 404 for GET /api/agents/messages/m1/ack: ") && e.contains("no such message"), "{e}");
        let e = self_call_error(403, "POST", "/api/config/x", "denied");
        assert_eq!(e, "gateway returned 403 for POST /api/config/x: denied");
    }

    /// A native tool is never proxied: no route serves its path.
    #[tokio::test]
    async fn a_native_tool_is_refused_not_proxied() {
        let spec = ToolSpec {
            name: "noo_tool_search".into(), description: String::new(),
            input_schema: json!({"type": "object"}),
            method: "GET".into(), path: "/api/tools/search".into(),
            timeout_secs: 30, aliases: HashMap::new(), body_field: String::new(), native: true,
        };
        let e = execute_spec(&spec, &Map::new(), ("Authorization".into(), "Bearer x".into())).await.unwrap_err();
        assert!(e.contains("is answered by the door itself, never proxied to GET /api/tools/search"), "{e}");
    }

    #[test]
    fn path_templating_substitutes_and_consumes() {
        let spec = ToolSpec {
            name: "t".into(),
            description: String::new(),
            input_schema: json!({"type": "object"}),
            method: "GET".into(),
            path: "/api/v1/graph/entities/{entity_id}".into(),
            timeout_secs: 30,
            aliases: HashMap::new(),
            body_field: String::new(), native: false,
        };
        let mut args = Map::new();
        args.insert("entity_id".into(), json!("abc-123"));
        args.insert("depth".into(), json!(2));

        let (path, consumed) = build_path(&spec, &args).unwrap();
        assert_eq!(path, "/api/v1/graph/entities/abc-123");
        assert_eq!(consumed, vec!["entity_id".to_string()]);

        // The templated field must NOT be resent as a query param.
        let rest = remaining_args(&spec, &args, &consumed);
        assert!(!rest.contains_key("entity_id"));
        assert_eq!(rest.get("depth"), Some(&json!(2)));
    }

    #[test]
    fn string_path_params_are_not_json_quoted() {
        // `Value::to_string()` on a string yields `"abc"` WITH quotes, which
        // would build /entities/%22abc%22 and 404. Guard the unwrap.
        let spec = ToolSpec {
            name: "t".into(), description: String::new(),
            input_schema: json!({"type": "object"}),
            method: "GET".into(), path: "/x/{id}".into(),
            timeout_secs: 30, aliases: HashMap::new(), body_field: String::new(), native: false,
        };
        let mut args = Map::new();
        args.insert("id".into(), json!("abc"));
        assert_eq!(build_path(&spec, &args).unwrap().0, "/x/abc");
    }

    #[test]
    fn path_arguments_cannot_escape_their_segment() {
        let spec = ToolSpec {
            name: "t".into(), description: String::new(),
            input_schema: json!({"type": "object"}),
            method: "GET".into(), path: "/api/v1/graph/entities/{id}".into(),
            timeout_secs: 30, aliases: HashMap::new(), body_field: String::new(), native: false,
        };
        for escape in ["../../../api/config", "a/b", "..", "x\\y"] {
            let mut args = Map::new();
            args.insert("id".into(), json!(escape));
            assert!(build_path(&spec, &args).is_err(), "{escape} was accepted");
        }
        // Everything else is percent-encoded, so a value cannot start a
        // query string or a fragment either.
        let mut args = Map::new();
        args.insert("id".into(), json!("a b?c#d"));
        assert_eq!(build_path(&spec, &args).unwrap().0, "/api/v1/graph/entities/a%20b%3Fc%23d");
    }

    #[test]
    fn truncate_never_splits_a_character() {
        // 3-byte characters straddling the cut: this used to panic.
        let s = "日本語のテキスト";
        for n in 0..s.len() {
            let out = truncate(s, n);
            assert!(out.len() <= s.len() + 3);
        }
        assert_eq!(truncate("abc", 10), "abc");
    }

    #[test]
    fn aliases_map_field_names_to_wire_keys() {
        let mut aliases = HashMap::new();
        aliases.insert("name_field".to_string(), "name".to_string());
        let spec = ToolSpec {
            name: "t".into(), description: String::new(),
            input_schema: json!({"type": "object"}),
            method: "POST".into(), path: "/x".into(),
            timeout_secs: 30, aliases, body_field: String::new(), native: false,
        };
        let mut args = Map::new();
        args.insert("name_field".into(), json!("v"));
        let rest = remaining_args(&spec, &args, &[]);
        assert!(rest.contains_key("name"), "alias not applied: {rest:?}");
        assert!(!rest.contains_key("name_field"));
    }

    #[test]
    fn nulls_are_dropped_not_sent() {
        let spec = ToolSpec {
            name: "t".into(), description: String::new(),
            input_schema: json!({"type": "object"}),
            method: "POST".into(), path: "/x".into(),
            timeout_secs: 30, aliases: HashMap::new(), body_field: String::new(), native: false,
        };
        let mut args = Map::new();
        args.insert("set".into(), json!("v"));
        args.insert("unset".into(), Value::Null);
        let rest = remaining_args(&spec, &args, &[]);
        assert!(rest.contains_key("set"));
        assert!(!rest.contains_key("unset"), "null leaked into the request");
    }

    #[test]
    fn enabled_requires_explicit_optin() {
        let _guard = env_guard();
        // The door must not come up just because a token happens to be set —
        // that conflation is what this replaces.
        std::env::remove_var(ENABLED_ENV);
        assert!(!enabled());
        std::env::set_var(ENABLED_ENV, "1");
        assert!(enabled());
        std::env::set_var(ENABLED_ENV, "0");
        assert!(!enabled());
        std::env::remove_var(ENABLED_ENV);
    }

    #[test]
    fn self_url_is_https_whatever_the_env_says() {
        let _guard = env_guard();
        // A certificate named without its key is refused by the cluster
        // clients: keep it from the tests that build one.
        let _tls = crate::tls::loopback_verification_tests::ENV.lock().unwrap_or_else(|e| e.into_inner());
        // The listener is TLS-only, so the self-URL does not consult
        // NOO_TLS_CERT any more: set, empty or absent, it is https.
        std::env::set_var("NOO_TLS_CERT", "/pki/gateway.crt");
        assert_eq!(self_url_default(), "https://127.0.0.1:8080");
        std::env::set_var("NOO_TLS_CERT", "");
        assert_eq!(self_url_default(), "https://127.0.0.1:8080");
        std::env::remove_var("NOO_TLS_CERT");
        assert_eq!(self_url_default(), "https://127.0.0.1:8080");
    }

    #[test]
    fn self_url_honours_port() {
        let _guard = env_guard();
        std::env::set_var("NOO_PORT", "9090");
        assert_eq!(self_url_default(), "https://127.0.0.1:9090");
        std::env::remove_var("NOO_PORT");
    }

    /// Serialises EVERY test in this module that mutates process env.
    ///
    /// Rust runs a test binary's tests on parallel threads of ONE process, so
    /// `set_var`/`remove_var` are shared global state. Five tests here mutate
    /// four variables — `NOO_JWT_SECRET`, `NOO_TLS_CERT`, `NOO_PORT` and the
    /// enable flag — and several assert OPPOSITE things about the same one:
    /// that a token mints and that it does not; that the URL is https and
    /// that it is http. Whichever pair interleaves loses.
    ///
    /// This is scoped to the module rather than to one pair on purpose. The
    /// first cut guarded only the JWT pair, four consecutive runs passed, and
    /// then `self_url_follows_the_tls_setting` failed instead — a different
    /// pair, the same bug. Guarding the variable that happened to fail first
    /// would just have moved it.
    ///
    /// A lock rather than `--test-threads=1`: the cost stays on the tests that
    /// need it instead of the whole 462-test suite.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Take the env lock. Poison is deliberately ignored — the lock guards an
    /// environment variable, not data, and a panicking sibling must not
    /// cascade into a second failure that buries the first.
    fn env_guard() -> std::sync::MutexGuard<'static, ()> {
        ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The self-issued key is `self:<user>` — a colon a name segment forbids
    /// — so the label is derived, not copied. If this mapping refused, every
    /// self-issued key would have gone offline the day option A shipped.
    #[test]
    fn a_consumer_name_becomes_a_connection_label() {
        use crate::auth::connection_label;
        assert_eq!(connection_label("acme").as_deref(), Some("acme"));
        assert_eq!(connection_label("self:owner").as_deref(), Some("self-owner"));
        assert_eq!(connection_label("owner-claude-s1").as_deref(), Some("owner-claude-s1"));
        // Runs collapse, ends trim, so the label is one tidy segment.
        assert_eq!(connection_label("::a  b::").as_deref(), Some("a-b"));
        // Nothing usable → None, so the door falls back to the bare
        // account (loudly) rather than minting a garbage identity.
        assert_eq!(connection_label(":::"), None);
        assert_eq!(connection_label(""), None);
        // Whatever comes out is a valid agent id under the account.
        let lbl = connection_label("self:owner").unwrap();
        assert!(crate::agent_messages::is_valid_id(&format!("owner/{lbl}")));
    }

    /// a live session names the window, and the per-key
    /// label is the fallback for a client that sent no session id.
    #[test]
    fn a_session_label_names_the_window_and_per_key_is_the_fallback() {
        let _guard = env_guard();
        use crate::auth::Role;
        std::env::set_var("NOO_JWT_SECRET", "test-secret-mcp-door");
        let with = mint_caller_jwt("owner", Role::User, &[], "self:owner", Some("self-owner-k3f9qz")).unwrap();
        let c = crate::auth::verify_token(&with, "test-secret-mcp-door").unwrap();
        assert_eq!(c.sub, "owner/self-owner-k3f9qz");
        assert_eq!(crate::auth::account_of(&c.sub), "owner", "permissions scope to the person");
        assert_eq!(c.act.as_ref().unwrap().sub, "key:self:owner", "provenance names the key too");

        let without = mint_caller_jwt("owner", Role::User, &[], "self:owner", None).unwrap();
        let c = crate::auth::verify_token(&without, "test-secret-mcp-door").unwrap();
        assert_eq!(c.sub, "owner/self-owner", "no session → per-key label, not the bare account");
    }

    /// A user-door call is signed as the user door's, and keeps the
    /// connection its key's stored name gives it.
    #[test]
    fn a_user_door_call_is_signed_as_the_user_doors() {
        let _guard = env_guard();
        use crate::auth::Role;
        std::env::set_var("NOO_JWT_SECRET", "test-secret-mcp-door");
        for (stored, sub) in [("laptop", "alice/laptop"), ("operator:laptop", "alice/operator-laptop")] {
            let caller = Caller { consumer: stored.into(), scopes: vec!["mcp".into()], user: "alice".into(), user_scopes: Vec::new(), user_role: Role::Admin };
            let t = user_door_jwt(&caller, None, "noo_inference").unwrap();
            let c = crate::auth::verify_token(&t, "test-secret-mcp-door").unwrap();
            assert_eq!(c.sub, sub);
            let r = crate::auth::RequesterCtx { sub: c.sub, scopes: c.scopes, role: Role::Admin, act: c.act, harness: c.harness };
            assert!(crate::person_gate::user_door_token(&r), "{stored}: {:?}", r.harness);
        }
        let own = crate::test_src::own_code(include_str!("mcp_external.rs"));
        let call = crate::test_src::fn_body(&own, "async fn call_tool(");
        assert!(call.contains("user_door_jwt(caller, session, name)") && !call.contains("mint_caller_jwt("), "{call}");
    }

    /// The signed token of a `noo_decide` call says whether the key holds the
    /// scope; the token of any other call does not carry it.
    #[test]
    fn the_token_of_a_decide_call_carries_the_keys_scope() {
        let _guard = env_guard();
        std::env::set_var("NOO_JWT_SECRET", "test-secret-mcp-door");
        let signed = |held: &[&str], tool: &str| {
            let caller = Caller {
                consumer: "laptop".into(),
                scopes: held.iter().map(|s| s.to_string()).collect(),
                user: "alice".into(),
                user_scopes: vec!["read".into(), "ingest".into()],
                user_role: crate::auth::Role::User,
            };
            crate::auth::verify_token(&user_door_jwt(&caller, None, tool).unwrap(), "test-secret-mcp-door").unwrap().scopes
        };
        assert_eq!(signed(&["mcp", "decision"], "noo_decide"), ["read", "ingest", "decision"]);
        assert_eq!(signed(&["mcp"], "noo_decide"), ["read", "ingest"]);
        assert_eq!(signed(&["mcp", "decision"], "noo_agentic_inference"), ["read", "ingest"]);
    }

    /// 0.6.24: a stated mailbox changes only `sub`. The provenance a
    /// message records (`harness`, `act`) names the key that authenticated,
    /// and nothing the caller sends — `as`, a body `harness`, a `from` —
    /// reaches the signed claims.
    #[test]
    fn a_stated_mailbox_changes_the_name_never_the_provenance() {
        let _guard = env_guard();
        use crate::auth::Role;
        std::env::set_var("NOO_JWT_SECRET", "test-secret-mcp-door");
        let t = mint_caller_jwt("owner", Role::User, &[], "self:owner", Some("claude-general")).unwrap();
        let c = crate::auth::verify_token(&t, "test-secret-mcp-door").unwrap();
        assert_eq!(c.sub, "owner/claude-general");
        assert_eq!(c.act.as_ref().unwrap().sub, "key:self:owner");
        assert_eq!(c.harness.as_deref(), Some("mcp-external:self:owner"));
        // The label is the only caller-influenced input, and it is a name
        // segment: it cannot carry a different account or harness.
        assert!(crate::agent_mailbox::parse_as("evil/claude-general", "owner").is_err());
        assert!(crate::agent_mailbox::parse_as("claude-general\",harness\":\"x", "owner").is_err());
    }

    #[test]
    fn door_minted_jwts_never_qualify_for_personal_evidence() {
        let _guard = env_guard();
        std::env::set_var("NOO_JWT_SECRET", "test-secret-mcp-door");
        for role in [crate::auth::Role::User, crate::auth::Role::Operator, crate::auth::Role::Admin] {
            for label in [None, Some("phone-agent")] {
                let token = mint_caller_jwt("alice", role, &[], "self:alice", label).unwrap();
                let claims = crate::auth::verify_token(&token, "test-secret-mcp-door").unwrap();
                let ctx = crate::auth::RequesterCtx {
                    sub: claims.sub, scopes: claims.scopes, role,
                    act: claims.act, harness: claims.harness,
                };
                let mut act_only = ctx.clone();
                act_only.harness = None;
                let mut harness_only = ctx.clone();
                harness_only.act = None;
                for requester in [ctx, act_only, harness_only] {
                    // Either provenance marker alone must still refuse access.
                    let principal = crate::bus_principal::for_requester(&requester);
                    assert!(crate::integrations::content::requester_account(&principal).is_none(),
                        "a verified MCP door JWT must not become a human personal-content reader");
                }
            }
        }
        let human = crate::auth::RequesterCtx {
            sub: "alice/laptop".into(), scopes: vec!["read".into()],
            role: crate::auth::Role::User, act: None, harness: None,
        };
        assert_eq!(crate::integrations::content::requester_account(
            &crate::bus_principal::for_requester(&human)), Some("alice"));
    }

    /// Both doors must open a session on `initialize` and consult the
    /// header BEFORE dispatch, so an unknown id is a 404 on every method.
    /// Pinned as source because the handlers need a live AppState; the
    /// registry itself is tested directly in `mcp_session`.
    #[test]
    fn both_doors_open_and_resolve_sessions() {
        for (name, src) in [("user door", include_str!("mcp_external.rs")), ("operator door", include_str!("mcp_local.rs"))] {
            let handler = src.split("let req = &env.req;").nth(1).unwrap_or_else(|| panic!("{name}: no handler body"));
            let head = &handler[..handler.find("\"tools/call\"").unwrap_or_else(|| panic!("{name}: no tools/call arm"))];
            assert!(head.contains("mcp_session::from_headers("), "{name} must resolve the session before dispatch");
            assert!(head.contains("mcp_session::open("), "{name} must open a session on initialize");
            assert!(head.contains("mcp_session::attach("), "{name} must return the id on the initialize response");
        }
        // i277f: every answer of both doors passes the catalogue check.
        let user = include_str!("mcp_external.rs");
        let entry = user.split("async fn handle(").nth(1).expect("user door entry");
        let entry = &entry[..entry.find("async fn handle_rpc(").expect("handle_rpc")];
        assert!(entry.contains("mcp_session::with_list_changed(&headers, resp)"), "the user door must pass its answer through with_list_changed");
        let op = include_str!("mcp_local.rs");
        let entry = op.split("async fn handle_over_tls(").nth(1).expect("operator door entry");
        let entry = &entry[..entry.find("async fn dispatch(").expect("dispatch")];
        assert!(entry.contains("mcp_session::with_list_changed(&headers, resp)"), "the operator door must pass its answer through with_list_changed");
    }

    /// Both doors look at the session's bridged tools before dispatch, as the
    /// caller `tools/list` lists them for, and record what `tools/list`
    /// answers. Mutation: drop either call, or look under another caller than
    /// the one listed (the user door's look must be the account's own).
    #[test]
    fn both_doors_tell_a_session_when_its_bridged_tools_move() {
        for (name, src, who) in [
            ("user door", include_str!("mcp_external.rs"), "Some(&caller.user)"),
            ("operator door", include_str!("mcp_local.rs"), "None"),
        ] {
            let handler = src.split("let req = &env.req;").nth(1).unwrap_or_else(|| panic!("{name}: no handler body"));
            let dispatch = handler.find("match req.method.as_str()").unwrap_or_else(|| panic!("{name}: no dispatch"));
            let note = handler.find(&format!("mcp_session::note_bridged(state, headers, {who})")).unwrap_or_else(|| panic!("{name}: no look before dispatch"));
            assert!(note < dispatch, "{name}: the look comes before the answer is built");
            let list = &handler[handler.find("\"tools/list\" =>").unwrap_or_else(|| panic!("{name}: no tools/list arm"))..];
            let list = &list[..list.find("\"tools/call\"").unwrap_or(list.len())];
            assert!(list.contains("mcp_session::bridged_listed(headers, &bridged)"), "{name}: tools/list records what it lists");
        }
        let user = include_str!("mcp_external.rs");
        let list = &user[user.find("\"tools/list\" =>").expect("tools/list")..];
        assert!(list[..list.find("\"tools/call\"").expect("tools/call")].contains("catalog_for(state, Some(&caller.user))"));
        let op = include_str!("mcp_local.rs");
        assert!(crate::test_src::fn_body(op, "async fn operator_bridged(").contains("catalog_for(state, None)"));
    }

    #[test]
    fn jwt_carries_issuer_audience_subject_and_role() {
        let _guard = env_guard();
        use crate::auth::Role;
        std::env::set_var("NOO_JWT_SECRET", "test-secret-mcp-door");
        let token =
            mint_caller_jwt("alice", Role::User, &["read".to_string()], "acme", None).expect("mint");
        let claims = crate::auth::verify_token(&token, "test-secret-mcp-door")
            .expect("gateway must accept its own minted token");
        // the door mints a CONNECTION under the
        // account, labelled by the key that authenticated. The account is
        // recoverable by prefix — that is what keeps history and KB roles
        // whole — and `act` records the delegation so the auth layer
        // re-checks the account per request and the self-service key
        // routes refuse it.
        assert_eq!(claims.sub, "alice/acme");
        assert_eq!(crate::auth::account_of(&claims.sub), "alice");
        let act = claims.act.as_ref().expect("a door token is a delegated token");
        assert_eq!(act.sub, "key:acme");
        assert_eq!(act.iss_user.as_deref(), Some("alice"));
        assert_eq!(claims.role, "user");
        assert_eq!(claims.scopes, vec!["read".to_string()]);
        assert_eq!(claims.resolved_role(), Role::User);
        // The door stamps the harness into the credential so the messaging
        // surface can attribute the call without believing the body
        //
        assert_eq!(claims.harness.as_deref(), Some("mcp-external:acme"));
        std::env::remove_var("NOO_JWT_SECRET");
    }

    #[test]
    fn jwt_scopes_derive_from_the_current_role_not_stored_scopes() {
        let _guard = env_guard();
        use crate::auth::Role;
        std::env::set_var("NOO_JWT_SECRET", "test-secret-mcp-door");
        // Demoted account: stored scopes still say operator, role says User.
        // The minted token must carry the ROLE's scopes (+ non-tier extras),
        // or the demotion silently doesn't apply on this surface (#408).
        let stale = vec!["read".to_string(), "write".to_string(), "ingest".to_string()];
        let token = mint_caller_jwt("alice", Role::User, &stale, "acme", None).expect("mint");
        let claims = crate::auth::verify_token(&token, "test-secret-mcp-door").unwrap();
        assert_eq!(claims.scopes, vec!["read".to_string(), "ingest".to_string()]);
        assert_eq!(claims.resolved_role(), Role::User);
        std::env::remove_var("NOO_JWT_SECRET");
    }

    #[test]
    fn jwt_carries_the_graph_scope_and_a_demotion_still_drops_the_tier() {
        let _guard = env_guard();
        use crate::auth::Role;
        std::env::set_var("NOO_JWT_SECRET", "test-secret-mcp-door");
        let stored = vec!["read".to_string(), "graph".to_string()];
        let token = mint_caller_jwt("alice", Role::User, &stored, "acme", None).expect("mint");
        let claims = crate::auth::verify_token(&token, "test-secret-mcp-door").unwrap();
        assert_eq!(claims.scopes, vec!["read".to_string(), "graph".to_string()]);
        assert_eq!(claims.resolved_role(), Role::User);
        // The minted credential is what the tier gate sees: it opens the six.
        assert!(crate::auth::scope_allows(&claims, &axum::http::Method::POST, "/api/v1/graph/navigate"));
        // A plain read account's token does not carry it.
        let plain = mint_caller_jwt("bob", Role::User, &["read".to_string()], "acme", None).expect("mint");
        let pc = crate::auth::verify_token(&plain, "test-secret-mcp-door").unwrap();
        assert!(!pc.scopes.iter().any(|s| s == "graph"));
        assert!(!crate::auth::scope_allows(&pc, &axum::http::Method::POST, "/api/v1/graph/navigate"));
        std::env::remove_var("NOO_JWT_SECRET");
    }

    #[test]
    fn no_jwt_secret_means_no_token_not_a_fallback() {
        let _guard = env_guard();
        std::env::remove_var("NOO_JWT_SECRET");
        assert!(
            mint_caller_jwt("alice", crate::auth::Role::User, &["read".to_string()], "acme", None).is_none(),
            "must fail closed rather than dispatch as the operator"
        );
    }
}

#[cfg(test)]
mod body_field_tests {
    use super::{body_payload, build_path, remaining_args, unknown_args, with_sent_defaults, ToolSpec};
    use serde_json::{json, Map, Value};
    use std::collections::HashMap;

    fn args(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    fn spec_with(body_field: &str) -> ToolSpec {
        ToolSpec {
            name: "t".into(),
            description: String::new(),
            input_schema: json!({"type": "object"}),
            method: "PUT".into(),
            path: "/api/config/{section}".into(),
            timeout_secs: 30,
            aliases: HashMap::new(),
            body_field: body_field.into(), native: false,
        }
    }

    /// `PUT /api/config/{section}` deep-merges the body INTO the section, so
    /// the payload must arrive unwrapped. Wrapping it wrote a key literally
    /// called `updates` into noomesh.yaml and left the real keys unset.
    #[test]
    fn a_declared_body_field_is_sent_unwrapped() {
        let spec = spec_with("updates");
        let a = args(json!({"section": "compose_env", "updates": {"NOO_X": "1"}}));
        let got = body_payload(&spec, &a).expect("declared").expect("object");
        assert_eq!(got.get("NOO_X").and_then(Value::as_str), Some("1"));
        assert!(!got.contains_key("updates"), "must not wrap: {got:?}");
        assert!(!got.contains_key("section"), "path arg must not leak in");
    }

    /// A property that marks itself `x-send-default` is sent with its default
    /// when the caller leaves it out; an unmarked default and a value the
    /// caller gave are never touched.
    #[test]
    fn a_marked_default_is_sent_and_nothing_else_is() {
        let mut spec = spec_with("");
        spec.input_schema = json!({"type": "object", "properties": {
            "full": {"type": "boolean", "default": false, "x-send-default": true},
            "limit": {"type": "integer", "default": 50},
            "timeout_s": {"type": "integer", "default": 25, "x-send-default": true},
            "thread": {"type": "string"},
        }});
        let got = with_sent_defaults(&spec, &args(json!({"thread": "thr_a"}))).expect("filled");
        assert_eq!((got.get("full"), got.get("timeout_s")), (Some(&json!(false)), Some(&json!(25))));
        assert!(!got.contains_key("limit"), "an unmarked default is documentation: {got:?}");
        assert_eq!(got.get("thread"), Some(&json!("thr_a")));
        let given = with_sent_defaults(&spec, &args(json!({"full": true, "timeout_s": 5}))).map(|m| (m.get("full").cloned(), m.get("timeout_s").cloned()));
        assert_eq!(given, None, "what the caller sent stands");
        let nulled = with_sent_defaults(&spec, &args(json!({"full": null, "timeout_s": 5}))).expect("null counts as absent");
        assert_eq!(nulled.get("full"), Some(&json!(false)));
        spec.input_schema = json!({"type": "object"});
        assert!(with_sent_defaults(&spec, &args(json!({}))).is_none());
    }

    /// `thread_id` for a tool whose parameter is `thread` used to be dropped,
    /// running the read unfiltered. It must be refused, naming the real keys.
    #[test]
    fn an_undeclared_argument_is_refused_not_dropped() {
        let mut spec = spec_with("");
        spec.name = "noo_agent_thread".into();
        spec.input_schema = json!({"type": "object", "properties": {"thread": {}, "limit": {}}});
        let e = unknown_args(&spec, &args(json!({"thread_id": "thr_x"}))).expect("refused");
        assert!(e.contains("unknown argument 'thread_id' for noo_agent_thread"), "{e}");
        assert!(e.contains("expected one of: limit, thread"), "{e}");
        assert!(unknown_args(&spec, &args(json!({"thread": "thr_x", "limit": 5}))).is_none());
        // a no-argument tool accepts nothing: a stray filter is refused too
        spec.input_schema = json!({"type": "object", "properties": {}});
        let e = unknown_args(&spec, &args(json!({"anything": 1}))).expect("refused");
        assert!(e.contains("takes no arguments"), "{e}");
        assert!(unknown_args(&spec, &args(json!({}))).is_none());
        // an explicit additionalProperties:true opts out
        spec.input_schema = json!({"type": "object", "additionalProperties": true});
        assert!(unknown_args(&spec, &args(json!({"anything": 1}))).is_none());
    }

    #[test]
    fn an_unfilled_path_placeholder_is_refused_naming_the_argument() {
        let mut spec = spec_with("");
        spec.name = "noo_config_get".into();
        spec.path = "/api/config/{section}".into();
        let e = build_path(&spec, &args(json!({}))).unwrap_err();
        assert!(e.contains("missing required argument 'section'"), "{e}");
        let (p, _) = build_path(&spec, &args(json!({"section": "heartbeat"}))).unwrap();
        assert_eq!(p, "/api/config/heartbeat");
    }

    /// The opt-in must not change every other tool.
    #[test]
    fn a_tool_without_body_field_is_unchanged() {
        let spec = spec_with("");
        let a = args(json!({"action": "x", "payload": {"k": "v"}}));
        assert!(body_payload(&spec, &a).is_none());
        let rest = remaining_args(&spec, &a, &[]);
        assert!(rest.contains_key("payload"), "named fields stay named");
    }

    /// A non-object payload must fail loudly. Falling back would send the
    /// wrapped shape — the exact bug — and do it invisibly.
    #[test]
    fn a_non_object_payload_is_an_error() {
        let spec = spec_with("updates");
        let a = args(json!({"section": "compose_env", "updates": "NOO_X=1"}));
        let err = body_payload(&spec, &a).unwrap().unwrap_err();
        assert!(err.contains("must be an object"), "{err}");
        assert!(err.contains("a string"), "{err}");
    }

    #[test]
    fn an_absent_payload_is_an_empty_body() {
        let spec = spec_with("updates");
        let a = args(json!({"section": "compose_env"}));
        assert!(body_payload(&spec, &a).unwrap().unwrap().is_empty());
    }

    /// The shape has to actually travel. `noo_config_set` is a LOCAL-door
    /// tool, so it lives in the full-registry manifest, which is the one the
    /// operator door serves — and the door where this bug was observed.
    #[test]
    fn the_local_manifest_carries_the_shape_for_config_set() {
        let raw = include_str!("../mcp-tools-local.json");
        let m: super::Manifest = serde_json::from_str(raw).unwrap();
        let t = m
            .tools
            .iter()
            .find(|t| t.name == "noo_config_set")
            .expect("noo_config_set in the local manifest");
        assert_eq!(t.body_field, "updates");
        let propose = m.tools.iter().find(|t| t.name == "noo_user_propose");
        if let Some(p) = propose {
            assert_eq!(p.body_field, "", "a tool that nests on purpose must not declare one");
        }
    }
}

#[cfg(test)]
mod admit_order_tests {
    use super::admit;
    use crate::service_keys::Consumer;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    fn consumer(scopes: &[&str], user: Option<&str>) -> Consumer {
        Consumer {
            name: "k".into(),
            scopes: scopes.iter().map(|s| s.to_string()).collect(),
            rpm_limit: Some(10),
            user: user.map(str::to_string),
            user_scopes: vec![],
            user_role: user.map(|_| crate::auth::Role::User),
            key_id: None,
            account_disabled: false,
        }
    }

    async fn charges(c: Consumer) -> (bool, usize) {
        let n = Arc::new(AtomicUsize::new(0));
        let n2 = n.clone();
        let r = admit(c, |_, _| async move {
            n2.fetch_add(1, Ordering::SeqCst);
            None
        })
        .await;
        (r.is_ok(), n.load(Ordering::SeqCst))
    }

    /// A key without the `mcp` scope is refused WITHOUT burning the bound
    /// account's quota.
    #[tokio::test]
    async fn wrong_scope_key_is_refused_without_charging_quota() {
        let (ok, charged) = charges(consumer(&["inference"], Some("alice"))).await;
        assert!(!ok);
        assert_eq!(charged, 0, "a refused request must not consume quota");
    }

    #[tokio::test]
    async fn unbound_key_is_refused_without_charging_quota() {
        let (ok, charged) = charges(consumer(&["mcp"], None)).await;
        assert!(!ok);
        assert_eq!(charged, 0);
    }

    #[tokio::test]
    async fn served_request_is_charged_exactly_once() {
        let (ok, charged) = charges(consumer(&["mcp"], Some("alice"))).await;
        assert!(ok);
        assert_eq!(charged, 1);
    }

    #[tokio::test]
    async fn over_quota_is_refused() {
        let r = admit(consumer(&["mcp"], Some("alice")), |_, _| async { Some(7) }).await;
        assert!(r.is_err());
    }
}

#[cfg(test)]
mod bridged_call_limit_tests {
    use super::*;

    /// A bridged `tools/call` at the user door takes one of its key's calls
    /// (`mcp_bridge.calls_per_key`) before anything runs: with the key's one
    /// call already in flight, the next is answered `bridge_busy` naming that
    /// limit, under its own id. On a real catalogue (`NOO_TEST_DSN`): the
    /// door reads the registered servers to know the call is bridged.
    #[tokio::test]
    async fn a_bridged_call_past_its_keys_limit_is_refused_busy_at_the_user_door() {
        let Some(db) = crate::repo::node_model_set_retry::test_pool().await else {
            eprintln!("NOO_TEST_DSN unset: the user door's per-key bridged call limit not exercised");
            return;
        };
        let server = format!("rhbusyu{}", std::process::id());
        crate::repo::mcp_approvals::register_server_for_test(&db, &server).await;
        let state = Arc::new(AppState::for_router_harness(&crate::config::AppConfig::default(), db.clone()).await.expect("state"));
        let gate = crate::mcp_inflight::Gate::new(&crate::config::McpBridgeConfig { calls_per_key: 1, ..Default::default() });
        let (door, most) = (256 << 10, 16 << 20);
        let mut first = gate.admit("svc:k1", Some(100), door, most).expect("a small request");
        first.bridged_call().expect("the key's one call");
        let mut ticket = gate.admit("svc:k1", Some(100), door, most).expect("a small request");
        let caller = Caller { consumer: "svc:k1".into(), scopes: vec!["mcp".into()], user: "alice".into(), user_scopes: Vec::new(), user_role: crate::auth::Role::User };
        let mut headers = HeaderMap::new();
        headers.insert(axum::http::header::CONTENT_TYPE, "application/json".parse().unwrap());
        let body = json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": format!("mcp_{server}_t"), "arguments": {}}}).to_string();
        let resp = handle_rpc(&state, &headers, caller, body.as_bytes(), &mut ticket).await;
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        crate::repo::mcp_approvals::forget_server_for_test(&db, &server).await;
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["id"], json!(7), "{v}");
        assert_eq!(v["error"]["code"], json!(crate::mcp_inflight::ERR_BRIDGE_BUSY), "{v}");
        assert_eq!(v["error"]["data"]["limit"], json!("calls_per_key"), "{v}");
        drop(first);
    }
}

/// `noo_decide` needs the key's `decision` scope besides `mcp`
/// (`mcp_tool_access`), in the list, in a search and on the call.
#[cfg(test)]
mod decide_tool_tests {
    use super::*;

    const TOOL: &str = "noo_decide";
    const LACKS: &str = "key lacks the 'decision' scope";

    /// The door's caller for a key with these scopes, through the key check.
    async fn admitted(scopes: &[&str]) -> Result<Caller, Response> {
        let mut key = crate::service_keys::Consumer::all("k");
        key.scopes = scopes.iter().map(|s| s.to_string()).collect();
        key.user = Some("alice".into());
        key.user_role = Some(crate::auth::Role::User);
        admit(key, |_, _| async { None }).await
    }

    async fn caller(scopes: &[&str]) -> Caller {
        match admitted(scopes).await {
            Ok(c) => c,
            Err(r) => panic!("refused at the door: {}", r.status()),
        }
    }

    async fn json_of(resp: Response) -> Value {
        let bytes = axum::body::to_bytes(resp.into_body(), 4 << 20).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn a_key_without_decision_neither_sees_nor_runs_noo_decide() {
        for (scopes, sees) in [(&["mcp"][..], false), (&["mcp", "chat"][..], false), (&["mcp", "decision"][..], true)] {
            let caller = caller(scopes).await;
            let list = crate::mcp_tool_access::visible(&caller.scopes, tools_list());
            let listed = list.as_array().unwrap().iter().any(|t| t["name"] == TOOL);
            assert_eq!(listed, sees, "{scopes:?}");
            assert_eq!(search_tools(&list, TOOL, 50).contains(TOOL), sees, "{scopes:?}");
            assert_eq!(crate::mcp_tool_access::lacks(&caller.scopes, TOOL).is_none(), sees, "{scopes:?}");
            // Nothing else the key is listed says that the tool exists.
            assert_eq!(list.to_string().contains(TOOL), sees, "{scopes:?}");
            let hidden = usize::from(!sees);
            assert_eq!(list.as_array().unwrap().len() + hidden, MANIFEST.tools.len(), "only that one is left out");
        }
    }

    #[tokio::test]
    async fn a_key_with_only_decision_cannot_open_the_door() {
        let Err(refused) = admitted(&["decision"]).await else { panic!("the door opened without mcp") };
        assert_eq!(refused.status(), StatusCode::FORBIDDEN);
        assert_eq!(json_of(refused).await, json!({"error": "key lacks the 'mcp' scope"}));
    }

    /// The listing and the call ask the one function, and the call asks it
    /// before it looks the tool up, takes the mailbox step or runs anything.
    #[test]
    fn the_list_and_the_call_ask_the_same_table() {
        let own = crate::test_src::own_code(include_str!("mcp_external.rs"));
        let handle = crate::test_src::fn_body(&own, "async fn handle_rpc(");
        let (list, call) = handle.split_at(handle.find("\"tools/call\" =>").expect("tools/call arm"));
        assert!(list.contains("env.tools_list(crate::mcp_tool_access::visible(&caller.scopes, tools), SERVER_NAME)"), "{list}");
        let asked = call.find("crate::mcp_tool_access::lacks(&caller.scopes, name)").expect("the call asks the table");
        for later in ["crate::mcp_bridge::PREFIX", "tool(name).is_none()", "agent_mailbox::door_step(", "call_tool("] {
            assert!(asked < call.find(later).unwrap_or_else(|| panic!("no {later}")), "asked before {later}");
        }
    }

    #[test]
    fn a_refused_call_is_recorded_as_denied_without_its_arguments() {
        let caller = Caller { consumer: "k".into(), scopes: vec!["mcp".into()], user: "alice".into(), user_scopes: Vec::new(), user_role: crate::auth::Role::User };
        let row = format!("{:?}", refused_event(&caller, TOOL, "decision", "legacy"));
        for part in ["McpToolCall", "key:k:alice", "Denied", "noo_decide", "decision"] {
            assert!(row.contains(part), "{part}: {row}");
        }
    }

    /// The key is looked up on every request: with the scope taken from it
    /// after a listing, the next request neither lists nor allows the tool.
    /// The same as the handler test below, with a key store of the test's own.
    #[tokio::test]
    async fn the_scopes_are_those_the_key_has_on_the_request() {
        let stored = std::sync::Mutex::new(vec!["mcp".to_string(), "decision".to_string()]);
        let looked_up = std::sync::atomic::AtomicUsize::new(0);
        let mut headers = HeaderMap::new();
        headers.insert(axum::http::header::AUTHORIZATION, "Bearer nk-door-test".parse().unwrap());
        let request = || {
            authenticate_with(
                &headers,
                |bearer| {
                    assert_eq!(bearer, "nk-door-test");
                    looked_up.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let mut key = crate::service_keys::Consumer::all("k");
                    key.scopes = stored.lock().unwrap().clone();
                    key.user = Some("alice".into());
                    key.user_role = Some(crate::auth::Role::User);
                    async move { Ok(Some(key)) }
                },
                |_, _| async { None },
            )
        };
        let sees = |c: &Caller| crate::mcp_tool_access::visible(&c.scopes, tools_list()).to_string().contains(TOOL);

        let Ok(listing) = request().await else { panic!("refused at the door") };
        assert!(sees(&listing) && crate::mcp_tool_access::lacks(&listing.scopes, TOOL).is_none());
        stored.lock().unwrap().retain(|s| s != "decision");
        let Ok(call) = request().await else { panic!("refused at the door") };
        assert!(!sees(&call));
        let scope = crate::mcp_tool_access::lacks(&call.scopes, TOOL).expect("the call is refused");
        assert_eq!(crate::mcp_tool_access::refusal(scope), LACKS);
        // Without `mcp` the door itself is closed on the next request.
        stored.lock().unwrap().clear();
        assert!(request().await.is_err());
        assert_eq!(looked_up.load(std::sync::atomic::Ordering::Relaxed), 3, "one lookup per request");
        // A denied call is counted where it is refused.
        let own = crate::test_src::own_code(include_str!("mcp_external.rs"));
        assert!(crate::test_src::fn_body(&own, "async fn refuse_tool(").contains("state.metrics.decisions.lacked(scope);"));
    }

    /// Through the key check and the door's own call handler, with no database:
    /// a key with `mcp` only is told the scope it lacks and nothing is run. The
    /// audit row then goes to the process-wide queue, so this holds the queue's
    /// test lock and empties it; it is not async, so no lock is held over an
    /// await.
    #[test]
    fn the_call_handler_refuses_a_key_without_the_scope() {
        let _g = crate::audit_spool::TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime");
        rt.block_on(async {
            // The values the router harness sets, whichever test is first.
            unsafe { std::env::set_var("NOO_JWT_SECRET", "router-harness-signing-key-not-a-secret-0001") };
            unsafe { std::env::set_var("NOO_CLUSTER_SECRET", "router-harness-fleet-secret-not-a-secret-0001") };
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            let db = crate::ops::tests::dead_pool();
            let state = Arc::new(AppState::for_router_harness(&crate::config::AppConfig::default(), db).await.expect("state"));
            let gate = crate::mcp_inflight::Gate::new(&crate::config::McpBridgeConfig::default());
            let mut headers = HeaderMap::new();
            headers.insert(axum::http::header::AUTHORIZATION, "Bearer nk-door-test".parse().unwrap());
            headers.insert(axum::http::header::CONTENT_TYPE, "application/json".parse().unwrap());
            // An argument the tool does not declare: a call that gets past the
            // scope ends at the door as well, with another text.
            let body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": TOOL, "arguments": {"nope": 1}}}).to_string();
            let call = |scopes: &'static [&'static str]| {
                let (state, gate, headers, body) = (&state, &gate, &headers, &body);
                async move {
                    let lookup = |_: String| async move {
                        let mut key = crate::service_keys::Consumer::all("k");
                        key.scopes = scopes.iter().map(|s| s.to_string()).collect();
                        key.user = Some("alice".into());
                        key.user_role = Some(crate::auth::Role::User);
                        Ok(Some(key))
                    };
                    let Ok(caller) = authenticate_with(headers, lookup, |_, _| async { None }).await else { panic!("refused at the door") };
                    let mut ticket = gate.admit("k", Some(100), 256 << 10, 16 << 20).expect("a small request");
                    json_of(handle_rpc(state, headers, caller, body.as_bytes(), &mut ticket).await).await
                }
            };
            let refused = call(&["mcp"]).await;
            assert_eq!(refused["result"]["isError"], json!(true), "{refused}");
            assert_eq!(refused["result"]["content"], json!([{"type": "text", "text": LACKS}]), "{refused}");
            let forbidden = "noo_decision_calls_total{outcome=\"forbidden\"} 1\n";
            assert!(state.metrics.render().await.contains(forbidden), "counted once");
            // The control: with the scope the same call gets past the check.
            let passed = call(&["mcp", "decision"]).await;
            assert!(!passed.to_string().contains(LACKS), "{passed}");
            assert!(state.metrics.render().await.contains(forbidden), "and is not counted as denied");
        });
        drop(rt);
        crate::audit_spool::reset_for_test();
    }

    /// Through the door's own handler, on a real catalogue (`NOO_TEST_DSN`):
    /// listed and callable with the scope; with the scope gone from the key
    /// between the list and the call, the call is refused.
    #[tokio::test]
    async fn a_scope_removed_after_the_list_refuses_the_call() {
        let Some(db) = crate::repo::node_model_set_retry::test_pool().await else {
            eprintln!("NOO_TEST_DSN unset: the user door's per-tool scope not exercised through its handler");
            return;
        };
        let state = Arc::new(AppState::for_router_harness(&crate::config::AppConfig::default(), db).await.expect("state"));
        let gate = crate::mcp_inflight::Gate::new(&crate::config::McpBridgeConfig::default());
        let ask = |scopes: &'static [&'static str], method: &'static str, params: Value| {
            let (state, gate) = (state.clone(), gate.clone());
            async move {
                let mut ticket = gate.admit("k", Some(100), 256 << 10, 16 << 20).expect("a small request");
                let mut headers = HeaderMap::new();
                headers.insert(axum::http::header::CONTENT_TYPE, "application/json".parse().unwrap());
                let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string();
                json_of(handle_rpc(&state, &headers, caller(scopes).await, body.as_bytes(), &mut ticket).await).await
            }
        };
        let lists = |v: &Value| v["result"]["tools"].as_array().expect("tools").iter().any(|t| t["name"] == TOOL);
        assert!(lists(&ask(&["mcp", "decision"], "tools/list", json!({})).await));
        assert!(!lists(&ask(&["mcp"], "tools/list", json!({})).await));
        // An argument the tool does not declare ends the call at the door,
        // past the scope, before any request to the route.
        let params = json!({"name": TOOL, "arguments": {"nope": 1}});
        let ran = ask(&["mcp", "decision"], "tools/call", params.clone()).await;
        let text = ran["result"]["content"][0]["text"].as_str().expect("text");
        assert!(text.contains("unknown argument 'nope'") || text.contains("cannot mint caller credential"), "{ran}");
        let refused = ask(&["mcp"], "tools/call", params).await;
        assert_eq!((&refused["result"]["isError"], &refused["result"]["content"][0]["text"]), (&json!(true), &json!(LACKS)), "{refused}");
        let scrape = state.metrics.render().await;
        assert!(scrape.contains("noo_decision_calls_total{outcome=\"forbidden\"} 1\n"), "the denied call is counted once");
        // A name no tool has is still told so.
        let unknown = ask(&["mcp"], "tools/call", json!({"name": "noo_no_such_tool"})).await;
        assert_eq!(unknown["error"]["code"], json!(-32602), "{unknown}");
    }
}
