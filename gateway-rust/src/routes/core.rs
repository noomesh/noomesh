// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Core routes — health, metrics, auth.

use std::sync::Arc;
use axum::{
    Router,
    routing::{get, post},
    extract::State,
    response::{IntoResponse, Response},
    http::{self, StatusCode},
    Json,
};
use axum_extra::extract::cookie::CookieJar;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::state::AppState;
use crate::auth::{verify_token, jwt_secret};
use crate::auth_refresh;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/health", get(health))
        .route("/metrics", get(prometheus_metrics))
        .route("/auth/token", post(auth_token))
        // Two paths for the refresh + logout endpoints — `/auth/...` for
        // the existing convention, `/api/auth/...` for the dashboard's
        // base path. Same handler.
        .route("/auth/refresh", post(auth_refresh_handler))
        .route("/api/auth/refresh", post(auth_refresh_handler))
        .route("/auth/logout", post(auth_logout_handler))
        .route("/api/auth/logout", post(auth_logout_handler))
        .route("/auth/me", get(auth_me))
        // i538 "View as": start (POST), switch (PUT), back to me (DELETE).
        // Under the auth prefix because the session is named by the
        // HttpOnly refresh cookie (`Path=/api/auth`), never by a body field;
        // handler-authenticated like `/auth/me`.
        .route(
            "/auth/perspective",
            post(perspective_start).put(perspective_switch).delete(perspective_back),
        )
        .route(
            "/api/auth/perspective",
            post(perspective_start).put(perspective_switch).delete(perspective_back),
        )
}

// ═══════════════════════════════════════════════════════════════
// Native handlers — Auth
// ═══════════════════════════════════════════════════════════════

/// Access-token expiry in minutes. Default short (15 min) since the
/// dashboard rotates via the httponly refresh cookie. Override via
/// `NOO_TOKEN_EXPIRE_MINUTES`.
fn token_expire_minutes() -> i64 {
    auth_refresh::default_access_minutes()
}

/// The scopes a token carries during the dual-accept window:
/// the legacy tier scopes DERIVED from the role — the role column is the
/// source of truth, stored scopes are never copied verbatim — plus any
/// non-tier scopes (`ingest`, `peer`) the account holds, which are additive
/// capabilities outside the role cascade and would otherwise be silently
/// revoked (ingest) or, worse, un-confined (peer) by the derivation.
fn dual_emit_scopes(role: crate::auth::Role, stored_scopes: &[String]) -> Vec<String> {
    let mut scopes: Vec<String> =
        role.legacy_scopes().iter().map(|s| s.to_string()).collect();
    for s in stored_scopes {
        if !matches!(s.as_str(), "read" | "write" | "admin") && !scopes.contains(s) {
            scopes.push(s.clone());
        }
    }
    scopes
}

/// Issue a JWT access token for an authenticated user. Returns
/// (token, expires_in_seconds).
///
/// Dual-emit: the token carries BOTH the `role` claim and the
/// legacy `scopes` derived from it, so old and new validators agree for the
/// one-release dual-accept window.
/// Why a token could not be issued. Split from the raw jsonwebtoken error so
/// the caller can answer 503 ("this gateway has no usable JWT secret") rather
/// than 500 ("something went wrong encoding") — .
#[derive(Debug)]
enum TokenIssueError {
    /// `NOO_JWT_SECRET` is unset or the public development placeholder.
    InsecureSecret,
    Encode(jsonwebtoken::errors::Error),
}

fn issue_access_token(user: &UserRecord) -> Result<(String, i64), TokenIssueError> {
    session_token(&user.username, user.role, dual_emit_scopes(user.role, &user.scopes), None, &jwt_secret())
}

/// A "View as" session token (i538): the same TTL, claims and signing as
/// [`issue_access_token`], at the NARROWED role, with the scopes that role
/// alone expands to (a perspective drops the additive extras too), and the
/// signed `prs` claim naming the perspective row. `role` is always computed
/// by the caller from the account's LIVE role, min'd with the cap.
fn issue_perspective_token(
    user: &UserRecord,
    role: crate::auth::Role,
    prs: &crate::perspective::PrsClaim,
) -> Result<(String, i64), TokenIssueError> {
    perspective_token_with(user, role, prs, &jwt_secret())
}

/// [`issue_perspective_token`] with the key passed in (tests). The scopes
/// are the narrowed role's legacy set and nothing else: the account's
/// additive extras (`ingest`, `graph`, …) are capabilities too, and a
/// perspective only ever removes.
fn perspective_token_with(
    user: &UserRecord,
    role: crate::auth::Role,
    prs: &crate::perspective::PrsClaim,
    secret: &str,
) -> Result<(String, i64), TokenIssueError> {
    let scopes: Vec<String> = role.legacy_scopes().iter().map(|s| s.to_string()).collect();
    session_token(&user.username, role, scopes, Some(prs), secret)
}

/// The one person-session token mint behind [`issue_access_token`] and
/// [`issue_perspective_token`].
fn session_token(
    username: &str,
    role: crate::auth::Role,
    scopes: Vec<String>,
    prs: Option<&crate::perspective::PrsClaim>,
    secret: &str,
) -> Result<(String, i64), TokenIssueError> {
    let expire_minutes = token_expire_minutes();
    let now = jiff::Timestamp::now();
    let expire_secs = expire_minutes * 60;
    let exp = now + jiff::SignedDuration::from_secs(expire_secs);

    let mut claims = serde_json::json!({
        "sub": username,
        "role": role.as_str(),
        "scopes": scopes,
        "exp": exp.as_second(),
        "iat": now.as_second(),
        // Millisecond mint time: the session floor (`session_floor.rs`) is in
        // ms, so a token minted in the same second as a logout is ordered
        // against it correctly. Person sessions only; delegated tokens keep
        // their exact claim sets.
        "iat_ms": now.as_millisecond(),
        "iss": crate::auth::JWT_ISSUER,
        "aud": crate::auth::JWT_AUDIENCE,
    });
    if let Some(p) = prs {
        claims["prs"] = serde_json::json!(p);
    }

    // the middleware has refused bearer JWTs signed with the insecure
    // default since H-A2 (`jwt_secret_is_insecure`), but MINTING still used
    // it — so a fresh install handed out tokens anyone could forge and the
    // holder only found out when every request 401'd. Same predicate, same
    // answer, one release earlier in the lifecycle: no secret, no token.
    if crate::auth::jwt_secret_is_insecure(secret) {
        return Err(TokenIssueError::InsecureSecret);
    }
    let header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256);
    let key = jsonwebtoken::EncodingKey::from_secret(secret.as_bytes());
    let token = jsonwebtoken::encode(&header, &claims, &key)
        .map_err(TokenIssueError::Encode)?;
    Ok((token, expire_secs))
}

/// The HTTP answer for a failed mint. One helper, two call sites, so the two
/// token-issuing paths cannot drift on this.
fn token_issue_response(e: TokenIssueError, context: &str) -> Response {
    match e {
        TokenIssueError::InsecureSecret => {
            tracing::error!(
                context = %context,
                "refusing to mint an access token: NOO_JWT_SECRET is unset or the \
                 insecure default. Set it (noo security secrets …) and restart."
            );
            (StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"detail": "Auth not configured"}))).into_response()
        }
        TokenIssueError::Encode(err) => {
            tracing::error!(error = %err, context = %context, "JWT encoding failed");
            (StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"detail": "Token generation failed"}))).into_response()
        }
    }
}

/// Best-effort UA / IP extraction for the audit columns.
///
/// Forwarding headers are honoured ONLY when the direct peer is a trusted
/// proxy, exactly as the rate limiter does. Without that check a brute
/// forcer chooses the source IP written into `noo_security_audit` and the
/// refresh-token rows — the one place the record has to be trustworthy
/// No peer (a caller that did not carry ConnectInfo)
/// means the headers are not trusted either.
fn extract_client_meta(
    headers: &http::HeaderMap,
    peer: Option<&str>,
) -> (Option<String>, Option<String>) {
    let ua = headers
        .get(http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.chars().take(256).collect());
    let trusted = peer.map(crate::middleware::is_trusted_proxy).unwrap_or(false);
    let forwarded = if trusted {
        headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            // Rightmost untrusted entry, the same rule as the rate limiter:
            // the leftmost is whatever the client chose to send.
            .and_then(crate::middleware::forwarded_client)
            .or_else(|| {
                headers
                    .get("x-real-ip")
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string())
            })
    } else {
        None
    };
    (ua, forwarded.or_else(|| peer.map(str::to_string)))
}

// ═══════════════════════════════════════════════════════════════
// /auth/token abuse controls
// ═══════════════════════════════════════════════════════════════
//
// The global limiter in `middleware::rate_limit` is 600 requests/min/IP and
// knows nothing about what a request costs. On `/auth/token` that is 600
// bcrypt verifies a minute from one address, and — because `record_failed_login`
// locks an account for 15 minutes after 5 failures — five of those requests
// lock any account the attacker can name, including the admin. So this
// surface gets its own, much smaller buckets, on two keys:
//
//   * per client IP   — caps credential stuffing from one source;
//   * per username    — caps the lockout DoS, and is the ONLY control on the
//     env bootstrap admin, which has no `noo_users` row to lock.
//
// Redis-backed (`check_named_limit`) with a process-local fallback, matching
// `middleware::fallback_allow`: a Redis outage must tighten the control, not
// remove it. Both are best-effort *counters*; the authorization decision is
// still bcrypt.

/// Login attempts allowed per minute from one client IP.
const LOGIN_IP_LIMIT: i64 = 20;
/// Login attempts allowed per minute for one username, from anywhere.
const LOGIN_USER_LIMIT: i64 = 10;
const LOGIN_WINDOW_SECS: i64 = 60;

/// Process-local fallback buckets, used when Redis is absent or erroring —
/// so a Redis outage tightens this control rather than removing it (the same
/// stance as `middleware::fallback_allow`).
///
/// `consume` distinguishes the two uses: the rate buckets spend one unit per
/// attempt, while the bootstrap-failure GATE only reads the count (a correct
/// password must not spend the failure budget).
fn local_login_bucket(key: &str, consume: bool) -> u32 {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};
    static BUCKETS: OnceLock<Mutex<HashMap<String, (Instant, u32)>>> = OnceLock::new();
    let m = BUCKETS.get_or_init(|| Mutex::new(HashMap::new()));
    let window = Duration::from_secs(LOGIN_WINDOW_SECS as u64);
    let now = Instant::now();
    let mut map = match m.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    if map.len() > 10_000 {
        map.retain(|_, (start, _)| now.duration_since(*start) <= window);
    }
    let entry = map.entry(key.to_string()).or_insert((now, 0));
    if now.duration_since(entry.0) > window {
        *entry = (now, 0);
    }
    if consume {
        entry.1 += 1;
    }
    entry.1
}

/// One bucket. `true` = allowed.
async fn login_bucket_allows(
    state: &AppState,
    ns: &str,
    subject: &str,
    limit: i64,
) -> bool {
    if let Some(redis) = state.redis.as_ref() {
        match redis
            .check_named_limit(ns, subject, limit, LOGIN_WINDOW_SECS)
            .await
        {
            Ok(crate::cache::RateResult::Allowed { .. }) => return true,
            Ok(crate::cache::RateResult::Limited { .. }) => return false,
            Err(e) => {
                tracing::warn!(error = %e, ns, "login_limiter_degraded_using_local_buckets");
            }
        }
    }
    local_login_bucket(&format!("{ns}:{subject}"), true) <= limit as u32
}

/// Refuse the login outright when either bucket is exhausted.
///
/// Returns the 429 to send, or `None` to continue. Note the username bucket
/// is consumed for EVERY attempt, existing account or not — an attacker must
/// not be able to probe for free by naming accounts that do not exist.
async fn login_rate_refusal(
    state: &AppState,
    username: &str,
    ip: Option<&str>,
) -> Option<Response> {
    let user_key = username.trim().to_lowercase();
    let ip_ok = match ip {
        Some(ip) => login_bucket_allows(state, "login-ip", ip, LOGIN_IP_LIMIT).await,
        // No ConnectInfo: there is no IP to key on, so only the username
        // bucket applies. Not a bypass — the username bucket still binds.
        None => true,
    };
    let user_ok = login_bucket_allows(state, "login-user", &user_key, LOGIN_USER_LIMIT).await;
    if ip_ok && user_ok {
        return None;
    }
    tracing::warn!(
        user = %user_key,
        ip = %ip.unwrap_or("-"),
        ip_ok,
        user_ok,
        "auth_token_rate_limited"
    );
    let mut response = (
        StatusCode::TOO_MANY_REQUESTS,
        Json(json!({
            "detail": "Too many login attempts — try again shortly",
            "retry_after": LOGIN_WINDOW_SECS,
        })),
    )
        .into_response();
    response.headers_mut().insert(
        "Retry-After",
        LOGIN_WINDOW_SECS
            .to_string()
            .parse()
            .unwrap_or_else(|_| http::HeaderValue::from_static("60")),
    );
    Some(response)
}

/// Failed bootstrap-admin logins tolerated per [`LOGIN_WINDOW_SECS`] window.
/// Matches the five-strike rule `record_failed_login` applies to real rows.
const BOOTSTRAP_FAILURE_LIMIT: i64 = 5;

/// `true` while the env bootstrap admin still has failures left in this
/// window. Peeks WITHOUT consuming: a correct password must not be penalised
/// for a previous attacker's failures beyond the threshold itself.
async fn bootstrap_failures_remaining(state: &AppState, username: &str) -> bool {
    let key = username.trim().to_lowercase();
    if let Some(redis) = state.redis.as_ref() {
        match redis.get_string(&format!("noo:nl:login-fail:{key}")).await {
            Some(raw) => {
                if let Ok(n) = raw.parse::<i64>() {
                    return n < BOOTSTRAP_FAILURE_LIMIT;
                }
            }
            // No key = no failures recorded in this window.
            None => return true,
        }
    }
    // No Redis (or an unparseable value): read the local bucket the failure
    // path writes, so the gate still exists in degraded mode instead of
    // silently reopening.
    (local_login_bucket(&format!("login-fail:{key}"), false) as i64) < BOOTSTRAP_FAILURE_LIMIT
}

/// A bcrypt hash of a value nobody knows, verified against when the named
/// account does not exist.
///
/// Without it `/auth/token` returned in microseconds for an unknown user and
/// in ~100ms for a known one, which is a free account-enumeration oracle over
/// an endpoint that is public by necessity. Computed once per process.
fn decoy_hash() -> &'static str {
    static DECOY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    DECOY.get_or_init(|| {
        use rand::Rng;
        let mut b = [0u8; 32];
        rand::rng().fill_bytes(&mut b);
        bcrypt::hash(hex::encode(b), bcrypt::DEFAULT_COST)
            .unwrap_or_else(|_| "$2b$12$invalidinvalidinvalidinvalidinvalidinvalidinvalidinvalidin".into())
    })
}

#[derive(Deserialize)]
struct TokenRequest {
    username: String,
    password: String,
    /// Absent, or `password` (the OAuth2 form sends it): a password login.
    /// [`HOST_TICKET_GRANT`]: `password` carries a one-time host ticket.
    #[serde(default)]
    grant_type: Option<String>,
}

/// `grant_type` for a one-time login ticket minted on the controller host
/// (`noo_host_login_tickets`, migration 081). The ticket travels in the
/// `password` field, so the request shape is the ordinary login's.
pub(crate) const HOST_TICKET_GRANT: &str = "host_ticket";

/// POST /auth/token — Issue JWT token.
///
/// Validates username/password against:
///   1. DB-backed `noo_users` table (with account lockout)
///   2. The **bootstrap** env admin (`NOO_ADMIN_USER` / `NOO_ADMIN_PASSWORD`),
///      which is only consulted while `noo_users` holds no enabled admin —
///      see [`lookup_user_bootstrap_env`]. A successful bootstrap login seeds
///      the real row, which closes the door behind it.
///
/// If the user lookup itself FAILS (Postgres unreachable) this returns 503
/// and never reaches step 2: "unreachable" is not "absent", and letting an
/// outage re-open a standing admin credential turns downtime into privilege
/// escalation. With the DB down neither lockout nor audit works either, so
/// there is nothing safe to authenticate against.
///
/// With `grant_type=host_ticket` the `password` field is a one-time ticket
/// minted on the controller host instead ([`host_ticket_login`]): the
/// onboard wizard with no password to hand, and a lost-password recovery.
///
/// Returns a JWT with `sub`, `scopes`, `exp`, `iat` claims.
/// The console's session endpoints (`/auth/token`, `/api/auth/refresh`,
/// `/api/auth/logout`) answer a BROWSER only for the console's own pages.
///
/// Cookies ignore ports and SameSite counts `host:<other port>` as the same
/// site, so the Strict `noo_refresh` cookie rides along when a page served on
/// another port of this host (an add-on's UI) POSTs here. A form-style POST
/// needs no CORS preflight to take effect, so without this an add-on page
/// could log the console out (2026-11-01 on ctrl: a logout with no console
/// request before it), rotate its refresh, or log the browser into another
/// account (login CSRF, which plants a refresh cookie).
///
/// - `Sec-Fetch-Site` present (every current browser sends it): only
///   `same-origin` (or `none`, a navigation) is accepted; `same-site` (another
///   port of this host) and `cross-site` are refused.
/// - else `Origin` present: its host and port must be the request's `Host`.
/// - neither: not a browser (the CLI, a script, curl): accepted as before.
///
/// `Err` is the sentence the 403 carries.
pub(crate) fn session_origin_refusal(headers: &http::HeaderMap) -> Result<(), String> {
    let header = |n: &str| headers.get(n).and_then(|v| v.to_str().ok()).map(|v| v.trim().to_ascii_lowercase());
    if let Some(site) = header("sec-fetch-site") {
        return match site.as_str() {
            "same-origin" | "none" => Ok(()),
            other => Err(format!(
                "a {other} request cannot use the console's session: only the console's own pages may sign in, \
                 refresh or sign out"
            )),
        };
    }
    let Some(origin) = header("origin") else { return Ok(()) };
    let host = header("host").unwrap_or_default();
    match origin_authority(&origin) {
        Some(a) if !host.is_empty() && a == without_default_port(&host, origin.starts_with("https://")) => Ok(()),
        _ => Err(format!("a request from {origin} cannot use the console's session (only its own origin may)")),
    }
}

/// `host[:port]` of an `Origin`, the default port dropped; `None` for
/// `null` or anything that is not `http(s)://authority`.
fn origin_authority(origin: &str) -> Option<String> {
    let (https, rest) = if let Some(r) = origin.strip_prefix("https://") {
        (true, r)
    } else {
        (false, origin.strip_prefix("http://")?)
    };
    let authority = rest.split('/').next().filter(|a| !a.is_empty())?;
    Some(without_default_port(authority, https))
}

fn without_default_port(authority: &str, https: bool) -> String {
    let default = if https { ":443" } else { ":80" };
    authority.strip_suffix(default).unwrap_or(authority).to_string()
}

/// The 403 for [`session_origin_refusal`]: no cookie is set or cleared.
fn session_origin_forbidden(why: String) -> Response {
    (StatusCode::FORBIDDEN, Json(json!({"detail": why, "code": "cross_origin_session_request"}))).into_response()
}

/// The two request headers that say where a session call came from, for the
/// log line that makes the next incident provable.
fn origin_fields(headers: &http::HeaderMap) -> (String, String) {
    let h = |n: &str| headers.get(n).and_then(|v| v.to_str().ok()).unwrap_or("").chars().take(200).collect::<String>();
    (h("origin"), h("sec-fetch-site"))
}

async fn auth_token(
    State(state): State<Arc<AppState>>,
    peer: Option<axum::Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>>,
    headers: http::HeaderMap,
    // Accept both JSON and form-urlencoded (OAuth2 form)
    body: axum::body::Bytes,
) -> Response {
    if let Err(why) = session_origin_refusal(&headers) {
        let (origin, site) = origin_fields(&headers);
        tracing::warn!(origin = %origin, sec_fetch_site = %site, "auth_token refused: {why}");
        return session_origin_forbidden(why);
    }
    // Parse as form-urlencoded first (OAuth2 standard), fall back to JSON
    let creds: TokenRequest = if let Ok(form) = serde_urlencoded::from_bytes::<TokenRequest>(&body) {
        form
    } else if let Ok(json_body) = serde_json::from_slice::<TokenRequest>(&body) {
        json_body
    } else {
        return (StatusCode::BAD_REQUEST,
            Json(json!({"detail": "Invalid request body"}))).into_response();
    };

    // Client IP for audit attribution (brute-force / credential-stuffing).
    let peer_ip = peer.map(|axum::Extension(axum::extract::ConnectInfo(a))| a.ip().to_string());
    let (ua, ip) = extract_client_meta(&headers, peer_ip.as_deref());

    // per-IP AND per-username buckets, consumed before any DB work or
    // bcrypt. Keyed on the same `ip` the audit rows use — which is the
    // socket peer unless a TRUSTED proxy forwarded it, so the key is not
    // attacker-chosen.
    if let Some(refusal) = login_rate_refusal(&state, &creds.username, ip.as_deref()).await {
        return refusal;
    }

    // Any other `grant_type` (absent, `password`, or a value an OAuth2
    // client sends by habit) is the password login, as it always was.
    if creds.grant_type.as_deref().map(str::trim) == Some(HOST_TICKET_GRANT) {
        return host_ticket_login(&state, &creds.username, &creds.password, ua.as_deref(), ip.as_deref()).await;
    }

    // 1. Try DB user lookup. A lookup ERROR is fatal to the request — it
    //    must not fall through to the bootstrap credential.
    let db_user = match lookup_user_db(&state.db, &creds.username).await {
        Ok(u) => u,
        Err(e) => {
            tracing::error!(
                error = %e,
                user = %creds.username,
                "auth_user_lookup_failed_refusing_login"
            );
            return (StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"detail": "Auth backend unavailable"}))).into_response();
        }
    };

    // 2. Bootstrap env admin — gated on there being no enabled admin yet.
    let mut used_bootstrap = false;
    let user = match db_user {
        Some(u) => Some(u),
        None => {
            let u = lookup_user_bootstrap_env(&state.db, &creds.username).await;
            used_bootstrap = u.is_some();
            u
        }
    };

    let user = match user {
        Some(u) => u,
        None => {
            // verify against a decoy hash so an unknown username costs
            // the same wall-clock time as a known one. Without this the
            // endpoint answers "does this account exist?" for free.
            let _ = bcrypt::verify(&creds.password, decoy_hash());
            audit_auth(&state.db, crate::audit::AuditKind::AuthFailure, &creds.username, "user_not_found", ip.as_deref()).await;
            return (StatusCode::UNAUTHORIZED,
                Json(json!({
                    "detail": "Incorrect username or password",
                }))).into_response();
        }
    };

    // Check disabled / locked
    if user.disabled {
        audit_auth(&state.db, crate::audit::AuditKind::AuthFailure, &creds.username, "account_locked", ip.as_deref()).await;
        return (StatusCode::UNAUTHORIZED,
            Json(json!({"detail": "Incorrect username or password"}))).into_response();
    }

    // the bootstrap admin's lockout. Checked here rather than at the top
    // because `used_bootstrap` is only known after the lookup — and it must
    // be checked BEFORE bcrypt, or the brake is only a log line.
    if used_bootstrap
        && !bootstrap_failures_remaining(&state, &creds.username).await
    {
        tracing::warn!(
            user = %creds.username,
            "bootstrap_admin_login_locked_too_many_failures"
        );
        audit_auth(&state.db, crate::audit::AuditKind::AuthFailure, &creds.username, "account_locked", ip.as_deref()).await;
        return (StatusCode::TOO_MANY_REQUESTS,
            Json(json!({"detail": "Too many login attempts — try again shortly"}))).into_response();
    }

    // Verify password (bcrypt). A malformed stored hash is a FAILED login
    // and an operator alert, never a plaintext string compare: the old
    // fallback turned a storage mistake (a row written unhashed by a manual
    // insert or an old script) into an authentication bypass, in
    // non-constant time.
    let password_ok = match bcrypt::verify(&creds.password, &user.hashed_password) {
        Ok(valid) => valid,
        Err(e) => {
            tracing::error!(
                username = %creds.username,
                error = %e,
                "stored password hash is not a valid bcrypt hash — refusing the login; reset it with `noo security user set-password <username>`"
            );
            false
        }
    };

    if !password_ok {
        audit_auth(&state.db, crate::audit::AuditKind::AuthFailure, &creds.username, "bad_password", ip.as_deref()).await;
        // `record_failed_login` is an UPDATE on `noo_users`, so it is a
        // no-op for the env bootstrap admin — that identity had NO failure
        // counting and NO lockout of any kind while no row existed. Count its
        // failures in the shared bucket instead, so the one credential that
        // is guessable from the outside is not the one with no brake. The
        // bucket is consumed on failure only; a correct password is free.
        if used_bootstrap {
            let _ = login_bucket_allows(
                &state,
                "login-fail",
                &creds.username.trim().to_lowercase(),
                BOOTSTRAP_FAILURE_LIMIT,
            )
            .await;
        }
        if strike_outcome(&record_failed_login(&state.db, &creds.username).await)
            == StrikeOutcome::Unrecorded
        {
            return (StatusCode::TOO_MANY_REQUESTS,
                Json(json!({"detail": "Too many login attempts — try again shortly"}))).into_response();
        }
        return (StatusCode::UNAUTHORIZED,
            Json(json!({
                "detail": "Incorrect username or password",
            }))).into_response();
    }

    // Success — issue JWT (access) + refresh cookie.
    audit_auth(&state.db, crate::audit::AuditKind::AuthSuccess, &creds.username, "ok", ip.as_deref()).await;
    let _ = record_successful_login(&state.db, &creds.username).await; // logged inside

    // Bootstrap self-close: the first successful env-admin login materialises
    // a real `noo_users` row. From the next login on, the account is
    // DB-governed (lockout, `disabled`, scope edits, password change) and
    // `lookup_user_bootstrap_env` refuses because an enabled admin now
    // exists. The env var may then be removed at leisure.
    if used_bootstrap {
        seed_bootstrap_admin(&state.db, &user).await;
    }

    issue_login(&state, &user, ua.as_deref(), ip.as_deref()).await
}

/// The login answer: an access token, and a refresh token stored and set
/// as the cookie. Shared by the password login and the host ticket.
async fn issue_login(state: &AppState, user: &UserRecord, ua: Option<&str>, ip: Option<&str>) -> Response {
    let (access_token, expires_in) = match issue_access_token(user) {
        Ok(t) => t,
        Err(e) => return token_issue_response(e, "auth_token"),
    };

    // Issue + persist a refresh token. If storage fails, fall back to
    // returning just the access token (caller can still operate, just
    // re-prompts at the access-token TTL).
    let raw_refresh = auth_refresh::generate_raw_token();
    let refresh_ttl_days = auth_refresh::refresh_ttl_days();
    let refresh_expires_at = jiff::Timestamp::now() + jiff::SignedDuration::from_hours(refresh_ttl_days * 24);
    let stored = auth_refresh::store_token(
        &state.db,
        &user.username,
        &raw_refresh,
        refresh_expires_at,
        ua,
        ip,
        None, // fresh login, no rotation chain
        None, // and no perspective
    )
    .await;
    if let Err(e) = &stored {
        tracing::warn!(error = %e, "refresh_token_store_failed_returning_access_only");
        return Json(json!({
            "access_token": access_token,
            "token_type": "bearer",
            "expires_in": expires_in,
        })).into_response();
    }

    // Build the Set-Cookie header for the refresh.
    let cookie = auth_refresh::build_refresh_cookie(&raw_refresh, refresh_ttl_days);
    let jar = CookieJar::new().add(cookie);

    (
        jar,
        Json(json!({
            "access_token": access_token,
            "token_type": "bearer",
            "expires_in": expires_in,
            "refresh_ttl_days": refresh_ttl_days,
        })),
    ).into_response()
}

/// Spend a host ticket: `Some(purpose)` exactly once, for the account it
/// names, before it expires; `None` otherwise. One conditional UPDATE, so
/// two concurrent presentations cannot both win.
pub(crate) async fn spend_host_ticket(db: &sqlx::PgPool, ticket: &str, username: &str) -> Result<Option<String>, sqlx::Error> {
    let hash = auth_refresh::hash_token(ticket.trim());
    let row: Option<(String,)> = sqlx::query_as(
        "UPDATE noo_host_login_tickets SET used_at = now() \
         WHERE token_hash = $1 AND username = $2 AND used_at IS NULL AND expires_at > now() \
         RETURNING purpose",
    )
    .bind(&hash)
    .bind(username)
    .fetch_optional(db)
    .await?;
    Ok(row.map(|(p,)| p))
}

/// The one-time host ticket exchange (`grant_type=host_ticket`).
///
/// The ticket was minted on the controller host by `noo` (the onboard
/// wizard, or `noo security admin-password reset`), which wrote its sha256
/// into `noo_host_login_tickets` through the database's own superuser —
/// host-level access, the same that can rewrite `noo_users`. Spending it is
/// ONE conditional UPDATE, so a ticket logs in once, before it expires, for
/// the account it names, and never twice under a race.
///
/// What it buys is that account's ordinary login, nothing more: an
/// account that does not exist is refused (except the bootstrap env admin,
/// under the same gate a password login uses), a disabled account is
/// refused, and a LOCKED one is not — the lockout brakes password guessing,
/// and a ticket is not a guess. Every outcome is audited, as
/// `host_ticket:<purpose>` on success.
async fn host_ticket_login(
    state: &AppState,
    username: &str,
    ticket: &str,
    ua: Option<&str>,
    ip: Option<&str>,
) -> Response {
    let refused = || {
        (StatusCode::UNAUTHORIZED,
            Json(json!({"detail": "host ticket refused: unknown, expired, already used, or for another account"})))
            .into_response()
    };
    let purpose = match spend_host_ticket(&state.db, ticket, username).await {
        Ok(Some(p)) => p,
        Ok(None) => {
            audit_auth(&state.db, crate::audit::AuditKind::AuthFailure, username, "host_ticket_refused", ip).await;
            return refused();
        }
        Err(e) => {
            tracing::error!(error = %e, user = %username, "host_ticket_lookup_failed_refusing_login");
            return (StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"detail": "Auth backend unavailable"}))).into_response();
        }
    };
    let db_user = match lookup_user_db(&state.db, username).await {
        Ok(u) => u,
        Err(e) => {
            tracing::error!(error = %e, user = %username, "auth_user_lookup_failed_refusing_login");
            return (StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"detail": "Auth backend unavailable"}))).into_response();
        }
    };
    let (user, used_bootstrap) = match db_user {
        Some(mut u) => {
            // `lookup_user_db` folds a lockout into `disabled`; the ticket
            // honours `disabled` itself and nothing else.
            let disabled: Option<bool> = crate::repo::users::disabled_flag(&state.db, username)
                .await
                .unwrap_or(Some(true));
            if disabled.unwrap_or(true) {
                audit_auth(&state.db, crate::audit::AuditKind::AuthFailure, username, "account_disabled", ip).await;
                return refused();
            }
            u.disabled = false;
            (u, false)
        }
        None => match lookup_user_bootstrap_env(&state.db, username).await {
            Some(u) => (u, true),
            None => {
                audit_auth(&state.db, crate::audit::AuditKind::AuthFailure, username, "user_not_found", ip).await;
                return refused();
            }
        },
    };
    let outcome = format!("host_ticket:{purpose}");
    tracing::warn!(user = %username, purpose = %purpose, "login with a one-time HOST ticket (minted on the controller)");
    audit_auth(&state.db, crate::audit::AuditKind::AuthSuccess, username, &outcome, ip).await;
    let _ = record_successful_login(&state.db, username).await; // logged inside
    if used_bootstrap {
        seed_bootstrap_admin(&state.db, &user).await;
    }
    issue_login(state, &user, ua, ip).await
}

/// POST /auth/refresh — Exchange the refresh cookie for a new access
/// token + a rotated refresh cookie.
///
/// Detection rule: if the presented refresh is *already revoked*, that's
/// a strong signal the chain has been stolen (the legitimate user's
/// rotation already retired this token, so something else is presenting
/// it). Revoke every live refresh for the user as a defensive sweep.
///
/// **The rotation is one conditional statement**.
/// This used to read the row, decide, then mint, store and revoke — four
/// statements with nothing holding the row across them, so two concurrent
/// presentations of the same cookie both read `revoked_at IS NULL`, both
/// got an access token, and both stored a rotated child. The detector
/// above never fired, because neither reader had seen the other's revoke;
/// the stolen-cookie race that rotation exists to catch was the one case
/// it could not catch. Now `auth_refresh::claim_token` spends the token in
/// the same `UPDATE … WHERE revoked_at IS NULL RETURNING …` that reads it,
/// inside a transaction: the second caller blocks on the row, loses the
/// predicate when the first commits, and takes the replay path — chain
/// swept, `critical` audit row, 401.
///
/// The claim is also the LAST thing that can fail benignly: the user lookup
/// and the JWT mint happen before it, so a database blip or an unmintable
/// token refuses the request without spending the caller's refresh. Only the
/// INSERT of the replacement follows the claim, and it shares the claim's
/// transaction — the old row's revocation and its child land together or not
/// at all.
async fn auth_refresh_handler(
    State(state): State<Arc<AppState>>,
    peer: Option<axum::Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>>,
    headers: http::HeaderMap,
    jar: CookieJar,
) -> Response {
    let (origin, site) = origin_fields(&headers);
    if let Err(why) = session_origin_refusal(&headers) {
        tracing::warn!(origin = %origin, sec_fetch_site = %site, "auth_refresh refused: {why}");
        return session_origin_forbidden(why);
    }
    tracing::info!(origin = %origin, sec_fetch_site = %site, cookie = jar.get(auth_refresh::REFRESH_COOKIE_NAME).is_some(), "auth_refresh");
    let raw_token = match jar.get(auth_refresh::REFRESH_COOKIE_NAME) {
        Some(c) => c.value().to_string(),
        None => {
            return (StatusCode::UNAUTHORIZED,
                Json(json!({"detail": "Missing refresh cookie"}))).into_response();
        }
    };

    // Client IP for audit attribution (reused for the rotated-token record below).
    let peer_ip = peer.map(|axum::Extension(axum::extract::ConnectInfo(a))| a.ip().to_string());
    let (ua, ip) = extract_client_meta(&headers, peer_ip.as_deref());

    match rotate_refresh(&state.db, &raw_token, ua.as_deref(), ip.as_deref()).await {
        Rotation::Rotated { access_token, expires_in, new_raw } => {
            // A cookie minted before the `noo-rt-` prefix
            // verified and is now rotated onto a prefixed one. Count it: the
            // evidence the bare form can be refused. Same family as #585.
            if !raw_token.starts_with(auth_refresh::REFRESH_TOKEN_PREFIX) {
                let labels = std::collections::HashMap::from([("lane".to_string(), "refresh_token_unprefixed".to_string())]);
                state.metrics.inc_counter("noo_legacy_lane_uses_total", Some(&labels), 1).await;
            }
            let cookie = auth_refresh::build_refresh_cookie(&new_raw, auth_refresh::refresh_ttl_days());
            let jar = CookieJar::new().add(cookie);
            (
                jar,
                Json(json!({
                    "access_token": access_token,
                    "token_type": "bearer",
                    "expires_in": expires_in,
                })),
            )
                .into_response()
        }
        Rotation::Replay => (
            StatusCode::UNAUTHORIZED,
            Json(json!({"detail": "Refresh token already used (suspected reuse)"})),
        )
            .into_response(),
        // 409, not 401: the caller is not unauthenticated, it lost a race
        // with itself. A 401 here is what used to log the person out of
        // every session for a benign double-refresh. `Retry-After: 0`
        // because the winning rotation has already landed — the cookie jar
        // is shared across tabs, so the retry presents the successor.
        Rotation::Contended => (
            StatusCode::CONFLICT,
            [("Retry-After", "0")],
            Json(json!({
                "detail": "Refresh already rotated by another tab — retry with the current cookie",
                "retry": true,
            })),
        )
            .into_response(),
        Rotation::Refused(detail) => {
            (StatusCode::UNAUTHORIZED, Json(json!({"detail": detail}))).into_response()
        }
        Rotation::Unavailable(detail) => {
            (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"detail": detail}))).into_response()
        }
        Rotation::Failed(detail) => {
            (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"detail": detail}))).into_response()
        }
        Rotation::Issue(e) => token_issue_response(e, "auth_refresh"),
    }
}

/// The outcome of one refresh presentation. Separated from the HTTP shell so
/// the rotation rule — the part that has to hold under concurrency — is
/// callable from a test without an axum stack (see `refresh_rotation_tests`).
enum Rotation {
    Rotated { access_token: String, expires_in: i64, new_raw: String },
    /// The token was already spent and the chain is not trustworthy.
    /// Chain already swept, `critical` audit row already written.
    Replay,
    /// The token was already spent, but by a rotation that happened moments
    /// ago whose replacement nobody has used — two tabs, not a thief. No
    /// sweep, no audit row; the caller retries and rides the successor.
    Contended,
    Refused(&'static str),
    Unavailable(&'static str),
    Failed(&'static str),
    Issue(TokenIssueError),
}

/// Rotate a presented refresh token. See `auth_refresh_handler` for why the
/// claim is a single conditional statement.
///
/// Order matters, and not only for tidiness. Everything that needs a second
/// database connection — the user lookup, the admin census behind the
/// bootstrap-env fallback — happens BEFORE the transaction opens, and the
/// transaction then does exactly two statements on the one connection it
/// holds: claim, then insert the child. Holding a pooled connection while
/// asking the same pool for another is how a burst of concurrent refreshes
/// deadlocks a small pool against itself, and a refresh burst is precisely
/// what a browser does when several tabs wake at once.
///
/// Nothing before the claim writes anything, so the work done for a loser is
/// a wasted JWT mint and no more: the claim is the only authority on who
/// spent the token.
async fn rotate_refresh(
    db: &sqlx::PgPool,
    raw_token: &str,
    ua: Option<&str>,
    ip: Option<&str>,
) -> Rotation {
    // Non-authoritative read, to learn whose token this is. The decision is
    // the claim below; this only tells us which user to resolve, and lets an
    // obvious replay skip the transaction entirely.
    let seen = match auth_refresh::lookup_token(db, raw_token).await {
        Ok(Some(r)) => r,
        Ok(None) => {
            // Never existed: a forgery, or a row pruned long after expiry.
            // No chain to sweep, so no audit row either.
            return Rotation::Refused("Invalid refresh token");
        }
        Err(e) => {
            tracing::error!(error = %e, "refresh_lookup_failed");
            return Rotation::Failed("Auth lookup failed");
        }
    };

    // Theft detection: a token presented after it was spent.
    if seen.revoked_at.is_some() {
        return spent_token(db, &seen.user_id, &seen.id, ip).await;
    }

    if seen.expires_at < jiff::Timestamp::now() {
        // Spend it on the way out — it is dead either way, and leaving live
        // rows behind means the replay sweep has nothing to catch later.
        let _ = auth_refresh::revoke_token(db, &seen.id).await;
        return Rotation::Refused("Refresh token expired");
    }

    // Look up the user to get scopes (may have changed since issuance).
    // A lookup failure refuses the refresh rather than falling through to
    // the bootstrap credential (see `auth_token`), and leaves the token
    // alone: a database blip must not cost the caller a usable refresh.
    let db_user = match lookup_user_db(db, &seen.user_id).await {
        Ok(u) => u,
        Err(e) => {
            tracing::error!(error = %e, "refresh_user_lookup_failed");
            return Rotation::Unavailable("Auth backend unavailable");
        }
    };
    let resolved = match db_user {
        Some(u) => Some(u),
        None => lookup_user_bootstrap_env(db, &seen.user_id).await,
    };
    let user = match resolved {
        Some(u) if !u.disabled => u,
        Some(_) => {
            let _ = auth_refresh::revoke_token(db, &seen.id).await;
            return Rotation::Refused("User disabled");
        }
        None => {
            let _ = auth_refresh::revoke_token(db, &seen.id).await;
            return Rotation::Refused("User no longer exists");
        }
    };

    let (access_token, expires_in) = match issue_access_token(&user) {
        Ok(t) => t,
        // Before the claim, so an unmintable JWT is not a reason to log the
        // user out of a working session.
        Err(e) => return Rotation::Issue(e),
    };

    let mut tx = match db.begin().await {
        Ok(t) => t,
        Err(e) => {
            tracing::error!(error = %e, "refresh_tx_begin_failed");
            return Rotation::Failed("Refresh rotation failed");
        }
    };

    // THE CLAIM. One conditional statement reads the row
    // and spends it: `UPDATE … WHERE revoked_at IS NULL RETURNING …`. A second
    // caller presenting the same token blocks on this row until we commit,
    // then re-evaluates the predicate and gets nothing back.
    let claimed = match auth_refresh::claim_token(&mut tx, raw_token).await {
        Ok(auth_refresh::Claim::Won(r)) => r,
        Ok(auth_refresh::Claim::AlreadySpent { id, user_id }) => {
            // The losing side of a concurrent rotation, or a replay that
            // arrived between the read above and here. Same event, same
            // response. Roll back first: the sweep must touch rows this
            // transaction never locked, including the winner's fresh child.
            let _ = tx.rollback().await;
            return spent_token(db, &user_id, &id, ip).await;
        }
        Ok(auth_refresh::Claim::Unknown) => {
            let _ = tx.rollback().await;
            return Rotation::Refused("Invalid refresh token");
        }
        Err(e) => {
            tracing::error!(error = %e, "refresh_claim_failed");
            return Rotation::Failed("Refresh rotation failed");
        }
    };

    // i538 "View as": the claimed row's perspective, read on THIS connection.
    // A live one is inherited by the child row and the access token is the
    // perspective token, narrowed from the account's live role; an ended one,
    // or one past its cap, leaves a real token and a clean child. Minted
    // before the commit, so an unmintable token still spends nothing.
    let carry = match crate::perspective::carried(&mut tx, claimed.perspective_id.as_deref(), &user.username).await {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "refresh_perspective_read_failed");
            return Rotation::Failed("Refresh rotation failed");
        }
    };
    let (access_token, expires_in, inherit) = match &carry {
        crate::perspective::Carry::Live(prs) => {
            let role = crate::perspective::narrow_role(user.role, &prs.dims);
            match issue_perspective_token(&user, role, prs) {
                Ok((t, e)) => (t, e, Some(prs.id.clone())),
                Err(e) => return Rotation::Issue(e),
            }
        }
        crate::perspective::Carry::Real | crate::perspective::Carry::End(..) => (access_token, expires_in, None),
    };

    let new_raw = auth_refresh::generate_raw_token();
    let new_expires =
        jiff::Timestamp::now() + jiff::SignedDuration::from_hours(auth_refresh::refresh_ttl_days() * 24);
    if let Err(e) = auth_refresh::store_token(
        &mut *tx,
        &user.username,
        &new_raw,
        new_expires,
        ua,
        ip,
        Some(claimed.id.clone()),
        inherit,
    )
    .await
    {
        tracing::error!(error = %e, "refresh_rotate_store_failed");
        return Rotation::Failed("Refresh rotation failed");
    }

    // The revocation of the old row and the birth of its child land together
    // or not at all — a rollback here leaves the caller's token still usable.
    if let Err(e) = tx.commit().await {
        tracing::error!(error = %e, "refresh_rotate_commit_failed");
        return Rotation::Failed("Refresh rotation failed");
    }

    // A perspective past its cap, or whose dimensions this gateway cannot
    // read, ends now, after the commit, on the pool (never while this
    // rotation holds its connection).
    if let crate::perspective::Carry::End(id, reason) = &carry {
        if let Err(e) = crate::perspective::end(db, id, *reason).await {
            tracing::warn!(perspective = %id, error = %e, "perspective could not be ended at refresh");
        }
    }

    Rotation::Rotated { access_token, expires_in, new_raw }
}

/// A spent refresh token was presented again. Decide whether that is a
/// stolen chain or two of the person's own tabs, and respond accordingly.
///
/// One helper because the two ways to get here — the pre-claim read and
/// losing the claim — are the same event, and a second copy of this is a
/// second place to forget the sweep.
///
/// **Why the grace window exists.** The cookie is single-use, so two tabs
/// whose access tokens expire in the same second both present it and the
/// loser trips theft detection: `revoke_all_for_user` logs the person out
/// of every session for a benign double-refresh. The browser side of this
/// is a `navigator.locks` mutex (#152, `ui/packages/api/src/auth.ts`), but
/// Web Locks is absent on older Safari and in some worker contexts, and a
/// mutex that is sometimes there cannot be the only control. The server
/// can decide it exactly, from `revoked_at` and the successor's state —
/// see `auth_refresh::Succession::is_benign_double_refresh` for the three
/// conditions and what each one rules out.
///
/// The successor is NOT returned, because it cannot be: only its sha256 is
/// stored, and the raw value exists in the winner's cookie jar and nowhere
/// else. A thief inside the window therefore gets a `409` and no session.
/// The loser gets the same `409` and succeeds on retry, because the cookie
/// jar is shared across the tabs of one browser.
async fn spent_token(
    db: &sqlx::PgPool,
    user_id: &str,
    token_id: &str,
    ip: Option<&str>,
) -> Rotation {
    // A read failure must NOT quietly become "benign": fall through to the
    // sweep, which is the safe direction when the chain cannot be inspected.
    let succession = auth_refresh::successor_state(db, token_id, user_id)
        .await
        .unwrap_or_else(|e| {
            tracing::error!(error = %e, "refresh_succession_read_failed");
            None
        });
    if let Some(s) = succession {
        if s.is_benign_double_refresh(auth_refresh::refresh_grace()) {
            // Logged, not audited. One row per double-refresh would be
            // steady background noise in the same table and at the same
            // event type as the real thing, which is how the real one stops
            // being noticed.
            tracing::warn!(
                user = %user_id,
                token_id = %token_id,
                spent_secs_ago = ?s.spent_secs_ago,
                "refresh_token_contended_within_grace_window"
            );
            return Rotation::Contended;
        }
    }
    tracing::warn!(
        user = %user_id,
        token_id = %token_id,
        succession = ?succession,
        "refresh_token_replay_detected_revoking_all_chains"
    );
    let _ = auth_refresh::revoke_all_for_user(db, user_id).await;
    audit_auth(db, crate::audit::AuditKind::AuthFailure, user_id, "refresh_replay", ip).await;
    Rotation::Replay
}

#[cfg(test)]
#[path = "core/refresh_rotation_tests.rs"]
mod refresh_rotation_tests;

/// POST /auth/logout — Revoke the presented refresh cookie + clear it
/// from the browser. Idempotent.
async fn auth_logout_handler(
    State(state): State<Arc<AppState>>,
    headers: http::HeaderMap,
    jar: CookieJar,
) -> Response {
    let (origin, site) = origin_fields(&headers);
    if let Err(why) = session_origin_refusal(&headers) {
        tracing::warn!(origin = %origin, sec_fetch_site = %site, "auth_logout refused: {why}");
        return session_origin_forbidden(why);
    }
    tracing::info!(origin = %origin, sec_fetch_site = %site, cookie = jar.get(auth_refresh::REFRESH_COOKIE_NAME).is_some(), "auth_logout");
    // Whose session is this? The refresh cookie names the account (browser);
    // a CLI logout has no cookie but presents the bearer it is giving up.
    let mut account: Option<String> = None;
    if let Some(c) = jar.get(auth_refresh::REFRESH_COOKIE_NAME) {
        let raw = c.value().to_string();
        if let Ok(Some(rec)) = auth_refresh::lookup_token(&state.db, &raw).await {
            // i538: a perspective lives on the session, so logout ends it.
            if let Some(pid) = rec.perspective_id.as_deref() {
                let _ = crate::perspective::end(&state.db, pid, crate::perspective::EndReason::Logout).await;
            }
            let _ = auth_refresh::revoke_token(&state.db, &rec.id).await;
            audit_auth(&state.db, crate::audit::AuditKind::AuthLogout, &rec.user_id, "ok", None).await;
            account = Some(rec.user_id);
        }
    }
    if account.is_none() {
        let secret = jwt_secret();
        if !crate::auth::jwt_secret_is_insecure(&secret) {
            if let Some(Ok(claims)) = headers
                .get(http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
                .map(|t| verify_token(t, &secret))
            {
                if let Some(prs) = claims.prs.as_ref() {
                    let _ = crate::perspective::end(&state.db, &prs.id, crate::perspective::EndReason::Logout).await;
                }
                audit_auth(&state.db, crate::audit::AuditKind::AuthLogout, crate::auth::account_of(&claims.sub), "ok", None).await;
                account = Some(crate::auth::account_of(&claims.sub).to_string());
            }
        }
    }
    if let Some(account) = account {
        // The not-before floor kills the bearer this person is logging out
        // of (the access token used to live on for up to 15 minutes), the
        // refresh chains are left to the cookie revoke above, and every open
        // socket for the account closes with 4401 — a WebSocket
        // authenticates only at its handshake, and the floor stops it
        // reconnecting with the same JWT.
        let raised = crate::session_floor::raise(&state, &account, crate::session_floor::Reason::Logout).await;
        let closed = state.alert_hub.end_sessions(&account);
        tracing::info!(user_id = %account, sockets = closed, floor_shared = raised.shared, "auth_logout ended open sockets");
    }
    let clear = auth_refresh::build_clear_cookie();
    let jar = CookieJar::new().add(clear);
    (jar, Json(json!({"ok": true}))).into_response()
}

/// GET /auth/me — Return current user from JWT.
///
/// Decodes the Authorization: Bearer <token> header, looks up the user
/// in DB/env, and returns user info. Mirrors Python `auth_router.py::read_users_me()`.
/// No token, a bad or expired one, one under the session floor, and one for
/// a disabled or erased account are all the one 401 (`auth::unauthenticated`).
async fn auth_me(
    State(state): State<Arc<AppState>>,
    headers: http::HeaderMap,
) -> impl IntoResponse {
    let secret = jwt_secret();
    // this used to check only `is_empty()`, so with NOO_JWT_SECRET
    // unset it VERIFIED the presented token against the public placeholder
    // `dev-secret-change-in-production` — anyone could mint a bearer for any
    // subject and /auth/me would confirm it, while every other route
    // (`require_any_auth` → `jwt_secret_is_insecure`) refused. Same predicate
    // as the middleware now, so there is one answer to "is this secret
    // usable", not two.
    if crate::auth::jwt_secret_is_insecure(&secret) {
        crate::auth::warn_insecure_jwt();
        return (StatusCode::UNAUTHORIZED,
            Json(json!({"detail": "Auth not configured"}))).into_response();
    }

    // Extract Bearer token
    let token = headers
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|s| s.to_string());

    let token = match token {
        Some(t) => t,
        None => {
            return crate::auth::unauthenticated();
        }
    };

    // Decode JWT
    let claims = match verify_token(&token, &secret) {
        Ok(c) => c,
        Err(_) => {
            return crate::auth::unauthenticated();
        }
    };

    // Same floor `require_any_auth` applies: a token issued before the
    // account was disabled/demoted/logged out is not an identity.
    if crate::session_floor::refuses(&state, &claims.sub, &token).await {
        return crate::auth::unauthenticated();
    }

    // Look up user for full details (scopes may have changed since token was
    // issued). On lookup failure, say so — do not fall through to the
    // bootstrap credential, and do not report stale claims as current truth.
    let db_user = match lookup_user_db(&state.db, &claims.sub).await {
        Ok(u) => u,
        Err(e) => {
            tracing::error!(error = %e, "auth_me_user_lookup_failed");
            return (StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"detail": "Auth backend unavailable"}))).into_response();
        }
    };
    let user = match db_user {
        Some(u) => Some(u),
        None => lookup_user_bootstrap_env(&state.db, &claims.sub).await,
    };

    match user {
        Some(u) if !u.disabled => {
            // i538: a perspective token is answered as the perspective, from
            // the LIVE role, and only while its row is live.
            let seen = match claims.prs.as_ref() {
                None => None,
                Some(prs) => match crate::perspective::admit(&state.db, &claims.sub, prs).await {
                    Ok(started_at) => Some((prs, started_at)),
                    Err(why) => return crate::perspective::refusal_response(why),
                },
            };
            Json(me_answer(&u, seen)).into_response()
        }
        // A disabled account, or one that no longer exists (deleted after
        // the token was issued): the token's claims are not a live identity.
        // Both are the one 401 (`auth::unauthenticated`), the same answer as
        // no token or a bad one, so /auth/me cannot be asked which accounts
        // exist or are disabled.
        Some(_) | None => crate::auth::unauthenticated(),
    }
}

/// The `/auth/me` body. Without a perspective it is the account as stored.
/// Under one, `role` is the narrowed role (from the live role), `scopes` are
/// what that role expands to, and `perspective` names it — `{id, dims,
/// started_at}`, never `cap_at`.
fn me_answer(u: &UserRecord, seen: Option<(&crate::perspective::PrsClaim, jiff::Timestamp)>) -> Value {
    match seen {
        None => json!({
            "username": u.username,
            "disabled": u.disabled,
            "scopes": u.scopes,
            "role": u.role.as_str(),
        }),
        Some((prs, started_at)) => {
            let role = crate::perspective::narrow_role(u.role, &prs.dims);
            json!({
                "username": u.username,
                "disabled": u.disabled,
                "scopes": role.legacy_scopes(),
                "role": role.as_str(),
                "perspective": crate::perspective::view(&prs.id, &prs.dims, started_at),
            })
        }
    }
}

// ── "View as" (i538) ─────────────────────────────────────────

/// The session a perspective route acts on: the verified bearer (the same
/// checks as `/auth/me`: the shared insecure-secret predicate, the
/// signature, the session floor), which must be a plain person-session
/// token of an enabled account, and the live refresh row the HttpOnly
/// cookie names, which must be that account's. No live row is a 401: a
/// perspective belongs to a session, and there is none to put it on.
async fn perspective_session(
    state: &AppState,
    headers: &http::HeaderMap,
    jar: &CookieJar,
) -> Result<(crate::auth::Claims, crate::perspective::SessionRow, UserRecord), Response> {
    if let Err(why) = session_origin_refusal(headers) {
        return Err(session_origin_forbidden(why));
    }
    let unauthorized = |detail: &str| (StatusCode::UNAUTHORIZED, Json(json!({"detail": detail}))).into_response();
    let secret = jwt_secret();
    if crate::auth::jwt_secret_is_insecure(&secret) {
        crate::auth::warn_insecure_jwt();
        return Err(unauthorized("Auth not configured"));
    }
    let Some(token) = headers
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    else {
        return Err(crate::auth::unauthenticated());
    };
    let Ok(claims) = verify_token(token, &secret) else {
        return Err(crate::auth::unauthenticated());
    };
    if crate::session_floor::refuses(state, &claims.sub, token).await {
        return Err(crate::auth::unauthenticated());
    }
    if let Err(r) = crate::perspective::plain_session(&claims) {
        return Err(r.into_response());
    }
    let unavailable = || (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"detail": "Auth backend unavailable"}))).into_response();
    // A real, enabled account: a subject with no `noo_users` row (the
    // bootstrap env admin, a kiosk, a peer) has no session to narrow.
    let user = match lookup_user_db(&state.db, &claims.sub).await {
        Ok(Some(u)) if !u.disabled => u,
        Ok(_) => return Err(crate::auth::unauthenticated()),
        Err(e) => {
            tracing::error!(error = %e, "perspective_user_lookup_failed");
            return Err(unavailable());
        }
    };
    let Some(cookie) = jar.get(auth_refresh::REFRESH_COOKIE_NAME) else {
        return Err(unauthorized(crate::perspective::NEEDS_SESSION));
    };
    match crate::perspective::session_row(&state.db, cookie.value(), &claims.sub).await {
        Ok(Some(row)) => Ok((claims, row, user)),
        Ok(None) => Err(unauthorized(crate::perspective::NEEDS_SESSION)),
        Err(e) => {
            tracing::error!(error = %e, "perspective_session_lookup_failed");
            Err(unavailable())
        }
    }
}

/// A perspective token and the perspective it names. Never `cap_at`.
fn perspective_answer(user: &UserRecord, started: &crate::perspective::Started) -> Response {
    match issue_perspective_token(user, started.role, &started.claim()) {
        Ok((access_token, expires_in)) => Json(json!({
            "access_token": access_token,
            "token_type": "bearer",
            "expires_in": expires_in,
            "perspective": started.view(),
        }))
        .into_response(),
        Err(e) => token_issue_response(e, "auth_perspective"),
    }
}

/// A real access token for the account, after Back to me.
fn real_session_answer(user: &UserRecord) -> Response {
    match issue_access_token(user) {
        Ok((access_token, expires_in)) => Json(json!({
            "access_token": access_token,
            "token_type": "bearer",
            "expires_in": expires_in,
        }))
        .into_response(),
        Err(e) => token_issue_response(e, "auth_perspective"),
    }
}

/// POST /api/auth/perspective — an operator narrows their own session to a
/// perspective `{role_cap?, addons?, core_only?}`. 200 with a perspective
/// token; 403 `perspective_needs_operator`, 409 `perspective_active`, 422
/// `perspective_cannot_widen` / `perspective_unknown_addon` /
/// `perspective_no_change` / `perspective_invalid`.
async fn perspective_start(
    State(state): State<Arc<AppState>>,
    headers: http::HeaderMap,
    jar: CookieJar,
    body: axum::body::Bytes,
) -> Response {
    let (claims, session, user) = match perspective_session(&state, &headers, &jar).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let dims = match crate::perspective::parse_dims(&body) {
        Ok(d) => d,
        Err(r) => return r.into_response(),
    };
    match crate::perspective::begin(&state.db, &claims, &session, &dims).await {
        Ok(started) => perspective_answer(&user, &started),
        Err(r) => r.into_response(),
    }
}

/// PUT /api/auth/perspective — switch to another perspective in one
/// transaction; an all-unchanged body is Back to me. Authorized on the
/// row, validated against the LIVE role.
async fn perspective_switch(
    State(state): State<Arc<AppState>>,
    headers: http::HeaderMap,
    jar: CookieJar,
    body: axum::body::Bytes,
) -> Response {
    let (claims, session, user) = match perspective_session(&state, &headers, &jar).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let dims = match crate::perspective::parse_dims(&body) {
        Ok(d) => d,
        Err(r) => return r.into_response(),
    };
    match crate::perspective::switch(&state.db, &claims, &session, &dims).await {
        Ok(crate::perspective::Switched::Back) => real_session_answer(&user),
        Ok(crate::perspective::Switched::To(started)) => perspective_answer(&user, &started),
        Err(r) => r.into_response(),
    }
}

/// DELETE /api/auth/perspective — Back to me: end the session's
/// perspective and answer a real access token. Authorized on the row, never
/// on the token's role, so a `user` view can always go back.
async fn perspective_back(
    State(state): State<Arc<AppState>>,
    headers: http::HeaderMap,
    jar: CookieJar,
) -> Response {
    let (claims, session, user) = match perspective_session(&state, &headers, &jar).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    match crate::perspective::back_to_me(&state.db, &claims, &session).await {
        Ok(()) => real_session_answer(&user),
        Err(r) => r.into_response(),
    }
}

#[cfg(test)]
#[path = "core/perspective_tests.rs"]
mod perspective_tests;

// ── User lookup helpers ──────────────────────────────────────

struct UserRecord {
    username: String,
    hashed_password: String,
    disabled: bool,
    scopes: Vec<String>,
    /// Source of truth for what a token grants; `scopes` above
    /// only contributes the non-tier extras at issuance (see
    /// [`dual_emit_scopes`]).
    role: crate::auth::Role,
}

/// Look up a user from the `noo_users` table.
///
/// Checks account lockout (locked_until > NOW).
///
/// `Ok(None)` means "no such account". `Err` means "could not ask" — the two
/// used to be collapsed into `None` by a `.ok()??`, which silently promoted a
/// Postgres outage into "the admin row does not exist" and re-opened the env
/// admin fallback. Callers must keep them apart.
async fn lookup_user_db(
    db: &sqlx::PgPool,
    username: &str,
) -> Result<Option<UserRecord>, sqlx::Error> {
    let row = crate::repo::users::login_row(db, username).await?;

    let row = match row {
        Some(r) => r,
        None => return Ok(None),
    };

    let (uname, hashed_pw, disabled, scopes_json, _fail_count, locked_until, role_str) = row;

    let is_locked = locked_now(locked_until, jiff::Timestamp::now());

    let scopes: Vec<String> = scopes_json.as_array()
        .map(|arr| arr.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .unwrap_or_default();

    // The DB CHECK constrains role to the enum; if a row somehow escapes it,
    // fail CLOSED to the lowest tier rather than erroring the login path open
    // or guessing upward.
    let role = role_str
        .parse::<crate::auth::Role>()
        .unwrap_or(crate::auth::Role::User);

    Ok(Some(UserRecord {
        username: uname,
        hashed_password: hashed_pw,
        disabled: disabled || is_locked,
        scopes,
        role,
    }))
}

/// A lockout is in force while `locked_until` is still ahead of `now`; at the
/// instant itself it has ended, and no `locked_until` is no lockout.
fn locked_now(locked_until: Option<jiff::Timestamp>, now: jiff::Timestamp) -> bool {
    locked_until.is_some_and(|until| until > now)
}

#[cfg(test)]
mod lockout_tests {
    use super::locked_now;
    use jiff::{SignedDuration, Timestamp};

    #[test]
    fn a_lockout_holds_until_its_instant_and_not_after() {
        let now = Timestamp::from_second(1_800_000_000).unwrap();
        let ms = SignedDuration::from_millis(1);
        assert!(locked_now(Some(now + ms), now), "a lockout ending after now holds");
        assert!(!locked_now(Some(now), now), "at its instant the lockout has ended");
        assert!(!locked_now(Some(now - ms), now), "a lockout in the past is over");
        assert!(!locked_now(None, now), "no locked_until is no lockout");
    }

    /// A session token's claims: `exp` is its TTL after `iat`, `iat` is now,
    /// and `iat_ms` is the same instant in milliseconds (the session floor
    /// orders logouts by it).
    #[test]
    fn a_session_token_expires_its_ttl_after_it_was_issued() {
        use base64::Engine;
        let before = jiff::Timestamp::now().as_second();
        let (token, ttl) = super::session_token("alice", crate::auth::Role::User, vec!["read".into()], None, "a-test-only-session-secret")
            .unwrap_or_else(|_| panic!("mint"));
        let payload = token.split('.').nth(1).expect("a JWT has a payload");
        let claims: serde_json::Value =
            serde_json::from_slice(&base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload).expect("base64url")).expect("json");
        let (iat, exp, iat_ms) = (claims["iat"].as_i64().unwrap(), claims["exp"].as_i64().unwrap(), claims["iat_ms"].as_i64().unwrap());
        assert_eq!(exp - iat, ttl, "exp is the TTL after iat");
        assert_eq!(iat_ms.div_euclid(1000), iat, "iat_ms is iat's instant in ms");
        assert!((before..=before + 5).contains(&iat), "iat is now ({before}), got {iat}");
    }

    /// A refresh is refused (and the token spent) once its expiry has passed
    /// the current time; at the instant itself it still rotates, as before.
    #[test]
    fn a_refresh_past_its_expiry_is_refused() {
        let own = crate::test_src::own_code(include_str!("core.rs"));
        let body = crate::test_src::fn_body(&own, "async fn rotate_refresh(");
        assert!(body.contains("if seen.expires_at < jiff::Timestamp::now() {"), "expiry must be judged against now");
        assert!(body.contains("return Rotation::Refused(\"Refresh token expired\");"));
    }

    /// The login lookup must ask with the current time and fold the lockout
    /// into `disabled`, or a locked account logs in.
    #[test]
    fn the_login_lookup_refuses_a_locked_account() {
        let own = crate::test_src::own_code(include_str!("core.rs"));
        let body = crate::test_src::fn_body(&own, "async fn lookup_user_db(");
        assert!(body.contains("locked_now(locked_until, jiff::Timestamp::now())"), "the lookup must check the lockout against now");
        assert!(body.contains("disabled: disabled || is_locked,"), "a locked account must read as disabled");
    }
}

/// What the DB can tell us about existing admin accounts.
///
/// Three states, not two: `Unknown` (the census query failed) must never be
/// treated as `NoneEnabled`, or a Postgres blip re-opens the bootstrap door.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AdminCensus {
    /// Query succeeded: no enabled account holds the `admin` scope.
    NoneEnabled,
    /// Query succeeded: at least one enabled admin exists.
    AtLeastOne,
    /// Query failed. Unreachable ≠ absent.
    Unknown,
}

/// The whole gate, as a pure function so it can be tested without Postgres:
/// the env admin is a BOOTSTRAP credential, valid only in the one situation
/// that bootstrap exists for — an install with no admin account yet.
fn env_fallback_allowed(census: AdminCensus) -> bool {
    matches!(census, AdminCensus::NoneEnabled)
}

/// Count enabled admins. Deliberately ignores `locked_until`: a temporarily
/// locked-out admin still *exists*, and letting a brute-force lockout open
/// the env door would hand an attacker the escalation for free.
async fn admin_census(db: &sqlx::PgPool) -> AdminCensus {
    // Role OR legacy scope: during the dual-accept window either can make an
    // account an admin somewhere, and this gate must stay CLOSED if either
    // says one exists. (A drifted row — admin scope, non-admin role — cannot
    // mint admin tokens, but counting it still only keeps the bootstrap door
    // shut, which is the safe direction.)
    let exists = crate::repo::users::any_enabled_admin(db).await;

    match exists {
        Ok(true) => AdminCensus::AtLeastOne,
        Ok(false) => AdminCensus::NoneEnabled,
        Err(e) => {
            tracing::error!(
                error = %e,
                "admin_census_failed_refusing_bootstrap_admin"
            );
            AdminCensus::Unknown
        }
    }
}

/// Bootstrap env admin — `NOO_ADMIN_USER` / `NOO_ADMIN_PASSWORD`, gated.
///
/// `noo onboard` collects the admin credential on the HOST, before the
/// gateway (and therefore any `noo_users` row) exists, so the very first
/// login has nothing in the DB to match. That is the *only* case this
/// credential is for. Once an enabled admin exists it is refused, and a
/// successful use seeds the row that refuses it thereafter.
///
/// Every outcome is logged: a bootstrap login after first install means
/// something is wrong (the admin row was deleted), and a refusal means
/// someone is presenting the env password at a system that no longer
/// honours it.
async fn lookup_user_bootstrap_env(db: &sqlx::PgPool, username: &str) -> Option<UserRecord> {
    // Cheap checks first — no DB hit when the env admin isn't configured
    // or the username doesn't match it.
    let candidate = lookup_user_env(username)?;

    let census = admin_census(db).await;
    if !env_fallback_allowed(census) {
        tracing::warn!(
            user = %username,
            census = ?census,
            "bootstrap_admin_refused_env_fallback_is_closed"
        );
        return None;
    }

    tracing::warn!(
        user = %username,
        "bootstrap_admin_env_fallback_used_no_admin_row_exists"
    );
    Some(candidate)
}

/// Materialise the bootstrap admin as a real account, so the env credential
/// stops being an authentication path. Best-effort: if the insert fails the
/// login still succeeds and the fallback simply stays open until it lands.
/// `ON CONFLICT DO NOTHING` (in `repo::users::create`) makes it idempotent.
async fn seed_bootstrap_admin(db: &sqlx::PgPool, user: &UserRecord) {
    let scopes = serde_json::json!(user.scopes);
    match crate::repo::users::create(
        db,
        &user.username,
        &user.hashed_password,
        &scopes,
        None,
    )
    .await
    {
        Ok(n) if n > 0 => {
            tracing::warn!(
                user = %user.username,
                "bootstrap_admin_seeded_env_fallback_now_closed"
            );
            // The install's first admin is its super admin by name, so an
            // admin made later is not one. If this write fails nobody is
            // named, and every admin counts as one until somebody is.
            if let Err(e) = crate::repo::addon_access::set_super_admin(db, &user.username, true).await {
                tracing::error!(error = %e, user = %user.username, "bootstrap_admin_not_named_a_super_admin");
            }
        }
        Ok(_) => tracing::warn!(
            user = %user.username,
            "bootstrap_admin_seed_skipped_row_already_present"
        ),
        Err(e) => tracing::error!(
            error = %e,
            user = %user.username,
            "bootstrap_admin_seed_failed_env_fallback_still_open"
        ),
    }
}

/// Raw env admin credential. Private on purpose — everything outside the
/// bootstrap gate must go through [`lookup_user_bootstrap_env`].
fn lookup_user_env(username: &str) -> Option<UserRecord> {
    let admin_user = std::env::var("NOO_ADMIN_USER").unwrap_or_else(|_| "admin".into());
    let admin_pw = crate::config::secret_env::secret_or_empty("NOO_ADMIN_PASSWORD");

    if admin_pw.is_empty() || username != admin_user {
        return None;
    }

    // Hash the env password with bcrypt so verify() works uniformly
    let hashed = bcrypt::hash(&admin_pw, bcrypt::DEFAULT_COST).unwrap_or_else(|_| admin_pw.clone());

    Some(UserRecord {
        username: admin_user,
        hashed_password: hashed,
        disabled: false,
        // Hardcoded, and correctly so: this identity exists to create the
        // first real account, which requires `admin`. It is not a general
        // login, so there is nothing to narrow it to — the scopes it grants
        // last exactly one login, then become an editable DB row.
        scopes: vec!["read".into(), "write".into(), "admin".into()],
        role: crate::auth::Role::Admin,
    })
}

/// bcrypt reads only the first 72 bytes of a password: the crate's `hash`
/// and `verify` both truncate there (bcrypt 0.19 `_hash_password`), so a
/// longer bootstrap password authenticates with any string sharing its first
/// 72 bytes (i160a, i74).
const BCRYPT_MAX_BYTES: usize = 72;

/// The byte length of a bootstrap password bcrypt would truncate, None when
/// it fits.
fn overlong_for_bcrypt(password: &str) -> Option<usize> {
    (password.len() > BCRYPT_MAX_BYTES).then_some(password.len())
}

/// What the boot check does for a bootstrap password, given whether the env
/// fallback is still a login path. Pure, so both outcomes are unit-tested.
#[derive(Debug, PartialEq, Eq)]
enum OverlongVerdict {
    /// 72 bytes or fewer (or unset): nothing to say.
    Fits,
    /// Over 72 bytes, an admin row exists: the error log only.
    Log { bytes: usize },
    /// Over 72 bytes and still a login path: the error log and one alert.
    LogAndAlert { bytes: usize },
}

fn overlong_verdict(password: &str, fallback_open: bool) -> OverlongVerdict {
    match overlong_for_bcrypt(password) {
        None => OverlongVerdict::Fits,
        Some(bytes) if fallback_open => OverlongVerdict::LogAndAlert { bytes },
        Some(bytes) => OverlongVerdict::Log { bytes },
    }
}

/// Boot check (i160a): a hand-set `NOO_ADMIN_PASSWORD` over 72 bytes is a
/// weaker credential than it looks. Onboard refuses one; the gateway does not
/// refuse it yet, since that could lock out an install whose store already
/// holds one, but says so loudly: an error log, and one operator alert while
/// the env fallback is still an authentication path (no enabled admin row).
pub async fn warn_overlong_bootstrap_password(state: &AppState) {
    let pw = crate::config::secret_env::secret_or_empty("NOO_ADMIN_PASSWORD");
    if overlong_for_bcrypt(&pw).is_none() {
        return; // no census query for the common case
    }
    let open = env_fallback_allowed(admin_census(&state.db).await);
    let (bytes, alert) = match overlong_verdict(&pw, open) {
        OverlongVerdict::Fits => return,
        OverlongVerdict::Log { bytes } => (bytes, false),
        OverlongVerdict::LogAndAlert { bytes } => (bytes, true),
    };
    tracing::error!(
        bytes,
        env_fallback_open = open,
        "NOO_ADMIN_PASSWORD is {bytes} bytes; bcrypt checks only the first {BCRYPT_MAX_BYTES}, so any \
         string sharing them logs in as the bootstrap admin. Fix: noo security admin-password reset"
    );
    if !alert {
        return;
    }
    crate::operator_alert::send_operator_alert_with(
        state,
        crate::operator_alert::OperatorAlert::new(
            "auth.bootstrap_password_overlong",
            "NOO_ADMIN_PASSWORD",
            "⚠️ The bootstrap admin password is longer than bcrypt checks (72 bytes); only its start protects the first login.",
        )
        .detail(format!("{bytes} bytes; no enabled admin account yet, so the env password is still a login path"))
        .investigate("noo security admin-password reset"),
        24 * 3600,
    )
    .await;
}

/// Strikes at which an account locks.
const LOCKOUT_STRIKES: i32 = 5;
/// Minutes an account stays locked once the strike threshold is reached.
const LOCKOUT_MINUTES: i32 = 15;

/// What the login handler does after trying to record a failed-password strike.
#[derive(Debug, PartialEq, Eq)]
enum StrikeOutcome {
    /// Recorded; answer the ordinary 401.
    Counted,
    /// Could not be recorded: the brake is gone, so the attempt is refused as
    /// locked rather than silently allowed to guess again (i191 D2).
    Unrecorded,
}

/// Pure decision over "was the strike recorded?".
fn strike_outcome(recorded: &Result<(), sqlx::Error>) -> StrikeOutcome {
    match recorded {
        Ok(()) => StrikeOutcome::Counted,
        Err(_) => StrikeOutcome::Unrecorded,
    }
}

/// Record a failed login attempt (increment counter, lock after threshold).
/// An `Err` means the strike was NOT counted; the caller must fail closed.
async fn record_failed_login(db: &sqlx::PgPool, username: &str) -> Result<(), sqlx::Error> {
    // The threshold and the window are bound, not interpolated: sqlx 0.9
    // refuses a dynamic SQL string, and a literal with binds is what we want.
    let r = crate::repo::users::record_failed_login(db, username, LOCKOUT_STRIKES, LOCKOUT_MINUTES).await;
    if let Err(e) = &r {
        tracing::error!(username = %username, error = %e, "failed-login strike could not be recorded; refusing the attempt");
    }
    r
}

/// What re-entering one's own password answered.
#[derive(Debug, PartialEq, Eq)]
enum OwnPassword {
    Proved,
    /// Wrong, and counted as a failed login.
    Wrong,
    /// Not judged: the account is locked or disabled, or the failure could
    /// not be counted. Carries the seconds until it is worth trying again.
    Locked(u64),
}

/// Seconds left of a lockout; the whole window when no end is known.
fn lockout_secs_left(until: Option<jiff::Timestamp>, now: jiff::Timestamp) -> u64 {
    match until {
        Some(until) if until > now => (until.as_second() - now.as_second()).max(1) as u64,
        _ => LOCKOUT_MINUTES as u64 * 60,
    }
}

/// What a wrong password answers: a failure that could not be counted is
/// refused as locked, as the login does.
fn after_wrong_password(strike: StrikeOutcome) -> OwnPassword {
    match strike {
        StrikeOutcome::Counted => OwnPassword::Wrong,
        StrikeOutcome::Unrecorded => OwnPassword::Locked(lockout_secs_left(None, jiff::Timestamp::now())),
    }
}

fn too_many_password_attempts(retry_after_secs: u64) -> super::AppError {
    super::AppError::TooManyRequests {
        msg: "too many password attempts, or the account is locked; try again later".into(),
        retry_after_secs,
    }
}

/// The answer to the caller; `wrong` is the refusal for a wrong password.
fn own_password_answer(got: OwnPassword, wrong: &str) -> Result<(), super::AppError> {
    match got {
        OwnPassword::Proved => Ok(()),
        OwnPassword::Wrong => Err(super::AppError::Forbidden(wrong.to_string())),
        OwnPassword::Locked(secs) => Err(too_many_password_attempts(secs)),
    }
}

/// Check the caller's own password again before an action that asks for it.
/// It is a password check like the login's, so it spends the login's
/// per-username bucket and the account's failure count: the same strikes lock
/// the same account, wherever they were made.
pub(crate) async fn require_own_password(
    state: &AppState,
    username: &str,
    password: &str,
    wrong: &str,
) -> Result<(), super::AppError> {
    if login_rate_refusal(state, username, None).await.is_some() {
        return Err(too_many_password_attempts(LOGIN_WINDOW_SECS as u64));
    }
    own_password_answer(check_own_password(&state.db, username, password).await?, wrong)
}

/// The part of [`require_own_password`] the database answers. A right
/// password leaves the failure count alone: only a login resets it.
async fn check_own_password(db: &sqlx::PgPool, username: &str, password: &str) -> Result<OwnPassword, sqlx::Error> {
    let Some(user) = lookup_user_db(db, username).await? else {
        return Ok(OwnPassword::Wrong);
    };
    // `lookup_user_db` folds a lockout into `disabled`. Read before bcrypt: a
    // locked account's password is not judged, right or wrong. The refusal is
    // audited as the login's is.
    if user.disabled {
        audit_auth(db, crate::audit::AuditKind::AuthFailure, username, "account_locked", None).await;
        let until = crate::repo::users::login_row(db, username).await?.and_then(|row| row.5);
        return Ok(OwnPassword::Locked(lockout_secs_left(until, jiff::Timestamp::now())));
    }
    if bcrypt::verify(password, &user.hashed_password).unwrap_or(false) {
        return Ok(OwnPassword::Proved);
    }
    audit_auth(db, crate::audit::AuditKind::AuthFailure, username, "bad_password", None).await;
    Ok(after_wrong_password(strike_outcome(&record_failed_login(db, username).await)))
}

#[cfg(test)]
mod own_password_tests {
    use super::{
        after_wrong_password, check_own_password, lockout_secs_left, login_rate_refusal, own_password_answer,
        require_own_password, seed_bootstrap_admin, OwnPassword, StrikeOutcome, UserRecord, LOCKOUT_STRIKES,
        LOGIN_USER_LIMIT, LOGIN_WINDOW_SECS,
    };
    use crate::repo::addon_access::{flagged_accounts, super_admins};
    use axum::response::IntoResponse as _;

    /// Wrong is `403`; locked is `429` with the time left in `Retry-After`; a
    /// failure that could not be counted is locked, never just wrong.
    #[test]
    fn each_answer_has_its_status_and_the_lock_says_how_long() {
        assert!(own_password_answer(OwnPassword::Proved, "again").is_ok());
        let wrong = own_password_answer(OwnPassword::Wrong, "again").unwrap_err();
        assert!(matches!(&wrong, crate::routes::AppError::Forbidden(m) if m == "again"), "{wrong}");
        assert_eq!(wrong.into_response().status(), 403);
        let locked = own_password_answer(OwnPassword::Locked(77), "again").unwrap_err().into_response();
        assert_eq!(locked.status(), 429);
        assert_eq!(locked.headers()["retry-after"], "77");
        assert_eq!(after_wrong_password(StrikeOutcome::Counted), OwnPassword::Wrong);
        assert_eq!(after_wrong_password(StrikeOutcome::Unrecorded), OwnPassword::Locked(900));
    }

    #[test]
    fn a_lock_answers_with_the_time_left() {
        let now = jiff::Timestamp::from_second(1_800_000_000).unwrap();
        let at = |secs: i64| Some(now + jiff::SignedDuration::from_secs(secs));
        assert_eq!(lockout_secs_left(at(300), now), 300);
        assert_eq!(lockout_secs_left(Some(now + jiff::SignedDuration::from_millis(1)), now), 1, "never zero while it holds");
        assert_eq!(lockout_secs_left(at(-5), now), 900);
        assert_eq!(lockout_secs_left(None, now), 900);
    }

    /// Five wrong passwords lock the check, and then the right one does not
    /// pass either; the login reads the same lock. Real schema; skips without
    /// a DSN.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn wrong_passwords_lock_the_super_admin_check() {
        let _serial = crate::ops::tests::DB_LOCK.lock().await;
        let Some(db) = crate::ops::tests::scratch("own_password").await else { return };
        let hash = bcrypt::hash("the right one", 4).unwrap();
        let scopes = serde_json::json!(["read", "write", "admin"]);
        crate::repo::users::create(&db, "alice", &hash, &scopes, None).await.unwrap();
        assert_eq!(check_own_password(&db, "alice", "the right one").await.unwrap(), OwnPassword::Proved);
        for n in 1..=LOCKOUT_STRIKES {
            assert_eq!(check_own_password(&db, "alice", "a guess").await.unwrap(), OwnPassword::Wrong, "guess {n}");
        }
        let audited = crate::repo::audit::list(&db, None, Some("auth_failure"), Some("alice"), None, 100).await.unwrap();
        assert_eq!(audited.iter().filter(|r| r.6 == "bad_password").count(), LOCKOUT_STRIKES as usize, "each wrong password is in the audit log");
        // Five minutes of the lock are left, and the answer says so.
        crate::repo::users::lock_for_test(&db, "alice", 5).await;
        let locked = check_own_password(&db, "alice", "the right one").await.unwrap();
        assert!(matches!(locked, OwnPassword::Locked(secs) if (200..=301).contains(&secs)), "{locked:?}");
        let audited = crate::repo::audit::list(&db, None, Some("auth_failure"), Some("alice"), None, 100).await.unwrap();
        assert_eq!(audited.iter().filter(|r| r.6 == "account_locked").count(), 1, "the refusal while locked is in the audit log");
        assert_eq!(audited.iter().filter(|r| r.6 == "bad_password").count(), LOCKOUT_STRIKES as usize, "and is not a wrong password");
        let login = super::lookup_user_db(&db, "alice").await.unwrap().expect("alice");
        assert!(login.disabled, "the login is locked by the same strikes");
        assert_eq!(check_own_password(&db, "nobody", "a guess").await.unwrap(), OwnPassword::Wrong);
    }

    /// Logins and the own-password check spend one bucket per username: once
    /// the logins have spent it, the right password is answered 429 too. The
    /// state has no Redis, so the bucket is the process-local one; no other
    /// test signs `wanda` in. Real schema; skips without a DSN.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_login_bucket_that_is_spent_refuses_the_right_password() {
        let _serial = crate::ops::tests::DB_LOCK.lock().await;
        let Some(db) = crate::ops::tests::scratch("own_password_bucket").await else { return };
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let state = crate::state::AppState::for_router_harness(&crate::config::AppConfig::default(), db.clone()).await.expect("state");
        let hash = bcrypt::hash("the right one", 4).unwrap();
        crate::repo::users::create(&db, "wanda", &hash, &serde_json::json!(["read"]), None).await.unwrap();

        assert!(require_own_password(&state, "wanda", "the right one", "wrong").await.is_ok(), "the bucket has room");
        for n in 2..=LOGIN_USER_LIMIT {
            assert!(login_rate_refusal(&state, "wanda", None).await.is_none(), "login {n} is within the limit");
        }
        let e = require_own_password(&state, "wanda", "the right one", "wrong").await.unwrap_err();
        assert!(
            matches!(&e, crate::routes::AppError::TooManyRequests { retry_after_secs, .. } if *retry_after_secs == LOGIN_WINDOW_SECS as u64),
            "{e}"
        );
        assert_eq!(e.into_response().status(), 429);
        let login = super::lookup_user_db(&db, "wanda").await.unwrap().expect("wanda");
        assert!(!login.disabled, "the bucket answered, not a lockout");
    }

    /// The first admin is a super admin by name, so an admin made later is
    /// not one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_fresh_install_flags_its_first_admin_only() {
        let _serial = crate::ops::tests::DB_LOCK.lock().await;
        let Some(db) = crate::ops::tests::scratch("first_admin").await else { return };
        let scopes = vec!["read".to_string(), "write".to_string(), "admin".to_string()];
        let first = UserRecord {
            username: "alice".into(),
            hashed_password: "x".into(),
            disabled: false,
            scopes: scopes.clone(),
            role: crate::auth::Role::Admin,
        };
        seed_bootstrap_admin(&db, &first).await;
        assert_eq!(flagged_accounts(&db).await.unwrap(), ["alice"]);
        crate::repo::users::create(&db, "bob", "x", &serde_json::json!(scopes), None).await.unwrap();
        assert_eq!(super_admins(&db).await.unwrap(), ["alice"], "bob is an admin, not a super admin");
        // A login that finds the row there names nobody.
        let again = UserRecord { username: "bob".into(), ..first };
        seed_bootstrap_admin(&db, &again).await;
        assert_eq!(flagged_accounts(&db).await.unwrap(), ["alice"]);
    }

    /// The order that makes the limit a limit: the bucket before any lookup,
    /// the lock before bcrypt, and every wrong password recorded.
    #[test]
    fn the_own_password_check_uses_the_logins_limits() {
        let own = crate::test_src::own_code(include_str!("core.rs"));
        let outer = crate::test_src::fn_body(&own, "async fn require_own_password(");
        let at = |body: &str, s: &str| body.find(s).unwrap_or_else(|| panic!("lost {s}"));
        assert!(at(outer, "login_rate_refusal(state, username, None).await.is_some()") < at(outer, "check_own_password(&state.db"));
        let inner = crate::test_src::fn_body(&own, "async fn check_own_password(");
        assert!(at(inner, "if user.disabled {") < at(inner, "bcrypt::verify("), "a locked account is refused before bcrypt");
        assert!(at(inner, "bcrypt::verify(") < at(inner, "strike_outcome(&record_failed_login(db, username).await)"));
    }
}

/// Reset failed login count on successful login. A failure is logged and the
/// login continues: a stale counter is not a reason to deny a correct password.
async fn record_successful_login(db: &sqlx::PgPool, username: &str) -> Result<(), sqlx::Error> {
    let r = crate::repo::users::record_successful_login(db, username).await;
    if let Err(e) = &r {
        tracing::error!(username = %username, error = %e, "successful-login reset could not be recorded; continuing");
    }
    r
}

/// Deprecated string-typed entry points, kept for ONE release as thin shims
/// over [`crate::audit`] (the one writer): the strings are mapped onto
/// [`crate::audit::AuditKind`] (an unknown event type becomes
/// `AuditKind::Other`, which keeps the raw string, so an add-on or a missed
/// site still writes its row). A severity string that is not one of
/// `info|warning|error|critical` falls back to the kind's default.
/// Nothing in the gateway calls these any more; `#[deprecated]` makes the
/// compiler say so if one comes back.
#[deprecated(note = "use crate::audit::record(AuditEvent::new(AuditKind::..))")]
#[allow(dead_code)]
pub(crate) async fn audit_event(
    db: &sqlx::PgPool,
    event_type: &str,
    severity: &str,
    actor: &str,
    resource: &str,
    outcome: &str,
    details: serde_json::Value,
) {
    crate::audit::record(db, shim_event(event_type, severity, actor, resource, outcome, details)).await;
}

/// Deprecated shim for [`crate::audit::record_required`]; see [`audit_event`].
#[deprecated(note = "use crate::audit::record_required(AuditEvent::new(AuditKind::..))")]
#[allow(dead_code)]
pub(crate) async fn audit_event_required(
    db: &sqlx::PgPool,
    event_type: &str,
    severity: &str,
    actor: &str,
    resource: &str,
    outcome: &str,
    details: serde_json::Value,
) -> bool {
    crate::audit::record_required(db, shim_event(event_type, severity, actor, resource, outcome, details)).await
}

#[allow(dead_code)]
fn shim_event(
    event_type: &str,
    severity: &str,
    actor: &str,
    resource: &str,
    outcome: &str,
    details: serde_json::Value,
) -> crate::audit::AuditEvent {
    let ev = crate::audit::AuditEvent::new(crate::audit::AuditKind::from_wire(event_type), actor, resource)
        .outcome(outcome)
        .details(details);
    match crate::audit::Severity::from_wire(severity) {
        Some(s) => ev.severity(s),
        None => ev,
    }
}


/// Best-effort security audit log. `source_ip` is recorded in `details` so a
/// failed-login spike can be attributed to an origin (the `failed_auth_spike`
/// autonomy evaluator's remediation text tells operators to "check
/// noo_security_audit for source IPs" — previously there were none).
async fn audit_auth(
    db: &sqlx::PgPool,
    kind: crate::audit::AuditKind,
    actor: &str,
    outcome: &str,
    source_ip: Option<&str>,
) {
    // Same table, same columns, same heal — through the one writer. The
    // severity comes from the kind and the outcome (`AuditEvent::resolved_severity`).
    crate::audit::record_as_given(
        db,
        crate::audit::AuditEvent::new(kind, actor, "gateway")
            .outcome(outcome)
            .details(serde_json::json!({ "source_ip": source_ip })),
    )
    .await;
}

#[cfg(test)]
mod audit_hash_tests {

    #[test]
    fn matches_python_vector() {
        // v1 — verify-only, but every row written before
        // v0.2.83 is checked with it. Same frozen vector as
        // tests/test_audit_integrity.py::test_known_vector_matches_rust.
        // Explicit key, not the env: tests share one process, and the env
        // form of this test raced every other test that reads the key.
        let h = crate::audit_integrity::row_hash_with(
            b"test-audit-key-123", "auth_failure", "warning", "alice", "gateway", "bad_password", "",
        );
        assert_eq!(h, "d7d4771f53f878b27d37dc4a0ee58e018e967d3d5de689eaa26c15fd1b2712e1");
    }

    #[test]
    fn without_the_audit_key_a_row_is_refused_not_signed_with_a_fallback() {
        // A process holding the login secret (and a file pointer to it) but
        // no audit key: the writer's key source must find NO key — not one
        // derived from NOO_JWT_SECRET, not the public "audit-integrity-fallback"
        // literal. `crate::audit` refuses the row when it finds none.
        let lookup = |name: &str| match name {
            "NOO_JWT_SECRET" => Some("a-login-secret".to_string()),
            _ => None,
        };
        assert_eq!(
            crate::audit_integrity::key_from(&lookup),
            None,
            "a key was found without NOO_AUDIT_HMAC_KEY — a fallback is back"
        );
        let with = |name: &str| (name == "NOO_AUDIT_HMAC_KEY").then(|| "k".to_string());
        assert_eq!(crate::audit_integrity::key_from(&with), Some(b"k".to_vec()));
    }
}

/// Liveness for anyone; the inventory only for a credential.
///
/// The status CODE is identical either way, because everything that gates
/// a deploy or a rollback reads only that — the container healthcheck, the
/// compose healthcheck, `noo-host-watcher.sh::check_health`, hostd's
/// recreate gate. None of them can present a token, and none of them ever
/// read a field.
///
/// What the anonymous body loses is the part no consumer in this tree
/// branches on and an unauthenticated caller has no business with: the
/// gateway version, the engine name, the live peer count, the dependency
/// map and the add-on states. That is a fingerprint of the deployment,
/// readable until now by anything that could reach the port.
///
/// `status` stays, because it is the one field anonymous consumers do
/// read (`tests/integration/test_smoke_autonomy.py`), and because a
/// liveness endpoint that cannot say "degraded" is a status display.
async fn health(
    State(state): State<Arc<AppState>>,
    ctx: Option<axum::Extension<crate::auth::RequesterCtx>>,
) -> impl IntoResponse {
    let mut deps = serde_json::Map::new();
    let mut all_ok = true;

    // Check PostgreSQL
    let db_ok = sqlx::query("SELECT 1")
        .execute(&state.db)
        .await
        .is_ok();
    deps.insert("postgresql".into(), json!({"healthy": db_ok}));
    if !db_ok { all_ok = false; }

    // Check NATS. Required, never optional: without the bus there is no
    // worker dispatch, gossip or agent messaging, so `status` is degraded
    // and the code 503. Since i301 a.3 the gateway also SERVES without it
    // (its client keeps connecting in the background), so the check reads
    // the connection state first and bounds the flush ping: a flush on a
    // disconnected client waits for the reconnect, and /health must not.
    // `state` is the word `noo cluster verify` (gateway bus) reads.
    let nats_ok = crate::state::bus_connected(&state.nats)
        && tokio::time::timeout(std::time::Duration::from_secs(2), state.nats.flush())
            .await
            .is_ok_and(|r| r.is_ok());
    let nats_state = nats_dependency_state(crate::state::bus_connected(&state.nats), nats_ok);
    deps.insert("nats".into(), json!({"healthy": nats_ok, "state": nats_state}));
    if !nats_ok { all_ok = false; }

    // Check Redis. `state` is the word `noo cluster verify` ("gateway redis")
    // and `noo upgrade`'s post-roll gate read: `connected`, `reconnecting`
    // (a client exists and is redialling — the boot-time race that left the
    // controller Redis-less for an hour on 2026-10-15 reported healthy here),
    // or `unavailable` (no client could be built: a configuration error).
    let (redis_ok, redis_state) = match state.redis.as_ref() {
        Some(cache) => {
            let ok = cache.is_healthy().await;
            (ok, if ok { "connected" } else { "reconnecting" })
        }
        None => match state.redis.state() {
            crate::cache::RedisState::Unavailable => (true, "unavailable"),
            s => (false, s.as_str()),
        },
    };
    let redis_optional = redis_state == "unavailable";
    deps.insert("redis".into(), json!({
        "healthy": redis_ok,
        "optional": redis_optional,
        "state": redis_state,
    }));
    if !redis_ok && !redis_optional { all_ok = false; }

    // Declared systems the broker skipped at boot because a role password
    // was missing (system_provision.rs `missing_credential_is_fatal`: a
    // runtime-declared system no longer stops the gateway). Reported only
    // when there is one, `optional` so it never moves `status` or the code:
    // the gateway serves everything else, and the ERROR log names the
    // variable. `noo health` shows it as a down dependency.
    let unprovisioned = crate::system_provision::unprovisioned();
    if !unprovisioned.is_empty() {
        deps.insert("systems".into(), json!({
            "healthy": false,
            "optional": true,
            "unprovisioned": unprovisioned,
        }));
    }

    // This boot's add-on caller credential (noomesh followup 304). Optional
    // like `systems`: it never moves `status` or the code, because the
    // gateway serves everything else; `noo cluster verify` fails on it.
    deps.insert(
        "addon_caller".into(),
        addon_caller_dep(crate::addon_auth::token().is_some(), crate::addon_auth::failure()),
    );

    // Open fds against RLIMIT_NOFILE (fd_watch.rs). Critical (90%, or the
    // count cannot be read) says "degraded" like Redis does, and like Redis
    // it never reaches the status code: a 503 drives the post-recreate
    // rollback, and the cure for a leak is a restart, not the old image.
    let fds = crate::fd_watch::read();
    if crate::fd_watch::level_of(&fds) == crate::fd_watch::Level::Critical { all_ok = false; }
    deps.insert("fds".into(), crate::fd_watch::health_dep(&fds));

    let status = if all_ok { "healthy" } else { "degraded" };
    let peers = state.gossip.alive_peers().len();

    // Add-on states: an operator who opted out must see
    // "disabled", never degraded-red. Config-driven on purpose — broken
    // vs turned-off stay distinguishable (watchdog owns broken).
    // Built from the addon table: a new add-on declares one row in
    // addons::ADDONS and appears here with no /health change.
    let addons = serde_json::Value::Object(
        crate::addons::health_names()
            .into_iter()
            .map(|name| {
                // Licensed add-ons have a third word: flag on, no
                // licence → "unlicensed".
                let word = json!(crate::addons::health_word(&name));
                (name, word)
            })
            .collect(),
    );

    // The body already said "degraded" — but this returned a bare `Json`, which
    // is ALWAYS HTTP 200, and every consumer keys on the status code:
    // the compose healthcheck tests `.status == 200`, and
    // `noo-host-watcher.sh::check_health` tests `[[ "$code" == "200" ]]`.
    //
    // So a gateway with no database at all reported `Up (healthy)`. That is not
    // theoretical: on 2026-08-03 it did exactly that for four hours while every
    // DB-backed subsystem failed — chat, service keys, heartbeat, autonomy,
    // ingest — with zero connections in `pg_stat_activity`. A health endpoint
    // that cannot say no is a status display, not a health check.
    //
    // 503 is scoped to the dependencies the gateway cannot do its job without.
    // Redis deliberately does NOT gate the status code even though it counts
    // toward `degraded`: it restarts on its own (observed mid-incident,
    // recovered in under a minute), the gateway keeps serving without it, and
    // `check_health` drives a post-recreate ROLLBACK — so letting a Redis blip
    // reach the status code would turn a transient cache bounce into a
    // reverted deploy.
    let code = if db_ok && nats_ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };

    let mut body = health_body(status, peers, deps, addons, ctx.is_some());
    // Add-ons only a temporary development key vouches for (i163 part A):
    // `addons.<name>` keeps its enum word (`enabled`; `unhealthy` once the
    // key expires) so every client still reads it, and this sibling map says
    // `dev (expires <date>)`. Absent when there is none.
    if ctx.is_some() {
        if let Some(dev) = crate::addons::health_dev_map() {
            body["addons_dev"] = dev;
        }
        // i353b: why each `unhealthy` add-on was refused; `{}` when none.
        // `noo cluster verify` FAILs an enabled add-on named here.
        body["addons_refused"] = crate::addons::health_refused_map();
        // The add-ons with a manifest (the runtime registry), sorted, `[]`
        // when none: the only ones `/api/addons/{name}/access` answers.
        body["addons_registered"] = json!(crate::addons::health_registered());
        body["addons_paths_refused"] = json!(crate::addon_console::refusals());
        // i277f: `noo upgrade` compares it across a roll (reconnect hint).
        body["mcp_catalogue"] = json!(crate::mcp_external::catalogue_digest());
    }
    (code, Json(body))
}

/// `dependencies.addon_caller`: whether this boot minted the bearer it signs
/// add-on calls with, and when it did not, why and what that costs.
fn addon_caller_dep(minted: bool, failure: Option<&str>) -> Value {
    if minted {
        return json!({"healthy": true, "optional": true});
    }
    json!({
        "healthy": false,
        "optional": true,
        "error": failure.unwrap_or("not minted yet"),
        "remedy": crate::addon_auth::MISSING_REMEDY,
    })
}

/// `dependencies.nats.state`: `connected`, `unresponsive` (connected but the
/// flush ping did not return in time) or `reconnecting` (no connection; the
/// client keeps trying).
fn nats_dependency_state(connected: bool, flushed: bool) -> &'static str {
    match (connected, flushed) {
        (true, true) => "connected",
        (true, false) => "unresponsive",
        (false, _) => "reconnecting",
    }
}

/// The health body, by whether the caller presented a credential.
///
/// Separated from the handler so the difference is testable without a
/// database and a bus behind it — the shape IS the security property here,
/// and a property nothing can assert is one that drifts back.
fn health_body(
    status: &str,
    peers: usize,
    deps: serde_json::Map<String, Value>,
    addons: Value,
    authenticated: bool,
) -> Value {
    if !authenticated {
        // Liveness and nothing else. Everything below describes the
        // deployment: which version is running, which engine, how many
        // peers are alive, which dependencies are up and which add-ons
        // are licensed. An anonymous probe reads the status code.
        return json!({ "status": status });
    }
    json!({
        "status": status,
        "engine": "rust",
        "version": env!("CARGO_PKG_VERSION"),
        "peers": peers,
        "dependencies": deps,
        "addons": addons,
    })
}

/// Prometheus metrics endpoint. Renders:
///   - `noo_gateway_up` liveness gauge.
///   - All in-process counters/gauges (incl. NATS-pushed events from Python ML).
///   - DB-backed gauges (embedding backlog, temporal edges, DLQ depth, etc).
///   - Filesystem-backed gauge for recall-memory archive size.
async fn prometheus_metrics(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let mut body = String::with_capacity(8192);
    body.push_str(
        "# TYPE noo_gateway_up gauge\n\
         noo_gateway_up{engine=\"rust\"} 1\n",
    );
    // The window every `_total` counter below was counted over: counters reset with the process, so "0 uses" means nothing
    // without how long the process has been up.
    body.push_str(&format!(
        "# TYPE noo_gateway_start_time_seconds gauge\nnoo_gateway_start_time_seconds {}\n",
        crate::legacy_lanes::process_start_unix()
    ));

    // Open fds and the soft limit (fd_watch.rs; the 2026-11-02 EMFILE outage).
    body.push_str(&crate::fd_watch::metrics_text(&crate::fd_watch::read()));
    // The bootstrap bundle's ETag (bundle_etag.rs): 304s vs 200s per node,
    // and the bundle bytes a 304 did not send.
    body.push_str(&crate::bundle_etag::metrics_text());
    body.push_str(&crate::proc_self::metrics_text(crate::proc_self::read()));

    // The audit trail (i520): chain verify failures, and spool rows lost or held.
    body.push_str(&crate::audit_verify::metrics_text());
    body.push_str(&crate::audit_spool::metrics_text());
    // Bridged MCP calls: refusals for capacity by reason, and the bytes held
    // for calls in flight against `mcp_bridge.in_flight_mib`.
    body.push_str(&crate::mcp_inflight::metrics_text());

    // Placed vLLMs' own metrics (backend_metrics.rs): allow-listed, labelled by the placement record.
    body.push_str(&crate::backend_metrics::metrics_text());

    // In-process counters/gauges (Phase 2 events + Python pushes)
    body.push_str(&state.metrics.render().await);

    // DB-backed gauges — one round-trip per scrape; cheap (each is a COUNT(*)).
    let gauges = crate::metrics::collect_db_gauges(&state.db).await;
    let mut emit = |name: &str, value: Option<i64>| {
        if let Some(v) = value {
            body.push_str(&format!("# TYPE {} gauge\n{} {}\n", name, name, v));
        }
    };
    emit("pages_embedding_backlog", gauges.pages_embedding_backlog);
    emit("temporal_edges_total", gauges.temporal_edges_total);
    emit("nats_dlq_pending", gauges.nats_dlq_pending);
    emit("nats_dlq_abandoned", gauges.nats_dlq_abandoned);
    emit("conversations_total", gauges.conversations_total);
    emit("entries_total", gauges.entries_total);
    emit("noo_auth_failures_5m", gauges.auth_failures_5m);
    emit("noo_exec_denials_5m", gauges.exec_denials_5m);

    // Cluster shape. `configs/grafana/dashboards/cluster-overview.json` has
    // queried these ten series since it was written and NOTHING emitted them,
    // so the default home dashboard showed "No data" on every cluster panel
    // while the node-exporter and NVIDIA panels beside it worked — which
    // reads as "the cluster is empty", not "this panel is unwired".
    //
    // Computed per scrape from `collect_cluster_nodes`, the SAME helper
    // behind `/api/cluster/status` and `/api/cluster/nodes`, so the dashboard
    // cannot disagree with the CLI about how many nodes exist. Absent
    // telemetry is OMITTED rather than zeroed: a node whose load is unknown
    // (not in gossip) must not graph as 0.0 — an idle-looking node is a node
    // you would send work to.
    body.push_str(&cluster_gauges(&state).await);

    // Bulk embedding queue depth per model (i179), straight from each
    // model's consumer. A consumer that cannot be read is omitted.
    body.push_str(&crate::embed_jobs::queue_gauges(&state).await);

    (StatusCode::OK, [("content-type", "text/plain; version=0.0.4")], body)
}

/// The ten `noo_cluster_*` / `noo_node_*` series the shipped Grafana
/// dashboard queries, in Prometheus text format.
///
/// Per-node series carry a `node` label; the dashboard's tables key on it.
/// A value that is not known is not emitted — Prometheus reads an absent
/// series as "no data", which is the truth, whereas a 0 is a claim.
async fn cluster_gauges(state: &Arc<AppState>) -> String {
    let (nodes, _err) = crate::routes::cluster::collect_cluster_nodes(state).await;
    render_cluster_gauges(&nodes)
}

/// Pure renderer, so the emission rules — especially "absent telemetry is
/// omitted, not zeroed" — are testable without a cluster.
fn render_cluster_gauges(nodes: &[Value]) -> String {
    let mut out = String::with_capacity(1024);
    fn status_of(n: &Value) -> &str {
        n.get("status").and_then(|v| v.as_str()).unwrap_or("")
    }
    let count = |want: &str| nodes.iter().filter(|n| status_of(n) == want).count();
    let tier_of = |n: &Value| n.get("tier").and_then(|v| v.as_u64());

    let mut gauge = |name: &str, labels: &str, value: f64| {
        out.push_str(&format!("# TYPE {name} gauge\n{name}{labels} {value}\n"));
    };

    gauge("noo_cluster_nodes_total", "", nodes.len() as f64);
    gauge("noo_cluster_nodes_online", "", count("online") as f64);
    gauge("noo_cluster_nodes_busy", "", count("busy") as f64);
    gauge("noo_cluster_nodes_offline", "", count("offline") as f64);

    // Tiers 1-3 are the worker tiers the dashboard breaks out. Edge (4),
    // companion (5) and monitor (6) nodes are counted in the total but have
    // no panel of their own.
    for t in 1..=3u64 {
        let n = nodes.iter().filter(|n| tier_of(n) == Some(t)).count();
        gauge(&format!("noo_cluster_tier{t}_nodes"), "", n as f64);
    }

    let vram_total: f64 = nodes
        .iter()
        .filter_map(|n| n.get("vram_gb").and_then(|v| v.as_f64()))
        .sum();
    gauge("noo_cluster_vram_total_gb", "", vram_total);

    // Per-node. Emitted as one family with a `node` label rather than a
    // metric per node, so a node joining does not create a new series name.
    for n in nodes {
        let Some(id) = n.get("id").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) else {
            continue;
        };
        let labels = format!("{{node=\"{}\"}}", crate::metrics::escape_label(id));
        // `current_load` is gossip-only; a node absent from gossip has an
        // UNKNOWN load, which is why this is a filter and not `unwrap_or(0.0)`.
        if let Some(load) = n.get("current_load").and_then(|v| v.as_f64()) {
            gauge("noo_node_load", &labels, load);
        }
        if let Some(t) = tier_of(n) {
            gauge("noo_node_tier", &labels, t as f64);
        }
        if let Some(v) = n.get("vram_gb").and_then(|v| v.as_f64()) {
            gauge("noo_node_vram_gb", &labels, v);
        }
        // What is running right now, not what the node could host.
        let running = match n.get("running_backends") {
            Some(Value::Object(m)) => Some(m.len()),
            Some(Value::Array(a)) => Some(a.len()),
            _ => None,
        };
        if let Some(r) = running {
            gauge("noo_node_backends_running", &labels, r as f64);
        }
    }
    out
}

fn shellexpand_home(path: &std::path::Path) -> std::path::PathBuf {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return std::path::PathBuf::from(home).join(rest);
        }
    }
    path.to_path_buf()
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── /health says less to a stranger ───────────────────────
    //
    // Until 2026-09-22 the full body went to anyone who could reach the
    // port: gateway version, engine, live peer count, every dependency's
    // health and every add-on's licence state. Nothing in the tree reads
    // those anonymously — the container healthcheck, the compose
    // healthcheck, the host watchdog and hostd's recreate gate all read
    // the status CODE — so the inventory was given away for nothing.

    // ── the add-on caller credential (followup 304) ──────────────

    #[test]
    fn a_minted_caller_key_is_healthy_and_says_no_more() {
        assert_eq!(addon_caller_dep(true, None), json!({"healthy": true, "optional": true}));
    }

    #[test]
    fn an_unminted_caller_key_is_unhealthy_with_its_reason_and_remedy() {
        let d = addon_caller_dep(false, Some("could not publish this boot's key: pool timed out"));
        assert_eq!(d["healthy"], false);
        assert_eq!(d["optional"], true, "it must never move /health's status code");
        assert_eq!(d["error"], "could not publish this boot's key: pool timed out");
        assert_eq!(d["remedy"], crate::addon_auth::MISSING_REMEDY);
        // Before init has run there is no reason yet, and still no pass.
        assert_eq!(addon_caller_dep(false, None)["healthy"], false);
    }

    fn deps_fixture() -> serde_json::Map<String, Value> {
        let mut m = serde_json::Map::new();
        m.insert("postgresql".into(), json!({"healthy": true}));
        m.insert("nats".into(), json!({"healthy": true}));
        m
    }

    #[test]
    fn an_anonymous_caller_gets_liveness_and_nothing_else() {
        let b = health_body("healthy", 5, deps_fixture(), json!({"trellion": "enabled"}), false);
        let obj = b.as_object().expect("an object");
        let keys: Vec<&str> = obj.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["status"], "anonymous /health leaked {keys:?}");
        assert_eq!(b["status"], "healthy");
    }

    /// i301 a.3: `dependencies.nats.state`, and the check never waits on a
    /// disconnected client (it serves degraded now, and /health must answer).
    #[test]
    fn the_nats_dependency_says_why_and_never_waits_on_a_dead_bus() {
        assert_eq!(nats_dependency_state(true, true), "connected");
        assert_eq!(nats_dependency_state(true, false), "unresponsive");
        assert_eq!(nats_dependency_state(false, false), "reconnecting");
        let src = include_str!("core.rs");
        let check = src.split("let nats_ok = ").nth(1).unwrap().split(';').next().unwrap();
        assert!(check.starts_with("crate::state::bus_connected(&state.nats)"), "the state is read first: {check}");
        assert!(check.contains("tokio::time::timeout(") && check.contains("state.nats.flush()"), "the ping is bounded: {check}");
    }

    fn h(pairs: &[(&str, &str)]) -> http::HeaderMap {
        let mut m = http::HeaderMap::new();
        for (k, v) in pairs {
            m.insert(http::HeaderName::from_bytes(k.as_bytes()).unwrap(), http::HeaderValue::from_str(v).unwrap());
        }
        m
    }

    /// 2026-11-01: an add-on page on another port of the console's host
    /// logged the console out. The session endpoints answer a browser only
    /// for the console's own origin; the CLI (no browser headers) as before.
    #[test]
    fn the_session_endpoints_refuse_a_browser_request_from_another_origin() {
        // Every current browser: Sec-Fetch-Site decides.
        assert!(session_origin_refusal(&h(&[("sec-fetch-site", "same-origin")])).is_ok());
        assert!(session_origin_refusal(&h(&[("sec-fetch-site", "none")])).is_ok(), "a navigation");
        for site in ["same-site", "cross-site", "Same-Site"] {
            let e = session_origin_refusal(&h(&[("sec-fetch-site", site), ("origin", "https://ctrl.ts.net:8443")]))
                .expect_err(site);
            assert!(e.contains("console's own pages"), "{e}");
        }
        // An older browser: Origin must be this Host (default ports folded).
        let host = "ctrl.ts.net";
        assert!(session_origin_refusal(&h(&[("origin", "https://ctrl.ts.net"), ("host", host)])).is_ok());
        assert!(session_origin_refusal(&h(&[("origin", "https://ctrl.ts.net:443"), ("host", host)])).is_ok());
        assert!(session_origin_refusal(&h(&[("origin", "https://ctrl.ts.net"), ("host", "ctrl.ts.net:443")])).is_ok());
        assert!(session_origin_refusal(&h(&[("origin", "http://127.0.0.1:8080"), ("host", "127.0.0.1:8080")])).is_ok());
        for bad in ["https://ctrl.ts.net:8443", "https://evil.example", "null", "file://x", "https://"] {
            assert!(session_origin_refusal(&h(&[("origin", bad), ("host", host)])).is_err(), "{bad}");
        }
        assert!(session_origin_refusal(&h(&[("origin", "https://ctrl.ts.net")])).is_err(), "no Host: refuse");
        // Not a browser: unchanged.
        assert!(session_origin_refusal(&h(&[])).is_ok());
        assert!(session_origin_refusal(&h(&[("authorization", "Bearer x")])).is_ok());
    }

    /// Each session handler asks FIRST: before a body is parsed, a cookie is
    /// read, a token is rotated or revoked, or a cookie is cleared.
    #[test]
    fn each_session_handler_checks_the_origin_before_anything_else() {
        let src = include_str!("core.rs");
        for (name, first_effect) in [
            ("async fn auth_token(", "serde_urlencoded::from_bytes::<TokenRequest>"),
            ("async fn auth_refresh_handler(", "jar.get(auth_refresh::REFRESH_COOKIE_NAME) {"),
            ("async fn auth_logout_handler(", "auth_refresh::lookup_token("),
        ] {
            let body = src.split(name).nth(1).unwrap_or_else(|| panic!("{name}")).split("\nasync fn ").next().unwrap();
            let check = body.find("session_origin_refusal(&headers)").unwrap_or_else(|| panic!("{name}: no origin check"));
            let effect = body.find(first_effect).unwrap_or_else(|| panic!("{name}: {first_effect}"));
            assert!(check < effect, "{name}: the origin check must come first");
            assert!(body[check..effect].contains("return session_origin_forbidden(why)"), "{name}");
        }
        let own = crate::test_src::own_code(src);
        let forbidden = crate::test_src::fn_body(&own, "fn session_origin_forbidden(");
        assert!(!forbidden.contains("Cookie") && !forbidden.contains("jar"), "a refusal sets or clears no cookie");
    }

    #[test]
    fn a_credential_gets_the_whole_picture() {
        let b = health_body("degraded", 5, deps_fixture(), json!({"trellion": "enabled"}), true);
        for k in ["status", "engine", "version", "peers", "dependencies", "addons"] {
            assert!(b.get(k).is_some(), "authenticated /health dropped {k}");
        }
        assert_eq!(b["peers"], 5);
        assert_eq!(b["dependencies"]["postgresql"]["healthy"], true);
        assert_eq!(b["addons"]["trellion"], "enabled");
    }

    /// `status` is the one field an anonymous consumer reads
    /// (`tests/integration/test_smoke_autonomy.py`), and a liveness
    /// endpoint that cannot say "degraded" is a status display.
    #[test]
    fn degraded_still_reaches_a_stranger() {
        let b = health_body("degraded", 0, deps_fixture(), json!({}), false);
        assert_eq!(b["status"], "degraded");
    }

    // ── Bootstrap admin gate ──────────────────────────────────
    //
    // The three states the gate exists to separate. `Unknown` is the one
    // that matters: it is what a Postgres outage looks like, and it must
    // behave like "an admin exists", not like "no admin exists".

    #[test]
    fn fresh_install_no_admin_rows_allows_the_bootstrap_credential() {
        assert!(env_fallback_allowed(AdminCensus::NoneEnabled));
    }

    #[test]
    fn after_bootstrap_an_existing_admin_closes_the_env_fallback() {
        assert!(!env_fallback_allowed(AdminCensus::AtLeastOne));
    }

    #[test]
    fn db_unreachable_does_not_reopen_the_env_fallback() {
        // Unreachable ≠ absent. If this ever flips, a database outage
        // becomes a privilege escalation.
        assert!(!env_fallback_allowed(AdminCensus::Unknown));
    }

    #[test]
    fn only_none_enabled_opens_the_gate() {
        // Exhaustive: any future census state defaults to closed.
        let open: Vec<AdminCensus> = [
            AdminCensus::NoneEnabled,
            AdminCensus::AtLeastOne,
            AdminCensus::Unknown,
        ]
        .into_iter()
        .filter(|c| env_fallback_allowed(*c))
        .collect();
        assert_eq!(open, vec![AdminCensus::NoneEnabled]);
    }

    /// i160a: the boot warning fires on bytes, not characters, and only past 72.
    #[test]
    fn overlong_is_counted_in_bytes_past_seventy_two() {
        assert_eq!(overlong_for_bcrypt(&"a".repeat(72)), None);
        assert_eq!(overlong_for_bcrypt(&"a".repeat(73)), Some(73));
        // 37 two-byte characters: 37 characters, 74 bytes.
        assert_eq!(overlong_for_bcrypt(&"é".repeat(37)), Some(74));
        assert_eq!(overlong_for_bcrypt(""), None);
    }

    /// i160a, the boot check's decision (the 0.6.16 rehearsal's no-item
    /// reason names this test): over 72 bytes logs, and alerts once only
    /// while the env fallback is a login path; 72 or fewer does nothing.
    /// And main.rs runs the check at boot.
    #[test]
    fn boot_check_logs_and_alerts_only_for_an_overlong_open_fallback() {
        use OverlongVerdict as V;
        let long = "a".repeat(80);
        assert_eq!(overlong_verdict(&long, true), V::LogAndAlert { bytes: 80 });
        assert_eq!(overlong_verdict(&long, false), V::Log { bytes: 80 });
        for fits in ["a".repeat(72), String::new()] {
            assert_eq!(overlong_verdict(&fits, true), V::Fits);
            assert_eq!(overlong_verdict(&fits, false), V::Fits);
        }
        let main_rs = include_str!("../main.rs");
        assert!(main_rs.contains("routes::core::warn_overlong_bootstrap_password(&st).await"),
            "main.rs must run the boot check");
    }

    /// i74 item 2, answered against the crate this gateway links: `hash`
    /// truncates at 72 bytes and `verify` agrees with it, so a 73-byte
    /// password and its 72-byte prefix are the same credential. If the crate
    /// ever stops truncating, this fails, and the boot warning (i160a) and
    /// i74's record must be revisited.
    #[test]
    fn bcrypt_hash_and_verify_truncate_at_seventy_two_bytes() {
        let long = format!("{}X", "a".repeat(72));
        let h = bcrypt::hash(&long, 4).expect("the truncating hash accepts 73 bytes");
        assert!(bcrypt::verify(&long[..72], &h).unwrap(), "the 72-byte prefix logs in");
        assert!(bcrypt::verify(format!("{}Y", "a".repeat(72)), &h).unwrap(), "so does any 73rd byte");
        assert!(!bcrypt::verify("a".repeat(71), &h).unwrap(), "a 71-byte prefix does not");
        assert!(bcrypt::non_truncating_hash(&long, 4).is_err(), "the non-truncating variant refuses it");
    }

    #[test]
    fn env_admin_is_only_a_candidate_when_configured_and_named() {
        std::env::set_var("NOO_ADMIN_USER", "bootstrap-admin");
        std::env::set_var("NOO_ADMIN_PASSWORD", "s3cret");

        // Wrong username → not a candidate at all (no DB hit needed).
        assert!(lookup_user_env("someone-else").is_none());

        let rec = lookup_user_env("bootstrap-admin").expect("candidate");
        assert_eq!(rec.username, "bootstrap-admin");
        assert!(!rec.disabled);
        // Bootstrap must be able to create the first real account.
        assert!(rec.scopes.contains(&"admin".to_string()));
        assert_eq!(rec.role, crate::auth::Role::Admin);
        // The record carries a bcrypt hash, never the plaintext.
        assert!(rec.hashed_password.starts_with("$2"));
        assert!(bcrypt::verify("s3cret", &rec.hashed_password).unwrap());

        // Unset password → no bootstrap identity at all.
        std::env::set_var("NOO_ADMIN_PASSWORD", "");
        assert!(lookup_user_env("bootstrap-admin").is_none());

        std::env::remove_var("NOO_ADMIN_USER");
        std::env::remove_var("NOO_ADMIN_PASSWORD");
    }

    #[test]
    fn dual_emit_derives_tier_scopes_from_role_and_keeps_extras() {
        use crate::auth::Role;
        let s = |xs: &[&str]| xs.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        // Role is the source of truth: stored tier scopes are NOT copied.
        assert_eq!(
            dual_emit_scopes(Role::User, &s(&["read", "write", "admin"])),
            s(&["read"]),
            "a demoted account's stale stored scopes must not leak into tokens"
        );
        assert_eq!(dual_emit_scopes(Role::Operator, &s(&["read"])), s(&["read", "write"]));
        assert_eq!(
            dual_emit_scopes(Role::Admin, &s(&[])),
            s(&["read", "write", "admin"])
        );
        // Non-tier scopes ride along: ingest (capability) and peer (confinement).
        assert_eq!(
            dual_emit_scopes(Role::User, &s(&["read", "ingest"])),
            s(&["read", "ingest"])
        );
        // `graph` (the six audience-scoped graph query routes) rides the same way.
        assert_eq!(
            dual_emit_scopes(Role::User, &s(&["read", "graph"])),
            s(&["read", "graph"])
        );
        assert_eq!(
            dual_emit_scopes(Role::User, &s(&["peer"])),
            s(&["read", "peer"]),
            "dropping 'peer' would UN-confine a peer-scoped account"
        );
    }

    #[test]
    fn extract_client_meta_trusts_forwarding_headers_only_behind_a_proxy() {
        let mut h = http::HeaderMap::new();
        h.insert("x-forwarded-for", "203.0.113.7, 10.0.0.1".parse().unwrap());
        // Loopback peer = the reverse proxy. The client is what THAT proxy
        // appended — the rightmost entry — not the leftmost, which is
        // whatever the client wrote itself.
        let (_, ip) = extract_client_meta(&h, Some("127.0.0.1"));
        assert_eq!(ip.as_deref(), Some("10.0.0.1"));

        let mut h2 = http::HeaderMap::new();
        h2.insert("x-real-ip", "198.51.100.9".parse().unwrap());
        let (_, ip2) = extract_client_meta(&h2, Some("127.0.0.1"));
        assert_eq!(ip2.as_deref(), Some("198.51.100.9"));

        // A direct (untrusted) peer cannot choose what the audit log says:
        // its own socket address is recorded, not its header (U13).
        let (_, spoofed) = extract_client_meta(&h, Some("198.51.100.42"));
        assert_eq!(spoofed.as_deref(), Some("198.51.100.42"));

        // No forwarding headers → the peer; no peer either → no IP.
        let (_, ip3) = extract_client_meta(&http::HeaderMap::new(), Some("203.0.113.9"));
        assert_eq!(ip3.as_deref(), Some("203.0.113.9"));
        let (_, ip4) = extract_client_meta(&http::HeaderMap::new(), None);
        assert_eq!(ip4, None);
    }

    #[test]
    fn cluster_gauges_omit_unknown_telemetry_rather_than_zeroing_it() {
        // n2 is not in gossip: no `current_load`. Emitting 0.0 would graph it
        // as completely idle, which is the node an operator sends work to.
        let nodes = vec![
            json!({"id": "n1", "tier": 1, "status": "online", "current_load": 0.25,
                   "vram_gb": 24.0, "running_backends": {"vllm": "qwen3:8b"}}),
            json!({"id": "n2", "tier": 3, "status": "offline", "vram_gb": 0.0}),
        ];
        let out = render_cluster_gauges(&nodes);

        assert!(out.contains("noo_cluster_nodes_total 2\n"));
        assert!(out.contains("noo_cluster_nodes_online 1\n"));
        assert!(out.contains("noo_cluster_nodes_offline 1\n"));
        assert!(out.contains("noo_cluster_nodes_busy 0\n"));
        assert!(out.contains("noo_cluster_tier1_nodes 1\n"));
        assert!(out.contains("noo_cluster_tier3_nodes 1\n"));
        assert!(out.contains("noo_cluster_vram_total_gb 24\n"));

        assert!(out.contains("noo_node_load{node=\"n1\"} 0.25\n"));
        assert!(out.contains("noo_node_backends_running{node=\"n1\"} 1\n"));
        // The whole point: no load series at all for the node that reported none.
        assert!(!out.contains("noo_node_load{node=\"n2\"}"), "unknown load must be absent, not 0");
        assert!(!out.contains("noo_node_backends_running{node=\"n2\"}"));
        // Tier IS known for n2, so it is emitted.
        assert!(out.contains("noo_node_tier{node=\"n2\"} 3\n"));
    }

    #[test]
    fn a_node_without_an_id_produces_no_per_node_series() {
        // An unlabelled series would collide with every other node's.
        let nodes = vec![json!({"tier": 2, "status": "online", "current_load": 0.5})];
        let out = render_cluster_gauges(&nodes);
        assert!(out.contains("noo_cluster_nodes_total 1\n"));
        assert!(!out.contains("noo_node_load"));
    }

    // ── R5/D6: the placeholder JWT secret ─────────────────────────────

    fn a_user() -> UserRecord {
        UserRecord {
            username: "alice".into(),
            hashed_password: "x".into(),
            disabled: false,
            scopes: vec!["read".into()],
            role: crate::auth::Role::User,
        }
    }

    /// Minting with the public placeholder produces a FORGEABLE token, and
    /// the middleware refuses those anyway — so the mint must refuse first.
    /// FAILS on the unfixed code, which happily signed with it.
    ///
    /// Serialised with the `/auth/me` test below via one env var, so the two
    /// live in one `#[test]` rather than racing each other: cargo runs tests
    /// in the same process and `set_var` is global.
    #[test]
    fn the_insecure_default_secret_mints_nothing_and_validates_nothing() {
        let prev = std::env::var("NOO_JWT_SECRET").ok();

        // 1. Unset entirely → jwt_secret() falls back to the placeholder.
        std::env::remove_var("NOO_JWT_SECRET");
        std::env::remove_var("NOO_SECRET_NOO_JWT_SECRET");
        assert!(
            matches!(issue_access_token(&a_user()), Err(TokenIssueError::InsecureSecret)),
            "an unset NOO_JWT_SECRET must not mint a token"
        );

        // 2. Explicitly set TO the placeholder — the shape a .env.example
        //    copy-paste produces.
        std::env::set_var("NOO_JWT_SECRET", crate::auth::INSECURE_DEFAULT_JWT_SECRET);
        assert!(matches!(
            issue_access_token(&a_user()),
            Err(TokenIssueError::InsecureSecret)
        ));
        // …and the predicate /auth/me now shares with the middleware agrees.
        assert!(crate::auth::jwt_secret_is_insecure(&jwt_secret()));

        // 3. Empty string — the other state the old `is_empty()` check caught,
        //    which must keep failing.
        std::env::set_var("NOO_JWT_SECRET", "");
        assert!(crate::auth::jwt_secret_is_insecure(&jwt_secret()));

        // 4. A real secret mints, so the guard is a gate and not a wall.
        std::env::set_var("NOO_JWT_SECRET", "a-real-secret-value-not-the-placeholder");
        assert!(!crate::auth::jwt_secret_is_insecure(&jwt_secret()));
        let (token, expires_in) =
            issue_access_token(&a_user()).expect("a configured secret must mint");
        assert!(!token.is_empty() && expires_in > 0);

        match prev {
            Some(v) => std::env::set_var("NOO_JWT_SECRET", v),
            None => std::env::remove_var("NOO_JWT_SECRET"),
        }
    }

    /// `/auth/me` must use the SAME predicate as the middleware, not its own
    /// `is_empty()`. Pinned against the source so a future edit that
    /// reintroduces the narrower check fails here.
    #[test]
    fn auth_me_uses_the_shared_insecure_secret_predicate() {
        let src = include_str!("core.rs");
        let start = src.find("async fn auth_me(").expect("handler present");
        let rest = &src[start..];
        let end = rest.find("\n// ── User lookup helpers").unwrap_or(rest.len());
        let body = &rest[..end];
        assert!(
            body.contains("jwt_secret_is_insecure(&secret)"),
            "/auth/me must refuse via the shared predicate"
        );
        assert!(
            !body.contains("if secret.is_empty()"),
            "the narrower is_empty() check is exactly the D6 bug — it accepts the placeholder"
        );
    }

    /// i191 D2: an unrecorded strike must refuse; a recorded one must not.
    #[test]
    fn an_unrecorded_strike_fails_closed() {
        assert_eq!(strike_outcome(&Ok(())), StrikeOutcome::Counted);
        assert_eq!(
            strike_outcome(&Err(sqlx::Error::PoolTimedOut)),
            StrikeOutcome::Unrecorded
        );
        assert_eq!((LOCKOUT_STRIKES, LOCKOUT_MINUTES), (5, 15));
    }

    // ── R6: /auth/token abuse controls ────────────────────────────────

    /// The per-subject bucket actually stops at its limit — and keeps
    /// stopping. A limiter that resets on every call is the classic
    /// passes-without-checking failure, so the over-limit case is asserted
    /// twice.
    #[test]
    fn the_local_login_bucket_stops_at_the_limit() {
        let key = "test-bucket-alpha";
        for i in 1..=5u32 {
            assert_eq!(local_login_bucket(key, true), i);
        }
        // Peeking must NOT consume: the bootstrap-failure gate reads this.
        assert_eq!(local_login_bucket(key, false), 5);
        assert_eq!(local_login_bucket(key, false), 5);
        // Consuming past the limit keeps climbing, so `count <= limit` stays
        // false rather than wrapping back to allowed.
        assert_eq!(local_login_bucket(key, true), 6);
        assert!(local_login_bucket(key, false) > 5);
    }

    /// Separate namespaces must not share a budget: an attacker hammering
    /// one username must not lock out a different one, and the IP bucket
    /// must not be drained by the username bucket.
    #[test]
    fn login_buckets_are_keyed_independently() {
        assert_eq!(local_login_bucket("login-user:bravo", true), 1);
        assert_eq!(local_login_bucket("login-user:charlie", true), 1);
        assert_eq!(local_login_bucket("login-ip:bravo", true), 1);
        assert_eq!(local_login_bucket("login-user:bravo", false), 1);
    }

    /// The caps are the point: the global 600/min/IP limiter is 600 bcrypt
    /// verifies on this route, and five failures lock a real account. If
    /// someone raises these back toward the global cap, the control is gone.
    ///
    /// `const` blocks, so raising a cap past its bound is a BUILD error
    /// rather than a red test — the values are compile-time known, and an
    /// invariant that can be checked then should be. (It is also what
    /// `clippy::assertions_on_constants` asks for.)
    ///
    /// Verified by setting `LOGIN_IP_LIMIT` to 600: `error[E0080]:
    /// evaluation panicked: per-IP login cap must stay tight`. Note WHERE
    /// that lands — post-monomorphization const evaluation runs at codegen,
    /// so `cargo check --tests` compiles this happily and only `cargo
    /// test` / `cargo clippy` / a real build catch it. Do not take a green
    /// `cargo check` as evidence these bounds hold.
    #[test]
    fn the_login_caps_stay_far_below_the_global_limiter() {
        const { assert!(LOGIN_IP_LIMIT <= 60, "per-IP login cap must stay tight") };
        const {
            assert!(
                LOGIN_USER_LIMIT < LOGIN_IP_LIMIT,
                "one username must be cheaper to exhaust than a whole IP"
            )
        };
        const {
            assert!(
                BOOTSTRAP_FAILURE_LIMIT == 5,
                "match the noo_users lockout threshold"
            )
        };
    }

    /// The bootstrap admin's failure gate and the decoy hash must both be
    /// wired into `auth_token`, in the right order: the gate BEFORE bcrypt
    /// (or it is only a log line), the decoy ON the not-found path (or the
    /// endpoint is an enumeration oracle).
    #[test]
    fn auth_token_gates_before_bcrypt_and_pays_the_decoy_cost() {
        let src = include_str!("core.rs");
        let start = src.find("async fn auth_token(").expect("handler present");
        let rest = &src[start..];
        let end = rest.find("\n/// POST /auth/refresh").unwrap_or(rest.len());
        let body = &rest[..end];

        let rate_gate = body.find("login_rate_refusal(").expect("rate gate present");
        let decoy = body.find("decoy_hash()").expect("decoy verify present");
        let boot_gate = body
            .find("bootstrap_failures_remaining(")
            .expect("bootstrap gate present");
        let verify = body.find("bcrypt::verify(&creds.password, &user.hashed_password)")
            .expect("the real verify");
        let lookup = body.find("lookup_user_db(").expect("db lookup");

        assert!(rate_gate < lookup, "rate limiting must precede the DB work it protects");
        assert!(decoy < verify, "the unknown-user decoy is on the early return path");
        assert!(boot_gate < verify, "the bootstrap lockout must gate BEFORE bcrypt");
    }

    /// The host ticket rides the same rate gate as a password login, and is
    /// dispatched before any password work.
    #[test]
    fn the_host_ticket_grant_is_rate_limited_like_a_login() {
        let src = include_str!("core.rs");
        let start = src.find("async fn auth_token(").expect("handler present");
        let body = &src[start..];
        let body = &body[..body.find("\nasync fn issue_login(").expect("issue_login follows")];
        let rate_gate = body.find("login_rate_refusal(").expect("rate gate present");
        let ticket = body.find("== Some(HOST_TICKET_GRANT)").expect("the host ticket grant is dispatched");
        let lookup = body.find("lookup_user_db(").expect("db lookup");
        assert!(rate_gate < ticket, "a ticket guess must cost the same rate budget as a password guess");
        assert!(ticket < lookup, "the ticket is dispatched before the password path");
    }

    /// A ticket logs in once, for the account it names, before it expires.
    /// Against the real migration's table. Skips without NOO_BROKER_TEST_DSN.
    #[tokio::test]
    async fn a_host_ticket_is_spent_exactly_once() {
        let Some(dsn) = std::env::var("NOO_BROKER_TEST_DSN").ok().filter(|s| !s.is_empty()) else {
            return;
        };
        let admin = sqlx::postgres::PgPoolOptions::new().max_connections(1).connect(&dsn).await.expect("connect");
        let _ = sqlx::raw_sql("DROP DATABASE IF EXISTS host_ticket_test (FORCE)").execute(&admin).await;
        sqlx::raw_sql("CREATE DATABASE host_ticket_test").execute(&admin).await.expect("create scratch db");
        let (head, _) = dsn.rsplit_once('/').expect("dsn has a path");
        let db = sqlx::postgres::PgPoolOptions::new()
            .max_connections(2)
            .connect(&format!("{head}/host_ticket_test"))
            .await
            .expect("connect scratch");
        let m = crate::mesh_migrate::MIGRATIONS
            .iter()
            .find(|m| m.revision == "081_host_login_tickets")
            .expect("the migration exists");
        sqlx::raw_sql(m.sql).execute(&db).await.expect("the migration applies");
        let put = |raw: &'static str, user: &'static str, ttl: &'static str| {
            let db = db.clone();
            async move {
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "INSERT INTO noo_host_login_tickets (token_hash, username, purpose, expires_at) \
                     VALUES ($1, $2, 'test', now() + interval '{ttl}')"
                )))
                .bind(crate::auth_refresh::hash_token(raw))
                .bind(user)
                .execute(&db)
                .await
                .expect("insert");
            }
        };
        put("noo-ht-a", "admin", "5 minutes").await;
        put("noo-ht-old", "admin", "-1 minutes").await;
        assert_eq!(spend_host_ticket(&db, "noo-ht-a", "mallory").await.unwrap(), None, "for another account");
        assert_eq!(spend_host_ticket(&db, "noo-ht-a", "admin").await.unwrap().as_deref(), Some("test"));
        assert_eq!(spend_host_ticket(&db, "noo-ht-a", "admin").await.unwrap(), None, "spent once only");
        assert_eq!(spend_host_ticket(&db, "noo-ht-old", "admin").await.unwrap(), None, "expired");
        assert_eq!(spend_host_ticket(&db, "noo-ht-never", "admin").await.unwrap(), None, "unknown");
        drop(db);
        let _ = sqlx::raw_sql("DROP DATABASE IF EXISTS host_ticket_test (FORCE)").execute(&admin).await;
    }
}
