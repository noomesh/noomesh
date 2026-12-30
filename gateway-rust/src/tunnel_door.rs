// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! The loopback door onto the node tunnels.
//!
//! Four gateway call sites send inference as `node_link::backend_stream(...)`
//! and read the answer from the `reqwest::RequestBuilder` it returns; those
//! signatures are frozen (the harness session builds on them). A reqwest
//! client cannot be pointed at a custom transport, so a stream bound for a
//! tunnelled node is carried by rewriting its URL to this door: a tiny HTTP
//! server on 127.0.0.1 inside the gateway that turns each request into a
//! tunnel stream ([`crate::tunnel::Session::request`]) and streams the
//! answer back, byte for byte.
//!
//! What the door is NOT: it dials nothing. It forwards to a node that holds a
//! live tunnel to this gateway, by id, and to nowhere else. It binds loopback
//! only, starts with the first tunnel (a fleet with no tunnel has no
//! listener), and every request carries a 256-bit secret in the
//! `x-noo-tunnel-door` HEADER, generated per process and held only in memory
//! (never in env, a file, a metric or a URL); a request without it, or with a
//! wrong one, is a 404. It is a header and not part of the path because
//! reqwest prints the full URL in its error text and callers log that: a
//! secret in the URL would reach the gateway log on the first failed stream.
//! The secret is the only thing a process in the gateway's network namespace
//! lacks. The
//! node never sees the door: it sees a stream from its tunnel, served as the
//! controller; nothing in the request names a principal.
//!
//! A tunnel that drops mid-stream ends the door's response without the
//! terminating chunk (hyper reports an incomplete body to the caller); the
//! precise cause, `tunnel_lost`, is in the gateway's log and the per-node
//! `tunnel_aborts` counter. A tunnel that fails BEFORE the response head is a
//! plain 502 (`x-noo-tunnel-error`), which every caller already treats as the
//! backend being down, so inference may try another node: nothing was sent.

use std::sync::{Arc, OnceLock};

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderName, HeaderValue, StatusCode};

/// How long the door waits for a node's response head: the stream idle
/// default, so a cold model load keeps its old patience.
pub const DOOR_HEAD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

/// The header that carries the door secret.
pub const DOOR_HEADER: &str = "x-noo-tunnel-door";
use axum::response::{IntoResponse, Response};
use axum::Router;
use futures::StreamExt;
use serde_json::json;

use crate::tunnel::{hub, TunnelBody, TunnelError, TunnelRequest};

struct Door {
    port: u16,
    secret: String,
}

static DOOR: OnceLock<Door> = OnceLock::new();
static START: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Start the door once. Idempotent; a failure to bind is logged and leaves
/// the door absent, which means "no stream is carried by the tunnel" (calls
/// stay on HTTPS), never an error to the caller.
pub async fn ensure_started() {
    if DOOR.get().is_some() {
        return;
    }
    let _g = START.lock().await;
    if DOOR.get().is_some() {
        return;
    }
    let std_listener = match std::net::TcpListener::bind(("127.0.0.1", 0)) {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(error = %e, "tunnel door: could not bind loopback; streams stay on HTTPS");
            return;
        }
    };
    let _ = std_listener.set_nonblocking(true);
    let Ok(addr) = std_listener.local_addr() else { return };
    let secret = format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple());
    let app: Router = Router::new().fallback(door).with_state(Arc::new(secret.clone()));
    #[cfg(not(test))]
    {
        let listener = match tokio::net::TcpListener::from_std(std_listener) {
            Ok(l) => l,
            Err(e) => {
                tracing::error!(error = %e, "tunnel door: could not listen; streams stay on HTTPS");
                return;
            }
        };
        tokio::spawn(serve_door(listener, app));
    }
    // Each #[tokio::test] runs its own runtime, and a door spawned on the
    // first one would die with it; the shared test door gets its own.
    #[cfg(test)]
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("door runtime")
            .block_on(async move { serve_door(tokio::net::TcpListener::from_std(std_listener).expect("door listener"), app).await })
    });
    let _ = DOOR.set(Door { port: addr.port(), secret });
}

async fn serve_door(listener: tokio::net::TcpListener, app: Router) {
    if let Err(e) = axum::serve(listener, app).await {
        tracing::error!(error = %e, "tunnel door stopped");
    }
}

fn host_key(u: &reqwest::Url) -> Option<String> {
    Some(format!("{}:{}", u.host_str()?.to_ascii_lowercase(), u.port_or_known_default()?))
}

/// Where a stream bound for `url` (a node agent's `https://host:8081/...`)
/// should be sent: the door, when that node advertises and holds a live
/// tunnel; else `url` unchanged, with the HTTPS stream counted against the
/// node. Pure routing: nothing is sent here.
pub fn carry(url: &str) -> String {
    if !crate::node_link::is_agent_url(url) {
        return url.to_string();
    }
    let Ok(u) = reqwest::Url::parse(url) else { return url.to_string() };
    let Some(key) = host_key(&u) else { return url.to_string() };
    let node = hub().node_for_host(&key);
    if let (Some(node), Some(door)) = (node.as_deref(), DOOR.get()) {
        if crate::tunnel::enabled() && hub().live(node).is_some() {
            let mut target = format!("http://127.0.0.1:{}/{}{}", door.port, urlencoding::encode(node), u.path());
            if let Some(q) = u.query() {
                target.push('?');
                target.push_str(q);
            }
            return target;
        }
    }
    crate::node_rpc::note_https(node.as_deref().unwrap_or(&key), false);
    url.to_string()
}

/// The door URL for a path on `node`, when `node` has a live tunnel.
pub fn door_url(node: &str, path: &str) -> Option<String> {
    let door = DOOR.get()?;
    if !crate::tunnel::enabled() || hub().live(node).is_none() {
        return None;
    }
    Some(format!("http://127.0.0.1:{}/{}{}", door.port, urlencoding::encode(node), path))
}

/// The door secret, for tests only.
#[cfg(test)]
pub fn test_secret() -> String {
    DOOR.get().map(|d| d.secret.clone()).unwrap_or_default()
}

/// Add the door secret to a request aimed at the door; any other request is
/// returned unchanged. The secret never appears in the URL.
pub fn mark(req: reqwest::RequestBuilder, url: &str) -> reqwest::RequestBuilder {
    match DOOR.get() {
        Some(d) if url.starts_with(&format!("http://127.0.0.1:{}/", d.port)) => match HeaderValue::from_str(&d.secret) {
            Ok(mut v) => {
                // Sensitive: left out of Debug output and not forwarded as a
                // credential by HTTP/2 header compression.
                v.set_sensitive(true);
                req.header(DOOR_HEADER, v)
            }
            Err(_) => req,
        },
        _ => req,
    }
}

fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The header the door sets on every answer it makes itself, naming why.
pub const ERROR_HEADER: &str = "x-noo-tunnel-error";
/// The code for a tunnel that failed BEFORE the node's response head.
pub const LOST: &str = "tunnel_lost";
/// The code when the node holds no tunnel to this gateway at all.
pub const UNAVAILABLE: &str = "tunnel_unavailable";

/// Is this answer the door's own pre-head `tunnel_lost` 502? Then the node
/// sent nothing back and the caller has received nothing: an inference
/// call may be sent again, to the same node after a wait or to another
/// (live, 0.6.26 roll, 2026-11-17T17:01:09Z: a chat 502 while node-a's agent
/// restarted; the backend answered again 0.7 s later). A tunnel that drops
/// MID-stream is never this: its 200 head already left, and the body ends
/// short. Keyed on the door's header, which a plain HTTPS backend does not
/// send, never on a word in the body.
pub fn lost_before_head(status: u16, headers: &axum::http::HeaderMap) -> bool {
    status == StatusCode::BAD_GATEWAY.as_u16()
        && headers.get(ERROR_HEADER).and_then(|v| v.to_str().ok()) == Some(LOST)
}

/// Is this answer the door's own "no tunnel to that node now"? By itself a
/// node that is away; right after the node cut a call, its restart
/// (node_restart). Keyed on the door's header, like [`lost_before_head`].
pub fn no_live_tunnel(status: u16, headers: &axum::http::HeaderMap) -> bool {
    status == StatusCode::BAD_GATEWAY.as_u16()
        && headers.get(ERROR_HEADER).and_then(|v| v.to_str().ok()) == Some(UNAVAILABLE)
}

fn error_response(status: StatusCode, code: &str, detail: String) -> Response {
    let mut r = (status, axum::Json(json!({"detail": detail, "error": code}))).into_response();
    if let Ok(v) = HeaderValue::from_str(code) {
        r.headers_mut().insert(ERROR_HEADER, v);
    }
    if status == StatusCode::SERVICE_UNAVAILABLE {
        r.headers_mut().insert("retry-after", HeaderValue::from_static("1"));
    }
    r
}

/// Split `/{node}/{rest}` into `(node, "/rest?query")`.
fn parse_target(path: &str, query: Option<&str>) -> Option<(String, String)> {
    let tail = path.strip_prefix('/')?;
    let (node_enc, rest) = match tail.split_once('/') {
        Some((n, r)) => (n, format!("/{r}")),
        None => (tail, "/".to_string()),
    };
    let node = urlencoding::decode(node_enc).ok()?.into_owned();
    if node.is_empty() {
        return None;
    }
    let mut target = rest;
    if let Some(q) = query {
        target.push('?');
        target.push_str(q);
    }
    Some((node, target))
}

async fn door(State(secret): State<Arc<String>>, req: axum::extract::Request) -> Response {
    let (parts, body) = req.into_parts();
    // Secret first, before the path is looked at; nothing below prints the
    // request path or headers.
    let presented = parts.headers.get(DOOR_HEADER).and_then(|v| v.to_str().ok()).unwrap_or("");
    if !ct_eq(presented, &secret) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Some((node, target)) = parse_target(parts.uri.path(), parts.uri.query()) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(sess) = hub().live(&node) else {
        return error_response(StatusCode::BAD_GATEWAY, UNAVAILABLE, format!("node {node} has no live tunnel"));
    };
    let headers: Vec<(String, String)> = parts
        .headers
        .iter()
        .filter(|(k, _)| k.as_str() != DOOR_HEADER)
        .filter_map(|(k, v)| v.to_str().ok().map(|v| (k.as_str().to_string(), v.to_string())))
        .collect();
    let stream = body.into_data_stream().map(|r| r.map_err(std::io::Error::other)).boxed();
    let treq = TunnelRequest { method: parts.method.as_str().to_string(), path: target, headers, body: TunnelBody::Stream(stream) };
    // No total bound (a stream may run for minutes), but a node that never
    // answers must not hold one of its stream places forever.
    match sess.request_with(treq, None, Some(DOOR_HEAD_TIMEOUT)).await {
        Ok(resp) => {
            let mut b = Response::builder().status(resp.status);
            if let Some(h) = b.headers_mut() {
                let redirect = (300..400).contains(&resp.status);
                for (k, v) in &resp.headers {
                    if crate::tunnel::drop_response_header(k) {
                        continue;
                    }
                    // The caller's client follows redirects and would carry
                    // the door header to wherever a node points it. A node
                    // answering a tunnel stream with a redirect gets none.
                    if redirect && k.eq_ignore_ascii_case("location") {
                        continue;
                    }
                    if let (Ok(name), Ok(val)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(v)) {
                        h.append(name, val);
                    }
                }
            }
            b.body(Body::from_stream(resp.body)).unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response())
        }
        Err(e @ TunnelError::Busy { .. }) => error_response(StatusCode::SERVICE_UNAVAILABLE, "tunnel_busy", e.to_string()),
        Err(e @ TunnelError::BadRequest(_)) => error_response(StatusCode::BAD_REQUEST, "tunnel_request", e.to_string()),
        Err(e) => error_response(StatusCode::BAD_GATEWAY, LOST, e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The door's own pre-head loss is the rule, and only that: built by the
    /// door's `error_response`, its body is the one the gateway logged live
    /// (0.6.26 roll, ref-0fe0d2de82).
    #[tokio::test]
    async fn the_doors_pre_head_loss_and_nothing_else_is_the_rule() {
        let lost = error_response(StatusCode::BAD_GATEWAY, LOST, "tunnel_lost: the tunnel to node node-a dropped (the connection failed)".into());
        assert!(lost_before_head(lost.status().as_u16(), lost.headers()));
        let body = axum::body::to_bytes(lost.into_body(), 4096).await.expect("body");
        assert_eq!(
            std::str::from_utf8(&body).expect("utf8"),
            r#"{"detail":"tunnel_lost: the tunnel to node node-a dropped (the connection failed)","error":"tunnel_lost"}"#
        );
        // The door's other answers are not a lost tunnel.
        let busy = error_response(StatusCode::SERVICE_UNAVAILABLE, "tunnel_busy", "full".into());
        assert!(!lost_before_head(busy.status().as_u16(), busy.headers()), "busy is load, decided elsewhere");
        let bad = error_response(StatusCode::BAD_REQUEST, "tunnel_request", "bad".into());
        assert!(!lost_before_head(bad.status().as_u16(), bad.headers()));
        // The header is the rule, with that code, on a 502 only.
        let mut h = axum::http::HeaderMap::new();
        assert!(!lost_before_head(502, &h), "a plain 502 is the backend's own");
        h.insert(ERROR_HEADER, HeaderValue::from_static("tunnel_reset"));
        assert!(!lost_before_head(502, &h), "another code is not a pre-head loss");
        h.insert(ERROR_HEADER, HeaderValue::from_static(LOST));
        assert!(lost_before_head(502, &h));
        // A mid-stream drop's head is the node's 200: never this rule.
        assert!(!lost_before_head(200, &h));
    }

    /// The door's "no tunnel" is told from its loss, by its header on a 502.
    #[test]
    fn no_live_tunnel_is_the_doors_own_answer_and_not_a_loss() {
        let none = error_response(StatusCode::BAD_GATEWAY, UNAVAILABLE, "node node_a has no live tunnel".into());
        assert!(no_live_tunnel(none.status().as_u16(), none.headers()));
        assert!(!lost_before_head(none.status().as_u16(), none.headers()));
        assert!(!no_live_tunnel(503, none.headers()), "on a 502 only");
        let lost = error_response(StatusCode::BAD_GATEWAY, LOST, "gone".into());
        assert!(!no_live_tunnel(lost.status().as_u16(), lost.headers()));
        assert!(!no_live_tunnel(502, &axum::http::HeaderMap::new()), "a plain 502 is the backend's own");
    }

    #[test]
    fn the_door_path_is_node_and_the_untouched_rest() {
        let (n, t) = parse_target("/host9/v1/chat/completions", Some("a=1&b=%2F")).unwrap();
        assert_eq!((n.as_str(), t.as_str()), ("host9", "/v1/chat/completions?a=1&b=%2F"));
        let (n, t) = parse_target("/ct%72l/api/containers/x/proxy/a%2Fb", None).unwrap();
        assert_eq!((n.as_str(), t.as_str()), ("ctrl", "/api/containers/x/proxy/a%2Fb"), "the rest keeps its percent-encoding");
        assert_eq!(parse_target("/host9", None).unwrap().1, "/");
        assert!(parse_target("//gpu", None).is_none(), "an empty node id");
        assert!(parse_target("/", None).is_none());
        assert!(parse_target("", None).is_none());
    }

    #[test]
    fn constant_time_equality_is_equality() {
        assert!(ct_eq("abc", "abc"));
        assert!(!ct_eq("abc", "abd"));
        assert!(!ct_eq("abc", "abcd"));
        assert!(!ct_eq("", "a"));
    }

    #[test]
    fn a_url_that_is_not_a_node_agent_is_never_carried() {
        assert_eq!(carry("http://noo-vllm:8000/v1/chat/completions"), "http://noo-vllm:8000/v1/chat/completions");
        assert_eq!(carry("not a url :8081"), "not a url :8081");
    }
}
