// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! How large a request to the two MCP doors may be.
//!
//! Every door request is limited to [`MAX_RPC_BODY`] (256 KiB), except a
//! `tools/call` that names a bridged server's tool, which may be as large as
//! `mcp_bridge.max_call_mib` (16 MiB at most). A door authenticates the key
//! FIRST and only then reads the body, so a caller without a valid key never
//! has a body buffered; the read stops at the larger of the two limits.
//!
//! Only a body over 256 KiB is looked into: the method and tool name are read
//! (nothing else is built from the arguments) to learn whether it is a bridged
//! call. The decision itself, [`decide`], is pure and shared by both doors.
//!
//! A refusal is a JSON-RPC error with the stable name `request_too_large`, in
//! the message and in `error.data.name`, stating the limit and the size.

use axum::{
    body::{Body, Bytes},
    http::{header, HeaderMap, StatusCode},
    response::Response,
};
use futures::{Stream, StreamExt};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::config::McpBridgeConfig;
use crate::mcp_external::MAX_RPC_BODY;
use crate::state::AppState;

/// JSON-RPC implementation-defined code for a request over its limit.
pub(crate) const ERR_REQUEST_TOO_LARGE: i32 = -32030;
/// The stable name of the refusal.
pub(crate) const REQUEST_TOO_LARGE: &str = "request_too_large";
/// The largest reply the node agent reads from a bridged server (16 MiB).
/// A constant in this release: the agent has no setting for it.
pub(crate) const NODE_REPLY_BYTES: usize = 16 << 20;
/// The most the gateway reads of a node's answer to a bridged call: the
/// node's reply limit plus 1 MiB for the envelope around it.
pub(crate) const REPLY_READ_CAP: usize = NODE_REPLY_BYTES + (1 << 20);

/// The two limits a door request is held to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Limits {
    /// Any request: 256 KiB.
    pub(crate) door: usize,
    /// A tool call to a bridged server.
    pub(crate) bridged_call: usize,
}

impl Limits {
    pub(crate) fn new(cfg: &McpBridgeConfig) -> Limits {
        Limits { door: MAX_RPC_BODY, bridged_call: cfg.max_call_bytes().max(MAX_RPC_BODY) }
    }

    /// The most any request may be: reading stops here.
    fn outer(&self) -> usize {
        self.door.max(self.bridged_call)
    }
}

/// A request over its limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Refusal {
    /// The limit that applied: the bridged-call limit when `bridged`, else the door's.
    pub(crate) limit: usize,
    /// Bytes received; a lower bound when `exact` is false.
    pub(crate) received: usize,
    pub(crate) exact: bool,
    /// The request is a bridged tool call.
    pub(crate) bridged: bool,
}

impl Refusal {
    pub(crate) fn message(&self) -> String {
        let got = if self.exact {
            format!("{} bytes", self.received)
        } else {
            format!("more than {} bytes", self.limit)
        };
        if self.bridged {
            format!("{REQUEST_TOO_LARGE}: the request ({got}) is over the {}-byte limit for a bridged tool call", self.limit)
        } else {
            format!(
                "{REQUEST_TOO_LARGE}: the request ({got}) is over the {}-byte limit for this request (only a tools/call to a bridged server may be larger)",
                self.limit
            )
        }
    }

    /// The JSON-RPC answer: HTTP 200 like any JSON-RPC error.
    pub(crate) fn response(&self, id: Value) -> Response {
        crate::mcp_protocol::modern_error(
            StatusCode::OK,
            id,
            ERR_REQUEST_TOO_LARGE,
            &self.message(),
            Some(json!({ "name": REQUEST_TOO_LARGE, "limit_bytes": self.limit, "received_bytes": self.received })),
        )
    }
}

/// Whether a request of `len` bytes is within its limit. `bridged_call` is
/// whether it is a `tools/call` to a bridged server's tool. The one decision
/// both doors use.
pub(crate) fn decide(len: usize, bridged_call: bool, limits: &Limits) -> Result<(), Refusal> {
    if len <= limits.door || (bridged_call && len <= limits.bridged_call) {
        return Ok(());
    }
    let limit = if bridged_call { limits.bridged_call } else { limits.door };
    Err(Refusal { limit, received: len, exact: true, bridged: bridged_call })
}

/// Just enough of a request to tell whether it is a bridged tool call.
#[derive(Debug, Deserialize)]
struct Peek {
    #[serde(default)]
    id: Value,
    #[serde(default)]
    method: String,
    #[serde(default)]
    params: Option<PeekParams>,
}

/// `params`, read as an object only: `name` is taken and every other key
/// (the arguments) is skipped without being built.
#[derive(Debug)]
struct PeekParams {
    name: Option<String>,
}

impl<'de> Deserialize<'de> for PeekParams {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Obj;
        impl<'de> serde::de::Visitor<'de> for Obj {
            type Value = PeekParams;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a params object")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<PeekParams, A::Error> {
                let mut name = None;
                while let Some(key) = map.next_key::<String>()? {
                    if key == "name" {
                        name = map.next_value::<Option<String>>()?;
                    } else {
                        map.next_value::<serde::de::IgnoredAny>()?;
                    }
                }
                Ok(PeekParams { name })
            }
        }
        d.deserialize_map(Obj)
    }
}

impl Peek {
    fn read(body: &[u8]) -> Option<Peek> {
        serde_json::from_slice(body).ok()
    }

    fn name(&self) -> Option<&str> {
        self.params.as_ref().and_then(|p| p.name.as_deref())
    }

    /// A string or number id is echoed; anything else is null.
    fn echo_id(&self) -> Value {
        if self.id.is_string() || self.id.is_number() {
            self.id.clone()
        } else {
            Value::Null
        }
    }

    /// Whether the name could be a bridged tool (so the server list is worth reading).
    fn may_be_bridged(&self) -> bool {
        self.method == "tools/call" && self.name().is_some_and(|n| n.starts_with(crate::mcp_bridge::PREFIX))
    }
}

/// Whether a `tools/call` named `name` is a tool of one of the registered
/// bridged servers `ids`. Pure.
pub(crate) fn names_bridged_tool(method: &str, name: Option<&str>, ids: &[String]) -> bool {
    method == "tools/call" && name.is_some_and(|n| crate::mcp_bridge::split_name(n, ids).is_some())
}

/// What reading a body up to a cap found.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Collected {
    Whole(Vec<u8>),
    /// More than the cap; the bytes seen when reading stopped.
    Over(usize),
    Failed,
}

/// Read `stream` until it ends or holds more than `cap` bytes.
pub(crate) async fn collect<S, E>(stream: S, cap: usize) -> Collected
where
    S: Stream<Item = Result<Bytes, E>>,
{
    let mut stream = std::pin::pin!(stream);
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = stream.next().await {
        let Ok(chunk) = chunk else { return Collected::Failed };
        let seen = buf.len().saturating_add(chunk.len());
        if seen > cap {
            return Collected::Over(seen);
        }
        buf.extend_from_slice(&chunk);
    }
    Collected::Whole(buf)
}

fn declared_length(headers: &HeaderMap) -> Option<usize> {
    headers.get(header::CONTENT_LENGTH)?.to_str().ok()?.trim().parse().ok()
}

/// Read a door request's body under the size rule. Call it only AFTER the key
/// is authenticated. Over-size is a named JSON-RPC refusal; a body that cannot
/// be read is a parse error.
pub(crate) async fn read_body(state: &AppState, headers: &HeaderMap, body: Body) -> Result<Vec<u8>, Response> {
    let limits = Limits::new(&state.config.mcp_bridge);
    let outer = limits.outer();
    let beyond = |received: usize, exact: bool| Refusal { limit: limits.bridged_call, received, exact, bridged: true }.response(Value::Null);
    if let Some(n) = declared_length(headers).filter(|n| *n > outer) {
        return Err(beyond(n, true));
    }
    let bytes = match collect(body.into_data_stream(), outer).await {
        Collected::Whole(b) => b,
        Collected::Over(seen) => return Err(beyond(seen, false)),
        Collected::Failed => return Err(crate::mcp_protocol::rpc_error(Value::Null, -32700, "the request body could not be read")),
    };
    if bytes.len() <= limits.door {
        return Ok(bytes);
    }
    let peeked = Peek::read(&bytes);
    let id = peeked.as_ref().map(Peek::echo_id).unwrap_or_default();
    let bridged = match &peeked {
        Some(p) if p.may_be_bridged() => {
            let ids = crate::mcp_bridge::server_ids(state)
                .await
                .map_err(|e| crate::mcp_protocol::rpc_error(id.clone(), -32603, &e))?;
            names_bridged_tool(&p.method, p.name(), &ids)
        }
        _ => false,
    };
    decide(bytes.len(), bridged, &limits).map_err(|r| r.response(id))?;
    Ok(bytes)
}

/// The effective limits, for `GET /api/security/mcp-file-store` and the
/// `MCP file store` row of `noo cluster verify`.
pub(crate) fn report(cfg: &McpBridgeConfig) -> Value {
    let l = Limits::new(cfg);
    json!({
        "max_call_bytes": l.bridged_call,
        "max_reply_bytes": NODE_REPLY_BYTES,
        "door_request_bytes": l.door,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOOR: usize = 256 * 1024;
    const MAX: usize = 16 << 20;

    fn limits() -> Limits {
        Limits::new(&McpBridgeConfig::default())
    }

    #[test]
    fn the_limits_are_the_door_and_the_setting() {
        assert_eq!(limits(), Limits { door: DOOR, bridged_call: MAX });
        let four = McpBridgeConfig { max_call_mib: 4 };
        assert_eq!(Limits::new(&four).bridged_call, 4 << 20);
    }

    /// Mutation: compare with `<` instead of `<=`.
    #[test]
    fn a_bridged_call_at_the_setting_passes_and_one_byte_over_is_refused_by_name() {
        assert!(decide(MAX, true, &limits()).is_ok());
        let r = decide(MAX + 1, true, &limits()).unwrap_err();
        assert_eq!((r.limit, r.received, r.bridged), (MAX, MAX + 1, true));
        assert_eq!(
            r.message(),
            "request_too_large: the request (16777217 bytes) is over the 16777216-byte limit for a bridged tool call"
        );
    }

    /// Mutation: let any request use the bridged limit.
    #[test]
    fn a_request_that_is_not_a_bridged_call_stops_at_the_door_limit() {
        assert!(decide(DOOR, false, &limits()).is_ok());
        let r = decide(DOOR + 1, false, &limits()).unwrap_err();
        assert_eq!((r.limit, r.received, r.bridged), (DOOR, DOOR + 1, false));
        assert!(r.message().starts_with("request_too_large: the request (262145 bytes) is over the 262144-byte limit for this request"), "{}", r.message());
        assert!(r.message().contains("only a tools/call to a bridged server may be larger"));
        assert!(decide(MAX, false, &limits()).is_err(), "under the bridged limit is still refused for another request");
    }

    #[test]
    fn a_bridged_call_just_over_the_door_limit_passes() {
        assert!(decide(DOOR + 1, true, &limits()).is_ok());
        assert!(decide(0, false, &limits()).is_ok());
    }

    /// The refusal's `data` carries the stable name and both sizes; the id is echoed.
    #[tokio::test]
    async fn the_answer_is_a_json_rpc_error_with_the_name_and_sizes() {
        let r = decide(DOOR + 5, false, &limits()).unwrap_err();
        let resp = r.response(json!(7));
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 1 << 16).await.unwrap();
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["id"], json!(7));
        assert_eq!(v["error"]["code"], json!(ERR_REQUEST_TOO_LARGE));
        assert_eq!(v["error"]["data"], json!({"name": "request_too_large", "limit_bytes": DOOR, "received_bytes": DOOR + 5}));
        assert!(v["error"]["message"].as_str().unwrap().starts_with("request_too_large:"));
    }

    #[test]
    fn a_read_that_stopped_at_the_cap_says_more_than() {
        let r = Refusal { limit: MAX, received: MAX + 100, exact: false, bridged: true };
        assert_eq!(
            r.message(),
            "request_too_large: the request (more than 16777216 bytes) is over the 16777216-byte limit for a bridged tool call"
        );
    }

    #[test]
    fn only_a_tools_call_to_a_registered_server_is_bridged() {
        let ids = vec!["rhsrv".to_string(), "rh".to_string()];
        assert!(names_bridged_tool("tools/call", Some("mcp_rhsrv_do_it"), &ids));
        assert!(!names_bridged_tool("tools/call", Some("mcp_other_do_it"), &ids), "an unregistered server");
        assert!(!names_bridged_tool("tools/call", Some("noo_job_submit"), &ids), "a native tool");
        assert!(!names_bridged_tool("tools/call", None, &ids));
        assert!(!names_bridged_tool("tools/list", Some("mcp_rhsrv_do_it"), &ids), "another method");
        assert!(!names_bridged_tool("initialize", Some("mcp_rhsrv_do_it"), &ids));
    }

    #[test]
    fn the_peek_reads_method_name_and_id_and_nothing_else() {
        let big = "x".repeat(DOOR);
        let body = format!(r#"{{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{{"name":"mcp_rhsrv_t","arguments":{{"a":"{big}"}}}}}}"#);
        let p = Peek::read(body.as_bytes()).unwrap();
        assert_eq!((p.method.as_str(), p.name(), p.echo_id()), ("tools/call", Some("mcp_rhsrv_t"), json!(9)));
        assert!(p.may_be_bridged());
        let native = Peek::read(br#"{"id":"a","method":"tools/call","params":{"name":"noo_x"}}"#).unwrap();
        assert!(!native.may_be_bridged());
        assert_eq!(native.echo_id(), json!("a"));
        let odd = Peek::read(br#"{"id":{"x":1},"method":"ping","params":null}"#).unwrap();
        assert_eq!((odd.name(), odd.echo_id()), (None, Value::Null));
        assert!(Peek::read(b"not json").is_none());
        assert!(Peek::read(br#"{"method":"tools/call","params":[1]}"#).is_none());
        assert!(Peek::read(br#"{"method":"tools/call","params":["mcp_rhsrv_t"]}"#).is_none(), "params is an object or it is not read");
    }

    fn chunks(parts: &[&[u8]]) -> impl Stream<Item = Result<Bytes, std::io::Error>> {
        let v: Vec<Result<Bytes, std::io::Error>> = parts.iter().map(|p| Ok(Bytes::copy_from_slice(p))).collect();
        futures::stream::iter(v)
    }

    /// Mutation: stop reading one byte late, or not at all.
    #[tokio::test]
    async fn reading_stops_as_soon_as_the_cap_is_passed() {
        assert_eq!(collect(chunks(&[b"abc", b"de"]), 5).await, Collected::Whole(b"abcde".to_vec()));
        assert_eq!(collect(chunks(&[b"abc", b"def"]), 5).await, Collected::Over(6));
        assert_eq!(collect(chunks(&[b"abcdefgh", b"never read"]), 5).await, Collected::Over(8));
        assert_eq!(collect(chunks(&[]), 5).await, Collected::Whole(Vec::new()));
        let broken = futures::stream::iter(vec![Ok(Bytes::from_static(b"ab")), Err(std::io::Error::other("reset"))]);
        assert_eq!(collect(broken, 5).await, Collected::Failed);
    }

    #[test]
    fn the_declared_length_is_read_from_the_header() {
        let mut h = HeaderMap::new();
        assert_eq!(declared_length(&h), None);
        h.insert(header::CONTENT_LENGTH, "17000000".parse().unwrap());
        assert_eq!(declared_length(&h), Some(17_000_000));
        h.insert(header::CONTENT_LENGTH, "x".parse().unwrap());
        assert_eq!(declared_length(&h), None);
    }

    #[test]
    fn the_report_states_the_effective_limits() {
        assert_eq!(
            report(&McpBridgeConfig::default()),
            json!({"max_call_bytes": MAX, "max_reply_bytes": MAX, "door_request_bytes": DOOR})
        );
        assert_eq!(report(&McpBridgeConfig { max_call_mib: 2 })["max_call_bytes"], json!(2 << 20));
        assert_eq!(REPLY_READ_CAP, 17 << 20);
    }

    /// Mutation: read the body before the key is checked, or give a door its
    /// own size decision.
    #[test]
    fn both_doors_check_the_key_before_they_read_and_share_one_decision() {
        let ext = crate::test_src::own_code(include_str!("mcp_external.rs"));
        let admit = crate::test_src::fn_body(&ext, "async fn admit_and_read(");
        let (auth, read) = (admit.find("authenticate(").expect("auth"), admit.find("mcp_size::read_body(").expect("read"));
        assert!(auth < read, "the user door must authenticate before it reads the body");
        assert!(admit.find("enabled()").expect("enabled") < auth, "a disabled door answers before anything else");
        let handle = crate::test_src::fn_body(&ext, "async fn handle(");
        assert!(handle.contains("admit_and_read(&state, &headers, body)"), "the user door's handler goes through admit_and_read");
        assert!(!handle.contains("axum::body::Bytes"), "the handler does not buffer the body itself");

        let op = crate::test_src::own_code(include_str!("mcp_local.rs"));
        let handle = crate::test_src::fn_body(&op, "async fn handle_over_tls(");
        let (auth, read) = (handle.find("authenticate_over_tls(").expect("auth"), handle.find("mcp_size::read_body(").expect("read"));
        assert!(auth < read, "the operator door must authenticate before it reads the body");
        assert!(read < handle.find("dispatch(").expect("dispatch"), "the body is read before dispatch");

        let me = crate::test_src::own_code(include_str!("mcp_size.rs"));
        let rb = crate::test_src::fn_body(&me, "pub(crate) async fn read_body(");
        assert!(rb.contains("decide("), "read_body uses the one decision");
        assert!(rb.contains("collect(body.into_data_stream(), outer)"), "the read is capped");
        assert_eq!(me.matches("fn decide(").count(), 1, "one decision");
        for (name, src) in [("user door", &ext), ("operator door", &op)] {
            assert!(!src.contains("DefaultBodyLimit"), "{name}: the layer would buffer and limit before the door decides");
            assert!(!src.contains("body: axum::body::Bytes"), "{name}: a Bytes extractor buffers before authentication");
        }
    }
}
