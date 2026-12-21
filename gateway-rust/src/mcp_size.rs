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
//!
//! Between the key and the read, the request is admitted to the bridged-call
//! capacity (`mcp_inflight`): a body that may be over the door limit reserves
//! its bytes and one of its key's calls first, or is refused `bridge_busy`
//! with nothing read.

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
use crate::mcp_inflight::{Gate, Ticket};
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

/// A door request: `authenticate` (the door's key check) runs first, then
/// the request is admitted to the bridged-call capacity under the key that
/// `key` names, and only then is the body read under the size rule. A caller
/// without a valid key has nothing reserved and nothing read. Over-size is a
/// named JSON-RPC refusal, as is a request over capacity (`bridge_busy`); a
/// body that cannot be read is a parse error. The [`Ticket`] holds what the
/// request reserved until it is dropped.
pub(crate) async fn keyed_read<K, A>(
    state: &AppState,
    headers: &HeaderMap,
    body: Body,
    authenticate: A,
    key: impl FnOnce(&K) -> String,
) -> Result<(K, Vec<u8>, Ticket), Response>
where
    A: std::future::Future<Output = Result<K, Response>>,
{
    let cfg = &state.config.mcp_bridge;
    keyed_read_under(crate::mcp_inflight::gate(cfg), cfg, headers, body, authenticate, key, || crate::mcp_bridge::server_ids(state)).await
}

/// [`keyed_read`] with the gate and the registered server list passed in, so
/// it runs in a test without a database.
async fn keyed_read_under<K, A, F, Fut>(
    gate: &Gate,
    cfg: &McpBridgeConfig,
    headers: &HeaderMap,
    body: Body,
    authenticate: A,
    key: impl FnOnce(&K) -> String,
    server_ids: F,
) -> Result<(K, Vec<u8>, Ticket), Response>
where
    A: std::future::Future<Output = Result<K, Response>>,
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<Vec<String>, String>>,
{
    let caller = authenticate.await?;
    let limits = Limits::new(cfg);
    let mut ticket = gate
        .admit(&key(&caller), declared_length(headers), limits.door, limits.outer())
        .map_err(|busy| busy.response(Value::Null))?;
    let bytes = read_body_under(cfg, headers, body, server_ids).await?;
    ticket.settle(bytes.len(), limits.door);
    Ok((caller, bytes, ticket))
}

/// Read a door request's body under the size rule, with the registered server
/// list passed in, so the rule runs in a test without a database. Called by
/// [`keyed_read_under`] only after the key is checked and the request
/// admitted. `server_ids` is called only for a body over
/// the door limit whose method and tool name may make it a bridged call.
async fn read_body_under<F, Fut>(cfg: &McpBridgeConfig, headers: &HeaderMap, body: Body, server_ids: F) -> Result<Vec<u8>, Response>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<Vec<String>, String>>,
{
    let limits = Limits::new(cfg);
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
            let ids = server_ids()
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
        // What the gateway holds at once for bridged calls in flight, and
        // the calls one key may have in flight.
        "in_flight_bytes": cfg.in_flight_bytes(),
        "calls_per_key": cfg.key_call_cap(),
        // A node reached over the bus only (no live tunnel, no HTTPS
        // address): each way, one bus message.
        "bus_only_bytes": crate::node_rpc::BUS_BODY_LIMIT,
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
        let four = McpBridgeConfig { max_call_mib: 4, ..McpBridgeConfig::default() };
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
            json!({
                "max_call_bytes": MAX,
                "max_reply_bytes": MAX,
                "door_request_bytes": DOOR,
                "in_flight_bytes": 64 << 20,
                "calls_per_key": 4,
                "bus_only_bytes": 900 << 10
            })
        );
        assert_eq!(report(&McpBridgeConfig { max_call_mib: 2, ..McpBridgeConfig::default() })["max_call_bytes"], json!(2 << 20));
        let wider = McpBridgeConfig { in_flight_mib: 256, calls_per_key: 8, ..McpBridgeConfig::default() };
        assert_eq!((report(&wider)["in_flight_bytes"].clone(), report(&wider)["calls_per_key"].clone()), (json!(256 << 20), json!(8)));
        assert_eq!(REPLY_READ_CAP, 17 << 20);
    }

    /// Both doors read through `keyed_read`, handing it their own key check
    /// (the order inside it is driven by the `keyed_read_under` tests below).
    /// Mutation: read the body outside `keyed_read`, check the key elsewhere,
    /// or give a door its own size decision.
    #[test]
    fn both_doors_check_the_key_before_they_read_and_share_one_decision() {
        let ext = crate::test_src::own_code(include_str!("mcp_external.rs"));
        let admit = crate::test_src::fn_body(&ext, "async fn admit_and_read(");
        let read = admit
            .find("crate::mcp_size::keyed_read(state, headers, body, authenticate(state, headers), |c: &Caller| c.consumer.clone())")
            .expect("the user door reads through keyed_read with its key check and its key's name");
        assert!(admit.find("enabled()").expect("enabled") < read, "a disabled door answers before anything else");
        assert_eq!(admit.matches("authenticate(").count(), 1, "the key is checked once, inside keyed_read");
        let handle = crate::test_src::fn_body(&ext, "async fn handle(");
        assert!(handle.contains("admit_and_read(&state, &headers, body)"), "the user door's handler goes through admit_and_read");
        assert!(!handle.contains("axum::body::Bytes"), "the handler does not buffer the body itself");

        let op = crate::test_src::own_code(include_str!("mcp_local.rs"));
        let handle = crate::test_src::fn_body(&op, "async fn handle_over_tls(");
        let read = handle
            .find("crate::mcp_size::keyed_read(&state, &headers, body, authenticate_over_tls(&state.db, state.redis.as_ref(), &headers), |c: &OperatorCaller| c.consumer.clone())")
            .expect("the operator door reads through keyed_read with its key check and its key's name");
        assert_eq!(handle.matches("authenticate_over_tls(").count(), 1, "the key is checked once, inside keyed_read");
        assert!(read < handle.find("dispatch(").expect("dispatch"), "the body is read before dispatch");

        let me = crate::test_src::own_code(include_str!("mcp_size.rs"));
        let entry = crate::test_src::fn_body(&me, "pub(crate) async fn keyed_read<");
        assert!(
            entry.contains("keyed_read_under(crate::mcp_inflight::gate(cfg), cfg, headers, body, authenticate, key, || crate::mcp_bridge::server_ids(state))"),
            "keyed_read applies the rule under the process's gate, the configured limits and the registered servers"
        );
        let rb = crate::test_src::fn_body(&me, "async fn read_body_under<");
        assert!(rb.contains("decide("), "read_body uses the one decision");
        assert!(rb.contains("collect(body.into_data_stream(), outer)"), "the read is capped");
        assert_eq!(me.matches("fn decide(").count(), 1, "one decision");
        for (name, src) in [("user door", &ext), ("operator door", &op)] {
            assert!(!src.contains("DefaultBodyLimit"), "{name}: the layer would buffer and limit before the door decides");
            assert!(!src.contains("body: axum::body::Bytes"), "{name}: a Bytes extractor buffers before authentication");
        }
    }

    /// The gateway reads a node's answer to a bridged call through the
    /// capped reader, at `REPLY_READ_CAP`, holding each chunk against the
    /// process's gate before it keeps it. `call` needs the database, so this
    /// reads its source; the hold itself is driven in `mcp_inflight`'s tests
    /// and the reader's in `upstream_body`'s. Mutation: read the answer with
    /// no cap, or without the hold.
    #[test]
    fn a_nodes_answer_to_a_bridged_call_is_read_under_the_reply_cap() {
        let bridge = crate::test_src::own_code(include_str!("mcp_bridge.rs"));
        let call = crate::test_src::fn_body(&bridge, "pub async fn call(");
        let hold = call.find("let mut held = crate::mcp_inflight::gate(&state.config.mcp_bridge).hold();").expect("a hold from the process's gate");
        let read = call
            .find("crate::upstream_body::json_2xx_capped_with(resp, &format!(\"'{server}' on {node}\"), crate::mcp_size::REPLY_READ_CAP, |total| held.grow_to(total).map_err(|busy| busy.message())).await")
            .expect("the answer is read with the capped reader at REPLY_READ_CAP, each chunk held first");
        assert!(hold < read);
        assert!(!call.contains("upstream_body::json_2xx("), "no uncapped read of the answer");
        assert!(!call.contains("upstream_body::json_2xx_capped("), "no read of the answer without the hold");
    }

    type Ids = std::future::Ready<Result<Vec<String>, String>>;

    /// The registered servers, for a body that asks for them.
    fn servers(list: &[&str]) -> impl FnOnce() -> Ids {
        let v: Vec<String> = list.iter().map(|s| s.to_string()).collect();
        move || std::future::ready(Ok(v))
    }

    /// For a body that must not need the server list.
    fn no_lookup() -> impl FnOnce() -> Ids {
        || -> Ids { panic!("the server list was read for a body that does not need it") }
    }

    /// A `tools/call` naming `name` whose arguments hold `args` bytes.
    fn call_body(name: &str, args: usize) -> Vec<u8> {
        format!(
            r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"{name}","arguments":{{"a":"{}"}}}}}}"#,
            "x".repeat(args)
        )
        .into_bytes()
    }

    async fn answer(resp: Response) -> Value {
        let body = axum::body::to_bytes(resp.into_body(), 1 << 16).await.unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    /// A body within the door limit is read as it came, without the server
    /// list.
    #[tokio::test]
    async fn a_body_within_the_door_limit_is_read_without_the_server_list() {
        let body = call_body("mcp_rhsrv_t", 100);
        let read = read_body_under(&McpBridgeConfig::default(), &HeaderMap::new(), Body::from(body.clone()), no_lookup()).await;
        assert_eq!(read.ok(), Some(body));
        let at = vec![b' '; DOOR];
        let read = read_body_under(&McpBridgeConfig::default(), &HeaderMap::new(), Body::from(at), no_lookup()).await;
        assert_eq!(read.ok().map(|b| b.len()), Some(DOOR));
    }

    /// A declared length over the most any request may be is refused before
    /// a byte is read: the body here fails if it is read at all. Mutation:
    /// skip the declared-length check, or lift the outer limit.
    #[tokio::test]
    async fn a_declared_length_over_the_outer_limit_is_refused_before_reading() {
        let mut h = HeaderMap::new();
        h.insert(header::CONTENT_LENGTH, (MAX + 1).to_string().parse().unwrap());
        let unreadable = Body::from_stream(futures::stream::iter(vec![Err::<Bytes, std::io::Error>(std::io::Error::other("read"))]));
        let refused = read_body_under(&McpBridgeConfig::default(), &h, unreadable, no_lookup()).await.expect_err("over the outer limit");
        let v = answer(refused).await;
        assert_eq!(v["error"]["code"], json!(ERR_REQUEST_TOO_LARGE));
        assert_eq!(v["error"]["data"], json!({"name": "request_too_large", "limit_bytes": MAX, "received_bytes": MAX + 1}));
    }

    /// A body without a declared length is read only until it passes the
    /// outer limit: 16 chunks of 1 MiB, then the one that passes it, and no
    /// more. Mutation: lift the cap on the read.
    #[tokio::test]
    async fn a_body_without_a_length_stops_being_read_past_the_outer_limit() {
        let pulled = std::sync::Arc::new(AtomicUsize::new(0));
        let counter = pulled.clone();
        let mib = Bytes::from(vec![b'x'; 1 << 20]);
        let stream = futures::stream::iter(0..40).map(move |_| {
            counter.fetch_add(1, Ordering::SeqCst);
            Ok::<Bytes, std::io::Error>(mib.clone())
        });
        let refused = read_body_under(&McpBridgeConfig::default(), &HeaderMap::new(), Body::from_stream(stream), no_lookup())
            .await
            .expect_err("over the outer limit");
        assert_eq!(pulled.load(Ordering::SeqCst), 17, "16 MiB, then the chunk that passes it");
        let v = answer(refused).await;
        assert_eq!(v["error"]["data"]["limit_bytes"], json!(MAX));
        let message = v["error"]["message"].as_str().unwrap_or_default();
        assert!(message.contains("more than 16777216 bytes"), "{message}");
    }

    /// Over the door limit, only a `tools/call` that names a registered
    /// server's tool is held to the bridged limit; a server that is not
    /// registered, a native tool and a body that is not JSON stop at the door
    /// limit, with the request's id echoed. Mutations: let every body up to
    /// the outer limit through; count any prefixed tool name as bridged.
    #[tokio::test]
    async fn over_the_door_limit_only_a_call_to_a_registered_server_passes() {
        let big = DOOR + 1024;
        let body = call_body("mcp_rhsrv_t", big);
        let read = read_body_under(&McpBridgeConfig::default(), &HeaderMap::new(), Body::from(body.clone()), servers(&["rhsrv"])).await;
        assert_eq!(read.ok(), Some(body), "a call to a registered server's tool");
        for (name, why) in [("mcp_other_t", "a server that is not registered"), ("noo_job_submit", "a native tool")] {
            let body = call_body(name, big);
            let len = body.len();
            let refused = read_body_under(&McpBridgeConfig::default(), &HeaderMap::new(), Body::from(body), servers(&["rhsrv"]))
                .await
                .expect_err(why);
            let v = answer(refused).await;
            assert_eq!(v["id"], json!(3), "{why}");
            assert_eq!(v["error"]["data"], json!({"name": "request_too_large", "limit_bytes": DOOR, "received_bytes": len}), "{why}");
        }
        let refused = read_body_under(&McpBridgeConfig::default(), &HeaderMap::new(), Body::from(vec![b' '; DOOR + 1]), no_lookup())
            .await
            .expect_err("not JSON");
        assert_eq!(answer(refused).await["error"]["data"]["limit_bytes"], json!(DOOR));
    }

    /// A lowered setting is the limit a bridged call is held to, and the
    /// point where reading stops.
    #[tokio::test]
    async fn a_lowered_setting_holds_a_bridged_call_to_it() {
        let one = McpBridgeConfig { max_call_mib: 1, ..McpBridgeConfig::default() };
        let body = call_body("mcp_rhsrv_t", 1 << 20);
        let len = body.len();
        let refused = read_body_under(&one, &HeaderMap::new(), Body::from(body), servers(&["rhsrv"])).await.expect_err("over 1 MiB");
        let v = answer(refused).await;
        assert_eq!(v["error"]["data"]["limit_bytes"], json!(1 << 20));
        assert!(v["error"]["data"]["received_bytes"].as_u64().is_some_and(|n| n as usize <= len));
    }

    /// The server list cannot be read: the request is refused with an
    /// internal error, never let through.
    #[tokio::test]
    async fn an_unreadable_server_list_refuses_a_large_call() {
        let failing = || std::future::ready(Err::<Vec<String>, String>("the server list could not be read".into()));
        let refused = read_body_under(&McpBridgeConfig::default(), &HeaderMap::new(), Body::from(call_body("mcp_rhsrv_t", DOOR)), failing)
            .await
            .expect_err("no server list");
        let v = answer(refused).await;
        assert_eq!(v["error"]["code"], json!(-32603));
        assert_eq!(v["id"], json!(3));
    }

    use axum::response::IntoResponse;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// `body` as a request body, in 1 MiB chunks, that counts its pulls and
    /// records the bytes `gate` held when the first chunk was pulled. When
    /// `then_wait`, it never ends after its chunks (a client that stalls).
    fn watched(gate: &Gate, body: Vec<u8>, then_wait: bool) -> (Body, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let (pulls, held_at_first) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(usize::MAX)));
        let (p, h, g) = (pulls.clone(), held_at_first.clone(), gate.clone());
        let chunks: Vec<Bytes> = body.chunks(1 << 20).map(Bytes::copy_from_slice).collect();
        let stream = futures::stream::iter(chunks).map(move |c| {
            if p.fetch_add(1, Ordering::SeqCst) == 0 {
                h.store(g.held(), Ordering::SeqCst);
            }
            Ok::<Bytes, std::io::Error>(c)
        });
        let body = if then_wait {
            Body::from_stream(stream.chain(futures::stream::pending()))
        } else {
            Body::from_stream(stream)
        };
        (body, pulls, held_at_first)
    }

    fn with_length(n: usize) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::CONTENT_LENGTH, n.to_string().parse().unwrap());
        h
    }

    type DoorRead = Result<(String, Vec<u8>, Ticket), Response>;

    /// The door's read for a caller whose key is `alice`'s.
    async fn as_alice(gate: &Gate, headers: &HeaderMap, body: Body, ids: impl FnOnce() -> Ids) -> DoorRead {
        let cfg = McpBridgeConfig::default();
        keyed_read_under(gate, &cfg, headers, body, async { Ok::<String, Response>("alice".to_string()) }, |k: &String| k.clone(), ids).await
    }

    /// A caller without a valid key gets the door's refusal: nothing is
    /// reserved and no body byte is pulled. Mutation: admit or read before
    /// the key check.
    #[tokio::test]
    async fn a_caller_without_a_valid_key_reserves_nothing_and_has_nothing_read() {
        let gate = Gate::new(&McpBridgeConfig::default());
        let big = call_body("mcp_rhsrv_t", 4 << 20);
        let (body, pulls, _) = watched(&gate, big.clone(), false);
        let refused = keyed_read_under(
            &gate,
            &McpBridgeConfig::default(),
            &with_length(big.len()),
            body,
            async { Err::<String, Response>(StatusCode::UNAUTHORIZED.into_response()) },
            |k: &String| k.clone(),
            no_lookup(),
        )
        .await
        .expect_err("no key");
        assert_eq!(refused.status(), StatusCode::UNAUTHORIZED, "the door's own refusal");
        assert_eq!(pulls.load(Ordering::SeqCst), 0, "no body byte was read");
        assert_eq!((gate.held(), gate.calls_of("alice")), (0, 0), "nothing reserved");
    }

    /// Admission comes before any body byte is read: with the byte budget
    /// full, or the key at its call limit, a large request is refused
    /// `bridge_busy` and its body is never pulled. Mutation: read first,
    /// then admit.
    #[tokio::test]
    async fn admission_is_decided_before_any_body_byte_is_read() {
        let gate = Gate::new(&McpBridgeConfig::default());
        let full: Vec<Ticket> = (0..4).map(|i| gate.admit(&format!("k{i}"), Some(MAX), DOOR, MAX).expect("room")).collect();
        assert_eq!(gate.held(), 64 << 20);
        let big = call_body("mcp_rhsrv_t", 4 << 20);
        let (body, pulls, _) = watched(&gate, big.clone(), false);
        let refused = as_alice(&gate, &with_length(big.len()), body, no_lookup()).await.expect_err("the budget is full");
        assert_eq!(pulls.load(Ordering::SeqCst), 0, "no body byte was read");
        let v = answer(refused).await;
        assert_eq!(v["id"], Value::Null);
        assert_eq!(v["error"]["code"], json!(crate::mcp_inflight::ERR_BRIDGE_BUSY));
        assert_eq!(v["error"]["data"]["name"], json!("bridge_busy"));
        assert_eq!(v["error"]["data"]["limit"], json!("request_bytes"));
        assert_eq!(v["error"]["data"]["limit_value"], json!(64 << 20));
        assert!(v["error"]["message"].as_str().unwrap_or_default().starts_with("bridge_busy: the gateway holds 67108864 bytes"), "{v}");
        assert_eq!(gate.calls_of("alice"), 0, "a refusal holds no call");
        drop(full);

        // The key at its call limit.
        let one = Gate::new(&McpBridgeConfig { calls_per_key: 1, ..McpBridgeConfig::default() });
        let _first = one.admit("alice", Some(MAX), DOOR, MAX).expect("room");
        let (body, pulls, _) = watched(&one, big.clone(), false);
        let refused = as_alice(&one, &with_length(big.len()), body, no_lookup()).await.expect_err("alice is at her limit");
        assert_eq!(pulls.load(Ordering::SeqCst), 0, "no body byte was read");
        assert_eq!(answer(refused).await["error"]["data"]["limit"], json!("calls_per_key"));
    }

    /// A large bridged call holds its declared length while it is read (the
    /// reservation is in place when the first chunk is pulled) and what it
    /// received afterwards, with one of its key's calls; dropping the ticket
    /// gives both back. Without a declared length it holds the per-call
    /// maximum while read. Mutation: reserve after the read, or keep the
    /// maximum after it.
    #[tokio::test]
    async fn a_large_call_holds_its_length_while_read_and_what_it_received_after() {
        let gate = Gate::new(&McpBridgeConfig::default());
        let big = call_body("mcp_rhsrv_t", 2 << 20);
        let len = big.len();
        for (headers, while_read) in [(with_length(len), len), (HeaderMap::new(), MAX)] {
            let (body, _, held_at_first) = watched(&gate, big.clone(), false);
            let Ok((who, bytes, ticket)) = as_alice(&gate, &headers, body, servers(&["rhsrv"])).await else {
                panic!("a call to a registered server's tool, within the limits");
            };
            assert_eq!((who.as_str(), bytes.len()), ("alice", len));
            assert_eq!(held_at_first.load(Ordering::SeqCst), while_read, "held before the first chunk was read");
            assert_eq!((gate.held(), gate.calls_of("alice")), (len, 1), "what it received, and one call");
            drop(ticket);
            assert_eq!((gate.held(), gate.calls_of("alice")), (0, 0));
        }
    }

    /// A small body sent without a length holds the maximum while read, then
    /// gives everything back: a small request needs nothing.
    #[tokio::test]
    async fn a_small_body_without_a_length_keeps_nothing_once_read() {
        let gate = Gate::new(&McpBridgeConfig::default());
        let (body, _, held_at_first) = watched(&gate, call_body("mcp_rhsrv_t", 100), false);
        let Ok((_, _, mut ticket)) = as_alice(&gate, &HeaderMap::new(), body, no_lookup()).await else {
            panic!("a small request");
        };
        assert_eq!(held_at_first.load(Ordering::SeqCst), MAX);
        assert_eq!((gate.held(), gate.calls_of("alice")), (0, 0));
        ticket.bridged_call().expect("its bridged call takes one of alice's calls at dispatch");
        assert_eq!(gate.calls_of("alice"), 1);
    }

    /// A refused read (over-size after the peek) and a read whose client
    /// stalls and is dropped (a disconnect or a timeout) both give the
    /// reservation back. Mutation: release only on the success path.
    #[tokio::test]
    async fn a_refused_or_dropped_read_gives_its_reservation_back() {
        let gate = Gate::new(&McpBridgeConfig::default());
        let native = call_body("noo_job_submit", 2 << 20);
        let (body, _, held_at_first) = watched(&gate, native.clone(), false);
        let refused = as_alice(&gate, &with_length(native.len()), body, servers(&["rhsrv"])).await.expect_err("a native tool over the door limit");
        assert_eq!(answer(refused).await["error"]["code"], json!(ERR_REQUEST_TOO_LARGE));
        assert_eq!(held_at_first.load(Ordering::SeqCst), native.len());
        assert_eq!((gate.held(), gate.calls_of("alice")), (0, 0), "after a refusal");

        let big = call_body("mcp_rhsrv_t", 3 << 20);
        let (body, pulls, held_at_first) = watched(&gate, big.clone(), true);
        let stalled = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            as_alice(&gate, &with_length(big.len() + 1), body, servers(&["rhsrv"])),
        )
        .await;
        assert!(stalled.is_err(), "the read was still waiting for the rest of the body");
        assert!(pulls.load(Ordering::SeqCst) >= 1);
        assert_eq!(held_at_first.load(Ordering::SeqCst), big.len() + 1);
        assert_eq!((gate.held(), gate.calls_of("alice")), (0, 0), "after the read was dropped");
    }
}
