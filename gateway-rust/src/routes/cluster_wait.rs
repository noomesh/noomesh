// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! `GET /api/cluster/wait` — hold one call until a node is up, serves a
//! backend, or is down, instead of polling the node list (part of
//! noomesh-internal proposal 68: one "wait until" route for clients).
//!
//! * Conditions (`until`): `ready` (the node's status is `online` or
//!   `busy`), `serving` (ready, and `backend` is among its running
//!   backends), `down` (any other status, or the node is not listed). A node
//!   that is not listed yet is waited for, so an agent can wait for a node it
//!   just enrolled.
//! * The node is read exactly as `GET /api/cluster/nodes` reads it
//!   ([`super::cluster::collect_cluster_nodes`]), and the route is readable by
//!   exactly the callers that may read that list: what a wait reveals is what
//!   a read would. It names one node, so it answers with that node's status
//!   and running backends only.
//! * Woken by [`crate::wait::node_changed`]: a heartbeat or registration
//!   written here, and the change feed's `node` and `placement` kinds from any
//!   gateway process. A change that reaches this process by none of them (a
//!   heartbeat another process wrote) is found on the fallback tick.
//! * Bounded like every other wait: `wait` at most [`crate::ops::MAX_WAIT_SECS`],
//!   one of the account's [`crate::wait::SLOTS`]. `wait` 0 (the default)
//!   answers at once.

use std::sync::Arc;
use std::time::Duration;

use axum::{
    extract::{Query, State},
    routing::get,
    Extension, Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::{account_of, RequesterCtx};
use crate::routes::{AppError, AppResult};
use crate::state::AppState;

pub fn router() -> Router<Arc<AppState>> {
    Router::new().route("/api/cluster/wait", get(cluster_wait))
}

/// How often a node wait re-reads the list when no wake arrives: what finds a
/// heartbeat another gateway process wrote.
const NODE_WAIT_FALLBACK: Duration = Duration::from_secs(2);

/// What a caller waits for.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Until {
    Ready,
    Serving(String),
    Down,
}

impl Until {
    /// Parse the query's `until` (default `ready`) and `backend`. `serving`
    /// needs a backend; the others refuse one, so a caller who meant
    /// `serving` is told rather than answered about the node alone.
    pub(crate) fn parse(until: Option<&str>, backend: Option<&str>) -> Result<Until, String> {
        let backend = backend.map(str::trim).filter(|b| !b.is_empty());
        match (until.map(str::trim).unwrap_or("ready"), backend) {
            ("ready", None) => Ok(Until::Ready),
            ("down", None) => Ok(Until::Down),
            ("serving", Some(b)) => Ok(Until::Serving(b.to_string())),
            ("serving", None) => Err("until=serving needs backend=<name> (e.g. ollama, vllm)".into()),
            ("ready" | "down", Some(_)) => Err("backend goes with until=serving only".into()),
            (other, _) => Err(format!("until must be ready, serving or down, not {other:?}")),
        }
    }

    fn word(&self) -> &'static str {
        match self {
            Until::Ready => "ready",
            Until::Serving(_) => "serving",
            Until::Down => "down",
        }
    }
}

/// The node `id` in a node list, by id (case-insensitive, as node ids are
/// matched elsewhere).
pub(crate) fn find_node(nodes: Vec<Value>, id: &str) -> Option<Value> {
    nodes.into_iter().find(|n| n.get("id").and_then(Value::as_str).is_some_and(|x| x.eq_ignore_ascii_case(id)))
}

fn is_up(node: &Value) -> bool {
    matches!(node.get("status").and_then(Value::as_str), Some("online" | "busy"))
}

/// The backends a node runs: its `running_backends` keys, a named lane
/// (`vllm:b`) counted under its engine too.
fn running(node: &Value) -> Vec<String> {
    let mut out: Vec<String> = node.get("running_backends").and_then(Value::as_object).map(|m| m.keys().cloned().collect()).unwrap_or_default();
    out.sort();
    out
}

fn runs(node: &Value, backend: &str) -> bool {
    running(node).iter().any(|k| k == backend || k.split_once(':').is_some_and(|(engine, _)| engine == backend))
}

/// Whether `node` (None = not listed) meets `until`.
pub(crate) fn met(until: &Until, node: Option<&Value>) -> bool {
    match (until, node) {
        (Until::Down, None) => true,
        (Until::Down, Some(n)) => !is_up(n),
        (_, None) => false,
        (Until::Ready, Some(n)) => is_up(n),
        (Until::Serving(b), Some(n)) => is_up(n) && runs(n, b),
    }
}

/// The answer: the condition, whether it holds, and the node's status and
/// running backends (nothing else of the record).
pub(crate) fn answer(id: &str, until: &Until, node: Option<&Value>, met: bool, waited: Duration) -> Value {
    let mut v = json!({
        "node": id,
        "until": until.word(),
        "met": met,
        "waited_s": waited.as_secs(),
        "status": node.and_then(|n| n.get("status")).cloned().unwrap_or_else(|| json!("absent")),
        "running": node.map(running).unwrap_or_default(),
    });
    if let Until::Serving(b) = until {
        v["backend"] = json!(b);
    }
    if let Some(r) = node.and_then(|n| n.get("status_reason")) {
        v["status_reason"] = r.clone();
    }
    if !met {
        v["note"] = json!("not yet: call again with wait to keep waiting");
    }
    v
}

#[derive(Deserialize, Default)]
struct WaitParams {
    node: Option<String>,
    until: Option<String>,
    backend: Option<String>,
    /// Seconds (at most `ops::MAX_WAIT_SECS`) to hold the request.
    wait: Option<u64>,
}

/// GET /api/cluster/wait — wait until one node is ready, serves a backend, or
/// is down.
///
/// `node` (required), `until` (`ready` default, `serving`, `down`), `backend`
/// (with `serving` only), `wait` (seconds, 0-25, default 0 = answer at once).
/// Answers `met`, `waited_s`, the node's `status` (`absent` when not listed),
/// `status_reason` and `running` backends; call again while `met` is false.
/// Readable by whoever may read `/api/cluster/nodes`. 400 for a missing node
/// or a condition that does not fit; 429 when the account holds 8 waits.
async fn cluster_wait(
    State(state): State<Arc<AppState>>,
    requester: Option<Extension<RequesterCtx>>,
    Query(q): Query<WaitParams>,
) -> AppResult {
    let id = q.node.as_deref().map(str::trim).filter(|n| !n.is_empty()).ok_or_else(|| AppError::BadRequest("node is required".into()))?.to_string();
    let until = Until::parse(q.until.as_deref(), q.backend.as_deref()).map_err(AppError::BadRequest)?;
    let secs = q.wait.unwrap_or(0).min(crate::ops::MAX_WAIT_SECS);
    let read = || {
        let (state, id) = (state.clone(), id.clone());
        async move { Ok::<_, String>(find_node(super::cluster::collect_cluster_nodes(&state).await.0, &id)) }
    };
    let (node, waited, done) = if secs == 0 {
        let node = read().await.map_err(AppError::Internal)?;
        let done = met(&until, node.as_ref());
        (node, Duration::ZERO, done)
    } else {
        let who = requester.as_ref().map(|Extension(r)| account_of(&r.sub).to_string()).unwrap_or_else(|| "cluster".to_string());
        let _slot = crate::wait::SLOTS
            .acquire(&who, "end one, or read the node list without wait")
            .map_err(|msg| AppError::TooManyRequests { msg, retry_after_secs: 5 })?;
        crate::wait::wait_until(
            read,
            |n: &Option<Value>| met(&until, n.as_ref()),
            Duration::from_secs(secs),
            NODE_WAIT_FALLBACK,
            crate::wait::node_changed(),
        )
        .await
        .map_err(AppError::Internal)?
    };
    Ok(Json(answer(&id, &until, node.as_ref(), done, waited)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn node(id: &str, status: &str, backends: &[&str]) -> Value {
        let running: serde_json::Map<String, Value> = backends.iter().map(|b| (b.to_string(), json!("m"))).collect();
        json!({"id": id, "status": status, "running_backends": running, "ip_address": "100.64.0.7", "hostname": "h"})
    }

    #[test]
    fn until_parses_and_refuses_what_does_not_fit() {
        assert_eq!(Until::parse(None, None), Ok(Until::Ready));
        assert_eq!(Until::parse(Some("down"), Some(" ")), Ok(Until::Down));
        assert_eq!(Until::parse(Some("serving"), Some("ollama")), Ok(Until::Serving("ollama".into())));
        assert!(Until::parse(Some("serving"), None).unwrap_err().contains("backend"));
        assert!(Until::parse(Some("ready"), Some("ollama")).unwrap_err().contains("serving only"));
        assert!(Until::parse(Some("done"), None).unwrap_err().contains("ready, serving or down"));
    }

    /// Each condition against each shape of node. Mutations: treat `busy` as
    /// down; count a backend on a node that is not up; call an absent node up.
    #[test]
    fn conditions_hold_as_named() {
        let up = node("node_a", "online", &["ollama", "vllm:b"]);
        let busy = node("node_a", "busy", &[]);
        let gone = node("node_a", "unknown", &["ollama"]);
        assert!(met(&Until::Ready, Some(&up)) && met(&Until::Ready, Some(&busy)));
        assert!(!met(&Until::Ready, Some(&gone)) && !met(&Until::Ready, None));
        assert!(met(&Until::Serving("ollama".into()), Some(&up)));
        assert!(met(&Until::Serving("vllm".into()), Some(&up)), "a named lane counts under its engine");
        assert!(!met(&Until::Serving("llamacpp".into()), Some(&up)));
        assert!(!met(&Until::Serving("ollama".into()), Some(&gone)), "a backend on a node that is not up is not served");
        assert!(met(&Until::Down, Some(&gone)) && met(&Until::Down, None));
        assert!(!met(&Until::Down, Some(&busy)));
    }

    /// The answer names the condition, the status and the running backends,
    /// and nothing else of the record (no address, no hostname).
    #[test]
    fn the_answer_carries_status_and_backends_only() {
        let n = node("node_a", "online", &["vllm", "ollama"]);
        let a = answer("node_a", &Until::Serving("ollama".into()), Some(&n), true, Duration::from_secs(3));
        assert_eq!(a, json!({"node": "node_a", "until": "serving", "backend": "ollama", "met": true, "waited_s": 3, "status": "online", "running": ["ollama", "vllm"]}));
        let absent = answer("node_b", &Until::Ready, None, false, Duration::from_secs(25));
        assert_eq!(absent["status"], "absent");
        assert!(absent["note"].as_str().unwrap().contains("call again"));
        let mut d = node("node_a", "unknown", &[]);
        d["status_reason"] = json!("disconnected");
        assert_eq!(answer("node_a", &Until::Down, Some(&d), true, Duration::ZERO)["status_reason"], "disconnected");
    }

    #[test]
    fn a_node_is_found_by_id_in_any_case() {
        let list = vec![node("node_a", "online", &[]), node("node_b", "online", &[])];
        assert_eq!(find_node(list.clone(), "NODE_B").unwrap()["id"], "node_b");
        assert!(find_node(list, "node_c").is_none());
    }

    /// A heartbeat (or a feed message) wakes the wait at once: with the
    /// fallback tick far away, the second read happens when the notify fires,
    /// not at the tick. Mutation: wait on a notify the writers do not fire.
    #[tokio::test(start_paused = true)]
    async fn a_node_change_wakes_the_wait_before_the_tick() {
        let reads = Arc::new(AtomicUsize::new(0));
        let r = reads.clone();
        let fetch = move || {
            let n = r.fetch_add(1, Ordering::SeqCst);
            async move { Ok::<_, String>(Some(node("node_a", if n == 0 { "unknown" } else { "online" }, &[]))) }
        };
        let waiter = tokio::spawn(async move {
            crate::wait::wait_until(fetch, |n: &Option<Value>| met(&Until::Ready, n.as_ref()), Duration::from_secs(25), Duration::from_secs(20), crate::wait::node_changed()).await
        });
        tokio::time::sleep(Duration::from_secs(1)).await;
        crate::wait::node_changed().notify_waiters();
        let (n, waited, done) = waiter.await.unwrap().unwrap();
        assert!(done && is_up(n.as_ref().unwrap()));
        assert!(waited < Duration::from_secs(2), "woken by the change, not the 20 s tick: {waited:?}");
        assert_eq!(reads.load(Ordering::SeqCst), 2);
    }

    /// A wait that holds the request takes one of the account's wait slots
    /// (`crate::wait::SLOTS`, keyed on the caller's account) before it starts
    /// waiting, and a full account is answered 429. The slot bound itself is
    /// tested in `wait.rs`. A source check: the handler needs the gateway
    /// state, which these tests have no database to build. Mutation: wait
    /// without taking a slot, key it on anything but the account, or answer
    /// a refusal other than TooManyRequests.
    #[test]
    fn a_holding_wait_takes_one_of_the_accounts_slots_first() {
        let own = crate::test_src::own_code(include_str!("cluster_wait.rs"));
        let body = crate::test_src::fn_body(&own, "async fn cluster_wait(");
        let who = body.find("let who = requester.as_ref().map(|Extension(r)| account_of(&r.sub).to_string())").expect("the slot is keyed on the caller's account");
        let slot = body.find("let _slot = crate::wait::SLOTS").expect("a holding wait takes a slot");
        let acquire = body[slot..].find(".acquire(&who,").map(|i| slot + i).expect("acquired under the account's key");
        let refused = body[acquire..].find(".map_err(|msg| AppError::TooManyRequests {").map(|i| acquire + i).expect("a full account is answered 429");
        let wait = body.find("crate::wait::wait_until(").expect("the wait");
        assert!(who < slot && slot < acquire && acquire < refused && refused < wait, "the slot is taken before the wait starts");
        assert!(body[refused..wait].contains("})?;"), "a refusal returns before waiting");
    }

    /// Writers fire the wake: the heartbeat and the registration after their
    /// KV write, and the feed's node and placement listeners; the route is in
    /// the User read allow-list beside the node list it mirrors. Source pins
    /// (the writers need a bus).
    #[test]
    fn the_writers_wake_node_waits_and_the_route_is_as_readable_as_the_list() {
        let cluster = crate::test_src::own_code(include_str!("cluster.rs"));
        let beat = crate::test_src::fn_body(&cluster, "async fn node_heartbeat(");
        let put = beat.find("kv.put(&node_id").expect("the heartbeat's KV write");
        let wake = beat.find("crate::wait::node_changed().notify_waiters();").expect("the heartbeat wakes node waits");
        assert!(put < wake);
        let reg = crate::test_src::fn_body(&cluster, "async fn node_register_body(");
        assert!(reg.contains("crate::wait::node_changed().notify_waiters();"), "registration wakes node waits");
        let feed = crate::test_src::own_code(include_str!("../feed.rs"));
        let table = crate::test_src::fn_body(&feed, "fn register_into(");
        assert!(table.contains("for kind in [Kind::Placement, Kind::Node] {\n        l.add(kind, |_| crate::wait::node_changed().notify_waiters());"));
        assert!(crate::auth::USER_READ_PATHS.contains(&"/api/cluster/nodes") && crate::auth::USER_READ_PATHS.contains(&"/api/cluster/wait"));
    }
}
