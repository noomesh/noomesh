// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! A node's presence, read from its tunnel: a node whose tunnel closed and
//! whose agent then answers no dial is shown `disconnected` within seconds,
//! instead of when its heartbeat ages out (part of noomesh-internal
//! proposal 68: liveness as a connection lease).
//!
//! # What the signal proves, and what it does not
//!
//! * The gateway sees a tunnel close at once when the node's agent stops, its
//!   host shuts down, or the network resets the connection. A host that goes
//!   away without closing anything (power lost, a cable pulled, a network
//!   that drops packets silently) is seen only by the tunnel's own keepalive,
//!   after [`crate::tunnel::DEAD_AFTER`]. So "about 5 s" holds for a close the
//!   gateway observes; a silent loss takes the keepalive window first.
//! * A close alone proves nothing: the agent may be reconnecting, or still
//!   answer on its HTTPS listener. So after a close the agent is dialled at
//!   once the way the work goes ([`crate::node_reachability::probe_node`]),
//!   and when that fails, once more [`RETRY_DELAY`] later. Only two failed
//!   dials with no new tunnel in between mark the node.
//! * The mark says `disconnected`: the gateway has no path to the agent. It
//!   does NOT say the host is down: the agent may be restarting, or the host
//!   may be up and cut off from the controller only.
//!
//! # What a mark changes
//!
//! * The node's reachability verdict is written `failed`, as a failed sweep
//!   writes it, so routing takes the node out
//!   (`coordinator::classes::health_of`, "agent not reachable from the
//!   controller"), and the change feed's `node` kind makes every gateway
//!   process drop its placement cache now rather than at its expiry.
//! * The node list (`noo cluster status`, the dashboard) reads `status:
//!   "unknown"`, `status_reason: "disconnected"`, with a detail that says how
//!   long ago and why, until a heartbeat newer than the mark, a new tunnel, or
//!   the mark's expiry ([`MARK_TTL_SECS`]).
//!
//! # What it does not change
//!
//! * Alerts: the node-down evaluators read the heartbeat age against their
//!   own thresholds, and the reachability alert stays the sweep's. No alert
//!   comes sooner because of a mark.
//! * The heartbeat-age rule in routing, the 120 s offline threshold and the
//!   `mesh_nodes` KV expiry: they stay as they are, the fallback for a close
//!   that is never observed and for a node that holds no tunnel.
//!
//! Stored in Redis beside the reachability verdict (`noo:node_link:<id>`),
//! so every gateway process reads the same mark. Without Redis nothing is
//! recorded and nothing changes.

use std::collections::HashSet;
use std::future::Future;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use serde_json::{json, Value};

use crate::node_reachability::Reach;
use crate::state::AppState;

/// The wait between the first failed dial after a tunnel close and the
/// second. Two failed dials this far apart, with no new tunnel, mark the node.
pub const RETRY_DELAY: Duration = Duration::from_secs(5);
/// The longest a mark is believed. Past it, the heartbeat age and the KV
/// expiry decide alone, as they do for a node that holds no tunnel.
pub const MARK_TTL_SECS: i64 = 600;
const MARK_KEY_PREFIX: &str = "noo:node_link:";
/// The `status_reason` a mark puts on a node record.
pub const REASON: &str = "disconnected";

/// What a tunnel close turned out to be.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Verdict {
    /// The agent answered a dial: the node is reachable by another path.
    Reachable,
    /// A new tunnel from the node is up again.
    Reconnected,
    /// Two dials failed, [`RETRY_DELAY`] apart, with no new tunnel: why the
    /// last one failed.
    Disconnected(String),
}

/// Decide what a tunnel close was. Dial at once; Ok ends it. Otherwise wait
/// `delay`, and unless the node has a new tunnel by then, dial again; Ok ends
/// it, and a node that reconnected meanwhile is not marked either.
/// `probe` is the dial, `reconnected` whether the node holds a live tunnel.
pub(crate) async fn judge_close<P, PFut, L>(delay: Duration, mut probe: P, reconnected: L) -> Verdict
where
    P: FnMut() -> PFut,
    PFut: Future<Output = Reach>,
    L: Fn() -> bool,
{
    if probe().await == Reach::Ok {
        return Verdict::Reachable;
    }
    tokio::time::sleep(delay).await;
    if reconnected() {
        return Verdict::Reconnected;
    }
    let last = probe().await;
    if last == Reach::Ok {
        return Verdict::Reachable;
    }
    if reconnected() {
        return Verdict::Reconnected;
    }
    Verdict::Disconnected(match last {
        Reach::Failed(why) => why,
        _ => "no other address to dial".into(),
    })
}

/// The stored mark for a node that was judged disconnected at `at` (unix
/// seconds): `(key, json)`.
fn disconnected_write(node: &str, at: f64, closed_at: f64, why: &str) -> (String, String) {
    let v = json!({"state": REASON, "at": at, "closed_at": closed_at, "why": why});
    (format!("{MARK_KEY_PREFIX}{node}"), v.to_string())
}

/// The stored record of a tunnel that came up at `at`: it clears a mark, and
/// tells a judge that is still running elsewhere that the node is back.
fn connected_write(node: &str, at: f64) -> (String, String) {
    let v = json!({"state": "connected", "at": at});
    (format!("{MARK_KEY_PREFIX}{node}"), v.to_string())
}

fn parse(stored: Option<&str>) -> Option<Value> {
    stored.and_then(|s| serde_json::from_str::<Value>(s).ok()).filter(Value::is_object)
}

/// Whether a stored record says the node's tunnel came up after `closed_at`:
/// a judge that ran in this process must not mark a node that reconnected to
/// another gateway process meanwhile.
pub(crate) fn connected_since(stored: Option<&str>, closed_at: f64) -> bool {
    parse(stored).is_some_and(|v| v["state"] == "connected" && v["at"].as_f64().is_some_and(|at| at >= closed_at))
}

/// Whether a stored record held a mark (so a new tunnel has one to clear).
pub(crate) fn was_disconnected(stored: Option<&str>) -> bool {
    parse(stored).is_some_and(|v| v["state"] == REASON)
}

/// Put a mark in force onto a node record as readers see it. A mark is in
/// force when the record holds one, and no heartbeat came after it (a beat
/// proves the agent alive whatever the tunnel did). A node that is
/// `quarantined` or `offline` keeps that status: both say more than a mark.
/// Anything malformed leaves the record as it was.
pub(crate) fn apply_mark(data: &mut Value, stored: Option<&str>, now: f64) {
    let Some(mark) = parse(stored) else { return };
    if mark["state"] != REASON {
        return;
    }
    let Some(at) = mark["at"].as_f64() else { return };
    let beat = data.get("last_heartbeat").or_else(|| data.get("ts")).and_then(Value::as_f64);
    if beat.is_some_and(|b| b > at) {
        return;
    }
    if matches!(data.get("status").and_then(Value::as_str), Some("quarantined" | "offline")) {
        return;
    }
    let closed_at = mark["closed_at"].as_f64().unwrap_or(at);
    let ago = (now - closed_at).max(0.0) as i64;
    let why = mark["why"].as_str().unwrap_or("no answer");
    data["status"] = json!("unknown");
    data["status_reason"] = json!(REASON);
    data["status_detail"] = json!(format!(
        "unknown — disconnected: its tunnel closed {ago}s ago and the gateway could not reach its agent \
         by any path ({why}). This does not say the host is down: its agent may be restarting. \
         A heartbeat or a new tunnel clears it; without either the node reads offline once its \
         heartbeat ages out"
    ));
}

/// The stored record for a node, if any.
pub(crate) async fn read_mark(state: &AppState, node: &str) -> Option<String> {
    state.redis.as_ref()?.get_string(&format!("{MARK_KEY_PREFIX}{node}")).await
}

fn unix_now() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

/// Nodes with a judge running in this process: a tunnel that flaps runs one
/// judge at a time.
static JUDGING: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(|| Mutex::new(HashSet::new()));

/// Frees the node's judging slot when the task ends, however it ends.
struct Release(String);

impl Drop for Release {
    fn drop(&mut self) {
        JUDGING.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.0);
    }
}

/// A node's tunnel, the current one, has just closed (not superseded by a
/// newer one). Judge it in the background and record the verdict. Never
/// waits.
pub fn tunnel_closed(state: &Arc<AppState>, node: &str) {
    if !JUDGING.lock().unwrap_or_else(|e| e.into_inner()).insert(node.to_string()) {
        return;
    }
    let release = Release(node.to_string());
    let (state, node) = (state.clone(), node.to_string());
    tokio::spawn(async move {
        let _release = release;
        let closed_at = unix_now();
        let (dial_state, dial_node) = (state.clone(), node.clone());
        let live_node = node.clone();
        let verdict = judge_close(
            RETRY_DELAY,
            move || {
                let (s, n) = (dial_state.clone(), dial_node.clone());
                async move { crate::node_reachability::probe_node(&s, &n).await }
            },
            move || crate::tunnel::hub().live(&live_node).is_some(),
        )
        .await;
        match verdict {
            Verdict::Reachable => {
                tracing::info!(node = %node, "node_tunnel_closed_agent_reachable");
                crate::node_reachability::record(&state, &node, &Reach::Ok).await;
            }
            Verdict::Reconnected => tracing::info!(node = %node, "node_tunnel_closed_reconnected"),
            Verdict::Disconnected(why) => {
                let Some(redis) = state.redis.as_ref() else { return };
                if connected_since(read_mark(&state, &node).await.as_deref(), closed_at) {
                    tracing::info!(node = %node, "node_tunnel_closed_reconnected_elsewhere");
                    return;
                }
                tracing::warn!(node = %node, reason = %why, "node_disconnected — its tunnel closed and its agent answers no dial");
                let failed = Reach::Failed(format!("its tunnel closed; {why}"));
                crate::node_reachability::record(&state, &node, &failed).await;
                let (key, body) = disconnected_write(&node, unix_now(), closed_at, &why);
                redis.set_string_ex(&key, &body, MARK_TTL_SECS).await;
                crate::feed::changed(crate::feed::Kind::Node, crate::feed::ANY);
            }
        }
    });
}

/// A node's tunnel has just come up. Record it, and when the node was marked,
/// clear the mark and its failed reachability verdict: the gateway holds a
/// working path to the agent again (the tunnel the work goes down). Never
/// waits.
pub fn tunnel_up(state: &Arc<AppState>, node: &str) {
    let (state, node) = (state.clone(), node.to_string());
    tokio::spawn(async move {
        let Some(redis) = state.redis.as_ref() else { return };
        let marked = was_disconnected(read_mark(&state, &node).await.as_deref());
        let (key, body) = connected_write(&node, unix_now());
        redis.set_string_ex(&key, &body, MARK_TTL_SECS).await;
        if marked {
            tracing::info!(node = %node, "node_reconnected — its tunnel is up again");
            crate::node_reachability::record(&state, &node, &Reach::Ok).await;
            crate::feed::changed(crate::feed::Kind::Node, crate::feed::ANY);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn dials(answers: Vec<Reach>) -> (Arc<AtomicUsize>, impl FnMut() -> std::future::Ready<Reach>) {
        let n = Arc::new(AtomicUsize::new(0));
        let count = n.clone();
        let probe = move || {
            let i = count.fetch_add(1, Ordering::SeqCst);
            std::future::ready(answers.get(i).cloned().unwrap_or(Reach::Ok))
        };
        (n, probe)
    }

    fn failed(why: &str) -> Reach {
        Reach::Failed(why.into())
    }

    /// Two failed dials, the second `RETRY_DELAY` after the first, and no new
    /// tunnel: disconnected, with the last dial's reason, about 5 s after the
    /// close. Mutations: mark after one failed dial; skip the wait.
    #[tokio::test(start_paused = true)]
    async fn two_failed_dials_apart_mark_the_node() {
        let (n, probe) = dials(vec![failed("connection refused"), failed("timed out")]);
        let start = tokio::time::Instant::now();
        let v = judge_close(RETRY_DELAY, probe, || false).await;
        assert_eq!(v, Verdict::Disconnected("timed out".into()));
        assert_eq!(n.load(Ordering::SeqCst), 2);
        assert_eq!(start.elapsed(), RETRY_DELAY, "the verdict comes one hold after the close");
    }

    /// An agent that answers the first dial (its HTTPS listener) is not
    /// marked, and nothing waits.
    #[tokio::test(start_paused = true)]
    async fn an_agent_that_answers_is_reachable_at_once() {
        let (n, probe) = dials(vec![Reach::Ok]);
        let start = tokio::time::Instant::now();
        assert_eq!(judge_close(RETRY_DELAY, probe, || false).await, Verdict::Reachable);
        assert_eq!(n.load(Ordering::SeqCst), 1);
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    /// A restarting agent: the first dial fails, the second answers.
    #[tokio::test(start_paused = true)]
    async fn a_second_dial_that_answers_is_reachable() {
        let (_, probe) = dials(vec![failed("connection refused"), Reach::Ok]);
        assert_eq!(judge_close(RETRY_DELAY, probe, || false).await, Verdict::Reachable);
    }

    /// A node that opened a new tunnel inside the hold is not dialled again
    /// and not marked. Mutation: drop the reconnect check.
    #[tokio::test(start_paused = true)]
    async fn a_reconnect_inside_the_hold_is_not_marked() {
        let (n, probe) = dials(vec![failed("connection refused"), failed("connection refused")]);
        assert_eq!(judge_close(RETRY_DELAY, probe, || true).await, Verdict::Reconnected);
        assert_eq!(n.load(Ordering::SeqCst), 1, "no second dial once the tunnel is back");
    }

    /// A node with no other address: the reason says so.
    #[tokio::test(start_paused = true)]
    async fn no_address_is_named() {
        let (_, probe) = dials(vec![Reach::Unknown, Reach::Unknown]);
        assert_eq!(judge_close(RETRY_DELAY, probe, || false).await, Verdict::Disconnected("no other address to dial".into()));
    }

    fn node(status: &str, beat: f64) -> Value {
        json!({"id": "node_a", "status": status, "status_detail": "live from gossip", "last_heartbeat": beat})
    }

    /// A mark with no beat after it reads unknown / disconnected, saying how
    /// long ago the tunnel closed and that this is not "down".
    #[test]
    fn a_mark_in_force_reads_unknown_disconnected() {
        let (_, stored) = disconnected_write("node_a", 1005.0, 1000.0, "connection refused");
        let mut d = node("online", 990.0);
        apply_mark(&mut d, Some(&stored), 1012.0);
        assert_eq!(d["status"], "unknown");
        assert_eq!(d["status_reason"], REASON);
        let detail = d["status_detail"].as_str().unwrap();
        assert!(detail.contains("closed 12s ago") && detail.contains("connection refused"), "{detail}");
        assert!(detail.contains("does not say the host is down"), "{detail}");
    }

    /// A heartbeat after the mark proves the agent alive: the record is left
    /// as it was. Mutation: compare against the close instead of the mark, or
    /// ignore the beat.
    #[test]
    fn a_beat_after_the_mark_wins() {
        let (_, stored) = disconnected_write("node_a", 1005.0, 1000.0, "x");
        let mut d = node("online", 1006.0);
        apply_mark(&mut d, Some(&stored), 1010.0);
        assert_eq!(d, node("online", 1006.0));
    }

    /// Quarantined and offline say more than a mark; a connected record, a
    /// missing one and a malformed one change nothing.
    #[test]
    fn other_records_change_nothing() {
        let (_, stored) = disconnected_write("node_a", 1005.0, 1000.0, "x");
        for status in ["quarantined", "offline"] {
            let mut d = node(status, 990.0);
            apply_mark(&mut d, Some(&stored), 1010.0);
            assert_eq!(d, node(status, 990.0), "{status}");
        }
        let (_, up) = connected_write("node_a", 1007.0);
        for s in [Some(up.as_str()), None, Some("not json"), Some("[1]"), Some(r#"{"state":"disconnected"}"#)] {
            let mut d = node("online", 990.0);
            apply_mark(&mut d, s, 1010.0);
            assert_eq!(d, node("online", 990.0), "{s:?}");
        }
    }

    /// A tunnel that came up at or after the close, possibly on another
    /// gateway process, stops a judge from marking; an older one does not.
    #[test]
    fn a_connect_after_the_close_is_seen() {
        let (_, up) = connected_write("node_a", 1003.0);
        assert!(connected_since(Some(&up), 1000.0));
        assert!(!connected_since(Some(&up), 1004.0));
        let (_, down) = disconnected_write("node_a", 1005.0, 1000.0, "x");
        assert!(!connected_since(Some(&down), 1000.0));
        assert!(!connected_since(None, 1000.0));
        assert!(was_disconnected(Some(&down)) && !was_disconnected(Some(&up)) && !was_disconnected(None));
    }

    /// The tunnel reports a start after the session is installed, and a
    /// close only for the node's current session (a superseded one says
    /// nothing about the node); the node list applies the mark after gossip,
    /// which still lists a node that died. Source pins: the socket and the
    /// list need a live connection and a bus. Mutations: report every close;
    /// apply the mark before gossip overwrites the status.
    #[test]
    fn the_tunnel_and_the_node_list_are_wired() {
        let tunnel = crate::test_src::own_code(include_str!("tunnel.rs"));
        let run = crate::test_src::fn_body(&tunnel, "async fn run_socket(");
        let install = run.find("hub().install(").expect("install");
        let up = run.find("crate::node_presence::tunnel_up(&state, &node);").expect("up");
        assert!(install < up, "a start is reported once the session is the node's");
        let remove = run.find("hub().remove(&node, sess.conn_id);").expect("remove");
        let guard = run.find("if hub().live(&node).is_none() {").expect("only the current session's close");
        let closed = run.find("crate::node_presence::tunnel_closed(&state, &node);").expect("closed");
        assert!(remove < guard && guard < closed);

        let cluster = crate::test_src::own_code(include_str!("routes/cluster.rs"));
        let list = crate::test_src::fn_body(&cluster, "pub(crate) async fn collect_cluster_nodes(");
        let gossip = list.find("settling_after_gateway_start(").expect("the gossip branch");
        let mark = list.find("crate::node_presence::apply_mark(&mut data, link.as_deref(), unix_now_f64());").expect("the mark");
        assert!(gossip < mark, "the mark is applied after gossip sets the status");
    }

    /// A message names nothing but the node; the key is the node's.
    #[test]
    fn the_key_is_per_node() {
        assert_eq!(disconnected_write("node_a", 1.0, 1.0, "x").0, "noo:node_link:node_a");
        assert_eq!(connected_write("node_b", 1.0).0, "noo:node_link:node_b");
    }
}
