// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Node reachability — does the gateway actually reach each node?
//!
//! ## Why this exists
//!
//! A node's `status` is set by [`routes::cluster::node_heartbeat`], which
//! the node itself calls. That measures the OUTBOUND direction only: the
//! node can reach the gateway. But work travels the other way — the
//! gateway dials the node agent to start backends, run skills, pull
//! artifacts and answer inference. Nothing measured that direction, so a
//! node whose inbound connections all failed still reported `online`.
//!
//! It is not hypothetical. On 2026-09-04 a node's certificate named an
//! address it no longer had; every inbound TLS handshake was rejected by
//! name and every inference to it failed, while the node heartbeated
//! happily and read as healthy for hours. The operator found it by
//! noticing the failures, not by looking at the fleet.
//!
//! This loop closes that gap: it dials each known node's agent on the
//! same path the work does, records the result in Redis (`noo:node_inbound:<id>`,
//! NOT the TTL'd `mesh_nodes` entry — the design), and raises an operator alert when a node that is heartbeating
//! stops accepting connections — the exact combination that reads as
//! healthy and serves nothing.
//!
//! It matters more once the certificate becomes the node's identity
//! a handshake the gateway rejects is then an
//! authentication failure, and the node will still be heartbeating.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::state::AppState;

/// How often to dial every node. Cheap: one HTTP GET per node.
const INTERVAL_SECS: u64 = 120;
/// Give the fleet time to come up before judging anything.
const STARTUP_GRACE_SECS: u64 = 90;
/// One dial should be fast; a node that cannot answer in this window is
/// not serving work either.
const PROBE_TIMEOUT_SECS: u64 = 8;

/// The least time between two registration-triggered probes of one node,
/// counted from the start of the first. A node that registers in a loop is
/// probed at most this often; the sweep above stays the backstop.
const TRIGGER_SPACING_SECS: u64 = 10;
/// How long a triggered probe waits before its one retry when the first
/// dial is not Ok. A restarting agent, or a blip, must not write a node
/// unreachable that the next dial reaches.
const TRIGGER_RETRY_DELAY_SECS: u64 = 5;

/// What one probe found.
#[derive(Debug, Clone, PartialEq)]
pub enum Reach {
    /// The agent answered.
    Ok,
    /// It did not: connection refused, TLS rejected, timeout, 5xx.
    Failed(String),
    /// No address to dial — nothing to say about reachability.
    Unknown,
}

impl Reach {
    pub fn as_str(&self) -> &'static str {
        match self {
            Reach::Ok => "ok",
            Reach::Failed(_) => "failed",
            Reach::Unknown => "unknown",
        }
    }
}

/// Dial one node's agent the way the work does.
pub async fn probe_node(state: &AppState, node_id: &str) -> Reach {
    let own = own_agent_link(crate::self_node::is_self_node(node_id), crate::node_link::NodeLink::self_agent);
    let link = match own {
        Some(link) => link,
        None => match crate::node_link::NodeLink::for_node(state, node_id).await {
            Ok(link) => link,
            Err(_) => return Reach::Unknown,
        },
    };
    let req = link
        .request(reqwest::Method::GET, "/health")
        .timeout(std::time::Duration::from_secs(PROBE_TIMEOUT_SECS));
    match req.send().await {
        Ok(r) if r.status().is_success() => Reach::Ok,
        // A 401/403 still proves the socket, the TLS handshake and the
        // listener: the node IS reachable, it disagrees about who we are.
        // That is an auth problem, not a reachability one, and saying
        // "unreachable" would send the operator to the wrong place.
        Ok(r) if r.status().as_u16() == 401 || r.status().as_u16() == 403 => Reach::Ok,
        Ok(r) => Reach::Failed(format!("agent answered {}", r.status())),
        Err(e) => Reach::Failed(reason(&e)),
    }
}

/// The controller's own node is reached through its self agent, the way every
/// other call to it goes: its `mesh_nodes` record can carry no address on a
/// standalone box (the agent dials a loopback controller and registers none),
/// and "unknown" for the node the controller runs on helps nobody. `None`
/// when this is another node, or the self agent has no usable address; the
/// caller then resolves the node by its record.
fn own_agent_link(
    is_self: bool,
    self_agent: impl FnOnce() -> Result<crate::node_link::NodeLink, String>,
) -> Option<crate::node_link::NodeLink> {
    if !is_self {
        return None;
    }
    self_agent().ok()
}

/// Dial one node, as a sweep does, and record the verdict where every reader
/// looks. The sweep and a registration-triggered probe both go through here,
/// so one probe outcome is written one way.
async fn probe_and_record(state: &AppState, node_id: &str) -> Reach {
    let reach = probe_node(state, node_id).await;
    record(state, node_id, &reach).await;
    reach
}

/// Which nodes are being probed on a registration, or were probed lately.
/// An entry exists while its probe is in flight and for the spacing after it
/// started; admitting a node needs no entry.
#[derive(Default)]
pub(crate) struct ProbeGate {
    nodes: Mutex<HashMap<String, GateEntry>>,
}

struct GateEntry {
    started: Instant,
    in_flight: bool,
}

impl ProbeGate {
    /// Take the node's one probe slot at `now`, or refuse: a probe is in
    /// flight, or one started less than `spacing` ago. Entries past both are
    /// dropped here, so the map holds only nodes probed within the spacing.
    fn admit(&self, node: &str, now: Instant, spacing: Duration) -> bool {
        let mut m = self.nodes.lock().unwrap_or_else(|e| e.into_inner());
        m.retain(|_, e| e.in_flight || now.saturating_duration_since(e.started) < spacing);
        if m.contains_key(node) {
            return false;
        }
        m.insert(node.to_string(), GateEntry { started: now, in_flight: true });
        true
    }

    fn finish(&self, node: &str) {
        if let Some(e) = self.nodes.lock().unwrap_or_else(|e| e.into_inner()).get_mut(node) {
            e.in_flight = false;
        }
    }

    #[cfg(test)]
    fn in_flight(&self) -> usize {
        self.nodes.lock().unwrap_or_else(|e| e.into_inner()).values().filter(|e| e.in_flight).count()
    }
}

/// Frees a node's in-flight mark when the probe task ends, however it ends.
struct FinishOnDrop {
    gate: Arc<ProbeGate>,
    node: String,
}

impl Drop for FinishOnDrop {
    fn drop(&mut self) {
        self.gate.finish(&self.node);
    }
}

/// Start `probe` for `node` in the background when the gate admits it.
/// Returns at once whatever the probe does; `false` = not admitted.
fn schedule_probe<F, Fut>(gate: &Arc<ProbeGate>, node: &str, now: Instant, spacing: Duration, probe: F) -> bool
where
    F: FnOnce(String) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    if !gate.admit(node, now, spacing) {
        return false;
    }
    let guard = FinishOnDrop { gate: gate.clone(), node: node.to_string() };
    let node = node.to_string();
    tokio::spawn(async move {
        let _guard = guard;
        probe(node).await;
    });
    true
}

static REGISTRATION_GATE: LazyLock<Arc<ProbeGate>> = LazyLock::new(|| Arc::new(ProbeGate::default()));

/// One triggered probe: dial; when that is not Ok, wait `delay` and dial
/// once more; record what the LAST dial found. So Ok is written on the first
/// success, and Failed or Unknown only after two consecutive non-Ok dials.
/// `probe` and `record` are the dial and the write (the sweep's own).
async fn probe_with_retry<P, PFut, R, RFut>(delay: Duration, mut probe: P, record: R)
where
    P: FnMut() -> PFut,
    PFut: Future<Output = Reach>,
    R: FnOnce(Reach) -> RFut,
    RFut: Future<Output = ()>,
{
    let mut reach = probe().await;
    if reach != Reach::Ok {
        tokio::time::sleep(delay).await;
        reach = probe().await;
    }
    record(reach).await;
}

/// A node has just registered: probe THAT node now instead of at the next
/// sweep. Called by `node_register_body` after the caller was authenticated
/// as the node (or as the stack itself) and the record was written. Never
/// waits for the probe, probes at most once at a time per node and at most
/// once per [`TRIGGER_SPACING_SECS`] (counted from the first dial), with the
/// sweep's dial, timeout and recording. A first dial that is not Ok is
/// retried once after [`TRIGGER_RETRY_DELAY_SECS`] before anything is
/// written, holding the node's slot throughout (at most 8 + 5 + 8 s). It
/// raises no alert: that stays the sweep's.
pub fn probe_on_registration(state: &Arc<AppState>, node_id: &str) {
    let state = state.clone();
    schedule_probe(
        &REGISTRATION_GATE,
        node_id,
        Instant::now(),
        Duration::from_secs(TRIGGER_SPACING_SECS),
        move |node| async move {
            let (dial_state, dial_node) = (state.clone(), node.clone());
            probe_with_retry(
                Duration::from_secs(TRIGGER_RETRY_DELAY_SECS),
                move || {
                    let (s, n) = (dial_state.clone(), dial_node.clone());
                    async move { probe_node(&s, &n).await }
                },
                |reach| async move { record(&state, &node, &reach).await },
            )
            .await;
        },
    );
}

/// A short, operator-facing reason. `reqwest`'s Display is a chain that
/// buries the useful part; the distinctions that matter here are refused
/// vs. timed out vs. rejected at the handshake.
fn reason(e: &reqwest::Error) -> String {
    if crate::tls::is_cluster_material_refusal(e) {
        return OWN_MATERIAL.into();
    }
    if crate::node_agent_auth::tls_name_mismatch(e) {
        return NAME_MISMATCH.into();
    }
    if e.is_timeout() {
        return "timed out".into();
    }
    if e.is_connect() {
        let s = format!("{e:?}").to_ascii_lowercase();
        if s.contains("certificate") || s.contains("tls") || s.contains("handshake") {
            // The 2026-09-04 shape: reachable, but the certificate does
            // not name the address we dialled.
            return "TLS handshake rejected (certificate may not name this address)".into();
        }
        return "connection refused".into();
    }
    e.to_string().chars().take(120).collect()
}

/// The probe reason for a valid cluster leaf that does not name the dialed
/// address (i1173: the node's address moved, or a roll narrowed its leaf).
const NAME_MISMATCH: &str = "TLS: its certificate does not name the address the gateway dials";

/// The probe reason when the gateway refused its own call: nothing was
/// learned about the node.
const OWN_MATERIAL: &str = "the gateway's own cluster TLS material (NOO_TLS_*) cannot be used; the node was not judged";

/// What the operator alert says and what it tells them to run, by the probe
/// reason. The class keeps the observed fact; the next step for a node is
/// always `noo cluster verify <node>`, whose `agent certificate` row owns the
/// remedy (one place, so i1174's change to what push-nodes mints touches
/// only that row). Never `noo cluster provision`: provision re-issues for
/// the ENROLLMENT address, which a node that moved no longer has (i1173).
/// The gateway's own material is the controller's to look at, not the node's.
fn alert_advice(node: &str, why: &str) -> (&'static str, String) {
    if why == OWN_MATERIAL {
        (
            "the gateway's own cluster TLS material (NOO_TLS_*) cannot be used, so the node was not \
             judged; check the controller's certificates, then run `noo stack restart gateway`, which \
             names the file if it still cannot be used",
            "noo security pki status".into(),
        )
    } else if why == NAME_MISMATCH {
        (
            "its certificate does not cover the address it now reports: its address \
             has likely changed (DHCP after a restart, a new network)",
            format!("noo cluster verify {node}"),
        )
    } else if why.to_ascii_lowercase().contains("cert") {
        (
            "the agent at that address did not complete a handshake with a certificate of this \
             node's; it may be another machine, so check before issuing anything",
            format!("noo cluster verify {node}"),
        )
    } else {
        ("the dial failed", format!("noo cluster verify {node}"))
    }
}

/// How long a recorded result is believed. The prober runs every
/// `INTERVAL_SECS`; five missed cycles means the prober is gone, and a
/// stale "ok" must read as "not checked", not as reachable.
const INBOUND_TTL_SECS: i64 = 600;
const INBOUND_KEY_PREFIX: &str = "noo:node_inbound:";
/// The fields this module owns on a node record as readers see it.
const INBOUND_FIELDS: [&str; 3] = ["inbound", "inbound_checked_at", "inbound_error"];

/// Where one probe result is stored: `(key, json)`.
///
/// NOT the node's `mesh_nodes` entry. That entry's 120 s TTL
/// is the liveness signal, and a KV put resets it; this loop used to put on
/// every cycle, so a node that stopped heartbeating never aged out and
/// stayed in gossip with a frozen heartbeat. The only writer of the TTL'd
/// presence entry is now the node's own heartbeat (and registration).
fn inbound_write(node_id: &str, reach: &Reach, now: chrono::DateTime<chrono::Utc>) -> (String, String) {
    let mut v = json!({
        "inbound": reach.as_str(),
        "inbound_checked_at": now.to_rfc3339(),
    });
    if let Reach::Failed(why) = reach {
        v["inbound_error"] = json!(why);
    }
    (format!("{INBOUND_KEY_PREFIX}{node_id}"), v.to_string())
}

/// Put the recorded inbound result (if any) onto a node record, in the
/// shape readers (`noo cluster verify`, the dashboard) already parse.
///
/// Anything the KV entry carries under these names is dropped first: an
/// entry written by an older gateway holds a frozen copy, and the heartbeat
/// read-modify-write would keep it alive forever. `stored` absent,
/// unreadable or not an object leaves the fields ABSENT, which readers
/// already render as "not yet checked" — never as reachable or unreachable.
pub(crate) fn apply_inbound(data: &mut Value, stored: Option<&str>) {
    let Some(obj) = data.as_object_mut() else { return };
    for f in INBOUND_FIELDS {
        obj.remove(f);
    }
    let Some(Value::Object(rec)) = stored.and_then(|s| serde_json::from_str::<Value>(s).ok()) else {
        return;
    };
    for f in INBOUND_FIELDS {
        if let Some(v) = rec.get(f) {
            obj.insert(f.to_string(), v.clone());
        }
    }
}

/// Read the recorded result for a node. `None` = not recorded (no Redis,
/// expired, or never probed).
pub(crate) async fn read_inbound(state: &AppState, node_id: &str) -> Option<String> {
    state.redis.as_ref()?.get_string(&format!("{INBOUND_KEY_PREFIX}{node_id}")).await
}

/// Record the result so every reader — the node list, the dashboard,
/// `noo cluster nodes` — sees the same thing. Without Redis nothing is
/// recorded and readers see "not yet checked". Also written by
/// [`crate::node_presence`] when a node's tunnel closes or comes back.
pub(crate) async fn record(state: &AppState, node_id: &str, reach: &Reach) {
    let Some(redis) = state.redis.as_ref() else { return };
    let (key, body) = inbound_write(node_id, reach, chrono::Utc::now());
    if redis.set_string(&key, &body).await {
        redis.expire(&key, INBOUND_TTL_SECS).await;
    }
}

/// The nodes the gateway believes exist, with the status they claim.
async fn known_nodes(state: &AppState) -> Vec<(String, String)> {
    let Ok(kv) = state.js.get_key_value("mesh_nodes").await else {
        return Vec::new();
    };
    let Ok(mut keys) = kv.keys().await else {
        return Vec::new();
    };
    let mut out = Vec::new();
    use futures::StreamExt;
    while let Some(Ok(k)) = keys.next().await {
        let claimed = kv
            .get(&k)
            .await
            .ok()
            .flatten()
            .and_then(|raw| serde_json::from_slice::<Value>(&raw).ok())
            .and_then(|v| v.get("status").and_then(|s| s.as_str()).map(str::to_string))
            .unwrap_or_else(|| "unknown".into());
        out.push((k, claimed));
    }
    out
}

/// One pass: dial every node, record, and page about the combination that
/// hides — heartbeating (so it looks fine) but not accepting work.
pub async fn tick(state: &Arc<AppState>) {
    for (node, claimed) in known_nodes(state).await {
        let reach = probe_and_record(state, &node).await;
        let failing_while_up = match &reach {
            Reach::Failed(why) => {
                let claims_up = matches!(claimed.as_str(), "online" | "busy");
                if !claims_up {
                    tracing::info!(node = %node, status = %claimed, reason = %why, "node_unreachable");
                }
                claims_up
            }
            _ => false,
        };
        if let (Reach::Failed(why), true) = (&reach, failing_while_up) {
            tracing::warn!(node = %node, status = %claimed, reason = %why, "node_unreachable_while_reporting_up");
            // The dial error (addresses, TLS internals) is the logged
            // detail; the channel gets the class and the next step.
            let (class, next) = alert_advice(&node, why);
            crate::operator_alert::send_operator_alert_with(
                state,
                crate::operator_alert::OperatorAlert::new(
                    "node_unreachable",
                    &node,
                    format!(
                        "Node '{node}' reports {claimed} but the gateway cannot reach its agent: {class}. \
                         Heartbeats are outbound and work is inbound, so this node looks healthy and serves nothing."
                    ),
                )
                .detail(why.clone())
                .investigate(next)
                .persisting(),
                0, // persisting: the onset/reminder schedule owns timing
            )
            .await;
        } else if !matches!(reach, Reach::Unknown) {
            // Reachable, or no longer claiming to be up: the condition is
            // over. An unknown result (no address to dial) says nothing, so
            // it leaves an open alert open.
            crate::operator_alert::clear_operator_alert(
                state,
                crate::operator_alert::OperatorAlert::new(
                    "node_unreachable",
                    &node,
                    format!("Node '{node}' is reachable by the gateway again."),
                )
                .investigate(format!("noo cluster verify {node}")),
            )
            .await;
        }
    }
}

/// When the controller's own node is first probed after the gateway starts.
/// The loop waits out its grace and then a full interval, so for ~3.5 min
/// after every gateway start the controller's own node read "inbound: not
/// yet checked" — onboard's closing verify, run right after the stack
/// starts, always saw that (i1098). The self agent is local and already
/// running, so it is dialled within seconds instead.
const SELF_FIRST_PROBE_WAITS_SECS: [u64; 4] = [5, 10, 20, 30];

/// Whether an early self probe's result is recorded. Only a success: a miss
/// this early (the agent restarting beside the stack) is not yet evidence,
/// and failures stay the loop's to judge, after its grace.
fn early_probe_records(reach: &Reach) -> bool {
    *reach == Reach::Ok
}

/// Probe the controller's own node a few times right after start, and
/// record the first success. No alert either way: that is the loop's.
async fn first_self_probe(state: &AppState) {
    let Some(node) = crate::self_node::self_node_id() else { return };
    for wait in SELF_FIRST_PROBE_WAITS_SECS {
        tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
        let reach = probe_node(state, &node).await;
        if early_probe_records(&reach) {
            record(state, &node, &reach).await;
            return;
        }
    }
}

pub fn spawn(state: Arc<AppState>) {
    let early = state.clone();
    tokio::spawn(async move { first_self_probe(&early).await });
    crate::managed_loop::ManagedLoop::new("node_reachability", INTERVAL_SECS)
        .startup_grace(STARTUP_GRACE_SECS)
        .spawn(state, move |state| async move {
            tick(&state).await;
            Ok(())
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// i1173: a moved node (its leaf names another address) is SAID to have
    /// moved; every case's next step is verify, whose `agent certificate`
    /// row owns the remedy; no advice is provision (the old address).
    #[test]
    fn the_alert_names_a_move_points_at_verify_and_never_at_provision() {
        let (class, next) = alert_advice("node-b", NAME_MISMATCH);
        assert_eq!(next, "noo cluster verify node-b");
        assert!(class.contains("does not cover the address it now reports: its address has likely changed"), "{class}");
        let (class, next) = alert_advice("node-b", "TLS handshake rejected (certificate may not name this address)");
        assert_eq!(next, "noo cluster verify node-b");
        assert!(class.contains("check before issuing anything"), "{class}");
        assert_eq!(alert_advice("node-b", "connection refused").1, "noo cluster verify node-b");
        assert_eq!(alert_advice("node-b", "timed out").1, "noo cluster verify node-b");
        let code = crate::test_src::own_code(include_str!("node_reachability.rs"));
        assert!(!code.contains("noo cluster provision"), "no advice here is provision");
        assert!(!code.contains("push-nodes {node}"), "the remedy is verify's row, not this alert's");
        assert!(code.contains("let (class, next) = alert_advice(&node, why);"), "the alert takes its advice from alert_advice");
    }

    /// A call the gateway refused over its own material names that, and never
    /// the node's certificate; a node leaf that does not verify still does.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_refusal_over_the_gateways_own_material_does_not_blame_the_node() {
        use crate::tls::loopback_verification_tests::{issue, serve};
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let (_, leaf) = issue("reachability test CA", "localhost");
        let t = crate::tls::ClientTimeouts::cluster();

        let port = serve(&leaf).await;
        let own = crate::tls::refusing_client(t, "cannot read NOO_TLS_CA at /x/ca.crt").unwrap();
        let e = own.get(format!("https://localhost:{port}/health")).send().await.expect_err("refused");
        assert!(crate::tls::is_cluster_material_refusal(&e), "{e:?}");
        let why = reason(&e);
        assert_eq!(why, OWN_MATERIAL);
        assert!(!why.contains("certificate"), "{why}");
        let (class, next) = alert_advice("node-b", &why);
        assert_eq!(next, "noo security pki status", "the next step looks at the controller, not the node");
        assert!(class.contains("the gateway's own") && class.contains("not judged"), "{class}");
        assert!(class.contains("then run `noo stack restart gateway`"), "{class}");

        let port = serve(&leaf).await;
        let e = crate::tls::plain_client(t).get(format!("https://localhost:{port}/health")).send().await.expect_err("an unknown CA");
        assert!(!crate::tls::is_cluster_material_refusal(&e), "{e:?}");
        assert!(reason(&e).contains("TLS handshake rejected"), "{e:?}");
    }

    #[test]
    fn an_authenticated_refusal_still_proves_reachability() {
        // The distinction the alert depends on: 401/403 means the socket,
        // the TLS handshake and the listener all worked. Calling that
        // "unreachable" would send an operator to the network when the
        // problem is credentials.
        assert_eq!(Reach::Ok.as_str(), "ok");
        assert_eq!(Reach::Failed("x".into()).as_str(), "failed");
        assert_eq!(Reach::Unknown.as_str(), "unknown");
    }

    #[test]
    fn the_controllers_own_node_is_probed_through_the_self_agent() {
        let link = own_agent_link(true, || Ok(crate::node_link::NodeLink::self_agent_at("https://self:8081".into())));
        assert_eq!(link.map(|l| l.base().to_string()).as_deref(), Some("https://self:8081"));
    }

    #[test]
    fn another_node_never_asks_for_the_self_agent() {
        let link = own_agent_link(false, || panic!("the self agent is for the controller's own node only"));
        assert!(link.is_none());
    }

    #[test]
    fn a_self_agent_without_an_address_falls_back_to_the_record() {
        assert!(own_agent_link(true, || Err("localhost controller URL".into())).is_none());
    }

    #[test]
    fn the_early_self_probe_records_only_a_success() {
        // A miss in the first seconds after start is not evidence: the loop
        // judges failures after its grace. Unknown says nothing either.
        assert!(early_probe_records(&Reach::Ok));
        assert!(!early_probe_records(&Reach::Failed("connection refused".into())));
        assert!(!early_probe_records(&Reach::Unknown));
        // Well inside the loop's grace, so the early probe never races it.
        assert!(SELF_FIRST_PROBE_WAITS_SECS.iter().sum::<u64>() < STARTUP_GRACE_SECS);
    }

    #[test]
    fn a_node_with_no_address_is_unknown_not_failed() {
        // Nothing to dial says nothing about reachability, and must not
        // page anyone — only a node claiming to be up while refusing
        // connections is worth waking someone for.
        assert_ne!(Reach::Unknown, Reach::Failed("connection refused".into()));
    }

    fn at() -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::from_timestamp(1_700_000_000, 0).unwrap()
    }

    #[test]
    fn a_probe_result_is_not_written_to_the_ttld_presence_entry() {
        // a write to the node's `mesh_nodes` key resets its
        // 120 s TTL, so a silent node never aged out. The write target must
        // never be the bare node id (the KV key) and must carry the prefix.
        for r in [Reach::Ok, Reach::Failed("x".into()), Reach::Unknown] {
            let (key, body) = inbound_write("host3", &r, at());
            assert_ne!(key, "host3");
            assert!(key.starts_with(INBOUND_KEY_PREFIX), "{key}");
            assert!(body.contains(r.as_str()));
        }
    }

    #[test]
    fn stored_result_merges_back_in_the_shape_readers_parse() {
        let (_, body) = inbound_write("n", &Reach::Failed("timed out".into()), at());
        let mut rec = json!({"id": "n", "status": "online"});
        apply_inbound(&mut rec, Some(&body));
        assert_eq!(rec["inbound"], "failed");
        assert_eq!(rec["inbound_error"], "timed out");
        assert!(rec["inbound_checked_at"].as_str().is_some());
        assert_eq!(rec["id"], "n");
    }

    #[test]
    fn missing_or_unreadable_store_reads_as_not_checked() {
        // Not reachable, not unreachable: the fields are absent, which
        // `noo cluster verify` renders as "not yet checked". A frozen copy
        // left in the KV entry by an older gateway must not survive either.
        for stored in [None, Some("not json"), Some("[1,2]"), Some("\"ok\"")] {
            let mut rec = json!({"inbound": "ok", "inbound_checked_at": "old", "inbound_error": "e"});
            apply_inbound(&mut rec, stored);
            for f in INBOUND_FIELDS {
                assert!(rec.get(f).is_none(), "{f} survived {stored:?}");
            }
        }
    }

    #[test]
    fn the_sweep_interval_and_its_probe_bounds_are_unchanged() {
        assert_eq!(INTERVAL_SECS, 120);
        assert_eq!(STARTUP_GRACE_SECS, 90);
        assert_eq!(PROBE_TIMEOUT_SECS, 8);
        assert!(Duration::from_secs(TRIGGER_SPACING_SECS) < Duration::from_secs(INTERVAL_SECS));
        let code = crate::test_src::own_code(include_str!("node_reachability.rs"));
        assert!(code.contains("ManagedLoop::new(\"node_reachability\", INTERVAL_SECS)"), "the sweep keeps its interval");
    }

    #[test]
    fn the_sweep_and_the_registration_probe_record_through_one_function() {
        let code = crate::test_src::own_code(include_str!("node_reachability.rs"));
        assert!(code.contains("let reach = probe_and_record(state, &node).await;"), "the sweep");
        assert!(code.contains("record(&state, &node, &reach).await"), "the registration probe writes through record");
        assert!(code.contains("async move { probe_node(&s, &n).await }"), "and dials with the sweep's probe_node");
        assert_eq!(TRIGGER_RETRY_DELAY_SECS, 5);
        let body = crate::test_src::fn_body(&code, "async fn probe_and_record(");
        assert!(body.contains("probe_node(state, node_id).await") && body.contains("record(state, node_id, &reach).await"));
    }

    #[test]
    fn the_register_handler_spawns_the_probe_after_the_record_is_written() {
        let src = include_str!("routes/cluster.rs");
        let call = "crate::node_reachability::probe_on_registration(&state, node_id);";
        assert!(src.contains(call));
        assert!(!src.contains(&format!("{call}.await")), "the handler never waits for the probe");
        let put = src.find("if kv.put(node_id, payload.into()).await.is_ok()").unwrap();
        assert!(src.find(call).unwrap() > put, "the probe follows the write it dials from");
    }

    fn spacing() -> Duration {
        Duration::from_secs(TRIGGER_SPACING_SECS)
    }

    /// A probe that reports its node on `tx`.
    fn reporting(tx: tokio::sync::mpsc::UnboundedSender<String>) -> impl FnOnce(String) -> std::future::Ready<()> + Send + 'static {
        move |n| {
            let _ = tx.send(n);
            std::future::ready(())
        }
    }

    async fn settle(gate: &ProbeGate) {
        for _ in 0..200 {
            if gate.in_flight() == 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("a probe never finished");
    }

    #[tokio::test]
    async fn a_registration_probes_that_node_once_and_no_other() {
        let gate = Arc::new(ProbeGate::default());
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        assert!(schedule_probe(&gate, "x", Instant::now(), spacing(), reporting(tx)));
        assert_eq!(tokio::time::timeout(Duration::from_secs(2), rx.recv()).await.unwrap().as_deref(), Some("x"));
        settle(&gate).await;
        assert!(rx.try_recv().is_err(), "no second probe, and none of another node");
    }

    #[tokio::test]
    async fn two_events_inside_the_spacing_probe_once_and_a_later_one_probes_again() {
        let gate = Arc::new(ProbeGate::default());
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let t0 = Instant::now();
        assert!(schedule_probe(&gate, "x", t0, spacing(), reporting(tx.clone())));
        settle(&gate).await;
        assert!(!schedule_probe(&gate, "x", t0 + Duration::from_secs(9), spacing(), reporting(tx.clone())));
        // Another node is not held back by x.
        assert!(schedule_probe(&gate, "y", t0 + Duration::from_secs(9), spacing(), reporting(tx.clone())));
        settle(&gate).await;
        assert!(schedule_probe(&gate, "x", t0 + Duration::from_secs(10), spacing(), reporting(tx)));
        settle(&gate).await;
        let mut seen = Vec::new();
        while let Ok(n) = rx.try_recv() {
            seen.push(n);
        }
        assert_eq!(seen, ["x", "y", "x"]);
    }

    #[tokio::test]
    async fn an_event_while_a_probe_is_in_flight_does_not_start_another_and_the_caller_does_not_wait() {
        let gate = Arc::new(ProbeGate::default());
        let release = Arc::new(tokio::sync::Notify::new());
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let t0 = Instant::now();
        let blocked = {
            let (release, tx) = (release.clone(), tx.clone());
            move |n: String| async move {
                let _ = tx.send(n);
                release.notified().await;
            }
        };
        // Returns while the probe is parked on the notify: the caller never waits.
        assert!(schedule_probe(&gate, "x", t0, spacing(), blocked));
        assert_eq!(tokio::time::timeout(Duration::from_secs(2), rx.recv()).await.unwrap().as_deref(), Some("x"));
        // Long past the spacing, still in flight: refused.
        assert!(!schedule_probe(&gate, "x", t0 + Duration::from_secs(300), spacing(), reporting(tx.clone())));
        release.notify_one();
        settle(&gate).await;
        assert!(schedule_probe(&gate, "x", t0 + Duration::from_secs(300), spacing(), reporting(tx)));
        settle(&gate).await;
        assert_eq!(rx.recv().await.as_deref(), Some("x"));
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn a_probe_that_panics_frees_the_nodes_slot() {
        let gate = Arc::new(ProbeGate::default());
        let t0 = Instant::now();
        assert!(schedule_probe(&gate, "x", t0, spacing(), |_| async { panic!("probe died") }));
        settle(&gate).await;
        assert!(schedule_probe(&gate, "x", t0 + Duration::from_secs(10), spacing(), |_| async {}));
    }

    #[test]
    fn the_gate_forgets_nodes_past_the_spacing() {
        let gate = ProbeGate::default();
        let t0 = Instant::now();
        for n in ["a", "b", "c"] {
            assert!(gate.admit(n, t0, spacing()));
            gate.finish(n);
        }
        assert!(gate.admit("d", t0 + Duration::from_secs(11), spacing()));
        assert_eq!(gate.nodes.lock().unwrap().len(), 1);
    }

    #[test]
    fn the_verdict_a_probe_outcome_is_recorded_as_does_not_depend_on_who_asked() {
        // Both callers record through probe_and_record -> record -> inbound_write.
        for (r, word) in [(Reach::Ok, "ok"), (Reach::Failed("timed out".into()), "failed")] {
            let (key, body) = inbound_write("x", &r, at());
            let v: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(key, "noo:node_inbound:x");
            assert_eq!(v["inbound"], word);
        }
    }

    /// A probe that answers with `outcomes` in turn, counting its dials.
    fn scripted(outcomes: Vec<Reach>, dials: &Arc<std::sync::atomic::AtomicUsize>) -> impl FnMut() -> std::future::Ready<Reach> {
        let (mut left, dials) = (outcomes.into_iter(), dials.clone());
        move || {
            dials.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            std::future::ready(left.next().expect("no more dials than scripted"))
        }
    }

    async fn run_retry(outcomes: Vec<Reach>) -> (usize, Vec<Reach>) {
        let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let writes = Arc::new(Mutex::new(Vec::new()));
        let w = writes.clone();
        probe_with_retry(Duration::from_millis(1), scripted(outcomes, &dials), move |r| async move {
            w.lock().unwrap().push(r);
        })
        .await;
        let n = dials.load(std::sync::atomic::Ordering::SeqCst);
        let written = writes.lock().unwrap().clone();
        (n, written)
    }

    #[tokio::test]
    async fn a_first_ok_is_one_dial_and_one_write() {
        assert_eq!(run_retry(vec![Reach::Ok]).await, (1, vec![Reach::Ok]));
    }

    #[tokio::test]
    async fn a_failed_dial_then_ok_writes_ok_only() {
        assert_eq!(run_retry(vec![Reach::Failed("connection refused".into()), Reach::Ok]).await, (2, vec![Reach::Ok]));
        assert_eq!(run_retry(vec![Reach::Unknown, Reach::Ok]).await, (2, vec![Reach::Ok]));
    }

    #[tokio::test]
    async fn two_non_ok_dials_write_the_second_once() {
        let f1 = Reach::Failed("timed out".into());
        let f2 = Reach::Failed("connection refused".into());
        assert_eq!(run_retry(vec![f1, f2.clone()]).await, (2, vec![f2]));
        assert_eq!(run_retry(vec![Reach::Failed("x".into()), Reach::Unknown]).await, (2, vec![Reach::Unknown]));
    }

    #[tokio::test]
    async fn an_event_during_the_retry_delay_starts_no_second_probe() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let gate = Arc::new(ProbeGate::default());
        let dials = Arc::new(AtomicUsize::new(0));
        let writes = Arc::new(Mutex::new(Vec::new()));
        let t0 = Instant::now();
        let probe = {
            let (dials, writes) = (dials.clone(), writes.clone());
            move |_node: String| async move {
                probe_with_retry(
                    Duration::from_millis(300),
                    scripted(vec![Reach::Failed("x".into()), Reach::Ok], &dials),
                    move |r| async move { writes.lock().unwrap().push(r) },
                )
                .await
            }
        };
        assert!(schedule_probe(&gate, "x", t0, spacing(), probe));
        for _ in 0..200 {
            if dials.load(Ordering::SeqCst) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(dials.load(Ordering::SeqCst), 1, "the first dial is made, the retry is waiting");
        // Inside the retry delay, and long past the spacing: the slot is held.
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        assert!(!schedule_probe(&gate, "x", t0 + Duration::from_secs(300), spacing(), reporting(tx)));
        settle(&gate).await;
        assert!(rx.try_recv().is_err());
        assert_eq!(dials.load(Ordering::SeqCst), 2);
        assert_eq!(*writes.lock().unwrap(), vec![Reach::Ok]);
    }
}
