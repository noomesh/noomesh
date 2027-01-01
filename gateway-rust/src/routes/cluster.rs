// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Cluster routes — node management, backends, GPU metrics.

use crate::audit::{AuditEvent, AuditKind};
use std::sync::Arc;
use axum::{
    Router,
    routing::{get, post, put, delete},
    extract::{State, Path, Query},
    Json,
};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::state::AppState;
use super::{AppJson, AppError, AppResult};
use super::admin::all_node_agents;


/// Is this capability map's node an ARM box? `None` = it doesn't say.
///
/// `capabilities.arch` is the node's own `runtime.GOARCH` and is checked
/// first; `capabilities.is_arm` is the older boolean. An unrecognised arch
/// string yields `None` rather than a guess — a wrong architecture makes
/// `upgrade-agents` install an unrunnable binary on the node.
fn arch_is_arm(caps: &Value) -> Option<bool> {
    if let Some(a) = caps.get("arch").and_then(|v| v.as_str()) {
        match a.trim().to_ascii_lowercase().as_str() {
            "arm64" | "aarch64" | "arm" | "armv6l" | "armv7l" | "armhf" | "armel" => return Some(true),
            "amd64" | "x86_64" | "x64" | "x86" | "i386" | "i686" => return Some(false),
            _ => {}
        }
    }
    caps.get("is_arm").and_then(|v| v.as_bool())
}

/// A node with no usable VRAM has no discrete GPU to advertise. Some
/// node-agents carry a stale `GPU_MODEL` env (e.g. copied from another
/// host during provisioning) and report it even with zero VRAM — which
/// is how a Raspberry Pi ended up showing a laptop's RTX 3080. Clamp
/// `gpu_model` to null whenever `vram_gb` resolves to 0 so a node never
/// displays a GPU it doesn't have (or another node's GPU). Mutates in
/// place; safe to call on any node JSON object.
fn clamp_gpu_model(data: &mut Value) {
    let vram = data.get("vram_gb").and_then(|v| v.as_f64()).unwrap_or(0.0);
    if vram <= 0.0
        && data.get("gpu_model").map(|v| !v.is_null()).unwrap_or(false) {
            data["gpu_model"] = Value::Null;
        }
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        // ── Native Rust ──
        .route("/api/cluster/status", get(cluster_status))
        .route("/api/cluster/nodes", get(cluster_nodes))
        .route("/api/cluster/nodes/register", post(node_register_body))
        .route("/api/cluster/nodes/{id}/heartbeat", post(node_heartbeat))
        // Node log ingest (fleet logging phase 2): a node pushes its own
        // log batch, the gateway stamps the verified `node` label and
        // relays it to Loki. Node credential only, self only — see
        // `logs_ingest.rs` for the wire contract. Its own body cap sits
        // ABOVE the module's decoded cap so the 413 comes from the module
        // with a reason, not from the extractor with none.
        .route(
            "/api/cluster/nodes/{node_id}/logs",
            post(super::logs_ingest::node_logs_ingest)
                .layer(axum::extract::DefaultBodyLimit::max(super::logs_ingest::MAX_BODY + 1024)),
        )
        // Node span ingest (i359 C2): a node sends the spans of the requests
        // it served; the gateway re-stamps the resource with the verified
        // node and relays them to Tempo. Node credential only, self only —
        // see `traces_ingest.rs`. Body cap above the module's, as for logs.
        .route(
            "/api/cluster/nodes/{node_id}/traces",
            post(super::traces_ingest::node_traces_ingest)
                .layer(axum::extract::DefaultBodyLimit::max(super::traces_ingest::MAX_BODY + 1024)),
        )
        .route("/api/cluster/nodes/{id}/register", post(node_register))
        .route("/api/cluster/nodes/{id}/forget", delete(node_forget))
        .route("/api/cluster/backends", get(cluster_backends))
        .route("/api/cluster/gpu-metrics", get(cluster_gpu_metrics))
        .route("/api/cluster/engines", get(super::engines::engines_get))

        // ── Native Rust (node-agent HTTP proxies) ──
        // ── Desired-state config (DESIRED_STATE_CONFIG.md) ──
        .route("/api/cluster/nodes/{node_id}/desired-config", get(desired_config_get))
        .route("/api/cluster/nodes/{node_id}/config", put(node_config_put))
        .route("/api/cluster/nodes/{node_id}/placements/{backend}", put(placement_put))
        .route("/api/cluster/nodes/{node_id}/placements/{backend}", delete(placement_delete))
        // i300 H3b-2: add-on node workloads, one node each (strict).
        .route(
            "/api/cluster/nodes/{node_id}/node-workloads/{addon}/{workload}",
            put(super::node_workload_placements::put_placement).delete(super::node_workload_placements::delete_placement),
        )
        .route("/api/cluster/nodes/{node_id}/node-workloads", get(super::node_workload_placements::list_placements))
        // i607b B3: `retry now` for a refused model-set fetch (operator only).
        .route("/api/cluster/nodes/{node_id}/model-set-retry", post(super::model_set_retry::retry_model_set))
        .route("/api/cluster/nodes/{node_id}/fit", post(placement_fit_post))
        // ── Model classes ──
        .route("/api/cluster/model-classes", get(model_classes_get))
        .route("/api/cluster/model-classes/{class}", put(model_class_put))
        .route("/api/cluster/model-classes/{class}", delete(model_class_delete))
        .route("/api/cluster/model-aliases/{alias}", put(model_alias_put))
        .route("/api/cluster/model-aliases/{alias}", delete(model_alias_delete))
        .route("/api/cluster/embedding-spaces", get(embedding_spaces_get))
        .route("/api/cluster/embedding-spaces/{space}", put(embedding_space_put))
        .route("/api/cluster/embedding-spaces/{space}", delete(embedding_space_delete))
        .route(
            "/api/cluster/embedding-spaces/{space}/migration",
            post(embedding_space_migration_start).delete(embedding_space_migration_cancel),
        )
        .route("/api/cluster/embedding-spaces/{space}/migration/complete", post(embedding_space_migration_complete))
        // Operator-only mute for a known-down node's alerts (maintenance.rs).
        .route(
            "/api/cluster/nodes/{node_id}/maintenance",
            put(crate::maintenance::maintenance_on).delete(crate::maintenance::maintenance_off),
        )
        .route("/api/cluster/maintenance", get(crate::maintenance::maintenance_list))
        .route("/api/cluster/nodes/{node_id}/restart-agent", post(restart_node_agent))
        // "control over bus" verify row: one health round trip over NATS.
        .route("/api/cluster/nodes/{node_id}/control-probe", get(control_probe))
        .route("/api/cluster/nodes/{node_id}/pull", post(pull_node_artifact))
        .route("/api/cluster/nodes/{node_id}/clean", post(clean_node))
        // Shared-GPU operator hold (node agent `internal/gpuyield`).
        .route("/api/cluster/nodes/{node_id}/gpu/hold", post(gpu_hold))
        .route("/api/cluster/nodes/{node_id}/gpu/release", post(gpu_release))
        .route("/api/cluster/nodes/{node_id}/gpu/cards/hold", post(gpu_cards_hold))
        .route("/api/cluster/nodes/{node_id}/gpu/cards/release", post(gpu_cards_release))
        // Measure the node's chat model (harness profile: first_byte_secs).
        .route("/api/cluster/nodes/{node_id}/bench", post(node_bench))
        // ── Native Rust [ported from workers/cluster.py 2026-07-18] ──
        .route("/api/cluster/mint-join-key", post(mint_join_key))
        .route("/api/cluster/delete-tailscale-device", post(delete_tailscale_device))
        .route("/api/cluster/replication-status", get(replication_status))
        .route("/api/cluster/suggest-placement", post(suggest_placement))
        .route("/api/cluster/discover", post(cluster_discover))
        .route("/api/cluster/propose", post(cluster_propose))
        // NOTE: underscore spelling is load-bearing — the catch-all maps
        // /api/cluster/enroll_now → worker.api.cluster.enroll_now, and the
        // MCP tool def uses the same path.
        .route("/api/cluster/proposals", post(proposals_list))
        .route("/api/cluster/proposals/decide", post(proposals_decide))
        .route("/api/cluster/proposals/{id}", get(proposal_status))
        .route("/api/cluster/backends/start", post(backends_start))
        .route("/api/cluster/backends/stop", post(backends_stop))
        .route("/api/cluster/backends/clear-cooldowns", post(backends_clear_cooldowns))
        // /api/cluster/backends/{type}/scale REMOVED — it never worked. The
        // Python handler called BackendManager.scale_backend, which does not
        // exist; the method is scale_replicas. Probed live:
        //   POST /api/cluster/backends/__nope__/scale
        //     -> 400 {"error":"'BackendManager' object has no attribute 'scale_backend'"}
        //
        // Scaling is unaffected and already works two other ways:
        //   - `noo cluster scale` (retired) composed it CLIENT-side from the native
        //     /backends/start and /backends/stop routes below
        //   - the autonomy engine's scale_backend action calls scale_replicas
        //     directly, with the correct name
        .route("/api/terminal/backends", get(terminal_backends))
        .route("/api/terminal/backends/stop", post(terminal_backends_stop))
        // ── Models: Native Rust (ported from NATS delegation 2026-03-31) ──
        .route("/api/models/pull", post(models_pull))
        .route("/api/models/cached", get(models_cached))
        .route("/api/models/cache", post(models_cache))
        .route("/api/ollama/models", get(ollama_models))
}

pub(super) async fn cluster_status(State(state): State<Arc<AppState>>) -> AppJson {
    // This endpoint used to count `gossip.alive_peers()` and nothing else: no
    // `offline` bucket existed, so a node going dark made `total_nodes` shrink
    // and the cluster looked smaller-but-healthy, while /api/nodes — reading
    // NATS KV plus the persistent cluster_nodes table — still reported it as a
    // 4th, offline bucket. Two endpoints, one fact, two answers.
    //
    // Both now derive from collect_cluster_nodes, so the totals agree by
    // construction.
    let (nodes, offline_merge_error) = collect_cluster_nodes(&state).await;
    let stats = node_stats(&nodes, offline_merge_error.as_deref());

    // Slim per-node projection kept for this endpoint's existing consumers.
    let peers = state.gossip.alive_peers();
    let summaries: Vec<Value> = nodes
        .iter()
        .map(|n| {
            let id = n.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let peer = peers.iter().find(|p| p.node_id == id);
            json!({
                "id": id,
                "hostname": n.get("hostname").cloned().unwrap_or(Value::Null),
                "status": n.get("status").cloned().unwrap_or(Value::Null),
                // `load` is a gossip-only measurement. For a node absent from
                // gossip it is unknown, not 0.0 — a fabricated 0.0 reads as
                // "completely idle, send it work".
                "load": peer.map(|p| json!(p.load)).unwrap_or(Value::Null),
                "tier": n.get("tier").cloned().unwrap_or(Value::Null),
                "vram_gb": n.get("vram_gb").cloned().unwrap_or(Value::Null),
                "backends": n.get("backends").cloned().unwrap_or(Value::Null),
                // Served-cert expiry (unix secs) from the agent heartbeat —
                // rotate-all's delivery verification reads this to prove the
                // node is PRESENTING the re-issued cert, not merely alive on
                // the old one. Null = agent build predates it.
                "cert_not_after": n.get("cert_not_after").cloned().unwrap_or(Value::Null),
                // What is ACTUALLY running (agent-reported every beat) —
                // the other half of the #50 answer: `backends` is what the
                // node CAN host, this is what it IS hosting right now.
                "running_backends": n.get("running_backends").cloned().unwrap_or(Value::Null),
                "self_node": n.get("self_node").cloned().unwrap_or(Value::Null),
                // How the controller can reach this agent (Null = a node
                // known only from the table, never beat since this field).
                "control_transports": n.get("control_transports").cloned().unwrap_or(Value::Null),
            })
        })
        .collect();

    Json(json!({
        "total_nodes": stats.get("total_nodes").cloned().unwrap_or(Value::Null),
        "online": stats.get("online").cloned().unwrap_or(Value::Null),
        "busy": stats.get("busy").cloned().unwrap_or(Value::Null),
        "unknown": stats.get("unknown").cloned().unwrap_or(Value::Null),
        "offline": stats.get("offline").cloned().unwrap_or(Value::Null),
        "nodes": summaries,
        "error": offline_merge_error,
        "engine": "rust",
    }))
}

/// Can the controller dial `ip` to reach ANOTHER host?
///
/// Loopback, unspecified, link-local, multicast and broadcast never name a
/// remote machine; a non-IP string cannot be dialled without a resolver the
/// controller does not have for node hostnames (`HOST3` resolves on host3,
/// not here). Pure, so every class is pinned without a heartbeat.
pub(crate) fn acceptable_node_ip(ip: &str) -> bool {
    let Ok(addr) = ip.trim().parse::<std::net::IpAddr>() else { return false };
    if addr.is_loopback() || addr.is_unspecified() || addr.is_multicast() {
        return false;
    }
    match addr {
        std::net::IpAddr::V4(v4) => !v4.is_link_local() && !v4.is_broadcast(),
        std::net::IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) != 0xfe80,
    }
}

/// What a node's reported address is checked against (i1174): the hosts
/// other nodes' agents are reached at, and the controller's own.
#[derive(Clone, Debug, Default)]
pub(crate) struct AddressClaims {
    /// `(node, host)` for every agent address the gateway's address book
    /// gives to ANOTHER node (`node_pin::hosts_claimed_by_others`).
    pub others: Vec<(String, String)>,
    /// The controller's own hosts: its self node's agent, its self-agent
    /// URL and its controller URL.
    pub controller: Vec<String>,
    /// The self node's id, when known.
    pub self_node: Option<String>,
}

impl AddressClaims {
    /// The claims as the gateway holds them now, for `node_id`. The self
    /// node is the one the address book knows; before the book knows one
    /// (a gateway that just started), a node whose report says `self_node`.
    pub(crate) fn current(node_id: &str, says_self: bool) -> Self {
        let mut controller = crate::node_pin::self_node_hosts();
        for url in [crate::routes::self_agent_base().unwrap_or_default(), super::bootstrap::controller_url()] {
            if let Some(host) = reqwest::Url::parse(url.trim()).ok().and_then(|u| u.host_str().map(str::to_string)) {
                controller.push(host.trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase());
            }
        }
        controller.sort();
        controller.dedup();
        let self_node = crate::node_pin::self_node().or_else(|| says_self.then(|| node_id.to_string()));
        Self { others: crate::node_pin::hosts_claimed_by_others(node_id), controller, self_node }
    }
}

fn same_addr(a: &str, b: &str) -> bool {
    let norm = |s: &str| s.trim().trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase();
    match (norm(a).parse::<std::net::IpAddr>(), norm(b).parse::<std::net::IpAddr>()) {
        (Ok(x), Ok(y)) => x == y,
        _ => norm(a) == norm(b),
    }
}

/// Why a heartbeat (or registration) may NOT store `offered` as `node_id`'s
/// address, or `None` when it may: a heartbeat cannot claim another node's
/// address, nor the controller's own (i1174).
///
/// - The controller's own addresses belong to the self node (and its sensor
///   companion) only.
/// - An address the gateway already gives to another node is refused,
///   UNLESS the node's own CA-signed leaf (`leaf_ips`, the client
///   certificate this very heartbeat presented) carries it: the cluster CA
///   vetted it for this node, which is how an address that legitimately
///   moved (DHCP) is taken over.
pub(crate) fn address_refusal(node_id: &str, offered: &str, claims: &AddressClaims, leaf_ips: &[String]) -> Option<String> {
    let is_self = claims.self_node.as_deref().is_some_and(|s| crate::node_pin::same_machine(s, node_id));
    if !is_self && claims.controller.iter().any(|c| same_addr(c, offered)) {
        return Some(format!("{offered} is the controller's own address"));
    }
    let vetted = leaf_ips.iter().any(|ip| same_addr(ip, offered));
    if let Some((other, _)) = claims.others.iter().find(|(_, host)| same_addr(host, offered)) {
        if !vetted {
            return Some(format!("{offered} is claimed by {other}"));
        }
    }
    None
}

/// A tailnet address (100.64.0.0/10, fd7a:115c:a1e0::/48): unique to one
/// machine on the tailnet, so two different ones are two machines.
pub(crate) fn is_tailnet_addr(ip: &str) -> bool {
    match ip.trim().trim_matches(|c| c == '[' || c == ']').parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64,
        Ok(std::net::IpAddr::V6(v6)) => v6.segments()[0] == 0xfd7a && v6.segments()[1] == 0x115c && v6.segments()[2] == 0xa1e0,
        Err(_) => false,
    }
}

/// The heartbeat's reported address against the connection's PEER address.
/// Only a tailnet peer is meaningful here: behind docker's userland proxy,
/// NAT or a bridge the peer is a gateway or router address and legitimately
/// differs from what the node reports. A node reaches the controller from
/// ONE tailnet address, so a tailnet peer and a DIFFERENT tailnet address
/// reported is refused; any other difference is not judged.
pub(crate) fn peer_refusal(offered: &str, peer: Option<&str>) -> Option<String> {
    let peer = peer?;
    (is_tailnet_addr(offered) && is_tailnet_addr(peer) && !same_addr(offered, peer))
        .then(|| format!("the heartbeat came from tailnet address {peer}, not {offered}"))
}

/// The record (`data`) after the node's reported address was refused for
/// `why`; the heartbeat and the registration both answer a refusal here.
/// A refused address is never stored: the record keeps the address of the
/// node's STORED record (`stored`, its last accepted one), unless that one is
/// itself refused now (another node's, or the controller's): then the record
/// drops it and its `agent_url`, and the node is reached over its bus or
/// tunnel until it reports one that is its own. With no stored record (a
/// first registration) the record has no address.
pub(crate) fn keep_stored_address(data: &mut Value, stored: Option<&Value>, node_id: &str, claims: &AddressClaims, leaf_ips: &[String], why: &str) {
    data["ip_address_refused"] = json!(why);
    let kept = stored
        .and_then(|s| s.get("ip_address"))
        .and_then(Value::as_str)
        .filter(|ip| !ip.is_empty() && address_refusal(node_id, ip, claims, leaf_ips).is_none())
        .map(str::to_string);
    match kept {
        Some(ip) => data["ip_address"] = json!(ip),
        None => {
            if let Some(m) = data.as_object_mut() {
                m.remove("ip_address");
                m.remove("agent_url");
            }
        }
    }
}

/// How often the same node's refused address is alerted.
const ADDRESS_REFUSED_ALERT_COOLDOWN_SECS: i64 = 3_600;

/// A node's `agent_url` must be https on an explicit port at its registered
/// address: the URL's host is an IP literal equal to `ip` (itself a dialable
/// node address), with no user info, query, fragment or path. The agent
/// builds exactly this (`https://<ip>:<AgentPort>`, node-agent-go heartbeat
/// `agentURL`), and the gateway dials it with the node's credentials, so any
/// other host is refused. The port is the agent's own (8081, or 8082 for a
/// second agent on the same host): any explicit port on the node's own
/// address is accepted.
pub(crate) fn acceptable_agent_url(url: &str, ip: &str) -> Result<(), &'static str> {
    if !acceptable_node_ip(ip) {
        return Err("the node has no registered dialable address to hold it to");
    }
    let Ok(u) = reqwest::Url::parse(url.trim()) else { return Err("it is not a URL") };
    if u.scheme() != "https" {
        return Err("it is not https");
    }
    if !u.username().is_empty() || u.password().is_some() || u.query().is_some() || u.fragment().is_some() || !matches!(u.path(), "" | "/") {
        return Err("it carries user info, a path, a query or a fragment");
    }
    if u.port().is_none() {
        return Err("it names no port");
    }
    let host = u.host_str().unwrap_or("").trim_start_matches('[').trim_end_matches(']');
    let Ok(host_ip) = host.parse::<std::net::IpAddr>() else { return Err("its host is not an IP address") };
    if ip.trim().parse::<std::net::IpAddr>().ok() != Some(host_ip) {
        return Err("its host is not the node's registered address");
    }
    Ok(())
}

/// Whether a stored `agent_url` may be dialled (`NodeLink::from_record`): it
/// is https, and when the record holds a registered address it passes
/// [`acceptable_agent_url`] against it. A heartbeat stores `agent_url` only
/// with a registered address it fits (`apply_agent_url`), so a URL with no
/// address on its record was not written by a heartbeat.
pub(crate) fn dialable_agent_url(url: &str, ip: &str) -> bool {
    if ip.trim().is_empty() {
        return reqwest::Url::parse(url.trim()).is_ok_and(|u| u.scheme() == "https");
    }
    acceptable_agent_url(url, ip).is_ok()
}

/// The `ip_address` a registration stores: the reported one when it is a
/// dialable node address ([`acceptable_node_ip`], the heartbeat's rule),
/// otherwise none (the node is reached over its bus or tunnel until a
/// heartbeat reports one that is).
pub(crate) fn registered_ip(body: &Value) -> Value {
    match body.get("ip_address").and_then(|v| v.as_str()) {
        Some(ip) if acceptable_node_ip(ip) => json!(ip),
        _ => Value::Null,
    }
}

/// A heartbeat's `agent_url` onto the node record (`data`, already carrying
/// this beat's `ip_address`): stored only when it passes
/// [`acceptable_agent_url`]; a refusal is recorded as `agent_url_refused`
/// (the reason) and cleared by the next URL that fits; a stored URL that no
/// longer fits the address is removed, so the record's readers dial
/// `https://<ip>:8081`.
pub(crate) fn apply_agent_url(data: &mut Value, offered: Option<&str>, node_id: &str) {
    let ip_now = data.get("ip_address").and_then(|v| v.as_str()).unwrap_or("").to_string();
    if let Some(offered) = offered {
        match acceptable_agent_url(offered, &ip_now) {
            Ok(()) => {
                data["agent_url"] = json!(offered);
                if let Some(m) = data.as_object_mut() {
                    m.remove("agent_url_refused");
                }
            }
            Err(why) => {
                tracing::warn!(node = %node_id, offered = %offered, reason = why, "heartbeat agent_url refused — the gateway dials the registered address instead");
                data["agent_url_refused"] = json!(why);
            }
        }
    }
    let stored = data.get("agent_url").and_then(|v| v.as_str()).unwrap_or("").to_string();
    if !stored.is_empty() && acceptable_agent_url(&stored, &ip_now).is_err() {
        if let Some(m) = data.as_object_mut() {
            m.remove("agent_url");
        }
    }
}

/// The target-node fields (i1174), written EVERY beat and false when
/// absent: a capability the gateway acts on (desired-config's
/// `require_target_node`), so an agent rolled back to a build that does not
/// report it must read as not checking, never inherit the record's `true`.
pub(crate) fn carry_target_node(data: &mut Value, body: &Value) {
    for key in [crate::node_pin::CHECKS_TARGET_FIELD, crate::node_pin::REQUIRES_TARGET_FIELD] {
        data[key] = json!(body.get(key).and_then(Value::as_bool) == Some(true));
    }
    // The agent's latest `wrong_node` refusal, while it reports one: gone
    // from the record the beat it stops.
    match body.get(crate::node_pin::WRONG_NODE_FIELD).filter(|v| v.is_object()) {
        Some(w) => data[crate::node_pin::WRONG_NODE_FIELD] = w.clone(),
        None => {
            if let Some(m) = data.as_object_mut() {
                m.remove(crate::node_pin::WRONG_NODE_FIELD);
            }
        }
    }
}

/// Carry a heartbeat field onto the node record when the agent reported it;
/// leave the record's copy alone when the beat omits it (an older agent) or
/// sends null. Never synthesised: absence on the record means "this agent
/// has not said", which `cluster verify` reads as exactly that.
pub(crate) fn carry_reported(data: &mut Value, body: &Value, key: &str) {
    if let Some(v) = body.get(key) {
        if !v.is_null() {
            data[key] = v.clone();
        }
    }
}

/// The routing fields a registration body does not carry but selection reads
/// (`classes::node_facts_from_kv`): `lanes` (i403; a node that reports them
/// is routed on them alone), `running_backends` (the fallback for an agent
/// that predates lanes) and `available_models` (a declared candidate whose
/// model the node holds but has not loaded is `available`). Registration
/// rebuilds the record from scratch, so without these every agent restart
/// left the node unroutable until its first beat: an instant 503 for every
/// chat to a class only it serves (~30 s on every roll and upgrade).
pub(crate) const REGISTER_KEEPS_FROM_STORED: &[&str] = &["lanes", "running_backends", "available_models"];

/// How old the stored record's last beat (or registration) may be for a
/// registration to keep its routing fields: an agent restart, not a node
/// that was away. The `mesh_nodes` bucket's own TTL (120 s) usually removed
/// an older record already; this does not depend on that TTL being set.
pub(crate) const STORED_CARRY_MAX_AGE_SECS: f64 = 4.0 * crate::coordinator::classes::HEARTBEAT_INTERVAL_SECS;

/// Carry one field from the node's STORED record onto a registration's
/// rebuilt one, when the registration body does not carry it (a body that
/// does is written as it is, and wins): what the node
/// offered a second ago, kept until its next beat replaces it (a beat sets
/// `lanes` and `running_backends` every time; a lane that turned out gone
/// fails over as any dead lane does). `stored` is `None` when there is no
/// record (first registration, or `noo cluster forget` purged it) or it is
/// too old ([`stored_for_carry`]): then nothing is carried.
pub(crate) fn carry_stored(data: &mut Value, stored: Option<&Value>, body: &Value, key: &str) {
    // What the registration itself says wins, and is written: a body that
    // carries the field (`lanes: []` included: "no lanes") is the newest fact.
    if let Some(v) = body.get(key).filter(|v| !v.is_null()) {
        data[key] = v.clone();
        return;
    }
    if let Some(v) = stored.and_then(|s| s.get(key)).filter(|v| !v.is_null()) {
        data[key] = v.clone();
    }
}

/// The stored record a registration may carry from: present, for the same
/// node id, and beaten (or registered) within [`STORED_CARRY_MAX_AGE_SECS`].
pub(crate) fn stored_for_carry<'a>(stored: Option<&'a Value>, node_id: &str, now: f64) -> Option<&'a Value> {
    let s = stored?;
    if s.get("id").and_then(Value::as_str).is_some_and(|id| id != node_id) {
        return None;
    }
    let last = s.get("last_heartbeat").or_else(|| s.get("ts")).and_then(Value::as_f64)?;
    (now - last <= STORED_CARRY_MAX_AGE_SECS).then_some(s)
}

/// The agent's `lanes` (proposal i403), stored on every beat so the class
/// table reads them (`node_facts_from_kv`). An agent that reports lanes
/// sends the key on EVERY beat (`[]` included: "no lanes"; the agent's
/// `secLanes` section is unconditional), so a beat without it is an agent
/// too old to report, or a downgrade. The stored key is then removed and
/// routing falls back to `running_backends`, never routing on lanes the node
/// no longer reports. Not `carry_reported`, which keeps the last value.
/// A key that is not a list is treated as absent.
/// The agent's `load` (0.0-1.0), stored as `current_load` on every beat.
/// An agent that cannot read its load omits the key (macOS reported 0,
/// a lie; personifai-df's i495 agent work): absent or not a number is
/// UNKNOWN, so the key is removed. `unwrap_or(0.0)` made such a node look
/// the least loaded in placement and routing, which drew work to it. Not
/// `carry_reported`, which would keep the last value.
pub(crate) fn carry_load(data: &mut Value, body: &Value) {
    match body.get("load").and_then(Value::as_f64) {
        Some(l) => data["current_load"] = json!(l),
        None => {
            if let Some(o) = data.as_object_mut() {
                o.remove("current_load");
            }
        }
    }
}

/// One reported card, or None when its shape is wrong: `index` a small
/// non-negative integer, `uuid` `GPU-` plus 8 to 64 hex digits or dashes,
/// `name` a string of at most 128 characters, `vram_gb` a finite
/// non-negative number. Only these four keys are kept.
fn valid_gpu_card(c: &Value) -> Option<Value> {
    let index = c.get("index")?.as_u64().filter(|i| *i <= 255)?;
    let uuid = c.get("uuid")?.as_str()?;
    let tail = uuid.strip_prefix("GPU-")?;
    if !(8..=64).contains(&tail.len()) || !tail.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
        return None;
    }
    let name = c.get("name")?.as_str().filter(|n| n.chars().count() <= 128)?;
    let vram = c.get("vram_gb")?.as_f64().filter(|v| v.is_finite() && *v >= 0.0)?;
    Some(json!({"index": index, "uuid": uuid, "name": name, "vram_gb": vram}))
}

/// The node's cards (`gpus`): the beat's list when every entry has the right
/// shape (at most 16 entries), else none. A beat without `gpus`, with `null`,
/// or with a malformed list clears the record's copy: the list is only ever
/// what the latest beat reported, never a stale or half-valid one.
pub(crate) fn carry_gpus(data: &mut Value, body: &Value) {
    let cards: Option<Vec<Value>> = body
        .get("gpus")
        .and_then(Value::as_array)
        .filter(|a| a.len() <= 16)
        .and_then(|a| a.iter().map(valid_gpu_card).collect());
    match cards.filter(|c| !c.is_empty()) {
        Some(c) => data["gpus"] = Value::Array(c),
        None => {
            if let Some(o) = data.as_object_mut() {
                o.remove("gpus");
            }
        }
    }
}

/// A registration rebuilds the record without `gpus`; carry the cards the
/// stored record (the same node, beaten or registered a moment ago) held until
/// the first heartbeat replaces or clears them. A registration body that lists
/// cards is validated as a heartbeat's is and wins. Heartbeats keep
/// [`carry_gpus`]'s semantics.
pub(crate) fn carry_gpus_on_register(data: &mut Value, stored: Option<&Value>, body: &Value) {
    carry_gpus(data, body);
    if data.get("gpus").is_some() {
        return;
    }
    if let Some(cards) = stored.and_then(|s| s.get("gpus")).filter(|v| v.as_array().is_some_and(|a| !a.is_empty())) {
        data["gpus"] = cards.clone();
    }
}

pub(crate) fn carry_lanes(data: &mut Value, body: &Value) {
    match body.get("lanes").filter(|v| v.is_array()) {
        Some(v) => data["lanes"] = v.clone(),
        None => {
            if let Some(o) = data.as_object_mut() {
                o.remove("lanes");
            }
        }
    }
}

/// One i300 (A4) heartbeat key the gateway stores, and the only shape it
/// accepts. The agent OMITS a key it does not know (an error must not become
/// a fact, i495), so absent or of the wrong shape is UNKNOWN: the key is
/// removed from the record, never kept from an earlier beat and never
/// defaulted. Shapes: docs/reference/node-workloads.md "Heartbeat keys".
#[derive(Clone, Copy)]
enum BeatShape {
    Str,
    Bool,
    Num,
    /// A whole number, zero or more (a byte count). A negative, a fraction
    /// or a string is unknown.
    NonNegInt,
    OneOf(&'static [&'static str]),
    /// A list of objects, at most this many.
    Objects(usize),
    /// One small object: its `state` is one of these, and every value is a
    /// string of at most 256 bytes (at most 8 keys).
    StateObject(&'static [&'static str]),
    /// An object of at most this many keys, each a non-empty string of at
    /// most 512 bytes mapped to a bool.
    BoolMap(usize),
    /// An object of at least one and at most this many keys, each mapped to a
    /// whole number, zero or more.
    WholeNumbers(usize),
}

/// The A4 keys. Placement (i300 H3) reads only what this stores: a key left
/// off this list is dropped on the floor by the handler, as `lanes` were
/// before #717.
const I300_BEAT_KEYS: &[(&str, BeatShape)] = &[
    ("gpu_compute_cap", BeatShape::Str),
    // The agent's runtime.GOOS. Node workloads need Linux (the door is on a
    // Docker bridge address, which Docker Desktop cannot route to): i300 A9.
    ("os", BeatShape::Str),
    ("nvidia_runtime", BeatShape::Bool),
    ("nvidia_driver_caps_ok", BeatShape::Bool),
    ("controller_host", BeatShape::Bool),
    ("data_root_free_gb", BeatShape::Num),
    // i607b: free bytes of the filesystem the agent's model-set disk check
    // reads (<models dir>/sets). Placement prefers it to data_root_free_gb.
    // An old gateway drops it, and the preflight then falls back.
    ("model_sets_free_bytes", BeatShape::NonNegInt),
    // i1036: the least free bytes over Docker's data root, containerd's root
    // and the agent's staging dir. The GPU llama.cpp place check reads it; an
    // agent that does not send it is unknown there (a warning, no refusal).
    ("image_store_free_bytes", BeatShape::NonNegInt),
    // i1036: {ref: held} for the release's own backend images (the agent's
    // `docker image inspect` of each; a ref it could not judge is absent).
    // The GPU llama.cpp place check refuses only a node that does NOT hold
    // the CUDA image.
    ("held_images", BeatShape::BoolMap(16)),
    ("addon_workloads_policy", BeatShape::OneOf(&["none", "approve", "auto"])),
    ("addon_workloads_approvals", BeatShape::Objects(256)),
    ("model_sets", BeatShape::Objects(256)),
    ("node_workloads", BeatShape::Objects(64)),
    // Proposal 61 §7b: each placed Ollama model checked against the
    // controller's store (`{model, state, anchor, model_layer, reason,
    // remedy?, checked_at}`), read by the `ollama models` verify row.
    ("ollama_verify", BeatShape::Objects(64)),
    // Each GGUF backend started on a local file without the controller's
    // manifest (`{backend, model, reason, since}`; node-agent-go
    // docker/gguf_unvouched.go), read by the `gguf verification` verify row.
    ("gguf_unverified", BeatShape::Objects(16)),
    // Per llamacpp started on the GPU, what llama-server's own startup lines
    // said (`{backend, model, target, state, offloaded?, total?,
    // cuda_devices?, device?, compute_cap?, failure?, cause?, checked_at}`;
    // node-agent-go docker/llamacpp_offload.go), read by the `llamacpp
    // offload` verify row: 0 offloaded on a GPU start is a WARN.
    ("llamacpp_offload", BeatShape::Objects(8)),
    // i1058: the node's Docker Engine, `{state: ok, version, kind}` (kind
    // dockerd | docker-desktop | podman), `{state: none}` (Docker not
    // installed), `{state: down, installed_by}` (installed, its daemon's
    // socket gone) or `{state: unreadable, error}`; read by the `docker
    // engine` verify row. Absent is an agent that predates it.
    ("docker_engine", BeatShape::StateObject(&["ok", "none", "down", "unreadable"])),
    // A backend container the agent owns that no placement wants and no
    // unplace names: `{backend, container, since}`. Reported, never removed
    // (absence never reaps); read by the `unplaced backends` verify row.
    ("orphan_backends", BeatShape::Objects(16)),
    // What the agent removed on an explicit unplace in the last 24 h:
    // `{backend, at, unplaced_at}`. Read by the same row; each entry also
    // acknowledges (deletes) the tombstone it acted on (`ack_reaped`).
    ("reaped_backends", BeatShape::Objects(64)),
    // A backend container the agent made that an adopted lane replaced, or
    // whose backend it no longer runs: `{backend, container, container_id?,
    // sidecars?, created, seen_since, reason, removes_at?, grace_secs?}`
    // (node-agent-go reconcile/agent_leftovers.go). Read by the `leftover
    // backends` row. Entries are carried as sent, whatever keys they hold.
    ("leftover_backends", BeatShape::Objects(16)),
    // What the agent's leftover sweep or `noo cluster stop-backend` removed
    // in the last 24 h: `{backend, containers, reason, at, by}`.
    ("removed_leftovers", BeatShape::Objects(64)),
    // The timing settings in force on the node, in seconds, under the names
    // desired-config delivers them by (node_timing.rs). `noo cluster show`
    // reads it beside what is delivered.
    ("node_timing", BeatShape::WholeNumbers(16)),
];

/// Advertised in desired-config's `gateway_features`: this controller reads
/// the leftover report, so an agent's sweep may remove the containers it made
/// that an adopted lane replaced (an agent removes nothing without it).
pub(crate) const REMOVE_AGENT_LEFTOVERS_FEATURE: &str = "remove_agent_leftovers";

fn beat_shape_ok(v: &Value, shape: BeatShape) -> bool {
    match shape {
        BeatShape::Str => v.as_str().is_some_and(|s| !s.is_empty() && s.len() <= 64),
        BeatShape::Bool => v.is_boolean(),
        BeatShape::Num => v.as_f64().is_some_and(f64::is_finite),
        BeatShape::NonNegInt => v.as_u64().is_some_and(|n| n <= i64::MAX as u64),
        BeatShape::OneOf(allowed) => v.as_str().is_some_and(|s| allowed.contains(&s)),
        BeatShape::Objects(max) => v
            .as_array()
            .is_some_and(|a| a.len() <= max && a.iter().all(Value::is_object)),
        BeatShape::StateObject(states) => v.as_object().is_some_and(|o| {
            o.len() <= 8
                && o.get("state").and_then(Value::as_str).is_some_and(|s| states.contains(&s))
                && o.values().all(|x| x.as_str().is_some_and(|s| s.len() <= 256))
        }),
        BeatShape::BoolMap(max) => v
            .as_object()
            .is_some_and(|o| o.len() <= max && o.iter().all(|(k, b)| !k.is_empty() && k.len() <= 512 && b.is_boolean())),
        BeatShape::WholeNumbers(max) => v
            .as_object()
            .is_some_and(|o| !o.is_empty() && o.len() <= max && o.iter().all(|(k, n)| k.len() <= 64 && n.is_u64())),
    }
}

/// Store the i300 node facts from this beat; each one absent or misshapen is
/// removed (unknown), on every beat.
pub(crate) fn carry_i300(data: &mut Value, body: &Value) {
    for (key, shape) in I300_BEAT_KEYS {
        match body.get(*key).filter(|v| beat_shape_ok(v, *shape)) {
            Some(v) => data[*key] = v.clone(),
            None => {
                if let Some(o) = data.as_object_mut() {
                    o.remove(*key);
                }
            }
        }
    }
}

/// A beat's `reaped_backends` acknowledges the unplace tombstones the agent
/// acted on: each of THIS node's tombstones (the route is the node's own)
/// whose backend and exact `unplaced_at` an entry names is deleted. Delete
/// only: a node's report can remove a tombstone, never write one. Nothing is
/// read when the beat reaped nothing; a failure is logged and the tombstone
/// ages out at its 24 h.
async fn ack_reaped(state: &AppState, node_id: &str, body: &Value) {
    let Some(reaped) = body.get("reaped_backends").filter(|v| v.as_array().is_some_and(|a| !a.is_empty())) else {
        return;
    };
    let acked = match crate::repo::backend_unplaced::for_node(&state.db, node_id).await {
        Ok(t) => crate::repo::backend_unplaced::acked(&t, reaped),
        Err(e) => {
            tracing::warn!(node = %node_id, error = %e, "unplace_records_unreadable");
            return;
        }
    };
    if acked.is_empty() {
        return;
    }
    match crate::repo::backend_unplaced::delete_keys(&state.db, &acked).await {
        Ok(n) => tracing::info!(node = %node_id, removed = n, "unplace_records_acknowledged"),
        Err(e) => tracing::warn!(node = %node_id, error = %e, "unplace_records_ack_failed"),
    }
}

/// Heartbeat body encodings this controller decodes, advertised in every
/// heartbeat reply as `accept_encoding` (i675 F11). An agent compresses only
/// after it has read this; until then it sends plain JSON.
pub(crate) const HEARTBEAT_ACCEPT_ENCODING: &[&str] = &["gzip"];

/// The one size rule for a heartbeat: its JSON may be at most this many
/// bytes, sent plain or decoded from gzip. A measured beat is 5.7 KB (CPU
/// node) to 9.7 KB (GPU node), and the largest plausible beat (8 backends,
/// 40 models, every optional section; node-agent-go payload_size_test.go)
/// 36.2 KiB, so 256 KiB leaves a margin of 7.1x. The gzip decoder reads
/// at most one byte past it, so a bomb is turned away without expanding
/// further.
pub(crate) const MAX_HEARTBEAT_BODY: usize = 256 * 1024;

/// Why a heartbeat body was not read. Each maps to one status, which the
/// agent reads as "this encoding was not accepted" and re-sends plain.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum BeatBodyRefusal {
    /// 413: the JSON (plain, or decoded from gzip) is over [`MAX_HEARTBEAT_BODY`].
    TooLarge(String),
    /// 400: gzip that does not decode, or a body that is not JSON.
    Malformed(String),
    /// 415: no JSON Content-Type, or a Content-Encoding other than identity
    /// or gzip.
    Unsupported(String),
}

impl BeatBodyRefusal {
    pub(crate) fn status(&self) -> axum::http::StatusCode {
        match self {
            Self::TooLarge(_) => axum::http::StatusCode::PAYLOAD_TOO_LARGE,
            Self::Malformed(_) => axum::http::StatusCode::BAD_REQUEST,
            Self::Unsupported(_) => axum::http::StatusCode::UNSUPPORTED_MEDIA_TYPE,
        }
    }

    pub(crate) fn message(&self) -> &str {
        match self {
            Self::TooLarge(m) | Self::Malformed(m) | Self::Unsupported(m) => m,
        }
    }

    fn into_reply(self) -> (axum::http::StatusCode, Json<Value>) {
        (self.status(), Json(json!({"error": self.message(), "accept_encoding": HEARTBEAT_ACCEPT_ENCODING})))
    }
}

/// The 413 a heartbeat over [`MAX_HEARTBEAT_BODY`] gets, plain or gzip alike.
fn beat_too_large() -> BeatBodyRefusal {
    BeatBodyRefusal::TooLarge(format!(
        "heartbeat JSON is over the {MAX_HEARTBEAT_BODY}-byte cap (a measured beat is under 10 KB); refused, not truncated"
    ))
}

/// The Content-Type rule axum's `Json` extractor applied to this route
/// before it read raw bytes: `application/json`, or any `application/*+json`,
/// parameters (`; charset=utf-8`) allowed, case-insensitive. Absent or
/// anything else is a 415.
pub(crate) fn is_json_content_type(content_type: Option<&str>) -> bool {
    let Some(ct) = content_type else { return false };
    let essence = ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    let Some((ty, sub)) = essence.split_once('/') else { return false };
    if ty != "application" || sub.is_empty() || sub.contains(char::is_whitespace) {
        return false;
    }
    sub == "json" || sub.ends_with("+json")
}

/// Everything `r` yields, up to `cap` bytes. One byte more is the 413, so
/// this never reads more than `cap + 1` bytes whatever `r` would produce.
pub(crate) fn read_capped<R: std::io::Read>(r: R, cap: usize) -> Result<Vec<u8>, BeatBodyRefusal> {
    use std::io::Read;
    let mut out = Vec::new();
    r.take(cap as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|e| BeatBodyRefusal::Malformed(format!("Content-Encoding: gzip heartbeat did not decode: {e}")))?;
    if out.len() > cap {
        return Err(beat_too_large());
    }
    Ok(out)
}

/// The heartbeat as JSON from the bytes the auth layer verified. A JSON
/// Content-Type is required whatever the encoding; then identity, or gzip
/// decoded through [`read_capped`]; either way the JSON is at most
/// [`MAX_HEARTBEAT_BODY`] bytes. Called by `node_heartbeat` only, which the
/// router reaches only through `require_any_auth`.
pub(crate) fn heartbeat_body(
    raw: &[u8],
    content_type: Option<&str>,
    content_encoding: Option<&str>,
) -> Result<Value, BeatBodyRefusal> {
    if !is_json_content_type(content_type) {
        return Err(BeatBodyRefusal::Unsupported(
            "a heartbeat must be sent with Content-Type: application/json".into(),
        ));
    }
    let enc = content_encoding.map(|s| s.trim().to_ascii_lowercase()).unwrap_or_default();
    let decoded: Vec<u8>;
    let json_bytes: &[u8] = match enc.as_str() {
        "" | "identity" => {
            if raw.len() > MAX_HEARTBEAT_BODY {
                return Err(beat_too_large());
            }
            raw
        }
        "gzip" | "x-gzip" => {
            decoded = read_capped(flate2::read::GzDecoder::new(raw), MAX_HEARTBEAT_BODY)?;
            &decoded
        }
        other => {
            return Err(BeatBodyRefusal::Unsupported(format!(
                "unsupported Content-Encoding {other:?} on a heartbeat; send identity or gzip"
            )))
        }
    };
    serde_json::from_slice(json_bytes).map_err(|e| BeatBodyRefusal::Malformed(format!("heartbeat body is not JSON: {e}")))
}

async fn node_heartbeat(
    State(state): State<Arc<AppState>>,
    Path(node_id): Path<String>,
    verified: Option<axum::Extension<Option<crate::node_identity::VerifiedPeer>>>,
    connect: Option<axum::Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>>,
    headers: axum::http::HeaderMap,
    raw: axum::body::Bytes,
) -> Result<AppJson, (axum::http::StatusCode, Json<Value>)> {
    // The beat as JSON (i675 F11: plain, or gzip once this reply advertised
    // it). `raw` is the body `require_any_auth` verified the v2 token over,
    // byte for byte, compressed when the agent compressed: nothing is decoded
    // for a caller that is not a node. Every key below is read from this one
    // `body`, so a gzip beat and a plain beat take the same path from here.
    let content_type = headers.get(axum::http::header::CONTENT_TYPE).and_then(|v| v.to_str().ok());
    let encoding = headers.get(axum::http::header::CONTENT_ENCODING).and_then(|v| v.to_str().ok());
    let body = match heartbeat_body(&raw, content_type, encoding) {
        Ok(b) => b,
        Err(r) => {
            tracing::warn!(node = %node_id, status = %r.status(), "heartbeat refused: {}", r.message());
            return Err(r.into_reply());
        }
    };
    // Merge heartbeat data with existing KV entry (preserves registration data
    // like gpu_model, cpu_cores, ram_gb while updating live metrics)
    let mut data = if let Ok(kv) = state.js.get_key_value("mesh_nodes").await {
        kv.get(&node_id).await.ok().flatten()
            .and_then(|v| serde_json::from_slice::<Value>(&v).ok())
            .unwrap_or(json!({}))
    } else {
        json!({})
    };

    // Update live + static fields from heartbeat
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64();

    // Always update
    data["id"] = json!(node_id);
    data["hostname"] = json!(node_id);  // Use node_id, not container hostname
    data["status"] = json!("online");
    carry_load(&mut data, &body);
    data["running_backends"] = body.get("running_backends").cloned().unwrap_or(json!({}));
    carry_lanes(&mut data, &body);
    carry_i300(&mut data, &body);
    ack_reaped(&state, &node_id, &body).await;
    // The node on the controller's own device says so (NOO_SELF_NODE);
    // fleet views and node verbs branch on it.
    if let Some(v) = body.get("self_node") { if !v.is_null() { data["self_node"] = v.clone(); } }
    data["cpu_load"] = body.get("cpu_load").cloned().unwrap_or(json!(null));
    data["mem_used_gb"] = body.get("mem_used_gb").cloned().unwrap_or(json!(null));
    data["vram_used_gb"] = body.get("vram_used_gb").cloned().unwrap_or(json!(null));
    data["ts"] = json!(now);
    data["last_heartbeat"] = json!(now);

    // Static fields — set from heartbeat if present (survives KV TTL expiry)
    // A node's self-reported address becomes `https://{ip}:8081` for every
    // inference the gateway routes to it (`resolve_backend_url`). One it
    // cannot dial is worse than none: `data` is seeded from the existing KV
    // entry, so REJECTING keeps the last good address, while accepting
    // `127.0.1.1` — what host3's hostname resolves to, and what its agent
    // registered on 2026-09-22 whenever source-IP detection failed — had the
    // gateway dial itself and answer ~200 chat completions a minute with 502.
    // i1174: a heartbeat cannot claim another node's address or the
    // controller's own (`address_refusal`), and a tailnet peer must be the
    // address reported (`peer_refusal`). A refusal keeps the last good
    // address, is recorded as `ip_address_refused` and alerted.
    let leaf_ips: Vec<String> = verified
        .as_ref()
        .and_then(|axum::Extension(p)| p.as_ref())
        .filter(|p| p.node.eq_ignore_ascii_case(&node_id))
        .map(|p| p.ips.clone())
        .unwrap_or_default();
    let peer_ip = connect.as_ref().map(|axum::Extension(axum::extract::ConnectInfo(a))| a.ip().to_string());
    let claims = AddressClaims::current(&node_id, body.get("self_node").and_then(Value::as_bool) == Some(true));
    if let Some(v) = body.get("ip_address") {
        match v.as_str() {
            Some(ip) if acceptable_node_ip(ip) => {
                let refused = address_refusal(&node_id, ip, &claims, &leaf_ips)
                    .or_else(|| peer_refusal(ip, peer_ip.as_deref()));
                match refused {
                    None => {
                        data["ip_address"] = v.clone();
                        if let Some(m) = data.as_object_mut() {
                            m.remove("ip_address_refused");
                        }
                    }
                    Some(why) => {
                        tracing::warn!(node = %node_id, offered = %ip, reason = %why, "ip_address_refused");
                        // `data` is still the stored record here: the
                        // offered address was not written.
                        let stored = data.clone();
                        keep_stored_address(&mut data, Some(&stored), &node_id, &claims, &leaf_ips, &why);
                        crate::operator_alert::send_operator_alert_with(
                            &state,
                            crate::operator_alert::OperatorAlert::new(
                                "node.ip_address_refused",
                                &node_id,
                                format!(
                                    "Node `{node_id}` reported an address the controller did not accept \
                                     ({why}). Its calls keep going to its last accepted address."
                                ),
                            )
                            .detail(why.clone())
                            .investigate(format!("noo cluster verify {node_id}")),
                            ADDRESS_REFUSED_ALERT_COOLDOWN_SECS,
                        )
                        .await;
                    }
                }
            }
            Some(ip) if !ip.trim().is_empty() => tracing::warn!(
                node = %node_id, offered = %ip,
                "heartbeat named an address the controller cannot dial a node at — keeping the registered one"
            ),
            _ => {}
        }
    }
    if let Some(v) = body.get("gpu_model") { if !v.is_null() { data["gpu_model"] = v.clone(); } }
    if let Some(v) = body.get("cpu_cores") { if !v.is_null() { data["cpu_cores"] = v.clone(); } }
    if let Some(v) = body.get("ram_gb") { if !v.is_null() { data["ram_gb"] = v.clone(); } }
    if let Some(v) = body.get("vram_gb") { if !v.is_null() { data["vram_gb"] = v.clone(); } }
    // vram_gb is ONE card; every card (gpu_vram_gb) and their sum
    // (vram_total_gb) budget a placement that splits across GPUs
    // (placement_fit::gpu_pool_spanning). Omitted = keep the stored value.
    if let Some(v) = body.get("vram_total_gb") { if !v.is_null() { data["vram_total_gb"] = v.clone(); } }
    if let Some(v) = body.get("gpu_vram_gb") { if !v.is_null() { data["gpu_vram_gb"] = v.clone(); } }
    // Each card's identity (index, uuid, name, vram_gb): exactly the latest
    // beat's valid list, cleared by a beat without one.
    carry_gpus(&mut data, &body);
    // Node-broadcast network identity: geographic/site label and the interface
    // the node published its control API on (surfaced for the eval report +
    // dashboard; see NODE_LOCATION and the H-N5 bind_addr broadcast).
    if let Some(v) = body.get("location") { if !v.is_null() { data["location"] = v.clone(); } }
    if let Some(v) = body.get("bind_addr") { if !v.is_null() { data["bind_addr"] = v.clone(); } }
    // Model inventory this node has cached (Ollama tags + local GGUFs) so
    // placement can match by availability, not just capability.
    if let Some(v) = body.get("available_models") { if !v.is_null() { data["available_models"] = v.clone(); } }
    // Desired-state instructions the NODE declined (node-agent
    // internal/refusals). `noo_backend_placements` records intent and
    // nothing else, so before this a node that refused a placement — a
    // mount outside its declared roots, an MCP command it does not
    // allow-list, a placement env key that is not tuning — looked from here
    // exactly like a node that had never been asked. Carried onto the node
    // record so every reader sees it, and alerted once a day so an operator
    // is not the last to know.
    //
    // ABSENT is not EMPTY: an agent too old to send the field says nothing,
    // which must not clear a standing refusal. An agent that sends an empty
    // list IS saying "nothing refused", and that does clear it.
    // What this node's HOST services are actually doing (the
    // harness), as opposed to what was placed. Intent has always been
    // readable here; reality never was, so `desired: running` with no
    // refusal was indistinguishable from running — and a unit stopped by
    // hand, or never installed, refuses nothing. Omitted by an agent that
    // does not report it; never synthesised here.
    if let Some(v) = body.get("host_services") { if !v.is_null() { data["host_services"] = v.clone(); } }
    // What an adopted backend has LOADED right now, distinct from the model
    // it is placed to serve (`running_backends`). Replaced each beat, and
    // cleared when the beat omits it: "nothing loaded" is a fact too.
    match body.get("loaded_models") {
        Some(v) if !v.is_null() => { data["loaded_models"] = v.clone(); }
        _ => { data.as_object_mut().map(|o| o.remove("loaded_models")); }
    }
    // The node's confined-root daemon: alive, its version, and the op
    // names it advertises. The agent delegates every privileged op to it,
    // so a dead one makes the agent look merely idle. `ops` is what lets a
    // caller tell "this daemon is too old for that op" from "that op
    // failed".
    if let Some(v) = body.get("hostd") { if !v.is_null() { data["hostd"] = v.clone(); } }
    // The log shipper's own account (fleet logging phase 3): `{enabled,
    // queued, shipped_total, dropped_total, last_accepted_unix, last_error,
    // route_ready, spill_pending, journal}`. `noo cluster verify <node>`
    // judges its `log shipper` row on this. Phase 6 found it was never
    // carried onto the record: this handler names each field it keeps, so
    // a new heartbeat field is dropped by default, and the row would have
    // read every node as "agent predates the shipper".
    carry_reported(&mut data, &body, "log_ship");
    // The agent's previous stop drain (node-agent-go stopdrain), sent in
    // one beat after a restart and kept on the record until the next stop:
    // the roll's node report reads it (what finished, what was cut, whether
    // the 30 s bound was hit).
    carry_reported(&mut data, &body, "last_stop");
    // The node's measured model speed (`POST /bench` on the agent,
    // `noo cluster profile <node> --bench`): `{model, backend, load_secs,
    // prefill_tps, decode_tps, prompt_tokens, at}`. Absent until a bench has
    // run; the agent reports its last one on every beat after. desired-config
    // resolves `harness_profile.first_byte_secs` from it.
    carry_reported(&mut data, &body, "model_bench");
    // The agent's posture: whether its control API requires a client
    // certificate. A running agent on the mTLS-only build always says true;
    // an older build can say false, and `noo cluster verify` fails it.
    carry_reported(&mut data, &body, "peer_identity_enforced");
    // The backend door leaves the node HOLDS: per door
    // service under $NOO_PKI_DIR/services/, `{dns, not_after}`. `noo cluster
    // verify`'s `backend doors` row reads it off the record; without this
    // carry every node reads "agent predates backend doors reporting".
    carry_reported(&mut data, &body, "backend_leaves");
    // The data roots the node resolves and the host paths its managed
    // backends mount. `noo cluster provision` compares it
    // with the root a bundle would render before staging; `verify`'s
    // `data root` row reads it. Replaced whole on every beat.
    carry_reported(&mut data, &body, "data_roots");
    carry_reported(&mut data, &body, "node_local");
    carry_reported(&mut data, &body, "backend_caps");
    // Legacy credential lanes the agent admitted since it started
    // `{since_unix, static_token, cluster_hmac_v1_refused}`.
    // `noo cluster verify --controller`'s `legacy lanes` row reads it.
    carry_reported(&mut data, &body, "legacy_lanes");
    // Whether the agent admits the gateway's leaf with no bearer. Written EVERY beat, false when absent: unlike the reports
    // above this is a capability the gateway acts on, so an agent rolled
    // back to a build that does not say must get the bearer again, not
    // inherit the record's old `true`.
    data[crate::node_agent_auth::CAPABILITY] = json!(crate::node_agent_auth::reported(&body));
    // The control transports the agent offers (https listener / NATS RPC /
    // tunnel). Written every beat; an agent that does not say is an older
    // one and reads as the HTTPS listener only.
    data[crate::node_link::TRANSPORTS_FIELD] = crate::node_link::reported_transports(&body);
    // The identity modes the agent forwards to a bridged MCP server. Written
    // every beat: a capability the gateway acts on, so a rolled-back agent
    // loses it at once rather than inheriting the record's old value.
    data[crate::node_link::MCP_FORWARD_IDENTITY_FIELD] = crate::node_link::reported_mcp_forward_identity(&body);
    // Whether the agent checks `X-Noo-Node` and whether it refuses a
    // header-less controller call now (i1174): desired-config turns the
    // second on per node once the first is reported; verify's `target-node
    // check` row reads both.
    carry_target_node(&mut data, &body);
    // The peers this agent refused calls from as addressed to another node:
    // its report on each CALLER, alerted on the caller (i1174).
    for alert in crate::node_pin::misaddressed_alerts(&node_id, &body) {
        crate::operator_alert::send_operator_alert_with(&state, alert, crate::node_pin::MISADDRESSED_ALERT_COOLDOWN_SECS)
            .await;
    }
    // Which image the node's backend-door sidecars run on
    // B: "published", or "fallback-alpine" — stunnel installed from the
    // alpine mirror at every sidecar start. `noo cluster verify <node>`
    // WARNs on the fallback. Omitted by an agent that has started no
    // sidecar yet (and by an older one); the record keeps its last value.
    carry_reported(&mut data, &body, "stunnel_image");
    // Where each image the agent started a container from came from:
    // rail | local | registry (`internal/imagesource`). `noo cluster verify`
    // WARNs on anything not from the rail.
    carry_reported(&mut data, &body, "image_sources");
    carry_reported(&mut data, &body, "image_source_mode");
    // Per running backend container: start time + health.
    // `backend doors` reads a door miss on a container still warming up as
    // `starting` only from this; an agent that omits it changes nothing.
    carry_reported(&mut data, &body, "backend_containers");
    // Shared-GPU contention (node agent `internal/gpuyield`): whether work
    // outside noomesh holds the GPU and which GPU backends are paused for
    // it. The node stays online while yielded; this is the WHY behind its
    // missing backend. Field names are a contract with the router and the
    // CLI: {state, foreign_mb, total_mb, free_mb, method, since,
    // paused_backends, need_mb, reason, policy}. An older agent omits it.
    carry_reported(&mut data, &body, "gpu_contention");
    end_marks_of_finished_holds(&node_id, &body);
    // Per placed backend: does its model server HOLD the placement's model
    // (`crate::model_presence`). Unlike the reports above this
    // is REPLACED every beat and dropped when the beat omits it: a stale
    // `present: false` from an agent since rolled back would cut the node
    // out of routing for good, and an older agent saying nothing must read as
    // unknown.
    match body.get("model_presence").filter(|v| v.is_object()) {
        Some(v) => data["model_presence"] = v.clone(),
        None => {
            if let Some(o) = data.as_object_mut() {
                o.remove("model_presence");
            }
        }
    }
    // What each held model weighs on the node (ollama /api/tags size, and the
    // resident size of a loaded one from /api/ps): the MEASURED inputs of the
    // memory-fit check. Replaced every beat for the same reason as
    // model_presence: a stale resident size would mis-judge a fit.
    match body.get("model_stats").filter(|v| v.is_array()) {
        Some(v) => data["model_stats"] = v.clone(),
        None => {
            if let Some(o) = data.as_object_mut() {
                o.remove("model_stats");
            }
        }
    }
    if let Some(v) = body.get("reconcile_refusals") {
        data["reconcile_refusals"] = v.clone();
        if let Some(items) = v.as_array() {
            if !items.is_empty() {
                let detail = items
                    .iter()
                    .take(5)
                    .map(|r| {
                        format!(
                            "{}={}: {}",
                            r.get("scope").and_then(|x| x.as_str()).unwrap_or("?"),
                            r.get("target").and_then(|x| x.as_str()).unwrap_or("?"),
                            r.get("reason").and_then(|x| x.as_str()).unwrap_or("?")
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("; ");
                tracing::warn!(node_id = %node_id, detail, "node_reconcile_refusals");
                // Which instruction and why is the logged detail (the
                // reasons can name paths and settings on the node).
                crate::operator_alert::send_operator_alert_with(
                    &state,
                    crate::operator_alert::OperatorAlert::new(
                        "node.reconcile_refused",
                        &node_id,
                        reconcile_refusal_alert_text(&node_id, items),
                    )
                    .detail(detail.clone())
                    .investigate(format!("noo cluster verify {node_id}")),
                    RECONCILE_REFUSAL_ALERT_COOLDOWN_SECS,
                )
                .await;
            }
        }
    }
    if let Some(v) = body.get("tier") { if !v.is_null() { data["tier"] = v.clone(); } }

    // The agent re-sends its full capability map every heartbeat *specifically*
    // so the controller can heal a KV/DB record that lost it (see
    // heartbeat.go). Until 2026-08-04 this handler dropped it on the floor, so
    // a node whose KV entry aged out and was rebuilt from heartbeats alone
    // never got its capabilities — or its architecture — back.
    if let Some(v) = body.get("capabilities") { if !v.is_null() { data["capabilities"] = v.clone(); } }

    // Architecture. The Go agent sends `runtime.GOARCH` inside capabilities and
    // never as a top-level `is_arm`, so deriving it here is the only way the
    // flat field stays true. It matters operationally: `noo cluster
    // upgrade-agents` picks the amd64 vs arm64 image path from it, and a wrong
    // answer installs an unrunnable binary ("exec format error") and strands
    // the node — which is what a stale `is_arm=f` on the aarch64 `host9-sensors`
    // did on 2026-08-04. An UNKNOWN architecture stays absent: null is a real
    // answer here and must not collapse into "x86".
    if let Some(v) = body.get("is_arm") { if !v.is_null() { data["is_arm"] = v.clone(); } }
    if data.get("is_arm").map(|v| v.is_null()).unwrap_or(true) {
        if let Some(a) = arch_is_arm(data.get("capabilities").unwrap_or(&json!({}))) {
            data["is_arm"] = json!(a);
        }
    }
    // The agent's own control-API URL. Without copying it here, agent_url
    // stays empty and get_node_agent_url() falls back to {ip}:8081 — which
    // silently routes a SECOND agent's traffic (e.g. a Tier 5 sensor
    // companion on :8082) to the first agent on that host.
    // ...and held to acceptable_agent_url against the registered address: an
    // offered URL that fails is not stored, and a stored one that no longer
    // fits (the address moved) is removed, so every reader of the record
    // dials https://<ip>:8081 instead. The reason is kept on the record as
    // `agent_url_refused` for `noo cluster verify`, and cleared once a beat's
    // URL fits.
    apply_agent_url(&mut data, body.get("agent_url").and_then(|v| v.as_str()), &node_id);
    // node-agent build version — refresh from the heartbeat so a redeployed
    // node reflects its new binary without waiting for re-registration.
    if let Some(v) = body.get("app_version") { if !v.is_null() { data["app_version"] = v.clone(); } }
    // NotAfter (unix secs) of the cert the agent is PRESENTING — the
    // positive proof cert rotation actually landed. Absent =
    // older agent build; keep the third answer distinct, like nats_status.
    if let Some(v) = body.get("cert_not_after") { if !v.is_null() { data["cert_not_after"] = v.clone(); } }
    // The node's OWN view of its NATS bus: {state, connected,
    // job_dispatch_bound, last_connected_at, ...}. A node can be HTTP-alive
    // (this very request proves it) and bus-deaf at the same time, in which
    // case every job dispatched to it strands — that is what happened to
    // host9 and host9-sensors on 2026-08-02, invisibly, for two days.
    //
    // Absent means "this agent build does not report it", which is a third
    // answer and must not be collapsed into either connected or down. So it
    // is only overwritten when actually present and non-null.
    if let Some(v) = body.get("nats_status") { if !v.is_null() { data["nats_status"] = v.clone(); } }

    // Companion telemetry (tier >= 4)
    for field in &["battery_pct", "is_charging", "network_type", "thermal_state",
                   "active_sensors", "active_model", "platform"] {
        if let Some(v) = body.get(*field) {
            if !v.is_null() {
                data[*field] = v.clone();
            }
        }
    }

    // Operator override from noo_node_config (DB-backed desired config):
    // when BOTH gpu_model and vram_gb are set there, they beat detection —
    // for nodes where nvidia-smi is broken/unavailable. Requiring both
    // mirrors the node-agent rule (a GPU claim without VRAM isn't real).
    if let Ok(Some((Some(gm), Some(vg)))) =
        crate::repo::cluster::node_gpu_override(&state.db, &node_id).await
    {
        data["gpu_model"] = json!(gm);
        data["vram_gb"] = json!(vg);
        // The override declares ONE card's VRAM: a detected per-card list or
        // total must not outweigh it in the placement fit (the operator set
        // the override because detection is wrong).
        if let Some(o) = data.as_object_mut() {
            o.remove("vram_total_gb");
            o.remove("gpu_vram_gb");
        }
    }

    // No VRAM → no GPU. Drops a stale gpu_model (e.g. a Pi carrying a
    // copied GPU_MODEL env) before it's persisted to KV or mirrored to DB.
    clamp_gpu_model(&mut data);

    // Which credential the gateway presents to this agent from now on.
    crate::node_agent_auth::note(&node_id, &data);
    // Which agent addresses this node owns: the pin's address book (i1174).
    crate::node_pin::note(&node_id, &data);

    // Write to NATS KV mesh_nodes bucket (live source of truth)
    if let Ok(kv) = state.js.get_key_value("mesh_nodes").await {
        let payload = serde_json::to_vec(&data).unwrap_or_default();
        if let Err(e) = kv.put(&node_id, payload.into()).await {
            tracing::debug!(error = %e, "NATS KV heartbeat write failed");
        }
        crate::wait::node_changed().notify_waiters();
    }
    // The controller's own node reports its card: look at GPU recovery now.
    // From the heartbeat as sent: `data` keeps the last value of a field that
    // this one omits.
    crate::gpu_recover::on_beat(&state, &node_id, &body);

    // Mirror to noo_cluster_nodes Postgres (audit/analytics).
    // Restored 2026-04-29 — Python `cluster/node_store.py` was the original
    // writer (now archived); this Rust UPSERT keeps the table populated so
    // historical queries (which nodes ever joined, what tiers, when last seen)
    // survive even though the live read path is NATS KV.
    let hostname = data.get("hostname").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let ip_address = data.get("ip_address").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let tier = data.get("tier").and_then(|v| v.as_i64()).unwrap_or(3) as i32;
    let vram_gb = data.get("vram_gb").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let cpu_cores = data.get("cpu_cores").and_then(|v| v.as_i64()).unwrap_or(4) as i32;
    let ram_gb = data.get("ram_gb").and_then(|v| v.as_f64()).unwrap_or(8.0);
    // NULL when the beat carried no numeric load (`carry_load`).
    let current_load: Option<f64> = data.get("current_load").and_then(|v| v.as_f64());
    let status = data.get("status").and_then(|v| v.as_str()).unwrap_or("online").to_string();
    let running_backends = data.get("running_backends").cloned().unwrap_or_else(|| json!({}));
    let agent_url = data.get("agent_url").and_then(|v| v.as_str()).unwrap_or("").to_string();
    // gpu_model/is_arm persisted so the offline-node view (which reads this
    // table, not KV) can show last-known hardware after the node ages out.
    let gpu_model = data.get("gpu_model").and_then(|v| v.as_str()).map(|s| s.to_string());
    // Option, NOT `unwrap_or(false)`: this UPSERT sets `is_arm = EXCLUDED.is_arm`
    // on EVERY heartbeat, so a default-false here overwrites a correct
    // `is_arm=true` with a lie the moment one heartbeat lacks the field. NULL
    // means "unknown", and the consumers of this column (upgrade-agents picks
    // an image architecture from it) must be able to tell that apart from x86.
    let is_arm = data
        .get("is_arm")
        .and_then(|v| v.as_bool())
        .or_else(|| arch_is_arm(data.get("capabilities").unwrap_or(&json!({}))));

    // Table name is `cluster_nodes` (not `noo_cluster_nodes` — verified
    // against the live schema 2026-04-29). Schema doesn't NOT NULL the
    // ip_address column even though models.py declares it nullable=False;
    // we COALESCE to empty string defensively.
    // Companion telemetry (battery/network/thermal/sensors).
    //
    // These reached the NATS KV live view but were dropped from this
    // Postgres mirror, and Python's NodeRegistry reads Postgres — so
    // `device_sensors.py` saw active_sensors=[] for every node no matter
    // what the agent reported, and would never route a tool call to a
    // companion that genuinely had a camera.
    //
    // `has_telemetry` gates the whole group rather than COALESCEing each
    // column, because absent and null mean different things here:
    //   - an agent older than the sensor-reporting build omits them
    //     entirely, and must NOT wipe a hand-registered companion's
    //     sensor list;
    //   - a current agent on a mains host sends battery_pct = null
    //     deliberately, and that null must be stored, not coalesced away
    //     into a stale 100% left over from `add-companion`.
    // A per-column COALESCE cannot tell those apart; one flag can, and the
    // agent always sends the group together.
    // Derive node_type from tier.
    //
    // The column defaults to 'worker' and NOTHING ever set it, so every
    // heartbeat-registered node landed as a worker regardless of tier — and
    // cluster/node.py prefers the stored node_type over its own tier mapping
    // (`row["node_type"] if row.get("node_type") else _type_map.get(tier)`).
    // Net effect: a Tier 5 node could never become a COMPANION, and
    // device_sensors.py — which matches on NodeType.COMPANION — would never
    // route a sensor call to it no matter what hardware it advertised.
    //
    // Mirrors _type_map in cluster/node.py so both sides agree.
    let node_type = match tier {
        4 => "edge",
        5 => "companion",
        6 => "monitor",
        _ => "worker",
    };

    // Node capabilities (which backends this node CAN run, tools, arch...).
    //
    // Sourced from the heartbeat BODY first, falling back to the merged KV
    // record. Body is authoritative because the agent now echoes
    // capabilities on every heartbeat: sending them only at registration
    // meant a node whose KV entry was later rebuilt by plain heartbeats
    // lost them permanently, and Python's `Node.can_run_backend()` then
    // evaluated `backend in []`, silently excluding it from every
    // backend-filtered job while it kept heartbeating and looking healthy.
    //
    // MUST stay in the INSERT column list. An earlier version added only
    // the ON CONFLICT SET clause, so `EXCLUDED.capabilities` resolved to
    // the column DEFAULT ('[]'::jsonb) — non-NULL, so COALESCE preferred
    // it and the upsert WIPED capabilities on every heartbeat instead of
    // preserving them. That is how HOST3 lost a populated list.
    //
    // Empty objects/arrays are treated as "nothing to say" rather than an
    // instruction to clear, so an older agent that sends no capabilities
    // cannot destroy good data.
    let non_empty = |v: &serde_json::Value| match v {
        serde_json::Value::Object(o) => !o.is_empty(),
        serde_json::Value::Array(a) => !a.is_empty(),
        _ => false,
    };
    let capabilities = body
        .get("capabilities")
        .filter(|v| non_empty(v))
        .or_else(|| data.get("capabilities").filter(|v| non_empty(v)))
        .cloned();

    let has_telemetry = body.get("active_sensors").is_some();
    let active_sensors = body.get("active_sensors").cloned();
    let battery_pct = body.get("battery_pct").and_then(|v| v.as_f64());
    let is_charging = body.get("is_charging").and_then(|v| v.as_bool());
    let network_type = body.get("network_type").and_then(|v| v.as_str()).map(str::to_string);
    let thermal_state = body.get("thermal_state").and_then(|v| v.as_str()).map(str::to_string);
    // node-agent build version. Empty-string default rather than NULL so the
    // COALESCE(NULLIF(...)) in the upsert keeps a previously-reported version
    // when a heartbeat omits it, instead of blanking it.
    let app_version = body
        .get("app_version")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let upsert = sqlx::query(
        "INSERT INTO cluster_nodes \
            (node_id, hostname, ip_address, tier, vram_gb, cpu_cores, ram_gb, \
             current_load, status, running_backends, agent_url, gpu_model, is_arm, \
             active_sensors, battery_pct, is_charging, network_type, thermal_state, \
             node_type, app_version, capabilities, last_heartbeat, updated_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, \
                 $14, $15, $16, $17, $18, $20, $21, $22, NOW(), NOW()) \
         ON CONFLICT (node_id) DO UPDATE SET \
            hostname = EXCLUDED.hostname, \
            ip_address = COALESCE(NULLIF(EXCLUDED.ip_address, ''), cluster_nodes.ip_address), \
            tier = EXCLUDED.tier, \
            vram_gb = EXCLUDED.vram_gb, \
            cpu_cores = EXCLUDED.cpu_cores, \
            ram_gb = EXCLUDED.ram_gb, \
            current_load = EXCLUDED.current_load, \
            status = EXCLUDED.status, \
            running_backends = EXCLUDED.running_backends, \
            agent_url = COALESCE(NULLIF(EXCLUDED.agent_url, ''), cluster_nodes.agent_url), \
            app_version = COALESCE(NULLIF(EXCLUDED.app_version, ''), cluster_nodes.app_version), \
            gpu_model = EXCLUDED.gpu_model, \
            is_arm = EXCLUDED.is_arm, \
            active_sensors = CASE WHEN $19 THEN EXCLUDED.active_sensors \
                                  ELSE cluster_nodes.active_sensors END, \
            battery_pct = CASE WHEN $19 THEN EXCLUDED.battery_pct \
                               ELSE cluster_nodes.battery_pct END, \
            is_charging = CASE WHEN $19 THEN EXCLUDED.is_charging \
                               ELSE cluster_nodes.is_charging END, \
            network_type = CASE WHEN $19 THEN EXCLUDED.network_type \
                                ELSE cluster_nodes.network_type END, \
            thermal_state = CASE WHEN $19 THEN EXCLUDED.thermal_state \
                                 ELSE cluster_nodes.thermal_state END, \
            node_type = EXCLUDED.node_type, \
            capabilities = COALESCE(EXCLUDED.capabilities, cluster_nodes.capabilities), \
            last_heartbeat = NOW(), \
            updated_at = NOW()"
    )
    .bind(&node_id)
    .bind(&hostname)
    .bind(&ip_address)
    .bind(tier)
    .bind(vram_gb)
    .bind(cpu_cores)
    .bind(ram_gb)
    .bind(current_load)
    .bind(&status)
    .bind(&running_backends)
    .bind(&agent_url)
    .bind(&gpu_model)
    .bind(is_arm)
    .bind(&active_sensors)
    .bind(battery_pct)
    .bind(is_charging)
    .bind(&network_type)
    .bind(&thermal_state)
    .bind(has_telemetry)
    .bind(node_type)
    .bind(app_version)
    .bind(&capabilities)
    .execute(&state.db)
    .await;
    if let Err(e) = upsert {
        // Was debug: an upsert failure means the node's row silently stops
        // reflecting reality (load, backends, version), and every surface
        // built on this table then reasons from stale data. WARN so a broken
        // heartbeat write is visible rather than inferred later from
        // impossible values.
        tracing::warn!(error = %e, node_id = %node_id, "cluster_nodes upsert failed");
    }

    // A node that's heartbeating again is recovered — reset its revive
    // backoff so the next outage starts fresh at 60s instead of inheriting
    // the previous outage's capped 1h delay.
    crate::autonomy_evaluators::clear_revive_backoff(&state, &node_id).await;

    tracing::debug!(node_id = %node_id, "heartbeat received");
    // `accept_encoding` is the advertisement an agent waits for before it
    // compresses (node-agent-go internal/heartbeat/beatgzip.go).
    Ok(Json(json!({"status": "ok", "accept_encoding": HEARTBEAT_ACCEPT_ENCODING})))
}

/// DELETE /api/cluster/nodes/{id}/forget — drop a node's controller-side
/// state WITHOUT contacting it (finding #76): DB row + mesh KV entry. The
/// only row-delete used to live inside clean_node, which needs a LIVE
/// agent — useless after a teardown just dismantled it, so teardown ended
/// with "still yours: clear the cluster DB row" and no command to do it.
/// Teardown now calls this as its final controller-side act.
async fn node_forget(
    State(state): State<Arc<AppState>>,
    Path(node_id): Path<String>,
) -> AppResult {
    let deleted = sqlx::query("DELETE FROM cluster_nodes WHERE node_id = $1")
        .bind(&node_id)
        .execute(&state.db)
        .await?
        .rows_affected();
    // The node's DECLARED state goes too: its config row (address, policy,
    // tier — what `noo cluster set-config` writes) and its placements.
    // Neither was touched before, so a forgotten node lived on in
    // `noo_node_config` with no verb able to remove it; on host8 a stale
    // `host8` row (an earlier enrolment of the controller under its
    // hostname without the hyphen) sat beside the live `host8` at the
    // same address for eleven days, and the first thing to look a node up
    // by address found it (2026-09-22, the first dispatched turn).
    let config_rows = sqlx::query("DELETE FROM noo_node_config WHERE node_id = $1")
        .bind(&node_id)
        .execute(&state.db)
        .await?
        .rows_affected();
    let placements = sqlx::query("DELETE FROM noo_backend_placements WHERE node_id = $1")
        .bind(&node_id)
        .execute(&state.db)
        .await?
        .rows_affected();
    crate::feed::changed(crate::feed::Kind::Node, crate::feed::ANY);
    // The node's redeemed enrollments go with the row. They are what
    // `noo cluster provision` resolves a node from and what `noo upgrade
    // --nodes` enumerates; left live, a forgotten node kept being restaged
    // and its name kept resolving. Revoked, not deleted: the
    // record of who enrolled what, when, stays.
    let enrollments_revoked = sqlx::query(
        "UPDATE noo_bootstrap_tokens SET revoked = true \
         WHERE node_name = $1 AND used_at IS NOT NULL AND NOT revoked",
    )
    .bind(&node_id)
    .execute(&state.db)
    .await?
    .rows_affected();
    let mut kv_had_entry = false;
    let mut kv_purged = false;
    if let Ok(kv) = state.js.get_key_value("mesh_nodes").await {
        kv_had_entry = matches!(kv.entry(&node_id).await, Ok(Some(_)));
        kv_purged = kv.purge(&node_id).await.is_ok();
    }
    // Its agent addresses are no longer its own (i1174's address book).
    crate::node_pin::forget(&node_id);
    // Nothing anywhere answered to that name: say so, rather than report a
    // typo as a node forgotten. A verb that returns "ok" for a name it
    // never held teaches the operator nothing about the row they meant.
    if deleted == 0 && config_rows == 0 && placements == 0 && enrollments_revoked == 0 && !kv_had_entry {
        return Err(AppError::NotFound(format!(
            "no node named '{node_id}' in the registry, its config, its placements, its enrollments or the mesh — nothing to forget"
        )));
    }
    crate::audit::record(
        &state.db,
        AuditEvent::new(AuditKind::NodeForgotten, "gateway", &format!("node:{node_id}"))
            .details(json!({ "node": node_id, "db_rows": deleted, "config_rows": config_rows,
                "placements": placements, "kv_purged": kv_purged,
                "enrollments_revoked": enrollments_revoked })),
    ).await;
    Ok(Json(json!({
        "status": "forgotten", "node": node_id,
        "db_rows": deleted, "config_rows": config_rows, "placements": placements,
        "kv_purged": kv_purged, "enrollments_revoked": enrollments_revoked,
    })))
}

async fn node_register(
    State(_state): State<Arc<AppState>>,
    Path(node_id): Path<String>,
    Json(_body): Json<Value>,
) -> AppJson {
    tracing::info!(node_id = %node_id, "node registered via path");
    Json(json!({"status": "registered", "node_id": node_id}))
}

/// Node registration — stores static data (GPU, CPU, RAM, capabilities).
/// One alert per node per day. The condition is a standing posture, not an
/// event: a node re-registers on every agent restart, and paging on each
/// would train the operator to ignore the one alert that matters.
const PEER_IDENTITY_ALERT_COOLDOWN_SECS: i64 = 86_400;

/// The scope a Mac agent records when its native Ollama is a root boot
/// service lacking the settings noomesh wants.
const OLLAMA_ENV_REFUSAL_SCOPE: &str = "ollama_env";

/// The `node.reconcile_refused` alert text. Generic refusals say to fix the
/// instruction or widen the node's declaration; an `ollama_env` refusal is
/// neither (the settings are the node's to apply), so it names the supported
/// fix on that node.
fn reconcile_refusal_alert_text(node_id: &str, items: &[serde_json::Value]) -> String {
    let n = items.len();
    let ollama_env = items.iter().any(|r| r.get("scope").and_then(|x| x.as_str()) == Some(OLLAMA_ENV_REFUSAL_SCOPE));
    let other = items.iter().any(|r| r.get("scope").and_then(|x| x.as_str()) != Some(OLLAMA_ENV_REFUSAL_SCOPE));
    let mut text = format!("🧱 Node `{node_id}` refused {n} desired-state instruction(s). ");
    if ollama_env {
        text.push_str(&format!(
            "Its native Ollama lacks settings noomesh wants and the node cannot write them itself: run `noo enroll --resume` on {node_id} (it asks for the Mac's admin password). "
        ));
    }
    if other {
        text.push_str(
            "The node bounds what the controller may make it do (see the node-agent trust contract); \
             fix the instruction, or widen the node's own declaration in its agent env file and restart its agent.",
        );
    }
    text.trim_end().to_string()
}

/// Same cadence as the peer-identity alert: a refusal is a standing
/// condition an operator fixes once, not an event stream.
const RECONCILE_REFUSAL_ALERT_COOLDOWN_SECS: i64 = 86_400;

/// Heartbeats later update only live metrics without overwriting this.
async fn node_register_body(
    State(state): State<Arc<AppState>>,
    caller: Option<axum::Extension<crate::auth::ClusterNode>>,
    Json(body): Json<Value>,
) -> Result<AppJson, AppError> {
    let node_id = body.get("node_id")
        .or(body.get("id"))
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    // A node registers ITSELF: the record it writes (ip_address, agent
    // URL, capabilities) is what the gateway later dials for that node id.
    // the design — a node token must not register as another node.
    if let Some(axum::Extension(crate::auth::ClusterNode(actor, crate::auth::ClusterKind::Node))) = &caller {
        if actor != node_id {
            tracing::warn!(actor = %actor, claimed = %node_id, "node_register refused: token actor is not the registered node");
            return Err(AppError::Forbidden(format!("node token for '{actor}' cannot register '{node_id}'")));
        }
    }

    // A node that cannot tell the controller from a peer serves its
    // start/stop/pull/clean routes to any holder of the shared fleet
    // secret — which is every node. The agent knows; until it reported
    // this the only trace was a line in its own journal, invisible here.
    // Absence is not "fine": an agent too old to send the field has not
    // said it is enforcing, so it is reported as unknown, not as safe.
    match body.get("peer_identity_enforced").and_then(|v| v.as_bool()) {
        Some(true) => {}
        Some(false) => {
            tracing::warn!(node_id = %node_id, "node_register_peer_identity_unenforced");
            crate::operator_alert::send_operator_alert_with(
                &state,
                crate::operator_alert::OperatorAlert::new(
                    "node.peer_identity_unenforced",
                    node_id,
                    format!(
                        "⚠️ Node `{node_id}` registered without peer identity \
                         enforcement: any holder of the fleet secret can drive its agent."
                    ),
                )
                .detail(
                    "its agent has no TLS cert/key/CA, so its start/stop/pull/clean routes \
                     accept any holder of the fleet secret; re-run host prep to install \
                     the node's PKI material",
                )
                .investigate(format!("noo cluster verify {node_id}")),
                PEER_IDENTITY_ALERT_COOLDOWN_SECS,
            )
            .await;
        }
        None => {
            tracing::info!(node_id = %node_id, "node_register_peer_identity_unknown");
        }
    }

    // Flatten capabilities into top-level fields for dashboard compatibility
    let caps = body.get("capabilities").cloned().unwrap_or(json!({}));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64();
    let data = json!({
        "id": node_id,
        "hostname": body.get("hostname").and_then(|h| h.as_str()).unwrap_or(node_id),
        "ip_address": registered_ip(&body),
        "tier": caps.get("tier").or(body.get("tier")),
        "gpu_model": caps.get("gpu_model"),
        "gpu_count": caps.get("gpu_count"),
        "vram_gb": caps.get("vram_gb"),
        "vram_total_gb": caps.get("vram_total_gb"),
        "gpu_vram_gb": caps.get("gpu_vram_gb"),
        "cpu_cores": caps.get("cpu_cores"),
        "ram_gb": caps.get("ram_gb"),
        "is_arm": caps.get("is_arm"),
        "backends": caps.get("backends").or(body.get("backends")),
        "tools": caps.get("tools").or(body.get("tools")),
        "platform": caps.get("platform").or(body.get("platform")),
        "app_version": caps.get("app_version").or(body.get("app_version")),
        // Kept on the record (and refreshed by every heartbeat) so `noo
        // cluster verify` can fail a node whose agent does not require a
        // client certificate — it used to be alerted on and then dropped.
        "peer_identity_enforced": body.get("peer_identity_enforced"),
        "npu_tops": caps.get("npu_tops").or(body.get("npu_tops")),
        "power_budget_watts": caps.get("power_budget_watts").or(body.get("power_budget_watts")),
        "capabilities": caps,
        "status": "online",
        "running_backends": {},
        // When this registration was written. With no `last_heartbeat`
        // after it, the node has not beaten since its (re)start: selection
        // holds a request for it briefly instead of refusing at once
        // (`classes::first_beat_wait`).
        "registered_at": now,
        "ts": now,
    });

    // No VRAM → no GPU (drops a stale/copied GPU_MODEL at registration too).
    let mut data = data;
    clamp_gpu_model(&mut data);
    // A registration rebuilds the record from scratch, so the leaves the
    // node holds ride it too, or `cluster verify` reads the gap until the
    // next beat as an agent that does not report them.
    carry_reported(&mut data, &body, "backend_leaves");
    // And the data roots, or a re-registration hides the
    // root the node runs on from provision until the next beat.
    carry_reported(&mut data, &body, "data_roots");
    carry_reported(&mut data, &body, "node_local");
    carry_reported(&mut data, &body, "backend_caps");
    // And the legacy-lane counts.
    carry_reported(&mut data, &body, "legacy_lanes");
    // And the last model bench (the harness profile's measured speed).
    carry_reported(&mut data, &body, "model_bench");
    // Same for the sidecar image report and the backend
    // container start times + health.
    carry_reported(&mut data, &body, "stunnel_image");
    carry_reported(&mut data, &body, "image_sources");
    carry_reported(&mut data, &body, "image_source_mode");
    carry_reported(&mut data, &body, "backend_containers");
    carry_reported(&mut data, &body, "gpu_contention");
    carry_reported(&mut data, &body, "model_presence");
    carry_reported(&mut data, &body, "model_stats");
    // The agent admits the gateway's leaf with no bearer;
    // false when the registration does not say, and noted at once so the
    // first call after a registration already uses the right credential.
    data[crate::node_agent_auth::CAPABILITY] = json!(crate::node_agent_auth::reported(&body));
    // The control transports the agent offers (https listener / NATS RPC /
    // tunnel). Written every beat; an agent that does not say is an older
    // one and reads as the HTTPS listener only.
    data[crate::node_link::TRANSPORTS_FIELD] = crate::node_link::reported_transports(&body);
    // The identity modes the agent forwards to a bridged MCP server. Written
    // every beat: a capability the gateway acts on, so a rolled-back agent
    // loses it at once rather than inheriting the record's old value.
    data[crate::node_link::MCP_FORWARD_IDENTITY_FIELD] = crate::node_link::reported_mcp_forward_identity(&body);
    // The node's stored record: a refused address keeps its last accepted
    // one (below), and the write carries routing fields from it.
    let kv = state.js.get_key_value("mesh_nodes").await.ok();
    let stored = match &kv {
        Some(kv) => kv.get(node_id).await.ok().flatten().and_then(|v| serde_json::from_slice::<Value>(&v).ok()),
        None => None,
    };
    // i1174: a registration cannot claim another node's address or the
    // controller's own either (no leaf override here: a registration
    // rebuilds the record, and the next heartbeat may take a vetted one).
    // A refusal keeps the stored address, as a heartbeat's does.
    if let Some(ip) = data.get("ip_address").and_then(Value::as_str).map(str::to_string) {
        let claims = AddressClaims::current(node_id, body.get("self_node").and_then(Value::as_bool) == Some(true));
        if let Some(why) = address_refusal(node_id, &ip, &claims, &[]) {
            tracing::warn!(node = %node_id, offered = %ip, reason = %why, "ip_address_refused");
            keep_stored_address(&mut data, stored.as_ref(), node_id, &claims, &[], &why);
        }
    }
    carry_target_node(&mut data, &body);
    crate::node_agent_auth::note(node_id, &data);
    crate::node_pin::note(node_id, &data);

    // Write full registration to NATS KV, keeping the routing fields the
    // node offered a second ago (`carry_stored`). A forgotten node's record
    // was purged (`node_forget`), so a re-enrolled one inherits nothing.
    let mut kept: Vec<&str> = Vec::new();
    if let Some(kv) = &kv {
        let from = stored_for_carry(stored.as_ref(), node_id, now);
        for &key in REGISTER_KEEPS_FROM_STORED {
            carry_stored(&mut data, from, &body, key);
            if body.get(key).is_none_or(Value::is_null) && from.is_some_and(|s| s.get(key).is_some_and(|v| !v.is_null())) {
                kept.push(key);
            }
        }
        carry_gpus_on_register(&mut data, from, &body);
        let payload = serde_json::to_vec(&data).unwrap_or_default();
        if kv.put(node_id, payload.into()).await.is_ok() && node_id != "unknown" {
            // An agent registers on every start, and an applied bundle
            // restarts it: dial this node now, in the background, rather
            // than leaving "reachable again" to the next sweep. Authenticated
            // above as this node (or the stack); one node cannot name another.
            crate::node_reachability::probe_on_registration(&state, node_id);
            crate::wait::node_changed().notify_waiters();
        }
    }

    tracing::info!(node_id = %node_id, kept_from_stored = ?kept, "node registered");
    Ok(Json(json!({"status": "registered", "node_id": node_id})))
}

/// Build the canonical cluster node list — NATS KV (full registration data)
/// merged with gossip (live load) and with the persistent `cluster_nodes`
/// table (offline stragglers).
///
/// Extracted from `cluster_nodes` so that `/api/cluster/status` can count the
/// SAME population. Previously the two endpoints derived `total_nodes` from
/// different sources — /api/cluster/status counted only `gossip.alive_peers()`
/// and had no `offline` bucket at all — so a node dying made one endpoint's
/// total shrink while the other's held steady. Same fact, two answers.
///
/// Returns `(nodes, offline_merge_error)`. The second element is `Some(msg)`
/// when the DB half could not be read, so callers can say so instead of
/// silently serving a short list.
/// Render the node's self-reported NATS bus state into `(nats_state,
/// nats_state_detail)`.
///
/// Three-valued on purpose. `null` means the node-agent never sent the
/// field — an older binary, or one with no messaging subsystem — and that is
/// a different answer from "reported as down". Collapsing the two would
/// recreate the exact failure this change exists to expose: a node that is
/// HTTP-alive and bus-deaf reading as fine.
fn derive_nats_state(reported: Option<&Value>) -> (Value, String) {
    let Some(bus) = reported.filter(|v| !v.is_null()) else {
        return (
            Value::Null,
            "not reported — no heartbeat from this node has carried its bus state: \
             it has not sent its first heartbeat yet, or its NATS client could not be \
             created (the agent logs \"running without messaging\")"
                .to_string(),
        );
    };

    let state = bus
        .get("state")
        .and_then(|s| s.as_str())
        .unwrap_or("unknown")
        .to_string();
    let connected = bus.get("connected").and_then(|c| c.as_bool());
    let bound = bus.get("job_dispatch_bound").and_then(|b| b.as_bool());

    let detail = match (connected, bound) {
        (Some(true), Some(true)) => {
            "as reported by the node-agent: connected, dispatch durable bound".to_string()
        }
        (Some(true), Some(false)) => "as reported by the node-agent: connected but the dispatch \
             durable is NOT bound — dispatched jobs will strand"
            .to_string(),
        (Some(true), None) => "as reported by the node-agent: connected".to_string(),
        (Some(false), _) => {
            format!("as reported by the node-agent: NOT connected ({state}) — jobs dispatched to this node will strand")
        }
        (None, _) => format!("reported without a connected flag ({state})"),
    };

    (json!(state), detail)
}

/// A node that gossip calls alive but whose last HEARTBEAT is older than the
/// offline threshold is not `online`.
///
/// `mesh_nodes` entries expire after 120 s, and that expiry is the liveness
/// signal — but `node_reachability` and the quarantine evaluator rewrite the
/// entry without touching `last_heartbeat`, resetting the TTL. A node that
/// stopped heartbeating therefore stayed in the bucket, stayed a gossip peer,
/// and read `online` for 267 s at a time while the
/// DB-backed evaluator, using the same threshold below, paged that it was
/// gone. The heartbeat is the authority for `online`; gossip only supplies
/// load. Same predicate and thresholds as the evaluator, so the two agree.
///
/// `unknown`, not `offline`: gossip says the node is up, the heartbeat says
/// it is not, and the controller cannot decide between them — which is what
/// `unknown` means everywhere else in this list. No timestamp at all (an
/// entry that predates both fields) is left as gossip reported: nothing to
/// contradict it with.
/// How long after THIS gateway starts the absence of gossip is not evidence:
/// two and a half of the agents' 30 s announce intervals.
pub(crate) const GOSSIP_SETTLE_SECS: f64 = 75.0;

/// i677 #17. Within [`GOSSIP_SETTLE_SECS`] of this gateway's start, a node
/// absent from gossip whose heartbeat is still within the evaluator's own
/// threshold AND whose last report says its NATS client is connected is
/// `gateway_settling`: `Some(detail)`. A DISPLAY reason only: the caller keeps
/// the status "unknown". The detail says whether that heartbeat reached THIS
/// gateway or was stored before it started (a node that died just before the
/// restart looks exactly like that until its threshold passes, so the reason
/// never says it is alive). `None` leaves the verdict and its bus diagnosis as
/// they are. Pure.
pub(crate) fn settling_after_gateway_start(data: &Value, now: f64, gateway_started: f64) -> Option<String> {
    let since_start = now - gateway_started;
    if !(0.0..GOSSIP_SETTLE_SECS).contains(&since_start) {
        return None;
    }
    // A real heartbeat, not only the registration `ts`.
    let hb = data.get("last_heartbeat").and_then(|v| v.as_f64())?;
    if crate::autonomy_evaluators::is_node_offline(data, now) {
        return None;
    }
    let bus_up = data.get("nats_status").and_then(|b| b.get("connected")).and_then(|c| c.as_bool()) == Some(true);
    if !bus_up {
        return None;
    }
    let heard = if hb >= gateway_started {
        format!("last heard {}s ago, by this gateway", (now - hb).max(0.0) as i64)
    } else {
        format!("last heard {}s ago, BEFORE this gateway started", (now - hb).max(0.0) as i64)
    };
    Some(format!(
        "settling — {heard}, with its NATS client reported connected; this gateway started {}s ago and has \
         not heard a gossip round yet (every 30 s). Not confirmed alive until it does",
        since_start as i64
    ))
}

fn demote_if_heartbeat_stale(data: &mut Value, now: f64) {
    let has_stamp = data.get("last_heartbeat").and_then(|v| v.as_f64()).is_some()
        || data.get("ts").and_then(|v| v.as_f64()).is_some();
    if !has_stamp || !crate::autonomy_evaluators::is_node_offline(data, now) {
        return;
    }
    let age = data
        .get("last_heartbeat")
        .and_then(|v| v.as_f64())
        .or_else(|| data.get("ts").and_then(|v| v.as_f64()))
        .map(|t| (now - t).max(0.0) as i64)
        .unwrap_or(0);
    data["status"] = json!("unknown");
    data["status_detail"] = json!(format!(
        "unknown — gossip lists the node as alive but its last heartbeat was {age}s ago; \
         it is not reporting"
    ));
}

/// The listing's `running_backends`: the heartbeat's map with gossip's
/// entries laid over it. Gossip's model wins for every backend it carries, but
/// the agent gossips only backends with a compose door, so a running
/// `reranker` or `vllm-secondary` is never in it. Replacing the map with
/// gossip's dropped them from `cluster status`/`show`, and the role derived
/// from it read `down` while the backend served.
///
/// A key only the heartbeat reports is kept while that heartbeat is current
/// (`is_node_offline` false: within the node class's offline threshold). Each
/// beat rewrites the map, so a stopped backend is shown running for at most one
/// heartbeat interval, and never once the heartbeat is stale: then only
/// gossip's entries are listed, as before.
fn merge_gossip_backends(data: &mut Value, gossip: impl IntoIterator<Item = (String, String)>, now: f64) {
    let current = !crate::autonomy_evaluators::is_node_offline(data, now);
    let mut rb = match data.get("running_backends").and_then(|v| v.as_object()) {
        Some(m) if current => m.clone(),
        _ => serde_json::Map::new(),
    };
    for (bt, model) in gossip {
        rb.insert(bt, json!(model));
    }
    data["running_backends"] = Value::Object(rb);
}

pub(crate) async fn collect_cluster_nodes(state: &Arc<AppState>) -> (Vec<Value>, Option<String>) {
    let mut nodes: Vec<Value> = Vec::new();
    // The declared harness policy per node. It lives in `noo_node_config`, so
    // it reaches a record only if something reads that table — and this list
    // never did, while `/api/cluster/<id>` did. `noo cluster verify` reads THIS
    // list and resolved the absent field to its own `"manual"` default, so the
    // harness invariant printed a green `policy manual` for all five nodes of a
    // fleet whose policies it had not looked at. One query for the
    // whole fleet, resolved exactly as the single-node route resolves it.
    //
    // A failed query is not "no rows" (i436). It used to read that way, so
    // every node showed the fleet default (`auto`) while Postgres was down,
    // including nodes set to `off`. Now the field is left off and
    // `harness_policy_error` says why, which `noo cluster verify` reports as
    // "policy not reported" instead of judging a default.
    let harness_policies: Result<std::collections::HashMap<String, String>, String> =
        sqlx::query_as::<_, (String, Option<String>)>(
            "SELECT node_id, harness_policy FROM noo_node_config",
        )
        .fetch_all(&state.db)
        .await
        .map(|rows| rows.into_iter().filter_map(|(id, p)| p.map(|p| (id, p))).collect())
        .map_err(|e| format!("cannot read the harness policies: {e}"));
    let task_holds = node_task_holds(&state.db).await;
    // node_ids seen live in KV — used to suppress duplicate DB rows when
    // merging known-but-missing (offline) nodes below.
    let mut live_ids: std::collections::HashSet<String> = std::collections::HashSet::new();

    // Try NATS KV first (has full registration data from node-agent) — but
    // only on a connected bus. On a disconnected client a JetStream request
    // does not fail fast: it waits out the request timeout (120 s), and
    // `noo cluster verify` (10 s) gave up with "nothing can be verified" in
    // the one state its `gateway bus` row exists for (0.6.16-rc.3, i301 a.3).
    let bus_up = crate::state::bus_connected(&state.nats);
    let kv = if bus_up { state.js.get_key_value("mesh_nodes").await.ok() } else { None };
    if let Some(kv) = kv {
        use tokio_stream::StreamExt;
        if let Ok(keys) = kv.keys().await {
            let keys: Vec<String> = keys.filter_map(|k| k.ok()).collect().await;
            for key in keys {
                if key == "gateway" { continue; } // Skip gateway's own entry
                if let Ok(Some(entry)) = kv.get(&key).await {
                    if let Ok(mut data) = serde_json::from_slice::<Value>(&entry) {
                        // Skip non-worker nodes (tier 0 = gateway)
                        if data.get("tier").and_then(|t| t.as_u64()) == Some(0) { continue; }
                        // Inbound reachability lives outside the TTL'd entry
                        // merge it back so the record keeps
                        // the shape readers parse. Absent = "not yet checked".
                        let inbound = crate::node_reachability::read_inbound(state, &key).await;
                        crate::node_reachability::apply_inbound(&mut data, inbound.as_deref());
                        // Merge live load from gossip if available
                        let peers = state.gossip.alive_peers();
                        if let Some(peer) = peers.iter().find(|p| p.node_id == key) {
                            data["current_load"] = json!(peer.load);
                            data["status"] = json!(if peer.load < 0.9 { "online" } else { "busy" });
                            data["status_detail"] =
                                json!("live from gossip (node is an alive peer)");
                            // Gossip presence is not a heartbeat:
                            // the entry is kept alive by writers that never
                            // touch `last_heartbeat`, so a node silent for
                            // minutes still gossips "alive".
                            demote_if_heartbeat_stale(&mut data, unix_now_f64());
                            // Gossip's backends laid over the heartbeat's,
                            // never replacing them (see merge_gossip_backends).
                            if !peer.backends.is_empty() {
                                merge_gossip_backends(
                                    &mut data,
                                    peer.backends.iter().map(|(bt, info)| (bt.clone(), info.model.clone())),
                                    unix_now_f64(),
                                );
                            }
                        } else {
                            // Absent from gossip. The old code left whatever
                            // `status` the KV entry carried — and node_heartbeat
                            // unconditionally writes "online", while
                            // node_register defaults to "online" too. So a node
                            // that stopped gossiping kept asserting "online"
                            // until its KV entry TTL-expired. Liveness we cannot
                            // observe is "unknown", not "online"; "offline" is
                            // reserved for the DB-merge path below, where the
                            // node is absent from the live view entirely.
                            data["status"] = json!("unknown");
                            data["status_detail"] = json!(
                                "unknown — registration is present in NATS KV but \
                                 the node is not an alive gossip peer, so its \
                                 liveness cannot be confirmed from here"
                            );
                            // i677 #17: right after THIS gateway starts, its
                            // gossip view is empty until each node's next
                            // announce (every 30 s). The closing verify of every
                            // fresh install ran inside that window and read the
                            // box's own healthy node as "unknown".
                            // The status STAYS "unknown" (nothing that reads it,
                            // routing included, may act on an unconfirmed node);
                            // only the reason and the detail say it is settling.
                            if let Some(detail) = settling_after_gateway_start(
                                &data,
                                unix_now_f64(),
                                crate::legacy_lanes::process_start_unix() as f64,
                            ) {
                                data["status_reason"] = json!("gateway_settling");
                                data["status_detail"] = json!(detail);
                            }

                            // The node may have told us WHY. `nats_status` is
                            // its own report of its bus (heartbeat POST), and
                            // gossip absence is exactly what a dead bus looks
                            // like from here. Naming it turns an unexplained
                            // "unknown" into a diagnosis — without inventing a
                            // second liveness verdict: `status` stays
                            // "unknown", because this is still the node's
                            // claim, not our measurement.
                            // Not while settling: "gossip publisher stuck" is a
                            // diagnosis only once the gateway has had a round.
                            if data["status"] == "unknown" && data.get("status_reason").is_none() {
                            if let Some(bus) = data.get("nats_status").cloned() {
                                let connected = bus.get("connected")
                                    .and_then(|c| c.as_bool());
                                let bus_state = bus.get("state")
                                    .and_then(|s| s.as_str())
                                    .unwrap_or("unknown")
                                    .to_string();
                                if connected == Some(false) {
                                    data["status_detail"] = json!(format!(
                                        "unknown — no gossip, and the node itself reports its \
                                         NATS client is {bus_state}: it is HTTP-alive but \
                                         bus-deaf, so jobs dispatched to it will strand"
                                    ));
                                } else if connected == Some(true) {
                                    data["status_detail"] = json!(
                                        "unknown — no gossip, yet the node reports its NATS \
                                         client as connected. Either its gossip publisher is \
                                         stuck or this gateway's gossip subscriber is"
                                    );
                                }
                            }
                            }
                        }

                        // A node whose tunnel closed and whose agent answered
                        // no dial reads unknown / disconnected until a beat
                        // after the mark or a new tunnel (node_presence).
                        // After gossip, which still lists a node that died
                        // until its peer entry expires.
                        let link = crate::node_presence::read_mark(state, &key).await;
                        crate::node_presence::apply_mark(&mut data, link.as_deref(), unix_now_f64());

                        // Surface the node-reported bus state on every node,
                        // gossiping or not, with an explicit detail string.
                        // Derived HERE only — one authoritative source per
                        // fact; every
                        // other endpoint reads this, none recomputes it.
                        let (bus_state, bus_detail) = derive_nats_state(data.get("nats_status"));
                        data["nats_state"] = bus_state;
                        data["nats_state_detail"] = json!(bus_detail);
                        // Which PRINCIPAL the node authenticates as, surfaced
                        // beside the state it belongs to. "node" = its own
                        // per-principal credential, "shared" = the fleet-wide
                        // fallback, "anonymous" = none. Absent when the agent
                        // predates the field — which is "not reported", never
                        // "anonymous", so it is left absent rather than
                        // defaulted.
                        //
                        // Two nodes on different credentials report identical
                        // `connected: true`; on 2026-09-05 telling them apart
                        // was the whole diagnosis of a gossip outage, and it
                        // was not visible anywhere.
                        if let Some(role) = data.get("nats_status")
                            .and_then(|b| b.get("role"))
                            .and_then(|r| r.as_str())
                            .filter(|r| !r.is_empty())
                            .map(str::to_string)
                        {
                            data["nats_role"] = json!(role);
                        }
                        // The tier this node's LIVE facts imply, beside the
                        // one it declares. node_tier::derive already runs on
                        // every autonomy tick, but its answer only reached an
                        // audit row — so an operator comparing "what this box
                        // is" against "what it says it is" had nowhere to look.
                        //
                        // Declared tier changes only when a bundle re-renders
                        // the agent env, and node_tier_drift is disarmed by
                        // default, so a disagreement persists silently: host6
                        // declared 4 while deriving 2 on a 24 GB Mac.
                        //
                        // OMITTED, not defaulted, when the facts do not decide.
                        // `derive` returns Unknown rather than guessing, and
                        // turning that into a number here would manufacture a
                        // disagreement out of silence — the exact thing that
                        // module header warns against.
                        if let crate::node_tier::TierVerdict::Derived { tier, reason } =
                            crate::node_tier::derive(&crate::node_tier::facts_from_capabilities(
                                data.get("capabilities").unwrap_or(&json!({})),
                            ))
                        {
                            data["derived_tier"] = json!(tier);
                            data["derived_tier_reason"] = json!(reason);
                        }
                        // Ensure required fields exist
                        if data.get("id").is_none() {
                            data["id"] = json!(key);
                        }
                        // Use node ID as hostname if hostname is a container ID
                        let hostname = data.get("hostname").and_then(|h| h.as_str()).unwrap_or("");
                        let id = data.get("id").and_then(|i| i.as_str()).unwrap_or(&key);
                        if hostname.is_empty() || (hostname.len() == 12 && hostname.chars().all(|c| c.is_ascii_hexdigit())) {
                            data["hostname"] = json!(id);
                        }

                        // Dashboard expects `backends` as array of "type: model" strings
                        if let Some(rb) = data.get("running_backends").and_then(|r| r.as_object()) {
                            let arr: Vec<String> = rb.iter()
                                .map(|(k, v)| format!("{}: {}", k, v.as_str().unwrap_or("?")))
                                .collect();
                            data["backends"] = json!(arr);
                        }

                        // Dashboard expects `last_heartbeat` as ISO string with Z suffix
                        if let Some(ts) = data.get("last_heartbeat").and_then(|t| t.as_f64()) {
                            // Say which store answered and how old it is, so no
                            // reader has to infer it from the timestamp's
                            // precision.
                            data["last_heartbeat_source"] = json!("gossip-kv");
                            data["heartbeat_age_secs"] = json!((unix_now_f64() - ts).max(0.0) as i64);
                            let secs = ts as i64;
                            let dt = chrono::DateTime::from_timestamp(secs, 0)
                                .map(|d| d.to_rfc3339());
                            if let Some(iso) = dt {
                                data["last_heartbeat"] = json!(iso.replace("+00:00", "Z"));
                            }
                        }

                        // ip alias for dashboard compatibility
                        data["ip"] = data.get("ip_address").cloned().unwrap_or(json!(null));

                        // Declared harness policy — the row when there is one,
                        // otherwise the same fleet default the single-node
                        // route applies. Absent only when the table could not
                        // be read, and then `harness_policy_error` says so; a
                        // consumer never sees a default standing in for an error.
                        // Own the key: `id` above borrows `data`, and reading
                        // it here would hold that borrow across the writes.
                        let policy_key =
                            data.get("id").and_then(|i| i.as_str()).unwrap_or(&key).to_string();
                        match &harness_policies {
                            Ok(policies) => {
                                data["harness_policy"] = json!(policies
                                    .get(&policy_key)
                                    .cloned()
                                    .unwrap_or_else(crate::coordinator::harness_default_policy));
                            }
                            Err(e) => data["harness_policy_error"] = json!(e),
                        }
                        // What the node's harness holds (i227 fix 4): absent
                        // only when the query failed, never defaulted.
                        if let Some(holds) = task_holds.as_ref() {
                            data["tasks"] = holds.get(&policy_key).cloned().unwrap_or_else(|| json!({"running": 0, "queued": 0}));
                        }

                        // Companion telemetry fields (tier >= 4) — preserve from KV if present
                        // These are already in the KV data if heartbeat wrote them;
                        // no filtering needed, they pass through naturally.

                        // No VRAM → no GPU. Defensive at read time so a
                        // bad gpu_model already sitting in KV (written
                        // before the heartbeat clamp existed) still
                        // displays correctly without waiting for the next
                        // heartbeat to overwrite it.
                        clamp_gpu_model(&mut data);

                        live_ids.insert(key.clone());
                        nodes.push(data);
                    }
                }
            }
        }
    }

    // Fallback: if KV had no data, use gossip peers (exclude gateway itself)
    if nodes.is_empty() {
        let peers = state.gossip.alive_peers();
        for p in peers.iter().filter(|p| p.tier > 0) {
            nodes.push(json!({
                "id": p.node_id,
                "hostname": p.hostname,
                "status": if p.load < 0.9 { "online" } else { "busy" },
                "current_load": p.load,
                "tier": p.tier,
                "vram_gb": p.vram_gb,
                "running_backends": p.backends.iter()
                    .map(|(k, v)| (k.clone(), json!(v.model)))
                    .collect::<serde_json::Map<String, Value>>(),
                "capabilities": {"backends": p.backends.keys().collect::<Vec<_>>()},
            }));
        }
    }

    // Merge known-but-missing nodes from the persistent cluster_nodes table.
    // KV entries TTL-expire, so a node that stops heartbeating vanishes from
    // the live view above. The DB row survives — surface it as `offline` (with
    // last-known hardware + last_heartbeat) so an enrolled node never silently
    // disappears. `noo cluster restart-agent` (POST
    // /api/cluster/nodes/{node_id}/restart-agent) is the remote action on these.
    let db_rows = sqlx::query_as::<_, (
        String, String, Option<String>, i32, Option<String>,
        Option<f64>, Option<i32>, Option<f64>, Option<bool>,
        Option<Value>, Option<chrono::DateTime<chrono::Utc>>,
    )>(
        // 30-day window: a node not seen in a month is decommissioned, not
        // "temporarily offline" — don't resurrect ancient rows as cards.
        "SELECT node_id, hostname, ip_address, tier, gpu_model, \
                vram_gb, cpu_cores, ram_gb, is_arm, running_backends, last_heartbeat \
         FROM cluster_nodes \
         WHERE last_heartbeat IS NOT NULL \
           AND last_heartbeat > NOW() - INTERVAL '30 days' \
         ORDER BY node_id"
    )
    .fetch_all(&state.db)
    .await;

    // `.unwrap_or_default()` used to sit here: a database outage silently
    // DELETED every offline node from the listing, so the dashboard showed a
    // smaller, all-healthy cluster and an operator lost exactly the nodes they
    // needed to see. Surface the failure instead of shrinking the fleet.
    let (db_rows, offline_merge_error) = match db_rows {
        Ok(rows) => (rows, None),
        Err(e) => (
            Vec::new(),
            Some(format!(
                "offline nodes are missing from this list: cannot read \
                 cluster_nodes: {e}"
            )),
        ),
    };

    for (node_id, hostname, ip, tier, gpu_model, vram, cpu_cores, ram, is_arm, rb, last_hb) in db_rows {
        if live_ids.contains(&node_id) {
            continue; // already shown live
        }
        let backends: Vec<String> = rb
            .as_ref()
            .and_then(|v| v.as_object())
            .map(|m| m.iter().map(|(k, v)| format!("{}: {}", k, v.as_str().unwrap_or("?"))).collect())
            .unwrap_or_default();
        let (status, status_detail) = db_node_status(bus_up);
        let mut node = json!({
            "id": node_id,
            "hostname": hostname,
            "ip": ip.clone(),
            "ip_address": ip,
            "tier": tier,
            "gpu_model": gpu_model,
            "vram_gb": vram.unwrap_or(0.0),
            "cpu_cores": cpu_cores,
            "ram_gb": ram,
            // NULL stays null — "we never learned this node's architecture" is
            // not the same claim as "it is x86", and a consumer that ships an
            // image based on the difference must see the difference.
            "is_arm": is_arm,
            "backends": backends,
            "running_backends": rb.unwrap_or_else(|| json!({})),
            "status": status,
            "status_detail": status_detail,
            "last_heartbeat": last_hb.map(|t| t.to_rfc3339().replace("+00:00", "Z")),
            "last_heartbeat_source": "database",
            "heartbeat_age_secs": last_hb.map(|t| (chrono::Utc::now() - t).num_seconds().max(0)),
        });
        clamp_gpu_model(&mut node);
        nodes.push(node);
    }

    // Role capabilities: what each node serves, DERIVED from its role
    // placements + its heartbeat (`role_capability`). The one place this is
    // computed; `noo cluster status/show`, the UI and routing all read it.
    // A failed read leaves the field off rather than claiming "serves nothing".
    if let Ok(facts) = crate::role_capability::all_facts(&state.db).await {
        for n in nodes.iter_mut() {
            let id = n.get("id").and_then(|i| i.as_str()).unwrap_or("").to_string();
            let mine: Vec<crate::role_capability::PlacementFact> = facts.iter().filter(|f| f.node_id == id).cloned().collect();
            let caps = crate::role_capability::derive(n, &mine);
            n["capabilities_summary"] = json!(crate::role_capability::summary(&caps));
            n["role_capabilities"] = json!(caps);
        }
    }

    (nodes, nodes_list_error(bus_up, offline_merge_error))
}

/// What the gateway says when its bus is down and the node list comes from
/// the database alone.
pub(crate) const NODES_BUS_DOWN: &str =
    "the gateway is not connected to NATS: live node state is unavailable, so every node shows its last record from the database (noo stack start brings the bus back)";

/// A database-only node's status. With the bus up, a node missing from KV
/// has stopped heartbeating: `offline`. With the bus down, nothing is known
/// about any node: `unknown`, saying why, never a fleet-wide `offline`.
fn db_node_status(bus_up: bool) -> (&'static str, Value) {
    if bus_up {
        ("offline", Value::Null)
    } else {
        ("unknown", json!(NODES_BUS_DOWN))
    }
}

/// The list's `error`: the bus being down comes first (it explains every
/// node), then a database read failure.
fn nodes_list_error(bus_up: bool, db_error: Option<String>) -> Option<String> {
    match (bus_up, db_error) {
        (true, e) => e,
        (false, None) => Some(NODES_BUS_DOWN.to_string()),
        (false, Some(e)) => Some(format!("{NODES_BUS_DOWN}; {e}")),
    }
}

/// Count nodes by the `status` string `collect_cluster_nodes` assigned.
fn count_status(nodes: &[Value], want: &str) -> usize {
    nodes
        .iter()
        .filter(|n| n.get("status").and_then(|s| s.as_str()) == Some(want))
        .count()
}

/// Cluster-wide counts derived from one node list, so every endpoint that
/// reports them reports the same numbers.
///
/// `total_nodes` and `offline` become `null` when the offline merge failed:
/// both are understated by an unknown amount in that case, and an understated
/// total is the failure mode this audit exists to remove. `online` / `busy` /
/// `unknown` stay real — they are derived wholly from the live sources.
fn node_stats(nodes: &[Value], offline_merge_error: Option<&str>) -> Value {
    let online = count_status(nodes, "online");
    let busy = count_status(nodes, "busy");
    let unknown = count_status(nodes, "unknown");
    let offline = count_status(nodes, "offline");

    match offline_merge_error {
        None => json!({
            "total_nodes": nodes.len(),
            "online": online,
            "busy": busy,
            "unknown": unknown,
            "offline": offline,
        }),
        Some(err) => json!({
            "total_nodes": Value::Null,
            "online": online,
            "busy": busy,
            "unknown": unknown,
            "offline": Value::Null,
            "error": err,
        }),
    }
}

/// List all cluster nodes — dashboard-expected format.
pub(crate) async fn cluster_nodes(State(state): State<Arc<AppState>>) -> AppJson {
    let (mut nodes, offline_merge_error) = collect_cluster_nodes(&state).await;
    let stats = node_stats(&nodes, offline_merge_error.as_deref());
    // Control calls by transport since this gateway started, per node: the
    // number the "outbound-only" gate (i131 phase 3) reads. Zeros for a node
    // this gateway has not called.
    for n in nodes.iter_mut() {
        if let Some(id) = n.get("id").and_then(Value::as_str).map(str::to_string) {
            n["control_calls"] = crate::node_rpc::counts_json(&id);
            // The latest call for this node the pin refused (i1174), for
            // verify's `node identity` row; absent when none in ten minutes.
            if let Some(m) = crate::node_pin::last_mismatch(&id) {
                n[crate::node_pin::MISMATCH_FIELD] = m;
            }
        }
    }

    Json(json!({
        "nodes": nodes,
        "stats": stats,
        "error": offline_merge_error,
        // The release this gateway was started for (the launcher's
        // NOO_IMAGE_TAG): a `noo cluster verify` run on a node compares its
        // agents with THIS, not with whatever its own binary was built for.
        "stack_tag": stack_tag_of(std::env::var(crate::addon_registry::STACK_ENV).ok()),
    }))
}

/// The stack tag to report, `null` when the launcher set none.
fn stack_tag_of(raw: Option<String>) -> Option<String> {
    raw.map(|t| t.trim().to_string()).filter(|t| !t.is_empty())
}

#[cfg(test)]
mod stack_tag_tests {
    #[test]
    fn the_nodes_list_says_which_release_the_gateway_runs() {
        assert_eq!(super::stack_tag_of(Some(" v0.6.24 ".into())).as_deref(), Some("v0.6.24"));
        assert_eq!(super::stack_tag_of(Some(String::new())), None, "unset in compose reads as none, not as an empty tag");
        assert_eq!(super::stack_tag_of(None), None);
        let own = crate::test_src::own_code(include_str!("cluster.rs"));
        let body = crate::test_src::fn_body(&own, "pub(crate) async fn cluster_nodes(");
        assert!(body.contains("\"stack_tag\": stack_tag_of(std::env::var(crate::addon_registry::STACK_ENV).ok())"));
    }
}

/// Annotate a backend list with the two facts an idle-scaledown decision
/// needs and the payload never carried.
///
/// - `pinned` — the fleet DECLARED this backend should be running
///   (`noo_backend_placements.desired_state = 'running'`). Stopping one is
///   pointless and harmful: the node-agent's desired-state reconciler starts
///   it straight back up, so all an automated scaledown achieves is a flap.
///   This is the real, sourced meaning of the `pinned` field the heartbeat
///   `idle_scaledown` action has always read and nothing ever wrote.
/// - `last_inference_ts` — Unix seconds of the most recent completion
///   attributed to this `(node_id, backend)` in `noo_token_usage`, the one
///   place the gateway records that a backend actually served something
///   (`usage.rs`). **Absent** when there is no such row — which means "not
///   known to have served anything", NOT "idle since forever". Consumers must
///   treat absence as unknown; see `heartbeat_actions::action_idle_scaledown`.
///
/// Both lookups are best-effort: a failed query annotates nothing rather than
/// failing the listing, because this endpoint is also the dashboard's.
async fn annotate_backend_activity(state: &AppState, backends: &mut [Value]) {
    let pinned: std::collections::HashSet<(String, String)> =
        crate::repo::cluster::placements_desired_running(&state.db)
            .await
            .unwrap_or_default()
            .into_iter()
            .collect();

    // Runtime API, not the `query!` macro: `noo_token_usage` postdates the
    // offline cache and is written the same way in `usage.rs`.
    let usage: Vec<(Option<String>, String, chrono::DateTime<chrono::Utc>)> = sqlx::query_as(
        "SELECT node_id, backend, MAX(ts) FROM noo_token_usage \
         WHERE ts > now() - interval '30 days' GROUP BY node_id, backend",
    )
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    let last_seen: std::collections::HashMap<(String, String), i64> = usage
        .into_iter()
        .filter_map(|(node, backend, ts)| node.map(|n| ((n, backend), ts.timestamp())))
        .collect();

    for b in backends.iter_mut() {
        let node = b.get("node_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let bt = b
            .get("backend_type")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let key = (node, bt);
        b["pinned"] = json!(pinned.contains(&key));
        if let Some(ts) = last_seen.get(&key) {
            b["last_inference_ts"] = json!(ts);
        }
    }
}

/// List running backends across all nodes
pub(crate) async fn cluster_backends(State(state): State<Arc<AppState>>) -> AppJson {
    let mut backends: Vec<Value> = Vec::new();
    let mut seen = std::collections::HashSet::new();

    // Primary source: NATS KV heartbeat data (has running_backends from all nodes)
    if let Ok(kv) = state.js.get_key_value("mesh_nodes").await {
        use tokio_stream::StreamExt;
        if let Ok(keys) = kv.keys().await {
            let keys: Vec<String> = keys.filter_map(|k| k.ok()).collect().await;
            for key in keys {
                if key == "gateway" { continue; }
                if let Ok(Some(entry)) = kv.get(&key).await {
                    if let Ok(data) = serde_json::from_slice::<Value>(&entry) {
                        let hostname = data.get("hostname").and_then(|h| h.as_str()).unwrap_or(&key);
                        // the key the heartbeat stores; null when unreported
                        let load = data.get("current_load").and_then(|l| l.as_f64());
                        if let Some(rb) = data.get("running_backends").and_then(|r| r.as_object()) {
                            for (bt, model_val) in rb {
                                let model = model_val.as_str().unwrap_or("?");
                                let sig = format!("{}:{}:{}", key, bt, model);
                                if seen.insert(sig) {
                                    backends.push(json!({
                                        "node_id": key,
                                        "backend": bt,
                                        "backend_type": bt,
                                        "model": model,
                                        "status": "running",
                                        "hostname": hostname,
                                        "load": load,
                                    }));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Fallback: gossip peers (for nodes not yet in NATS KV)
    for p in &state.gossip.alive_peers() {
        for (bt, info) in &p.backends {
            let sig = format!("{}:{}:{}", p.node_id, bt, info.model);
            if seen.insert(sig) {
                backends.push(json!({
                    "node_id": p.node_id,
                    "backend": bt,
                    "backend_type": bt,
                    "model": info.model,
                    "url": info.url,
                    "status": "running",
                    "hostname": p.hostname,
                    "load": p.load,
                }));
            }
        }
    }

    annotate_backend_activity(&state, &mut backends).await;

    // Build grouped view
    let mut grouped: serde_json::Map<String, Value> = serde_json::Map::new();
    for b in &backends {
        let bt = b.get("backend_type").and_then(|v| v.as_str()).unwrap_or("unknown");
        let entry = grouped.entry(bt.to_string()).or_insert(json!({"name": bt, "replicas": 0, "nodes": []}));
        if let Some(count) = entry.get("replicas").and_then(|v| v.as_u64()) {
            entry["replicas"] = json!(count + 1);
        }
        if let Some(arr) = entry.get_mut("nodes").and_then(|v| v.as_array_mut()) {
            arr.push(json!({"node_id": b.get("node_id"), "model": b.get("model")}));
        }
    }

    Json(json!({"backends": backends, "grouped": grouped}))
}

/// Where nvidia-exporter announces itself while it serves (compose: the
/// `prometheus-sd` tmpfs volume, mounted READ-ONLY here; the exporter writes
/// `nvidia-exporter.json` once it is bound and removes it on SIGTERM, see
/// docker/nvidia-smi-exporter.py). Prometheus reads the same file (file_sd).
pub(crate) const EXPORTER_ANNOUNCE_DIR: &str = "/run/noo-prom-sd";
pub(crate) const EXPORTER_ANNOUNCEMENT: &str = "nvidia-exporter.json";
const EXPORTER_DEFAULT_URL: &str = "https://nvidia-exporter:9400/metrics";

/// What the controller's own GPU exporter gave.
#[derive(Debug)]
pub(crate) enum ExporterGpus {
    /// Not fetched: the default exporter has not announced itself, so there
    /// is no container behind its name (a CPU-only controller). Asking would
    /// send `nvidia-exporter` to the host's resolver: Docker's DNS forwards a
    /// name it cannot answer. The console's Observability panel polls this
    /// every 15 s and a kiosk can show it all day.
    NotAnnounced,
    /// The exporter answered 2xx: its GPUs.
    Scraped(Vec<Value>),
    /// It answered, but not usefully (non-2xx, or a cut-off body).
    Failed(String),
    /// No answer at all (connect or name failure).
    Unreachable,
}

/// The URL the GPU route asks: NVIDIA_EXPORTER_URL / `services.nvidia_exporter_url`
/// when set, else the compose default.
pub(crate) fn exporter_url(configured: &str) -> String {
    let c = configured.trim();
    if c.is_empty() { EXPORTER_DEFAULT_URL.to_string() } else { c.to_string() }
}

/// Whether `url` names the controller's OWN exporter container (the compose
/// service `nvidia-exporter`, or its `<prefix>-nvidia-exporter` container
/// name), which exists only while the exporter runs. Decided by the HOST, not
/// by where the URL came from: rc.5 decided by source, and every install's
/// noomesh.yaml (seeded byte-for-byte from noomesh.yaml.example, which set
/// this key to the compose default) made the default look operator-set, so
/// the gate never applied. A URL that does not parse is treated as ours
/// (no fetch without an announcement): failing closed costs a GPU tile,
/// failing open costs a lookup every 15 s.
pub(crate) fn names_our_exporter(url: &str) -> bool {
    match reqwest::Url::parse(url).ok().and_then(|u| u.host_str().map(str::to_ascii_lowercase)) {
        Some(h) => !h.contains('.') && (h == "nvidia-exporter" || h.ends_with("-nvidia-exporter")),
        None => true,
    }
}

/// Fetch the exporter, but only when it can be there: a URL naming our own
/// exporter container is fetched only while its announcement exists. An
/// operator URL pointing anywhere else is their target, fetched as configured.
pub(crate) async fn read_exporter(client: &reqwest::Client, url: &str, announce_dir: &std::path::Path) -> ExporterGpus {
    if names_our_exporter(url) && !announce_dir.join(EXPORTER_ANNOUNCEMENT).is_file() {
        return ExporterGpus::NotAnnounced;
    }
    match client.get(url).timeout(std::time::Duration::from_secs(5)).send().await {
        Ok(resp) if resp.status().is_success() => {
            // A cut-off scrape is an error, never "no GPUs" (i460).
            match crate::upstream_body::text_2xx(resp, "nvidia-exporter").await {
                Ok(body) => ExporterGpus::Scraped(parse_prometheus_gpu_metrics(&body)),
                Err(e) => ExporterGpus::Failed(e),
            }
        }
        Ok(resp) => ExporterGpus::Failed(format!("nvidia-exporter returned {}", resp.status())),
        Err(_) => ExporterGpus::Unreachable,
    }
}

/// GPU metrics — the controller's own nvidia-exporter when it is running
/// (it has announced itself), else the node agents' `/gpu` (gossip).
pub(super) async fn cluster_gpu_metrics(State(state): State<Arc<AppState>>) -> AppJson {
    // The exporter refuses to serve without mTLS (docker/nvidia-smi-exporter.py),
    // so a plaintext default was a URL that could never answer.
    let url = exporter_url(&crate::config::env_or_yaml("NVIDIA_EXPORTER_URL", |c| c.services.nvidia_exporter_url.clone(), ""));
    let announce_dir = std::path::Path::new(EXPORTER_ANNOUNCE_DIR);

    match read_exporter(&crate::tls::cluster_client(), &url, announce_dir).await {
        ExporterGpus::Scraped(mut gpus) => {
            // The exporter is the controller's own, so these GPUs belong
            // to the controller node. Name it: the kiosk (and anything
            // else) joins GPU ↔ node on `node_id`/`hostname`, and until
            // 2026-09-12 neither path carried them.
            let (self_id, self_host) = controller_identity();
            for g in gpus.iter_mut() {
                if let Value::Object(m) = g {
                    m.entry("node_id").or_insert(json!(self_id));
                    m.entry("hostname").or_insert(json!(self_host));
                }
            }
            Json(json!({"gpus": gpus}))
        }
        ExporterGpus::Failed(e) => Json(json!({"error": e, "gpus": []})),
        ExporterGpus::NotAnnounced | ExporterGpus::Unreachable => {
            // Fallback: proxy to node agents' /gpu endpoint
            let agents = all_node_agents(&state).await;
            let mut all_gpus = Vec::new();
            let mut unreachable = Vec::new();
            for (node_id, agent_url, hostname) in &agents {
                let link = crate::node_link::NodeLink::for_base(agent_url);
                match node_gpu(&link, node_id, hostname, all_gpus.len()).await {
                    Ok(Some(gpu)) => all_gpus.push(gpu),
                    Ok(None) => {}
                    // A node whose /gpu could not be read is named, never
                    // shown as a node with no GPU (i460).
                    Err(error) => unreachable.push(json!({"node_id": node_id, "hostname": hostname, "error": error})),
                }
            }
            Json(json!({"gpus": all_gpus, "unreachable": unreachable, "source": if all_gpus.is_empty() { "none" } else { "node_agent" }}))
        }
    }
}

/// The controller's own node identity, for telemetry that is sampled
/// locally (the nvidia-exporter path above) and therefore never passed
/// through a node-agent that would have named itself. `NOO_CONTROLLER_NODE_ID`
/// is what the self-node lane registers under; the hostname falls back to
/// the container's, which is at least stable per deployment.
fn controller_identity() -> (String, String) {
    let host = std::env::var("NOO_CONTROLLER_HOSTNAME")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("HOSTNAME").ok().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| "controller".to_string());
    let id = crate::self_node::self_node_id().unwrap_or_else(|| host.clone());
    (id, host)
}

/// One node agent's `/gpu`, in the shape the GPU tiles read: `None` when the
/// node reports no GPU (`available` not true), `Err` when its answer could
/// not be had or read.
async fn node_gpu(link: &crate::node_link::NodeLink, node_id: &str, hostname: &str, index: usize) -> Result<Option<Value>, String> {
    let resp = link
        .request(reqwest::Method::GET, "/gpu")
        .timeout(std::time::Duration::from_secs(3))
        .send()
        .await
        .map_err(|e| format!("node {node_id}: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("node {node_id} answered HTTP {}", resp.status().as_u16()));
    }
    let data = crate::upstream_body::json_2xx(resp, &format!("node {node_id}")).await?;
    if data.get("available").and_then(|v| v.as_bool()) != Some(true) {
        return Ok(None);
    }
    let gpu_model = data.get("gpu_model").and_then(|v| v.as_str()).unwrap_or("GPU");
    // Each of these was `.unwrap_or(0.0)`: a field the
    // node-agent omitted or renamed rendered as a real
    // reading of 0 °C / 0 W / 0% utilization. "0%
    // utilization" is not cosmetic — it is an input to
    // placement decisions and to the operator's read of
    // whether a GPU is busy. An absent metric is now
    // null, which consumers can render as "—" instead
    // of as an idle, ice-cold GPU.
    Ok(Some(json!({
        // The GPU's MODEL, not the machine it is in.
        // This was `hostname`, so every tile on this
        // path was labelled with its own host — and
        // since the tile already shows the node, an
        // operator saw "host3 host3" and "host8
        // host8" (the two spellings being node_id and
        // hostname) and read one machine as two.
        // `gpu_model` was already being read two lines
        // up and then ignored. Where the node-agent
        // reports no model it is "GPU", which is
        // uninformative but true; the hostname here
        // was informative and false.
        "name": gpu_model,
        "node_id": node_id,
        "hostname": hostname,
        "gpu_model": gpu_model,
        "index": index.to_string(),
        "temperature": metric_or_null(&data, "temperature_c"),
        "memory_used": metric_or_null(&data, "memory_used_mb"),
        "power": metric_or_null(&data, "power_draw_w"),
        "utilization": metric_or_null(&data, "gpu_utilization_percent"),
    })))
}

/// Read one numeric telemetry field, returning JSON `null` when it is absent
/// or not a number — never a substituted `0.0`.
///
/// A missing measurement and a measurement of zero are different facts. The
/// previous `.and_then(as_f64).unwrap_or(0.0)` conflated them, so a renamed
/// node-agent field became "0 °C, 0 W, 0% used".
fn metric_or_null(data: &Value, key: &str) -> Value {
    match data.get(key).and_then(|v| v.as_f64()) {
        Some(n) => json!(n),
        None => Value::Null,
    }
}

/// Parse Prometheus text-format GPU metrics from nvidia-exporter.
///
/// Handles lines like:
///   nvidia_gpu_temperature_celsius{gpu="0",name="NVIDIA RTX 4090"} 45.0
///
/// Groups metrics by GPU index and returns a Vec of per-GPU JSON objects.
fn parse_prometheus_gpu_metrics(text: &str) -> Vec<Value> {
    use std::collections::HashMap;

    // Accumulate metrics per GPU index
    let mut gpus: HashMap<String, serde_json::Map<String, Value>> = HashMap::new();

    for line in text.lines() {
        let line = line.trim();
        // Skip comments and empty lines
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        // Split into metric+labels and value: "metric_name{labels} value"
        let (metric_part, value_str) = match line.rsplit_once(' ') {
            Some((m, v)) => (m.trim(), v.trim()),
            None => continue,
        };

        let value: f64 = match value_str.parse() {
            Ok(v) => v,
            Err(_) => continue,
        };

        // Parse metric name and labels
        let (metric_name, labels) = if let Some(brace_start) = metric_part.find('{') {
            let name = &metric_part[..brace_start];
            let label_str = metric_part[brace_start..]
                .trim_start_matches('{')
                .trim_end_matches('}');
            let labels = parse_prometheus_labels(label_str);
            (name, labels)
        } else {
            (metric_part, HashMap::new())
        };

        // Only process nvidia_gpu_* metrics that have a gpu label
        if !metric_name.starts_with("nvidia_gpu") {
            continue;
        }
        let gpu_index = match labels.get("gpu") {
            Some(idx) => idx.clone(),
            None => continue,
        };

        let entry = gpus.entry(gpu_index.clone()).or_insert_with(|| {
            let mut m = serde_json::Map::new();
            m.insert("index".into(), json!(gpu_index));
            if let Some(name) = labels.get("name") {
                m.insert("name".into(), json!(name));
            }
            m
        });

        // Map metric names to JSON field names
        // Frontend (observe.js) expects: temperature, memory_used, power, utilization
        let field = match metric_name {
            "nvidia_gpu_temperature_celsius" => "temperature",
            "nvidia_gpu_power_watts" => "power",
            "nvidia_gpu_memory_used_bytes" => "memory_used",
            "nvidia_gpu_memory_total_bytes" => "memory_total",
            "nvidia_gpu_utilization_pct" => "utilization",
            "nvidia_gpu_fan_speed_pct" => "fan_speed_pct",
            "nvidia_gpu_clock_mhz" => "clock_mhz",
            "nvidia_gpu_memory_clock_mhz" => "memory_clock_mhz",
            "nvidia_gpu_power_limit_watts" => "power_limit_watts",
            "nvidia_gpu_pcie_tx_bytes" => "pcie_tx_bytes",
            "nvidia_gpu_pcie_rx_bytes" => "pcie_rx_bytes",
            other => {
                // Strip nvidia_gpu_ prefix for unknown metrics
                other.strip_prefix("nvidia_gpu_").unwrap_or(other)
            }
        };

        // Convert bytes → MB for memory fields (observe.js does /1024 to get GB)
        let converted = if field == "memory_used" || field == "memory_total" {
            value / (1024.0 * 1024.0)
        } else {
            value
        };
        entry.insert(field.into(), json!(converted));

        // Also store the GPU name from labels if not set yet
        if !entry.contains_key("name") {
            if let Some(name) = labels.get("name") {
                entry.insert("name".into(), json!(name));
            }
        }
    }

    // Sort by GPU index and return
    let mut result: Vec<(String, serde_json::Map<String, Value>)> =
        gpus.into_iter().collect();
    result.sort_by(|a, b| {
        let a_idx: i64 = a.0.parse().unwrap_or(999);
        let b_idx: i64 = b.0.parse().unwrap_or(999);
        a_idx.cmp(&b_idx)
    });

    result.into_iter().map(|(_, m)| Value::Object(m)).collect()
}

/// Parse Prometheus label string like: gpu="0",name="NVIDIA RTX 4090"
fn parse_prometheus_labels(label_str: &str) -> std::collections::HashMap<String, String> {
    let mut labels = std::collections::HashMap::new();
    // State machine: handle commas inside quoted values
    let mut key = String::new();
    let mut val = String::new();
    let mut in_val = false;
    let mut in_quotes = false;

    for ch in label_str.chars() {
        match ch {
            '=' if !in_val && !in_quotes => {
                in_val = true;
            }
            '"' if in_val => {
                in_quotes = !in_quotes;
                if !in_quotes {
                    // End of quoted value
                    labels.insert(key.trim().to_string(), val.clone());
                    key.clear();
                    val.clear();
                    in_val = false;
                }
            }
            ',' if !in_quotes => {
                // If we have an unquoted value pending, store it
                if in_val && !val.is_empty() {
                    labels.insert(key.trim().to_string(), val.trim().to_string());
                    key.clear();
                    val.clear();
                    in_val = false;
                }
            }
            _ if in_val => {
                val.push(ch);
            }
            _ => {
                key.push(ch);
            }
        }
    }
    // Handle trailing unquoted value
    if in_val && !val.is_empty() {
        labels.insert(key.trim().to_string(), val.trim().to_string());
    }

    labels
}

// ── Shared helpers ──────────────────────────────────────────────────

// The agent address, the client and the credential for every controller ->
// node call live in `crate::node_link` (`NodeLink::for_node`); the
// credential decision itself is `crate::node_agent_auth`.
// The per-agent bearer decision is `crate::node_agent_auth::header_for`: no
// bearer for an agent that reports `controller_leaf_only`, the legacy bearer
// below for one that has not said.

/// The credential choice, with no environment in it so it can be tested.
///
/// The only bearer the gateway ever sends an agent is the static
/// `NOO_NODE_AGENT_TOKEN`. There is NO minted fallback: the v1 cluster token
/// (`mint_cluster_token`) is refused by every agent, and a v2 token is bound
/// to a request that does not exist yet where this is called. An agent that
/// has not reported `controller_leaf_only` and has no static token gets no
/// bearer; the gateway's leaf authenticates the handshake, and
/// `node_agent_auth::header_for` logs the decision. The fleet and controller
/// secrets are not parameters because they are not options.
pub(crate) fn node_agent_bearer(static_token: Option<&str>) -> Option<String> {
    static_token.filter(|t| !t.is_empty()).map(|t| format!("Bearer {t}"))
}

#[cfg(test)]
mod node_agent_auth_tests {
    use super::*;

    #[test]
    fn the_static_token_is_the_only_bearer() {
        assert_eq!(node_agent_bearer(Some("abc")), Some("Bearer abc".into()));
    }

    #[test]
    fn no_v1_token_is_ever_minted_for_an_agent() {
        // Without a static token there is no bearer at all: not a v1
        // `<actor>:<ts>:<hmac>`, not anything signed with a shared secret.
        assert_eq!(node_agent_bearer(None), None);
        assert_eq!(node_agent_bearer(Some("")), None);
        // ...and the function cannot even be handed a secret to sign with.
        let src = include_str!("cluster.rs");
        let own = crate::test_src::own_code(src);
        let body = crate::test_src::fn_body(&own, "pub(crate) fn node_agent_bearer(");
        assert!(!body.contains(&["mint_cluster", "_token"].concat()), "the fallback is back: {body}");
    }
}

/// INTERNAL ONLY. Never send the result to an agent or the gateway: v1 cluster
/// tokens are refused everywhere (`cluster_token_v1_refused`). It exists for
/// the v2-admission path's internal re-mint (`auth.rs`), the browser door's
/// own-key bearer (`routes/ui.rs`) and tests. A controller->agent credential
/// is `node_agent_auth::header_for`, which never calls this
/// (`node_agent_auth::tests::no_agent_credential_path_mints_a_v1_token`).
///
/// Mint a cluster-HMAC time-bearer token: `<actor>:<ts>:<hmac64>` with the
/// FULL 64-hex HMAC-SHA256 signature over `"actor:ts"`.
///
/// Width contract (2026-08 seam fix): the Go node-agent verifier
/// (internal/auth/middleware.go) only accepts the full 64-hex signature, so
/// every node-agent-bound token must be full-width. The gateway's own
/// verifier (auth.rs verify_cluster_token) accepts 32 or 64, so gateway →
/// gateway loopback keeps working too. Do NOT truncate to 32 here — that
/// was the bug that made HMAC fallback auth to node-agents never succeed.
pub(crate) fn mint_cluster_token(actor: &str, secret: &str, ts: u64) -> Option<String> {
    let message = format!("{actor}:{ts}");
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).ok()?;
    mac.update(message.as_bytes());
    let hmac_hex = hex::encode(mac.finalize().into_bytes());
    Some(format!("{actor}:{ts}:{hmac_hex}"))
}

// `cluster_hmac_auth_header` (a controller-secret HMAC for gateway
// self-calls) is gone: its last callers were the heartbeat,
// operator_alert (both in-process since #655) and the caller-less
// `mcp-local` dispatch, which was unreachable once the loopback MCP listener
// was removed. A gateway that needs its own handler calls it in process.
// `mcp_local::tests::no_gateway_code_signs_a_self_call_with_the_controller_secret`
// keeps it gone.

// ── Node-agent proxy handlers ──────────────────────────────────────

/// Restart a node's agent by proxying to its `/restart` endpoint.
///
/// POST /api/cluster/nodes/{node_id}/restart-agent
async fn restart_node_agent(
    State(state): State<Arc<AppState>>,
    Path(node_id): Path<String>,
) -> AppResult {
    restart_agent_via_rail(&state, &node_id)
        .await
        .map_err(AppError::Internal)?;
    Ok(Json(json!({
        "status": "ok",
        "message": format!("Restart triggered on {node_id}"),
    })))
}

/// Ask a node's agent to restart ITSELF, over the agent HTTP rail.
///
/// This is the ONLY remote restart the mesh has. It needs the agent to be
/// answering — which is the case the autonomy `node_dispatch_health`
/// evaluator uses it for (an agent that heartbeats but whose JetStream
/// consumer is unbound). A node whose agent is DOWN cannot be reached this
/// way, and there is no second lane: the controller→node SSH lane was
/// removed 2026-09-11. That case raises an operator alert instead
/// (`autonomy_evaluators::node_agent_revive_instructions`).
pub(crate) async fn restart_agent_via_rail(
    state: &AppState,
    node_id: &str,
) -> Result<(), String> {
    let link = crate::node_link::NodeLink::for_node(state, node_id)
        .await
        .map_err(|e| e.to_string())?;
    tracing::info!(node_id = %node_id, url = %link.base(), "restarting node agent");

    let req = link.request(reqwest::Method::POST, "/restart");

    match req.send().await {
        Ok(resp) if resp.status().is_success() => Ok(()),
        Ok(resp) => {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            Err(format!("Node agent returned {status}: {body}"))
        }
        Err(e) => {
            tracing::error!(node_id = %node_id, error = %e, "restart agent failed");
            Err(format!("Failed to contact node agent: {e}"))
        }
    }
}

/// GET /api/cluster/nodes/{node_id}/control-probe
///
/// One `health` round trip over the bus, for `noo cluster verify`'s "control
/// over bus" row. Never falls back to HTTPS: the point is to learn whether
/// the BUS works. A node that does not advertise `nats_rpc` answers
/// `checked: false` (the row reads NOT CHECKED, never ok).
async fn control_probe(
    State(state): State<Arc<AppState>>,
    caller: Option<axum::Extension<crate::auth::ClusterNode>>,
    _op: crate::authz::OperatorOrInternal,
    Path(node_id): Path<String>,
) -> AppResult {
    if caller.is_some() {
        return Err(AppError::Forbidden("a node may not probe the controller's control paths".into()));
    }
    let link = crate::node_link::NodeLink::for_node(&state, &node_id).await?;
    Ok(Json(link.probe_bus().await))
}

/// Proxy an artifact pull to a node's `/pull` endpoint.
///
/// POST /api/cluster/nodes/{node_id}/pull
///
/// The body travels verbatim (`{kind, image, image_id?, remove_container?}`);
/// the agent fetches the digest-verified tar from the model-cache data plane
/// and `docker load`s it. SYNCHRONOUS on purpose — the caller is an operator
/// command that wants the real outcome, and a multi-GB tar over the LAN takes
/// minutes, so this request (alone) overrides the shared client's timeout.
async fn pull_node_artifact(
    State(state): State<Arc<AppState>>,
    caller: Option<axum::Extension<crate::auth::ClusterNode>>,
    Path(node_id): Path<String>,
    Json(body): Json<Value>,
) -> AppResult {
    // Same per-node authz as desired_config_get (landed
    // with step 9): a NODE-token caller may trigger a pull on itself and
    // nowhere else — with the fleet-wide cluster secret, one
    // compromised node must not be able to command image loads across the
    // fleet. Operator callers (JWT — no ClusterNode extension) are
    // unaffected: this route exists FOR `noo cluster sync-images`.
    if let Some(axum::Extension(crate::auth::ClusterNode(caller_node, _))) = caller {
        if caller_node != node_id {
            tracing::warn!(caller = %caller_node, requested = %node_id, "pull_cross_node_denied");
            return Err(AppError::Forbidden(format!(
                "node {caller_node} may not trigger artifact pulls on {node_id}"
            )));
        }
    }
    let link = crate::node_link::NodeLink::for_node(&state, &node_id).await?;
    tracing::info!(node_id = %node_id, url = %link.base(), body = %body, "proxying artifact pull");

    let req = link
        .request(reqwest::Method::POST, "/pull")
        .timeout(std::time::Duration::from_secs(2700))
        .json(&body);

    match req.send().await {
        Ok(resp) => {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            let parsed: Value =
                serde_json::from_str(&text).unwrap_or_else(|_| json!({"detail": text}));
            if status.is_success() {
                Ok(Json(parsed))
            } else {
                Err(AppError::Upstream(format!(
                    "Node agent /pull returned {}: {}",
                    status.as_u16(),
                    parsed["detail"].as_str().unwrap_or(&text)
                )))
            }
        }
        Err(e) => {
            tracing::error!(node_id = %node_id, error = %e, "artifact pull proxy failed");
            Err(AppError::Upstream(format!("Failed to contact node agent: {e}")))
        }
    }
}

#[derive(Deserialize)]
struct CleanRequest {
    #[serde(default)]
    remove_folder: bool,
    /// Also remove the stack's images (`noo cluster clean --deep`).
    #[serde(default)]
    deep: bool,
}

/// Clean a node by proxying to its `/clean` endpoint.
///
/// POST /api/cluster/nodes/{node_id}/clean
///
/// Body `{"deep": bool, "remove_folder": bool}`, both forwarded to the agent.
///
/// CLEANS, and nothing else. It used to also delete the node's
/// `cluster_nodes` row and purge its `mesh_nodes` entry — a decommission
/// nobody asked for: `noo cluster clean` documents "remove this stack's
/// containers", the node kept running, and it dropped out of the cluster
/// until its next heartbeat re-registered it. It also dropped `deep`, so
/// `--deep` never removed an image. Taking a node out is its own verb:
/// `noo cluster teardown-node` (dismantle, verify silence, forget) or
/// `noo cluster forget` (a dead node's row, KV entry and enrollments).
async fn clean_node(
    State(state): State<Arc<AppState>>,
    Path(node_id): Path<String>,
    body: Option<Json<CleanRequest>>,
) -> AppResult {
    let link = crate::node_link::NodeLink::for_node(&state, &node_id).await?;
    let (remove_folder, deep) = body.map(|b| (b.remove_folder, b.deep)).unwrap_or((false, false));

    tracing::info!(node_id = %node_id, url = %link.base(), remove_folder, deep, "cleaning node");

    let req = link
        .request(reqwest::Method::POST, "/clean")
        .json(&json!({"remove_folder": remove_folder, "deep": deep}));

    match req.send().await {
        Ok(resp) if resp.status().is_success() => {
            // An unreadable answer is an error, never a bare `{"status":"ok"}`.
            let mut result = crate::upstream_body::json_2xx(resp, &format!("node {node_id}"))
                .await
                .map_err(AppError::Upstream)?;
            result["status"] = json!("ok");
            tracing::info!(node_id = %node_id, "node cleaned");
            Ok(Json(result))
        }
        Ok(resp) => {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            Err(AppError::Upstream(format!("Node agent returned {status}: {body}")))
        }
        Err(e) => {
            tracing::error!(node_id = %node_id, error = %e, "clean node failed");
            Err(AppError::Upstream(format!("Failed to contact node agent: {e}")))
        }
    }
}

/// Operator hold on a node's GPU: an owned lease. The node's GPU backends
/// are drained (nothing new routed or admitted; what runs finishes) and then
/// paused, and stay paused (no automatic resume) until a release that quotes
/// the lease. For handing the GPU to work outside noomesh that will not
/// start while the GPU is occupied (noomesh-internal i163 parts C and D).
///
/// POST /api/cluster/nodes/{node_id}/gpu/hold — body `{reason?, operation_id?,
/// owner?, workload?, purpose?, for_secs?, mode?: drain|immediate, timeout_secs?, force?}`. Operator only;
/// audited (`node_gpu_hold`, with the lease and whether it was a force).
///
/// - `operation_id` names the caller's operation; the answer's
///   `gpu_contention.lease` carries it with the node's `generation`, which
///   the release must quote. **A body with no `operation_id` is a legacy
///   hold** (an older CLI): mode immediate and a force, audited `legacy`.
/// - `mode` defaults to `drain`: the node's lanes leave routing at once,
///   the agent closes admission on its GPU backends and waits up to
///   `timeout_secs` (default 120, max 900) for them to go idle before it
///   stops them. A drain that times out aborts the hold (409
///   `drain_timeout`, status `needs_attention`, the counts still in flight):
///   nothing is stopped, nothing is cut. `immediate` is the old behaviour
///   (stop after a 30 s grace, requests in flight included): for emergencies.
/// - `force: true` takes over a hold owned by another operation (409
///   `held_by_other` with the current lease otherwise). A takeover is the
///   hand-over primitive: the backends stay paused throughout, the pool never
///   gets the GPU in between. `workload` (`<addon>/<workload>`) names what
///   the GPU went to; the reservation layer keys on it and `operation_id`.
/// - `purpose: "user"` marks the operator's own use of the GPU (i344b: `noo
///   cluster gpu mode <node> user`); the lease carries it and the mode is read
///   back from it. It is the only purpose and never sits beside a `workload`
///   (400). An older agent drops it, and the hold reads as a manual one.
/// - `for_secs` (60 to 604800, only with `purpose: "user"`, else 400) makes the
///   lease expire on the node back to the automatic policy (`gpu mode <node>
///   user --for`); the same operation asking again moves the expiry. The lease
///   in the audit carries `expires_at`. Absent, the hold is indefinite.
/// - One hold or release runs on a node at a time (409 `transition_in_progress`).
async fn gpu_hold(
    State(state): State<Arc<AppState>>,
    operator: crate::authz::Operator,
    Path(node_id): Path<String>,
    body: Option<Json<Value>>,
) -> AppResult {
    let actor = operator.sub().to_string();
    let b = body.map(|Json(b)| b).unwrap_or_else(|| json!({}));
    no_cards_on_the_node_route(&b)?;
    let (payload, wait) = hold_payload(&b, &actor)?;
    gpu_hold_op(&state, actor, &node_id, "hold", payload, wait).await
}

/// POST /api/cluster/nodes/{node_id}/gpu/cards/hold: the same hold, for the
/// cards the body's `gpu` names (a list of card indices and `GPU-...` UUIDs,
/// the grammar of `noo cluster place --gpu`; required). The node's engines on
/// those cards yield as a node-wide hold yields them (drain first, the same
/// lease, expiry and refusals); engines on other cards keep serving and keep
/// taking traffic. The cards are resolved to UUIDs here and sent to the agent
/// as `gpu_devices`. A node whose agent does not advertise per-card holds is
/// refused (`gpu_card_hold_unsupported`), never widened to the whole node.
/// A gateway that predates per-card holds has no such route, so an older one
/// answers 404 and nothing is held. Operator only; audited as `node_gpu_hold`.
async fn gpu_cards_hold(
    State(state): State<Arc<AppState>>,
    operator: crate::authz::Operator,
    Path(node_id): Path<String>,
    body: Option<Json<Value>>,
) -> AppResult {
    let actor = operator.sub().to_string();
    let b = body.map(|Json(b)| b).unwrap_or_else(|| json!({}));
    let (mut payload, wait) = hold_payload(&b, &actor)?;
    plan_card_payload(&state, &node_id, b.get("gpu"), &mut payload, false).await?;
    gpu_hold_op(&state, actor, &node_id, "hold", payload, wait).await
}

/// The agent's hold request for a body, and how long to wait for it. Pure.
/// The keys and their order are what a node-wide hold has always sent; a
/// per-card hold adds `gpu_devices` after this, and nothing else.
fn hold_payload(b: &Value, actor: &str) -> Result<(Value, std::time::Duration), AppError> {
    let text = |k: &str, max: usize| -> String {
        b.get(k).and_then(Value::as_str).unwrap_or("").trim().chars().take(max).collect()
    };
    let reason = text("reason", 200);
    let operation_id = text("operation_id", 64);
    let workload = text("workload", 120);
    let purpose = gpu_hold_purpose(&text("purpose", 16), &workload).map_err(AppError::BadRequest)?;
    let for_secs = gpu_hold_for(b.get("for_secs"), &purpose).map_err(AppError::BadRequest)?;
    let legacy = operation_id.is_empty();
    let mut owner = text("owner", 200);
    if owner.is_empty() {
        owner = actor.to_string();
    }
    let mode = match text("mode", 16).as_str() {
        "" if legacy => "immediate".to_string(),
        "" => "drain".to_string(),
        m @ ("drain" | "immediate") => m.to_string(),
        other => return Err(AppError::BadRequest(format!("mode must be drain or immediate, not {other:?}"))),
    };
    let timeout_secs = b
        .get("timeout_secs")
        .and_then(Value::as_u64)
        .unwrap_or(GPU_DRAIN_TIMEOUT_DEFAULT_SECS)
        .clamp(1, GPU_DRAIN_TIMEOUT_MAX_SECS);
    let force = legacy || b.get("force").and_then(Value::as_bool).unwrap_or(false);
    let mut payload = json!({
        "reason": reason, "operation_id": operation_id, "owner": owner, "workload": workload, "mode": mode,
        "timeout_secs": timeout_secs, "force": force, "legacy": legacy,
    });
    if !purpose.is_empty() {
        payload["purpose"] = json!(purpose);
    }
    if let Some(secs) = for_secs {
        payload["for_secs"] = json!(secs);
    }
    let wait = std::time::Duration::from_secs(if mode == "drain" { timeout_secs + 60 } else { 90 });
    Ok((payload, wait))
}

/// The whole-node routes never read `gpu`: a body that names cards is refused
/// there, so a client that means one card can never hold the whole node.
fn no_cards_on_the_node_route(b: &Value) -> Result<(), AppError> {
    if b.get("gpu").is_some_and(|v| !v.is_null()) {
        return Err(AppError::BadRequestCode {
            code: crate::lane_devices::GPU_SELECTOR_INVALID,
            msg: "this route holds or releases the whole node and takes no gpu; cards go to /gpu/cards/hold and /gpu/cards/release".into(),
        });
    }
    Ok(())
}

/// A refused card ask of a hold or release: the selector codes are 400 as
/// they are for a placement; a node whose agent takes no per-card holds is a
/// 409 that names the way out.
fn card_hold_refusal(r: crate::lane_devices::Refusal) -> AppError {
    if r.code == crate::lane_devices::GPU_CARD_HOLD_UNSUPPORTED {
        return AppError::ConflictNext { code: r.code, msg: r.msg, next: json!([super::bootstrap::next_cmd("noo upgrade --all", &[])]) };
    }
    lane_refusal(r)
}

/// The body's `gpu` as `gpu_devices` (card UUIDs) in the payload for the
/// agent; required, so a card route never sends the node-wide request. Pure
/// beside the record read.
fn card_payload(gpu: Option<&Value>, node: &Value, node_id: &str, payload: &mut Value, release: bool) -> Result<(), AppError> {
    let Some(gpu) = gpu.filter(|v| !v.is_null()) else {
        return Err(AppError::BadRequestCode {
            code: crate::lane_devices::GPU_SELECTOR_INVALID,
            msg: "gpu names the cards: indices (1) or GPU UUIDs (GPU-...), for example [1]; the whole node is /gpu/hold".into(),
        });
    };
    let planned = if release { crate::lane_devices::plan_card_release(gpu, node, node_id) } else { crate::lane_devices::plan_card_hold(gpu, node, node_id) };
    let cards = planned.map_err(card_hold_refusal)?;
    payload["gpu_devices"] = json!(cards);
    Ok(())
}

async fn plan_card_payload(state: &AppState, node_id: &str, gpu: Option<&Value>, payload: &mut Value, release: bool) -> Result<(), AppError> {
    let node = node_record(state, node_id).await.unwrap_or_else(|| json!({}));
    card_payload(gpu, &node, node_id, payload, release)
}

/// Seconds a user hold lasts before it hands back to the automatic policy.
const GPU_HOLD_FOR_MIN_SECS: u64 = 60;
const GPU_HOLD_FOR_MAX_SECS: u64 = 7 * 24 * 3600;

/// A hold's `for_secs`: absent is `None` (indefinite); otherwise a whole number
/// in range, and only beside `purpose: user`. The agent applies the same rule.
fn gpu_hold_for(raw: Option<&Value>, purpose: &str) -> Result<Option<u64>, String> {
    let Some(v) = raw.filter(|v| !v.is_null()) else { return Ok(None) };
    let secs = v.as_u64().ok_or_else(|| "for_secs must be a whole number of seconds".to_string())?;
    if !(GPU_HOLD_FOR_MIN_SECS..=GPU_HOLD_FOR_MAX_SECS).contains(&secs) {
        return Err(format!("for_secs must be {GPU_HOLD_FOR_MIN_SECS} to {GPU_HOLD_FOR_MAX_SECS} seconds, not {secs}"));
    }
    if purpose != "user" {
        return Err("for_secs is only for purpose user (the operator's own use of the GPU)".into());
    }
    Ok(Some(secs))
}

/// A hold's `purpose`: empty, or `user` (the operator's own use), never
/// together with a workload. The agent applies the same rule.
fn gpu_hold_purpose(purpose: &str, workload: &str) -> Result<String, String> {
    match purpose.to_ascii_lowercase().as_str() {
        "" => Ok(String::new()),
        "user" if workload.is_empty() => Ok("user".into()),
        "user" => Err(format!("purpose user is the operator's own use; a hold for workload {workload:?} has no purpose")),
        other => Err(format!("purpose must be user or absent, not {other:?}")),
    }
}

/// End an operator GPU hold: the node returns to the automatic shared-GPU
/// policy and resumes its GPU backends once the GPU has stayed free (or at
/// once with `resume: "now"`).
///
/// POST /api/cluster/nodes/{node_id}/gpu/release — body `{operation_id?,
/// generation?, force?, resume?: "now"}`. Operator only; audited. The ids
/// must match the lease (compare-and-set; 409 `held_by_other` with the
/// current lease otherwise). `force: true` ends any hold. **A body with no
/// `operation_id` is a legacy release** (an older CLI): a force, audited so.
/// A force release of the node also ends every per-card hold; to end one
/// card's, use `/gpu/cards/release`.
async fn gpu_release(
    State(state): State<Arc<AppState>>,
    operator: crate::authz::Operator,
    Path(node_id): Path<String>,
    body: Option<Json<Value>>,
) -> AppResult {
    let actor = operator.sub().to_string();
    let b = body.map(|Json(b)| b).unwrap_or_else(|| json!({}));
    no_cards_on_the_node_route(&b)?;
    let payload = release_payload(&b);
    gpu_hold_op(&state, actor, &node_id, "release", payload, std::time::Duration::from_secs(90)).await
}

/// POST /api/cluster/nodes/{node_id}/gpu/cards/release: ends the hold on the
/// cards the body's `gpu` names (required; the grammar of a hold's), with the
/// release's own `{operation_id?, generation?, force?, resume?: "now"}`: the
/// ids must match each card's lease unless forced, and a body with no
/// `operation_id` is a force of those cards. Each engine resumes when none of
/// its cards is held any more. Operator only; audited as `node_gpu_release`.
async fn gpu_cards_release(
    State(state): State<Arc<AppState>>,
    operator: crate::authz::Operator,
    Path(node_id): Path<String>,
    body: Option<Json<Value>>,
) -> AppResult {
    let actor = operator.sub().to_string();
    let b = body.map(|Json(b)| b).unwrap_or_else(|| json!({}));
    let mut payload = release_payload(&b);
    plan_card_payload(&state, &node_id, b.get("gpu"), &mut payload, true).await?;
    gpu_hold_op(&state, actor, &node_id, "release", payload, std::time::Duration::from_secs(90)).await
}

/// The agent's release request for a body. Pure; the keys a node-wide
/// release has always sent.
fn release_payload(b: &Value) -> Value {
    let operation_id: String = b.get("operation_id").and_then(Value::as_str).unwrap_or("").trim().chars().take(64).collect();
    let legacy = operation_id.is_empty();
    let generation = b.get("generation").and_then(Value::as_u64).unwrap_or(0);
    let force = legacy || b.get("force").and_then(Value::as_bool).unwrap_or(false);
    let resume_now = b.get("resume").and_then(Value::as_str).is_some_and(|r| r.eq_ignore_ascii_case("now"));
    json!({
        "operation_id": operation_id, "generation": generation, "force": force, "legacy": legacy,
        "resume": if resume_now { "now" } else { "" },
    })
}

/// A drain hold waits this long for the GPU backends to go idle unless the
/// request says otherwise; the cap keeps a typo from parking a node.
pub(crate) const GPU_DRAIN_TIMEOUT_DEFAULT_SECS: u64 = 120;
pub(crate) const GPU_DRAIN_TIMEOUT_MAX_SECS: u64 = 900;

/// The per-node transition lock: one hold or release in flight per node at
/// a time, across every caller of this gateway (the agent refuses a second
/// one too; this answers it before a node round-trip).
static GPU_TRANSITIONS: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> = std::sync::OnceLock::new();

/// Holds the node's transition slot for as long as it lives.
pub(crate) struct GpuTransition(String);

impl GpuTransition {
    pub(crate) fn take(node_id: &str) -> Result<Self, AppError> {
        let set = GPU_TRANSITIONS.get_or_init(Default::default);
        let mut g = set.lock().unwrap_or_else(|e| e.into_inner());
        if !g.insert(node_id.to_string()) {
            return Err(AppError::Conflict(format!("a GPU hold or release on {node_id} is already in progress")));
        }
        Ok(Self(node_id.to_string()))
    }

    /// Is a hold or release in flight on the node? Looks only: the slot is
    /// not taken, so nothing that asks can make a call answer 409.
    pub(crate) fn in_flight(node_id: &str) -> bool {
        GPU_TRANSITIONS.get().is_some_and(|s| s.lock().unwrap_or_else(|e| e.into_inner()).contains(node_id))
    }
}

impl Drop for GpuTransition {
    fn drop(&mut self) {
        if let Some(set) = GPU_TRANSITIONS.get() {
            set.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.0);
        }
    }
}

/// The node's KV record (`mesh_nodes`), as the heartbeat last wrote it.
pub(crate) async fn node_record(state: &AppState, node_id: &str) -> Option<Value> {
    let kv = state.js.get_key_value("mesh_nodes").await.ok()?;
    let entry = kv.get(node_id).await.ok()??;
    serde_json::from_slice::<Value>(&entry).ok()
}

/// The lanes a hold will pause, as the node last reported them
/// (`gpu_contention.gpu_backends`, agents from 0.6.10); empty when unknown.
pub(crate) async fn reported_gpu_lanes(state: &AppState, node_id: &str) -> Vec<String> {
    drain_lane_set(node_record(state, node_id).await.as_ref())
}

/// The lanes a drain takes out of routing: the node's reported GPU lanes
/// (full backend keys: `vllm`, `vllm:b`) and, whenever it reports any, every
/// vLLM lane its record lists as running, so a lane the report has not caught
/// up with yet does not keep taking traffic through the drain. A node that
/// reports none is drained whole by the caller. Pure.
pub(crate) fn drain_lane_set(record: Option<&Value>) -> Vec<String> {
    let mut lanes: Vec<String> = record
        .and_then(|r| r.pointer("/gpu_contention/gpu_backends"))
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
        .unwrap_or_default();
    if lanes.is_empty() {
        return lanes;
    }
    let running = record.and_then(|r| r.get("running_backends")).and_then(Value::as_object);
    for key in running.into_iter().flat_map(|m| m.keys()) {
        if crate::backend_key::is_vllm(key) && !lanes.iter().any(|l| l == key) {
            lanes.push(key.clone());
        }
    }
    lanes
}

/// The node record with the agent's `gpu_contention` in place of the one the
/// last heartbeat carried. Pure, so the merge is tested without a KV.
pub(crate) fn with_contention(mut record: Value, gc: Value) -> Value {
    if let Some(obj) = record.as_object_mut() {
        obj.insert("gpu_contention".to_string(), gc);
    }
    record
}

/// Write the agent-returned `gpu_contention` into the node's `mesh_nodes`
/// record by compare-and-swap on the revision (a heartbeat write racing this
/// one wins; it carries the same value). Best effort: any failure is logged
/// and swallowed, the user's hold/release already succeeded on the node.
async fn write_back_contention(state: &AppState, node_id: &str, gc: Value) {
    let Ok(kv) = state.js.get_key_value("mesh_nodes").await else { return };
    for _ in 0..3 {
        let Ok(Some(entry)) = kv.entry(node_id).await else { return };
        let Ok(record) = serde_json::from_slice::<Value>(&entry.value) else { return };
        let Ok(bytes) = serde_json::to_vec(&with_contention(record, gc.clone())) else { return };
        match kv.update(node_id, bytes.into(), entry.revision).await {
            Ok(_) => return,
            Err(e) => tracing::debug!(node_id = %node_id, error = %e, "gpu_contention write-back lost a revision race; retrying"),
        }
    }
    tracing::warn!(node_id = %node_id, "gpu_contention write-back gave up; the next heartbeat carries it");
}

pub(crate) async fn gpu_hold_op(
    state: &AppState,
    actor: String,
    node_id: &str,
    op: &str,
    payload: Value,
    wait: std::time::Duration,
) -> AppResult {
    let _slot = GpuTransition::take(node_id)?;
    // A hold or release that names cards (`gpu_devices`) acts on those cards'
    // engines only; the node's own marks (`set_node_draining`) are never
    // touched by it.
    let cards: Option<Vec<String>> = payload
        .get("gpu_devices")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect());
    let draining = op == "hold" && payload["mode"] == "drain";
    // Which lanes leave routing while the hold drains: the GPU lanes the
    // node reported, so its CPU lanes keep serving; a node that reports
    // none (an older agent) loses every lane for the drain.
    let mut drain_lanes: Vec<String> = Vec::new();
    // The gateway's own marks before this call (not the heartbeat's list): a
    // card hold adds to them and a failed one leaves them as they were.
    let own_marks: Vec<String> = crate::coordinator::classes::lanes_marked(node_id);
    // A node-wide lease with this operation id already in force before the call:
    // a card hold that reuses its id is never taken to have created it.
    let had_node_lease = if op == "hold" && cards.is_some() {
        node_record(state, node_id).await.is_some_and(|r| node_lease_has_op(&r, payload["operation_id"].as_str().unwrap_or("")))
    } else {
        false
    };
    if let (true, Some(cards)) = (draining, cards.as_deref()) {
        let record = node_record(state, node_id).await;
        drain_lanes = card_drain_lanes(record.as_ref(), cards, &own_marks);
        // Only the engines on the held cards leave routing; with none on
        // them nothing is marked.
        if !drain_lanes.is_empty() {
            crate::coordinator::classes::set_lanes_paused(node_id, &drain_lanes);
        }
    } else if draining {
        drain_lanes = reported_gpu_lanes(state, node_id).await;
        // Nothing new is routed to those lanes from this moment: before the
        // agent closes admission, before anything stops.
        if drain_lanes.is_empty() {
            crate::coordinator::classes::set_node_draining(node_id, true);
        } else {
            crate::coordinator::classes::set_lanes_paused(node_id, &drain_lanes);
        }
    }
    let link = match crate::node_link::NodeLink::for_node(state, node_id).await {
        Ok(link) => link,
        Err(e) => {
            // The agent was never asked: a card route leaves the marks as they
            // were before this call. (A node-wide route keeps its drain marks
            // here, as it always has.)
            if cards.is_some() {
                crate::coordinator::classes::set_lanes_paused(node_id, &own_marks);
            }
            return Err(e);
        }
    };
    let req = link.request(reqwest::Method::POST, &format!("/gpu/{op}")).json(&payload).timeout(wait);
    let outcome = req.send().await;
    let (mut ok, mut result) = match outcome {
        Ok(resp) if resp.status().is_success() => {
            // The 2xx says the hold changed; an answer that cannot be read
            // does not undo that, so `ok` stays true and the caller gets the
            // error, never `{}` as the agent's lease (i460).
            let read = crate::upstream_body::json_2xx(resp, &format!("node {node_id}")).await;
            (true, read.map_err(|e| AppError::Upstream(format!("{e}; the GPU {op} did take effect on the node"))))
        }
        Ok(resp) if resp.status() == reqwest::StatusCode::CONFLICT => {
            // The agent's refusal is the answer: a lease someone else holds,
            // a drain that did not finish, a transition in progress.
            let body = resp.json::<Value>().await.unwrap_or(json!({}));
            let code = body.get("error").and_then(Value::as_str).unwrap_or("refused").to_string();
            let detail = body.get("detail").and_then(Value::as_str).unwrap_or("").to_string();
            (false, Err(AppError::Conflict(format!("{code}: {detail}"))))
        }
        Ok(resp) => {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            (false, Err(AppError::Upstream(format!("Node agent returned {status}: {body}"))))
        }
        Err(e) => (false, Err(AppError::Upstream(format!("Failed to contact node agent: {e}")))),
    };
    // An agent that took the ask for a hold on the whole node (one rolled back
    // since its heartbeat said otherwise) answers without the held cards: the
    // gateway ends exactly that lease at once and says the cards are not
    // supported; it is never left holding more than was asked.
    let mut widened = false;
    if let (true, "hold", Some(cs), Ok(ans)) = (ok, op, cards.as_deref(), result.as_ref()) {
        if !crate::lane_devices::answer_holds_cards(ans, cs) {
            widened = true;
            let undone = !had_node_lease && end_widened_hold(&link, ans, &payload).await;
            ok = false;
            result = Err(AppError::ConflictNext {
                code: crate::lane_devices::GPU_CARD_HOLD_UNSUPPORTED,
                msg: format!(
                    "{node_id}'s agent answered a hold on named cards without holding them; {}",
                    if undone {
                        "the hold it took on the whole node was ended at once, and nothing is held"
                    } else {
                        "it may be holding the whole node: read its GPU status and release it"
                    }
                ),
                next: json!([super::bootstrap::next_cmd("noo upgrade --all", &[])]),
            });
        }
    }
    // The marks this call sets belong to the generation its answer returned:
    // a heartbeat older than it never ends them.
    if ok && !widened {
        if let Some(g) = result.as_ref().ok().and_then(|v| v.pointer("/gpu_contention/generation")).and_then(Value::as_u64) {
            crate::coordinator::classes::note_hold_generation(node_id, g);
        }
    }
    let marks = match cards.as_deref() {
        Some(_) if widened => HoldMarks { draining: Some(false), lanes: Some(own_marks.clone()) },
        Some(cs) => card_hold_marks(op, ok, result.as_ref().ok(), cs, &own_marks),
        None => hold_marks(op, ok, result.as_ref().ok(), draining, &drain_lanes),
    };
    if let Some(on) = marks.draining {
        crate::coordinator::classes::set_node_draining(node_id, on);
    }
    if let Some(lanes) = &marks.lanes {
        crate::coordinator::classes::set_lanes_paused(node_id, lanes);
    }
    // Read-after-write: the lease the agent just returned goes into the
    // node's KV record now, so reservation list/status/release see it
    // before the next heartbeat (up to 30 s later) carries the same value.
    if ok {
        if let Some(gc) = result.as_ref().ok().and_then(|v| v.get("gpu_contention")).cloned() {
            write_back_contention(state, node_id, gc).await;
        }
    }
    tracing::info!(node_id = %node_id, op, ok, actor = %actor, force = payload["force"].as_bool().unwrap_or(false),
        legacy = payload["legacy"].as_bool().unwrap_or(false), operation_id = %payload["operation_id"].as_str().unwrap_or(""), "node_gpu_hold");
    let lease = result.as_ref().ok().and_then(|v| v.pointer("/gpu_contention/lease").cloned()).unwrap_or(Value::Null);
    crate::audit::record(
        &state.db,
        AuditEvent::new(
            if op == "hold" { AuditKind::NodeGpuHold } else { AuditKind::NodeGpuRelease },
            &actor,
            &format!("node:{node_id}"),
        )
        .outcome(if ok { crate::audit::Outcome::Ok } else { crate::audit::Outcome::Error })
        .details(json!({"node": node_id, "op": op, "request": payload, "lease": lease,
               "force": payload["force"], "legacy": payload["legacy"],
               "cards": payload.get("gpu_devices").cloned().unwrap_or(Value::Null),
               "card_leases": result.as_ref().ok().and_then(|v| v.pointer("/gpu_contention/held_cards").cloned()).unwrap_or(Value::Null)})),
    ).await;
    let mut out = result?;
    out["node"] = json!(node_id);
    Ok(Json(out))
}

/// What a GPU hold or release does to the gateway's own routing marks
/// (`classes::set_node_draining` / `set_lanes_paused`); `None` leaves that
/// mark as it is. The heartbeat's `paused_backends` is a separate input to
/// routing and clears neither mark: only this does.
#[derive(Debug, PartialEq)]
pub(crate) struct HoldMarks {
    pub draining: Option<bool>,
    pub lanes: Option<Vec<String>>,
}

/// The marks after `op` (`hold` / `release`), pure. `body` is the agent's
/// answer when it could be read; `draining` and `drain_lanes` are what the
/// drain marked before the call.
pub(crate) fn hold_marks(op: &str, ok: bool, body: Option<&Value>, draining: bool, drain_lanes: &[String]) -> HoldMarks {
    let keep = HoldMarks { draining: None, lanes: None };
    match (op, ok) {
        // The hold is on and the agent said which lanes it paused: those
        // replace the drain's marks.
        ("hold", true) => match body {
            Some(v) => HoldMarks { draining: Some(false), lanes: Some(crate::coordinator::classes::paused_backends_of(v)) },
            // The hold is on but its answer was unreadable (i460): which
            // lanes it paused is unknown, so the drain's marks stay until
            // the release clears them.
            None => keep,
        },
        ("hold", false) if draining => HoldMarks { draining: Some(false), lanes: (!drain_lanes.is_empty()).then(Vec::new) },
        // A release ends both marks, whatever the hold's answer was, except
        // the lanes a lent card still keeps paused (none unless a per-card
        // hold is in force on the node).
        ("release", true) => HoldMarks { draining: Some(false), lanes: Some(body.map(lanes_after_release).unwrap_or_default()) },
        _ => keep,
    }
}

/// The lanes still out of routing after a release, from the agent's answer: the
/// ones a lent card keeps paused, and every paused one while the node-wide
/// hold is still in force. Empty for an answer that carries neither.
pub(crate) fn lanes_after_release(body: &Value) -> Vec<String> {
    let mut out = crate::lane_devices::held_card_backends(body);
    if matches!(body.pointer("/gpu_contention/state").and_then(Value::as_str), Some("held" | "draining")) {
        out.extend(crate::coordinator::classes::paused_backends_of(body));
        out.sort();
        out.dedup();
    }
    out
}

/// The lanes a drain for a hold on `cards` takes out of routing: the engines
/// on them (from the record's `backend_cards`), added to the lanes the
/// gateway has marked itself (`own`). Empty when no engine sits on them:
/// nothing is marked. Pure.
pub(crate) fn card_drain_lanes(record: Option<&Value>, cards: &[String], own: &[String]) -> Vec<String> {
    let on = record.map(|r| crate::lane_devices::engines_on_cards(r, cards)).unwrap_or_default();
    if on.is_empty() {
        return on;
    }
    let mut lanes = own.to_vec();
    lanes.extend(on);
    lanes.sort();
    lanes.dedup();
    lanes
}

/// The marks after a hold or release that names `cards`, pure. The node is not
/// marked draining: only lanes move, and only from `own`, the gateway's own
/// marks before the call.
///
/// - A hold that is on adds exactly the keys whose cards (`backend_cards` of
///   the answer) intersect the cards just held.
/// - A hold that failed, was refused or timed out puts `own` back exactly.
/// - A release removes exactly the keys on the released cards that have no
///   held card left, and none while the node-wide hold is in force.
pub(crate) fn card_hold_marks(op: &str, ok: bool, body: Option<&Value>, cards: &[String], own: &[String]) -> HoldMarks {
    let keep = HoldMarks { draining: None, lanes: None };
    match (op, ok) {
        // An answer that cannot be read leaves the drain's marks as they are.
        ("hold", true) => match body {
            Some(v) => {
                let mut lanes = own.to_vec();
                lanes.extend(crate::lane_devices::engines_on_cards(v, cards));
                lanes.sort();
                lanes.dedup();
                HoldMarks { draining: None, lanes: Some(lanes) }
            }
            None => keep,
        },
        ("hold", false) => HoldMarks { draining: None, lanes: Some(own.to_vec()) },
        ("release", true) => match body {
            Some(v) => {
                let node_wide = matches!(v.pointer("/gpu_contention/state").and_then(Value::as_str), Some("held" | "draining"));
                let still = crate::lane_devices::held_card_backends(v);
                let ended = crate::lane_devices::engines_on_cards(v, cards);
                let lanes = own.iter().filter(|l| node_wide || still.contains(l) || !ended.contains(l)).cloned().collect();
                HoldMarks { draining: None, lanes: Some(lanes) }
            }
            None => keep,
        },
        _ => keep,
    }
}

/// Does the node's record show a node-wide lease carrying this operation id?
pub(crate) fn node_lease_has_op(record: &Value, op: &str) -> bool {
    !op.is_empty() && record.pointer("/gpu_contention/lease/operation_id").and_then(Value::as_str) == Some(op)
}

/// Clear the gateway's marks for lanes a heartbeat says are no longer held:
/// the agent's lease or card hold ended by itself (an expiry), so the lane
/// returns to routing without a release. Nothing is touched while a hold or
/// release call on the node is in flight, nor while the heartbeat still shows
/// the node-wide lease, the held card or the lane paused.
pub(crate) fn end_marks_of_finished_holds(node_id: &str, beat: &Value) {
    let own = crate::coordinator::classes::lanes_marked(node_id);
    if own.is_empty() || GpuTransition::in_flight(node_id) {
        // A hold or release call is in flight: its answer sets the marks. The
        // beat only looks at the slot; it never takes it, so it can never make
        // a hold or release answer "already in progress".
        return;
    }
    let noted = crate::coordinator::classes::hold_generation(node_id);
    if let Some(keep) = marks_after_beat(&own, beat, noted) {
        // Replaced only if the marks are still what this beat judged: a hold
        // that set them meanwhile is not overwritten.
        if crate::coordinator::classes::replace_lanes_if(node_id, &own, &keep) {
            tracing::info!(node_id, kept = ?keep, ended = ?own.iter().filter(|l| !keep.contains(l)).collect::<Vec<_>>(), "gpu_hold_marks_ended_by_heartbeat");
        }
    }
}

/// The marks a heartbeat leaves: `None` when it changes nothing. A heartbeat
/// with no `gpu_contention` (an older agent), one that carries no
/// `generation`, one OLDER than the last hold or release answer (its
/// generation is below the one that answer returned: it was taken before the
/// hold) or one that shows the node-wide lease changes nothing; otherwise a
/// mark stays only while the agent still lists the lane paused or a held card
/// keeps it. Pure.
pub(crate) fn marks_after_beat(marks: &[String], beat: &Value, noted_generation: Option<u64>) -> Option<Vec<String>> {
    let gc = beat.get("gpu_contention").filter(|v| v.is_object())?;
    let generation = gc.get("generation").and_then(Value::as_u64)?;
    if noted_generation.is_some_and(|n| generation < n) {
        return None;
    }
    if matches!(gc.get("state").and_then(Value::as_str), Some("held" | "draining")) || gc.get("lease").is_some_and(|l| !l.is_null()) {
        return None;
    }
    let mut still = crate::coordinator::classes::paused_backends_of(beat);
    still.extend(crate::lane_devices::held_card_backends(beat));
    let keep: Vec<String> = marks.iter().filter(|m| still.contains(m)).cloned().collect();
    (keep.len() != marks.len()).then_some(keep)
}

/// End the hold an agent took on the whole node when it was asked for cards:
/// release exactly that lease (compare-and-set on the id and generation the
/// answer names, and only when the id is the one this call sent). True when
/// the agent accepted the release.
async fn end_widened_hold(link: &crate::node_link::NodeLink, answer: &Value, sent: &Value) -> bool {
    let op = sent["operation_id"].as_str().unwrap_or("");
    let lease = answer.pointer("/gpu_contention/lease");
    let (Some(lease), false) = (lease, op.is_empty()) else { return false };
    if lease.get("operation_id").and_then(Value::as_str) != Some(op) {
        return false;
    }
    let body = json!({"operation_id": op, "generation": lease.get("generation").and_then(Value::as_u64).unwrap_or(0),
        "force": false, "legacy": false, "resume": "now"});
    match link.request(reqwest::Method::POST, "/gpu/release").json(&body).timeout(std::time::Duration::from_secs(90)).send().await {
        Ok(resp) => resp.status().is_success(),
        Err(_) => false,
    }
}

/// How long the gateway waits on a node's bench: a cold load of a large
/// model on a CPU worker plus a 30k-token prefill can take many minutes.
const NODE_BENCH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(900);

/// Measure a node's chat model: the gateway asks the node agent's
/// `POST /bench`, which loads the model, times a reference prefill and
/// decode, keeps the result and reports it as `model_bench` on every
/// heartbeat after. The answer is that `model_bench` object (`{model,
/// backend, load_secs, prefill_tps, decode_tps, prompt_tokens, at}`); the
/// node's resolved harness profile (`desired-config`) derives its
/// `first_byte_secs` from it. Operator only; audited. Up to 900 s.
///
/// POST /api/cluster/nodes/{node_id}/bench
async fn node_bench(
    State(state): State<Arc<AppState>>,
    operator: crate::authz::Operator,
    Path(node_id): Path<String>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let actor = operator.sub().to_string();
    let link = match crate::node_link::NodeLink::for_node(&state, &node_id).await {
        Ok(l) => l,
        Err(e) => return e.into_response(),
    };
    let started = std::time::Instant::now();
    let outcome = link
        .request(reqwest::Method::POST, "/bench")
        .timeout(NODE_BENCH_TIMEOUT)
        .send()
        .await;
    let (ok, response, detail) = match outcome {
        Ok(resp) if resp.status().is_success() => match resp.json::<Value>().await {
            Ok(body) => {
                let detail = body.clone();
                (true, Json(body).into_response(), detail)
            }
            Err(e) => {
                let body = json!({"error": format!("node agent {node_id} answered /bench with a body that is not JSON: {e}")});
                (false, (axum::http::StatusCode::BAD_GATEWAY, Json(body.clone())).into_response(), body)
            }
        },
        Ok(resp) => {
            // The agent's own refusal (no chat model to bench, a bench
            // already running, an older agent with no /bench), passed
            // through with its status so the CLI can say which.
            let status = axum::http::StatusCode::from_u16(resp.status().as_u16())
                .unwrap_or(axum::http::StatusCode::BAD_GATEWAY);
            let text = resp.text().await.unwrap_or_default();
            let body = serde_json::from_str::<Value>(&text)
                .ok()
                .filter(|v| v.is_object())
                .unwrap_or_else(|| json!({"error": format!("node agent {node_id} returned {}: {}", status.as_u16(), text.trim())}));
            (false, (status, Json(body.clone())).into_response(), body)
        }
        Err(e) => {
            let body = json!({"error": format!("could not reach the node agent on {node_id} for /bench: {e}")});
            (false, (axum::http::StatusCode::BAD_GATEWAY, Json(body.clone())).into_response(), body)
        }
    };
    // Put the bench on the node record now, so the very next desired-config
    // (the CLI's re-resolved profile, the agent's next poll) reads it; the
    // agent reports it on every heartbeat after, which keeps it there.
    if ok && crate::harness_profile::ModelBench::from_record(&json!({"model_bench": detail.clone()})).is_some() {
        if let Ok(kv) = state.js.get_key_value("mesh_nodes").await {
            if let Ok(Some(entry)) = kv.get(&node_id).await {
                if let Ok(mut record) = serde_json::from_slice::<Value>(&entry) {
                    record["model_bench"] = detail.clone();
                    let _ = kv.put(&node_id, serde_json::to_vec(&record).unwrap_or_default().into()).await;
                }
            }
        }
    }
    let secs = started.elapsed().as_secs_f64();
    tracing::info!(node_id = %node_id, ok, actor = %actor, secs, "node_bench");
    crate::audit::record(
        &state.db,
        AuditEvent::new(AuditKind::NodeBench, &actor, &format!("node:{node_id}"))
            .outcome(if ok { crate::audit::Outcome::Ok } else { crate::audit::Outcome::Error })
            .details(json!({"node": node_id, "secs": secs, "result": detail})),
    ).await;
    response
}

/// GET /api/cluster/proposals/{id}
///
/// Single-proposal status + execution log, so a caller can poll an
/// executor action to completion and surface the
/// failure note inline. The list endpoint only returns pending proposals,
/// so terminal outcomes (executed/failed) are otherwise invisible.
async fn proposal_status(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> AppResult {
    let row: Option<(String, String, Option<String>, Option<String>, Option<chrono::DateTime<chrono::Utc>>)> =
        sqlx::query_as(
            "SELECT status, host, role, execution_log, executed_at \
             FROM noo_cluster_proposals WHERE id = $1::uuid"
        )
        .bind(&id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;

    match row {
        Some((status, host, role, log, executed_at)) => Ok(Json(json!({
            "id": id,
            "status": status,
            "host": host,
            "role": role,
            "execution_log": log,
            "executed_at": executed_at.map(|t| t.to_rfc3339()),
        }))),
        None => Err(AppError::NotFound(format!("Proposal '{id}' not found"))),
    }
}

/// POST /api/cluster/proposals
///
/// List proposals, optionally filtered by status. Body: `{status?, limit?}`.
/// POST (not GET) so the filter travels as JSON like the rest of the
/// dashboard's list endpoints.
async fn proposals_list(
    State(state): State<Arc<AppState>>,
    Json(body): Json<Value>,
) -> AppResult {
    let status = body.get("status").and_then(|v| v.as_str()).filter(|s| !s.is_empty());
    let limit = body.get("limit").and_then(|v| v.as_i64()).unwrap_or(50).clamp(1, 200);

    let rows: Vec<(String, String, String, Option<String>, String, String,
                   chrono::DateTime<chrono::Utc>, String,
                   Option<chrono::DateTime<chrono::Utc>>, Option<String>, Option<String>)> =
        sqlx::query_as(
            "SELECT id::text, host, user_name, role, reason, proposed_by, \
                    proposed_at, status, executed_at, execution_log, decided_by \
             FROM noo_cluster_proposals \
             WHERE ($1::text IS NULL OR status = $1) \
             ORDER BY proposed_at DESC \
             LIMIT $2"
        )
        .bind(status)
        .bind(limit)
        .fetch_all(&state.db)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;

    let proposals: Vec<Value> = rows.into_iter().map(
        |(id, host, user_name, role, reason, proposed_by, proposed_at, status, executed_at, execution_log, decided_by)| {
            json!({
                "id": id,
                "host": host,
                "user_name": user_name,
                "user": user_name,
                "role": role,
                "reason": reason,
                "proposed_by": proposed_by,
                "created_at": proposed_at.to_rfc3339(),
                "status": status,
                "executed_at": executed_at.map(|t| t.to_rfc3339()),
                "execution_log": execution_log,
                "decided_by": decided_by,
            })
        }).collect();

    Ok(Json(json!({ "proposals": proposals })))
}

/// POST /api/cluster/proposals/decide
///
/// Body: `{id, decision: "approve"|"reject"}`. Only pending proposals can be
/// decided; approved rows are picked up by the cluster executor
/// (`status='approved' AND executed_at IS NULL`).
async fn proposals_decide(
    State(state): State<Arc<AppState>>,
    ctx: Option<axum::Extension<crate::auth::RequesterCtx>>,
    Json(body): Json<Value>,
) -> AppResult {
    crate::person_gate::require_person(&state.db, ctx.as_deref(), "deciding a node join proposal").await?;
    let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
    let decision = body.get("decision").and_then(|v| v.as_str()).unwrap_or("");
    if id.is_empty() {
        return Err(AppError::BadRequest("'id' is required".into()));
    }
    let new_status = match decision {
        "approve" => "approved",
        "reject" => "rejected",
        _ => return Err(AppError::BadRequest("'decision' must be 'approve' or 'reject'".into())),
    };

    let updated: Option<(String,)> = sqlx::query_as(
        "UPDATE noo_cluster_proposals \
         SET status = $2, decided_at = NOW(), decided_by = 'dashboard', decided_via = 'ui' \
         WHERE id = $1::uuid AND status = 'pending' \
         RETURNING id::text"
    )
    .bind(id)
    .bind(new_status)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| AppError::Internal(e.to_string()))?;

    match updated {
        Some((_,)) => {
            // An approved enrolment proposal used to sit in the queue for
            // the cluster-executor sidecar, which resolved it to
            // bootstrap-token INSTRUCTIONS (it had not push-enrolled
            // anything since). The sidecar is gone, so the gateway
            // does that one useful step itself, now, rather than leaving a
            // row in 'approved' that nothing will ever pick up.
            if new_status == "approved" {
                let r = resolve_enrolment_proposal(&state, id).await;
                let mut out = json!({ "id": id, "status": r.status });
                if let Some(p) = r.problem {
                    out["problem"] = json!(p);
                }
                return Ok(Json(out));
            }
            Ok(Json(json!({ "id": id, "status": new_status })))
        }
        None => Err(AppError::NotFound(format!(
            "Proposal '{id}' not found or not pending"
        ))),
    }
}

/// The bootstrap-token enrolment procedure for `host`, as an operator runs
/// it. Enrolment is a pull-rail one-liner executed ON the node — there is
/// no unattended push and (since 2026-09-11) no SSH lane that could fake
/// one.
pub(crate) fn bootstrap_instructions(host: &str) -> String {
    format!(
        "Automated push enrollment does not exist (pull architecture) \
         and the controller\u{2192}node SSH lane was removed 2026-09-11. \
         Enrol {host} with the token rail \u{2014} on the controller:\n\n  \
         noo cluster bootstrap-token create --node {host}\n\n\
         then run the printed one-liner ON {host}. It enrols against the \
         cluster CA (fingerprint-pinned) and provisions via the encrypted \
         pull bundle."
    )
}

/// Move an approved enrolment proposal straight to its real terminal
/// state: `needs_bootstrap`, with the procedure in `execution_log`.
///
/// Returns the status actually written, so the caller reports what is
/// true rather than what it hoped for. A DB failure leaves the row
/// 'approved' and says 'approved'.
pub(crate) async fn resolve_enrolment_proposal(state: &AppState, id: &str) -> Resolution {
    resolve_enrolment_proposal_in(&state.db, id).await
}

/// What resolving an approved enrolment proposal wrote: the row's status,
/// and, when the bootstrap instructions could not be written, why.
#[derive(Debug)]
pub(crate) struct Resolution {
    pub status: String,
    pub problem: Option<String>,
}

/// [`resolve_enrolment_proposal`] over a pool. A host that cannot be read is
/// not "no host": the row stays `approved` (what is actually written) and the
/// read's error is the problem the caller reports (i460).
pub(crate) async fn resolve_enrolment_proposal_in(db: &sqlx::PgPool, id: &str) -> Resolution {
    let stuck = |what: String| {
        tracing::warn!(proposal = %id, problem = %what, "proposal_resolve_failed");
        Resolution { status: "approved".to_string(), problem: Some(what) }
    };
    let host: Option<(String,)> = match sqlx::query_as(
        "SELECT host FROM noo_cluster_proposals WHERE id = $1::uuid"
    )
    .bind(id)
    .fetch_optional(db)
    .await
    {
        Ok(h) => h,
        Err(e) => return stuck(format!("the proposal's host could not be read, so no bootstrap instructions were written: {e}")),
    };
    let Some((host,)) = host else {
        return stuck("the proposal is gone, so no bootstrap instructions were written".to_string());
    };

    let log = bootstrap_instructions(&host);
    let res = sqlx::query(
        "UPDATE noo_cluster_proposals \
         SET status = 'needs_bootstrap', executed_at = NOW(), execution_log = $2 \
         WHERE id = $1::uuid"
    )
    .bind(id)
    .bind(&log)
    .execute(db)
    .await;

    match res {
        Ok(_) => Resolution { status: "needs_bootstrap".to_string(), problem: None },
        Err(e) => stuck(format!("the bootstrap instructions could not be written: {e}")),
    }
}

// REMOVED 2026-09-11 — POST /api/cluster/proposals/{id}/retry.
// It re-queued a needs_bootstrap/failed row to status='approved' for the
// cluster-executor to pick up. Nothing polls that status any more, so the
// button could only ever move a row sideways and report success. An
// enrolment that needs re-doing is `noo cluster bootstrap-token create`
// again; a node that needs reviving is a command run ON the node.

// ── Cluster provision (native Rust, background process) ────────────

// Retired (#116): POST /api/cluster/nodes/provision spawned
// `python3 -m noomesh.cluster.provisioner` — a module with no __main__,
// in an image with no noomesh at all (Dockerfile.gateway-rust ships no
// src). Every invocation failed. Native `noo cluster provision` + the
// pull rail are the living path.
// ── Native handlers (ollama/models) ─────────────────────────────────
//
// POST /api/cluster/companion-token/{node_id} was removed 2026-09-27: it
// had no caller, and it minted a fleet-secret HMAC cluster token for any
// subject the requester named. A companion app authenticates through the
// identity plane instead.

type HmacSha256 = Hmac<Sha256>;

/// List models available in the local Ollama instance.
///
/// GET /api/ollama/models
///
/// Proxies to Ollama's /api/tags endpoint. Returns the raw JSON from Ollama
/// or an error object if the request fails.
async fn ollama_models() -> AppJson {
    // The stunnel-fronted ollama door on the compose network (the same
    // default the gateway service carries in docker-compose.cluster.yml).
    // `http://localhost:11434` was the old default — dead inside the
    // container, and plain.
    let base_url = crate::config::env_or_yaml(
        "OLLAMA_URL",
        |c| c.services.ollama_url.clone(),
        "https://stunnel-ollama:11434",
    );
    let url = format!("{}/api/tags", base_url.trim_end_matches('/'));

    let client = crate::tls::cluster_client();

    match client.get(&url).send().await {
        Ok(resp) if resp.status().is_success() => {
            match resp.json::<Value>().await {
                Ok(body) => Json(body),
                Err(e) => Json(json!({
                    "error": format!("Failed to parse Ollama response: {e}"),
                    "models": [],
                })),
            }
        }
        Ok(resp) => {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            Json(json!({
                "error": format!("Ollama returned {status}: {body}"),
                "models": [],
            }))
        }
        Err(e) => {
            tracing::warn!(error = %e, url = %url, "Ollama unreachable");
            Json(json!({
                "error": format!("Ollama unreachable at {url}: {e}"),
                "models": [],
            }))
        }
    }
}

// ═══════════════════════════════════════════════════════════════
// Native backend start/stop — avoids Python worker pool bottleneck
// ═══════════════════════════════════════════════════════════════

/// Backend health endpoint paths and ports.
fn backend_health(bt: &str) -> Option<(u16, &'static str)> {
    match bt {
        "vllm" => Some((8000, "/health")),
        "ollama" => Some((11434, "/api/tags")),
        "llamacpp" => Some((8085, "/v1/models")),
        _ => None,
    }
}

/// In-memory cooldown tracker for backend start failures.
/// Uses a static Mutex to persist across requests.
mod cooldowns {
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::time::Instant;

    static COOLDOWNS: Mutex<Option<HashMap<String, (Instant, u32)>>> = Mutex::new(None);

    const BASE_COOLDOWN_SECS: u64 = 300;  // 5 min
    const MAX_COOLDOWN_SECS: u64 = 3600;  // 1 hour

    fn map() -> std::sync::MutexGuard<'static, Option<HashMap<String, (Instant, u32)>>> {
        COOLDOWNS.lock().unwrap()
    }

    pub fn is_cooled_down(key: &str) -> bool {
        let guard = map();
        let map = match guard.as_ref() {
            Some(m) => m,
            None => return true,
        };
        match map.get(key) {
            None => true,
            Some((last_fail, failures)) => {
                let cooldown = std::cmp::min(
                    BASE_COOLDOWN_SECS * 2u64.pow(failures.saturating_sub(1)),
                    MAX_COOLDOWN_SECS,
                );
                last_fail.elapsed().as_secs() >= cooldown
            }
        }
    }

    pub fn record_failure(key: &str) {
        let mut guard = map();
        let map = guard.get_or_insert_with(HashMap::new);
        let entry = map.entry(key.to_string()).or_insert((Instant::now(), 0));
        entry.0 = Instant::now();
        entry.1 += 1;
    }

    pub fn record_success(key: &str) {
        let mut guard = map();
        if let Some(map) = guard.as_mut() {
            map.remove(key);
        }
    }

    pub fn clear_all() -> usize {
        let mut guard = map();
        match guard.as_mut() {
            Some(map) => { let n = map.len(); map.clear(); n }
            None => 0,
        }
    }
}

#[derive(Deserialize)]
struct BackendStartBody {
    backend: Option<String>,
    backend_type: Option<String>,
    #[serde(rename = "type")]
    type_field: Option<String>,
    node_id: Option<String>,
    model: Option<String>,
}

/// True when `backend` on `node_id` is NOT inside a start-failure cooldown.
///
/// Exposed for the autonomy engine: `backend_availability` must consult the
/// same map the HTTP route does, or a flapping node would be hammered every
/// 60s by the loop while the operator's own direct /backends/start call is politely
/// refused.
pub(crate) fn backend_start_cooled_down(node_id: &str, backend: &str) -> bool {
    cooldowns::is_cooled_down(&format!("{node_id}:{backend}"))
}

/// The image ref the controller tells a node to run for `backend`, or None
/// (the node then uses its own versioned default, which a registry node
/// refuses and a rail node takes only from the controller's staged tar).
///
/// Order: an operator override in this process's own environment
/// (`VLLM_IMAGE` ...), else the compose-rendered `NOO_BACKEND_IMAGE_<X>`,
/// which carries the digest-pinned ref from the signed stack lock
/// (`tag@sha256:...`, docker-compose.cluster.yml). Blank values are absent.
///
/// A FLOATING ref (`:latest`, or no tag, and no digest) is never sent, from
/// either variable: it can change under the node with no check, and a
/// 0.6.7+ agent refuses it anyway. Compose renders `VLLM_IMAGE` into the
/// locked variable too, so an operator's `VLLM_IMAGE=vllm/vllm-openai:latest`
/// used to replace the lock's digest-pinned ref outright (node-a ran
/// `:latest` from a 0.6.6 agent, 2026-10-20). It is skipped, logged, and the
/// next candidate (or the node's own versioned default) is used.
pub(crate) fn backend_image_ref(backend: &str, get: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    let (operator, locked) = match crate::backend_key::kind_of(backend) {
        "vllm" => ("VLLM_IMAGE", "NOO_BACKEND_IMAGE_VLLM"),
        "vllm-secondary" => ("VLLM2_IMAGE", "NOO_BACKEND_IMAGE_VLLM_SECONDARY"),
        "ollama" => ("OLLAMA_IMAGE", "NOO_BACKEND_IMAGE_OLLAMA"),
        // First-party / per-architecture images: the node derives its own
        // release ref (prefix:tag, rail-staged); only an operator override
        // is forwarded.
        "llamacpp" => ("LLAMACPP_IMAGE", ""),
        _ => return None,
    };
    [operator, locked]
        .iter()
        .filter(|k| !k.is_empty())
        .filter_map(|k| get(k).map(|v| (*k, v.trim().to_string())))
        .filter(|(_, v)| !v.is_empty())
        .find(|(k, v)| {
            if is_floating_image_ref(v) {
                if crate::legacy_lanes::log_due(&format!("floating_backend_image|{k}"), std::time::Duration::from_secs(3600)) {
                    tracing::warn!(
                        var = %k, image = %v, backend,
                        "backend image: refusing to send a floating ref (no digest, tag latest or none) — set it to \
                         `repo:version@sha256:…`, or unset it to use the signed stack lock's pinned ref"
                    );
                }
                return false;
            }
            true
        })
        .map(|(_, v)| v)
}

/// The image a desired-config placement carries: the placement's own image
/// when it names one, else [`backend_image_ref`] (the signed stack lock's
/// digest-pinned ref, or an operator override that is not floating).
///
/// Until 0.6.9 desired-config sent the placement's column alone, which is
/// null unless an operator set one, so the reconciler — how a node normally
/// starts a backend — never received the lock's digest (only the manual
/// `/start` route did). A node then fell back to its own versioned default
/// with no digest, and a 0.6.8 agent refuses that: node-b and node-pi could
/// not recreate `noo-ollama` after its floating container was removed
/// (`refusing image "ollama/ollama:0.40.5": it has no @sha256 digest`).
pub(crate) fn placement_image(backend: &str, image: Option<String>, get: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    image.filter(|i| !i.trim().is_empty()).or_else(|| backend_image_ref(backend, get))
}

/// `:latest` or no tag, and no `@sha256:` digest. A registry host with a
/// port (`host:5000/repo`) is not a tag.
pub(crate) fn is_floating_image_ref(r: &str) -> bool {
    let r = r.trim();
    if r.contains("@sha256:") {
        return false;
    }
    let last = r.rsplit('/').next().unwrap_or(r);
    match last.rsplit_once(':') {
        Some((_, tag)) => tag.is_empty() || tag == "latest",
        None => true,
    }
}

/// The machine-readable code of a backend name that carries the kind/lane
/// separator.
pub(crate) const BACKEND_NAME_IS_A_KIND: &str = "backend_name_is_a_kind";

/// A backend name an operator types is an engine kind (`vllm`, `ollama`,
/// `llamacpp`, ...): a name that contains the key separator is refused with
/// [`BACKEND_NAME_IS_A_KIND`]. Every name without a separator is unchanged.
/// Removing (`placement_delete`) and stopping stay permissive so a stray row
/// can always be cleared.
pub(crate) fn refuse_backend_key_separator(backend: &str) -> Result<(), AppError> {
    if !backend.contains(crate::backend_key::SEP) {
        return Ok(());
    }
    Err(AppError::BadRequestCode {
        code: BACKEND_NAME_IS_A_KIND,
        msg: format!(
            "backend name '{backend}' is not an engine kind: a backend name is an engine kind such as vllm, vllm-secondary, ollama or llamacpp, with no '{}' in it",
            crate::backend_key::SEP
        ),
    })
}

/// POST /api/cluster/backends/start — Start a backend on a node.
///
/// Native Rust: resolves node, sends POST to node-agent, polls health.
/// No Python worker pool involvement.
async fn backends_start(
    State(state): State<Arc<AppState>>,
    Json(body): Json<BackendStartBody>,
) -> AppResult {
    let backend = body.backend
        .or(body.backend_type)
        .or(body.type_field)
        .unwrap_or_else(|| "ollama".into());
    refuse_backend_key_separator(&backend)?;
    let model = body.model.unwrap_or_default();
    Ok(Json(
        start_backend_core(&state, body.node_id.as_deref(), &backend, &model).await?,
    ))
}

/// The backend START path, shared by the HTTP route and the autonomy engine
/// (`backend_availability`, `backend_scaling`).
///
/// There is exactly one of these on purpose: the cooldown map, the controller's
/// image/parser env forwarding and the node-agent auth headers all
/// live here, and an autonomy engine that reimplemented "start a backend" would
/// drift from the /backends/start route the first time any of the three changed.
///
/// `node_id: None` auto-selects a node the same way the route does.
pub(crate) async fn start_backend_core(
    state: &AppState,
    node_id: Option<&str>,
    backend: &str,
    model: &str,
) -> Result<Value, AppError> {
    let backend = backend.to_string();
    let model = model.to_string();

    // Find target node
    let (node_id, ip_address) = if let Some(nid) = node_id {
        // Get IP from KV
        let ip = if let Ok(kv) = state.js.get_key_value("mesh_nodes").await {
            if let Ok(Some(entry)) = kv.get(nid).await {
                serde_json::from_slice::<Value>(&entry).ok()
                    .and_then(|d| d.get("ip_address").and_then(|v| v.as_str()).map(|s| s.to_string()))
                    .unwrap_or_default()
            } else { String::new() }
        } else { String::new() };
        (nid.to_string(), ip)
    } else {
        // Auto-select: find node with lowest load from NATS KV
        let agents = super::admin::all_node_agents(state).await;
        if agents.is_empty() {
            return Err(AppError::NotFound("No nodes available".into()));
        }
        // Pick first available (already sorted or just use first)
        let (nid, _url, _hostname) = agents.into_iter().next().unwrap();
        let ip = if let Ok(kv) = state.js.get_key_value("mesh_nodes").await {
            if let Ok(Some(entry)) = kv.get(nid.as_str()).await {
                serde_json::from_slice::<Value>(&entry).ok()
                    .and_then(|d| d.get("ip_address").and_then(|v| v.as_str()).map(|s| s.to_string()))
                    .unwrap_or_default()
            } else { String::new() }
        } else { String::new() };
        (nid, ip)
    };

    // Check cooldown
    let cooldown_key = format!("{node_id}:{backend}");
    if !cooldowns::is_cooled_down(&cooldown_key) {
        return Err(AppError::BadRequest(format!(
            "Node {node_id} backend {backend} is in cooldown after recent failure"
        )));
    }

    tracing::info!(node_id = %node_id, backend = %backend, model = %model, "starting backend");

    // Send start request to node agent.
    //
    // controller is the canonical source of truth for image
    // + parser config. Pass the controller's own env values so workers
    // run the same vLLM tag / parser the controller uses, regardless of
    // what their local .env says. Empty/missing fields fall through to
    // the worker's env (backwards compat for hand-started backends).
    let mut start_body = json!({"backend": backend, "model": model});
    if crate::backend_key::is_kind(&backend, "vllm") {
        start_body["gpu_count"] = json!(1);
    }
    if let Some(image) = backend_image_ref(backend.as_str(), &|k: &str| std::env::var(k).ok()) {
        start_body["image"] = json!(image);
    }
    let env = std::env::var;
    if crate::backend_key::is_kind(&backend, "vllm") {
        for (key, json_field) in [
            ("VLLM_TOOL_PARSER", "tool_parser"),
            ("VLLM_REASONING_PARSER", "reasoning_parser"),
            ("VLLM_QUANTIZATION", "quantization"),
            ("GPU_MEM_UTIL", "gpu_mem_util"),
        ] {
            if let Ok(v) = env(key) {
                if !v.is_empty() {
                    start_body[json_field] = json!(v);
                }
            }
        }
        if let Ok(v) = env("VLLM_MAX_MODEL_LEN") {
            if let Ok(n) = v.parse::<i64>() {
                start_body["max_model_len"] = json!(n);
            }
        }
    }
    // Resolved by id, so `/start` rides the bus when the node advertises
    // it; an address alone would always go over HTTPS.
    let req = crate::node_link::NodeLink::for_node(state, &node_id).await?
        .request(reqwest::Method::POST, "/start")
        .json(&start_body);

    match req.timeout(std::time::Duration::from_secs(30)).send().await {
        Ok(resp) if resp.status().is_success() => {
            // Clear the backoff. `record_success` existed from the start and
            // was never called, so a node that failed one start carried its
            // penalty (300s doubling to 3600s) until the entry aged out on
            // its own — even after several clean starts. That mattered once
            // `backend_availability` could act unattended: the autonomy
            // evaluator honours this same map, so a single transient failure
            // could suppress an armed auto-start for the next hour.
            cooldowns::record_success(&cooldown_key);
            tracing::info!(node_id = %node_id, backend = %backend, "start request accepted by node agent");
        }
        Ok(resp) => {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            cooldowns::record_failure(&cooldown_key);
            return Err(AppError::Upstream(format!("Node agent returned {status}: {body}")));
        }
        Err(e) => {
            cooldowns::record_failure(&cooldown_key);
            return Err(AppError::Upstream(format!("Failed to contact node agent: {e}")));
        }
    }

    // Return immediately — the node-agent starts backends in the background.
    // Large models (vLLM) take 5-10 min to load; blocking here would timeout.
    // The node heartbeat will report backend status once it's healthy.
    let (port, health_path) = backend_health(&backend).unwrap_or((8000, "/health"));
    // https unconditionally: every backend listener is mTLS (#538) and the
    // gateway itself cannot start without the cluster CA, so the old
    // `NOO_TLS_CA`-gated plain form described no reachable door.
    let health_url = if !ip_address.is_empty() {
        format!("https://{ip_address}:{port}{health_path}")
    } else {
        // Controller-local: the same door the coordinator dials (llama.cpp
        // and ollama at their stunnel sidecars, not the plain container).
        format!("{}{health_path}", crate::coordinator::local_backend_url(&backend, port))
    };

    Ok(json!({
        "status": "starting",
        "backend": backend,
        "model": model,
        "node_id": node_id,
        "ip_address": ip_address,
        "health_url": health_url,
    }))
}

#[derive(Deserialize)]
pub(crate) struct BackendStopBody {
    node_id: String,
    backend: Option<String>,
    backend_type: Option<String>,
    #[serde(rename = "type")]
    type_field: Option<String>,
    /// `noo cluster stop-backend` sends `true`: when an adopted lane serves
    /// the backend on that node, the agent removes the container it made for
    /// it before (a leftover from an earlier placement) instead of refusing.
    /// Passed to the agent as is; the autonomy engine never sends it.
    #[serde(default)]
    leftover: bool,
}

/// POST /api/cluster/backends/stop — Stop a backend on a node.
pub(crate) async fn backends_stop(
    State(state): State<Arc<AppState>>,
    Json(body): Json<BackendStopBody>,
) -> AppResult {
    let backend = body.backend
        .or(body.backend_type)
        .or(body.type_field)
        .ok_or_else(|| AppError::BadRequest("backend type required".into()))?;
    Ok(Json(stop_backend_core_with(&state, &body.node_id, &backend, body.leftover).await?))
}

/// The backend STOP path, shared by the HTTP route and the autonomy engine
/// (`backend_idle_scaledown`). Same rationale as [`start_backend_core`].
pub(crate) async fn stop_backend_core(
    state: &AppState,
    node_id: &str,
    backend: &str,
) -> Result<Value, AppError> {
    stop_backend_core_with(state, node_id, backend, false).await
}

/// The agent's `/stop` body: `leftover` only when the operator's
/// `noo cluster stop-backend` asked for it.
pub(crate) fn agent_stop_body(backend: &str, leftover: bool) -> Value {
    if leftover {
        json!({"backend": backend, "leftover": true})
    } else {
        json!({"backend": backend})
    }
}

/// [`stop_backend_core`], with the operator's `leftover` flag.
pub(crate) async fn stop_backend_core_with(
    state: &AppState,
    node_id: &str,
    backend: &str,
    leftover: bool,
) -> Result<Value, AppError> {
    let link = crate::node_link::NodeLink::for_node(state, node_id).await?;

    tracing::info!(node_id = %node_id, backend = %backend, leftover, "stopping backend");

    let req = link
        .request(reqwest::Method::POST, "/stop")
        .json(&agent_stop_body(backend, leftover));

    match req.timeout(std::time::Duration::from_secs(30)).send().await {
        Ok(resp) if resp.status().is_success() => {
            Ok(json!({
                "status": "stopped",
                "backend": backend,
                "node_id": node_id,
            }))
        }
        Ok(resp) => {
            let status = resp.status().as_u16();
            let text = resp.text().await.unwrap_or_default();
            Err(AppError::Upstream(format!("Stop failed ({status}): {text}")))
        }
        Err(e) => Err(AppError::Upstream(format!("Failed to contact node agent: {e}"))),
    }
}

/// POST /api/cluster/backends/clear-cooldowns — Reset all failure cooldowns.
async fn backends_clear_cooldowns() -> AppJson {
    let cleared = cooldowns::clear_all();
    Json(json!({"cleared": cleared, "status": "ok"}))
}

// ═══════════════════════════════════════════════════════════════
// Terminal backend endpoints — same logic as cluster backends
// but served at /api/terminal/backends/* for the terminal UI
// ═══════════════════════════════════════════════════════════════

/// GET /api/terminal/backends — list running backends across all nodes.
///
/// Reuses the same NATS KV + gossip logic as cluster_backends, returning
/// the same shape so the terminal dashboard can consume it directly.
async fn terminal_backends(State(state): State<Arc<AppState>>) -> AppJson {
    let mut backends: Vec<Value> = Vec::new();
    let mut seen = std::collections::HashSet::new();

    // Primary source: NATS KV heartbeat data (has running_backends from all nodes)
    if let Ok(kv) = state.js.get_key_value("mesh_nodes").await {
        use tokio_stream::StreamExt;
        if let Ok(keys) = kv.keys().await {
            let keys: Vec<String> = keys.filter_map(|k| k.ok()).collect().await;
            for key in keys {
                if key == "gateway" { continue; }
                if let Ok(Some(entry)) = kv.get(&key).await {
                    if let Ok(data) = serde_json::from_slice::<Value>(&entry) {
                        let hostname = data.get("hostname").and_then(|h| h.as_str()).unwrap_or(&key);
                        // the key the heartbeat stores; null when unreported
                        let load = data.get("current_load").and_then(|l| l.as_f64());
                        if let Some(rb) = data.get("running_backends").and_then(|r| r.as_object()) {
                            for (bt, model_val) in rb {
                                let model = model_val.as_str().unwrap_or("?");
                                let sig = format!("{}:{}:{}", key, bt, model);
                                if seen.insert(sig) {
                                    backends.push(json!({
                                        "node_id": key,
                                        "backend": bt,
                                        "backend_type": bt,
                                        "model": model,
                                        "status": "running",
                                        "hostname": hostname,
                                        "load": load,
                                    }));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Fallback: gossip peers (for nodes not yet in NATS KV)
    for p in &state.gossip.alive_peers() {
        for (bt, info) in &p.backends {
            let sig = format!("{}:{}:{}", p.node_id, bt, info.model);
            if seen.insert(sig) {
                backends.push(json!({
                    "node_id": p.node_id,
                    "backend": bt,
                    "backend_type": bt,
                    "model": info.model,
                    "url": info.url,
                    "status": "running",
                    "hostname": p.hostname,
                    "load": p.load,
                }));
            }
        }
    }

    annotate_backend_activity(&state, &mut backends).await;

    Json(json!({"backends": backends}))
}

/// POST /api/terminal/backends/stop — Stop a backend on a node.
///
/// Identical to backends_stop: resolves node from NATS KV, builds auth
/// headers, proxies POST /stop to the node agent.
async fn terminal_backends_stop(
    State(state): State<Arc<AppState>>,
    Json(body): Json<BackendStopBody>,
) -> AppResult {
    // Delegate to the same logic as backends_stop
    backends_stop(State(state), Json(body)).await
}

// ═══════════════════════════════════════════════════════════════
// Native model handlers (ported from Python NATS 2026-03-31)
// ═══════════════════════════════════════════════════════════════

/// GET /api/models/cached
///
/// Aggregate cached models from running node backends. Reads from NATS KV
/// mesh_nodes to find running_backends on each node, then groups by model name.
pub(crate) async fn models_cached(
    State(state): State<Arc<AppState>>,
) -> AppResult {
    let mut model_map: std::collections::HashMap<String, Value> = std::collections::HashMap::new();

    if let Ok(kv) = state.js.get_key_value("mesh_nodes").await {
        use tokio_stream::StreamExt;
        if let Ok(keys) = kv.keys().await {
            let keys: Vec<String> = keys.filter_map(|k| k.ok()).collect().await;
            for key in keys {
                if key == "gateway" { continue; }
                if let Ok(Some(entry)) = kv.get(&key).await {
                    if let Ok(data) = serde_json::from_slice::<Value>(&entry) {
                        let hostname = data.get("hostname")
                            .and_then(|h| h.as_str())
                            .unwrap_or(&key);
                        let vram_gb = data.get("vram_gb")
                            .and_then(|v| v.as_f64());

                        if let Some(backends) = data.get("running_backends").and_then(|b| b.as_object()) {
                            for (backend_type, model_val) in backends {
                                let model_name = model_val.as_str().unwrap_or("");
                                if model_name.is_empty() { continue; }

                                let entry = model_map.entry(model_name.to_string())
                                    .or_insert_with(|| json!({
                                        "name": model_name,
                                        "backend": backend_type,
                                        "size": if backend_type != "embedding" {
                                            format!("{} GB VRAM", vram_gb.map(|v| format!("{v}")).unwrap_or_else(|| "?".into()))
                                        } else {
                                            "CPU/GPU".to_string()
                                        },
                                        "nodes": [],
                                    }));

                                if let Some(nodes) = entry.get_mut("nodes").and_then(|n| n.as_array_mut()) {
                                    let h = json!(hostname);
                                    if !nodes.contains(&h) {
                                        nodes.push(h);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let models: Vec<Value> = model_map.into_values().collect();
    Ok(Json(json!({ "models": models })))
}

#[derive(Deserialize)]
struct ModelCacheBody {
    model: Option<String>,
    node_id: Option<String>,
}

/// POST /api/models/cache -- Cache (pre-pull) a model on a node.
///
/// Similar to models_pull: resolves target node, sends POST /start to node-agent.
/// Auto-selects least-loaded node if node_id not specified.
async fn models_cache(
    State(state): State<Arc<AppState>>,
    Json(body): Json<ModelCacheBody>,
) -> AppResult {
    let model = body.model.unwrap_or_default();
    if model.is_empty() {
        return Err(AppError::BadRequest("model is required".into()));
    }

    let node_id = if let Some(ref nid) = body.node_id {
        nid.clone()
    } else {
        let agents = all_node_agents(&state).await;
        if agents.is_empty() {
            return Err(AppError::NotFound("No nodes available for model cache".into()));
        }
        let peers = state.gossip.alive_peers();
        let best = agents.into_iter()
            .min_by(|(a_id, _, _), (b_id, _, _)| {
                let a_load = peers.iter().find(|p| &p.node_id == a_id)
                    .map(|p| p.load).unwrap_or(0.5);
                let b_load = peers.iter().find(|p| &p.node_id == b_id)
                    .map(|p| p.load).unwrap_or(0.5);
                a_load.partial_cmp(&b_load).unwrap_or(std::cmp::Ordering::Equal)
            })
            .unwrap();
        best.0
    };

    tracing::info!(node_id = %node_id, model = %model, "caching model");

    // Resolved by id, so `/start` rides the bus when the node advertises
    // it; an address alone would always go over HTTPS.
    let req = crate::node_link::NodeLink::for_node(&state, &node_id).await?
        .request(reqwest::Method::POST, "/start")
        .json(&json!({"backend": "ollama", "model": model}));

    match req.timeout(std::time::Duration::from_secs(30)).send().await {
        Ok(resp) if resp.status().is_success() => {
            Ok(Json(json!({
                "status": "caching",
                "model": model,
                "node_id": node_id,
            })))
        }
        Ok(resp) => {
            let status = resp.status().as_u16();
            let text = resp.text().await.unwrap_or_default();
            Err(AppError::Upstream(format!(
                "Node agent returned {status}: {text}"
            )))
        }
        Err(e) => {
            tracing::error!(node_id = %node_id, error = %e, "model cache failed");
            Err(AppError::Upstream(format!("Failed to contact node agent: {e}")))
        }
    }
}

// ═══════════════════════════════════════════════════════════════
// Native model pull — proxies to node-agent /start endpoint
// ═══════════════════════════════════════════════════════════════

#[derive(Deserialize)]
pub(crate) struct ModelPullBody {
    model: Option<String>,
    backend: Option<String>,
    node_id: Option<String>,
}

/// POST /api/models/pull — Trigger model download on a node.
///
/// Native Rust: resolves node from NATS KV, sends POST /start to node-agent.
/// Auto-selects least-loaded node if node_id not specified.
/// Returns immediately — the pull runs in the background on the node agent.
pub(crate) async fn models_pull(
    State(state): State<Arc<AppState>>,
    Json(body): Json<ModelPullBody>,
) -> AppResult {
    let model = body.model.unwrap_or_default();
    if model.is_empty() {
        return Err(AppError::BadRequest("model is required".into()));
    }
    let backend = body.backend.unwrap_or_else(|| "ollama".into());
    refuse_backend_key_separator(&backend)?;

    // Resolve target node
    let node_id = if let Some(ref nid) = body.node_id {
        nid.clone()
    } else {
        // Auto-select: pick first available node from NATS KV
        // (all_node_agents returns nodes sorted by KV iteration order;
        //  for smarter selection, could sort by load from gossip)
        let agents = super::admin::all_node_agents(&state).await;
        if agents.is_empty() {
            return Err(AppError::NotFound("No nodes available for model pull".into()));
        }

        // Prefer the node with the lowest live load from gossip
        let peers = state.gossip.alive_peers();
        let best = agents.into_iter()
            .min_by(|(a_id, _, _), (b_id, _, _)| {
                let a_load = peers.iter().find(|p| &p.node_id == a_id)
                    .map(|p| p.load).unwrap_or(0.5);
                let b_load = peers.iter().find(|p| &p.node_id == b_id)
                    .map(|p| p.load).unwrap_or(0.5);
                a_load.partial_cmp(&b_load).unwrap_or(std::cmp::Ordering::Equal)
            })
            .unwrap(); // safe: agents is non-empty
        best.0
    };

    tracing::info!(node_id = %node_id, backend = %backend, model = %model, "pulling model");

    // Send start request to node agent (triggers pull + start in background)
    // Resolved by id, so `/start` rides the bus when the node advertises
    // it; an address alone would always go over HTTPS.
    let req = crate::node_link::NodeLink::for_node(&state, &node_id).await?
        .request(reqwest::Method::POST, "/start")
        .json(&json!({"backend": backend, "model": model}));

    match req.timeout(std::time::Duration::from_secs(30)).send().await {
        Ok(resp) if resp.status().is_success() => {
            Ok(Json(json!({
                "status": "pulling",
                "model": model,
                "backend": backend,
                "node_id": node_id,
            })))
        }
        Ok(resp) => {
            let status = resp.status().as_u16();
            let text = resp.text().await.unwrap_or_default();
            Err(AppError::Upstream(format!(
                "Node agent returned {status}: {text}"
            )))
        }
        Err(e) => {
            tracing::error!(node_id = %node_id, error = %e, "model pull failed");
            Err(AppError::Upstream(format!("Failed to contact node agent: {e}")))
        }
    }
}

// POST /api/models/switch (hot model swap) was removed 2026-09-27: no
// caller, never tested, and it mutated the in-memory config and stopped a
// node's backend outside the desired-state reconciler. Placements go
// through `noo cluster place` / the reconciler instead.

// ═══════════════════════════════════════════════════════════════
// Desired-state config — Postgres-authoritative node + placement
// records that node-agents pull and reconcile against. Pure SQL →
// native Rust per RUST_PYTHON_SPLIT. See DESIRED_STATE_CONFIG.md.
// ═══════════════════════════════════════════════════════════════

/// GET /api/cluster/nodes/{node_id}/desired-config
///
/// Returns the node's config row plus all placements. Agents poll this
/// (node-agent token) at startup + every reconcile interval.
async fn desired_config_get(
    State(state): State<Arc<AppState>>,
    caller: Option<axum::Extension<crate::auth::ClusterNode>>,
    _op: crate::authz::OperatorOrInternal,
    Path(node_id): Path<String>,
) -> AppResult {
    // A JWT caller below Operator is refused (a `read` account used to pass:
    // the tier gate let every GET through and this handler assumed any
    // non-node caller was an operator). A node carries ClusterNode and no
    // RequesterCtx, so this does not touch the node path below. The refusal is
    // the `OperatorOrInternal` extractor in the signature.
    // A node may read its OWN config and no other. the design
    //
    // Before this, the handler took node_id from the PATH and returned that
    // node's row with no check on who was asking. Combined with the
    // fleet-wide NOO_CLUSTER_SECRET — host8 and host9 carry the
    // identical value), one compromised node could enumerate the whole
    // fleet's configuration, including the `env` blob each placement carries.
    //
    // The identity is not new: the cluster token has always been
    // `<node>:<ts>:<hmac>`, so the caller has been signing its own name all
    // along and nobody read it.
    //
    // Operator callers are deliberately unaffected. A JWT request carries no
    // ClusterNode extension, so `caller` is None and the check does not
    // apply: an admin reading a node's desired config is a legitimate and
    // different act from a node reading its neighbour's. Narrowing that would
    // break the UI and CLI to no security end.
    let caller_is_node = caller.is_some();
    if let Some(axum::Extension(crate::auth::ClusterNode(caller_node, _))) = caller {
        if caller_node != node_id {
            tracing::warn!(
                caller = %caller_node,
                requested = %node_id,
                "desired_config_cross_node_denied"
            );
            return Err(AppError::Forbidden(format!(
                "node {caller_node} may not read the desired config of {node_id}"
            )));
        }
    }
    #[allow(clippy::type_complexity)]
    let node: Option<(Option<String>, Option<String>, Option<i32>, Option<String>, Option<String>, Option<String>, Option<f64>, Option<Value>, String, Option<i32>, Option<String>, Vec<String>, Value)> =
        sqlx::query_as(
            "SELECT ip_address, ssh_user, tier, data_root, models_dir, gpu_model, vram_gb, companion_policy, harness_policy, default_loop_budget, usage_profile, vendor_kinds, harness_profile \
             FROM noo_node_config WHERE node_id = $1",
        )
        .bind(&node_id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| AppError::Internal(format!("node_config query: {e}")))?;

    // `role` ships to the node so its proxies can tell WHICH local backend
    // serves embeddings. Without it the node-agent has only container names
    // to go on, and ollama is a general runtime — the same ambiguity that
    // had the coordinator routing chat at an embedding model (migration 032).
    #[allow(clippy::type_complexity)]
    let placements: Vec<(
        String,
        Option<String>,
        Option<String>,
        Option<i32>,
        bool,
        Value,
        String,
        String,
        Option<String>,
        Option<i64>,
        bool,
        Option<Value>,
    )> = sqlx::query_as(
        "SELECT backend, model, image, port, tls, env, desired_state, role, target, memory_limit_bytes, keep_warm, gpu_devices \
             FROM noo_backend_placements WHERE node_id = $1 ORDER BY backend, role",
    )
    .bind(&node_id)
    .fetch_all(&state.db)
    .await
    .map_err(|e| AppError::Internal(format!("placements query: {e}")))?;

    let placement_json: Vec<Value> = placements
        .into_iter()
        .map(
            |(backend, model, image, port, tls, env, desired_state, role, target, memory_limit_bytes, keep_warm, gpu_devices)| {
                let image = placement_image(&backend, image, &|k: &str| std::env::var(k).ok());
                let mut row = json!({
                    "backend": backend,
                    "model": model,
                    "image": image,
                    "port": port,
                    "tls": tls,
                    "env": env,
                    "desired_state": desired_state,
                    "role": role,
                    // `cpu` | `gpu` | null (undeclared): the agent gives a
                    // `cpu` container no GPU device.
                    "target": target,
                    // llama.cpp container memory limit; null = the agent's default.
                    "memory_limit_bytes": memory_limit_bytes,
                    // `--keep-warm`: the agent keeps this ollama model loaded
                    // (keep_alive -1 + a preload) on any ollama runtime. An
                    // agent that predates it ignores the key.
                    "keep_warm": keep_warm,
                });
                placement_cards_json(&mut row, &backend, &gpu_devices_of(gpu_devices.as_ref()));
                row
            },
        )
        .collect();
    // A node is never handed a named-lane row without cards (it would run
    // unpinned), nor, when its latest record reports no cards, a row that
    // names cards (an agent that predates cards would run it on every card).
    // Only the node's own read is filtered; the operator sees every row.
    let placement_json = if caller_is_node {
        let has_cards = if placement_json.iter().any(|r| r.get("gpu_devices").is_some()) {
            node_record(&state, &node_id).await.is_some_and(|n| crate::lane_devices::node_has_cards(&n))
        } else {
            true
        };
        crate::lane_devices::rows_for_node(placement_json, has_cards)
    } else {
        placement_json
    };

    // External MCP servers placed on THIS node: the
    // registry row joined to its placement, enabled servers only. The
    // agent starts stdio ones, dials http ones, and reports each catalog
    // back on the node rail.
    let mcp_rows: Vec<(String, String, Value, String, String)> = sqlx::query_as(
        "SELECT s.id, s.transport, s.spec, s.kind, p.desired_state \
         FROM noo_mcp_server_placements p JOIN noo_mcp_servers s ON s.id = p.server_id \
         WHERE p.node_id = $1 AND s.enabled ORDER BY s.id",
    )
    .bind(&node_id)
    .fetch_all(&state.db)
    .await
    .map_err(|e| AppError::Internal(format!("mcp placements query: {e}")))?;
    let mcp_json: Vec<Value> = mcp_rows
        .into_iter()
        .map(|(id, transport, spec, kind, desired_state)| {
            json!({ "id": id, "transport": transport, "spec": spec, "kind": kind, "desired_state": desired_state })
        })
        .collect();

    let harness_policy = node.as_ref().map(|n| n.8.clone()).unwrap_or_else(crate::coordinator::harness_default_policy);
    // i545 #38: on the controller's own node `auto` follows the runner its
    // agent reports, the same rule dispatch applies (policy_for_node).
    let is_self = crate::self_node::is_self_node(&node_id);
    let runner = is_self
        && crate::coordinator::self_node_runner_reported(
            crate::coordinator::node_record(&state, &node_id).await.as_ref(),
            crate::scheduler_engine::now_unix_secs(),
        );
    let harness_policy = crate::coordinator::policy_for_node(harness_policy, is_self, runner);
    let (usage_effective, usage_source) = crate::placement_fit::effective_usage(
        node.as_ref().and_then(|n| n.10.as_deref()),
        crate::self_node::is_self_node(&node_id),
    );
    let placement_json = apply_harness_policy(&harness_policy, placement_json);

    // The harness profile, RESOLVED (`harness_profile::resolve`): per field
    // override > measured > tier default. The tier is the one the node's
    // live facts derive (as `collect_cluster_nodes` derives it), the
    // measured speed the record's `model_bench`, applied only when it is of
    // the model the node's chat backend runs now.
    let record: Value = match state.js.get_key_value("mesh_nodes").await {
        Ok(kv) => match kv.get(&node_id).await {
            Ok(Some(e)) => serde_json::from_slice::<Value>(&e).unwrap_or_else(|_| json!({})),
            _ => json!({}),
        },
        Err(_) => json!({}),
    };
    let (harness_profile, profile_context) = {
        let derived_tier = crate::node_tier::derive(&crate::node_tier::facts_from_capabilities(
            record.get("capabilities").unwrap_or(&json!({})),
        ))
        .tier()
        .and_then(|t| u8::try_from(t).ok());
        let bench = crate::harness_profile::ModelBench::from_record(&record);
        let running_chat = crate::harness_profile::running_chat_model(
            &record,
            &placement_json,
            bench.as_ref().and_then(|b| b.backend.as_deref()),
            bench.as_ref().map(|b| b.model.as_str()),
        );
        let overrides = node.as_ref().map(|n| n.12.clone()).unwrap_or_else(|| json!({}));
        let resolved = crate::harness_profile::resolve(derived_tier, &overrides, bench.as_ref(), running_chat.as_deref());
        (serde_json::to_value(&resolved).unwrap_or(Value::Null), resolved.context)
    };
    // i802: the decided context per Ollama chat model, from the same record
    // and profile context the harness fit reads (chat_context::decide).
    let stack = (crate::chat_context::is_self_node(&node_id), crate::chat_context::compose_slots(&*state.config_yaml.read().await));
    let chat_context_detail = chat_context_rows(&placement_json, &record, profile_context, stack);
    let chat_contexts = chat_contexts_map(&chat_context_detail);

    let node_json = match node {
        Some((ip, user, tier, data_root, models_dir, gpu_model, vram_gb, companion_policy, harness_policy, default_loop_budget, usage_profile, vendor_kinds, harness_profile_overrides)) => json!({
            "node_id": node_id,
            "ip_address": ip,
            "ssh_user": user,
            "tier": tier,
            "data_root": data_root,
            "models_dir": models_dir,
            "gpu_model": gpu_model,
            "vram_gb": vram_gb,
            "companion_policy": companion_policy,
            "harness_policy": harness_policy,
            "default_loop_budget": default_loop_budget,
            "usage_profile": usage_profile,
            "usage_profile_effective": usage_effective,
            "usage_profile_source": usage_source,
            // The vendor CLIs this node's bundle carries besides its
            // harness placement's (`noo cluster vendor install`).
            "vendor_kinds": vendor_kinds,
            // The STORED per-node harness profile overrides (`noo cluster
            // profile <node> --set`), as written. What the node applies is
            // the resolved `harness_profile` at the top level.
            "harness_profile_overrides": harness_profile_overrides,
        }),
        None => json!(null),
    };

    // i300 H3b-3: the node's add-on node workloads, from its placement rows.
    // Withheld (key absent) when the gateway cannot say right now: the agent
    // then touches nothing, never reads it as "remove them".
    let node_workloads = super::node_workload_placements::desired_for(&state, &node_id).await;
    let unplaced = unplaced_for(&state, &node_id, &placement_json).await;
    let mut body = json!({
        "node": node_json,
        "placements": placement_json,
        // This node's explicit unplaces (repo/backend_unplaced.rs), at most
        // 24 h old, none whose (backend, role) is placed: the ONLY thing on
        // which the agent removes a backend container. Its own array, never
        // `placements`: an agent that predates it ignores the key.
        "unplaced": unplaced,
        "mcp_servers": mcp_json,
        // The resolved harness profile (config/harness-profiles.json):
        // `{tier, first_byte_secs, stream_idle_secs, thinking,
        // context, ollama_context (the same value, for agents older than
        // 0.6.13), claude_prompt, foreign_kinds, sources, bench}`.
        // The agent applies first_byte_secs, context and
        // foreign_kinds, and hands the whole object to its harness.
        "harness_profile": harness_profile,
        // Every verified add-on bundle's declared workloads (i163 part B):
        // what the node's actuator may start and stop. The node acts only
        // on a container that exists there with the declared labels.
        "addon_workloads": crate::addon_workloads::for_nodes(),
        // The fleet's node disk-reclaim gate (disk_watermark location): the
        // agent queues its own ladder under it. Absent on older gateways.
        "disk_reclaim": crate::autonomy_evaluators::node_reclaim_policy(&state).await,
        "engine": "rust",
        // What this gateway understands from a node agent (node_restart): an
        // agent refuses new calls with `node_restarting` during its stop
        // drain only when its controller lists that here; otherwise new
        // calls behave as they did before the drain existed.
        // `reap_unplaced_backends`: this gateway ships `unplaced`; an agent
        // acts on it only when this is listed.
        // `remove_agent_leftovers`: this gateway reads `leftover_backends` /
        // `removed_leftovers`; an agent's leftover sweep removes only when
        // this is listed (so not while a roll has one side older).
        "gateway_features": [crate::node_restart::FEATURE, REMOVE_AGENT_LEFTOVERS_FEATURE, crate::repo::backend_unplaced::FEATURE],
        // i802, for `noo cluster show`: per Ollama chat model, the context the
        // daemon runs now, the decided one, why, and the model's ceiling.
        "chat_context_detail": chat_context_detail,
    });
    // The node timing settings of noomesh.yaml (node_timing.rs), every one of
    // them on every answer: the agent applies them in the pass that fetched
    // them. An agent that predates the key ignores it.
    body[crate::node_timing::SECTION] = crate::node_timing::delivered(&*state.config_yaml.read().await);
    // i802, for the node agent: {"<model>": decided tokens}, the num_ctx its
    // own Ollama calls send. Omitted when nothing is decided.
    if let Some(map) = chat_contexts {
        body["chat_contexts"] = map;
    }
    // i1411, for the node agent: {"<model>": engine window tokens} for the
    // node's vLLM and llama.cpp chat placements, which its harness fits a
    // turn to (an agent that predates it ignores the key). Omitted when none.
    if let Some(map) = chat_windows_map(&placement_json, &record, profile_context) {
        body["chat_windows"] = map;
    }
    if let Some(nw) = node_workloads {
        body["node_workloads"] = Value::Array(nw);
    }
    // i607b B3: the node's `retry now` epoch, a TOP-LEVEL key on purpose (the
    // `node_workloads` fragment is decoded strictly by the agent, a new field
    // inside it would make an old agent refuse). Omitted at epoch 0.
    super::model_set_retry::apply(&mut body, super::model_set_retry::retry_for(&state, &node_id).await.as_ref());
    // i1174: this gateway sends `X-Noo-Node` on every call to an agent, so
    // a node whose agent reports it checks the header is told to refuse a
    // controller call that names no node. Per node: an older or silent node
    // stays tolerant itself and strands nobody else. A step-back controller
    // omits the field and the agent goes tolerant again.
    body[crate::node_pin::REQUIRE_TARGET_DESIRED] = json!(require_target_node(&record));
    Ok(Json(body))
}

/// desired-config's `unplaced` for `node_id` (`backend_unplaced::ship`
/// over its tombstones), deleting the ones past their 24 h on the way. A
/// read error ships none: no tombstone, nothing is removed (the safe
/// direction), and the placements still go out.
async fn unplaced_for(state: &AppState, node_id: &str, placements: &[Value]) -> Vec<Value> {
    let tombstones = match crate::repo::backend_unplaced::for_node(&state.db, node_id).await {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(node = %node_id, error = %e, "unplace_records_unreadable");
            return Vec::new();
        }
    };
    let (unplaced, expired) = crate::repo::backend_unplaced::ship(&tombstones, placements, chrono::Utc::now().timestamp());
    if !expired.is_empty() {
        if let Err(e) = crate::repo::backend_unplaced::delete_keys(&state.db, &expired).await {
            tracing::warn!(node = %node_id, error = %e, "unplace_records_expiry_failed");
        }
    }
    unplaced
}

/// Whether desired-config tells this node to refuse a header-less
/// controller call: exactly when its agent reports it checks the target
/// node (`checks_target_node`, i1174).
pub(crate) fn require_target_node(record: &Value) -> bool {
    record.get(crate::node_pin::CHECKS_TARGET_FIELD).and_then(Value::as_bool) == Some(true)
}

/// One row per RUNNING Ollama chat placement with a model (i802), for `noo
/// cluster show`: `{model, running, decided, declared, source, capped,
/// slots, ceiling}`. `decided`, `declared`, `source` and `slots` are null
/// when nothing declares a context (`chat_context::decide` is `None`: the
/// daemon keeps its own setting); `running` and `ceiling` are null when the
/// node does not report them. A model placed twice is listed once.
pub(crate) fn chat_context_rows(placements: &[Value], record: &Value, profile_context: u64, stack: (bool, Option<u64>)) -> Vec<Value> {
    // Every running placement on the node, for the declared-basis fit.
    let specs: Vec<crate::placement_fit::Spec> = placements.iter().filter_map(crate::placement_fit::spec_from_json).collect();
    let mut seen = std::collections::BTreeSet::new();
    placements
        .iter()
        .filter(|p| p["backend"].as_str() == Some("ollama") && p["role"].as_str() == Some("chat") && p["desired_state"].as_str() == Some("running"))
        .filter_map(|p| {
            let model = p["model"].as_str().map(str::trim).filter(|m| !m.is_empty())?;
            seen.insert(model.to_string()).then(|| (model.to_string(), &p["env"]))
        })
        .map(|(model, env)| {
            let env = crate::chat_context::with_stack_slots(env, crate::chat_context::stack_daemon_serves(stack.0, record), stack.1);
            let d = crate::chat_context::decide("ollama", &env, &model, record, profile_context, &specs, stack.0);
            json!({
                "model": model,
                "running": crate::chat_context::running_context(record, &model),
                "decided": d.as_ref().map(|d| d.tokens),
                "declared": d.as_ref().map(|d| d.declared),
                "source": d.as_ref().map(|d| d.source.clone()),
                "capped": d.as_ref().and_then(|d| d.capped.clone()),
                "basis": d.as_ref().map(|d| d.basis.clone()),
                "slots": d.as_ref().map(|d| d.slots),
                "ceiling": crate::harness_fit::reported_ceiling(record, &model),
            })
        })
        .collect()
}

/// desired-config's `chat_contexts` (i802): `{"<model>": decided tokens}`
/// from [`chat_context_rows`], the decided rows only; `None` when there are
/// none, so the key is omitted.
pub(crate) fn chat_contexts_map(rows: &[Value]) -> Option<Value> {
    let map: serde_json::Map<String, Value> = rows
        .iter()
        .filter_map(|r| Some((r["model"].as_str()?.to_string(), Value::from(r["decided"].as_u64()?))))
        .collect();
    (!map.is_empty()).then_some(Value::Object(map))
}

/// desired-config's `chat_windows` (i1411): `{"<model>": engine window in
/// tokens}` for each RUNNING vLLM / llama.cpp chat placement with a model,
/// worked out by `harness_fit::chat_window` exactly as the gateway's own
/// in-process chats read it (`chat_context::window_for`): the engine's key,
/// else the profile's context, capped by the model's ceiling. The node's
/// harness fits its turns to it. A model placed twice keeps the smaller
/// window. `None` when there are none, so the key is omitted.
pub(crate) fn chat_windows_map(placements: &[Value], record: &Value, profile_context: u64) -> Option<Value> {
    let mut windows: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
    for p in placements {
        let backend = p["backend"].as_str().unwrap_or("");
        if !crate::chat_context::reads_window(backend) || p["role"].as_str() != Some("chat") || p["desired_state"].as_str() != Some("running") {
            continue;
        }
        let Some(model) = p["model"].as_str().map(str::trim).filter(|m| !m.is_empty()) else { continue };
        let Some(w) = crate::harness_fit::chat_window(backend, &p["env"], Some(model), record, profile_context) else { continue };
        windows.entry(model.to_string()).and_modify(|t| *t = (*t).min(w.tokens)).or_insert(w.tokens);
    }
    (!windows.is_empty()).then(|| json!(windows))
}

/// Per node, the live tasks it holds (i227 fix 4): `running` (running or
/// checkpointed) with the age of the oldest one's last progress, and
/// `queued` (open, waiting for the node's busy harness) with the oldest
/// wait. Children count: they hold a harness permit like any task. Parked
/// tasks and aggregation parents do not. `None` when the query fails, so
/// the field is left out rather than reading as "nothing held".
async fn node_task_holds(db: &sqlx::PgPool) -> Option<std::collections::HashMap<String, Value>> {
    let rows = crate::repo::tasks::holds_by_node(db)
        .await
        .map_err(|e| tracing::warn!(error = %e, "cluster_nodes: task holds not read"))
        .ok()?;
    Some(rows.into_iter().map(|(node, running, queued, progress, waited)| (node, task_holds_json(running, queued, progress, waited))).collect())
}

fn task_holds_json(running: i64, queued: i64, oldest_progress_secs: Option<f64>, oldest_queued_secs: Option<f64>) -> Value {
    let mut v = json!({"running": running, "queued": queued});
    if let Some(p) = oldest_progress_secs {
        v["oldest_progress_secs"] = json!(p.max(0.0) as i64);
    }
    if let Some(w) = oldest_queued_secs {
        v["oldest_queued_secs"] = json!(w.max(0.0) as i64);
    }
    v
}

#[derive(Deserialize)]
struct NodeConfigBody {
    ip_address: Option<String>,
    ssh_user: Option<String>,
    tier: Option<i32>,
    data_root: Option<String>,
    models_dir: Option<String>,
    notes: Option<String>,
    gpu_model: Option<String>,
    vram_gb: Option<f64>,
    /// Companion gating for THIS node: keys
    /// `min_battery_pct`, `require_wifi`, `blocked_thermal_states`. Omitted
    /// = keep what is stored; `null` = clear it (back to the gateway
    /// default). Validated by `CompanionPolicy::validate`.
    #[serde(default, deserialize_with = "deserialize_optional_nullable")]
    companion_policy: Option<Option<Value>>,
    /// `auto` — a harness follows any running chat backend on this node;
    /// `manual` (default) — only an explicit harness placement; `off` —
    /// never.
    harness_policy: Option<String>,
    /// The loop budget a task gets when it lands here and named none
    /// `null` clears it (back to the cluster default).
    #[serde(default, deserialize_with = "deserialize_optional_nullable")]
    default_loop_budget: Option<Option<Value>>,
    /// `shared` | `dedicated` (`noo cluster set-config --usage`): how much of
    /// the node a placement may assume. `null` clears it (back to the
    /// default: dedicated on the controller, shared elsewhere).
    #[serde(default, deserialize_with = "deserialize_optional_nullable")]
    usage_profile: Option<Option<Value>>,
    /// The harness kinds whose vendor CLI this node carries whatever its
    /// placement names (`noo cluster vendor install`). Omitted = keep;
    /// `[]` or `null` = none.
    #[serde(default, deserialize_with = "deserialize_optional_nullable")]
    vendor_kinds: Option<Option<Value>>,
    /// The per-node harness profile overrides (`noo cluster profile <node>
    /// --set k=v`): any subset of the fields in
    /// config/harness-profiles.json, the whole object replaced. Omitted =
    /// keep; `{}` or `null` = clear (the node resolves to its tier
    /// defaults and measured speed). Validated by
    /// `harness_profile::validate_overrides`.
    #[serde(default, deserialize_with = "deserialize_optional_nullable")]
    harness_profile: Option<Option<Value>>,
}

/// Judge a `vendor_kinds` value: kinds from the harness-kinds table that
/// run a vendor CLI (`noo` runs none), at most eight, deduplicated in name
/// order. `null` is none.
pub(crate) fn validate_vendor_kinds(v: Option<&Value>) -> Result<Vec<String>, String> {
    let Some(v) = v.filter(|v| !v.is_null()) else { return Ok(Vec::new()) };
    let arr = v.as_array().ok_or("vendor_kinds must be a list of harness kind names")?;
    let mut out = std::collections::BTreeSet::new();
    for k in arr {
        let k = k.as_str().map(str::trim).ok_or("vendor_kinds must be a list of harness kind names")?;
        match crate::harness_kinds::get(k) {
            Some(row) if row.cli.is_some() => {
                out.insert(k.to_string());
            }
            _ => {
                let vendor: Vec<&str> = crate::harness_kinds::all().iter().filter(|r| r.cli.is_some()).map(|r| r.kind.as_str()).collect();
                return Err(format!("'{k}' is not a harness kind that runs a vendor CLI (one of {})", vendor.join(", ")));
            }
        }
    }
    if out.len() > 8 {
        return Err("vendor_kinds names at most 8 kinds".into());
    }
    Ok(out.into_iter().collect())
}

/// `Option<Option<T>>` so the handler can tell "field absent" (keep) from
/// "field null" (clear) — the COALESCE upsert cannot express a clear.
fn deserialize_optional_nullable<'de, D>(d: D) -> Result<Option<Option<Value>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Some(Option::<Value>::deserialize(d)?))
}

/// The node-config upsert. A const so the
/// column/value arity is pinned by a test — the 2026-09-11 cut listed
/// twelve columns and supplied eleven values, which no compiler sees.
const NODE_CONFIG_UPSERT: &str =
        "INSERT INTO noo_node_config (node_id, ip_address, ssh_user, tier, data_root, models_dir, notes, gpu_model, vram_gb, companion_policy, harness_policy, default_loop_budget, usage_profile, vendor_kinds, harness_profile, updated_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, COALESCE($12, $13), $14, $16, $18, $20, NOW()) \
         ON CONFLICT (node_id) DO UPDATE SET \
           ip_address = COALESCE($2, noo_node_config.ip_address), \
           ssh_user   = COALESCE($3, noo_node_config.ssh_user), \
           tier       = COALESCE($4, noo_node_config.tier), \
           data_root  = COALESCE($5, noo_node_config.data_root), \
           models_dir = COALESCE($6, noo_node_config.models_dir), \
           notes      = COALESCE($7, noo_node_config.notes), \
           gpu_model  = COALESCE($8, noo_node_config.gpu_model), \
           vram_gb    = COALESCE($9, noo_node_config.vram_gb), \
           companion_policy = CASE WHEN $11 THEN $10 ELSE noo_node_config.companion_policy END, \
           harness_policy = COALESCE($12, noo_node_config.harness_policy), \
           default_loop_budget = CASE WHEN $15 THEN $14 ELSE noo_node_config.default_loop_budget END, \
           usage_profile = CASE WHEN $17 THEN $16 ELSE noo_node_config.usage_profile END, \
           vendor_kinds = CASE WHEN $19 THEN $18 ELSE noo_node_config.vendor_kinds END, \
           harness_profile = CASE WHEN $21 THEN $20 ELSE noo_node_config.harness_profile END, \
           updated_at = NOW()";
/// PUT /api/cluster/nodes/{node_id}/config — upsert the node config row.
/// COALESCE keeps existing values for fields omitted from the body.
async fn node_config_put(
    State(state): State<Arc<AppState>>,
    Path(node_id): Path<String>,
    Json(body): Json<NodeConfigBody>,
) -> AppResult {
    // Default models_dir to {data_root}/models when data_root given
    // without an explicit models_dir.
    let models_dir = body.models_dir.clone().or_else(|| {
        body.data_root.as_ref().map(|d| format!("{}/models", d.trim_end_matches('/')))
    });
    // Absent → keep ($10 NULL, $11 false); present → set or clear ($11 true).
    if let Some(hp) = body.harness_policy.as_deref() {
        if !matches!(hp, "auto" | "manual" | "off") {
            return Err(AppError::BadRequest("harness_policy must be 'auto', 'manual' or 'off'".into()));
        }
    }
    let (budget_value, budget_set): (Option<i32>, bool) = match &body.default_loop_budget {
        None => (None, false),
        Some(None) => (None, true),
        Some(Some(v)) => match v.as_i64() {
            Some(b) if (1..=500).contains(&b) => (Some(b as i32), true),
            _ => return Err(AppError::BadRequest("default_loop_budget must be 1..=500 or null".into())),
        },
    };
    let (usage_value, usage_set): (Option<String>, bool) = match &body.usage_profile {
        None => (None, false),
        Some(None) => (None, true),
        Some(Some(v)) => match v.as_str() {
            Some(u) if crate::placement_fit::USAGE_PROFILES.contains(&u) => (Some(u.to_string()), true),
            _ => return Err(AppError::BadRequest("usage_profile must be 'shared', 'dedicated' or null".into())),
        },
    };
    // Absent → keep ($18 empty, $19 false); present → set ($19 true).
    let (vendor_value, vendor_set): (Vec<String>, bool) = match &body.vendor_kinds {
        None => (Vec::new(), false),
        Some(v) => (validate_vendor_kinds(v.as_ref()).map_err(AppError::BadRequest)?, true),
    };
    // Absent → keep ($20 `{}`, $21 false: an INSERT starts with none);
    // `null`/`{}` → clear; an object → validated, then replaces the stored one.
    let (profile_value, profile_set): (Value, bool) = match &body.harness_profile {
        None => (json!({}), false),
        Some(v) => (
            crate::harness_profile::validate_overrides(v.as_ref().unwrap_or(&Value::Null)).map_err(AppError::BadRequest)?,
            true,
        ),
    };
    let (policy_value, policy_set) = match &body.companion_policy {
        None => (None, false),
        Some(None) => (None, true),
        Some(Some(v)) => {
            crate::scheduler_candidates::CompanionPolicy::validate(v).map_err(AppError::BadRequest)?;
            (Some(v.clone()), true)
        }
    };

    sqlx::query(
        NODE_CONFIG_UPSERT,

    )
    .bind(&node_id)
    .bind(&body.ip_address)
    .bind(&body.ssh_user)
    .bind(body.tier)
    .bind(&body.data_root)
    .bind(&models_dir)
    .bind(&body.notes)
    .bind(&body.gpu_model)
    .bind(body.vram_gb)
    .bind(policy_value)
    .bind(policy_set)
    .bind(&body.harness_policy)
    .bind(crate::coordinator::harness_default_policy())
    .bind(budget_value)
    .bind(budget_set)
    .bind(usage_value)
    .bind(usage_set)
    .bind(vendor_value)
    .bind(vendor_set)
    .bind(profile_value)
    .bind(profile_set)
    .execute(&state.db)
    .await
    .map_err(|e| AppError::Internal(format!("node_config upsert: {e}")))?;

    tracing::info!(node = %node_id, "node_config_updated");
    // Every column here is served by desired-config (harness policy,
    // vendor kinds, profile overrides, usage, data root …), so a change
    // reaches the node now rather than at its next tick (i256 fix 3).
    nudge_reconcile(state.clone(), node_id.clone());
    Ok(Json(json!({"ok": true, "node_id": node_id})))
}

#[derive(Deserialize)]
struct PlacementBody {
    model: Option<String>,
    image: Option<String>,
    port: Option<i32>,
    tls: Option<bool>,
    env: Option<Value>,
    desired_state: Option<String>,
    /// What the backend SERVES: chat (default) | embed | rerank | decision
    /// (an engine with `constrained_choice` only). With the key
    /// (node, backend, ROLE), the role NAMES the placement: a place with no
    /// role is the default role (`chat`; `harness` for the harness backend),
    /// never "whatever role the row happened to have".
    role: Option<String>,
    /// Place even when the memory-fit check says it does not fit.
    #[serde(default)]
    force: bool,
    /// The hardware the placement runs on: `cpu` | `gpu` (`noo cluster place
    /// --on`). Absent keeps the stored target for the same model and clears
    /// it on a model change (the same rule as env).
    target: Option<String>,
    /// The model's on-disk size as the CLI found it in the controller model
    /// store (a GGUF file). Used for this request's fit check only; never
    /// stored.
    model_size_bytes: Option<u64>,
    /// `--keep-warm` (true) / `--no-keep-warm` (false). Absent keeps the
    /// stored flag for the same model and clears it on a model change (the
    /// target's rule): warm was declared for THAT model.
    keep_warm: Option<bool>,
    /// `--gpu`: the cards a vLLM placement is bound to, each a card index or a
    /// GPU UUID, resolved against the node's reported cards at place time and
    /// stored as UUIDs (`crate::lane_devices`). Absent keeps the stored cards;
    /// an empty list clears them (the default lane only: a named lane names
    /// its cards).
    gpu: Option<Value>,
}

/// Which placements may be declared warm: an ollama chat or decision model,
/// both asked over the chat API. vLLM and llama.cpp hold their one model for
/// as long as they run, and an embedder is not loaded by a generate-shaped
/// preload, so a flag there would be a promise nothing keeps.
pub(crate) fn validate_keep_warm(backend: &str, role: &str, keep_warm: Option<bool>) -> Result<(), String> {
    if keep_warm != Some(true) || (backend == "ollama" && (role == "chat" || role == crate::coordinator::classes::DECISION_ROLE)) {
        return Ok(());
    }
    Err(format!(
        "--keep-warm is for an ollama chat or decision placement (this is {backend}, role {role}): vllm and llamacpp hold their model while they run"
    ))
}

/// Check a requested hardware target against the backend and the node:
/// vLLM has no CPU build here, and `gpu` on a node that reports memory but no
/// GPU would be a placement that can never run as declared. A node that
/// reports nothing is not refused (unknown is not "no GPU").
pub(crate) fn validate_target(backend: &str, target: Option<&str>, node: &Value) -> Result<(), String> {
    let Some(t) = target else { return Ok(()) };
    if !crate::placement_fit::TARGETS.contains(&t) {
        return Err(format!("target must be one of {}", crate::placement_fit::TARGETS.join(", ")));
    }
    if backend == "harness" {
        return Err("the harness is a host service: it has no hardware target".into());
    }
    if t == "cpu" && crate::backend_key::is_vllm(backend) {
        return Err("vLLM runs on a GPU only: place a llamacpp or ollama model to run on cpu".into());
    }
    if t == "gpu" && crate::placement_fit::node_reports_memory(node) && !crate::placement_fit::node_has_gpu(node) {
        return Err("this node reports no GPU: place it with target cpu".into());
    }
    // llamacpp `gpu` is accepted on any GPU node, and fits and runs as cpu on
    // one that cannot use the CUDA image (no nvidia runtime, compute below
    // 6.1): placement_fit::resolve_target (llamacpp_gpu_usable) and the node
    // agent (docker.LlamacppGPUUsable) apply the same rule.
    Ok(())
}

/// The vLLM image this release pins (`docker-compose.cluster.yml`, the agent's
/// `backends.go`), the CUDA it is built on, and the lowest GPU compute
/// capability that CUDA supports. CUDA 13 dropped compute capability below 7.5
/// (Pascal, Volta), so this vLLM cannot start on such a GPU. A property of the
/// IMAGE, not of vLLM: `tests/test_vllm_compute_floor.py` fails when the pin
/// moves and these do not. The CLI (`noo-cli/src/vllm_floor.rs`) and the agent
/// (`docker.VllmMinComputeCap`) declare the same floor.
pub(crate) const VLLM_IMAGE_TAG: &str = "v0.25.0";
pub(crate) const VLLM_IMAGE_CUDA: &str = "13.0";
pub(crate) const VLLM_MIN_COMPUTE_CAP: &str = "7.5";

/// The backends that run the pinned vLLM image.
pub(crate) fn is_vllm_backend(backend: &str) -> bool {
    crate::backend_key::is_vllm(backend)
}

/// What the pinned vLLM makes of a GPU of compute capability `cap` (the
/// node's `gpu_compute_cap`, the LOWEST of its GPUs). Unknown is its own
/// outcome, not "below": an agent older than 0.6.18 does not report
/// `gpu_compute_cap`, nor does a node with no heartbeat yet or one whose
/// nvidia-smi cannot answer. A refusal rests on a KNOWN fact; unknown only
/// warns (place) or is not recommended (advice).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum VllmCompute {
    /// At or above the floor.
    Usable,
    /// Known and below the floor: why, naming the cap and the floor.
    Below(String),
    /// Not reported: why that matters.
    Unknown(String),
}

/// The requirement, in one clause.
fn vllm_needs() -> String {
    format!("vLLM {VLLM_IMAGE_TAG} is built on CUDA {VLLM_IMAGE_CUDA}, which needs GPU compute capability {VLLM_MIN_COMPUTE_CAP}+")
}

pub(crate) fn vllm_compute(cap: Option<&str>) -> VllmCompute {
    match cap.and_then(|c| crate::node_workloads::compute_cap_at_least(c, VLLM_MIN_COMPUTE_CAP)) {
        Some(true) => VllmCompute::Usable,
        Some(false) => VllmCompute::Below(format!("{}; this node's GPU is compute {}", vllm_needs(), cap.unwrap_or("?"))),
        None => VllmCompute::Unknown(format!(
            "this node's GPU compute capability is unknown: it could not be read (no gpu_compute_cap: an agent older than 0.6.18, no heartbeat yet, or nvidia-smi could not answer), and {} — on an older GPU it will not start",
            vllm_needs()
        )),
    }
}

/// A vLLM placement on a node KNOWN to be below the vLLM image's compute floor
/// is refused, naming the node, its compute capability, the floor and the
/// alternative. An unknown capability proceeds with one warning (Ok(Some)).
/// Any other backend, or a stopped placement, is not judged.
pub(crate) fn validate_vllm_compute(node_id: &str, backend: &str, desired: &str, node: &Value) -> Result<Option<String>, String> {
    if desired != "running" || !is_vllm_backend(backend) {
        return Ok(None);
    }
    match vllm_compute(node.get("gpu_compute_cap").and_then(Value::as_str)) {
        VllmCompute::Usable => Ok(None),
        VllmCompute::Unknown(why) => Ok(Some(format!("{backend} on {node_id}: {why}"))),
        VllmCompute::Below(why) => Err(format!(
            "{backend} cannot run on {node_id}: {why}. Place the model on ollama (it runs on this GPU) or llamacpp instead: noo cluster place {node_id} ollama <model>"
        )),
    }
}

/// A vLLM placement's GPU ask (`noo cluster place <node> vllm <model> --gpus N`,
/// stored as env `GPU_COUNT`), judged against what the placement says and what
/// the node's last heartbeat shows. `env` is the env the request sends (None:
/// the request leaves the stored env alone, nothing to judge).
///
/// Refused: a count that is not a whole number of 1 or more; a
/// `TENSOR_PARALLEL_SIZE` that differs from the count (the node sets it to the
/// count when the placement does not, and never runs the two apart); a count
/// above the cards the node reports, unless `force`, which places it with a
/// warning (the node agent still refuses to start on fewer cards than asked,
/// and says so). A node that reports no card count is not refused. Only the
/// `vllm` backend carries the ask: the node agent reads it for no other.
pub(crate) fn validate_vllm_gpus(node_id: &str, backend: &str, desired: &str, env: Option<&Value>, node: &Value, force: bool) -> Result<Option<String>, String> {
    if desired != "running" || !crate::backend_key::is_kind(backend, "vllm") {
        return Ok(None);
    }
    let Some(env) = env.and_then(Value::as_object) else { return Ok(None) };
    fn whole(v: &Value) -> Option<u64> {
        match v {
            Value::String(s) => s.trim().parse::<u64>().ok(),
            v => v.as_u64(),
        }
    }
    let present = |k: &str| env.get(k).filter(|v| !v.is_null() && v.as_str().is_none_or(|s| !s.trim().is_empty()));
    let Some(raw) = present("GPU_COUNT") else { return Ok(None) };
    let count = whole(raw).filter(|n| *n >= 1).ok_or_else(|| {
        format!("GPU_COUNT must be a whole number of GPUs, 1 or more (noo cluster place {node_id} vllm <model> --gpus 2), not {raw}")
    })?;
    if let Some(tp) = present("TENSOR_PARALLEL_SIZE") {
        if whole(tp) != Some(count) {
            return Err(format!(
                "TENSOR_PARALLEL_SIZE={tp} disagrees with GPU_COUNT={count}: a placement on {count} GPUs runs tensor-parallel {count}. Drop TENSOR_PARALLEL_SIZE and the node sets it"
            ));
        }
    }
    match crate::placement_fit::node_card_count(node) {
        Some(have) if count > have => {
            let why = format!(
                "vllm on {node_id} is asked for {count} GPUs and the node's last heartbeat shows {have} NVIDIA card(s); the node will not start it on fewer"
            );
            if force {
                Ok(Some(format!("forced past a GPU count the node cannot give: {why}")))
            } else {
                Err(format!("{why}. Place it with --gpus {have} or fewer, or on a node with {count} cards (--force places it anyway)"))
            }
        }
        _ => Ok(None),
    }
}

/// The node agent's image-pull space constants (node-agent-go
/// `docker/image_space.go`): the headroom kept on each filesystem
/// (`imageSpaceMargin`), and the floor of its load estimate's tar + N GiB arm
/// (`imageLoadExtraFloor`). A place-time check that disagreed with the agent
/// would either refuse what the node can pull or pass what it refuses.
pub(crate) const IMAGE_SPACE_MARGIN: u64 = 512 << 20;
pub(crate) const IMAGE_LOAD_EXTRA_FLOOR: u64 = 2 << 30;

/// Twin of the agent's `imageLoadNeed`: what it assumes `docker load` of a
/// tar of `tar` bytes needs in Docker's data root, the larger of 2 × the tar
/// or the tar + 2 GiB.
pub(crate) fn agent_image_load_estimate(tar: u64) -> u64 {
    tar.saturating_mul(2).max(tar.saturating_add(IMAGE_LOAD_EXTRA_FLOOR))
}

/// What pulling one staged image needs on a node whose staging dir and Docker
/// data root are one filesystem (the agent's same-filesystem formula): the
/// tar, plus the load, plus the margin. The load is the image's recorded
/// unpacked size, or the agent's own estimate when that is larger: the
/// gateway never passes what the agent's same-filesystem check refuses, and
/// is stricter only when the image really unpacks to more than that estimate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ImageSpaceNeed {
    pub tar: u64,
    pub unpacked: u64,
    pub load: u64,
    pub margin: u64,
    pub total: u64,
}

pub(crate) fn image_space_need(tar: u64, unpacked: u64) -> ImageSpaceNeed {
    let load = unpacked.max(agent_image_load_estimate(tar));
    ImageSpaceNeed { tar, unpacked, load, margin: IMAGE_SPACE_MARGIN, total: tar.saturating_add(load).saturating_add(IMAGE_SPACE_MARGIN) }
}

/// The staged image a placement would pull, as the place-time space check
/// reads it: its ref, its image ID and tar size (the staging index and the
/// store), and its unpacked size (`docker image inspect .Size` at stage
/// time; None for an image staged before that was recorded).
#[derive(Debug, Clone, Default)]
pub(crate) struct ImageSpaceFacts {
    pub image: String,
    pub image_id: Option<String>,
    pub tar_bytes: Option<u64>,
    pub unpacked_bytes: Option<u64>,
}

/// Whether a node holds an image, as its heartbeat says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Holding {
    /// It holds it: a pull moves no tar.
    Held,
    /// Its agent inspected the ref and Docker does not have it.
    NotHeld,
    /// Nothing says: an agent older than `held_images`, or one whose release
    /// tag (so whose ref) differs from the staged one.
    Unknown,
}

/// Does the node already hold `image`?
/// - Held: `held_images[ref]` is true (the agent's own `docker image
///   inspect`, i1036), or a row of `image_sources` (each image this agent run
///   started a container from) has the staged image ID (the agent then
///   retags, moving no tar) or, when an ID is unknown on either side, the
///   same ref.
/// - NotHeld: `held_images[ref]` is false.
/// - Unknown: neither says.
pub(crate) fn node_holds_image(node: &Value, image: &str, staged_id: Option<&str>) -> Holding {
    use crate::routes::artifacts::staged_ref;
    let want = staged_ref(image);
    let staged_id = staged_id.filter(|i| !i.is_empty());
    let started = node.get("image_sources").and_then(Value::as_array).is_some_and(|rows| {
        rows.iter().any(|r| {
            let id = r.get("image_id").and_then(Value::as_str).filter(|i| !i.is_empty());
            match (staged_id, id) {
                (Some(s), Some(i)) => s == i,
                _ => r.get("image").and_then(Value::as_str).is_some_and(|i| staged_ref(i) == want),
            }
        })
    });
    if started {
        return Holding::Held;
    }
    match node.get("held_images").and_then(|h| h.get(want)).and_then(Value::as_bool) {
        Some(true) => Holding::Held,
        Some(false) => Holding::NotHeld,
        None => Holding::Unknown,
    }
}

/// Tenths of a GB (10^8 bytes) for the texts: the need's parts rounded UP, so
/// the parts shown add up to the total shown and never understate it; the
/// free figure rounded down.
fn gb_tenths_up(bytes: u64) -> u64 {
    bytes.div_ceil(100_000_000)
}

fn gb(tenths: u64) -> String {
    format!("{}.{}", tenths / 10, tenths % 10)
}

/// "X GB free" and "about Y GB to pull and unpack (tar A + unpacked B +
/// margin C; …)": Y is the sum of the parts as shown.
fn image_space_figures(free: u64, need: &ImageSpaceNeed) -> (String, String) {
    let (tar, load, margin) = (gb_tenths_up(need.tar), gb_tenths_up(need.load), gb_tenths_up(need.margin));
    let total = tar + load + margin;
    let free = format!("{} GB free", gb(free / 100_000_000));
    let need = format!(
        "about {} GB to pull and unpack (tar {} + unpacked {} + margin {}; the unpacked figure is the larger of the image's \
         recorded size, {} GB, and the node agent's own estimate, which its pull check uses)",
        gb(total),
        gb(tar),
        gb(load),
        gb(margin),
        gb(gb_tenths_up(need.unpacked)),
    );
    (free, need)
}

/// noo's own reclaim first, never a raw docker command.
fn image_space_reclaim(node_id: &str) -> String {
    format!(
        "free space with noo's reclaim: `noo autonomy decisions -l disk_watermark` shows what it would free on {node_id}; \
         `noo autonomy live disk_watermark` lets it act (an operator decision; see docs/operating/disk-and-images.md)"
    )
}

/// The refusal for a GPU llama.cpp placement on a node that does not hold
/// the CUDA image and is known to lack the room to pull it.
pub(crate) fn image_space_refusal(node_id: &str, model: Option<&str>, image: &str, free: u64, need: &ImageSpaceNeed) -> String {
    let (free, need) = image_space_figures(free, need);
    format!(
        "{node_id} has {free} in its image store and does not hold {image}, which needs {need}, so the llamacpp start would \
         wait on the node for space (the image store is the least free of Docker's data root, containerd's root and the agent's \
         staging dir). To place it: {reclaim}. Or place it on cpu: `noo cluster place {node_id} llamacpp {model} --on cpu`. \
         --force places it anyway",
        reclaim = image_space_reclaim(node_id),
        model = model.map(str::trim).filter(|m| !m.is_empty()).unwrap_or("<model>"),
    )
}

/// i1036: a running llama.cpp placement on the node's GPU starts the CUDA
/// image (~2.6 GB tar, ~4 GB unpacked, sharing no layers with the CPU one).
/// When the node does NOT hold it ([`Holding::NotHeld`]) and is KNOWN to have
/// less free space (`image_store_free_bytes`) than the pull needs
/// ([`image_space_need`]), it is refused (Err), naming the numbers and the
/// remedy. Unknown on any side (whether it holds the image, its free space,
/// the image's unpacked size) proceeds with one warning (Ok(Some)) saying
/// what is unknown; no guessed ratio stands in for a missing size. A node
/// that holds it, any other backend, or llama.cpp on cpu is not judged.
pub(crate) fn validate_image_space(node_id: &str, backend: &str, on_gpu: bool, model: Option<&str>, img: &ImageSpaceFacts, node: &Value) -> Result<Option<String>, String> {
    if backend != "llamacpp" || !on_gpu {
        return Ok(None);
    }
    let holding = node_holds_image(node, &img.image, img.image_id.as_deref());
    if holding == Holding::Held {
        return Ok(None);
    }
    let image = img.image.as_str();
    let Some(free) = node.get("image_store_free_bytes").and_then(Value::as_u64) else {
        return Ok(Some(format!(
            "{backend} on {node_id}: whether {image} fits on this node is unknown: it does not report image_store_free_bytes \
             (an agent older than this release, or its disks could not be read). Pulling it needs about the tar plus its unpacked \
             size plus 512 MiB free; `noo cluster show {node_id}` shows its disks"
        )));
    };
    let (Some(tar), Some(unpacked)) = (img.tar_bytes.filter(|b| *b > 0), img.unpacked_bytes.filter(|b| *b > 0)) else {
        return Ok(Some(format!(
            "{backend} on {node_id}: whether {image} fits in the {} GB free there is unknown: its unpacked size was not recorded \
             when it was staged (staged by an older noo). Restage it to record it: `noo cluster sync-images {node_id} -i {}`",
            gb(free / 100_000_000),
            crate::routes::artifacts::staged_ref(image)
        )));
    };
    let need = image_space_need(tar, unpacked);
    if free >= need.total {
        return Ok(None);
    }
    if holding == Holding::NotHeld {
        return Err(image_space_refusal(node_id, model, image, free, &need));
    }
    let (free_s, need_s) = image_space_figures(free, &need);
    Ok(Some(format!(
        "{backend} on {node_id}: {node_id} has {free_s} in its image store, and {image} needs {need_s}, but \
         whether the node already holds it is unknown (its agent does not report held_images for it: an agent older than this \
         release, or one on another release tag). If it does not, the start will wait on the node for space; {}",
        image_space_reclaim(node_id)
    )))
}

/// The facts [`validate_image_space`] reads about the image a llama.cpp
/// placement on the GPU pulls (`placement_required_image`, the CUDA build),
/// from the image store `dir` and its staging index: None when there is
/// nothing the gateway can judge (not on the GPU, no store mounted, the
/// node's arch unknown, or the image not staged — the staging check speaks
/// for that).
fn staged_image_space_facts(dir: &std::path::Path, node: &Value, backend: &str, body_image: Option<&str>, on_gpu: bool) -> Option<ImageSpaceFacts> {
    use crate::routes::artifacts as art;
    if backend != "llamacpp" || !on_gpu {
        return None;
    }
    if !dir.is_dir() {
        return None;
    }
    let arch = node["capabilities"]["arch"].as_str().or_else(|| node["arch"].as_str()).unwrap_or("");
    if arch.is_empty() {
        return None;
    }
    let index = art::read_staged_index(dir);
    let image = art::placement_required_image(backend, body_image, arch, index.release.as_ref(), &index.own_roots, true)?;
    if !art::image_is_staged(dir, &image, arch) {
        return None;
    }
    let staged = art::staged_ref(&image);
    let rec = index.images.iter().find(|i| i.image == staged && i.arch == arch);
    let tar_bytes = rec
        .map(|r| r.tar.clone())
        .into_iter()
        .chain([art::image_tar_gz_name(staged, arch), art::image_tar_name(staged, arch)])
        .filter(|t| !t.is_empty())
        .find_map(|t| std::fs::metadata(dir.join(t)).ok().filter(|m| m.is_file()).map(|m| m.len()));
    Some(ImageSpaceFacts {
        image_id: rec.map(|r| r.image_id.clone()).filter(|i| !i.is_empty()),
        tar_bytes,
        unpacked_bytes: rec.and_then(|r| r.unpacked_bytes).filter(|b| *b > 0),
        image,
    })
}

/// The roles a placement may name.
pub const PLACEMENT_ROLES: &[&str] = &["chat", "embed", "rerank", "decision", "harness"];

/// The role a placement request names: explicit, else the backend's default
/// (`harness` for the harness backend, `rerank` for the reranker, `chat` for
/// everything else).
///
/// A `reranker` (llama.cpp `--reranking`) serves the rerank role only: a bare
/// place (`noo cluster place <node> reranker <file>.gguf`, the documented
/// form) is `rerank`, and any other role is refused. Until 0.6.30-rc.6 the
/// bare form stored `chat`, so the reranker never routed. Any other backend
/// may still be placed for `rerank`, as before.
///
/// A `decision` placement answers with one of a caller's listed options, so
/// its engine must be able to hold an answer to a list of choices.
pub(crate) fn resolve_role(backend: &str, role: Option<&str>) -> Result<String, String> {
    let r = match (backend, role.map(str::trim).filter(|r| !r.is_empty())) {
        ("harness", None) | ("harness", Some("harness")) => "harness",
        ("harness", Some(other)) => return Err(format!("the harness has no role {other:?}")),
        ("reranker", None) | ("reranker", Some("rerank")) => "rerank",
        ("reranker", Some(other)) => return Err(reranker_role_refusal(other)),
        (_, None) => "chat",
        (_, Some(r)) => r,
    };
    if !PLACEMENT_ROLES.contains(&r) {
        return Err(format!("role must be one of {}", PLACEMENT_ROLES.join(", ")));
    }
    if r == "harness" && backend != "harness" {
        return Err("role 'harness' belongs to the 'harness' backend only".into());
    }
    if r == crate::coordinator::classes::DECISION_ROLE && !crate::engine::has_constrained_choice(backend) {
        return Err(format!(
            "role 'decision' needs an engine that can hold an answer to a list of choices (constrained_choice), and '{backend}' cannot: place it on {}",
            crate::engine::or_list(&crate::engine::constrained_choice_engines())
        ));
    }
    Ok(r.to_string())
}

/// Why a `reranker` placement may not name `role`. The CLI says the same.
pub(crate) fn reranker_role_refusal(role: &str) -> String {
    format!("a reranker serves the rerank role only, not {role:?}: place it with no role (or role rerank)")
}

/// The placement upsert, keyed (node, backend, ROLE) -- and, for role=embed
/// only, the MODEL (a node may serve several embedding spaces: one embed row
/// per model; migration 098). A const so the
/// column/value arity is test-pinned and the DB test runs the real text.
///
/// When the MODEL changes, env does not carry over from the previous model
/// (2026-10-08: re-placing gemma over harrier inherited harrier's
/// OLLAMA_NUM_PARALLEL=4): the new env is the one given, or empty. Within the
/// same model an omitted env keeps the stored one. The role is part of the key,
/// so it can never be inherited either. Every `SET` expression reads the OLD
/// row, so `model` comparisons are against what was stored.
pub(crate) const PLACEMENT_UPSERT: &str =
    "INSERT INTO noo_backend_placements (node_id, backend, model, image, port, tls, env, desired_state, role, target, memory_limit_bytes, keep_warm, updated_at) \
     VALUES ($1, $2, $3, $4, $5, COALESCE($6, false), COALESCE($7, '{}'::jsonb), $8, $9, $10, $11, COALESCE($12, false), NOW()) \
     ON CONFLICT (node_id, backend, role, (CASE WHEN role = 'embed' THEN model ELSE '' END)) DO UPDATE SET \
       env   = CASE WHEN $3::text IS NOT NULL AND $3::text IS DISTINCT FROM noo_backend_placements.model \
                    THEN COALESCE($7, '{}'::jsonb) ELSE COALESCE($7, noo_backend_placements.env) END, \
       target = CASE WHEN $10::text IS NOT NULL THEN $10::text \
                     WHEN $3::text IS NOT NULL AND $3::text IS DISTINCT FROM noo_backend_placements.model THEN NULL \
                     ELSE noo_backend_placements.target END, \
       memory_limit_bytes = CASE WHEN $11::bigint IS NOT NULL THEN $11::bigint \
                     WHEN $3::text IS NOT NULL AND $3::text IS DISTINCT FROM noo_backend_placements.model THEN NULL \
                     ELSE noo_backend_placements.memory_limit_bytes END, \
       keep_warm = CASE WHEN $12::boolean IS NOT NULL THEN $12::boolean \
                     WHEN $3::text IS NOT NULL AND $3::text IS DISTINCT FROM noo_backend_placements.model THEN false \
                     ELSE noo_backend_placements.keep_warm END, \
       model = COALESCE($3, noo_backend_placements.model), \
       image = COALESCE($4, noo_backend_placements.image), \
       port  = COALESCE($5, noo_backend_placements.port), \
       tls   = COALESCE($6, noo_backend_placements.tls), \
       desired_state = $8, \
       updated_at = NOW()";

/// No env: the peer of a placement whose stored env is not an object.
static EMPTY_ENV: std::sync::LazyLock<serde_json::Map<String, Value>> = std::sync::LazyLock::new(serde_json::Map::new);

/// A placement row's lane and cards, added to its JSON only when set: an
/// older agent ignores a key it does not know, and a row with neither is
/// byte-for-byte what it was.
pub(crate) fn placement_cards_json(row: &mut Value, backend: &str, devices: &[String]) {
    if let Some(lane) = crate::backend_key::lane_of(backend) {
        row["lane"] = json!(lane);
    }
    if !devices.is_empty() {
        row["gpu_devices"] = json!(devices);
    }
}

/// A refused card or lane ask as its 400 with the machine-readable code.
fn lane_refusal(r: crate::lane_devices::Refusal) -> AppError {
    AppError::BadRequestCode { code: r.code, msg: r.msg }
}

/// One stored placement, as the fit check needs it.
#[derive(Clone, Debug)]
pub(crate) struct StoredPlacement {
    pub backend: String,
    pub role: String,
    pub model: Option<String>,
    pub env: Value,
    pub desired_state: String,
    /// The declared hardware target (`cpu` | `gpu`), NULL when undeclared.
    pub target: Option<String>,
    /// `--keep-warm`: held resident by the node agent (the fit check marks it).
    pub keep_warm: bool,
    /// The GPU UUIDs a vLLM placement is bound to (`--gpu`); empty for every
    /// placement that names no cards.
    pub gpu_devices: Vec<String>,
}

/// A stored `gpu_devices` column as the list of UUIDs it holds (NULL, or
/// anything that is not an array of strings, is none).
pub(crate) fn gpu_devices_of(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|u| u.as_str().map(str::to_string)).collect())
        .unwrap_or_default()
}

/// The keep-warm flag a placement would have AFTER the upsert: the given one,
/// else the stored one while the model is unchanged, else off
/// ([`PLACEMENT_UPSERT`]'s rule).
pub(crate) fn effective_keep_warm_after_upsert(
    existing: Option<&StoredPlacement>,
    body_model: Option<&str>,
    body_keep_warm: Option<bool>,
) -> bool {
    if let Some(k) = body_keep_warm {
        return k;
    }
    let changed = matches!((body_model, existing.and_then(|e| e.model.as_deref())), (Some(n), Some(o)) if n != o);
    !changed && existing.is_some_and(|e| e.keep_warm)
}

/// The target a placement would have AFTER the upsert: the given one, else the
/// stored one while the model is unchanged ([`PLACEMENT_UPSERT`]'s rule).
pub(crate) fn effective_target_after_upsert(
    existing: Option<&StoredPlacement>,
    body_model: Option<&str>,
    body_target: Option<&str>,
) -> Option<String> {
    if let Some(t) = body_target {
        return Some(t.to_string());
    }
    let changed = matches!((body_model, existing.and_then(|e| e.model.as_deref())), (Some(n), Some(o)) if n != o);
    if changed {
        return None;
    }
    existing.and_then(|e| e.target.clone())
}

/// The model and env a placement would have AFTER the upsert, mirroring
/// [`PLACEMENT_UPSERT`]'s carry-over rule in Rust for the fit check.
pub(crate) fn effective_after_upsert(
    existing: Option<&StoredPlacement>,
    body_model: Option<&str>,
    body_env: Option<&Value>,
) -> (Option<String>, Value) {
    let model = body_model.map(str::to_string).or_else(|| existing.and_then(|e| e.model.clone()));
    let changed = matches!((body_model, existing.and_then(|e| e.model.as_deref())), (Some(n), Some(o)) if n != o)
        || (body_model.is_some() && existing.is_none());
    let env = match (body_env, existing) {
        (Some(e), _) => e.clone(),
        (None, Some(e)) if !changed => e.env.clone(),
        _ => json!({}),
    };
    (model, env)
}

fn spec_of(sp: &StoredPlacement) -> Option<crate::placement_fit::Spec> {
    let model = sp.model.clone().filter(|m| !m.is_empty())?;
    Some(crate::placement_fit::Spec {
        backend: sp.backend.clone(),
        role: sp.role.clone(),
        model,
        env: sp.env.as_object().cloned().unwrap_or_default(),
        target: sp.target.clone(),
        keep_warm: sp.keep_warm,
        gpu_devices: sp.gpu_devices.clone(),
    })
}

/// Whether `e` occupies the slot (backend, role, model): the unique key of
/// `noo_backend_placements`. The model is part of the key for role=embed only
/// (migration 098); `None` there matches any embed row on the backend.
pub(crate) fn same_placement_slot(e: &StoredPlacement, backend: &str, role: &str, model: Option<&str>) -> bool {
    e.backend == backend
        && e.role == role
        && (role != "embed" || model.is_none_or(|m| e.model.as_deref() == Some(m)))
}

/// Running placements on a node that hold memory (the harness is a host
/// service, not a model).
///
/// `replacing` is the (backend, role, model) slot the new row takes over; the
/// model only matters for role=embed, where each model is its own row.
pub(crate) fn fit_specs(existing: &[StoredPlacement], replacing: Option<(&str, &str, Option<&str>)>, new: Option<&StoredPlacement>) -> Vec<crate::placement_fit::Spec> {
    let mut specs: Vec<crate::placement_fit::Spec> = existing
        .iter()
        .filter(|e| e.desired_state == "running" && e.backend != "harness")
        .filter(|e| replacing.map(|(b, r, m)| !same_placement_slot(e, b, r, m)).unwrap_or(true))
        // A reranker place replaces EVERY reranker row on the node
        // (`normalise_reranker_rows` folds a release candidate's chat-stored
        // row into the one rerank row), so none of them is counted twice.
        .filter(|e| !(e.backend == "reranker" && replacing.is_some_and(|(b, _, _)| b == "reranker")))
        .filter_map(spec_of)
        .collect();
    if let Some(n) = new.filter(|n| n.desired_state == "running" && n.backend != "harness") {
        specs.extend(spec_of(n));
    }
    specs
}

/// The fit of harness `kind` on `node_id` (i226 phase B): the node's
/// running chat placements' smallest window against the kind's floor, with
/// the profile (tier default and overrides) deciding the window where a
/// placement sets none and whether Claude Code runs its slim launch. Also
/// the chat placement to raise, `(backend, model)`.
async fn harness_kind_fit(
    state: &AppState,
    node_id: &str,
    kind: &crate::harness_kinds::HarnessKind,
    existing: &[StoredPlacement],
) -> Result<(crate::harness_fit::Fit, Option<(String, String)>), AppError> {
    let chats: Vec<&StoredPlacement> = existing
        .iter()
        .filter(|p| p.backend != "harness" && p.desired_state == "running" && p.role == "chat")
        .collect();
    let record: Value = match state.js.get_key_value("mesh_nodes").await {
        Ok(kv) => match kv.get(node_id).await {
            Ok(Some(e)) => serde_json::from_slice::<Value>(&e).unwrap_or_else(|_| json!({})),
            _ => json!({}),
        },
        Err(_) => json!({}),
    };
    for m in chats.iter().filter_map(|p| p.model.as_deref()) {
        if let Some((reported, table)) = crate::harness_fit::ceiling_disagreement(&record, m) {
            tracing::warn!(
                node = node_id,
                model = m,
                reported,
                table,
                "harness fit: the node reports another context ceiling than config/model-capabilities.json; using the node's"
            );
        }
    }
    let tier = crate::node_tier::derive(&crate::node_tier::facts_from_capabilities(record.get("capabilities").unwrap_or(&json!({}))))
        .tier()
        .and_then(|t| u8::try_from(t).ok());
    // The operator's per-node profile decides the window and the prompt
    // floor: an unreadable one is a 503, not the tier default (#650 sweep).
    let overrides = crate::repo::cluster::node_harness_profile_overrides(&state.db, node_id)
        .await
        .map_err(|e| AppError::Unavailable(format!("cannot read node '{node_id}' harness profile: {e}")))?;
    let profile = crate::harness_profile::resolve(tier, &overrides, None, None);
    let window = crate::harness_fit::node_window(chats.iter().map(|p| (p.backend.as_str(), &p.env, p.model.as_deref())), &record, profile.context);
    let floor = crate::harness_fit::kind_floor(kind, profile.claude_prompt == "slim");
    // The placement whose window decided: the smallest one.
    let chat = chats
        .iter()
        .filter_map(|p| crate::harness_fit::chat_window(&p.backend, &p.env, p.model.as_deref(), &record, profile.context).map(|w| (w.tokens, p)))
        .min_by_key(|(n, _)| *n)
        // No model name, no `noo cluster place` line to suggest.
        .and_then(|(_, p)| p.model.clone().filter(|m| !m.is_empty()).map(|m| (p.backend.clone(), m)));
    Ok((crate::harness_fit::judge(floor, window), chat))
}

pub(crate) async fn stored_placements(state: &AppState, node_id: &str) -> Result<Vec<StoredPlacement>, AppError> {
    #[allow(clippy::type_complexity)]
    let rows: Vec<(String, String, Option<String>, Value, String, Option<String>, bool, Option<Value>)> = sqlx::query_as(
        "SELECT backend, role, model, env, desired_state, target, keep_warm, gpu_devices FROM noo_backend_placements WHERE node_id = $1 ORDER BY backend, role",
    )
    .bind(node_id)
    .fetch_all(&state.db)
    .await
    .map_err(|e| AppError::Internal(format!("placements query: {e}")))?;
    Ok(rows
        .into_iter()
        .map(|(backend, role, model, env, desired_state, target, keep_warm, devices)| StoredPlacement {
            backend, role, model, env, desired_state, target, keep_warm, gpu_devices: gpu_devices_of(devices.as_ref()),
        })
        .collect())
}

/// The node's memory facts for the fit check: its heartbeat record (the
/// `mesh_nodes` KV), topped up from `cluster_nodes` and the operator's
/// `noo_node_config.vram_gb` override. Nothing is probed.
///
/// A database error is `Err` (503), never "no override": the operator's
/// `vram_gb` cap and `usage_profile` used to drop silently, so a placement
/// the declared config refuses was admitted with a larger memory limit.
pub(crate) async fn node_fit_facts(state: &AppState, node_id: &str) -> Result<Value, AppError> {
    let mut node = match state.js.get_key_value("mesh_nodes").await {
        Ok(kv) => match kv.get(node_id).await {
            Ok(Some(e)) => serde_json::from_slice::<Value>(&e).unwrap_or_else(|_| json!({})),
            _ => json!({}),
        },
        Err(_) => json!({}),
    };
    let has = |n: &Value, k: &str| n.get(k).and_then(|v| v.as_f64()).is_some_and(|v| v > 0.0);
    let unreadable = |what: &str, e: sqlx::Error| AppError::Unavailable(format!("cannot read node '{node_id}' {what}: {e}"));
    if !has(&node, "vram_gb") || !has(&node, "ram_gb") {
        if let Some((vram, ram)) = sqlx::query_as::<_, (Option<f64>, Option<f64>)>(
            "SELECT vram_gb, ram_gb FROM cluster_nodes WHERE node_id = $1",
        )
        .bind(node_id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| unreadable("memory facts", e))?
        {
            if !has(&node, "vram_gb") { if let Some(v) = vram { node["vram_gb"] = json!(v); } }
            if !has(&node, "ram_gb") { if let Some(v) = ram { node["ram_gb"] = json!(v); } }
        }
    }
    let mut usage_stored: Option<String> = None;
    if let Some((v, usage)) = sqlx::query_as::<_, (Option<f64>, Option<String>)>(
        "SELECT vram_gb, usage_profile FROM noo_node_config WHERE node_id = $1",
    )
    .bind(node_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| unreadable("config (vram_gb, usage_profile)", e))?
    {
        if let Some(v) = v.filter(|v| *v > 0.0) { node["vram_gb"] = json!(v); }
        usage_stored = usage;
    }
    let (usage, usage_source) = crate::placement_fit::effective_usage(usage_stored.as_deref(), crate::self_node::is_self_node(node_id));
    node["usage_profile"] = json!(usage);
    node["usage_profile_source"] = json!(usage_source);
    // The controller's own box holds its stack beside its models: the
    // declared basis charges CONTROLLER_STACK_RESERVE_GB to its CPU pool.
    node["controller_stack"] = json!(crate::self_node::is_self_node(node_id));
    node["fleet_model_stats"] = Value::Array(fleet_model_sizes(state, node_id).await);
    Ok(node)
}

/// Every OTHER node's reported model sizes (`model_stats[].size_bytes` from
/// the `mesh_nodes` KV), as `{name, size_bytes}`: how the fit check sizes a
/// model this node has not pulled yet but a neighbour has.
async fn fleet_model_sizes(state: &AppState, node_id: &str) -> Vec<Value> {
    use tokio_stream::StreamExt;
    let Ok(kv) = state.js.get_key_value("mesh_nodes").await else { return Vec::new() };
    let Ok(keys) = kv.keys().await else { return Vec::new() };
    let keys: Vec<String> = keys.filter_map(|k| k.ok()).collect().await;
    let mut out = Vec::new();
    for key in keys.into_iter().filter(|k| k != node_id && k != "gateway") {
        let Ok(Some(entry)) = kv.get(&key).await else { continue };
        let Ok(data) = serde_json::from_slice::<Value>(&entry) else { continue };
        out.extend(sizes_of(&data));
    }
    out
}

/// The `{name, size_bytes}` pairs a node record reports.
pub(crate) fn sizes_of(node: &Value) -> Vec<Value> {
    node["model_stats"]
        .as_array()
        .map(|ms| {
            ms.iter()
                .filter_map(|m| {
                    let name = m["name"].as_str()?;
                    let size = m["size_bytes"].as_u64().filter(|b| *b > 0)?;
                    Some(json!({"name": name, "size_bytes": size}))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Add the controller-store size the CLI found for `model` to the node facts.
fn with_size_hint(node: &mut Value, model: Option<&str>, size: Option<u64>) {
    if let (Some(m), Some(b)) = (model, size.filter(|b| *b > 0)) {
        node["model_size_hints"] = json!([{"name": m, "size_bytes": b}]);
    }
}

/// The not-staged refusal for a placement, or None (staged, nothing the
/// gateway can name, no store mounted, or the node's arch unknown).
/// The bool is whether the node runs NOO_IMAGE_SOURCE=rail (refuse) or not
/// (warn only).
async fn placement_staging_refusal(state: &AppState, node_id: &str, backend: &str, body_image: Option<&str>, target: Option<&str>) -> Option<(String, bool)> {
    use crate::routes::artifacts as art;
    let dir = art::image_store_dir();
    if !dir.is_dir() {
        return None;
    }
    // Fail closed, and say why: an unreadable node is not an unknown arch.
    let node = match node_fit_facts(state, node_id).await {
        Ok(node) => node,
        Err(e) => return Some((format!("cannot check the image is staged for '{node_id}': {e}"), true)),
    };
    let arch = node["capabilities"]["arch"].as_str().or_else(|| node["arch"].as_str()).unwrap_or("").to_string();
    if arch.is_empty() {
        return None;
    }
    let index = art::read_staged_index(&dir);
    // llamacpp on this node's GPU starts the CUDA build: that is the image to
    // have staged (and the one `noo cluster place` stages on this refusal).
    // A CPU node is never asked for it.
    let on_gpu = backend == "llamacpp" && crate::placement_fit::llamacpp_runs_on_gpu(target, &node);
    let image = art::placement_required_image(backend, body_image, &arch, index.release.as_ref(), &index.own_roots, on_gpu)?;
    if art::image_is_staged(&dir, &image, &arch) {
        return None;
    }
    tracing::warn!(node = %node_id, backend = %backend, image = %image, arch = %arch, "placement.image_not_staged");
    // Rail is the only image source: an unstaged image is always a refusal.
    Some((art::not_staged_refusal(node_id, &image, &arch), true))
}

/// What the place-time ollama tag check concluded ([`ollama_tag_check`]).
#[derive(Debug, PartialEq)]
pub(crate) enum OllamaTagCheck {
    /// Nothing to say: the store or the node holds the tag, or the node may
    /// pull it from the registry itself.
    Fine,
    /// Something it needs is unknown: placed, with this warning.
    Warn(String),
    /// Known not deliverable: a 409 unless `force`.
    Refuse(String),
}

/// Does the place-time ollama tag check apply? A running ollama placement on
/// a node that is not the controller's own: the controller's own agent is
/// unplaced (no store URL) and pulls from the registry as it always did.
/// `self_node` is either this gateway's `NOO_SELF_NODE` or the node's own
/// heartbeat saying so (`self_node: true`). Pure.
pub(crate) fn ollama_tag_check_applies(backend: &str, desired: &str, self_node: bool) -> bool {
    backend == "ollama" && desired == "running" && !self_node
}

/// An ollama model name as `ollama list` names it: case-folded, the
/// registry host and `library/` dropped, `:latest` explicit. Pure.
fn ollama_listed_name(m: &str) -> String {
    let m = m.trim().to_ascii_lowercase();
    let m = m.strip_prefix("ollama:").unwrap_or(&m);
    let m = m.strip_prefix("registry.ollama.ai/").unwrap_or(m);
    let m = m.strip_prefix("library/").unwrap_or(m);
    let tagged = m.rfind(':').is_some_and(|i| !m[i..].contains('/'));
    if tagged { m.to_string() } else { format!("{m}:latest") }
}

/// Does the node already hold `tag`? From its heartbeat's
/// `available_models`: the tags its ollama lists (`/api/tags`, always
/// `name:tag`) and the GGUF files in its MODELS_DIR (bare stems), as strings
/// or `{name}`. Listed = yes. NOT listed is a known "no" only when the same
/// list shows the node's ollama answered: it carries at least one ollama tag
/// (a name with a `:`). An ollama that is down, still starting, or holds
/// nothing yet reports no tag at all, and the heartbeat has no field that
/// tells "answered with none" from "did not answer", so an empty list is
/// unknown, never "no". None when the record or the list is absent. Pure.
pub(crate) fn node_holds_ollama_tag(node: Option<&Value>, tag: &str) -> Option<bool> {
    let want = ollama_listed_name(tag);
    let list = node?["available_models"].as_array()?;
    let names: Vec<&str> = list.iter().filter_map(|v| v.as_str().or_else(|| v.get("name").and_then(Value::as_str))).collect();
    if names.iter().any(|n| ollama_listed_name(n) == want) {
        return Some(true);
    }
    let ollama_answered = names.iter().any(|n| n.contains(':'));
    ollama_answered.then_some(false)
}

/// May the node's agent pull an ollama tag from the public registry
/// (`NOO_ALLOW_OLLAMA_REGISTRY_PULL`, node-agent-go/internal/preseed)? From
/// its `node_local` report: the key in `declared` = it may (the report names
/// the key, not its value, and the key exists to say 1); a report without it
/// = it may not. None when the node sends no report (an older agent, or no
/// record): unknown. Pure.
pub(crate) fn node_may_pull_ollama_registry(node: Option<&Value>) -> Option<bool> {
    let report = node?.get("node_local").filter(|r| r.is_object())?;
    Some(report["declared"].as_array().is_some_and(|d| d.iter().any(|k| k["key"].as_str() == Some("NOO_ALLOW_OLLAMA_REGISTRY_PULL"))))
}

/// The 409 code of the ollama tag refusal: `noo cluster place` reads it
/// (noo-cli `OLLAMA_TAG_NOT_STAGED`) to show `next` instead of retrying.
pub(crate) const OLLAMA_TAG_NOT_STAGED: &str = "ollama_tag_not_staged";

/// The refusal for an ollama tag a node cannot get.
pub(crate) fn ollama_tag_refusal(node_id: &str, tag: &str) -> String {
    format!(
        "{node_id} cannot pull {tag} from the public registry (nodes pull models only from the controller's store); \
         stage it first: `noo models fetch ollama:{tag}`, then place again; --force places it anyway"
    )
}

/// The place-time ollama tag check: refuse ONLY on known facts (the store
/// does not hold the tag, the node does not hold it, and the node may not
/// pull from the registry); anything unknown is a warning. Pure.
pub(crate) fn ollama_tag_check(node_id: &str, tag: &str, store_holds: Option<bool>, node_holds: Option<bool>, may_pull: Option<bool>) -> OllamaTagCheck {
    if store_holds == Some(true) || node_holds == Some(true) || may_pull == Some(true) {
        return OllamaTagCheck::Fine;
    }
    if store_holds == Some(false) && node_holds == Some(false) && may_pull == Some(false) {
        return OllamaTagCheck::Refuse(ollama_tag_refusal(node_id, tag));
    }
    let mut unknown: Vec<String> = Vec::new();
    if store_holds.is_none() {
        unknown.push("whether the controller's store holds it".into());
    }
    if node_holds.is_none() {
        unknown.push(format!("whether {node_id} holds it"));
    }
    if may_pull.is_none() {
        unknown.push("whether the node may pull from the registry (NOO_ALLOW_OLLAMA_REGISTRY_PULL)".into());
    }
    OllamaTagCheck::Warn(format!(
        "could not confirm {node_id} can get {tag} (unknown: {}): a node pulls ollama models only from the controller's store; \
         if it is not staged there, stage it: `noo models fetch ollama:{tag}`",
        unknown.join("; ")
    ))
}

/// PUT /api/cluster/nodes/{node_id}/placements/{backend} — upsert.
///
/// Keyed (node, backend, ROLE). The role comes from the body (`role`); the
/// legacy path with no role is the default role, `chat`. A second role on the
/// same backend is a NEW placement beside the first, never a replacement.
/// Before a running model placement is written the memory-fit check runs
/// ([`crate::placement_fit`]): does-not-fit is a 409 naming the budget, each
/// model and the shortfall, unless `force`; tight succeeds with a warning.
/// Ask the node to reconcile now rather than at its next 5-minute tick
/// (`POST /reconcile`, the `reconcile` control op; the agent coalesces
/// nudges). Fire-and-forget: the placement is stored either way and the
/// tick is the fallback, so a node that is off the bus, older than the op
/// (404) or unreachable costs a log line and nothing else. Without this a
/// harness kind change landed up to 5 min after `noo cluster place`
/// (both node-a and node-mac, harness compare 2026-10-24).
pub(super) fn nudge_reconcile(state: Arc<AppState>, node_id: String) {
    tokio::spawn(async move {
        let link = match crate::node_link::NodeLink::for_node(&state, &node_id).await {
            Ok(l) => l,
            Err(e) => {
                tracing::info!(node = %node_id, error = %e, "reconcile_nudge_skipped");
                return;
            }
        };
        match link.request(reqwest::Method::POST, "/reconcile").send().await {
            Ok(r) if r.status().is_success() => tracing::info!(node = %node_id, "reconcile_nudged"),
            Ok(r) => tracing::info!(node = %node_id, status = r.status().as_u16(), "reconcile_nudge_declined"),
            Err(e) => tracing::info!(node = %node_id, error = %e, "reconcile_nudge_failed"),
        }
    });
}

/// Ask every enrolled node to reconcile now: a setting each of them reads from
/// desired-config changed. The same fire-and-forget nudge; a node it does not
/// reach has the change at its next pass.
pub(super) async fn nudge_every_node(state: &Arc<AppState>) {
    match crate::repo::cluster::all_nodes(&state.db).await {
        Ok(nodes) => {
            for (node_id, _, _) in nodes {
                nudge_reconcile(state.clone(), node_id);
            }
        }
        Err(e) => tracing::info!(error = %e, "reconcile_nudge_skipped: the enrolled nodes could not be read"),
    }
}

/// The TEI engine was removed in 0.6.30 (i1182a). A NEW running placement of
/// it is refused with the replacement, never auto-mapped: an HF id is not an
/// Ollama model name, and the embedding model is an embedding-space decision.
///
/// - backend `embedding` (the TEI path): always.
/// - backend `reranker` with a model that is not a `.gguf` file (an HF repo
///   id), or an explicit TEI image: refused. A `.gguf` reranker, and a
///   reranker edit that names no model and no image, pass.
///
/// Pure; `placement_put` calls it before anything is read or written.
pub(crate) fn removed_engine_refusal(node_id: &str, backend: &str, model: Option<&str>, image: Option<&str>) -> Option<String> {
    match backend {
        "embedding" => Some(format!(
            "the TEI embedding engine was removed in 0.6.30: new placements are refused; place an Ollama embedder instead: `noo cluster place {node_id} ollama <model> --role embed`"
        )),
        "reranker" => {
            let tei_image = image.is_some_and(|i| i.to_ascii_lowercase().contains("text-embeddings-inference"));
            let not_gguf = model
                .map(str::trim)
                .filter(|m| !m.is_empty())
                .is_some_and(|m| !m.to_ascii_lowercase().ends_with(".gguf"));
            (tei_image || not_gguf).then(|| format!(
                "the TEI reranker was removed in 0.6.30: new placements are refused; place a GGUF cross-encoder: `noo cluster place {node_id} reranker <file>.gguf` \
                 (e.g. bge-reranker-v2-m3-Q8_0.gguf; ship it with `noo cluster sync-model-files {node_id} -m <file>`)"
            ))
        }
        _ => None,
    }
}

async fn placement_put(
    State(state): State<Arc<AppState>>,
    Path((node_id, backend)): Path<(String, String)>,
    Json(mut body): Json<PlacementBody>,
) -> AppResult {
    // A key is `<kind>` or `<kind>:<lane>`; only kind vllm takes a lane. The
    // whole ask (lane, cards, card in use) is judged below by
    // `lane_devices::plan`; a malformed key is refused before anything is read.
    crate::lane_devices::check_key(&backend).map_err(lane_refusal)?;
    // The engine must be one the gateway knows: an unknown one is refused
    // with the known ones named, never sized as if it were another engine.
    crate::engine::check_placeable(&backend).map_err(|msg| AppError::BadRequestCode { code: crate::engine::ENGINE_UNKNOWN, msg })?;
    let desired = body.desired_state.clone().unwrap_or_else(|| "running".into());
    if !matches!(desired.as_str(), "running" | "stopped") {
        return Err(AppError::BadRequest(
            "desired_state must be 'running' or 'stopped'".into(),
        ));
    }
    // The harness placement: backend `harness` is always role
    // `harness` and nothing else may claim that role.
    let role = resolve_role(&backend, body.role.as_deref()).map_err(AppError::BadRequest)?;
    // i1182a: a new placement of the unsupported TEI engine is refused (a stop
    // still goes through, so an operator can wind an old one down).
    if desired == "running" {
        if let Some(why) = removed_engine_refusal(&node_id, &backend, body.model.as_deref(), body.image.as_deref()) {
            return Err(AppError::BadRequest(why));
        }
    }
    // i150 E1: a node may serve several embedding spaces, so an embed row is
    // keyed by its model too. A body that names none (a bare stop/start, a
    // tuning edit) can only mean "the" embed row there is exactly one of.
    if role == "embed" {
        let named = body.model.as_deref().map(str::trim).filter(|m| !m.is_empty()).map(str::to_string);
        body.model = match named {
            Some(m) => Some(m),
            None => {
                let existing = stored_placements(&state, &node_id).await?;
                let models: Vec<String> = existing
                    .iter()
                    .filter(|e| e.backend == backend && e.role == "embed")
                    .filter_map(|e| e.model.clone().filter(|m| !m.is_empty()))
                    .collect();
                match models.as_slice() {
                    [one] => Some(one.clone()),
                    [] => return Err(AppError::BadRequest(format!("an embed placement names its model: pass model=<model> ({backend} on {node_id} has none)"))),
                    many => return Err(AppError::Conflict(format!("{backend} on {node_id} embeds with several models ({}): name one with model=<model>", many.join(", ")))),
                }
            }
        };
    }
    // i145: every embedding node serves its space's model, so vectors stay
    // comparable. A model no space uses is refused with the way to add one.
    if role == "embed" && desired == "running" {
        if let Some(m) = body.model.as_deref().map(str::trim).filter(|m| !m.is_empty()) {
            if let Some(why) = crate::embedding_spaces::placement_refusal(&crate::embedding_spaces::all(), m) {
                return Err(AppError::Conflict(why));
            }
        }
    }
    // A harness placement may name its KIND in env (followup
    // 1233): `noo` (this gateway's loop, the default) or a foreign kind
    // from config/harness-kinds.json. The node agent enforces what each
    // kind can talk to.
    if backend == "harness" {
        if let Some(kind) = body.env.as_ref().and_then(|e| e.get("NOO_HARNESS_KIND")).and_then(|k| k.as_str()) {
            // The kinds are declared once, in config/harness-kinds.json
            // (crate::harness_kinds); the node agent refuses one whose
            // runner is absent.
            let kinds = crate::harness_kinds::names();
            if !kinds.contains(&kind) {
                return Err(AppError::BadRequest(format!("NOO_HARNESS_KIND must be one of {}", kinds.join(", "))));
            }
        }
    }

    let target = body.target.as_deref().map(str::trim).filter(|t| !t.is_empty());
    // The cards (`gpu`, a lane): index to UUID against the node's reported
    // cards, the count against the env, and every card against the other
    // stored vLLM placements. Before the target and fit checks, so a lane or a
    // card is refused with its own code; `force` is not read here, because it
    // passes fit verdicts and never a card the node cannot give.
    let mut gpu_devices: Option<Vec<String>> = None;
    let mut stored_devices: Vec<String> = Vec::new();
    if crate::backend_key::is_kind(&backend, "vllm") || backend.contains(crate::backend_key::SEP) || body.gpu.is_some() {
        let existing = stored_placements(&state, &node_id).await?;
        let mine = existing.iter().find(|e| same_placement_slot(e, &backend, &role, body.model.as_deref()));
        stored_devices = mine.map(|m| m.gpu_devices.clone()).unwrap_or_default();
        let node = node_record(&state, &node_id).await.unwrap_or_else(|| json!({}));
        let (_, eff_env) = effective_after_upsert(mine, body.model.as_deref(), body.env.as_ref());
        let eff_env = eff_env.as_object().cloned().unwrap_or_default();
        let eff_target = effective_target_after_upsert(mine, body.model.as_deref(), target);
        let peers: Vec<crate::lane_devices::Peer> = existing
            .iter()
            .filter(|e| e.desired_state == "running" && e.backend != backend)
            .map(|e| crate::lane_devices::Peer { backend: &e.backend, env: e.env.as_object().unwrap_or(&EMPTY_ENV), gpu_devices: &e.gpu_devices })
            .collect();
        let ask = crate::lane_devices::Ask {
            node_id: &node_id,
            backend: &backend,
            desired_running: desired == "running",
            gpu: body.gpu.as_ref(),
            stored: &stored_devices,
            target: eff_target.as_deref(),
            env: &eff_env,
        };
        gpu_devices = crate::lane_devices::plan(&ask, &node, &peers).map_err(lane_refusal)?;
        // A card that is lent is not placed onto; `force` never passes this either.
        crate::lane_devices::held_refusal(
            &node,
            &node_id,
            &backend,
            desired == "running",
            gpu_devices.as_deref(),
            &stored_devices,
            &eff_env,
            mine.map(|m| m.env.as_object().unwrap_or(&EMPTY_ENV)),
            mine.is_some_and(|m| m.desired_state == "running"),
        )
        .map_err(lane_refusal)?;
    }
    if target.is_some() {
        let node = node_fit_facts(&state, &node_id).await?;
        validate_target(&backend, target, &node).map_err(AppError::BadRequest)?;
    }
    // The vLLM image's compute floor: a running vLLM placement on a GPU its
    // CUDA is known not to drive is refused here, not left to crash-loop on
    // the node; an unknown capability proceeds with a warning.
    let mut compute_warning: Option<String> = None;
    let mut gpu_warning: Option<String> = None;
    if desired == "running" && is_vllm_backend(&backend) {
        let node = node_fit_facts(&state, &node_id).await?;
        compute_warning = validate_vllm_compute(&node_id, &backend, &desired, &node).map_err(AppError::BadRequest)?;
        gpu_warning = validate_vllm_gpus(&node_id, &backend, &desired, body.env.as_ref(), &node, body.force).map_err(AppError::BadRequest)?;
    }
    validate_keep_warm(&backend, &role, body.keep_warm).map_err(AppError::BadRequest)?;

    // The memory-fit check (multi-role placements). A stopped placement holds
    // no memory and a harness is a host service; neither is judged.
    let mut fit_json = Value::Null;
    let mut fit_warnings: Vec<String> = compute_warning.into_iter().collect();
    fit_warnings.extend(gpu_warning);
    let mut memory_limit: Option<(u64, String)> = None;
    if desired == "running" && backend != "harness" {
        let existing = stored_placements(&state, &node_id).await?;
        let mine = existing.iter().find(|e| same_placement_slot(e, &backend, &role, body.model.as_deref()));
        let (model, env) = effective_after_upsert(mine, body.model.as_deref(), body.env.as_ref());
        let ptarget = effective_target_after_upsert(mine, body.model.as_deref(), target);
        let keep_warm = effective_keep_warm_after_upsert(mine, body.model.as_deref(), body.keep_warm);
        let proposed = StoredPlacement { backend: backend.clone(), role: role.clone(), model, env, desired_state: "running".into(), target: ptarget, keep_warm, gpu_devices: gpu_devices.clone().unwrap_or_default() };
        if proposed.model.as_deref().is_some_and(|m| !m.is_empty()) {
            let mut node = node_fit_facts(&state, &node_id).await?;
            with_size_hint(&mut node, proposed.model.as_deref(), body.model_size_bytes);
            let embed_ctx = crate::embedding_client::EMBED_NUM_CTX;
            let after = crate::placement_fit::evaluate(&node, &fit_specs(&existing, Some((&backend, &role, body.model.as_deref())), Some(&proposed)), embed_ctx);
            let before = crate::placement_fit::evaluate(&node, &fit_specs(&existing, None, None), embed_ctx);
            // Refuse only a placement that is over budget AND makes it worse:
            // an edit to a node that was already over (a tuning change) is not
            // the placement that broke it.
            if after.verdict == crate::placement_fit::Verdict::DoesNotFit && after.total_gb > before.total_gb + 1e-9 {
                if !body.force {
                    return Err(AppError::Conflict(after.refusal_message(&node_id)));
                }
                fit_warnings.push(format!("forced past a does-not-fit verdict: {}", after.refusal_message(&node_id)));
            }
            fit_warnings.extend(after.warnings.iter().cloned());
            // A model larger than the cards it is bound to: the minimal
            // per-card check (what else sits on each card is the node's rule).
            if let Some(why) = spec_of(&proposed).and_then(|sp| crate::placement_fit::pinned_cards_refusal(&node, &sp)) {
                if !body.force {
                    return Err(AppError::Conflict(format!("{why} (--force places it anyway)")));
                }
                fit_warnings.push(format!("forced past a model larger than its cards: {why}"));
            }
            // The llama.cpp container's memory limit, from this placement's row.
            if backend == "llamacpp" {
                if let Some(r) = after.rows.iter().find(|r| r.backend == backend && r.role == role && body.model.as_deref().is_none_or(|m| r.model == m)) {
                    let known = r.weights_gb.is_some() || r.source == "measured";
                    memory_limit = crate::placement_fit::llamacpp_memory_limit(&node, r.total_gb, known, r.target);
                }
            }
            fit_json = after.to_json();
        }
    }

    // i226 phase B: does the harness kind fit the node's chat window? A
    // kind whose first request is larger than the window fails on its first
    // model call (every vendor kind on node-a's 16k vLLM, 2026-10-24); say so
    // here, with the numbers and what fits.
    if desired == "running" && backend == "harness" {
        let kind = body.env.as_ref().and_then(|e| e.get("NOO_HARNESS_KIND")).and_then(|k| k.as_str()).unwrap_or("noo").to_string();
        if let Some(row) = crate::harness_kinds::get(&kind) {
            let existing = stored_placements(&state, &node_id).await?;
            let (fit, chat) = harness_kind_fit(&state, &node_id, row, &existing).await?;
            if let Some(msg) = crate::harness_fit::message(&node_id, &kind, &fit, chat.as_ref().map(|(b, m)| (b.as_str(), m.as_str()))) {
                match fit {
                    crate::harness_fit::Fit::Short { .. } if !body.force => return Err(AppError::Conflict(msg)),
                    crate::harness_fit::Fit::Short { .. } => fit_warnings.push(format!("forced past a window too small for the kind: {msg}")),
                    _ => fit_warnings.push(msg),
                }
            }
        }
    }

    // Is the image this placement needs staged on the controller's artifact
    // rail? A node pulls images only from there (it holds no registry
    // credential), so an unstaged image is a placement that cannot start —
    // say so now, with the command, instead of as a start failure on the
    // node minutes later (host8-ma, llamacpp:v0.2.103 "unauthorized").
    // Judged only when the store is mounted here and the node reports its
    // architecture; `noo cluster place` stages and retries on this refusal.
    if desired == "running" && backend != "harness" {
        let staged_target = body.target.as_deref().map(str::trim).filter(|t| !t.is_empty());
        if let Some((msg, rail)) = placement_staging_refusal(&state, &node_id, &backend, body.image.as_deref(), staged_target).await {
            if rail && !body.force {
                return Err(AppError::Conflict(msg));
            }
            // A node still on NOO_IMAGE_SOURCE=legacy (the rollout default)
            // takes images the pre-rail way: say it, do not refuse.
            fit_warnings.push(if rail { format!("forced past an unstaged image: {msg}") } else { format!("legacy image source on this node: {msg}") });
        }
    }

    // An ollama tag the node cannot get: a node other than the controller's
    // own pulls ollama models only from the controller's store
    // (`ollama_registry_pull_refused` on the node), so a tag nobody staged
    // was accepted here and then never arrived. Refused on known facts only;
    // unknown is a warning.
    if let Some(tag) = body.model.as_deref().map(str::trim).filter(|m| !m.is_empty()) {
        let record = if backend == "ollama" { node_record(&state, &node_id).await } else { None };
        let self_node = crate::self_node::is_self_node(&node_id) || record.as_ref().is_some_and(|r| r["self_node"].as_bool() == Some(true));
        if ollama_tag_check_applies(&backend, &desired, self_node) {
            let store = crate::routes::artifacts::ollama_tag_in_store(&crate::routes::artifacts::gguf_dir(), tag);
            let check = ollama_tag_check(&node_id, tag, store, node_holds_ollama_tag(record.as_ref(), tag), node_may_pull_ollama_registry(record.as_ref()));
            match check {
                OllamaTagCheck::Fine => {}
                OllamaTagCheck::Warn(w) => fit_warnings.push(w),
                OllamaTagCheck::Refuse(msg) if !body.force => {
                    tracing::warn!(node = %node_id, tag = %tag, "placement.ollama_tag_not_staged");
                    let fetch = format!("noo models fetch ollama:{tag}");
                    return Err(AppError::ConflictNext { code: OLLAMA_TAG_NOT_STAGED, msg, next: json!([super::bootstrap::next_cmd(&fetch, &[])]) });
                }
                OllamaTagCheck::Refuse(msg) => fit_warnings.push(format!("forced past an unstaged ollama tag: {msg}")),
            }
        }
    }

    // i1036: room on the node for the CUDA image a GPU llama.cpp pulls. A
    // known shortfall is a 409 here, not a start that fails on the node
    // minutes later; unknown (an older agent, no recorded unpacked size)
    // proceeds with a warning. Same target reading as the staging check.
    if desired == "running" && backend == "llamacpp" {
        let node = node_fit_facts(&state, &node_id).await?;
        let space_target = body.target.as_deref().map(str::trim).filter(|t| !t.is_empty());
        let on_gpu = crate::placement_fit::llamacpp_runs_on_gpu(space_target, &node);
        let store = crate::routes::artifacts::image_store_dir();
        if let Some(img) = staged_image_space_facts(&store, &node, &backend, body.image.as_deref(), on_gpu) {
            match validate_image_space(&node_id, &backend, on_gpu, body.model.as_deref(), &img, &node) {
                Ok(None) => {}
                Ok(Some(warning)) => fit_warnings.push(warning),
                Err(msg) if !body.force => return Err(AppError::Conflict(msg)),
                Err(msg) => fit_warnings.push(format!("forced past a disk shortfall: {msg}")),
            }
        }
    }

    // Ensure a node_config row exists so the FK-ish relationship holds
    // (no hard FK to allow placing ahead of enrollment, but keep a stub).
    sqlx::query(
        "INSERT INTO noo_node_config (node_id, harness_policy, updated_at) VALUES ($1, $2, NOW()) \
         ON CONFLICT (node_id) DO NOTHING",
    )
    .bind(&node_id)
    .bind(crate::coordinator::harness_default_policy())
    .execute(&state.db)
    .await
    .ok();

    // Only ollama hosts several models in one daemon (the node agent honours
    // just the primary row of any other backend), so a second embed model on
    // TEI/llamacpp REPLACES the first, as it always did, instead of adding a
    // row the node could not serve.
    // The replace, the upsert and the kill of this slot's unplace tombstone
    // commit together: a place after an unplace can never be followed by a
    // node removing the container (repo/backend_unplaced.rs).
    let mut tx = state.db.begin().await.map_err(|e| AppError::Internal(format!("placement upsert: {e}")))?;
    // A reranker a 0.6.30 release candidate stored under role chat is
    // corrected in place by this place of it (rerank), so the upsert below
    // hits that one row, keeping its env, target and keep_warm.
    if backend == "reranker" {
        crate::repo::cluster::normalise_reranker_rows(&mut tx, &node_id)
            .await
            .map_err(|e| AppError::Internal(format!("placement upsert: reranker role: {e}")))?;
    }
    if role == "embed" && desired == "running" && backend != "ollama" {
        sqlx::query(
            "DELETE FROM noo_backend_placements WHERE node_id = $1 AND backend = $2 AND role = 'embed' AND model IS DISTINCT FROM $3",
        )
        .bind(&node_id)
        .bind(&backend)
        .bind(&body.model)
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::Internal(format!("placement replace: {e}")))?;
    }

    sqlx::query(PLACEMENT_UPSERT)
        .bind(&node_id)
        .bind(&backend)
        .bind(&body.model)
        .bind(&body.image)
        .bind(body.port)
        .bind(body.tls)
        .bind(&body.env)
        .bind(&desired)
        .bind(&role)
        .bind(target)
        .bind(memory_limit.as_ref().map(|(b, _)| *b as i64))
        .bind(body.keep_warm)
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::Internal(format!("placement upsert: {e}")))?;
    // The cards are written only when they change (never for a placement that
    // names none, so an existing row and an existing body are untouched).
    if gpu_devices.clone().unwrap_or_default() != stored_devices {
        let slot_model = if role == "embed" { body.model.clone().unwrap_or_default() } else { String::new() };
        crate::repo::cluster::set_placement_gpu_devices(&mut tx, &node_id, &backend, &role, &slot_model, gpu_devices.as_ref().map(|d| json!(d)).as_ref())
            .await
            .map_err(|e| AppError::Internal(format!("placement upsert: gpu_devices: {e}")))?;
    }
    crate::repo::backend_unplaced::kill(&mut *tx, &node_id, &backend, &role)
        .await
        .map_err(|e| AppError::Internal(format!("placement upsert: unplace record: {e}")))?;
    tx.commit().await.map_err(|e| AppError::Internal(format!("placement upsert: {e}")))?;
    crate::role_capability::invalidate();
    // Routing reads a cached copy of the placement table: announce the change.
    // This process forgets its copy before `changed` returns, so the next
    // request sees this placement; every other gateway process forgets its own.
    crate::feed::changed(crate::feed::Kind::Placement, crate::feed::ANY);

    tracing::info!(node = %node_id, backend = %backend, role = %role, desired = %desired, "placement_updated");
    nudge_reconcile(state.clone(), node_id.clone());
    Ok(Json(json!({
        "ok": true, "node_id": node_id, "backend": backend, "role": role,
        "lane": crate::backend_key::lane_of(&backend),
        "gpu_devices": gpu_devices,
        "keep_warm": body.keep_warm,
        "fit": fit_json, "warnings": fit_warnings,
        "memory_limit": memory_limit.map(|(b, why)| json!({"bytes": b, "why": why})),
    })))
}

#[derive(Deserialize)]
struct PlacementRoleQuery {
    role: Option<String>,
    /// With `role=embed`: which embed model to remove (a node may serve several).
    model: Option<String>,
}

/// DELETE /api/cluster/nodes/{node_id}/placements/{backend}[?role=<role>|all][&model=<model>]
///
/// With `role`, removes that role's placement only. Without one it keeps the
/// old meaning when it is unambiguous - the backend has exactly one placement,
/// whatever its role - and is a 409 naming the roles when it has several
/// (`role=all` removes them all). A node may serve several embed models (one
/// row each): `model` names which one `role=embed` removes, and an embed
/// removal that leaves the choice open between several models is a 409
/// naming them.
async fn placement_delete(
    State(state): State<Arc<AppState>>,
    ctx: Option<axum::Extension<crate::auth::RequesterCtx>>,
    caller: Option<axum::Extension<crate::auth::ClusterNode>>,
    Path((node_id, backend)): Path<(String, String)>,
    Query(q): Query<PlacementRoleQuery>,
) -> AppResult {
    let rows: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT role, model FROM noo_backend_placements WHERE node_id = $1 AND backend = $2 ORDER BY role, model",
    )
    .bind(&node_id)
    .bind(&backend)
    .fetch_all(&state.db)
    .await
    .map_err(|e| AppError::Internal(format!("placement lookup: {e}")))?;
    let mut roles: Vec<String> = rows.iter().map(|(r, _)| r.clone()).collect();
    roles.dedup();
    let model = q.model.as_deref().map(str::trim).filter(|m| !m.is_empty());
    let target: Option<String> = match q.role.as_deref().map(str::trim).filter(|r| !r.is_empty()) {
        Some("all") => None,
        Some(r) => Some(r.to_string()),
        None if roles.len() > 1 => {
            return Err(AppError::Conflict(format!(
                "{backend} on {node_id} has several role placements ({}): name one with role=<role>, or role=all to remove them all",
                roles.join(", ")
            )))
        }
        // One role: the old unambiguous meaning, unless that role is embed
        // with several models (then the model must be named below).
        None => roles.first().filter(|r| r.as_str() == "embed").cloned(),
    };
    if target.as_deref() == Some("embed") && model.is_none() {
        let models: Vec<&str> = rows.iter().filter(|(r, _)| r == "embed").filter_map(|(_, m)| m.as_deref()).collect();
        if models.len() > 1 {
            return Err(AppError::Conflict(format!(
                "{backend} on {node_id} embeds with several models ({}): name one with model=<model>",
                models.join(", ")
            )));
        }
    }
    // The DELETE and its unplace tombstones commit together: a node removes
    // a backend's container only on an explicit tombstone for exactly
    // (node, backend, role), never because a placement is absent
    // (repo/backend_unplaced.rs). One per role a row was removed for; none
    // when nothing was removed.
    let by = unplace_principal(ctx.as_deref(), caller.as_deref());
    let unplaced_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let mut tx = state.db.begin().await.map_err(|e| AppError::Internal(format!("placement delete: {e}")))?;
    let removed = crate::repo::backend_unplaced::delete_placements(&mut *tx, &node_id, &backend, target.as_deref(), model)
        .await
        .map_err(|e| AppError::Internal(format!("placement delete: {e}")))?;
    for role in tombstone_roles(&removed) {
        crate::repo::backend_unplaced::write(&mut *tx, &node_id, &backend, &role, &unplaced_at, &by)
            .await
            .map_err(|e| AppError::Internal(format!("placement delete: unplace record: {e}")))?;
    }
    tx.commit().await.map_err(|e| AppError::Internal(format!("placement delete: {e}")))?;
    crate::role_capability::invalidate();
    // Routing stops using the removed placement at once, in every gateway
    // process, not when its cached copy expires.
    crate::feed::changed(crate::feed::Kind::Placement, crate::feed::ANY);
    if !removed.is_empty() {
        tracing::info!(node = %node_id, backend = %backend, roles = ?tombstone_roles(&removed), unplaced_at = %unplaced_at, by = %by, "placement_unplaced");
    }

    nudge_reconcile(state.clone(), node_id.clone());
    Ok(Json(json!({"ok": true, "deleted": removed.len()})))
}

/// The roles an unplace writes a tombstone for: each role a row was removed
/// for, once. Empty when nothing was removed (no tombstone without a DELETE).
pub(crate) fn tombstone_roles(removed: &[String]) -> Vec<String> {
    let mut roles: Vec<String> = removed.to_vec();
    roles.sort();
    roles.dedup();
    roles
}

/// Who unplaced: the JWT subject, else the cluster caller's name (the
/// operator CLI on the controller), else `cluster-cli`.
fn unplace_principal(ctx: Option<&crate::auth::RequesterCtx>, caller: Option<&crate::auth::ClusterNode>) -> String {
    ctx.map(|c| c.sub.clone())
        .or_else(|| caller.map(|c| c.0.clone()))
        .unwrap_or_else(|| "cluster-cli".to_string())
}

#[derive(Deserialize)]
struct FitBody {
    /// A placement to try, beside the node's existing ones. Optional: absent
    /// judges the node as it is.
    with: Option<FitWith>,
}

#[derive(Deserialize)]
struct FitWith {
    backend: String,
    model: String,
    role: Option<String>,
    env: Option<Value>,
    /// `cpu` | `gpu` (`noo cluster fit --on`).
    target: Option<String>,
    /// The controller-store file size the CLI found (see `PlacementBody`).
    model_size_bytes: Option<u64>,
}

/// POST /api/cluster/nodes/{node_id}/fit — read-only memory-fit verdict for
/// the node's placements, optionally with one more (`noo cluster fit`). Changes
/// nothing.
async fn placement_fit_post(
    State(state): State<Arc<AppState>>,
    Path(node_id): Path<String>,
    body: Option<Json<FitBody>>,
) -> AppResult {
    let with = body.and_then(|Json(b)| b.with);
    let existing = stored_placements(&state, &node_id).await?;
    let mut node = node_fit_facts(&state, &node_id).await?;
    let mut compute_warning: Option<String> = None;
    let (replacing, proposed) = match &with {
        Some(w) => {
            let role = resolve_role(&w.backend, w.role.as_deref()).map_err(AppError::BadRequest)?;
            let target = w.target.as_deref().map(str::trim).filter(|t| !t.is_empty());
            validate_target(&w.backend, target, &node).map_err(AppError::BadRequest)?;
            compute_warning = validate_vllm_compute(&node_id, &w.backend, "running", &node).map_err(AppError::BadRequest)?;
            let mine = existing.iter().find(|e| same_placement_slot(e, &w.backend, &role, Some(&w.model)));
            let (model, env) = effective_after_upsert(mine, Some(&w.model), w.env.as_ref());
            let target = effective_target_after_upsert(mine, Some(&w.model), target);
            with_size_hint(&mut node, Some(&w.model), w.model_size_bytes);
            let keep_warm = effective_keep_warm_after_upsert(mine, Some(&w.model), None);
            (Some((w.backend.clone(), role.clone(), Some(w.model.clone()))), Some(StoredPlacement { backend: w.backend.clone(), role, model, env, desired_state: "running".into(), target, keep_warm, gpu_devices: mine.map(|m| m.gpu_devices.clone()).unwrap_or_default() }))
        }
        None => (None, None),
    };
    let report = crate::placement_fit::evaluate(
        &node,
        &fit_specs(&existing, replacing.as_ref().map(|(b, r, m)| (b.as_str(), r.as_str(), m.as_deref())), proposed.as_ref()),
        crate::embedding_client::EMBED_NUM_CTX,
    );
    let mut out = report.to_json();
    if let (Some(w), Some(ws)) = (compute_warning, out["warnings"].as_array_mut()) {
        ws.push(json!(w));
    }
    out["node_id"] = json!(node_id);
    out["would_refuse"] = json!(report.verdict == crate::placement_fit::Verdict::DoesNotFit);
    out["usage_profile_source"] = node["usage_profile_source"].clone();
    // What `noo cluster place` tunes from: the node's reported hardware.
    out["hardware"] = json!({
        "cpu_cores": node.get("cpu_cores").cloned().or_else(|| node["capabilities"].get("cpu_cores").cloned()),
        "ram_gb": node.get("ram_gb").cloned(),
        "vram_gb": node.get("vram_gb").cloned(),
        "has_gpu": crate::placement_fit::node_has_gpu(&node),
    });
    Ok(Json(out))
}

// ═══════════════════════════════════════════════════════════════════
// Model classes — the names a consumer may send as `model`, and the
// ordered candidates behind each (coordinator::classes; the design)
// ═══════════════════════════════════════════════════════════════════

/// GET /api/cluster/model-classes — the live class table: declared and
/// derived classes with every candidate's status (`placed` / `available` /
/// `unplaced`) and health, plus the aliases. What `noo cluster class list`
/// prints and the `model classes` row of `noo cluster verify` judges.
async fn model_classes_get(State(state): State<Arc<AppState>>) -> AppResult {
    let table = crate::coordinator::classes::load_table(&state)
        .await
        .map_err(|e| AppError::Unavailable(format!("model classes unavailable: {e}")))?;
    let classes: Vec<Value> = table
        .classes
        .iter()
        .map(|c| {
            // The order a request would take right now (in-flight and stall
            // memory included), and who is left out — `noo cluster verify`'s
            // `default chat` row lists it.
            let ranked = crate::coordinator::classes::rank(
                c,
                &|_| false,
                &|x| crate::coordinator::classes::in_flight(&x.url, &x.backend),
                &|x| crate::coordinator::classes::recently_stalled(&x.url, &x.backend),
            );
            let order: Vec<Value> = ranked
                .order
                .iter()
                .map(|x| {
                    let busy = crate::coordinator::classes::in_flight(&x.url, &x.backend);
                    let stalled = crate::coordinator::classes::recently_stalled(&x.url, &x.backend);
                    json!({
                        "node_id": x.node_id, "backend": x.backend, "model": x.model,
                        "gpu": x.gpu || crate::backend_key::is_vllm(&x.backend),
                        "reason": crate::coordinator::classes::rank_reason(x, busy, stalled),
                    })
                })
                .collect();
            let skipped: Vec<Value> = ranked.skipped.iter().map(|(x, why)| json!({"node_id": x.node_id, "backend": x.backend, "reason": why})).collect();
            // Each candidate (a lane of a node's engine is its own) with the
            // requests this gateway has open to it right now.
            let mut candidates = serde_json::to_value(&c.candidates).unwrap_or(Value::Null);
            if let Some(list) = candidates.as_array_mut() {
                for (row, x) in list.iter_mut().zip(&c.candidates) {
                    row["in_flight"] = json!(crate::coordinator::classes::in_flight(&x.url, &x.backend));
                }
            }
            json!({
                "name": c.name,
                "declared": c.declared,
                "pool": c.pool,
                "dynamic": c.dynamic,
                "routable": c.routable_count(),
                "healthy": c.healthy_count(),
                "candidates": candidates,
                "routing_order": order,
                "skipped": skipped,
                "last_resort": ranked.last_resort,
            })
        })
        .collect();
    let aliases: Vec<Value> = table.aliases.iter().map(|(a, c)| json!({"alias": a, "class": c, "builtin": crate::coordinator::classes::BUILTIN_ALIASES.contains(&a.as_str()), "purpose": crate::coordinator::classes::PURPOSE_ALIASES.iter().any(|p| p.eq_ignore_ascii_case(a))})).collect();
    Ok(Json(json!({"classes": classes, "aliases": aliases})))
}

#[derive(Debug, Deserialize)]
pub(crate) struct ModelClassCandidateBody {
    pub node: String,
    pub backend: String,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub degraded: bool,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ModelClassBody {
    pub candidates: Vec<ModelClassCandidateBody>,
    #[serde(default)]
    pub aliases: Vec<String>,
    /// Peers sharing the load instead of a failover order
    /// (`noo cluster class set … --pool`).
    #[serde(default)]
    pub pool: bool,
}

/// The machine-readable code of a class candidate whose backend key is
/// malformed (it leads the 400's message).
pub(crate) const CLASS_BACKEND_KEY_INVALID: &str = "class_backend_key_invalid";

/// A validation message as its 400: a message that leads with
/// [`CLASS_BACKEND_KEY_INVALID`] carries that code.
fn class_refusal(msg: String) -> AppError {
    match msg.strip_prefix(&format!("{CLASS_BACKEND_KEY_INVALID}: ")) {
        Some(rest) => AppError::BadRequestCode { code: CLASS_BACKEND_KEY_INVALID, msg: rest.to_string() },
        None => AppError::BadRequest(msg),
    }
}

/// Validate a class declaration. Pure, so the rules are tested: a valid
/// name (compared case-insensitively — `Chat-Default` IS `chat-default`,
/// and is stored as the reserved lowercase `chat-default`; any other name is
/// stored as typed and advertised under the spelling its nodes serve, see
/// `classes::advertised_name`), at least one candidate, inference backends
/// only, a well-formed `model` where given, no duplicate (node, backend),
/// the first candidate not degraded (a class whose first choice is already
/// "a different model" declares nothing), aliases valid and NOT the name of
/// any class — declared or derived, so an alias can never shadow a served
/// model (`gemma4:26b` → chat-default would turn an exact 26b pin into the
/// 12B) — and not owned by another class (an alias is one class's).
///
/// A class NAMED after a served model must serve it: its first candidate's
/// resolved model (the declared one, else what `served_by(node, backend)`
/// reports that backend running) must be that model — otherwise an exact
/// pin of `gemma4:26b` would silently get whatever the class serves, the
/// alias-shadowing hole through the class-name door.
///
/// `all_classes` is every class name in the live table except this one;
/// `owned_aliases` is `(alias, class)` for every declared alias;
/// `served_by` answers what a (node, backend) currently serves, `None` when
/// the gateway cannot tell.
pub(crate) fn validate_model_class(
    name: &str,
    body: &ModelClassBody,
    all_classes: &[String],
    owned_aliases: &[(String, String)],
    served_by: &dyn Fn(&str, &str) -> Option<String>,
) -> Result<crate::coordinator::classes::DeclaredClass, String> {
    use crate::coordinator::classes::{norm_model, valid_model, valid_name, DeclaredCandidate, DeclaredClass};
    valid_name(name)?;
    let name = if name.trim().eq_ignore_ascii_case(crate::coordinator::classes::CHAT_DEFAULT) {
        crate::coordinator::classes::CHAT_DEFAULT.to_string()
    } else {
        name.trim().to_string()
    };
    if body.candidates.is_empty() {
        return Err("a class needs at least one candidate".into());
    }
    let mut seen = std::collections::HashSet::new();
    let mut candidates = Vec::with_capacity(body.candidates.len());
    for (i, c) in body.candidates.iter().enumerate() {
        let node = c.node.trim();
        let backend = c.backend.trim();
        if node.is_empty() || backend.is_empty() {
            return Err(format!("candidate {i}: node and backend are required"));
        }
        // `<kind>` (every running lane of the kind) or `<kind>:<lane>`: the
        // key must be well formed and of an inference kind. The lane need
        // not be running now, as for a plain backend.
        if let Err(e) = crate::backend_key::parse(backend) {
            return Err(format!(
                "{CLASS_BACKEND_KEY_INVALID}: candidate {i}: backend '{backend}' is not <kind> or <kind>:<lane> ({e:?}); a lane name is 1-12 lowercase letters or digits and not 'secondary'"
            ));
        }
        // The engine kinds a class candidate may name, with or without a lane.
        if !crate::engine::serves_chat(backend) {
            return Err(format!("candidate {i}: backend must be {}, optionally with a :<lane> (got '{backend}')", crate::engine::or_list(&crate::engine::chat_kinds())));
        }
        if !seen.insert((node.to_string(), backend.to_string())) {
            return Err(format!("candidate {i}: {node}/{backend} is listed twice"));
        }
        if i == 0 && c.degraded {
            return Err("the first candidate cannot be degraded — it defines the class's model".into());
        }
        let model = c.model.as_deref().map(str::trim).filter(|m| !m.is_empty()).map(str::to_string);
        if let Some(m) = &model {
            valid_model(m).map_err(|e| format!("candidate {i}: {e}"))?;
        }
        candidates.push(DeclaredCandidate { node_id: node.to_string(), backend: backend.to_string(), model, degraded: c.degraded });
    }
    if let Some(served) = all_classes.iter().find(|c| norm_model(c) == norm_model(&name)) {
        let first = &candidates[0];
        let first_model = first.model.clone().or_else(|| served_by(&first.node_id, &first.backend));
        match first_model {
            Some(m) if norm_model(&m) == norm_model(served) => {}
            Some(m) => {
                return Err(format!(
                    "a class named after a served model must serve it: '{served}' is served, but the first candidate {}/{} serves '{m}'",
                    first.node_id, first.backend
                ))
            }
            None => {
                return Err(format!(
                    "a class named after a served model must serve it: '{served}' is served, and the gateway cannot tell what {}/{} serves — name the model on the candidate",
                    first.node_id, first.backend
                ))
            }
        }
    }
    let mut aliases_seen = std::collections::HashSet::new();
    for a in &body.aliases {
        let a = a.trim();
        valid_name(a)?;
        if a.eq_ignore_ascii_case(&name) {
            return Err(format!("alias '{a}' is the class's own name"));
        }
        if let Some(c) = all_classes.iter().find(|c| norm_model(c) == norm_model(a)) {
            return Err(format!("alias '{a}' is the name of class '{c}' (a served model or a declared class) — an alias may not shadow one"));
        }
        if let Some((_, owner)) = owned_aliases.iter().find(|(x, owner)| norm_model(x) == norm_model(a) && !owner.eq_ignore_ascii_case(&name)) {
            return Err(format!("alias '{a}' already belongs to class '{owner}' — unset it there first"));
        }
        if !aliases_seen.insert(norm_model(a)) {
            return Err(format!("alias '{a}' is listed twice"));
        }
    }
    Ok(DeclaredClass { name, candidates, pool: body.pool })
}

/// PUT /api/cluster/model-classes/{class} — declare (replace) a class:
/// `{candidates: [{node, backend, model?, degraded?}], aliases?: [..]}`.
/// `model` omitted = the placement's model on that node. Operator role
/// (every non-GET under `/api/cluster` is).
async fn model_class_put(
    State(state): State<Arc<AppState>>,
    Path(class): Path<String>,
    Json(body): Json<ModelClassBody>,
) -> AppResult {
    use crate::coordinator::classes;
    let decl = classes::load_declarations(&state.db)
        .await
        .map_err(|e| AppError::Internal(format!("model classes read: {e}")))?;
    // Every class name the live table knows — derived ones included, since
    // those are the served models an alias must not shadow.
    let table = classes::load_table(&state)
        .await
        .map_err(|e| AppError::Unavailable(format!("model classes unavailable: {e}")))?;
    let others: Vec<String> = table.classes.iter().map(|c| c.name.clone()).filter(|n| !n.eq_ignore_ascii_case(&class)).collect();
    let served_by = |node: &str, backend: &str| served_model_in(&table, node, backend);
    let declared = validate_model_class(&class, &body, &others, &decl.aliases, &served_by).map_err(class_refusal)?;
    let aliases: Vec<String> = body.aliases.iter().map(|a| a.trim().to_string()).collect();
    classes::save_class(&state.db, &declared, &aliases)
        .await
        .map_err(|e| AppError::Internal(format!("model class write: {e}")))?;
    // A node nobody has heard from is allowed (the placement may be on its
    // way; `cluster verify` flags it) — but say so now, not later.
    let after = classes::load_table(&state).await.ok();
    let unknown_nodes: Vec<String> = after
        .as_ref()
        .and_then(|t| t.class(&declared.name))
        .map(|c| c.candidates.iter().filter(|c| c.health == "no heartbeat record").map(|c| c.node_id.clone()).collect())
        .unwrap_or_default();
    // The spelling `/v1/models` and `class list` show for it.
    let advertised = after.as_ref().and_then(|t| t.class(&declared.name)).map(|c| c.name.clone()).unwrap_or_else(|| declared.name.clone());
    tracing::info!(class = %advertised, candidates = declared.candidates.len(), aliases = aliases.len(), unknown_nodes = ?unknown_nodes, "model_class_declared");
    // A class write changes routing for every consumer: audited like a
    // placement change or a node forget.
    crate::audit::record(
        &state.db,
        AuditEvent::new(AuditKind::ModelClassDeclared, "gateway", &format!("class:{}", declared.name))
            .details(json!({
            "class": declared.name,
            "candidates": declared.candidates.iter().map(|c| json!({"node": c.node_id, "backend": c.backend, "model": c.model, "degraded": c.degraded})).collect::<Vec<_>>(),
            "aliases": aliases,
            "unknown_nodes": unknown_nodes,
        })),
    ).await;
    let mut out = json!({"ok": true, "class": declared.name, "advertised_as": advertised, "candidates": declared.candidates.len(), "aliases": aliases});
    if let Some(note) = unknown_nodes_note(&unknown_nodes) {
        out["unknown_nodes"] = json!(unknown_nodes);
        out["note"] = json!(note);
    }
    Ok(Json(out))
}

/// What a (node, backend) is serving right now, from the live table: the
/// model of any PLACED candidate on it (a derived class lists every served
/// backend). `None` when nothing reports it.
pub(crate) fn served_model_in(table: &crate::coordinator::classes::ClassTable, node: &str, backend: &str) -> Option<String> {
    table
        .classes
        .iter()
        .flat_map(|c| c.candidates.iter())
        .find(|c| c.node_id == node && c.backend == backend && c.status == crate::coordinator::classes::CandidateStatus::Placed)
        .map(|c| c.model.clone())
}

/// The PUT response's note when a candidate names a node nobody has heard
/// from: allowed (the placement may be on its way), said at once.
pub(crate) fn unknown_nodes_note(unknown: &[String]) -> Option<String> {
    if unknown.is_empty() {
        return None;
    }
    Some(format!(
        "no heartbeat record for {}: those candidates are unplaced until the node reports; `noo cluster verify --controller` flags them",
        unknown.join(", ")
    ))
}

/// DELETE /api/cluster/model-classes/{class} — forget a declaration (and its
/// aliases). The derived class of the same model, if any, takes over.
async fn model_class_delete(
    State(state): State<Arc<AppState>>,
    Path(class): Path<String>,
) -> AppResult {
    let class = class.trim().to_string();
    let n = crate::coordinator::classes::delete_class(&state.db, &class)
        .await
        .map_err(|e| AppError::Internal(format!("model class delete: {e}")))?;
    if n == 0 {
        return Err(AppError::NotFound(format!("no declared class '{class}'")));
    }
    tracing::info!(class = %class, "model_class_removed");
    crate::audit::record(
        &state.db,
        AuditEvent::new(AuditKind::ModelClassRemoved, "gateway", &format!("class:{class}"))
            .details(json!({"class": class, "deleted": n})),
    ).await;
    Ok(Json(json!({"ok": true, "class": class, "deleted": n})))
}

#[derive(Debug, Deserialize)]
pub(crate) struct ModelAliasBody {
    class: String,
}

/// PUT /api/cluster/model-aliases/{alias} — point one alias (a purpose such
/// as `knowledge`, or any other) at a class or a served model: `{class}`.
/// That target is tried first and the mesh answers behind it (i145 phase D,
/// `noo cluster prefer`). A target nothing serves is accepted with a note.
async fn model_alias_put(
    State(state): State<Arc<AppState>>,
    Path(alias): Path<String>,
    Json(body): Json<ModelAliasBody>,
) -> AppResult {
    use crate::coordinator::classes;
    let alias = alias.trim().to_ascii_lowercase();
    let class = body.class.trim().to_string();
    classes::valid_name(&alias).map_err(AppError::BadRequest)?;
    classes::valid_model(&class).map_err(AppError::BadRequest)?;
    let table = classes::load_table(&state)
        .await
        .map_err(|e| AppError::Unavailable(format!("model classes unavailable: {e}")))?;
    if let Some(why) = classes::alias_refusal(&table, &alias, &class) {
        return Err(AppError::Conflict(why));
    }
    classes::save_alias(&state.db, &alias, &class)
        .await
        .map_err(|e| AppError::Internal(format!("model alias write: {e}")))?;
    let served = table.class(&class).is_some();
    tracing::info!(alias = %alias, class = %class, served, "model_alias_declared");
    crate::audit::record(
        &state.db,
        AuditEvent::new(AuditKind::ModelAliasDeclared, "gateway", &format!("alias:{alias}"))
            .details(json!({"alias": alias, "class": class, "served": served})),
    ).await;
    let mut out = json!({"ok": true, "alias": alias, "class": class, "served": served});
    if !served {
        out["note"] = json!(format!("nothing serves '{class}' right now: requests for '{alias}' go to any live chat node until something does"));
    }
    Ok(Json(out))
}

/// DELETE /api/cluster/model-aliases/{alias} — forget one alias. A purpose
/// then means `chat-default` (the whole mesh) again.
async fn model_alias_delete(
    State(state): State<Arc<AppState>>,
    Path(alias): Path<String>,
) -> AppResult {
    let alias = alias.trim().to_ascii_lowercase();
    if !crate::coordinator::classes::delete_alias(&state.db, &alias)
        .await
        .map_err(|e| AppError::Internal(format!("model alias delete: {e}")))?
    {
        return Err(AppError::NotFound(format!("no declared alias '{alias}'")));
    }
    tracing::info!(alias = %alias, "model_alias_removed");
    crate::audit::record(
        &state.db,
        AuditEvent::new(AuditKind::ModelAliasRemoved, "gateway", &format!("alias:{alias}"))
            .details(json!({"alias": alias})),
    ).await;
    Ok(Json(json!({"ok": true, "alias": alias})))
}

// ── embedding spaces (i145) ──────────────────────────────────────────

/// One space's pool for GET: every role=embed placement on its model, and
/// whether that node advertises `embed` right now. Placements on a model no
/// space uses are listed apart (`unmatched`): they serve nobody.
///
/// `statics[i]` is space i's static endpoints (the compose embedder,
/// `PAGEINDEX_EMBEDDING_URL` + extras) and whether each answered a probe
/// embed with the space's model. They are peers of the mesh nodes in every
/// embed, so `static_live` counts toward serving the space; `live` stays the
/// node count.
pub(crate) fn embedding_space_view(
    spaces: &[crate::embedding_spaces::Space],
    placements: &[(String, String, Option<String>, String)],
    advertising: &[String],
    statics: &[Vec<(String, bool)>],
) -> Value {
    use crate::embedding_spaces::same_model;
    let node = |(n, b, m, d): &(String, String, Option<String>, String)| {
        json!({
            "node": n, "backend": b, "model": m, "desired_state": d,
            "advertising": advertising.iter().any(|a| a.eq_ignore_ascii_case(n)),
        })
    };
    let out: Vec<Value> = spaces
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let pool: Vec<Value> = placements
                .iter()
                .filter(|p| p.2.as_deref().is_some_and(|m| same_model(m, &s.model)))
                .map(node)
                .collect();
            let live = pool.iter().filter(|n| n["advertising"] == json!(true) && n["desired_state"] == json!("running")).count();
            let st = statics.get(i).map(Vec::as_slice).unwrap_or(&[]);
            let static_live = st.iter().filter(|(_, ok)| *ok).count();
            let static_eps: Vec<Value> = st.iter().map(|(url, ok)| json!({"url": url, "live": ok})).collect();
            // i150: while migrating, the nodes that already hold the next model.
            let next_pool: Vec<Value> = match &s.migration {
                Some(m) => placements.iter().filter(|p| p.2.as_deref().is_some_and(|x| same_model(x, &m.next_model))).map(node).collect(),
                None => Vec::new(),
            };
            json!({
                "space": s.space, "model": s.model, "dims": s.dims,
                "default": s.space == crate::embedding_spaces::DEFAULT_SPACE,
                "pool": pool, "live": live,
                "static": static_eps, "static_live": static_live,
                "migration": s.migration, "next_pool": next_pool,
            })
        })
        .collect();
    let unmatched: Vec<Value> = placements
        .iter()
        .filter(|p| {
            !spaces.iter().any(|s| {
                p.2.as_deref().is_some_and(|m| {
                    same_model(m, &s.model) || s.migration.as_ref().is_some_and(|g| same_model(m, &g.next_model))
                })
            })
        })
        .map(node)
        .collect();
    json!({"spaces": out, "unmatched": unmatched})
}

/// GET /api/cluster/embedding-spaces — every space, its model and its pool.
async fn embedding_spaces_get(State(state): State<Arc<AppState>>) -> AppResult {
    let spaces = crate::embedding_spaces::load(&state.db)
        .await
        .map_err(|e| AppError::Internal(format!("embedding spaces read: {e}")))?;
    let placements = sqlx::query_as::<_, (String, String, Option<String>, String)>(
        "SELECT node_id, backend, model, desired_state FROM noo_backend_placements WHERE role = 'embed' ORDER BY node_id, backend",
    )
    .fetch_all(&state.db)
    .await
    .map_err(|e| AppError::Internal(format!("embed placements read: {e}")))?;
    let advertising: Vec<String> = state.gossip.find_peers_by_capability("embed", 256).into_iter().map(|p| p.node_id).collect();
    // F1 (0.6.8 rehearsal): a fresh install embeds through the compose
    // embedder alone, so a space served only by it must not read as dead.
    // Each static endpoint is probed with one embed of the space's model:
    // declared is not the same as answering.
    let statics = futures::future::join_all(spaces.iter().map(|s| async move {
        let eps = crate::embedding_client::resolve_space(Some(s.space.as_str())).map(|e| e.static_endpoints()).unwrap_or_default();
        let mut out = Vec::with_capacity(eps.len());
        for ep in eps {
            let ok = ep.embed(&["ping".to_string()], std::time::Duration::from_secs(5)).await.is_ok();
            out.push((ep.url.clone(), ok));
        }
        out
    }))
    .await;
    Ok(Json(embedding_space_view(&spaces, &placements, &advertising, &statics)))
}

#[derive(Debug, Deserialize)]
pub(crate) struct EmbeddingSpaceBody {
    model: String,
    dims: Option<u64>,
}

/// PUT /api/cluster/embedding-spaces/{space} — declare a space (`{model,
/// dims?}`). A new space is fine; an existing one keeps its model (changing
/// it is a re-embed, refused with 409), and may have `dims` filled in.
async fn embedding_space_put(
    State(state): State<Arc<AppState>>,
    Path(space): Path<String>,
    Json(body): Json<EmbeddingSpaceBody>,
) -> AppResult {
    use crate::embedding_spaces as es;
    let space = space.trim().to_ascii_lowercase();
    es::valid_space_name(&space).map_err(AppError::BadRequest)?;
    let model = body.model.trim().to_string();
    crate::coordinator::classes::valid_model(&model).map_err(AppError::BadRequest)?;
    let spaces = es::load(&state.db).await.map_err(|e| AppError::Internal(format!("embedding spaces read: {e}")))?;
    let existing = spaces.iter().find(|s| s.space == space);
    if let Some(why) = es::change_refusal(existing, &model) {
        return Err(AppError::Conflict(why));
    }
    if let Some(other) = spaces.iter().find(|s| {
        s.space != space
            && (es::same_model(&s.model, &model) || s.migration.as_ref().is_some_and(|m| es::same_model(&m.next_model, &model)))
    }) {
        return Err(AppError::Conflict(format!(
            "space '{}' already embeds with '{model}': one model, one space",
            other.space
        )));
    }
    let dims = body.dims.filter(|d| *d > 0).or(existing.and_then(|e| e.dims));
    if let (Some(e), Some(d)) = (existing.and_then(|e| e.dims), body.dims.filter(|d| *d > 0)) {
        if e != d {
            return Err(AppError::Conflict(format!("space '{space}' has {e}-dim vectors; {d} would be another model's width")));
        }
    }
    let rec = es::Space { space: space.clone(), model: existing.map(|e| e.model.clone()).unwrap_or(model), dims, migration: None };
    es::upsert(&state.db, &rec, "operator").await.map_err(|e| AppError::Internal(format!("embedding space write: {e}")))?;
    if let Ok(all) = es::load(&state.db).await {
        es::set_cache(all);
    }
    tracing::info!(space = %rec.space, model = %rec.model, dims = ?rec.dims, created = existing.is_none(), "embedding_space_declared");
    crate::audit::record(
        &state.db,
        AuditEvent::new(AuditKind::EmbeddingSpaceDeclared, "gateway", &format!("embedding_space:{}", rec.space))
            .details(json!({"space": rec.space, "model": rec.model, "dims": rec.dims, "created": existing.is_none()})),
    ).await;
    Ok(Json(json!({"ok": true, "space": rec.space, "model": rec.model, "dims": rec.dims, "created": existing.is_none()})))
}

/// DELETE /api/cluster/embedding-spaces/{space} — forget a space. The
/// default space cannot be removed: every unqualified embed means it.
async fn embedding_space_delete(
    State(state): State<Arc<AppState>>,
    Path(space): Path<String>,
) -> AppResult {
    use crate::embedding_spaces as es;
    let space = space.trim().to_ascii_lowercase();
    if crate::embedding_spaces::load(&state.db)
        .await
        .map_err(|e| AppError::Internal(format!("embedding spaces read: {e}")))?
        .iter()
        .any(|s| s.space == space && s.migration.is_some())
    {
        return Err(AppError::Conflict(format!(
            "cancel the migration first: noo cluster embedding-space migrate {space} --cancel"
        )));
    }
    if space == es::DEFAULT_SPACE {
        return Err(AppError::Conflict(format!("'{space}' is the default embedding space; every unqualified embed uses it")));
    }
    if !es::delete(&state.db, &space).await.map_err(|e| AppError::Internal(format!("embedding space delete: {e}")))? {
        return Err(AppError::NotFound(format!("no embedding space '{space}'")));
    }
    if let Ok(all) = es::load(&state.db).await {
        es::set_cache(all);
    }
    tracing::info!(space = %space, "embedding_space_removed");
    crate::audit::record(
        &state.db,
        AuditEvent::new(AuditKind::EmbeddingSpaceRemoved, "gateway", &format!("embedding_space:{space}"))
            .details(json!({"space": space})),
    ).await;
    Ok(Json(json!({"ok": true, "space": space})))
}

#[derive(Debug, Deserialize)]
pub(crate) struct EmbeddingMigrationBody {
    model: String,
}

/// Reload the cache after a migration write, so this gateway answers from
/// the new state at once instead of in up to 15 s.
async fn refresh_embedding_spaces(state: &AppState) {
    if let Ok(all) = crate::embedding_spaces::load(&state.db).await {
        crate::embedding_spaces::set_cache(all);
    }
}

/// POST /api/cluster/embedding-spaces/{space}/migration `{model}` -- start
/// re-embedding a space into another model (i150). The gateway PROBES the
/// new model (one short text across the mesh nodes declaring it, its own
/// balancer, no static endpoints); the answer's width must equal the
/// space's, because trellion's `vector(N)` columns are fixed. 409 on a
/// running migration, a model another space has, or a different width. When
/// no node serves the model yet: 202 and the migration waits as `pending`.
async fn embedding_space_migration_start(
    State(state): State<Arc<AppState>>,
    Path(space): Path<String>,
    Json(body): Json<EmbeddingMigrationBody>,
) -> Result<(axum::http::StatusCode, Json<Value>), AppError> {
    use crate::embedding_spaces as es;
    let space = space.trim().to_ascii_lowercase();
    let model = body.model.trim().to_string();
    crate::coordinator::classes::valid_model(&model).map_err(AppError::BadRequest)?;
    let spaces = es::load(&state.db).await.map_err(|e| AppError::Internal(format!("embedding spaces read: {e}")))?;
    if let Some(why) = es::start_refusal(&spaces, &space, &model) {
        return Err(AppError::Conflict(why));
    }
    let want = spaces.iter().find(|s| s.space == space).and_then(|s| s.dims);
    // Nothing serving the model yet is not a refusal: the migration waits as
    // `pending` and starts itself when a node does (`advance_pending`).
    let next_dims = match es::probe_decision(want, es::probe_width(&state, &model).await) {
        es::ProbeDecision::Filling { next_dims } => Some(next_dims),
        es::ProbeDecision::Pending => None,
        es::ProbeDecision::WrongWidth(why) => return Err(AppError::Conflict(why)),
    };
    if !es::start_migration(&state.db, &space, &model, next_dims).await.map_err(|e| AppError::Internal(format!("migration write: {e}")))? {
        return Err(AppError::Conflict(format!("space '{space}' started another migration first")));
    }
    refresh_embedding_spaces(&state).await;
    let st = if next_dims.is_some() { es::MIGRATION_FILLING } else { es::MIGRATION_PENDING };
    tracing::info!(space = %space, next_model = %model, next_dims = ?next_dims, state = st, "embedding_migration_started");
    crate::audit::record(
        &state.db,
        AuditEvent::new(AuditKind::EmbeddingMigrationStarted, "gateway", &format!("embedding_space:{space}"))
            .details(json!({"space": space, "next_model": model, "next_dims": next_dims, "state": st})),
    ).await;
    if next_dims.is_some() {
        return Ok((axum::http::StatusCode::OK, Json(json!({"ok": true, "space": space, "next_model": model, "next_dims": next_dims, "state": st}))));
    }
    Ok((
        axum::http::StatusCode::ACCEPTED,
        Json(json!({
            "ok": true, "space": space, "next_model": model, "next_dims": null, "state": st,
            "message": format!(
                "no node serves '{model}' yet; the migration is pending and starts on its own once one does: \
                 noo cluster place <node> ollama {model} --role embed"
            ),
        })),
    ))
}

/// POST /api/cluster/embedding-spaces/{space}/migration/complete -- the
/// operator's go: refused unless trellion reported (fresh, about this model)
/// every table fully re-embedded. Moves the migration to `cutover`; trellion
/// swaps its columns and its `cutover_done` report flips the space's model.
async fn embedding_space_migration_complete(
    State(state): State<Arc<AppState>>,
    Path(space): Path<String>,
) -> AppResult {
    use crate::embedding_spaces as es;
    let space = space.trim().to_ascii_lowercase();
    let spaces = es::load(&state.db).await.map_err(|e| AppError::Internal(format!("embedding spaces read: {e}")))?;
    let Some(s) = spaces.iter().find(|s| s.space == space) else {
        return Err(AppError::NotFound(format!("no embedding space '{space}'")));
    };
    if let Some(why) = es::complete_refusal(s, chrono::Utc::now()) {
        return Err(AppError::Conflict(why));
    }
    let next = s.migration.as_ref().map(|m| m.next_model.clone()).unwrap_or_default();
    if !es::begin_cutover(&state.db, &space, &next).await.map_err(|e| AppError::Internal(format!("migration write: {e}")))? {
        return Err(AppError::Conflict(format!("space '{space}' changed under this request; retry")));
    }
    refresh_embedding_spaces(&state).await;
    tracing::info!(space = %space, next_model = %next, "embedding_migration_cutover");
    crate::audit::record(
        &state.db,
        AuditEvent::new(AuditKind::EmbeddingMigrationCutover, "gateway", &format!("embedding_space:{space}"))
            .details(json!({"space": space, "next_model": next})),
    ).await;
    Ok(Json(json!({"ok": true, "space": space, "next_model": next, "state": es::MIGRATION_CUTOVER})))
}

/// DELETE /api/cluster/embedding-spaces/{space}/migration -- cancel while
/// filling. Once the cutover has begun trellion is swapping columns, so the
/// model must follow: 409.
async fn embedding_space_migration_cancel(
    State(state): State<Arc<AppState>>,
    Path(space): Path<String>,
) -> AppResult {
    use crate::embedding_spaces as es;
    let space = space.trim().to_ascii_lowercase();
    let spaces = es::load(&state.db).await.map_err(|e| AppError::Internal(format!("embedding spaces read: {e}")))?;
    match spaces.iter().find(|s| s.space == space).map(|s| s.migration.as_ref().map(|m| m.state.clone())) {
        None => return Err(AppError::NotFound(format!("no embedding space '{space}'"))),
        Some(None) => return Err(AppError::NotFound(format!("space '{space}' has no migration"))),
        Some(Some(st)) if st == es::MIGRATION_CUTOVER => {
            return Err(AppError::Conflict(format!("space '{space}': the swap is under way and cannot be cancelled; it finishes when trellion reports cutover_done")));
        }
        Some(Some(_)) => {}
    }
    if !es::cancel_migration(&state.db, &space).await.map_err(|e| AppError::Internal(format!("migration write: {e}")))? {
        return Err(AppError::Conflict(format!("space '{space}' changed under this request; retry")));
    }
    refresh_embedding_spaces(&state).await;
    tracing::info!(space = %space, "embedding_migration_cancelled");
    crate::audit::record(
        &state.db,
        AuditEvent::new(AuditKind::EmbeddingMigrationCancelled, "gateway", &format!("embedding_space:{space}"))
            .details(json!({"space": space})),
    ).await;
    Ok(Json(json!({"ok": true, "space": space})))
}

// ═══════════════════════════════════════════════════════════════════
// Agentic mesh ops — mint-join-key / replication-status /
// suggest-placement / discover / propose / enroll_now
// [ported from workers/cluster.py 2026-07-18]
// ═══════════════════════════════════════════════════════════════════

/// Current Unix time as float seconds (matches Python `time.time()`).
fn unix_now_f64() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

/// Resolve a Tailscale API bearer for gateway-side calls. Prefers the
/// OAuth client (scoped keys+acl, non-expiring secret — a fresh
/// short-lived token is minted per call), falls back to the legacy API
/// key. Mirrors noo-cli's `tailscale_api_key()` resolution.
/// Resolve a Tailscale API bearer, or say precisely WHY there is none
/// (finding #53): the old `-> String` conflated "no client configured"
/// with "the configured client's token exchange FAILED" — a deleted or
/// secret-rotated OAuth client produced "No Tailscale credential" hours
/// after the same process had minted keys with it, sending the operator
/// to check a secret store that was configured fine.
async fn tailscale_bearer() -> Result<String, String> {
    let id = std::env::var("NOO_TAILSCALE_OAUTH_CLIENT_ID").unwrap_or_default().trim().to_string();
    let secret = crate::config::secret_env::secret_or_empty("NOO_TAILSCALE_OAUTH_CLIENT_SECRET").trim().to_string();
    let mut mint_err: Option<String> = None;
    if !id.is_empty() && !secret.is_empty() {
        let client = crate::tls::external_client();
        let resp = client
            .post("https://api.tailscale.com/api/v2/oauth/token")
            .form(&[
                ("client_id", id.as_str()),
                ("client_secret", secret.as_str()),
                ("grant_type", "client_credentials"),
            ])
            .timeout(std::time::Duration::from_secs(15))
            .send()
            .await;
        match resp {
            Ok(r) if r.status().is_success() => {
                if let Ok(v) = r.json::<Value>().await {
                    if let Some(tok) = v.get("access_token").and_then(|t| t.as_str()) {
                        return Ok(tok.to_string());
                    }
                }
                mint_err = Some("token response carried no access_token".into());
            }
            Ok(r) => mint_err = Some(format!("token exchange failed (HTTP {})", r.status())),
            Err(e) => mint_err = Some(format!("token exchange transport error: {e}")),
        }
        tracing::warn!(error = mint_err.as_deref().unwrap_or(""),
            "tailscale oauth token mint failed — falling back to API key");
    }
    let key = crate::config::secret_env::secret_or_empty("NOO_TAILSCALE_API_KEY").trim().to_string();
    if !key.is_empty() {
        return Ok(key);
    }
    Err(match mint_err {
        Some(m) => format!(
            "Tailscale OAuth client is configured but unusable — {m}. The client \
             may have been deleted or its secret rotated in the console: mint a \
             new client, re-store NOO_TAILSCALE_OAUTH_CLIENT_ID/_SECRET \
             (`sops secrets/env.sops`), then restart the gateway."),
        None =>
            "No Tailscale credential — store an OAuth client \
             (NOO_TAILSCALE_OAUTH_CLIENT_ID/_SECRET, preferred: scoped, \
             non-expiring) or NOO_TAILSCALE_API_KEY in the secret store \
             (`sops secrets/env.sops`), then restart the gateway. Never \
             put credentials in .env.".into(),
    })
}

/// Whether this gateway holds ANY Tailscale credential: an OAuth client id or
/// secret, or an API key. None at all means this controller never put a device
/// on a tailnet (enrolment mints the node's auth key with it), so a teardown
/// has nothing to remove there. Any part present, even an unusable one, is not
/// "none": a credential that fails still reports NOT removed with its cause.
fn tailscale_credential_present_in(oauth_id: &str, oauth_secret: &str, api_key: &str) -> bool {
    [oauth_id, oauth_secret, api_key].iter().any(|v| !v.trim().is_empty())
}

fn tailscale_credential_present() -> bool {
    tailscale_credential_present_in(
        &std::env::var("NOO_TAILSCALE_OAUTH_CLIENT_ID").unwrap_or_default(),
        &crate::config::secret_env::secret_or_empty("NOO_TAILSCALE_OAUTH_CLIENT_SECRET"),
        &crate::config::secret_env::secret_or_empty("NOO_TAILSCALE_API_KEY"),
    )
}

/// The answer to a device delete on a controller with no Tailscale credential
/// (rc.6 rehearsal, A-teardown.tailnet: this was a 500 "internal error" and the
/// CLI told the operator to delete a device that never existed).
fn no_tailscale_credential_answer(ip: &str, hostname: &str) -> Value {
    json!({
        "status": "no_credential",
        "ip": ip, "hostname": hostname,
        "note": "this controller holds no Tailscale credential, so it put no device on a tailnet: nothing to remove",
    })
}

#[cfg(test)]
mod tailscale_credential_tests {
    use super::*;

    #[test]
    fn no_credential_at_all_is_nothing_to_remove_and_any_part_is_a_credential() {
        assert!(!tailscale_credential_present_in("", "", ""));
        assert!(!tailscale_credential_present_in("  ", "\n", ""));
        assert!(tailscale_credential_present_in("client-id", "", ""), "a half-configured OAuth client is not 'none'");
        assert!(tailscale_credential_present_in("", "secret", ""));
        assert!(tailscale_credential_present_in("", "", "tskey-api-x"));
        let a = no_tailscale_credential_answer("", "rhx-node2");
        assert_eq!(a["status"], "no_credential");
        assert_eq!(a["hostname"], "rhx-node2");
    }

    #[test]
    fn the_delete_route_answers_no_credential_before_it_asks_for_a_bearer() {
        let own = crate::test_src::own_code(include_str!("cluster.rs"));
        let body = crate::test_src::fn_body(&own, "async fn delete_tailscale_device(");
        let check = body.find("if !tailscale_credential_present() \u{7b}").expect("the route checks for a credential");
        let answer = body.find("return Ok(Json(no_tailscale_credential_answer(&ip, &hostname)));").expect("and answers no_credential");
        let bearer = body.find("let bearer = tailscale_bearer().await.map_err(AppError::Internal)?;").expect("a present credential still mints");
        assert!(check < answer && answer < bearer, "the no-credential answer comes before the bearer (which is a 500 when it fails)");
    }
}

/// Mint one pre-authorized Tailscale auth key carrying `tag`. Shared by
/// `POST /api/cluster/mint-join-key` and the bootstrap-token mint (which puts
/// the key in the enrollment blob), so the two cannot drift on the payload
/// Tailscale accepts.
pub(crate) async fn mint_tailscale_auth_key(
    tag: &str,
    expiry_minutes: i64,
    reusable: bool,
) -> Result<String, String> {
    let api_key = tailscale_bearer().await?;
    let tailnet = tailnet_api_name();

    // Same payload as the retired Python tailscale module's _key_payload (Tailscale rejects
    // punctuation like ():/ in descriptions).
    let payload = json!({
        "capabilities": {"devices": {"create": {
            "reusable": reusable,
            "ephemeral": false,
            "preauthorized": true,
            "tags": [tag],
        }}},
        "expirySeconds": expiry_minutes * 60,
        "description": format!("noo-join-{}", tag.replace(':', "-")),
    });

    let client = crate::tls::external_client();
    let resp = client
        .post(format!("https://api.tailscale.com/api/v2/tailnet/{tailnet}/keys"))
        .basic_auth(&api_key, Some(""))
        .json(&payload)
        .timeout(std::time::Duration::from_secs(15))
        .send()
        .await
        .map_err(|e| format!("mint failed: {e}"))?;

    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    if status != 200 {
        let hint = if text.to_lowercase().contains("tag") {
            format!(" (is '{tag}' declared under tagOwners in the tailnet ACL policy?)")
        } else {
            String::new()
        };
        let snippet: String = text.chars().take(300).collect();
        return Err(format!("Tailscale API {status}: {snippet}{hint}"));
    }
    let auth_key = serde_json::from_str::<Value>(&text).ok()
        .and_then(|v| v.get("key").and_then(|k| k.as_str()).map(String::from))
        .unwrap_or_default();
    if auth_key.is_empty() {
        let snippet: String = text.chars().take(200).collect();
        return Err(format!("Tailscale API returned no key: {snippet}"));
    }

    Ok(auth_key)
}

/// POST /api/cluster/mint-join-key — mint a Tailscale enrollment key.
/// [ported from workers/cluster.py::_cluster_mint_join_key 2026-07-18]
///
/// Agentic surface for remote-node enrollment: the coordinator can hand a
/// user the bootstrap one-liner from chat. Minting grants mesh admission
/// (HIGH risk at the tool layer), but defense in depth holds: the key is
/// single-use + short-expiry by default, the joining node is ACL-clamped
/// by its tag from the first packet, and it still needs an operator-run
/// `noo cluster provision` to be provisioned into the cluster.
///
/// The key is minted BY (and verified by) the Tailscale control plane —
/// there is no local join-key verifier.
///
/// The response is the key and its parameters only. The `one_liner` /
/// `script_url` fields that composed the retired bootstrap-node.sh lane were
/// dropped with the Python CLI, their last reader; use the invite /
/// bootstrap-token flows to enroll a node.
async fn mint_join_key(
    State(state): State<Arc<AppState>>,
    ctx: Option<axum::Extension<crate::auth::RequesterCtx>>,
    perspective: Option<axum::Extension<crate::perspective::RequesterPerspective>>,
    body: Option<Json<Value>>,
) -> AppResult {
    crate::person_gate::require_person_or_agent(&state.db, ctx.as_deref(), &crate::person_gate::NODE_ENROLMENT_AGENTS, "minting a Tailscale join key").await?;
    // i538: a join key is a fleet credential; never under a perspective.
    crate::perspective::refuse_mint(perspective.as_ref(), "join key")?;
    let body = body.map(|Json(v)| v).unwrap_or_else(|| json!({}));

    let tag = body.get("tag").and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("tag:worker")
        .to_string();
    // Python: min(int(body.get("expiry_minutes") or 60), 24 * 60)
    let expiry_minutes = body.get("expiry_minutes").and_then(|v| v.as_i64())
        .filter(|n| *n != 0)
        .unwrap_or(60)
        .min(24 * 60);
    let reusable = body.get("reusable").and_then(|v| v.as_bool()).unwrap_or(false);

    let auth_key = mint_tailscale_auth_key(&tag, expiry_minutes, reusable)
        .await
        .map_err(AppError::Internal)?;

    // Audit the mint. Python appended to the self-modify JSONL file
    // (workers/admin.py::_audit_log {action, tag, reusable, expiry_minutes,
    // result}); the Rust-side convention is the noo_security_audit table.
    let actor = ctx.as_ref().map(|axum::Extension(r)| r.sub.clone())
        .unwrap_or_else(|| "gateway".into());
    crate::audit::record(
        &state.db,
        AuditEvent::new(AuditKind::MintJoinKey, &actor, "cluster:tailscale")
            .details(json!({"tag": tag, "reusable": reusable, "expiry_minutes": expiry_minutes})),
    ).await;

    Ok(Json(json!({
        "auth_key": auth_key,
        "tag": tag,
        "expiry_minutes": expiry_minutes,
        "reusable": reusable,
        "next_step": "enroll the node with `noo cluster invite` (or a bootstrap \
token), then `noo cluster provision <node-name> --wait` on the controller",
    })))
}

/// POST /api/cluster/delete-tailscale-device — remove a node's device from
/// the tailnet (teardown's "still yours: delete the tailscale device" step,
/// automated 2026-08-19).
///
/// The teardown-node CLI holds the node's tailnet IP (inventory ansible_host
/// is the 100.x address), so it posts `{"ip": "100.x"}`. We resolve that to a
/// device id via the tailnet device list, then DELETE it. Matching by IP —
/// NOT by name — is deliberate: a node's PAI name (e.g. host5) is ADOPTED
/// and decoupled from its tailscale hostname (e.g. host4), so a
/// name-match would silently delete nothing. `hostname` is offered as a
/// secondary key for callers that only know the machine name.
///
/// Credential is `tailscale_bearer()` — the SAME auth abstraction as
/// mint_join_key, so this endpoint is identical whether the gateway runs on
/// an OAuth client (preferred) or a personal API key. Requires the tailnet
/// credential to carry the `devices` write scope (OAuth) / be an admin key.
/// The tailnet name the Tailscale API is addressed with (`-` = the
/// credential's own tailnet).
fn tailnet_api_name() -> String {
    let t = std::env::var("NOO_TAILSCALE_TAILNET").unwrap_or_default().trim().to_string();
    if t.is_empty() { "-".to_string() } else { t }
}

/// Every device on the tailnet, as the Tailscale API lists them.
async fn list_tailnet_devices(bearer: &str) -> Result<Vec<Value>, String> {
    let list = crate::tls::external_client()
        .get(format!("https://api.tailscale.com/api/v2/tailnet/{}/devices", tailnet_api_name()))
        .basic_auth(bearer, Some(""))
        .timeout(std::time::Duration::from_secs(15))
        .send()
        .await
        .map_err(|e| format!("device list failed: {e}"))?;
    let status = list.status().as_u16();
    let text = list.text().await.unwrap_or_default();
    if status != 200 {
        let snippet: String = text.chars().take(300).collect();
        return Err(format!("Tailscale API {status}: {snippet}"));
    }
    Ok(serde_json::from_str::<Value>(&text)
        .ok()
        .and_then(|v| v.get("devices").and_then(|d| d.as_array()).cloned())
        .unwrap_or_default())
}

/// Delete stale device records that carry `hostname`, returning their names.
///
/// A node re-enrolled under a name the tailnet still holds a record for
/// lands as `<name>-1`, and every address, ACL target and `cluster status`
/// row then disagrees about what it is called. The CLI has cleared these
/// before minting a key since the pull rail landed; the console minted
/// through the gateway and could not, so a node re-added from it came up
/// renamed. Only records not seen for `max_age` go: a live device with the
/// same hostname is left alone, and the enrolment then fails visibly
/// instead of quietly deleting a running node's identity.
pub(crate) async fn clear_stale_tailnet_devices(
    hostname: &str,
    max_age: std::time::Duration,
) -> Result<Vec<String>, String> {
    let bearer = tailscale_bearer().await?;
    let devices = list_tailnet_devices(&bearer).await?;
    let now = chrono::Utc::now();
    let want = hostname.to_lowercase();
    let mut removed = Vec::new();
    for dev in devices {
        let dh = dev.get("hostname").and_then(|h| h.as_str()).unwrap_or("").to_lowercase();
        let dn_leaf = dev.get("name").and_then(|n| n.as_str()).unwrap_or("")
            .split('.').next().unwrap_or("").to_lowercase();
        if dh != want && dn_leaf != want {
            continue;
        }
        let seen = dev.get("lastSeen").and_then(|v| v.as_str())
            .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
            .map(|t| t.with_timezone(&chrono::Utc));
        let stale = match seen {
            Some(t) => now.signed_duration_since(t).to_std().map(|d| d >= max_age).unwrap_or(false),
            None => false, // never seen = mid-join; not ours to remove
        };
        if !stale {
            continue;
        }
        let Some(id) = dev.get("id").and_then(|i| i.as_str()).filter(|s| !s.is_empty()) else { continue };
        let name = dev.get("name").and_then(|n| n.as_str()).unwrap_or(hostname).to_string();
        let del = crate::tls::external_client()
            .delete(format!("https://api.tailscale.com/api/v2/device/{id}"))
            .basic_auth(&bearer, Some(""))
            .timeout(std::time::Duration::from_secs(15))
            .send()
            .await
            .map_err(|e| format!("device delete failed: {e}"))?;
        let st = del.status().as_u16();
        if st != 200 && st != 204 {
            let hint = if st == 403 { " (does the credential carry the `devices` write scope?)" } else { "" };
            return Err(format!("delete of stale record {name}: Tailscale API {st}{hint}"));
        }
        removed.push(name);
    }
    Ok(removed)
}

async fn delete_tailscale_device(
    State(state): State<Arc<AppState>>,
    ctx: Option<axum::Extension<crate::auth::RequesterCtx>>,
    body: Option<Json<Value>>,
) -> AppResult {
    let body = body.map(|Json(v)| v).unwrap_or_else(|| json!({}));
    let ip = body.get("ip").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let hostname = body.get("hostname").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if ip.is_empty() && hostname.is_empty() {
        return Err(AppError::BadRequest("provide `ip` (preferred) or `hostname`".into()));
    }
    // No credential at all: this controller never enrolled a device on a
    // tailnet, so there is nothing to remove. A credential that is present
    // but fails stays an error below (NOT removed, with its cause).
    if !tailscale_credential_present() {
        return Ok(Json(no_tailscale_credential_answer(&ip, &hostname)));
    }

    let bearer = tailscale_bearer().await.map_err(AppError::Internal)?;
    let client = crate::tls::external_client();
    // 1. List devices, find the one whose addresses include `ip` (or whose
    //    hostname matches). The list carries id/name/hostname/addresses.
    let devices = list_tailnet_devices(&bearer).await.map_err(AppError::Internal)?;

    let hostname_l = hostname.to_lowercase();
    let matched = devices.iter().find(|d| {
        if !ip.is_empty() {
            if let Some(addrs) = d.get("addresses").and_then(|a| a.as_array()) {
                if addrs.iter().any(|a| a.as_str() == Some(ip.as_str())) {
                    return true;
                }
            }
        }
        if !hostname_l.is_empty() {
            let dh = d.get("hostname").and_then(|h| h.as_str()).unwrap_or("").to_lowercase();
            // device `name` is the FQDN (host.tailnet.ts.net); match its leaf too.
            let dn = d.get("name").and_then(|n| n.as_str()).unwrap_or("").to_lowercase();
            let dn_leaf = dn.split('.').next().unwrap_or("");
            if dh == hostname_l || dn_leaf == hostname_l {
                return true;
            }
        }
        false
    });

    let Some(dev) = matched else {
        // Idempotent: a device already gone (or never joined) is success for
        // teardown's purposes — nothing left to clean.
        return Ok(Json(json!({
            "status": "not_found",
            "ip": ip, "hostname": hostname,
            "note": "no matching tailnet device — already removed or never joined",
        })));
    };
    let dev_id = dev.get("id").and_then(|i| i.as_str()).unwrap_or("").to_string();
    let dev_name = dev.get("name").and_then(|n| n.as_str()).unwrap_or("").to_string();
    if dev_id.is_empty() {
        return Err(AppError::Internal("matched device has no id".into()));
    }

    // 2. Delete it.
    let del = client
        .delete(format!("https://api.tailscale.com/api/v2/device/{dev_id}"))
        .basic_auth(&bearer, Some(""))
        .timeout(std::time::Duration::from_secs(15))
        .send()
        .await
        .map_err(|e| AppError::Upstream(format!("device delete failed: {e}")))?;
    let dstatus = del.status().as_u16();
    if dstatus != 200 && dstatus != 204 {
        let dtext = del.text().await.unwrap_or_default();
        let snippet: String = dtext.chars().take(300).collect();
        let hint = if dstatus == 403 {
            " (does the credential carry the `devices` write scope?)"
        } else { "" };
        return Err(AppError::Internal(format!("Tailscale API {dstatus}: {snippet}{hint}")));
    }

    let actor = ctx.as_ref().map(|axum::Extension(r)| r.sub.clone())
        .unwrap_or_else(|| "gateway".into());
    crate::audit::record(
        &state.db,
        AuditEvent::new(AuditKind::DeleteTailscaleDevice, &actor, "cluster:tailscale")
            .details(json!({"device_id": dev_id, "device_name": dev_name, "ip": ip, "hostname": hostname})),
    ).await;

    Ok(Json(json!({
        "status": "deleted",
        "device_id": dev_id,
        "device_name": dev_name,
        "ip": ip, "hostname": hostname,
    })))
}

/// GET /api/cluster/replication-status — Postgres replication view.
/// [ported from workers/cluster.py::_cluster_replication_status 2026-07-18]
///
/// Primary: connected standbys + slot WAL retention (a dead standby's
/// slot silently retains WAL — this is where you see it). Standby:
/// wal receiver state. Feeds the future replication_health autonomy
/// location and the standby runbook.
async fn replication_status(State(state): State<Arc<AppState>>) -> AppResult {
    let db_err = |e: sqlx::Error| AppError::Internal(format!("replication query failed: {e}"));

    let in_recovery: bool = sqlx::query_scalar("SELECT pg_is_in_recovery()")
        .fetch_one(&state.db)
        .await
        .map_err(db_err)?;

    let mut out = serde_json::Map::new();
    out.insert("role".into(), json!(if in_recovery { "standby" } else { "primary" }));

    if in_recovery {
        let rows: Vec<(Option<String>, Option<String>, Option<String>, Option<String>)> =
            sqlx::query_as(
                "SELECT status, sender_host, received_lsn::text AS received_lsn, \
                 last_msg_receipt_time::text AS last_msg_receipt_time \
                 FROM pg_stat_wal_receiver"
            )
            .fetch_all(&state.db)
            .await
            .map_err(db_err)?;
        let receivers: Vec<Value> = rows.into_iter()
            .map(|(status, sender_host, received_lsn, last_msg_receipt_time)| json!({
                "status": status,
                "sender_host": sender_host,
                "received_lsn": received_lsn,
                "last_msg_receipt_time": last_msg_receipt_time,
            }))
            .collect();
        out.insert("wal_receiver".into(), json!(receivers));
    } else {
        let rows: Vec<(Option<String>, Option<String>, Option<String>,
                       Option<String>, Option<String>, Option<String>)> =
            sqlx::query_as(
                "SELECT application_name, client_addr::text AS client_addr, state, \
                 sent_lsn::text AS sent_lsn, replay_lsn::text AS replay_lsn, \
                 replay_lag::text AS replay_lag FROM pg_stat_replication"
            )
            .fetch_all(&state.db)
            .await
            .map_err(db_err)?;
        let standbys: Vec<Value> = rows.into_iter()
            .map(|(application_name, client_addr, st, sent_lsn, replay_lsn, replay_lag)| json!({
                "application_name": application_name,
                "client_addr": client_addr,
                "state": st,
                "sent_lsn": sent_lsn,
                "replay_lsn": replay_lsn,
                "replay_lag": replay_lag,
            }))
            .collect();
        out.insert("standbys".into(), json!(standbys));

        let slot_rows: Vec<(Option<String>, Option<bool>, Option<String>)> =
            sqlx::query_as(
                "SELECT slot_name, active, \
                 pg_size_pretty(pg_wal_lsn_diff(pg_current_wal_lsn(), restart_lsn)) \
                 AS retained_wal FROM pg_replication_slots"
            )
            .fetch_all(&state.db)
            .await
            .map_err(db_err)?;
        let slots: Vec<Value> = slot_rows.into_iter()
            .map(|(slot_name, active, retained_wal)| json!({
                "slot_name": slot_name,
                "active": active,
                "retained_wal": retained_wal,
            }))
            .collect();
        out.insert("slots".into(), json!(slots));
    }

    Ok(Json(Value::Object(out)))
}

// ── Capability-based placement advisory (pure logic) ────────────────
// [ported from cluster/placement.py 2026-07-18 — same Backend Selection
// Matrix; hardware, not config, is authority.]

/// Default VRAM (GB) at/above which a CUDA node is vLLM-worthy.
const VLLM_MIN_VRAM_GB: f64 = 10.0;

#[derive(Deserialize)]
#[serde(default)]
struct CapabilityManifest {
    os: String,
    #[allow(dead_code)]
    arch: String,
    gpu_api: String,
    gpu_model: String,
    vram_gb: f64,
    unified_memory: bool,
    can_gpu_passthrough: bool,
    #[allow(dead_code)]
    ram_gb: f64,
    #[allow(dead_code)]
    cpu_cores: i64,
    #[allow(dead_code)]
    container_runtime: String,
    /// The GPU's CUDA compute capability (`"8.6"`), the lowest of the node's
    /// GPUs, as its heartbeat's `gpu_compute_cap` says. Absent is unknown,
    /// which the vLLM compute floor reads as below it.
    gpu_compute_cap: Option<String>,
}

impl Default for CapabilityManifest {
    fn default() -> Self {
        Self {
            os: "linux".into(),
            arch: "amd64".into(),
            gpu_api: "none".into(),
            gpu_model: String::new(),
            vram_gb: 0.0,
            unified_memory: false,
            can_gpu_passthrough: true,
            ram_gb: 0.0,
            cpu_cores: 0,
            container_runtime: "docker".into(),
            gpu_compute_cap: None,
        }
    }
}

struct BackendPlan {
    backend: String,
    launch_mode: String,
    reason: String,
    warnings: Vec<String>,
    viable: bool,
}

/// Python `f"{x:g}"` — trims the trailing `.0` on whole floats.
fn fmt_g(v: f64) -> String {
    if v.fract() == 0.0 && v.abs() < 1e15 {
        format!("{}", v as i64)
    } else {
        format!("{v}")
    }
}

/// Map a manifest to a backend plan via the Backend Selection Matrix.
/// [ported from cluster/placement.py::plan_placement 2026-07-18]
fn plan_placement(m: &CapabilityManifest, override_backend: Option<&str>) -> BackendPlan {
    let api = if m.gpu_api.is_empty() { "none".to_string() } else { m.gpu_api.to_lowercase() };
    let osname = if m.os.is_empty() { "linux".to_string() } else { m.os.to_lowercase() };

    // Native Windows: not a runnable node — steer to WSL2.
    if osname == "windows" {
        let plan = BackendPlan {
            backend: "none".into(), launch_mode: "container".into(), viable: false,
            reason: "native Windows has no supported inference backend".into(),
            warnings: vec!["run the node under WSL2 (a first-class Linux node with \
CUDA passthrough) instead of native Windows".into()],
        };
        return apply_override(plan, override_backend, m, &api);
    }

    // macOS: Metal only via a NATIVE process (Docker can't pass it).
    if osname == "darwin" {
        let mut plan = if api == "metal" && !m.can_gpu_passthrough {
            BackendPlan {
                backend: "ollama".into(), launch_mode: "native".into(), viable: true,
                reason: "Apple Silicon / Metal — Ollama run as a native host \
process (Docker-for-Mac can't pass the GPU through)".into(),
                warnings: if m.unified_memory {
                    vec!["unified memory: size models against shared RAM, \
not discrete VRAM".into()]
                } else { vec![] },
            }
        } else {
            BackendPlan {
                backend: "ollama".into(), launch_mode: "native".into(), viable: true,
                reason: "macOS without usable GPU passthrough — Ollama (CPU) \
as a native host process".into(),
                warnings: vec![],
            }
        };
        if api != "metal" && api != "none" {
            plan.warnings.push(format!("unexpected gpu_api='{api}' on darwin"));
        }
        return apply_override(plan, override_backend, m, &api);
    }

    // Linux (and WSL2, which presents as linux).
    if osname == "linux" {
        let plan = if api == "cuda" {
            let not_usable = match vllm_compute(m.gpu_compute_cap.as_deref()) {
                VllmCompute::Usable => None,
                VllmCompute::Below(why) | VllmCompute::Unknown(why) => Some(why),
            };
            if let (true, Some(why)) = (m.vram_gb >= VLLM_MIN_VRAM_GB, not_usable) {
                // VRAM enough for vLLM, but the vLLM image's CUDA cannot (or
                // may not) drive this GPU: advice recommends only what is
                // known to run, so what a smaller CUDA node gets, and why.
                BackendPlan {
                    backend: "llamacpp".into(), launch_mode: "container".into(), viable: true,
                    reason: format!("Linux + CUDA + {}GB VRAM — llama.cpp GPU build (or Ollama), not vLLM: {why}",
                                    fmt_g(m.vram_gb)),
                    warnings: vec![],
                }
            } else if m.vram_gb >= VLLM_MIN_VRAM_GB {
                BackendPlan {
                    backend: "vllm".into(), launch_mode: "container".into(), viable: true,
                    reason: format!("Linux + CUDA + {}GB VRAM (>= {}) — vLLM",
                                    fmt_g(m.vram_gb), fmt_g(VLLM_MIN_VRAM_GB)),
                    warnings: vec![],
                }
            } else {
                BackendPlan {
                    backend: "llamacpp".into(), launch_mode: "container".into(), viable: true,
                    reason: format!("Linux + CUDA + {}GB VRAM (< {}) — llama.cpp GPU build",
                                    fmt_g(m.vram_gb), fmt_g(VLLM_MIN_VRAM_GB)),
                    warnings: vec![],
                }
            }
        } else if api == "rocm" {
            BackendPlan {
                backend: "llamacpp".into(), launch_mode: "container".into(), viable: true,
                reason: "Linux + AMD/ROCm — llama.cpp (ROCm build)".into(),
                warnings: vec!["vLLM-ROCm not wired yet; llama.cpp is the ROCm path".into()],
            }
        } else if api == "vulkan" || api == "metal" {
            BackendPlan {
                backend: "llamacpp".into(), launch_mode: "container".into(), viable: true,
                reason: format!("Linux + {api} — llama.cpp"),
                warnings: vec![format!("{api} on Linux is untested in this fleet")],
            }
        } else {
            BackendPlan {
                backend: "llamacpp".into(), launch_mode: "container".into(), viable: true,
                reason: "Linux, no GPU — llama.cpp (CPU/OpenBLAS)".into(),
                warnings: vec![],
            }
        };
        return apply_override(plan, override_backend, m, &api);
    }

    // Unknown OS.
    let plan = BackendPlan {
        backend: "llamacpp".into(), launch_mode: "container".into(), viable: true,
        reason: format!("unknown os='{osname}' — defaulting to llama.cpp (CPU)"),
        warnings: vec![format!("unrecognized os '{osname}'; treated as generic CPU node")],
    };
    apply_override(plan, override_backend, m, &api)
}

/// Honor an operator override, but keep a warning when it contradicts
/// the hardware. [ported from cluster/placement.py::_apply_override]
fn apply_override(
    plan: BackendPlan,
    override_backend: Option<&str>,
    m: &CapabilityManifest,
    api: &str,
) -> BackendPlan {
    let ov = match override_backend.filter(|s| !s.is_empty()) {
        Some(o) => o,
        None => return plan,
    };
    let mut warn: Vec<String> = Vec::new();
    if ov == "vllm" && api != "cuda" {
        warn.push(format!("override=vllm but gpu_api='{api}' (vLLM needs CUDA — \
it will likely fail to start on this node)"));
    } else if ov == "vllm" {
        match vllm_compute(m.gpu_compute_cap.as_deref()) {
            VllmCompute::Below(why) => warn.push(format!("override=vllm but {why}: placing it is refused")),
            VllmCompute::Unknown(why) => warn.push(format!("override=vllm but {why}")),
            VllmCompute::Usable => {}
        }
    }
    if matches!(ov, "vllm" | "llamacpp" | "tgi" | "sglang") && m.os == "darwin" {
        warn.push(format!("override={ov} on macOS runs in Docker (CPU-only — \
no Metal); Ollama-native is the GPU path"));
    }
    let mut warnings = plan.warnings;
    warnings.extend(warn);
    BackendPlan {
        backend: ov.to_string(),
        launch_mode: if m.os == "darwin" && ov == "ollama" { "native".into() }
                     else { "container".into() },
        reason: format!("operator override → {ov} (auto-plan was: {})", plan.backend),
        warnings,
        viable: plan.viable || ov != "none",
    }
}

/// POST /api/cluster/suggest-placement — read-only placement advisory.
/// [ported from workers/cluster.py::_suggest_placement +
/// cluster/placement.py::suggest_placement 2026-07-18]
///
/// Body: a capability manifest (os, arch, gpu_api, vram_gb,
/// unified_memory, can_gpu_passthrough, …) — either nested under
/// `manifest` or at the top level — and optional `override_backend`.
/// Returns the recommended backend + launch mode + reason, plus what is
/// NOT viable on this hardware (e.g. vLLM without CUDA). Never mutates
/// cluster state — it's guidance for the coordinator / autonomy.
///
/// With `node_id` (and optionally `with: {backend, model, role, env}`) the
/// answer also carries `fit`: the same memory-fit verdict `noo cluster fit`
/// and the placement route use ([`crate::placement_fit`]), so a suggestion
/// never recommends what a place would refuse.
async fn suggest_placement(State(state): State<Arc<AppState>>, body: Option<Json<Value>>) -> AppResult {
    let body = body.map(|Json(v)| v).unwrap_or_else(|| json!({}));
    let manifest_src = body.get("manifest").cloned()
        .filter(|v| !v.is_null())
        .unwrap_or_else(|| body.clone());
    let mut manifest: CapabilityManifest = serde_json::from_value(manifest_src)
        .map_err(|e| AppError::BadRequest(format!("invalid manifest: {e}")))?;
    // A manifest without the compute capability, for a named node, takes the
    // one the node's heartbeat reports: the vLLM floor is judged on it.
    if manifest.gpu_compute_cap.is_none() {
        if let Some(node_id) = body.get("node_id").and_then(|v| v.as_str()) {
            let node = node_fit_facts(&state, node_id).await?;
            manifest.gpu_compute_cap = node.get("gpu_compute_cap").and_then(|v| v.as_str()).map(str::to_string);
        }
    }
    let override_backend = body.get("override_backend").and_then(|v| v.as_str());

    let api = if manifest.gpu_api.is_empty() { "none".to_string() }
              else { manifest.gpu_api.to_lowercase() };
    let plan = plan_placement(&manifest, override_backend);

    let mut not_viable: Vec<String> = Vec::new();
    if api != "cuda" {
        not_viable.push("vllm (requires an NVIDIA CUDA GPU)".into());
    } else if let VllmCompute::Below(why) = vllm_compute(manifest.gpu_compute_cap.as_deref()) {
        not_viable.push(format!("vllm ({why})"));
    }
    if manifest.os == "darwin" && !manifest.can_gpu_passthrough {
        not_viable.push("any containerized GPU backend (Docker-for-Mac \
can't pass the Metal GPU through — GPU needs a \
native process)".into());
    }

    let fit = match body.get("node_id").and_then(|v| v.as_str()) {
        Some(node_id) => {
            let existing = stored_placements(&state, node_id).await?;
            let proposed = match body.get("with").filter(|w| w.is_object()) {
                Some(w) => {
                    let backend = w["backend"].as_str().unwrap_or(&plan.backend).to_string();
                    let role = resolve_role(&backend, w["role"].as_str()).map_err(AppError::BadRequest)?;
                    let mine = existing.iter().find(|e| same_placement_slot(e, &backend, &role, w["model"].as_str()));
                    let (model, env) = effective_after_upsert(mine, w["model"].as_str(), w.get("env").filter(|e| e.is_object()));
                    let target = effective_target_after_upsert(mine, w["model"].as_str(), w["target"].as_str());
                    let keep_warm = effective_keep_warm_after_upsert(mine, w["model"].as_str(), None);
                    Some(StoredPlacement { backend, role, model, env, desired_state: "running".into(), target, keep_warm, gpu_devices: mine.map(|m| m.gpu_devices.clone()).unwrap_or_default() })
                }
                None => None,
            };
            let node = node_fit_facts(&state, node_id).await?;
            let replacing = proposed.as_ref().map(|p| (p.backend.clone(), p.role.clone(), p.model.clone()));
            Some(crate::placement_fit::evaluate(
                &node,
                &fit_specs(&existing, replacing.as_ref().map(|(b, r, m)| (b.as_str(), r.as_str(), m.as_deref())), proposed.as_ref()),
                crate::embedding_client::EMBED_NUM_CTX,
            ).to_json())
        }
        None => None,
    };

    Ok(Json(json!({
        "fit": fit,
        "recommended": {
            "backend": plan.backend,
            "launch_mode": plan.launch_mode,
            "reason": plan.reason,
            "warnings": plan.warnings,
            "viable": plan.viable,
        },
        "not_viable": not_viable,
        "manifest": {
            "os": manifest.os,
            "arch": manifest.arch,
            "gpu_api": api,
            "gpu_model": manifest.gpu_model,
            "vram_gb": manifest.vram_gb,
            "unified_memory": manifest.unified_memory,
            "can_gpu_passthrough": manifest.can_gpu_passthrough,
            "gpu_compute_cap": manifest.gpu_compute_cap,
        },
    })))
}

// ── Cluster inventory (read-only) ───────────────────────────────────
// [ported from cluster/inventory.py 2026-07-18 — YAML file at
// $NOO_CLUSTER_INVENTORY or $XDG_CONFIG_HOME/noo/cluster-inventory.yaml]

#[derive(Clone, Debug)]
struct TrustedHost {
    host: Option<String>,
    subnet: Option<String>,
    user: String,
    role: String,
    notes: String,
}

struct ClusterInventory {
    path: std::path::PathBuf,
    hosts: Vec<TrustedHost>,
}

fn expand_tilde(p: &str) -> std::path::PathBuf {
    if let Some(rest) = p.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return std::path::Path::new(&home).join(rest);
        }
    }
    std::path::PathBuf::from(p)
}

/// Resolve the inventory file path with override + XDG fallback.
/// The env-var path is honored only if its parent directory exists (or
/// can be created) — protects against a container-internal path (e.g.
/// /data/config/…) leaking into an environment that has no /data.
fn inventory_file_path() -> std::path::PathBuf {
    let explicit = std::env::var("NOO_CLUSTER_INVENTORY").unwrap_or_default();
    let explicit = explicit.trim();
    if !explicit.is_empty() {
        let p = expand_tilde(explicit);
        if let Some(parent) = p.parent() {
            if parent.exists() || std::fs::create_dir_all(parent).is_ok() {
                return p;
            }
        }
    }
    let base = std::env::var("XDG_CONFIG_HOME").ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            format!("{}/.config", std::env::var("HOME").unwrap_or_else(|_| "/root".into()))
        });
    std::path::Path::new(&base).join("noo").join("cluster-inventory.yaml")
}

/// Read + parse the inventory file. Returns an empty inventory when the
/// file is missing or malformed — that's a valid state, not an error.
fn load_cluster_inventory(override_path: Option<&str>) -> ClusterInventory {
    let path = match override_path.filter(|s| !s.is_empty()) {
        Some(p) => expand_tilde(p),
        None => inventory_file_path(),
    };
    let mut hosts: Vec<TrustedHost> = Vec::new();
    if let Ok(text) = std::fs::read_to_string(&path) {
        if let Ok(raw) = serde_yaml::from_str::<Value>(&text) {
            if let Some(rows) = raw.get("trusted_hosts").and_then(|v| v.as_array()) {
                for row in rows {
                    let Some(obj) = row.as_object() else { continue };
                    hosts.push(TrustedHost {
                        host: obj.get("host").and_then(|v| v.as_str()).map(String::from),
                        subnet: obj.get("subnet").and_then(|v| v.as_str()).map(String::from),
                        user: obj.get("user").and_then(|v| v.as_str())
                            .unwrap_or("noo").to_string(),
                        role: obj.get("role").and_then(|v| v.as_str())
                            .unwrap_or("").to_string(),
                        notes: obj.get("notes").and_then(|v| v.as_str())
                            .unwrap_or("").to_string(),
                    });
                }
            }
        }
    }
    ClusterInventory { path, hosts }
}

impl ClusterInventory {
    /// Inventory entries with an explicit host (not subnet).
    fn trusted_concrete(&self) -> impl Iterator<Item = &TrustedHost> {
        self.hosts.iter().filter(|h| h.host.is_some() && h.subnet.is_none())
    }

    /// Inventory entries that are subnet ranges (for discovery scans).
    fn discovery_subnets(&self) -> impl Iterator<Item = &TrustedHost> {
        self.hosts.iter().filter(|h| h.subnet.is_some())
    }

    /// Look up a host. Matches concrete entries first, then any subnet
    /// that contains the host's IP (IPv4 only — see cidr helpers).
    fn find(&self, host: &str) -> Option<&TrustedHost> {
        for h in self.trusted_concrete() {
            if h.host.as_deref() == Some(host) {
                return Some(h);
            }
        }
        let ip: std::net::Ipv4Addr = host.parse().ok()?;
        self.discovery_subnets()
            .find(|entry| entry.subnet.as_deref()
                .map(|s| cidr_contains(s, ip)).unwrap_or(false))
    }
}

/// Parse an IPv4 CIDR (strict=false semantics: host bits are masked off).
/// Returns (network_u32, prefix). IPv6 is not supported (deviation from
/// Python's `ipaddress` — the fleet inventory is IPv4).
fn parse_ipv4_cidr(cidr: &str) -> Option<(u32, u32)> {
    let (addr, prefix) = match cidr.split_once('/') {
        Some((a, p)) => (a.trim(), p.trim().parse::<u32>().ok()?),
        None => (cidr.trim(), 32),
    };
    if prefix > 32 {
        return None;
    }
    let ip: std::net::Ipv4Addr = addr.parse().ok()?;
    let mask: u32 = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
    Some((u32::from(ip) & mask, prefix))
}

fn cidr_contains(cidr: &str, ip: std::net::Ipv4Addr) -> bool {
    match parse_ipv4_cidr(cidr) {
        Some((network, prefix)) => {
            let mask: u32 = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
            (u32::from(ip) & mask) == network
        }
        None => false,
    }
}

/// Subnet expansion, bounded to /20 (4096 hosts). Mirrors Python
/// `ip_network(...).hosts()`: /31 + /32 yield every address, larger
/// nets exclude network + broadcast. Returns None for oversized or
/// unparseable ranges (they are skipped, matching Python).
fn expand_ipv4_cidr(cidr: &str) -> Option<Vec<String>> {
    const MAX_SUBNET_HOSTS: u64 = 4096; // /20
    let (network, prefix) = parse_ipv4_cidr(cidr)?;
    let size: u64 = 1u64 << (32 - prefix);
    if size > MAX_SUBNET_HOSTS {
        return None; // refuse huge ranges
    }
    let (start, end) = if prefix >= 31 {
        (network as u64, network as u64 + size)
    } else {
        (network as u64 + 1, network as u64 + size - 1)
    };
    Some((start..end)
        .map(|v| std::net::Ipv4Addr::from(v as u32).to_string())
        .collect())
}

/// TCP connect to host:22 with a short timeout. No auth attempted —
/// that would need credentials and would generate failed-login noise.
async fn probe_ssh(host: String) -> bool {
    matches!(
        tokio::time::timeout(
            std::time::Duration::from_millis(1500),
            tokio::net::TcpStream::connect((host.as_str(), 22)),
        ).await,
        Ok(Ok(_))
    )
}

/// POST /api/cluster/discover
/// [ported from workers/cluster.py::_cluster_discover +
/// cluster/discovery.py::discover 2026-07-18]
///
/// Body (all optional):
///   subnet            CIDR for ad-hoc scan (in addition to inventory)
///   skip_unreachable  When true (default), omits non-reachable hosts
///                     unless they're in the inventory
///   inventory_path    Override inventory file location
///
/// Returns inventory_path, trusted_hosts (in inventory),
/// discovered_hosts (subnet scans), cluster_registered.
///
/// Hard cap at 30s (tokio timeout, same semantics as the Python
/// asyncio.wait_for): a /24 should finish in <5s; if probes are hanging
/// something deeper is wrong and we want to fail visibly.
/// Every enrolled node, keyed by its ip and by its hostname. Python
/// consulted the node registry; the Rust source of truth for "already
/// enrolled" is the persistent cluster_nodes table. An unreadable table is a
/// 503 that names it, never "nothing is enrolled": discover would then offer
/// every enrolled node as a new host to propose (i460).
pub(crate) async fn enrolled_index(db: &sqlx::PgPool) -> Result<std::collections::HashMap<String, String>, AppError> {
    let rows = crate::repo::cluster::all_nodes(db).await.map_err(|e| {
        AppError::Unavailable(format!(
            "cannot read the enrolled nodes, so discover cannot tell a new host from an enrolled one: {e}"
        ))
    })?;
    let mut registered = std::collections::HashMap::new();
    // Both columns are NOT NULL, so only emptiness needs guarding.
    for (node_id, ip, hostname) in rows {
        if !ip.is_empty() {
            registered.insert(ip, node_id.clone());
        }
        if !hostname.is_empty() {
            registered.insert(hostname, node_id);
        }
    }
    Ok(registered)
}

async fn cluster_discover(
    State(state): State<Arc<AppState>>,
    body: Option<Json<Value>>,
) -> AppResult {
    let body = body.map(|Json(v)| v).unwrap_or_else(|| json!({}));
    let subnet = body.get("subnet").and_then(|v| v.as_str())
        .filter(|s| !s.is_empty()).map(String::from);
    let skip_unreachable = body.get("skip_unreachable")
        .and_then(|v| v.as_bool()).unwrap_or(true);
    let inventory_path = body.get("inventory_path").and_then(|v| v.as_str())
        .filter(|s| !s.is_empty()).map(String::from);

    tracing::info!("cluster_discover.start");

    // Read before any probe, so an unreadable registry fails the request
    // instead of listing every enrolled node as newly discovered.
    let registered = enrolled_index(&state.db).await?;

    let work = async {
        let inv = load_cluster_inventory(inventory_path.as_deref());

        // Build the full candidate list: concrete inventory entries,
        // inventory subnet expansion, then the ad-hoc subnet.
        let mut candidates: Vec<TrustedHost> = Vec::new();
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        for h in inv.trusted_concrete() {
            if let Some(ref host) = h.host {
                if !host.is_empty() && seen.insert(host.clone()) {
                    candidates.push(h.clone());
                }
            }
        }
        for entry in inv.discovery_subnets() {
            let Some(ips) = entry.subnet.as_deref().and_then(expand_ipv4_cidr) else { continue };
            for ip in ips {
                if seen.insert(ip.clone()) {
                    candidates.push(TrustedHost {
                        host: Some(ip),
                        subnet: None,
                        user: entry.user.clone(),
                        role: entry.role.clone(),
                        notes: format!("discovered in {}", entry.subnet.as_deref().unwrap_or("")),
                    });
                }
            }
        }
        if let Some(ref cidr) = subnet {
            if let Some(ips) = expand_ipv4_cidr(cidr) {
                for ip in ips {
                    if seen.insert(ip.clone()) {
                        candidates.push(TrustedHost {
                            host: Some(ip),
                            subnet: None,
                            user: "noo".into(),
                            role: String::new(),
                            notes: format!("ad-hoc scan of {cidr}"),
                        });
                    }
                }
            }
        }

        let inv_hosts: std::collections::HashSet<String> = inv.trusted_concrete()
            .filter_map(|h| h.host.clone())
            .filter(|h| !h.is_empty())
            .collect();

        // Probe SSH reachability in parallel (64-way cap, 1.5s each).
        let sem = Arc::new(tokio::sync::Semaphore::new(64));
        let mut join = tokio::task::JoinSet::new();
        for h in candidates.iter().filter_map(|c| c.host.clone()) {
            let sem = sem.clone();
            join.spawn(async move {
                let _permit = sem.acquire().await;
                let ok = probe_ssh(h.clone()).await;
                (h, ok)
            });
        }
        let mut reach: std::collections::HashMap<String, bool> =
            std::collections::HashMap::new();
        while let Some(res) = join.join_next().await {
            if let Ok((h, ok)) = res {
                reach.insert(h, ok);
            }
        }

        // Cross-check enrolled nodes: `registered`, read before the probes.

        let mut trusted: Vec<Value> = Vec::new();
        let mut discovered: Vec<Value> = Vec::new();
        for h in &candidates {
            let Some(ref host) = h.host else { continue };
            let ssh_ok = reach.get(host).copied().unwrap_or(false);
            let in_inventory = inv_hosts.contains(host);
            if skip_unreachable && !ssh_ok && !in_inventory {
                continue;
            }
            let node_id = registered.get(host).cloned();
            let probe = json!({
                "host": host,
                "user": h.user,
                "role": h.role,
                "notes": h.notes,
                "in_inventory": in_inventory,
                "ssh_reachable": ssh_ok,
                "already_registered": node_id.is_some(),
                "registered_node_id": node_id,
            });
            if in_inventory {
                trusted.push(probe);
            } else if ssh_ok || !skip_unreachable {
                discovered.push(probe);
            }
        }

        json!({
            "inventory_path": inv.path.to_string_lossy(),
            "inventory_exists": inv.path.exists(),
            "trusted_hosts": trusted,
            "discovered_hosts": discovered,
            "cluster_registered": registered.iter()
                .map(|(addr, nid)| json!({"node_id": nid, "address": addr}))
                .collect::<Vec<_>>(),
        })
    };

    match tokio::time::timeout(std::time::Duration::from_secs(30), work).await {
        Ok(result) => {
            tracing::info!(
                trusted = result.get("trusted_hosts").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0),
                discovered = result.get("discovered_hosts").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0),
                "cluster_discover.done"
            );
            Ok(Json(result))
        }
        Err(_) => {
            tracing::warn!("cluster_discover.timeout");
            Err(AppError::Internal(
                "discovery timed out after 30s — probes may be hanging".into()))
        }
    }
}

// ── Tier 2: proposal queue (agent proposes, human approves) ─────────

/// Publish a proposal-lifecycle observability event to NATS. Best-effort,
/// never fails the caller. Subject: `events.cluster.<kind>` — same as
/// Python's workers/cluster.py::_emit_cluster_event (which emits the
/// complementary `proposal.approved/rejected` kinds).
///
/// NOTE (2026-08 zombie sweep): there is NO in-tree subscriber — the
/// once-planned dashboard WebSocket relay was never built. Events are
/// retained in the JetStream EVENTS stream (`events.>`, 24h — see
/// cluster/messaging.py::_init_streams) so external tooling / `nats sub`
/// can observe the proposal trail. If you add an in-tree consumer,
/// update this comment.
pub(crate) async fn emit_cluster_event(state: &AppState, kind: &str, payload: Value) {
    let mut body = match payload {
        Value::Object(m) => m,
        other => {
            let mut m = serde_json::Map::new();
            m.insert("payload".into(), other);
            m
        }
    };
    body.insert("kind".into(), json!(kind));
    body.insert("ts".into(), json!(unix_now_f64()));
    let bytes = serde_json::to_vec(&Value::Object(body)).unwrap_or_default();
    if let Err(e) = state.nats.publish(format!("events.cluster.{kind}"), bytes.into()).await {
        tracing::debug!(kind = %kind, error = %e, "emit_cluster_event_failed");
    }
}

/// Send approval-notification messages to configured channels.
/// [ported from workers/cluster.py::_notify_an earlier change-07-18]
///
/// Reads the recipient + channel from env vars:
///   NOO_APPROVAL_GCHAT_SPACE     (e.g. spaces/<space-id>)
///   NOO_APPROVAL_TELEGRAM_CHAT   (chat_id)
/// Best-effort — never fails the proposal if a notification can't be
/// sent. Returns the list of channels that accepted the message.
///
/// Google Chat goes out as plain text via the native SA-OAuth2 sender.
/// (Python attempted a rich card with Approve/Reject buttons first, but
/// GoogleChatAdapter.send_rich has no handler for the "buttons" widget
/// type, so the buttons were dropped and the effective payload was
/// informational either way; approval happens via dashboard/Telegram.)
/// Telegram keeps full parity: inline Approve/Reject keyboard whose
/// callback_data (`noo-cluster-approve:<id>`) the webhook routes via
/// PARSE_CALLBACK_DATA. UUIDs are 36 chars + ~22 prefix → fits the
/// 64-byte callback_data cap.
async fn notify_proposal(
    proposal_id: &str, host: &str, user_name: &str, role: &str, reason: &str,
) -> Vec<String> {
    let mut notified: Vec<String> = Vec::new();
    let title = format!("Cluster enrollment proposal: {host}");
    let mut body = format!("*Host:* {host}\n*User:* {user_name}");
    if !role.is_empty() {
        body.push_str(&format!("\n*Role:* {role}"));
    }
    body.push_str(&format!("\n*Reason:* {reason}\n\nProposal ID: `{proposal_id}`"));
    // The channel floor masks a tailnet host, so the notice alone may not
    // say which machine is asking; the command lists every proposal with
    // its host in full.
    body.push_str("\nNext: `noo cluster proposals --status pending`");
    let payload_text = format!("{title}\n\n{body}");

    let gchat_space = std::env::var("NOO_APPROVAL_GCHAT_SPACE")
        .unwrap_or_default().trim().to_string();
    if !gchat_space.is_empty() {
        match super::communication::send_channel_message(
            "google_chat", &gchat_space, &payload_text, None, None, None,
        ).await {
            Ok(()) => notified.push("google_chat".into()),
            Err(e) => tracing::debug!(error = %e, "notify_proposal_gchat_failed"),
        }
    }

    let tg_chat = std::env::var("NOO_APPROVAL_TELEGRAM_CHAT")
        .unwrap_or_default().trim().to_string();
    if !tg_chat.is_empty() {
        let inline_kbd = json!({
            "inline_keyboard": [[
                {"text": "✓ Approve",
                 "callback_data": format!("noo-cluster-approve:{proposal_id}")},
                {"text": "✗ Reject",
                 "callback_data": format!("noo-cluster-reject:{proposal_id}")},
            ]]
        });
        match super::communication::send_telegram_keyboard(&tg_chat, &payload_text, &inline_kbd).await {
            Ok(()) => notified.push("telegram".into()),
            Err(e) => tracing::debug!(error = %e, "notify_proposal_telegram_failed"),
        }
    }

    notified
}

/// Who a proposal is attributed to: the authenticated account (JWT `sub`,
/// including the connection label), else the authenticated node, else
/// `unknown`. Pure so a test pins that no request field can set it.
fn proposer_of(actor: Option<&str>, node: Option<&str>) -> String {
    actor
        .or(node)
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown")
        .to_string()
}

/// POST /api/cluster/propose — Agent proposes adding a node.
/// [ported from workers/cluster.py::_cluster_propose 2026-07-18]
///
/// Always creates a row in `noo_cluster_proposals` (columns per migration
/// 004_cluster_proposals) with status='pending' and returns the
/// proposal id so the agent can track it.
///
/// Body: {host, user, role?, reason} — matches the
/// noo_cluster_propose_node MCP tool + static/modules/proposals.js.
async fn cluster_propose(
    State(state): State<Arc<AppState>>,
    actor: Option<axum::Extension<crate::auth::AuthActor>>,
    node: Option<axum::Extension<crate::auth::ClusterNode>>,
    body: Option<Json<Value>>,
) -> AppResult {
    let body = body.map(|Json(v)| v).unwrap_or_else(|| json!({}));
    let get_trimmed = |key: &str| -> String {
        body.get(key).and_then(|v| v.as_str()).unwrap_or("").trim().to_string()
    };
    let host = get_trimmed("host");
    let user_name = {
        let u = get_trimmed("user");
        if u.is_empty() { get_trimmed("user_name") } else { u }
    };
    let role = get_trimmed("role");
    let reason = get_trimmed("reason");
    // Provenance comes from the verified credential, never the body: a
    // `proposed_by` field the caller supplies is ignored (an operator-door
    // agent could otherwise file a proposal "from" any account).
    let proposed_by = proposer_of(actor.as_ref().map(|e| e.0 .0.as_str()), node.as_ref().map(|e| e.0 .0.as_str()));

    if host.is_empty() {
        return Err(AppError::BadRequest("host required".into()));
    }
    if user_name.is_empty() {
        return Err(AppError::BadRequest("user required (the login an operator will use on the target when they run the bootstrap one-liner; audit only \u{2014} the controller never logs in)".into()));
    }
    if reason.is_empty() {
        return Err(AppError::BadRequest(
            "reason required (audit + UX — what's the agent's justification?)".into()));
    }

    // No pre-approval short-circuit. `auto_enroll: true` used to return
    // here and skip the proposal row entirely, on the premise that the
    // enroller could then add the host without a human. That premise is
    // gone: push enrolment was retired (verb deleted)
    // and an enrolment proposal now resolves to bootstrap-token
    // INSTRUCTIONS that a person runs on the target machine. So the flag
    // authorised nothing it could still deliver, while reading like a
    // standing grant to add machines unattended.
    //
    // Every proposal is a row now, and every enrolment needs someone on
    // the node. Discovery and the proposal queue stay.

    let proposal_id = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO noo_cluster_proposals \
         (id, host, user_name, role, reason, proposed_by, status) \
         VALUES ($1::uuid, $2, $3, $4, $5, $6, 'pending')"
    )
    .bind(&proposal_id)
    .bind(&host)
    .bind(&user_name)
    .bind(if role.is_empty() { None } else { Some(role.as_str()) })
    .bind(&reason)
    .bind(&proposed_by)
    .execute(&state.db)
    .await
    .map_err(|e| {
        tracing::warn!(error = %e, "cluster_propose_insert_failed");
        AppError::Internal(format!("could not file proposal: {e}"))
    })?;

    // Fire approval notifications to configured channels (best-effort).
    let notified = notify_proposal(&proposal_id, &host, &user_name, &role, &reason).await;

    // Live event for the dashboard's WebSocket listener.
    emit_cluster_event(&state, "proposal.created", json!({
        "id": proposal_id, "host": host, "user": user_name,
        "role": role, "reason": reason, "status": "pending",
    })).await;

    Ok(Json(json!({
        "proposal_id": proposal_id,
        "host": host,
        "user": user_name,
        "status": "pending",
        "dashboard_url": format!("/dashboard/proposals/{proposal_id}"),
        "notified": notified,
        "note": "Awaiting human approval via dashboard, Google Chat card, or Telegram button.",
    })))
}


#[cfg(test)]
mod heartbeat_carry_tests {
    use super::*;

    const GPU_A: &str = "GPU-00000000-0000-0000-0000-00000000000a";
    const GPU_B: &str = "GPU-00000000-0000-0000-0000-00000000000b";

    fn card(index: i64, uuid: &str) -> Value {
        json!({"index": index, "uuid": uuid, "name": "Tesla P40", "vram_gb": 24.0})
    }

    /// A valid `gpus` list is stored as reported and replaced by the next one;
    /// the node's other GPU fields are not touched.
    #[test]
    fn gpus_are_stored_as_reported_and_leave_the_other_gpu_fields_alone() {
        let mut data = json!({"id": "n1", "gpu_model": "Tesla P40", "vram_gb": 24.0, "gpu_vram_gb": [24.0, 24.0]});
        let beat = json!({"gpus": [card(0, GPU_A), card(1, GPU_B)]});
        carry_gpus(&mut data, &beat);
        assert_eq!(data["gpus"], beat["gpus"]);
        assert_eq!(data["gpu_model"], "Tesla P40");
        assert_eq!(data["vram_gb"], 24.0);
        assert_eq!(data["gpu_vram_gb"], json!([24.0, 24.0]));
        carry_gpus(&mut data, &json!({"gpus": [card(0, GPU_B)]}));
        assert_eq!(data["gpus"], json!([card(0, GPU_B)]));
    }

    /// A malformed list is dropped whole, never stored as given.
    #[test]
    fn a_malformed_gpus_list_is_dropped() {
        let long_name = "x".repeat(129);
        let too_many: Vec<Value> = (0..17).map(|i| card(i, GPU_A)).collect();
        let bad: Vec<Value> = vec![
            json!([card(0, "not-a-uuid")]),
            json!([card(0, "GPU-xyz12345")]),
            json!([card(0, "GPU-abc")]),
            json!([card(0, "")]),
            json!([card(0, "[N/A]")]),
            json!(too_many),
            json!([card(-1, GPU_A)]),
            json!([card(1000, GPU_A)]),
            json!([{"index": 0.5, "uuid": GPU_A, "name": "n", "vram_gb": 1.0}]),
            json!([{"index": 0, "uuid": GPU_A, "name": "n", "vram_gb": f64::NAN}]),
            json!([{"index": 0, "uuid": GPU_A, "name": "n", "vram_gb": "NaN"}]),
            json!([{"index": 0, "uuid": GPU_A, "name": "n", "vram_gb": -1.0}]),
            json!([{"index": 0, "uuid": GPU_A, "name": long_name, "vram_gb": 1.0}]),
            json!([{"index": 0, "uuid": GPU_A, "name": 7, "vram_gb": 1.0}]),
            json!([{"index": 0, "uuid": GPU_A, "name": "n"}]),
            json!([card(0, GPU_A), "oops"]),
            json!([card(0, GPU_A), card(1, "bad")]),
            json!("a string"),
            json!({"0": card(0, GPU_A)}),
            json!(7),
            json!([]),
        ];
        for gpus in bad {
            let mut data = json!({"id": "n1", "vram_gb": 24.0, "gpus": [card(0, GPU_B)]});
            carry_gpus(&mut data, &json!({"gpus": gpus.clone()}));
            assert!(data.get("gpus").is_none(), "{gpus} must drop the list");
            assert_eq!(data["vram_gb"], 24.0);
        }
        // Sixteen entries and a 128-character name are the limits, allowed.
        let max: Vec<Value> = (0..16).map(|i| card(i, GPU_A)).collect();
        let mut data = json!({"id": "n1"});
        carry_gpus(&mut data, &json!({"gpus": max}));
        assert_eq!(data["gpus"].as_array().unwrap().len(), 16);
        let mut c = card(0, GPU_A);
        c["name"] = json!("x".repeat(128));
        carry_gpus(&mut data, &json!({"gpus": [c]}));
        assert_eq!(data["gpus"].as_array().unwrap().len(), 1);
    }

    /// A beat without `gpus` (an agent downgrade, an absent list) or with
    /// null clears a stored list.
    #[test]
    fn a_beat_without_gpus_clears_the_stored_list() {
        for beat in [json!({"load": 0.1}), json!({"gpus": null})] {
            let mut data = json!({"id": "n1", "gpu_model": "Tesla P40", "gpus": [card(0, GPU_A)]});
            carry_gpus(&mut data, &beat);
            assert!(data.get("gpus").is_none(), "{beat}");
            assert_eq!(data["gpu_model"], "Tesla P40");
        }
    }

    /// The handler must call it, or the tests above pin a function no beat
    /// reaches (a source pin: the handler needs an AppState).
    #[test]
    fn the_heartbeat_handler_carries_gpus() {
        let src = include_str!("cluster.rs");
        let handler = src.split("async fn node_heartbeat(").nth(1).expect("the handler")
            .split("\nasync fn ").next().unwrap();
        assert!(handler.contains("carry_gpus(&mut data, &body)"), "node_heartbeat does not carry gpus");
    }

    /// The shipper's account rides the record (fleet logging phase 6): a
    /// beat that carries `log_ship` replaces the record's copy; one that
    /// omits it, or sends null, leaves the last report where it was.
    #[test]
    fn log_ship_is_carried_when_reported_and_kept_when_not() {
        let mut data = json!({"id": "host3"});
        let beat = json!({"load": 0.1, "log_ship": {"enabled": true, "queued": 0, "shipped_total": 12}});
        carry_reported(&mut data, &beat, "log_ship");
        assert_eq!(data["log_ship"]["shipped_total"], 12);

        carry_reported(&mut data, &json!({"load": 0.2}), "log_ship");
        assert_eq!(data["log_ship"]["shipped_total"], 12, "an omitted field keeps the last report");
        carry_reported(&mut data, &json!({"log_ship": null}), "log_ship");
        assert_eq!(data["log_ship"]["shipped_total"], 12, "null is not a report");

        let mut fresh = json!({"id": "host9"});
        carry_reported(&mut fresh, &json!({"load": 0.0}), "log_ship");
        assert!(fresh.get("log_ship").is_none(), "never synthesised for an agent that has not said");
    }

    /// And the handler must call it for `log_ship`, or the row above only
    /// ever reads "agent predates the shipper". A source pin, because the
    /// handler needs an AppState no unit test can build.
    #[test]
    fn the_heartbeat_handler_carries_log_ship() {
        let src = include_str!("cluster.rs");
        let handler = src.split("async fn node_heartbeat(").nth(1).expect("the handler")
            .split("\nasync fn ").next().unwrap();
        assert!(handler.contains("carry_reported(&mut data, &body, \"log_ship\")"), "node_heartbeat does not carry log_ship");
        assert!(handler.contains("carry_reported(&mut data, &body, \"last_stop\")"), "node_heartbeat does not keep the agent's last stop drain: the roll cannot report it");
        assert!(handler.contains("carry_reported(&mut data, &body, \"peer_identity_enforced\")"),
            "node_heartbeat does not carry peer_identity_enforced — the verify row would judge a stale registration");
    }

    /// The node's held door leaves ride the record from
    /// both writers: every heartbeat, and the registration that rebuilds
    /// the record from scratch. Source pins, as above.
    #[test]
    fn heartbeat_and_register_carry_backend_leaves() {
        let src = include_str!("cluster.rs");
        let body_of = |sig: &str| src.split(sig).nth(1).expect("the handler")
            .split("\nasync fn ").next().unwrap().to_string();
        assert!(body_of("async fn node_heartbeat(").contains("carry_reported(&mut data, &body, \"backend_leaves\")"),
            "node_heartbeat does not carry backend_leaves — `backend doors` reads every node as an agent that predates the report");
        assert!(body_of("async fn node_register_body(").contains("carry_reported(&mut data, &body, \"backend_leaves\")"),
            "node_register_body does not carry backend_leaves — a re-registration wipes the report until the next beat");

        // The shape the CLI reads survives the carry untouched.
        let mut data = json!({"id": "host3"});
        let beat = json!({"backend_leaves": {"vllm": {"dns": ["noo-vllm"], "not_after": 1_790_000_000}}});
        carry_reported(&mut data, &beat, "backend_leaves");
        assert_eq!(data["backend_leaves"]["vllm"]["not_after"], 1_790_000_000);
        // `{}` is a report ("holds none") and replaces an older one.
        carry_reported(&mut data, &json!({"backend_leaves": {}}), "backend_leaves");
        assert_eq!(data["backend_leaves"], json!({}));
    }

    /// `data_roots` rides the record from both writers, is
    /// replaced whole by a newer report (a stale `running_mounts` cannot
    /// survive a beat that omits it inside `data_roots`), and a beat with no
    /// `data_roots` (older agent) or null leaves the record's copy alone,
    /// exactly like `backend_leaves`.
    #[test]
    fn heartbeat_and_register_carry_data_roots() {
        let src = include_str!("cluster.rs");
        let body_of = |sig: &str| src.split(sig).nth(1).expect("the handler")
            .split("\nasync fn ").next().unwrap().to_string();
        for sig in ["async fn node_heartbeat(", "async fn node_register_body("] {
            assert!(body_of(sig).contains("carry_reported(&mut data, &body, \"data_roots\")"),
                "{sig} does not carry data_roots — provision cannot see the root the node runs on");
        }
        let mut data = json!({"id": "host3"});
        let beat = json!({"data_roots": {"noo_data_root": "/data/noo", "running_mounts": {"vllm": ["/data/noo/hf-cache"]}}});
        carry_reported(&mut data, &beat, "data_roots");
        assert_eq!(data["data_roots"]["running_mounts"]["vllm"][0], "/data/noo/hf-cache");
        // A newer report replaces the old whole: no stale running_mounts.
        let newer = json!({"data_roots": {"noo_data_root": "/data/noo", "running_mounts_error": "docker down"}});
        carry_reported(&mut data, &newer, "data_roots");
        assert!(data["data_roots"].get("running_mounts").is_none());
        assert_eq!(data["data_roots"]["running_mounts_error"], "docker down");
        // An older agent's beat (absent) and a null leave the record alone.
        carry_reported(&mut data, &json!({"load": 1}), "data_roots");
        carry_reported(&mut data, &json!({"data_roots": null}), "data_roots");
        assert_eq!(data["data_roots"]["noo_data_root"], "/data/noo");
        // A record that never had one stays absent (not null).
        let mut fresh = json!({"id": "old"});
        carry_reported(&mut fresh, &json!({"load": 1}), "data_roots");
        assert!(fresh.get("data_roots").is_none());
    }

    /// `legacy_lanes` rides the record from both writers,
    /// or the `legacy lanes` verify row reads every node as an agent that
    /// does not report — and a re-registration would reset the evidence.
    #[test]
    fn heartbeat_and_register_carry_legacy_lanes() {
        let src = include_str!("cluster.rs");
        let body_of = |sig: &str| src.split(sig).nth(1).expect("the handler")
            .split("\nasync fn ").next().unwrap().to_string();
        assert!(body_of("async fn node_heartbeat(").contains("carry_reported(&mut data, &body, \"legacy_lanes\")"),
            "node_heartbeat does not carry legacy_lanes");
        assert!(body_of("async fn node_register_body(").contains("carry_reported(&mut data, &body, \"legacy_lanes\")"),
            "node_register_body does not carry legacy_lanes");
        let mut data = json!({"id": "host3"});
        carry_reported(&mut data, &json!({"legacy_lanes": {"since_unix": 1_790_000_000, "static_token": 3, "cluster_hmac_v1_refused": 0}}), "legacy_lanes");
        assert_eq!(data["legacy_lanes"]["static_token"], 3);
    }

    /// `backend_containers` rides the record from both
    /// writers, or `cluster verify <node>` cannot tell a backend still
    /// warming up from a broken door. Source pins, as above.
    #[test]
    fn heartbeat_and_register_carry_backend_containers() {
        let src = include_str!("cluster.rs");
        let body_of = |sig: &str| src.split(sig).nth(1).expect("the handler")
            .split("\nasync fn ").next().unwrap().to_string();
        assert!(body_of("async fn node_heartbeat(").contains("carry_reported(&mut data, &body, \"backend_containers\")"),
            "node_heartbeat does not carry backend_containers — `backend doors` can never read a warming backend as starting");
        assert!(body_of("async fn node_register_body(").contains("carry_reported(&mut data, &body, \"backend_containers\")"),
            "node_register_body does not carry backend_containers — a re-registration wipes the report until the next beat");

        let mut data = json!({"id": "host3"});
        let beat = json!({"backend_containers": {"vllm": {"running": true, "started_at": 1_790_000_000, "health": "starting"}}});
        carry_reported(&mut data, &beat, "backend_containers");
        assert_eq!(data["backend_containers"]["vllm"]["started_at"], 1_790_000_000);
        assert_eq!(data["backend_containers"]["vllm"]["health"], "starting");
        // An older agent omits it: the record keeps what it had, never synthesised.
        let mut old = json!({"id": "host9"});
        carry_reported(&mut old, &json!({"load": 0.1}), "backend_containers");
        assert!(old.get("backend_containers").is_none());
        // `{}` (nothing running) replaces an older report.
        carry_reported(&mut data, &json!({"backend_containers": {}}), "backend_containers");
        assert_eq!(data["backend_containers"], json!({}));
    }

    /// `gpu_contention` rides the record from both writers,
    /// so `noo cluster status`/`verify` and the router can see a node that
    /// yielded its GPU to other work (and why its backend is gone).
    #[test]
    fn heartbeat_and_register_carry_gpu_contention() {
        let src = include_str!("cluster.rs");
        let body_of = |sig: &str| src.split(sig).nth(1).expect("the handler")
            .split("\nasync fn ").next().unwrap().to_string();
        assert!(body_of("async fn node_heartbeat(").contains("carry_reported(&mut data, &body, \"gpu_contention\")"),
            "node_heartbeat does not carry gpu_contention");
        assert!(body_of("async fn node_register_body(").contains("carry_reported(&mut data, &body, \"gpu_contention\")"),
            "node_register_body does not carry gpu_contention");
        let mut data = json!({"id": "host3"});
        let beat = json!({"gpu_contention": {"state": "yielded", "foreign_mb": 11468, "total_mb": 16376,
            "free_mb": 4908, "method": "memory-accounting", "since": "2026-10-17T12:00:00Z",
            "paused_backends": ["vllm"]}});
        carry_reported(&mut data, &beat, "gpu_contention");
        assert_eq!(data["gpu_contention"]["state"], "yielded");
        assert_eq!(data["gpu_contention"]["paused_backends"], json!(["vllm"]));
        assert_eq!(data["gpu_contention"]["method"], "memory-accounting");
        // Resumed: the next beat replaces it.
        carry_reported(&mut data, &json!({"gpu_contention": {"state": "free", "paused_backends": []}}), "gpu_contention");
        assert_eq!(data["gpu_contention"]["state"], "free");
        // An older agent omits it: nothing synthesised.
        let mut old = json!({"id": "host9"});
        carry_reported(&mut old, &json!({"load": 0.1}), "gpu_contention");
        assert!(old.get("gpu_contention").is_none());
    }

    /// The GPU hold routes are operator-only, and both are audited.
    #[test]
    fn gpu_hold_is_operator_only_and_audited() {
        // The code above the tests only: this test's own literals would
        // otherwise satisfy every `contains` below.
        let src = include_str!("cluster.rs").split("fn gpu_hold_is_operator_only_and_audited").next().unwrap();
        for name in ["async fn gpu_hold(", "async fn gpu_release(", "async fn gpu_cards_hold(", "async fn gpu_cards_release("] {
            let h = src.split(name).nth(1).expect(name).split("\nasync fn ").next().unwrap();
            // The extractor runs before the handler body, so the body can never be read first.
            assert!(h.contains("operator: crate::authz::Operator"), "{name}: the operator gate");
        }
        // The payloads (`hold_payload`, `release_payload`) are what the handlers send; a legacy call is audited as such.
        for name in ["fn hold_payload(", "fn release_payload("] {
            let h = src.split(name).nth(1).expect(name).split("\nfn ").next().unwrap();
            assert!(h.contains("\"legacy\": legacy"), "{name}: a legacy call is audited as such");
        }
        // All four handlers build the agent's request from the payload builders and send it through gpu_hold_op.
        for (name, build, op_name) in [
            ("async fn gpu_hold(", "hold_payload(&b", "\"hold\""),
            ("async fn gpu_cards_hold(", "hold_payload(&b", "\"hold\""),
            ("async fn gpu_release(", "release_payload(&b)", "\"release\""),
            ("async fn gpu_cards_release(", "release_payload(&b)", "\"release\""),
        ] {
            let h = src.split(name).nth(1).expect(name).split("\nasync fn ").next().unwrap();
            assert!(h.contains(build), "{name} builds its request with the payload builder");
            assert!(h.contains(&format!("gpu_hold_op(&state, actor, &node_id, {op_name}")), "{name} goes through gpu_hold_op");
        }
        let op = src.split("async fn gpu_hold_op(").nth(1).expect("gpu_hold_op")
            .split("\nasync fn ").next().unwrap();
        assert!(op.contains("GpuTransition::take(node_id)?"), "one transition per node at a time");
        assert!(op.contains("audit::record("), "hold/release must be audited");
        assert!(op.contains("\"force\": payload[\"force\"]"), "the audit row says whether it was a force");
        let drain = op.find("set_node_draining(node_id, true)").expect("drain mark");
        let lanes = op.find("set_lanes_paused(node_id, &drain_lanes)").expect("GPU-lane mark");
        let call = op.find("NodeLink::for_node(").expect("node call");
        assert!(drain < call && lanes < call, "the lanes leave routing before the agent is asked to stop anything");
        assert!(src.contains(".route(\"/api/cluster/nodes/{node_id}/gpu/hold\", post(gpu_hold))"));
        assert!(src.contains(".route(\"/api/cluster/nodes/{node_id}/gpu/release\", post(gpu_release))"));
        assert!(src.contains(".route(\"/api/cluster/nodes/{node_id}/gpu/cards/hold\", post(gpu_cards_hold))"));
        assert!(src.contains(".route(\"/api/cluster/nodes/{node_id}/gpu/cards/release\", post(gpu_cards_release))"));
    }

    /// i460: an unreadable hold answer keeps the drain's marks (the hold is
    /// on, its lanes unknown), and a release always ends both marks.
    #[test]
    fn an_unreadable_hold_keeps_its_marks_and_a_release_ends_them() {
        let lanes = vec!["vllm".to_string()];
        let answer = json!({"gpu_contention": {"paused_backends": ["vllm", "llamacpp"]}});
        assert_eq!(
            hold_marks("hold", true, Some(&answer), true, &[]),
            HoldMarks { draining: Some(false), lanes: Some(vec!["vllm".into(), "llamacpp".into()]) },
            "a read answer replaces the drain marks with the lanes the agent paused"
        );
        assert_eq!(hold_marks("hold", true, None, true, &[]), HoldMarks { draining: None, lanes: None }, "never un-drained on a guess");
        assert_eq!(hold_marks("hold", true, None, true, &lanes), HoldMarks { draining: None, lanes: None });
        for body in [Some(&answer), None] {
            assert_eq!(hold_marks("release", true, body, false, &[]), HoldMarks { draining: Some(false), lanes: Some(vec![]) });
        }
        assert_eq!(hold_marks("hold", false, None, true, &lanes), HoldMarks { draining: Some(false), lanes: Some(vec![]) }, "a refused drain undoes its marks");
        assert_eq!(hold_marks("hold", false, None, true, &[]), HoldMarks { draining: Some(false), lanes: None });
        assert_eq!(hold_marks("hold", false, None, false, &[]), HoldMarks { draining: None, lanes: None });
        assert_eq!(hold_marks("release", false, None, false, &[]), HoldMarks { draining: None, lanes: None }, "a refused release changes nothing");
    }

    /// A hold or release that names no card is the request it always was. The
    /// goldens are what dev's `gpu_hold` and `gpu_release` build for these
    /// bodies (read from their code: the keys, `reason` .. `legacy`, and the
    /// defaults), with no `gpu_devices`; the whole-node handlers never reach
    /// the card planner.
    #[test]
    fn a_node_wide_hold_and_release_send_the_agent_the_same_body_as_before() {
        let (hold, wait) = hold_payload(&json!({"operation_id": "op-1", "owner": "alice"}), "bob").unwrap();
        let golden: Value = serde_json::from_str(
            r#"{"force":false,"legacy":false,"mode":"drain","operation_id":"op-1","owner":"alice","reason":"","timeout_secs":120,"workload":""}"#,
        )
        .unwrap();
        assert_eq!(hold, golden);
        assert_eq!(wait, std::time::Duration::from_secs(180));
        // A body with no operation id is a legacy hold: immediate, a force, owned by the caller.
        let (legacy, wait) = hold_payload(&json!({}), "bob").unwrap();
        let golden: Value = serde_json::from_str(
            r#"{"force":true,"legacy":true,"mode":"immediate","operation_id":"","owner":"bob","reason":"","timeout_secs":120,"workload":""}"#,
        )
        .unwrap();
        assert_eq!(legacy, golden);
        assert_eq!(wait, std::time::Duration::from_secs(90));
        let rel: Value = serde_json::from_str(r#"{"force":true,"generation":0,"legacy":true,"operation_id":"","resume":""}"#).unwrap();
        assert_eq!(release_payload(&json!({})), rel);
        let rel: Value = serde_json::from_str(r#"{"force":false,"generation":4,"legacy":false,"operation_id":"op-1","resume":"now"}"#).unwrap();
        assert_eq!(release_payload(&json!({"operation_id": "op-1", "generation": 4, "resume": "now"})), rel);
        for p in [&hold, &legacy, &rel] {
            assert!(p.get("gpu_devices").is_none() && p.get("gpu").is_none());
        }
        let own = crate::test_src::own_code(include_str!("cluster.rs"));
        for name in ["async fn gpu_hold(", "async fn gpu_release("] {
            let h = crate::test_src::fn_body(&own, name);
            assert!(!h.contains("plan_card_payload") && !h.contains("card_payload") && !h.contains("gpu_devices"), "{name} never plans cards");
            assert!(h.contains("no_cards_on_the_node_route(&b)?"), "{name} refuses a body that names cards");
        }
        for name in ["async fn gpu_cards_hold(", "async fn gpu_cards_release("] {
            assert!(crate::test_src::fn_body(&own, name).contains("plan_card_payload(&state, &node_id, b.get(\"gpu\"), &mut payload, "), "{name} plans the cards");
        }
        assert_eq!(crate::test_src::fn_body(&own, "fn card_payload(").matches("gpu_devices").count(), 1);
        assert_eq!(own.matches("payload[\"gpu_devices\"]").count(), 1, "one place writes the key");
    }

    #[test]
    fn the_whole_node_routes_refuse_a_body_that_names_cards_and_the_card_routes_need_them() {
        assert!(no_cards_on_the_node_route(&json!({"operation_id": "x"})).is_ok());
        assert!(no_cards_on_the_node_route(&json!({"gpu": null})).is_ok());
        match no_cards_on_the_node_route(&json!({"gpu": [1]})).unwrap_err() {
            AppError::BadRequestCode { code, .. } => assert_eq!(code, "gpu_selector_invalid"),
            other => panic!("{other:?}"),
        }
        let node = json!({"gpus": [{"index": 0, "uuid": "GPU-00000000-0000-0000-0000-00000000000a"}], "gpu_contention": {"card_hold_capable": true}});
        for gpu in [None, Some(&Value::Null)] {
            match card_payload(gpu, &node, "node_a", &mut json!({}), false).unwrap_err() {
                AppError::BadRequestCode { code, .. } => assert_eq!(code, "gpu_selector_invalid", "a card route never falls back to the whole node"),
                other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    fn a_card_hold_names_its_cards_and_every_refusal_is_structured() {
        let a = "GPU-00000000-0000-0000-0000-00000000000a";
        let b = "GPU-00000000-0000-0000-0000-00000000000b";
        let node = json!({"gpus": [{"index": 0, "uuid": a}, {"index": 1, "uuid": b}], "gpu_contention": {"card_hold_capable": true}});
        let mut payload = json!({"operation_id": "op-1"});
        card_payload(Some(&json!([1])), &node, "node_a", &mut payload, false).unwrap();
        assert_eq!(payload["gpu_devices"], json!([b]));
        let code = |gpu: Value, n: &Value| match card_payload(Some(&gpu), n, "node_a", &mut json!({}), false).unwrap_err() {
            AppError::BadRequestCode { code, .. } => code.to_string(),
            AppError::ConflictNext { code, next, .. } => {
                assert_eq!(next[0]["command"], "noo upgrade --all");
                code.to_string()
            }
            other => panic!("not a structured refusal: {other:?}"),
        };
        assert_eq!(code(json!([7]), &node), "gpu_not_on_node");
        assert_eq!(code(json!([1, 1]), &node), "gpu_duplicate");
        assert_eq!(code(json!("1"), &node), "gpu_selector_invalid");
        assert_eq!(code(json!([0]), &json!({"gpu_contention": {"card_hold_capable": true}})), "node_reports_no_cards");
        let old = json!({"gpus": [{"index": 0, "uuid": a}], "gpu_contention": {"state": "free"}});
        assert_eq!(code(json!([0]), &old), "gpu_card_hold_unsupported", "an agent that does not advertise it is refused, never widened");
    }

    #[test]
    fn a_card_hold_marks_only_the_lanes_on_its_cards_and_a_release_keeps_what_is_still_held() {
        let a = "GPU-00000000-0000-0000-0000-00000000000a".to_string();
        let b = "GPU-00000000-0000-0000-0000-00000000000b".to_string();
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<String>>();
        // The node yielded by itself: the heartbeat lists x and y, the gateway marked nothing.
        let rec = json!({"gpu_contention": {"state": "yielded", "paused_backends": ["x", "y"],
            "backend_cards": {"vllm": [a], "vllm:b": [b], "llamacpp": [a, b], "x": [a], "y": [b]}}});
        // Draining card B marks the engines on B beside the gateway's own marks, never the heartbeat's.
        assert_eq!(card_drain_lanes(Some(&rec), std::slice::from_ref(&b), &[]), ["llamacpp", "vllm:b", "y"]);
        assert_eq!(card_drain_lanes(Some(&rec), std::slice::from_ref(&b), &s(&["z"])), ["llamacpp", "vllm:b", "y", "z"]);
        assert!(card_drain_lanes(Some(&rec), &["GPU-x".to_string()], &s(&["z"])).is_empty(), "no engine on the card: nothing marked");
        assert!(card_drain_lanes(None, std::slice::from_ref(&b), &[]).is_empty());
        // A refused, failed or timed-out card hold leaves the marks exactly as they were: still empty.
        assert_eq!(card_hold_marks("hold", false, None, std::slice::from_ref(&b), &[]), HoldMarks { draining: None, lanes: Some(vec![]) });
        assert_eq!(card_hold_marks("hold", false, None, std::slice::from_ref(&b), &s(&["z"])), HoldMarks { draining: None, lanes: Some(s(&["z"])) });
        // A hold that is on adds only the keys on the cards just held (from the answer's backend_cards).
        let answer = json!({"gpu_contention": {"state": "yielded", "paused_backends": ["x", "y", "vllm:b", "llamacpp"],
            "backend_cards": {"vllm": [a], "vllm:b": [b], "llamacpp": [a, b], "x": [a], "y": [b]},
            "held_cards": [{"uuid": b, "backends": ["llamacpp", "vllm:b"]}]}});
        assert_eq!(
            card_hold_marks("hold", true, Some(&answer), std::slice::from_ref(&b), &[]),
            HoldMarks { draining: None, lanes: Some(s(&["llamacpp", "vllm:b", "y"])) },
            "the node is never marked draining by a card hold; x (on card A) is not marked, y is (it sits on B)"
        );
        assert_eq!(card_hold_marks("hold", true, Some(&answer), std::slice::from_ref(&b), &s(&["z"])).lanes, Some(s(&["llamacpp", "vllm:b", "y", "z"])));
        assert_eq!(card_hold_marks("hold", true, None, std::slice::from_ref(&b), &s(&["z"])), HoldMarks { draining: None, lanes: None }, "an unreadable answer keeps the drain's marks");
        // Release of card B while card A is still held: only what no held card keeps down leaves.
        let after = json!({"gpu_contention": {"state": "free", "paused_backends": ["vllm", "llamacpp"],
            "backend_cards": {"vllm": [a], "vllm:b": [b], "llamacpp": [a, b]},
            "held_cards": [{"uuid": a, "backends": ["llamacpp", "vllm"]}]}});
        let own = s(&["llamacpp", "vllm", "vllm:b"]);
        assert_eq!(card_hold_marks("release", true, Some(&after), std::slice::from_ref(&b), &own).lanes, Some(s(&["llamacpp", "vllm"])), "vllm:b is free; llamacpp's other card is held");
        // The last card released: its engines leave the marks; a lane the gateway marked for another reason stays.
        let none = json!({"gpu_contention": {"state": "free", "paused_backends": [], "backend_cards": {"vllm": [a], "vllm:b": [b]}}});
        assert_eq!(card_hold_marks("release", true, Some(&none), std::slice::from_ref(&b), &s(&["vllm:b", "z"])).lanes, Some(s(&["z"])));
        // While the node-wide hold is in force a card release removes nothing.
        let wide = json!({"gpu_contention": {"state": "held", "paused_backends": ["vllm", "vllm:b"], "backend_cards": {"vllm": [a], "vllm:b": [b]}}});
        assert_eq!(card_hold_marks("release", true, Some(&wide), std::slice::from_ref(&b), &s(&["vllm", "vllm:b"])).lanes, Some(s(&["vllm", "vllm:b"])));
        assert_eq!(card_hold_marks("release", true, None, std::slice::from_ref(&b), &own), HoldMarks { draining: None, lanes: None });
        assert_eq!(card_hold_marks("release", false, None, std::slice::from_ref(&b), &own), HoldMarks { draining: None, lanes: None });
        // A node-wide release clears everything unless a lent card still holds a lane;
        // while the node-wide hold is still in force every paused lane stays.
        assert_eq!(hold_marks("release", true, Some(&after), false, &[]), HoldMarks { draining: Some(false), lanes: Some(s(&["llamacpp", "vllm"])) });
        let still = json!({"gpu_contention": {"state": "held", "paused_backends": ["vllm", "vllm:b"], "held_cards": []}});
        assert_eq!(lanes_after_release(&still), ["vllm", "vllm:b"]);
        // Source: a card hold's drain never touches the node-wide mark, and starts from the gateway's own marks.
        let src = crate::test_src::own_code(include_str!("cluster.rs"));
        let op = crate::test_src::fn_body(&src, "async fn gpu_hold_op(");
        let card_branch = &op[op.find("if let (true, Some(cards))").expect("the card branch")..op.find("} else if draining {").expect("the node branch")];
        assert!(!card_branch.contains("set_node_draining"), "a card hold never marks the node draining:\n{card_branch}");
        assert!(op.contains("lanes_marked(node_id)") && !op.contains("prior_marks"), "the gateway's own marks are the starting point, not the heartbeat's list");
        assert!(op.contains("Some(cs) => card_hold_marks("), "the card marks are used for a card hold");
    }

    #[test]
    fn marks_end_when_a_heartbeat_shows_the_hold_over_and_never_before() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<String>>();
        let marks = s(&["vllm", "vllm:b"]);
        // A card hold that expired: nothing held, nothing paused, no lease.
        let expired = json!({"gpu_contention": {"generation": 5, "state": "free", "paused_backends": [], "held_cards": []}});
        assert_eq!(marks_after_beat(&marks, &expired, Some(5)), Some(vec![]), "a lease expiry returns the lanes to routing without a release");
        assert_eq!(marks_after_beat(&marks, &expired, Some(4)), Some(vec![]), "a newer generation too");
        assert_eq!(marks_after_beat(&marks, &expired, None), Some(vec![]), "no hold answer was kept for the node");
        // A heartbeat older than the hold's answer (lower generation, state free) changes nothing.
        assert_eq!(marks_after_beat(&marks, &expired, Some(6)), None, "a beat taken before the hold never clears its marks");
        // A beat that carries no generation clears nothing.
        let no_gen = json!({"gpu_contention": {"state": "free", "paused_backends": [], "held_cards": []}});
        assert_eq!(marks_after_beat(&marks, &no_gen, None), None);
        assert_eq!(marks_after_beat(&marks, &no_gen, Some(1)), None);
        // A node-wide timed hold that expired: the same function.
        let node_expired = json!({"gpu_contention": {"generation": 7, "state": "yielded", "paused_backends": ["vllm"]}});
        assert_eq!(marks_after_beat(&marks, &node_expired, Some(7)), Some(s(&["vllm"])), "only what the agent still pauses stays marked");
        // Still held: the card, the lane, or the node-wide lease keeps every mark.
        let card_still = json!({"gpu_contention": {"generation": 9, "state": "free", "paused_backends": ["vllm:b"],
            "held_cards": [{"uuid": "GPU-b", "backends": ["vllm:b", "vllm"]}]}});
        assert_eq!(marks_after_beat(&marks, &card_still, Some(9)), None, "a held card keeps its lanes marked");
        let lease_still = json!({"gpu_contention": {"generation": 9, "state": "held", "paused_backends": [], "lease": {"operation_id": "op-1"}}});
        assert_eq!(marks_after_beat(&marks, &lease_still, Some(9)), None, "the node-wide lease in force touches nothing");
        let draining = json!({"gpu_contention": {"generation": 9, "state": "draining", "paused_backends": []}});
        assert_eq!(marks_after_beat(&marks, &draining, Some(9)), None);
        // An older agent sends no gpu_contention: nothing is touched.
        assert_eq!(marks_after_beat(&marks, &json!({"load": 0.1}), Some(1)), None);
        // Nothing to clear.
        assert_eq!(marks_after_beat(&s(&["vllm"]), &json!({"gpu_contention": {"generation": 3, "state": "free", "paused_backends": ["vllm"]}}), Some(3)), None);
        // Source: the heartbeat route calls it, and it holds back while a hold or release call is in flight.
        let src = crate::test_src::own_code(include_str!("cluster.rs"));
        assert!(crate::test_src::fn_body(&src, "async fn node_heartbeat(").contains("end_marks_of_finished_holds(&node_id, &body)"));
        let end = crate::test_src::fn_body(&src, "pub(crate) fn end_marks_of_finished_holds(");
        assert!(end.contains("GpuTransition::in_flight(node_id)") && !end.contains("GpuTransition::take"), "the beat only looks at the slot:\n{end}");
        assert!(end.contains("replace_lanes_if("), "the marks are replaced only if still what the beat judged");
        let op = crate::test_src::fn_body(&src, "async fn gpu_hold_op(");
        assert!(op.contains("note_hold_generation(node_id, g)"), "the answer's generation is kept with the marks");
    }

    #[test]
    fn a_beat_never_takes_the_transition_slot_and_never_overwrites_a_call_in_flight() {
        use crate::coordinator::classes::{lanes_marked, replace_lanes_if, set_lanes_paused};
        let node = "n-beat-slot";
        let marks = vec!["vllm:b".to_string()];
        let stale_free = json!({"gpu_contention": {"generation": 9, "state": "free", "paused_backends": []}});
        // A hold in flight: the beat leaves the marks alone.
        set_lanes_paused(node, &marks);
        let Ok(slot) = GpuTransition::take(node) else { panic!("the slot is free") };
        assert!(GpuTransition::in_flight(node));
        end_marks_of_finished_holds(node, &stale_free);
        assert_eq!(lanes_marked(node), marks, "never touched during a hold call");
        drop(slot);
        assert!(!GpuTransition::in_flight(node));
        // No call in flight: the beat clears, and took no slot, so a hold that arrives is not refused.
        end_marks_of_finished_holds(node, &stale_free);
        assert!(lanes_marked(node).is_empty());
        let again = GpuTransition::take(node);
        assert!(again.is_ok(), "a hold arriving during a beat is not refused");
        drop(again);
        // The replacement is a compare-and-set on what the beat judged.
        set_lanes_paused(node, &marks);
        assert!(!replace_lanes_if(node, &["other".to_string()], &[]));
        assert_eq!(lanes_marked(node), marks);
        assert!(replace_lanes_if(node, &marks, &[]));
        assert!(lanes_marked(node).is_empty());
    }

    #[test]
    fn a_stale_beat_after_a_node_wide_hold_keeps_the_marks_and_a_current_one_ends_them() {
        use crate::coordinator::classes::{lanes_marked, note_hold_generation, set_lanes_paused};
        let node = "n-stale-beat";
        set_lanes_paused(node, &["vllm".to_string()]);
        note_hold_generation(node, 8); // the hold's answer returned generation 8
        let stale = json!({"gpu_contention": {"generation": 7, "state": "free", "paused_backends": []}});
        end_marks_of_finished_holds(node, &stale);
        assert_eq!(lanes_marked(node), ["vllm"], "a beat taken before the hold changes nothing");
        let current = json!({"gpu_contention": {"generation": 8, "state": "free", "paused_backends": []}});
        end_marks_of_finished_holds(node, &current);
        assert!(lanes_marked(node).is_empty(), "equal generation with the lane resumed ends the mark");
        // The highest generation is the one kept.
        note_hold_generation(node, 3);
        assert_eq!(crate::coordinator::classes::hold_generation(node), Some(8));
    }

    #[test]
    fn a_widened_answer_never_ends_a_node_wide_hold_that_was_there_before_the_call() {
        let rec = json!({"gpu_contention": {"state": "held", "lease": {"operation_id": "op-1", "generation": 2}}});
        assert!(node_lease_has_op(&rec, "op-1"), "the id of a hold in force");
        assert!(!node_lease_has_op(&rec, "op-2"));
        assert!(!node_lease_has_op(&rec, ""));
        assert!(!node_lease_has_op(&json!({"gpu_contention": {"state": "free"}}), "op-1"));
        let src = crate::test_src::own_code(include_str!("cluster.rs"));
        let op = crate::test_src::fn_body(&src, "async fn gpu_hold_op(");
        assert!(op.contains("let undone = !had_node_lease && end_widened_hold("), "ended only when this call created it");
        assert!(op.find("had_node_lease =").unwrap() < op.find("NodeLink::for_node(").unwrap(), "judged from the record before the call");
    }

    #[test]
    fn an_early_error_before_the_agent_is_asked_leaves_a_card_routes_marks_as_they_were() {
        let src = crate::test_src::own_code(include_str!("cluster.rs"));
        let op = crate::test_src::fn_body(&src, "async fn gpu_hold_op(");
        let at = op.find("NodeLink::for_node(state, node_id).await").unwrap();
        let early = &op[at..op.find("let req = link.request").unwrap()];
        assert!(early.contains("if cards.is_some()") && early.contains("set_lanes_paused(node_id, &own_marks)") && early.contains("return Err(e)"), "{early}");
        assert!(!early.contains("set_node_draining"), "a node-wide route keeps its drain marks here, as it always has");
    }

    #[test]
    fn an_agent_that_widens_a_card_hold_to_the_node_is_refused_and_its_lease_ended() {
        let b = "GPU-00000000-0000-0000-0000-00000000000b".to_string();
        let widened = json!({"gpu_contention": {"state": "held", "paused_backends": ["vllm", "vllm:b"], "lease": {"operation_id": "op-1", "generation": 4}}});
        let carded = json!({"gpu_contention": {"state": "free", "paused_backends": ["vllm:b"], "held_cards": [{"uuid": b, "backends": ["vllm:b"]}]}});
        assert!(!crate::lane_devices::answer_holds_cards(&widened, std::slice::from_ref(&b)));
        assert!(crate::lane_devices::answer_holds_cards(&carded, std::slice::from_ref(&b)));
        assert!(!crate::lane_devices::answer_holds_cards(&carded, &[b.clone(), "GPU-c".to_string()]));
        let src = crate::test_src::own_code(include_str!("cluster.rs"));
        let op = crate::test_src::fn_body(&src, "async fn gpu_hold_op(");
        let check = op.find("answer_holds_cards(ans, cs)").expect("the answer is checked");
        let marks = op.find("let marks = match cards.as_deref()").expect("the marks");
        assert!(check < marks && op[check..marks].contains("end_widened_hold(") && op[check..marks].contains("GPU_CARD_HOLD_UNSUPPORTED"));
        let end = crate::test_src::fn_body(&src, "async fn end_widened_hold(");
        assert!(end.contains("\"force\": false") && end.contains("\"generation\"") && end.contains("lease.get(\"operation_id\")"), "compare-and-set on the lease it was given:\n{end}");
        assert!(op.contains("\"card_leases\"") && op.contains("\"cards\""), "the audit record carries the cards and their leases");
    }

    #[test]
    fn placement_put_refuses_a_lent_card_after_the_card_plan_and_without_a_bypass() {
        let own = crate::test_src::own_code(include_str!("cluster.rs"));
        let put = crate::test_src::fn_body(&own, "async fn placement_put(");
        let plan = put.find("crate::lane_devices::plan(&ask, &node, &peers).map_err(lane_refusal)?").expect("the card plan");
        let held = put.find("crate::lane_devices::held_refusal(").expect("the lent-card check");
        let target = put.find("validate_target(&backend, target, &node)").expect("the target check");
        assert!(plan < held && held < target, "judged with the cards, before the target and fit checks");
        let call = &put[held..target];
        assert!(!call.contains("force"), "no bypass: --force passes fit verdicts, never a lent card");
    }

    #[test]
    fn a_hold_purpose_is_user_or_absent_and_never_beside_a_workload() {
        assert_eq!(gpu_hold_purpose("", "").unwrap(), "");
        assert_eq!(gpu_hold_purpose("User", "").unwrap(), "user");
        assert!(gpu_hold_purpose("vr", "").unwrap_err().contains("user or absent"));
        assert!(gpu_hold_purpose("user", "rhaddon/worker").is_err());
        assert_eq!(gpu_hold_purpose("", "rhaddon/worker").unwrap(), "");
        // Absent stays off the wire, so an unchanged hold is byte-identical.
        let h = include_str!("cluster.rs").split("fn hold_payload(").nth(1).unwrap().split("\nfn ").next().unwrap();
        assert!(h.contains("if !purpose.is_empty()"), "purpose is sent only when set");
    }

    #[test]
    fn a_hold_for_is_bounded_whole_seconds_and_user_only() {
        assert_eq!(gpu_hold_for(None, "").unwrap(), None);
        assert_eq!(gpu_hold_for(Some(&json!(null)), "").unwrap(), None);
        assert_eq!(gpu_hold_for(Some(&json!(1800)), "user").unwrap(), Some(1800));
        assert_eq!(gpu_hold_for(Some(&json!(60)), "user").unwrap(), Some(60));
        assert_eq!(gpu_hold_for(Some(&json!(604800)), "user").unwrap(), Some(604800));
        assert!(gpu_hold_for(Some(&json!(59)), "user").unwrap_err().contains("60 to 604800"));
        assert!(gpu_hold_for(Some(&json!(604801)), "user").is_err());
        assert!(gpu_hold_for(Some(&json!(0)), "user").is_err());
        assert!(gpu_hold_for(Some(&json!(-5)), "user").is_err());
        assert!(gpu_hold_for(Some(&json!("30m")), "user").unwrap_err().contains("whole number"));
        assert!(gpu_hold_for(Some(&json!(1800)), "").unwrap_err().contains("purpose user"));
        // Absent stays off the wire, so an unchanged hold is byte-identical.
        let h = include_str!("cluster.rs").split("fn hold_payload(").nth(1).unwrap().split("\nfn ").next().unwrap();
        assert!(h.contains("if let Some(secs) = for_secs"), "for_secs is sent only when set");
        assert!(h.contains("gpu_hold_for(b.get(\"for_secs\"), &purpose)"), "the route validates it");
    }

    #[test]
    fn with_contention_replaces_only_the_contention() {
        let rec = json!({"id": "node-a", "status": "online", "gpu_contention": {"state": "free"}});
        let gc = json!({"state": "held", "lease": {"operation_id": "op-1", "owner": "op"}});
        let merged = with_contention(rec, gc.clone());
        assert_eq!(merged["gpu_contention"], gc);
        assert_eq!(merged["status"], "online");
        assert_eq!(merged["id"], "node-a");
        // A record with no prior contention gains it.
        assert_eq!(with_contention(json!({"id": "x"}), gc.clone())["gpu_contention"], gc);
    }

    /// One hold or release per node at a time; the slot frees when the
    /// guard drops, and other nodes are not affected.
    #[test]
    fn gpu_transition_lock_is_per_node() {
        let a = GpuTransition::take("lock-test-a").expect("free");
        assert!(GpuTransition::take("lock-test-a").is_err(), "a second transition on the node is refused");
        let _b = GpuTransition::take("lock-test-b").expect("another node is free");
        drop(a);
        let _a2 = GpuTransition::take("lock-test-a").expect("freed on drop");
        assert_eq!(GPU_DRAIN_TIMEOUT_DEFAULT_SECS, 120);
        assert_eq!(GPU_DRAIN_TIMEOUT_MAX_SECS, 900);
    }

    /// The bench route is operator-only, audited, one NodeLink call with its
    /// own 900 s timeout, and the bench rides both record writers.
    #[test]
    fn node_bench_is_operator_only_audited_and_generous() {
        assert_eq!(NODE_BENCH_TIMEOUT, std::time::Duration::from_secs(900));
        let src = include_str!("cluster.rs").split("fn node_bench_is_operator_only_audited_and_generous").next().unwrap();
        let h = src.split("async fn node_bench(").nth(1).expect("node_bench").split("\nasync fn ").next().unwrap();
        assert!(h.contains("operator: crate::authz::Operator"), "the operator gate");
        assert!(h.contains(".request(reqwest::Method::POST, \"/bench\")"));
        assert!(h.contains(".timeout(NODE_BENCH_TIMEOUT)"));
        assert!(h.contains("audit::record("), "a bench must be audited");
        assert!(src.contains(".route(\"/api/cluster/nodes/{node_id}/bench\", post(node_bench))"));
        assert_eq!(src.matches("carry_reported(&mut data, &body, \"model_bench\");").count(), 2, "heartbeat and registration");
        assert!(src.contains("\"harness_profile\": harness_profile,"), "desired-config carries the resolved profile");
    }

    /// Every desired-state writer nudges the node after it stores, or the
    /// change lands at the next 5-minute tick (i256): placement put, delete
    /// and the node-config upsert. Source pins, as above.
    #[test]
    fn desired_state_writers_nudge_the_node() {
        let src = include_str!("cluster.rs").split("fn desired_state_writers_nudge_the_node").next().unwrap();
        for f in ["async fn placement_put(", "async fn placement_delete(", "async fn node_config_put("] {
            let h = src.split(f).nth(1).unwrap_or_else(|| panic!("{f}")).split("\nasync fn ").next().unwrap();
            assert!(h.contains("nudge_reconcile(state.clone(), node_id.clone());"), "{f} must nudge");
        }
    }

    /// `stunnel_image` rides the record from both
    /// writers, or `cluster verify <node>` cannot see a node on the
    /// alpine + apk sidecar fallback. Source pins, as above.
    #[test]
    fn heartbeat_and_register_carry_stunnel_image() {
        let src = include_str!("cluster.rs");
        let body_of = |sig: &str| src.split(sig).nth(1).expect("the handler")
            .split("\nasync fn ").next().unwrap().to_string();
        assert!(body_of("async fn node_heartbeat(").contains("carry_reported(&mut data, &body, \"stunnel_image\")"),
            "node_heartbeat does not carry stunnel_image — a node on the alpine sidecar fallback is invisible to `cluster verify`");
        assert!(body_of("async fn node_register_body(").contains("carry_reported(&mut data, &body, \"stunnel_image\")"),
            "node_register_body does not carry stunnel_image — a re-registration wipes the report until the next beat");

        let mut data = json!({"id": "host3"});
        carry_reported(&mut data, &json!({"stunnel_image": "fallback-alpine"}), "stunnel_image");
        assert_eq!(data["stunnel_image"], "fallback-alpine");
        // A beat that omits it (no sidecar started yet) keeps the last value.
        carry_reported(&mut data, &json!({"load": 0.1}), "stunnel_image");
        assert_eq!(data["stunnel_image"], "fallback-alpine");
        carry_reported(&mut data, &json!({"stunnel_image": "published"}), "stunnel_image");
        assert_eq!(data["stunnel_image"], "published");
    }
}

#[cfg(test)]
mod honesty_tests {
    use super::*;

    /// i145: a space's pool is the embed placements on its model; one on a
    /// model no space uses is listed apart, not silently in a pool.
    #[test]
    fn an_embedding_spaces_pool_is_the_placements_on_its_model() {
        use crate::embedding_spaces::Space;
        let spaces = vec![
            Space { space: "knowledge".into(), model: "harrier".into(), dims: Some(1024), migration: None },
            Space { space: "code".into(), model: "nomic-embed-code".into(), dims: None, migration: None },
        ];
        let p = |n: &str, m: &str, d: &str| (n.to_string(), "ollama".to_string(), Some(m.to_string()), d.to_string());
        let placements = vec![
            p("host2", "harrier:latest", "running"),
            p("host6", "harrier", "stopped"),
            p("node-a", "nomic-embed-code", "running"),
            p("host9", "bge-m3", "running"),
        ];
        let v = embedding_space_view(&spaces, &placements, &["HOST2".to_string(), "node-a".to_string()], &[]);
        let k = &v["spaces"][0];
        assert_eq!(k["space"], "knowledge");
        assert_eq!(k["default"], true);
        assert_eq!(k["pool"].as_array().unwrap().len(), 2);
        assert_eq!(k["live"], 1, "host6 is stopped: in the pool, not live");
        assert_eq!(v["spaces"][1]["pool"][0]["node"], "node-a");
        assert_eq!(v["spaces"][1]["live"], 1);
        assert_eq!(v["unmatched"][0]["node"], "host9");
    }

    /// i150: one node serving two spaces has two embed rows; it is in both
    /// pools, once each.
    #[test]
    fn a_node_with_two_embed_rows_is_in_both_spaces_pools() {
        use crate::embedding_spaces::Space;
        let spaces = vec![
            Space { space: "knowledge".into(), model: "harrier".into(), dims: Some(1024), migration: None },
            Space { space: "code".into(), model: "nomic-embed-code".into(), dims: None, migration: None },
        ];
        let p = |m: &str| ("node-a".to_string(), "ollama".to_string(), Some(m.to_string()), "running".to_string());
        let v = embedding_space_view(&spaces, &[p("harrier"), p("nomic-embed-code")], &["node-a".to_string()], &[]);
        for i in 0..2 {
            assert_eq!(v["spaces"][i]["pool"].as_array().unwrap().len(), 1, "{v}");
            assert_eq!(v["spaces"][i]["pool"][0]["node"], "node-a");
            assert_eq!(v["spaces"][i]["live"], 1);
        }
        assert!(v["unmatched"].as_array().unwrap().is_empty());
    }

    /// F1: a space with no embed placement but an answering static endpoint
    /// (the compose embedder on a fresh install) reports it; a static that
    /// did not answer is listed and not counted.
    #[test]
    fn a_spaces_static_endpoints_are_reported_with_their_probe() {
        use crate::embedding_spaces::Space;
        let spaces = vec![
            Space { space: "knowledge".into(), model: "harrier".into(), dims: Some(1024), migration: None },
            Space { space: "code".into(), model: "nomic-embed-code".into(), dims: None, migration: None },
        ];
        let statics = vec![
            vec![("https://stunnel-ollama-embed:11434".to_string(), true), ("http://cpu-embed:11434".to_string(), false)],
            vec![("https://stunnel-ollama-embed:11434".to_string(), false)],
        ];
        let v = embedding_space_view(&spaces, &[], &[], &statics);
        let k = &v["spaces"][0];
        assert_eq!((k["live"].as_u64(), k["static_live"].as_u64()), (Some(0), Some(1)), "{v}");
        assert_eq!(k["static"][1]["live"], false);
        assert_eq!(v["spaces"][1]["static_live"], 0);
    }

    // "The system must not lie" audit. Both helpers below exist so the
    // never-fabricate rules are testable without an AppState (repo
    // convention — no DB-backed route harness exists).

    #[test]
    fn absent_metric_is_null_not_zero() {
        let data = json!({"temperature_c": 61.0, "gpu_utilization_percent": 0.0});
        // Present and non-zero: passed through.
        assert_eq!(metric_or_null(&data, "temperature_c"), json!(61.0));
        // A REAL zero is still a real zero — the point is not to suppress 0,
        // it is to stop inventing it.
        assert_eq!(metric_or_null(&data, "gpu_utilization_percent"), json!(0.0));
        // Absent (e.g. the node-agent renamed the field) → null, where the
        // old code emitted 0.0 and made a hot GPU look idle and ice-cold.
        assert!(metric_or_null(&data, "power_draw_w").is_null());
        // Present but not a number → also null, not 0.0.
        let junk = json!({"power_draw_w": "n/a"});
        assert!(metric_or_null(&junk, "power_draw_w").is_null());
    }

    #[test]
    fn stats_count_every_bucket_including_unknown() {
        let nodes = vec![
            json!({"id": "a", "status": "online"}),
            json!({"id": "b", "status": "busy"}),
            json!({"id": "c", "status": "offline"}),
            json!({"id": "d", "status": "unknown"}),
        ];
        let stats = node_stats(&nodes, None);
        assert_eq!(stats["total_nodes"], json!(4));
        assert_eq!(stats["online"], json!(1));
        assert_eq!(stats["busy"], json!(1));
        assert_eq!(stats["offline"], json!(1));
        // "unknown" is its own bucket: a node in NATS KV but absent from
        // gossip used to inherit its registration-time "online".
        assert_eq!(stats["unknown"], json!(1));
        assert!(stats.get("error").is_none());
    }

    #[test]
    fn failed_offline_merge_nulls_the_totals_rather_than_understating_them() {
        let nodes = vec![json!({"id": "a", "status": "online"})];
        let stats = node_stats(&nodes, Some("db down"));
        // total_nodes and offline are understated by an unknown amount when
        // the cluster_nodes read failed — the old `.unwrap_or_default()`
        // served them anyway, silently deleting every offline node.
        assert!(stats["total_nodes"].is_null());
        assert!(stats["offline"].is_null());
        // Live-derived counts remain real.
        assert_eq!(stats["online"], json!(1));
        assert_eq!(stats["error"], json!("db down"));
    }

    // --- node-reported NATS bus state (2026-08-02 bus-deaf incident) ---

    #[test]
    fn nats_state_absent_is_null_not_a_default() {
        // An older node-agent sends no nats_status. "We do not know" must not
        // render as connected — nor as disconnected.
        let (state, detail) = derive_nats_state(None);
        assert_eq!(state, Value::Null);
        assert!(detail.contains("not reported"), "detail was: {detail}");
        // rc.6: a current agent omits it only before its first heartbeat or
        // when its NATS client could not be created; never blame the build.
        assert!(!detail.contains("build does not send"), "detail was: {detail}");
        assert!(detail.contains("first heartbeat") && detail.contains("running without messaging"), "detail was: {detail}");

        let (state, _) = derive_nats_state(Some(&Value::Null));
        assert_eq!(state, Value::Null);
    }

    #[test]
    fn nats_state_reports_a_bus_deaf_node() {
        let reported = json!({
            "state": "reconnecting",
            "connected": false,
            "job_dispatch_bound": false,
        });
        let (state, detail) = derive_nats_state(Some(&reported));
        assert_eq!(state, json!("reconnecting"));
        assert!(detail.contains("NOT connected"), "detail was: {detail}");
        assert!(detail.contains("strand"), "detail must say what it costs: {detail}");
    }

    #[test]
    fn nats_state_flags_connected_but_unbound() {
        // The 2026-07-03 shape: socket is up, the dispatch durable is not
        // bound, and jobs silently rot. Connected alone is not enough.
        let reported = json!({
            "state": "connected",
            "connected": true,
            "job_dispatch_bound": false,
        });
        let (state, detail) = derive_nats_state(Some(&reported));
        assert_eq!(state, json!("connected"));
        assert!(detail.contains("NOT bound"), "detail was: {detail}");
    }

    #[test]
    fn nats_state_healthy_node_reads_healthy() {
        let reported = json!({
            "state": "connected",
            "connected": true,
            "job_dispatch_bound": true,
        });
        let (state, detail) = derive_nats_state(Some(&reported));
        assert_eq!(state, json!("connected"));
        assert!(detail.contains("durable bound"), "detail was: {detail}");
        assert!(!detail.contains("NOT"), "detail was: {detail}");
    }

    #[test]
    fn nats_state_attributes_the_claim_to_the_node() {
        // Honest-status discipline: this is the node's claim, not the
        // gateway's measurement, and the string must say so.
        for reported in [
            json!({"state": "connected", "connected": true, "job_dispatch_bound": true}),
            json!({"state": "closed", "connected": false, "job_dispatch_bound": false}),
        ] {
            let (_, detail) = derive_nats_state(Some(&reported));
            assert!(
                detail.contains("as reported by the node-agent"),
                "detail must attribute the claim: {detail}"
            );
        }
    }
}

#[cfg(test)]
mod arch_tests {
    use super::*;

    #[test]
    fn arch_string_beats_the_boolean_and_unknown_stays_unknown() {
        // host9-sensors on 2026-08-04: the agent's own capabilities were
        // right all along; only the flattened column had gone stale.
        assert_eq!(arch_is_arm(&json!({"arch": "arm64", "is_arm": true})), Some(true));
        assert_eq!(arch_is_arm(&json!({"arch": "x86_64"})), Some(false));
        assert_eq!(arch_is_arm(&json!({"is_arm": true})), Some(true));
        assert_eq!(arch_is_arm(&json!({"is_arm": false})), Some(false));
        // No signal, or a signal we cannot read, must NOT become "x86".
        assert_eq!(arch_is_arm(&json!({})), None);
        assert_eq!(arch_is_arm(&json!({"arch": "riscv64"})), None);
        // An unreadable arch string still defers to the boolean.
        assert_eq!(arch_is_arm(&json!({"arch": "", "is_arm": true})), Some(true));
    }
}

#[cfg(test)]
mod node_config_upsert_tests {
    use super::NODE_CONFIG_UPSERT;

    #[test]
    fn vendor_kinds_name_vendor_cli_kinds_only() {
        use serde_json::json;
        let v = |x: serde_json::Value| super::validate_vendor_kinds(Some(&x));
        // The shipped table's foreign kinds all run a CLI.
        let foreign: Vec<&str> = crate::harness_kinds::all().iter().filter(|r| r.cli.is_some()).map(|r| r.kind.as_str()).collect();
        assert!(!foreign.is_empty(), "the shipped table has a vendor kind");
        let mut want: Vec<String> = foreign.iter().map(|s| s.to_string()).collect();
        want.sort();
        let mut twice: Vec<&str> = foreign.clone();
        twice.extend(foreign.iter());
        assert_eq!(v(json!(twice)).unwrap(), want, "deduplicated, name order");
        assert!(v(json!([])).unwrap().is_empty());
        assert!(super::validate_vendor_kinds(None).unwrap().is_empty());
        assert!(v(serde_json::Value::Null).unwrap().is_empty(), "null clears");
        assert!(v(json!(["noo"])).unwrap_err().contains("runs a vendor CLI"), "noo runs no CLI");
        assert!(v(json!(["nope"])).is_err());
        assert!(v(json!("copilot")).is_err(), "a list, not a string");
        assert!(v(json!([1])).is_err());
    }

    /// PINNED: every column named in the INSERT gets exactly one value.
    #[test]
    fn upsert_columns_match_values() {
        let sql = NODE_CONFIG_UPSERT;
        let cols = sql[sql.find('(').unwrap() + 1..sql.find(')').unwrap()].split(',').count();
        let v = sql.find("VALUES (").unwrap() + "VALUES (".len();
        let mut depth = 0usize;
        let mut end = v;
        for (i, c) in sql[v..].char_indices() {
            match c {
                '(' => depth += 1,
                ')' if depth == 0 => {
                    end = v + i;
                    break;
                }
                ')' => depth -= 1,
                _ => {}
            }
        }
        let mut vals = 1;
        let mut d = 0usize;
        for c in sql[v..end].chars() {
            match c {
                '(' => d += 1,
                ')' => d -= 1,
                ',' if d == 0 => vals += 1,
                _ => {}
            }
        }
        assert_eq!(cols, vals, "columns {cols} vs values {vals} in:\n{sql}");
    }
}

#[cfg(test)]
mod gpu_label_tests {
    /// A GPU tile's `name` is the GPU's MODEL, never the machine it sits in.
    ///
    /// The node-agent fallback used to emit `"name": hostname`. The display
    /// shows the node beside the label, so an operator saw "host3 host3" and
    /// "host8 host8" — the two spellings being `node_id` and `hostname` —
    /// and read one machine as two. Found on the first live display, 2026-09-14.
    ///
    /// Asserted on the source of the emit, because the value is built inside
    /// an async handler that needs a live node-agent to reach: a behavioural
    /// test here would need the fleet, and the defect is one word.
    #[test]
    fn the_fallback_labels_a_gpu_with_its_model_not_its_host() {
        let src = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/routes/cluster.rs"),
        )
        .expect("own source unreadable");

        // Guard the guard: anchor on something unrelated that must exist, so
        // a moved or emptied file fails loudly instead of passing vacuously.
        assert!(
            src.contains("fn cluster_gpu_metrics"),
            "cluster_gpu_metrics is gone — this guard is stale, not satisfied"
        );

        let at = src
            .find("Ok(Some(json!({")
            .expect("the fallback's GPU emit (node_gpu) is gone — this guard is stale");
        // Bound the block at its own terminator rather than by a character
        // count. The first version read a fixed 900 chars and broke the
        // moment the comment above the emit grew — a guard that depends on
        // how much prose sits near the code is a guard that fails for the
        // wrong reason.
        let close = src[at..]
            .find("})))")
            .expect("the GPU emit is not terminated — this guard is stale");
        let emit = &src[at..at + close];
        let name_line = emit
            .lines()
            .find(|l| l.trim_start().starts_with("\"name\":"))
            .expect("the fallback emits no `name` at all");

        assert!(
            name_line.contains("gpu_model"),
            "the fallback labels a GPU with something other than its model: {name_line}"
        );
        assert!(
            !name_line.contains("hostname"),
            "the fallback labels a GPU with its HOSTNAME again — the tile already shows the \
             node, so this renders the machine twice and reads as two machines: {name_line}"
        );
    }

    /// The fallback's per-node read, against a loopback agent: a GPU is
    /// labelled with its model, a node with none is `None`, and an answer
    /// cut off mid-body is an error naming the node (i460), never "no GPU".
    #[tokio::test]
    async fn a_node_gpu_is_its_model_none_or_a_named_error() {
        use crate::upstream_body::{stub, stub_cut_short};
        let link = |b: &str| crate::node_link::NodeLink::for_test_base(b);
        let base = stub("200 OK", None, b"{\"available\": true, \"gpu_model\": \"RTX 4080\", \"temperature_c\": 61}").await;
        let gpu = super::node_gpu(&link(&base), "host3", "host3.lan", 0).await.unwrap().expect("a GPU");
        assert_eq!(gpu["name"], "RTX 4080");
        assert_eq!(gpu["hostname"], "host3.lan");
        assert_eq!(gpu["temperature"], serde_json::json!(61.0));
        let base = stub("200 OK", None, b"{\"available\": false}").await;
        assert_eq!(super::node_gpu(&link(&base), "host9", "host9", 0).await, Ok(None));
        let base = stub_cut_short().await;
        let e = super::node_gpu(&link(&base), "host9", "host9", 0).await.unwrap_err();
        assert!(e.starts_with("node host9 answered HTTP 200 but its body could not be read"), "{e}");
        let base = stub("404 Not Found", None, b"").await;
        assert_eq!(super::node_gpu(&link(&base), "host9", "host9", 0).await, Err("node host9 answered HTTP 404".into()));
    }
}

/// Apply a node's harness policy to its declared placements.
///
/// Extracted from `desired_config_get` so it can be tested: the whole of
/// this is a decision about what the node is TOLD, and it was previously
/// only reachable by standing up a gateway and a database.
///
/// - `auto`   — synthesise a RUNNING harness when a chat backend runs here
///              and none is declared. This is why most harnesses exist.
/// - `off`    — the node must end up with a STOPPED harness placement,
///              whether or not one was declared.
/// - anything else (`manual`, unset) — leave the declared set alone.
///
/// The `off` branch is the fix for the design. It used to rewrite
/// existing rows only, which did nothing in the common case: a
/// synthesised placement is not a row, so `auto` -> `off` left NOTHING in
/// desired-config, and the agent only converges a harness it can see
/// (`reconcile.go` iterates placements). The service kept running,
/// unmanaged, while `noo cluster desired` showed no harness at all.
/// Found on host3, 2026-09-21, by switching the policy and watching the
/// harness stay up for nine minutes.
///
/// `manual` deliberately still leaves a running harness alone: it means
/// "I will declare placements myself", not "stop what is running". That
/// asymmetry is the point of having two names.
pub(crate) fn apply_harness_policy(policy: &str, mut placements: Vec<Value>) -> Vec<Value> {
    let has_harness = placements.iter().any(|p| p["backend"] == "harness");
    let has_chat = placements.iter().any(|p| {
        p["backend"] != "harness"
            && p["desired_state"] == "running"
            && matches!(p["role"].as_str(), None | Some("") | Some("chat"))
    });
    let synthesised = |state: &str| {
        json!({
            "backend": "harness", "model": "auto", "image": null, "port": null, "tls": false,
            "env": {}, "desired_state": state, "role": "harness", "synthesized": true,
        })
    };
    match policy {
        "auto" if !has_harness && has_chat => placements.push(synthesised("running")),
        "off" if has_harness => {
            for p in placements.iter_mut().filter(|p| p["backend"] == "harness") {
                p["desired_state"] = json!("stopped");
            }
        }
        "off" => placements.push(synthesised("stopped")),
        _ => {}
    }
    placements
}

#[cfg(test)]
mod harness_policy_tests {
    use super::apply_harness_policy;
    use serde_json::{json, Value};

    fn chat() -> Value {
        json!({"backend":"vllm","desired_state":"running","role":"chat"})
    }
    fn harness_state(v: &[Value]) -> Option<String> {
        v.iter()
            .find(|p| p["backend"] == "harness")
            .map(|p| p["desired_state"].as_str().unwrap_or("?").to_string())
    }

    // i545 #38: on the controller's own node `auto` follows the runner its
    // agent reports (coordinator::policy_for_node), in desired-config exactly
    // as in dispatch. `told` is what the self node's agent would be told.
    fn told(policy: &str, is_self: bool, record: Option<Value>) -> Option<String> {
        let now = 1_000_000.0;
        let runner = is_self && crate::coordinator::self_node_runner_reported(record.as_ref(), now);
        let policy = crate::coordinator::policy_for_node(policy.to_string(), is_self, runner);
        harness_state(&apply_harness_policy(&policy, vec![chat()]))
    }
    fn beat(age: f64, harness: Option<&str>) -> Value {
        let mut r = json!({"last_heartbeat": 1_000_000.0 - age});
        if let Some(h) = harness {
            r["host_services"] = json!({"harness": {"state": h}});
        }
        r
    }

    #[test]
    fn the_controllers_own_node_gets_no_harness_from_the_default_without_a_runner() {
        // A fresh one-box: its agent reports the runner absent, or nothing at all.
        assert_eq!(told("auto", true, Some(beat(10.0, Some("absent")))), None);
        assert_eq!(told("auto", true, None), None, "no record reads as absent");
        assert_eq!(told("auto", true, Some(beat(10.0, None))), None, "no harness field reads as absent");
        assert_eq!(told("auto", true, Some(json!({"host_services": {"harness": {"state": "running"}}}))), None,
            "no heartbeat time reads as absent");
        assert_eq!(told("auto", true, Some(beat(600.0, Some("running")))), None, "a stale heartbeat reads as absent");
    }

    #[test]
    fn the_controllers_own_node_gets_one_when_its_agent_reports_a_runner() {
        assert_eq!(told("auto", true, Some(beat(10.0, Some("running")))).as_deref(), Some("running"));
        assert_eq!(told("auto", true, Some(beat(10.0, Some("stopped")))).as_deref(), Some("running"),
            "an installed runner that is stopped is still a runner to start");
    }

    #[test]
    fn other_nodes_and_explicit_policies_are_unchanged() {
        assert_eq!(told("auto", false, None).as_deref(), Some("running"), "a node with a chat backend: as before");
        assert_eq!(told("off", true, Some(beat(10.0, Some("running")))).as_deref(), Some("stopped"), "off is off");
        assert_eq!(told("manual", true, Some(beat(10.0, Some("running")))), None);
        // An explicitly placed harness on the self node is kept either way.
        let placed = vec![chat(), json!({"backend":"harness","desired_state":"running","role":"harness"})];
        let p = crate::coordinator::policy_for_node("auto".into(), true, false);
        assert_eq!(harness_state(&apply_harness_policy(&p, placed)).as_deref(), Some("running"));
    }

    #[test]
    fn desired_config_and_dispatch_apply_the_same_rule() {
        let cluster = include_str!("cluster.rs");
        let get = &cluster[cluster.find("async fn desired_config_get").expect("route")..];
        let get = &get[..get.find("apply_harness_policy(&harness_policy").expect("applies the policy")];
        assert!(get.contains("crate::coordinator::policy_for_node(harness_policy, is_self, runner)"));
        let dispatch = include_str!("../coordinator/dispatch.rs");
        assert!(dispatch.contains("let policy = policy_for_node(policy.unwrap_or_else(harness_default_policy), is_self, runner_reported);"));
    }

    #[test]
    fn auto_synthesises_a_running_harness_beside_a_chat_backend() {
        let out = apply_harness_policy("auto", vec![chat()]);
        assert_eq!(harness_state(&out).as_deref(), Some("running"));
    }

    #[test]
    fn auto_needs_a_chat_backend() {
        let embed = json!({"backend":"ollama","desired_state":"running","role":"embed"});
        let out = apply_harness_policy("auto", vec![embed]);
        assert_eq!(harness_state(&out), None, "an embedder must not get a harness");
    }

    /// `off` has to leave the node something to converge, or
    /// a running harness is never stopped — it is merely forgotten.
    #[test]
    fn off_stops_a_harness_that_was_only_ever_synthesised() {
        // Exactly the host3 case: policy flipped auto -> off, nothing declared.
        let out = apply_harness_policy("off", vec![chat()]);
        assert_eq!(
            harness_state(&out).as_deref(),
            Some("stopped"),
            "`off` produced no harness placement, so the agent has nothing to              converge and the running harness stays up"
        );
    }

    #[test]
    fn off_stops_a_declared_harness_too() {
        let declared = json!({"backend":"harness","desired_state":"running","role":"harness"});
        let out = apply_harness_policy("off", vec![chat(), declared]);
        assert_eq!(harness_state(&out).as_deref(), Some("stopped"));
        assert_eq!(out.iter().filter(|p| p["backend"] == "harness").count(), 1, "no duplicate row");
    }

    /// `manual` is not `off`. It means "I declare placements myself", and
    /// must not silently stop a harness somebody declared.
    #[test]
    fn manual_leaves_a_declared_harness_alone() {
        let declared = json!({"backend":"harness","desired_state":"running","role":"harness"});
        let out = apply_harness_policy("manual", vec![chat(), declared]);
        assert_eq!(harness_state(&out).as_deref(), Some("running"));
    }

    #[test]
    fn manual_synthesises_nothing() {
        let out = apply_harness_policy("manual", vec![chat()]);
        assert_eq!(harness_state(&out), None);
    }
}

#[cfg(test)]
mod node_ip_tests {
    use super::acceptable_node_ip;

    /// The exact value that took ~200 chat completions a minute to 502.
    #[test]
    fn the_debian_hostname_address_is_refused() {
        assert!(!acceptable_node_ip("127.0.1.1"));
    }

    #[test]
    fn nothing_that_names_this_host_or_no_host_is_accepted() {
        for bad in ["127.0.0.1", "0.0.0.0", "::1", "::", "169.254.10.4", "fe80::1", "224.0.0.1",
                    "255.255.255.255", "", "   ", "HOST3", "host3.localdomain", "not-an-ip"] {
            assert!(!acceptable_node_ip(bad), "{bad:?} must be refused");
        }
    }

    /// What a node actually registers: a tailnet or LAN address.
    #[test]
    fn a_routable_address_is_accepted() {
        for good in ["100.64.0.1", "192.0.2.10", "10.0.0.42", " 100.64.7.7 ", "2001:db8::1"] {  // leak-ok: CGNAT range-edge test, not a real node
            assert!(acceptable_node_ip(good), "{good:?} must be accepted");
        }
    }
}

#[cfg(test)]
mod heartbeat_freshness_tests {
    use super::*;

    #[test]
    fn a_gossiping_node_with_a_stale_heartbeat_is_not_online() {
        // host3, 2026-09-21: heartbeat frozen, entry kept alive by the
        // reachability prober, gossip still listing it — and `online`.
        let now = 10_000.0;
        let mut n = json!({"tier": 3, "status": "online", "last_heartbeat": now - 267.0, "ts": now - 5.0});
        demote_if_heartbeat_stale(&mut n, now);
        assert_eq!(n["status"], "unknown");
        assert!(n["status_detail"].as_str().unwrap().contains("267s"));
    }

    #[test]
    fn a_fresh_heartbeat_keeps_gossips_verdict() {
        let now = 10_000.0;
        for st in ["online", "busy"] {
            let mut n = json!({"tier": 3, "status": st, "last_heartbeat": now - 30.0});
            demote_if_heartbeat_stale(&mut n, now);
            assert_eq!(n["status"], st);
        }
    }

    #[test]
    fn registration_before_the_first_heartbeat_is_not_stale() {
        let now = 10_000.0;
        let mut n = json!({"tier": 3, "status": "online", "ts": now - 10.0});
        demote_if_heartbeat_stale(&mut n, now);
        assert_eq!(n["status"], "online");
    }

    #[test]
    fn no_timestamp_at_all_is_left_as_gossip_said() {
        let mut n = json!({"tier": 3, "status": "online"});
        demote_if_heartbeat_stale(&mut n, 10_000.0);
        assert_eq!(n["status"], "online");
    }

    #[test]
    fn edge_tiers_get_their_longer_window() {
        // 200 s of silence is a missed beat for a companion, not an outage.
        let now = 10_000.0;
        let mut n = json!({"tier": 4, "status": "online", "last_heartbeat": now - 200.0});
        demote_if_heartbeat_stale(&mut n, now);
        assert_eq!(n["status"], "online");
    }
}

#[cfg(test)]
mod model_class_tests {
    use super::{validate_model_class, ModelClassBody, ModelClassCandidateBody};

    fn cand(node: &str, backend: &str, model: Option<&str>, degraded: bool) -> ModelClassCandidateBody {
        ModelClassCandidateBody { node: node.into(), backend: backend.into(), model: model.map(str::to_string), degraded }
    }

    /// The live fleet as `served_by` sees it.
    fn served_by(node: &str, backend: &str) -> Option<String> {
        match (node, backend) {
            ("host3", "vllm") => Some("google/gemma-4-12B-it-qat-w4a16-ct".into()),
            ("host6", "ollama") => Some("gemma4:26b".into()),
            ("host8", "ollama") => Some("gemma4:e2b-it-qat".into()),
            _ => None,
        }
    }
    const NONE: &dyn Fn(&str, &str) -> Option<String> = &|_, _| None;

    /// The name an operator types is what is stored (`org/Model-12B-it` stays
    /// as typed; lookups compare normalised, the advertised spelling comes
    /// from the nodes). Only the reserved `chat-default` is folded.
    #[test]
    fn a_class_name_is_stored_as_typed_except_the_reserved_one() {
        let body = ModelClassBody { candidates: vec![cand("host3", "vllm", Some("org/Model-12B-it"), false)], aliases: vec![], pool: true };
        let d = validate_model_class("  org/Model-12B-it ", &body, &[], &[], NONE).expect("valid");
        assert_eq!(d.name, "org/Model-12B-it");
        let d = validate_model_class("org/model-12b-it", &body, &[], &[], NONE).expect("valid");
        assert_eq!(d.name, "org/model-12b-it");
        let d = validate_model_class("Fast", &body, &[], &[], NONE).expect("valid");
        assert_eq!(d.name, "Fast", "a non-model name keeps its spelling");
        // A served model named in another case is accepted when the first
        // candidate serves it.
        let live = vec!["org/Model-12B-it".to_string()];
        assert!(validate_model_class("org/model-12b-it", &body, &live, &[], NONE).is_ok());
    }

    /// The operator's intended declaration round-trips: order kept, NULL model
    /// kept NULL (the placement's), degraded kept, aliases accepted.
    #[test]
    fn a_valid_declaration_is_kept_in_order() {
        let body = ModelClassBody {
            candidates: vec![cand("host3", "vllm", None, false), cand("host6", "ollama", Some("gemma4:12b"), false), cand("host8", "ollama", None, true)],
            aliases: vec!["gemma4:12b-any".into()],
            pool: false,
        };
        let d = validate_model_class("Chat-Default", &body, &["fast".into()], &[], NONE).expect("valid");
        assert_eq!(d.name, "chat-default", "the reserved name is stored lowercase");
        assert_eq!(d.candidates.len(), 3);
        assert_eq!(d.candidates[0].model, None);
        assert_eq!(d.candidates[1].model.as_deref(), Some("gemma4:12b"));
        assert!(d.candidates[2].degraded);
        assert_eq!(d.candidates.iter().map(|c| c.node_id.as_str()).collect::<Vec<_>>(), ["host3", "host6", "host8"]);
    }

    #[test]
    fn the_rules_refuse_what_they_say_they_refuse() {
        let ok = |cands: Vec<ModelClassCandidateBody>, aliases: Vec<&str>| ModelClassBody { candidates: cands, aliases: aliases.into_iter().map(String::from).collect(), pool: false };
        let e = validate_model_class("chat-default", &ok(vec![], vec![]), &[], &[], NONE).unwrap_err();
        assert!(e.contains("at least one candidate"), "{e}");
        let e = validate_model_class("default", &ok(vec![cand("a", "vllm", None, false)], vec![]), &[], &[], NONE).unwrap_err();
        assert!(e.contains("built-in alias"), "{e}");
        let e = validate_model_class("c", &ok(vec![cand("a", "harness", None, false)], vec![]), &[], &[], NONE).unwrap_err();
        assert!(e.contains("backend must be vllm, vllm-secondary, ollama or llamacpp, optionally with a :<lane>"), "{e}");
        let e = validate_model_class("c", &ok(vec![cand("a", "ollama", None, true)], vec![]), &[], &[], NONE).unwrap_err();
        assert!(e.contains("first candidate cannot be degraded"), "{e}");
        let e = validate_model_class("c", &ok(vec![cand("a", "ollama", None, false), cand("a", "ollama", Some("x"), false)], vec![]), &[], &[], NONE).unwrap_err();
        assert!(e.contains("listed twice"), "{e}");
        let e = validate_model_class("c", &ok(vec![cand("a", "ollama", Some("has space"), false)], vec![]), &[], &[], NONE).unwrap_err();
        assert!(e.contains("characters outside"), "{e}");
        let e = validate_model_class("c", &ok(vec![cand("a", "ollama", None, false)], vec!["fast"]), &["fast".into()], &[], NONE).unwrap_err();
        assert!(e.contains("may not shadow"), "{e}");
        let e = validate_model_class("c", &ok(vec![cand("a", "ollama", None, false)], vec!["c"]), &[], &[], NONE).unwrap_err();
        assert!(e.contains("own name"), "{e}");
        let e = validate_model_class("c", &ok(vec![cand("a", "ollama", None, false)], vec!["auto"]), &[], &[], NONE).unwrap_err();
        assert!(e.contains("built-in alias"), "{e}");
        // duplicate aliases dedup with the same rule as the cross-class check.
        let e = validate_model_class("c", &ok(vec![cand("a", "ollama", None, false)], vec!["x:latest", "X"]), &[], &[], NONE).unwrap_err();
        assert!(e.contains("listed twice"), "{e}");
    }

    /// An alias may not shadow a SERVED model (a derived class), with Ollama
    /// tag rules applied: `gemma4:26b` → chat-default would turn an exact 26b
    /// pin into whatever chat-default serves.
    #[test]
    fn an_alias_may_not_shadow_a_served_model() {
        let body = ModelClassBody { candidates: vec![cand("host3", "vllm", None, false)], aliases: vec!["GEMMA4:26B:latest".into()], pool: false };
        let live: Vec<String> = vec!["gemma4:26b".into(), "google/gemma-4-12B-it-qat-w4a16-ct".into()];
        let e = validate_model_class("chat-default", &body, &live, &[], NONE).unwrap_err();
        assert!(e.contains("gemma4:26b") && e.contains("may not shadow"), "{e}");
        // A name no class carries is fine.
        let body = ModelClassBody { candidates: vec![cand("host3", "vllm", None, false)], aliases: vec!["gemma4:12b-any".into()], pool: false };
        assert!(validate_model_class("chat-default", &body, &live, &[], NONE).is_ok());
    }

    /// A class named after a served model must serve it (N2): the class-name
    /// door to the same shadowing the alias check closes.
    #[test]
    fn a_class_named_after_a_served_model_must_serve_it() {
        let live: Vec<String> = vec!["gemma4:26b".into(), "google/gemma-4-12B-it-qat-w4a16-ct".into()];
        // host3's vLLM serves the 12B, not the 26b the name promises.
        let body = ModelClassBody { candidates: vec![cand("host3", "vllm", None, false), cand("host6", "ollama", None, true)], aliases: vec![], pool: false };
        let e = validate_model_class("gemma4:26b", &body, &live, &[], &served_by).unwrap_err();
        assert!(e.contains("must serve it") && e.contains("gemma4:26b") && e.contains("host3/vllm"), "{e}");
        // The 26b-serving node first: fine, and the ordering is the point.
        let body = ModelClassBody { candidates: vec![cand("host6", "ollama", None, false), cand("host3", "vllm", None, true)], aliases: vec![], pool: false };
        assert!(validate_model_class("GEMMA4:26B", &body, &live, &[], &served_by).is_ok(), "case does not matter");
        // An explicit model on the first candidate counts as what it serves.
        let body = ModelClassBody { candidates: vec![cand("ghost", "ollama", Some("gemma4:26b:latest"), false)], aliases: vec![], pool: false };
        assert!(validate_model_class("gemma4:26b", &body, &live, &[], &served_by).is_ok());
        // An unknown first candidate with no model named: refused, not guessed.
        let body = ModelClassBody { candidates: vec![cand("ghost", "ollama", None, false)], aliases: vec![], pool: false };
        let e = validate_model_class("gemma4:26b", &body, &live, &[], &served_by).unwrap_err();
        assert!(e.contains("cannot tell"), "{e}");
        // A class not named after a served model has no such rule.
        assert!(validate_model_class("fast", &body, &live, &[], &served_by).is_ok());
    }

    #[test]
    fn served_model_lookup_and_the_unknown_nodes_note() {
        use super::{served_model_in, unknown_nodes_note};
        use crate::coordinator::classes::{build_table, Declarations, NodeFacts};
        let nodes = vec![NodeFacts {
            node_id: "host3".into(), ip: "10.0.0.1".into(),
            running: vec![("vllm".into(), "HF".into()), ("ollama".into(), "gemma4:26b".into())],
            heartbeat_age_secs: Some(1.0), inbound_ok: true, gpu: true, ..Default::default()
        }];
        let t = build_table(&nodes, &[], &Declarations::default());
        assert_eq!(served_model_in(&t, "host3", "vllm").as_deref(), Some("HF"));
        assert_eq!(served_model_in(&t, "host3", "ollama").as_deref(), Some("gemma4:26b"));
        assert_eq!(served_model_in(&t, "host3", "llamacpp"), None);
        assert_eq!(served_model_in(&t, "ghost", "vllm"), None);
        assert_eq!(unknown_nodes_note(&[]), None);
        let note = unknown_nodes_note(&["ghost".into(), "phone".into()]).unwrap();
        assert!(note.contains("ghost, phone") && note.contains("cluster verify"), "{note}");
    }

    /// A class write changes routing for every consumer: both write handlers
    /// audit, GET does not.
    #[test]
    fn model_class_writes_are_audited() {
        let src = include_str!("cluster.rs");
        let own = crate::test_src::own_code(src);
        let put = crate::test_src::fn_body(&own, "async fn model_class_put(");
        let del = crate::test_src::fn_body(&own, "async fn model_class_delete(");
        let get = crate::test_src::fn_body(&own, "async fn model_classes_get(");
        assert!(put.contains("audit::record(") && put.contains("AuditKind::ModelClassDeclared"), "PUT audits");
        assert!(put.contains("\"unknown_nodes\": unknown_nodes"), "the audit row names the unknown nodes");
        assert!(del.contains("audit::record(") && del.contains("AuditKind::ModelClassRemoved"), "DELETE audits");
        assert!(!get.contains("audit::record("), "GET is a read");
        // The audit happens after the write succeeded, never before.
        assert!(put.find("save_class(").unwrap() < put.find("audit::record(").unwrap());
        assert!(del.find("delete_class(").unwrap() < del.find("audit::record(").unwrap());
    }

    /// An alias is one class's: class B may not silently re-point A's alias.
    #[test]
    fn an_alias_owned_by_another_class_is_refused() {
        let owned = vec![("quick".to_string(), "fast".to_string())];
        let body = ModelClassBody { candidates: vec![cand("host3", "vllm", None, false)], aliases: vec!["Quick".into()], pool: false };
        let e = validate_model_class("chat-default", &body, &["fast".into()], &owned, NONE).unwrap_err();
        assert!(e.contains("belongs to class 'fast'"), "{e}");
        // The owner may restate its own alias.
        assert!(validate_model_class("fast", &body, &["chat-default".into()], &owned, NONE).is_ok());
    }
}

#[cfg(test)]
mod placement_role_tests {
    //! Placements keyed (node, backend, ROLE): the pure rules, then the real
    //! upsert and migration against Postgres (opt-in: `NOO_BROKER_TEST_DSN`).
    use super::*;

    fn stored(backend: &str, role: &str, model: &str, env: Value) -> StoredPlacement {
        StoredPlacement { backend: backend.into(), role: role.into(), model: Some(model.into()), env, desired_state: "running".into(), target: None, keep_warm: false, gpu_devices: Vec::new() }
    }

    #[test]
    fn a_target_follows_the_env_rule_kept_for_the_same_model_cleared_on_a_new_one() {
        let mut gemma = stored("llamacpp", "chat", "gemma.gguf", json!({}));
        gemma.target = Some("cpu".into());
        assert_eq!(effective_target_after_upsert(Some(&gemma), Some("gemma.gguf"), None).as_deref(), Some("cpu"));
        assert_eq!(effective_target_after_upsert(Some(&gemma), None, None).as_deref(), Some("cpu"));
        assert_eq!(effective_target_after_upsert(Some(&gemma), Some("other.gguf"), None), None);
        assert_eq!(effective_target_after_upsert(Some(&gemma), Some("gemma.gguf"), Some("gpu")).as_deref(), Some("gpu"));
        assert_eq!(effective_target_after_upsert(None, Some("x"), None), None);
    }

    /// `--keep-warm` is stored with the placement: off unless declared, kept
    /// for the same model, cleared by `--no-keep-warm` and by a model change.
    #[test]
    fn keep_warm_is_off_by_default_kept_for_the_model_and_cleared() {
        assert!(!effective_keep_warm_after_upsert(None, Some("gemma4:12b"), None), "default off");
        assert!(effective_keep_warm_after_upsert(None, Some("gemma4:12b"), Some(true)));
        let mut warm = stored("ollama", "chat", "gemma4:12b", json!({}));
        warm.keep_warm = true;
        assert!(effective_keep_warm_after_upsert(Some(&warm), Some("gemma4:12b"), None), "a re-place keeps it");
        assert!(effective_keep_warm_after_upsert(Some(&warm), None, None), "a bare stop/start keeps it");
        assert!(!effective_keep_warm_after_upsert(Some(&warm), Some("gemma4:12b"), Some(false)), "--no-keep-warm clears it");
        assert!(!effective_keep_warm_after_upsert(Some(&warm), Some("gemma4:e2b"), None), "warm was declared for the old model");
        // The upsert text follows the same rule and inserts false.
        assert!(PLACEMENT_UPSERT.contains("COALESCE($12, false)"), "an insert without the flag is off");
        assert!(PLACEMENT_UPSERT.contains(
            "keep_warm = CASE WHEN $12::boolean IS NOT NULL THEN $12::boolean \
                     WHEN $3::text IS NOT NULL AND $3::text IS DISTINCT FROM noo_backend_placements.model THEN false \
                     ELSE noo_backend_placements.keep_warm END"
        ));
    }

    /// Only an ollama chat or decision placement can be declared warm;
    /// clearing is always accepted.
    #[test]
    fn keep_warm_is_for_ollama_chat_and_decision_only() {
        assert!(validate_keep_warm("ollama", "chat", Some(true)).is_ok());
        assert!(validate_keep_warm("ollama", "decision", Some(true)).is_ok());
        for (b, r) in [("vllm", "chat"), ("llamacpp", "chat"), ("vllm", "decision"), ("llamacpp", "decision"), ("ollama", "embed"), ("ollama", "rerank"), ("harness", "harness")] {
            let e = validate_keep_warm(b, r, Some(true)).unwrap_err();
            assert!(e.contains("--keep-warm is for an ollama chat or decision placement"), "{b}/{r}: {e}");
            assert!(validate_keep_warm(b, r, Some(false)).is_ok(), "{b}/{r}: --no-keep-warm is never refused");
            assert!(validate_keep_warm(b, r, None).is_ok());
        }
    }

    /// The fit check counts a warm model as resident: placing a second model
    /// on a node with a warm one is judged against both.
    #[test]
    fn the_fit_counts_a_warm_model_as_resident() {
        let node = json!({"vram_gb": 12.0, "ram_gb": 32.0});
        let mut warm = stored("ollama", "chat", "gemma4:12b", json!({"OLLAMA_CONTEXT_LENGTH": "4096"}));
        warm.keep_warm = true;
        let embed = stored("ollama", "embed", "gemma4:e2b", json!({}));
        let specs = fit_specs(std::slice::from_ref(&warm), Some(("ollama", "embed", Some("gemma4:e2b"))), Some(&embed));
        assert!(specs.iter().any(|s| s.model == "gemma4:12b" && s.keep_warm), "the warm placement is in the fit: {specs:?}");
        let with = crate::placement_fit::evaluate(&node, &specs, crate::embedding_client::EMBED_NUM_CTX);
        let alone = crate::placement_fit::evaluate(&node, &fit_specs(&[], None, Some(&embed)), crate::embedding_client::EMBED_NUM_CTX);
        let warm_row = with.rows.iter().find(|r| r.model == "gemma4:12b").expect("warm row");
        assert!(warm_row.total_gb > 1.0, "a warm 12b is charged its resident size: {}", warm_row.total_gb);
        assert!((with.total_gb - alone.total_gb - warm_row.total_gb).abs() < 1e-9, "the warm model adds to the pool");
        assert!(warm_row.notes.iter().any(|n| n.contains("declared warm")), "{:?}", warm_row.notes);
        let j = with.to_json();
        assert!(j["models"].as_array().unwrap().iter().any(|m| m["model"] == "gemma4:12b" && m["keep_warm"] == true), "{j}");
    }

    /// desired-config carries the flag to the agent as `keep_warm`.
    #[test]
    fn desired_config_delivers_keep_warm() {
        let own = crate::test_src::own_code(include_str!("cluster.rs"));
        let body = crate::test_src::fn_body(&own, "async fn desired_config_get(");
        assert!(body.contains("memory_limit_bytes, keep_warm, gpu_devices \\"), "the column is read");
        assert!(body.contains("\"keep_warm\": keep_warm,"), "and sent");
        let put = crate::test_src::fn_body(&own, "async fn placement_put(");
        assert!(put.contains(".bind(body.keep_warm)"), "the PUT stores the flag as given (None keeps)");
        assert!(put.contains("validate_keep_warm(&backend, &role, body.keep_warm)"));
    }

    #[test]
    fn targets_are_checked_against_the_backend_and_the_node() {
        let gpu_node = json!({"vram_gb": 24.0, "ram_gb": 64.0});
        let cpu_node = json!({"vram_gb": 0, "ram_gb": 16.0});
        assert!(validate_target("llamacpp", Some("cpu"), &gpu_node).is_ok());
        assert!(validate_target("ollama", Some("gpu"), &gpu_node).is_ok());
        assert!(validate_target("ollama", None, &cpu_node).is_ok(), "no target is not checked");
        let e = validate_target("vllm", Some("cpu"), &gpu_node).unwrap_err();
        assert!(e.contains("vLLM runs on a GPU only"), "{e}");
        let e = validate_target("ollama", Some("gpu"), &cpu_node).unwrap_err();
        assert!(e.contains("no GPU"), "{e}");
        assert!(validate_target("ollama", Some("gpu"), &json!({})).is_ok(), "a node that reports nothing is not refused");
        assert!(validate_target("ollama", Some("tpu"), &gpu_node).is_err());
        assert!(validate_target("harness", Some("cpu"), &gpu_node).is_err());
    }

    #[test]
    fn a_neighbours_reported_sizes_are_read_as_name_and_bytes() {
        let n = json!({"model_stats": [
            {"name": "gemma4:26b", "size_bytes": 17_000_000_000u64},
            {"name": "nosize"},
            {"name": "zero", "size_bytes": 0}]});
        assert_eq!(sizes_of(&n), vec![json!({"name": "gemma4:26b", "size_bytes": 17_000_000_000u64})]);
        assert!(sizes_of(&json!({})).is_empty());
    }

    /// i1182a: the TEI engine was removed in 0.6.30; a new `embedding` placement or a
    /// non-GGUF / TEI-image reranker is refused naming the replacement, a
    /// GGUF reranker is not.
    #[test]
    fn the_unsupported_tei_engine_is_refused_with_the_replacement() {
        let why = removed_engine_refusal("n1", "embedding", Some("BAAI/bge-small-en-v1.5"), None).expect("refused");
        assert!(why.contains("the TEI embedding engine was removed in 0.6.30: new placements are refused"), "{why}");
        assert!(why.contains("`noo cluster place n1 ollama <model> --role embed`"), "{why}");
        assert!(removed_engine_refusal("n1", "embedding", None, None).is_some(), "a bare embedding place too");
        let hf = removed_engine_refusal("n1", "reranker", Some("BAAI/bge-reranker-v2-m3"), None).expect("an HF id is refused");
        assert!(hf.contains("the TEI reranker was removed in 0.6.30") && hf.contains("`noo cluster place n1 reranker <file>.gguf`"), "{hf}");
        assert!(hf.contains("bge-reranker-v2-m3-Q8_0.gguf") && hf.contains("noo cluster sync-model-files n1 -m <file>"), "{hf}");
        let img = removed_engine_refusal("n1", "reranker", Some("x.gguf"), Some("ghcr.io/huggingface/text-embeddings-inference:cpu-1.9.4")).expect("a TEI image is refused");
        assert!(img.contains("the TEI reranker was removed in 0.6.30"), "{img}");
        assert!(removed_engine_refusal("n1", "reranker", Some("bge-reranker-v2-m3-Q8_0.gguf"), None).is_none(), "a GGUF reranker is accepted");
        assert!(removed_engine_refusal("n1", "reranker", Some("Model.GGUF"), Some("ghcr.io/noomesh/llamacpp:v1")).is_none());
        assert!(removed_engine_refusal("n1", "reranker", None, None).is_none(), "an edit that names no model is not judged");
        assert!(removed_engine_refusal("n1", "ollama", Some("harrier"), None).is_none());
        assert!(removed_engine_refusal("n1", "llamacpp", Some("a/b"), None).is_none());
    }

    /// i1182a: the handler asks before it reads or writes anything, and only
    /// for a running placement.
    #[test]
    fn placement_put_refuses_a_removed_engine_before_any_read_or_write() {
        let own = crate::test_src::own_code(include_str!("cluster.rs"));
        let put = crate::test_src::fn_body(&own, "async fn placement_put(");
        let at = put.find("removed_engine_refusal(").expect("the handler asks");
        assert!(put[..at].contains("desired == \"running\""), "only a running placement is refused");
        assert!(at < put.find("stored_placements(").unwrap(), "before the first read");
        // The write, found by its statement name (no `sqlx` + `::query` text here: the
        // repo-layer ratchet counts that text, and a test line must not raise the count).
        assert!(at < put.find("(PLACEMENT_UPSERT)").unwrap(), "before the write");
    }

    /// An engine the gateway does not know is refused, with the known ones
    /// named, before the handler reads or writes anything; the code is the
    /// registry's. (The refusal's text and the engines it accepts are tested
    /// on the registry itself, in `engine.rs`.)
    #[test]
    fn placement_put_refuses_an_unknown_engine_before_any_read_or_write() {
        let own = crate::test_src::own_code(include_str!("cluster.rs"));
        let put = crate::test_src::fn_body(&own, "async fn placement_put(");
        let key = put.find("crate::lane_devices::check_key(&backend)").expect("the key check");
        let at = put.find("crate::engine::check_placeable(&backend)").expect("the engine check");
        assert!(put[at..at + 250].contains("code: crate::engine::ENGINE_UNKNOWN"), "the refusal carries the registry's code");
        assert!(key < at, "a malformed key keeps its own refusal");
        assert!(at < put.find("stored_placements(").unwrap(), "before the first read");
        assert!(at < put.find("(PLACEMENT_UPSERT)").unwrap(), "before the write");
        assert!(!put[..at].contains("desired == \"running\""), "a stop of an unknown engine is refused too (placement_delete winds a stored one down)");
    }

    #[test]
    fn no_role_means_the_default_role_never_what_the_row_had() {
        assert_eq!(resolve_role("ollama", None).unwrap(), "chat");
        assert_eq!(resolve_role("ollama", Some("")).unwrap(), "chat");
        assert_eq!(resolve_role("ollama", Some("embed")).unwrap(), "embed");
        assert_eq!(resolve_role("harness", None).unwrap(), "harness");
        assert!(resolve_role("harness", Some("chat")).is_err());
        assert!(resolve_role("ollama", Some("harness")).is_err());
        assert!(resolve_role("ollama", Some("bogus")).is_err());
    }

    /// The documented reranker place names no role: it is rerank, never the
    /// chat default (0.6.30-rc.5 rehearsal).
    #[test]
    fn a_bare_reranker_place_is_the_rerank_role() {
        assert_eq!(resolve_role("reranker", None).unwrap(), "rerank");
        assert_eq!(resolve_role("reranker", Some(" ")).unwrap(), "rerank");
        assert_eq!(resolve_role("reranker", Some("rerank")).unwrap(), "rerank");
    }

    /// A reranker serves rerank only: chat or embed is refused, with the
    /// message the CLI gives too.
    #[test]
    fn a_reranker_with_another_role_is_refused() {
        for r in ["chat", "embed", "harness"] {
            let e = resolve_role("reranker", Some(r)).expect_err(r);
            assert_eq!(e, reranker_role_refusal(r));
            assert!(e.contains("a reranker serves the rerank role only"), "{e}");
        }
    }

    /// A decision placement is on an engine that can hold an answer to a list
    /// of choices; any other is refused, naming the engines that can.
    #[test]
    fn a_decision_placement_needs_an_engine_with_constrained_choice() {
        for b in ["vllm", "vllm:b", "vllm-secondary", "ollama", "llamacpp"] {
            assert_eq!(resolve_role(b, Some("decision")).unwrap(), "decision", "{b}");
            assert_eq!(resolve_role(b, None).unwrap(), "chat", "{b}: only when it is named");
        }
        for b in ["airllm", "embedding"] {
            let e = resolve_role(b, Some("decision")).expect_err(b);
            assert!(e.contains(&format!("'{b}' cannot")) && e.contains("constrained_choice"), "{e}");
            assert!(e.ends_with("place it on vllm, vllm-secondary, ollama or llamacpp"), "{e}");
            assert!(resolve_role(b, None).is_ok(), "{b}: the rule is the decision role's");
        }
        assert_eq!(resolve_role("reranker", Some("decision")).unwrap_err(), reranker_role_refusal("decision"));
    }

    /// The reranker normalisation runs in the upsert's transaction, before it,
    /// for the reranker only.
    #[test]
    fn placement_put_corrects_an_rc_reranker_row_before_the_upsert() {
        let own = crate::test_src::own_code(include_str!("cluster.rs"));
        let put = crate::test_src::fn_body(&own, "async fn placement_put(");
        let begin = put.find("let mut tx = state.db.begin()").expect("the transaction");
        let fix = put.find("crate::repo::cluster::normalise_reranker_rows(&mut tx, &node_id)").expect("the normalisation");
        assert!(begin < fix && fix < put.find("(PLACEMENT_UPSERT)").expect("the write"), "in the transaction, before the write");
        assert!(put[begin..fix].contains("if backend == \"reranker\" {"), "only for the reranker");
    }

    /// The reverse stays open (as before rc.6): any other model backend may be
    /// placed for rerank, and its bare place is still chat.
    #[test]
    fn a_non_reranker_backend_may_still_serve_rerank() {
        for b in ["llamacpp", "ollama", "vllm"] {
            assert_eq!(resolve_role(b, Some("rerank")).unwrap(), "rerank", "{b}");
            assert_eq!(resolve_role(b, None).unwrap(), "chat", "{b}");
        }
    }

    #[test]
    fn a_model_change_does_not_carry_env_over_but_the_same_model_keeps_it() {
        let harrier = stored("ollama", "embed", "harrier", json!({"OLLAMA_NUM_PARALLEL": "4"}));
        // gemma over harrier, same role, no --env: clean.
        let (m, env) = effective_after_upsert(Some(&harrier), Some("gemma4:26b-a4b-it-qat"), None);
        assert_eq!(m.as_deref(), Some("gemma4:26b-a4b-it-qat"));
        assert_eq!(env, json!({}));
        // --env given: exactly what was given.
        let (_, env) = effective_after_upsert(Some(&harrier), Some("other"), Some(&json!({"A": "1"})));
        assert_eq!(env, json!({"A": "1"}));
        // Same model re-placed with no env: kept.
        let (_, env) = effective_after_upsert(Some(&harrier), Some("harrier"), None);
        assert_eq!(env, json!({"OLLAMA_NUM_PARALLEL": "4"}));
        // No model given (a state change): kept.
        let (m, env) = effective_after_upsert(Some(&harrier), None, None);
        assert_eq!((m.as_deref(), env), (Some("harrier"), json!({"OLLAMA_NUM_PARALLEL": "4"})));
    }

    #[test]
    fn the_fit_set_replaces_only_the_same_backend_and_role() {
        let existing = vec![
            stored("ollama", "chat", "gemma4:26b-a4b-it-qat", json!({})),
            stored("ollama", "embed", "harrier", json!({})),
            stored("harness", "harness", "auto", json!({})),
        ];
        let new = stored("ollama", "embed", "bge-m3", json!({}));
        let specs = fit_specs(&existing, Some(("ollama", "embed", Some("harrier"))), Some(&new));
        let names: Vec<_> = specs.iter().map(|s| format!("{}/{}", s.role, s.model)).collect();
        assert_eq!(names, vec!["chat/gemma4:26b-a4b-it-qat", "embed/bge-m3"], "harness holds no model memory");
    }

    #[test]
    fn a_reranker_place_counts_no_old_reranker_row_beside_the_new_one() {
        // A release candidate stored the reranker under role chat; placing it
        // again folds that row into the rerank row (normalise_reranker_rows),
        // so the fit set holds the new reranker once, not old + new.
        let existing = vec![
            stored("ollama", "chat", "gemma4:26b-a4b-it-qat", json!({})),
            stored("reranker", "chat", "bge-reranker-v2-m3-Q8_0.gguf", json!({})),
        ];
        let new = stored("reranker", "rerank", "bge-reranker-v2-m3-Q8_0.gguf", json!({}));
        let specs = fit_specs(&existing, Some(("reranker", "rerank", Some("bge-reranker-v2-m3-Q8_0.gguf"))), Some(&new));
        let names: Vec<_> = specs.iter().map(|s| format!("{}/{}/{}", s.backend, s.role, s.model)).collect();
        assert_eq!(names, vec!["ollama/chat/gemma4:26b-a4b-it-qat", "reranker/rerank/bge-reranker-v2-m3-Q8_0.gguf"]);
        // Placing another backend still counts the reranker.
        let other = stored("ollama", "embed", "harrier", json!({}));
        let specs = fit_specs(&existing, Some(("ollama", "embed", Some("harrier"))), Some(&other));
        assert!(specs.iter().any(|s| s.backend == "reranker"), "a non-reranker place keeps the reranker in the fit set");
    }

    #[test]
    fn the_fit_set_keeps_other_embed_models_when_one_is_added_or_replaced() {
        let existing = vec![
            stored("ollama", "embed", "harrier", json!({})),
            stored("ollama", "embed", "nomic-embed-code", json!({})),
        ];
        // Re-placing nomic replaces only nomic.
        let new = stored("ollama", "embed", "nomic-embed-code", json!({}));
        let specs = fit_specs(&existing, Some(("ollama", "embed", Some("nomic-embed-code"))), Some(&new));
        assert_eq!(specs.iter().map(|s| s.model.as_str()).collect::<Vec<_>>(), vec!["harrier", "nomic-embed-code"]);
        // Placing a third replaces neither.
        let third = stored("ollama", "embed", "bge-m3", json!({}));
        let specs = fit_specs(&existing, Some(("ollama", "embed", Some("bge-m3"))), Some(&third));
        assert_eq!(specs.len(), 3);
        // A chat slot ignores the model: chat is one row per backend.
        let chat = vec![stored("ollama", "chat", "a", json!({}))];
        let newer = stored("ollama", "chat", "b", json!({}));
        let specs = fit_specs(&chat, Some(("ollama", "chat", Some("b"))), Some(&newer));
        assert_eq!(specs.iter().map(|s| s.model.as_str()).collect::<Vec<_>>(), vec!["b"]);
    }

    #[test]
    fn placement_slot_is_keyed_by_model_for_embed_only() {
        let h = stored("ollama", "embed", "harrier", json!({}));
        assert!(same_placement_slot(&h, "ollama", "embed", Some("harrier")));
        assert!(!same_placement_slot(&h, "ollama", "embed", Some("bge-m3")));
        assert!(same_placement_slot(&h, "ollama", "embed", None), "no model names any embed row");
        let c = stored("ollama", "chat", "a", json!({}));
        assert!(same_placement_slot(&c, "ollama", "chat", Some("other")), "chat is one row per backend");
        assert!(!same_placement_slot(&c, "vllm", "chat", None));
    }

    #[test]
    fn the_upsert_text_is_keyed_by_role_and_resets_env_on_a_model_change() {
        assert!(
            PLACEMENT_UPSERT.contains("ON CONFLICT (node_id, backend, role, (CASE WHEN role = 'embed' THEN model ELSE '' END)) DO UPDATE"),
            "the conflict target must be migration 098's index expression: embed rows are keyed by model"
        );
        assert!(!PLACEMENT_UPSERT.contains("role  = COALESCE"), "role is the key, never inherited");
        // 12 binds, $1..$12 ($10 = the hardware target, $11 = the memory limit,
        // $12 = keep_warm).
        assert!(PLACEMENT_UPSERT.contains("$12") && !PLACEMENT_UPSERT.contains("$13"));
    }

    async fn scratch(name: &str) -> Option<(sqlx::PgPool, sqlx::PgPool)> {
        let dsn = std::env::var("NOO_BROKER_TEST_DSN").ok().filter(|s| !s.is_empty())?;
        let admin = sqlx::postgres::PgPoolOptions::new().max_connections(1).connect(&dsn).await.expect("connect");
        let _ = sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP DATABASE IF EXISTS {name} (FORCE)"))).execute(&admin).await;
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}"))).execute(&admin).await.expect("create scratch db");
        let db = pool(&dsn, name).await;
        Some((admin, db))
    }

    /// A pool on the scratch database. A fresh install lands its tables in
    /// schema `mesh`; the runtime role finds them through this search_path
    /// (public when no mesh schema exists). The migrator resets search_path on
    /// the connection it used, so reconnect after `apply`.
    async fn pool(dsn: &str, name: &str) -> sqlx::PgPool {
        use std::str::FromStr as _;
        let (head, _) = dsn.rsplit_once('/').expect("dsn path");
        let opts = sqlx::postgres::PgConnectOptions::from_str(&format!("{head}/{name}")).expect("dsn").options([("search_path", "mesh,public")]);
        sqlx::postgres::PgPoolOptions::new().max_connections(2).connect_with(opts).await.expect("connect scratch")
    }

    async fn drop_db(admin: &sqlx::PgPool, db: sqlx::PgPool, name: &str) {
        db.close().await;
        let _ = sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP DATABASE IF EXISTS {name} (FORCE)"))).execute(admin).await;
    }

    async fn upsert(db: &sqlx::PgPool, backend: &str, model: Option<&str>, env: Option<Value>, role: &str) {
        sqlx::query(PLACEMENT_UPSERT)
            .bind("host6").bind(backend).bind(model.map(str::to_string)).bind(None::<String>).bind(None::<i32>)
            .bind(None::<bool>).bind(env).bind("running").bind(role).bind(None::<String>).bind(None::<i64>)
            .bind(None::<bool>)
            .execute(db).await.expect("upsert");
    }

    async fn rows(db: &sqlx::PgPool) -> Vec<(String, String, Option<String>, Value)> {
        sqlx::query_as("SELECT backend, role, model, env FROM noo_backend_placements WHERE node_id = 'host6' ORDER BY role, model")
            .fetch_all(db).await.unwrap()
    }

    /// The live incident, on the real upsert and the real migrated schema.
    /// A scratch database with the real migrated schema (None without a DSN).
    async fn migrated(name: &str) -> Option<(sqlx::PgPool, sqlx::PgPool)> {
        let (admin, db) = scratch(name).await?;
        std::env::set_var("NOO_APP_DB_PASSWORD", "ephemeral-not-a-secret");
        for ext in ["vector", "pg_trgm"] {
            sqlx::query(sqlx::AssertSqlSafe(format!("CREATE EXTENSION IF NOT EXISTS {ext}"))).execute(&db).await.expect("extension");
        }
        crate::mesh_migrate::apply(&db).await.expect("apply");
        db.close().await;
        Some((admin, pool(&std::env::var("NOO_BROKER_TEST_DSN").unwrap(), name).await))
    }

    /// The rc.6 roll on the real schema: a reranker a 0.6.30 release
    /// candidate stored under role chat is corrected in place by the next
    /// place of it (no role): one row, role rerank, its env kept. A chat row
    /// beside a rerank one is removed. Same transaction statements as
    /// `placement_put` (the repo function, then `PLACEMENT_UPSERT`).
    #[tokio::test]
    async fn a_reranker_place_corrects_an_rc_chat_row_in_place() {
        let Some((admin, db)) = migrated("mrp_reranker_roll_test").await else { return };
        let gguf = "bge-reranker-v2-m3-Q8_0.gguf";
        let env = json!({"N_PARALLEL": "1"});
        upsert(&db, "reranker", Some(gguf), Some(env.clone()), "chat").await;
        let mut conn = db.acquire().await.unwrap();
        crate::repo::cluster::normalise_reranker_rows(&mut conn, "host6").await.unwrap();
        drop(conn);
        upsert(&db, "reranker", Some(gguf), None, &resolve_role("reranker", None).unwrap()).await;
        let r = rows(&db).await;
        assert_eq!(r.len(), 1, "one reranker row: {r:?}");
        assert_eq!((r[0].0.as_str(), r[0].1.as_str(), r[0].3.clone()), ("reranker", "rerank", env), "role rerank, env kept");

        // chat + rerank rows (an rc row, then a second place beside it): one row.
        upsert(&db, "reranker", Some(gguf), None, "chat").await;
        assert_eq!(rows(&db).await.len(), 2);
        let mut conn = db.acquire().await.unwrap();
        crate::repo::cluster::normalise_reranker_rows(&mut conn, "host6").await.unwrap();
        drop(conn);
        upsert(&db, "reranker", Some(gguf), None, "rerank").await;
        let r = rows(&db).await;
        assert_eq!(r.iter().map(|x| (x.0.as_str(), x.1.as_str())).collect::<Vec<_>>(), vec![("reranker", "rerank")]);

        // Another backend's chat row on the node is never touched.
        upsert(&db, "llamacpp", Some("chat.gguf"), None, "chat").await;
        let mut conn = db.acquire().await.unwrap();
        crate::repo::cluster::normalise_reranker_rows(&mut conn, "host6").await.unwrap();
        drop(conn);
        assert_eq!(rows(&db).await.len(), 2);
        drop_db(&admin, db, "mrp_reranker_roll_test").await;
    }

    #[tokio::test]
    async fn two_roles_on_one_backend_coexist_and_nothing_carries_over() {
        let Some((admin, db)) = migrated("mrp_roles_test").await else { return };

        // chat first, then the embedder beside it: the second place must not replace the first.
        upsert(&db, "ollama", Some("gemma4:26b-a4b-it-qat"), None, "chat").await;
        upsert(&db, "ollama", Some("harrier"), Some(json!({"OLLAMA_NUM_PARALLEL": "4"})), "embed").await;
        let r = rows(&db).await;
        assert_eq!(r.len(), 2, "{r:?}");
        assert_eq!((r[0].1.as_str(), r[0].2.as_deref()), ("chat", Some("gemma4:26b-a4b-it-qat")));
        assert_eq!((r[1].1.as_str(), r[1].2.as_deref()), ("embed", Some("harrier")));
        assert_eq!(r[0].3, json!({}), "the chat role does not inherit the embedder's env");

        // The incident sequence: re-place gemma with no role and no env. It is the CHAT
        // role, and the embed row is untouched.
        upsert(&db, "ollama", Some("gemma4:26b-a4b-it-qat"), None, "chat").await;
        let r = rows(&db).await;
        assert_eq!(r.len(), 2);
        assert_eq!((r[1].1.as_str(), r[1].3.clone()), ("embed", json!({"OLLAMA_NUM_PARALLEL": "4"})));
        assert_eq!(r[0].3, json!({}));

        // i150: a NEW embed model is a second row (a second space on this node), and the first
        // is untouched. Same model, no env: env is kept.
        upsert(&db, "ollama", Some("bge-m3"), None, "embed").await;
        let r = rows(&db).await;
        assert_eq!(r.len(), 3, "{r:?}");
        assert_eq!((r[1].2.as_deref(), r[1].3.clone()), (Some("bge-m3"), json!({})));
        assert_eq!((r[2].2.as_deref(), r[2].3.clone()), (Some("harrier"), json!({"OLLAMA_NUM_PARALLEL": "4"})));
        upsert(&db, "ollama", Some("bge-m3"), Some(json!({"OLLAMA_NUM_PARALLEL": "2"})), "embed").await;
        upsert(&db, "ollama", Some("bge-m3"), None, "embed").await;
        assert_eq!(rows(&db).await[1].3, json!({"OLLAMA_NUM_PARALLEL": "2"}), "same model keeps env");
        // chat (one row per backend+role) still REPLACES: a new chat model resets env.
        upsert(&db, "ollama", Some("gemma4:12b"), None, "chat").await;
        let r = rows(&db).await;
        assert_eq!(r.len(), 3, "a new chat model replaces, never adds");
        assert_eq!((r[0].1.as_str(), r[0].2.as_deref(), r[0].3.clone()), ("chat", Some("gemma4:12b"), json!({})));

        // The non-chat set: this ollama has a chat row, so it stays a chat target.
        let nc = crate::repo::cluster::placements_non_chat(&db).await.unwrap();
        assert!(nc.is_empty(), "a backend with a running chat row is not non-chat: {nc:?}");
        sqlx::query("DELETE FROM noo_backend_placements WHERE role = 'chat'").execute(&db).await.unwrap();
        let nc = crate::repo::cluster::placements_non_chat(&db).await.unwrap();
        assert_eq!(nc, vec![("host6".to_string(), "ollama".to_string())], "embed-only ollama is excluded from chat");
        drop_db(&admin, db, "mrp_roles_test").await;
    }

    /// Migration 087 on a database that already has rows in the OLD shape:
    /// nothing lost, the old unique pair replaced by the triple.
    #[tokio::test]
    async fn migration_087_backfills_and_rekeys_existing_rows() {
        let Some((admin, db)) = scratch("mrp_migrate_test").await else { return };
        sqlx::raw_sql(
            "CREATE TABLE noo_backend_placements (
                 id serial PRIMARY KEY, node_id text NOT NULL, backend text NOT NULL, model text, image text,
                 port integer, tls boolean NOT NULL DEFAULT false, env jsonb NOT NULL DEFAULT '{}'::jsonb,
                 desired_state text NOT NULL DEFAULT 'running', role text,
                 updated_at timestamptz NOT NULL DEFAULT now(),
                 CONSTRAINT uq_placement_node_backend UNIQUE (node_id, backend));
             INSERT INTO noo_backend_placements (node_id, backend, model, role) VALUES
                 ('host6', 'ollama', 'gemma4:26b-a4b-it-qat', NULL),
                 ('host2', 'ollama', 'harrier', 'embed'),
                 ('host8', 'vllm', 'qwen', '');",
        )
        .execute(&db).await.expect("old-shape fixture");

        // The OLD shape cannot take a second role: the new upsert has no key to conflict on.
        let old = sqlx::query(PLACEMENT_UPSERT)
            .bind("host6").bind("ollama").bind(Some("harrier".to_string())).bind(None::<String>).bind(None::<i32>)
            .bind(None::<bool>).bind(None::<Value>).bind("running").bind("embed").bind(None::<String>).bind(None::<i64>)
            .bind(None::<bool>)
            .execute(&db).await;
        assert!(old.is_err(), "before 087 there is no (node, backend, role) key");

        let mig = crate::mesh_migrate::MIGRATIONS.iter().find(|m| m.revision == "087_placement_role_key").expect("087");
        sqlx::raw_sql(mig.sql).execute(&db).await.expect("087");
        // 088 adds the target column the upsert writes.
        let m088 = crate::mesh_migrate::MIGRATIONS.iter().find(|m| m.revision == "088_placement_target_usage").expect("088");
        sqlx::raw_sql(m088.sql).execute(&db).await.expect("088");

        let r: Vec<(String, String, Option<String>)> =
            sqlx::query_as("SELECT node_id, role, model FROM noo_backend_placements ORDER BY node_id").fetch_all(&db).await.unwrap();
        assert_eq!(r, vec![
            ("host2".into(), "embed".into(), Some("harrier".into())),
            ("host6".into(), "chat".into(), Some("gemma4:26b-a4b-it-qat".into())),
            ("host8".into(), "chat".into(), Some("qwen".into())),
        ], "NULL and blank roles become chat; no row lost");

        // Re-running is harmless.
        sqlx::raw_sql(mig.sql).execute(&db).await.expect("087 is idempotent");

        // 098 widens the key with the model for embed rows (the upsert's ON CONFLICT names it).
        let m098 = crate::mesh_migrate::MIGRATIONS.iter().find(|m| m.revision == crate::mesh_migrate::EMBED_PLACEMENT_MODEL_REVISION).expect("embed placement model revision");
        sqlx::raw_sql(m098.sql).execute(&db).await.expect("098");
        sqlx::raw_sql(m098.sql).execute(&db).await.expect("098 is idempotent");
        // The keep-warm column the upsert writes.
        let mkw = crate::mesh_migrate::MIGRATIONS.iter().find(|m| m.revision == crate::mesh_migrate::PLACEMENT_KEEP_WARM_REVISION).expect("keep-warm revision");
        sqlx::raw_sql(mkw.sql).execute(&db).await.expect("keep-warm column");

        // And now the second role lands beside the first.
        upsert(&db, "ollama", Some("harrier"), None, "embed").await;
        assert_eq!(rows(&db).await.len(), 2);
        // A second embed MODEL on the same (node, backend) is its own row; chat is still one row.
        upsert(&db, "ollama", Some("nomic-embed-code"), None, "embed").await;
        upsert(&db, "ollama", Some("gemma4:12b"), None, "chat").await;
        let r = rows(&db).await;
        assert_eq!(r.len(), 3, "{r:?}");
        assert_eq!(
            r.iter().map(|x| (x.1.as_str(), x.2.as_deref())).collect::<Vec<_>>(),
            vec![("chat", Some("gemma4:12b")), ("embed", Some("harrier")), ("embed", Some("nomic-embed-code"))],
            "chat replaced in place; both embed models kept"
        );
        drop_db(&admin, db, "mrp_migrate_test").await;
    }
}

#[cfg(test)]
mod proposer_tests {
    use super::proposer_of;

    #[test]
    fn provenance_is_the_verified_caller_never_a_request_field() {
        assert_eq!(proposer_of(Some("alice/laptop"), Some("host3")), "alice/laptop");
        assert_eq!(proposer_of(None, Some("host3")), "host3");
        assert_eq!(proposer_of(None, None), "unknown");
        assert_eq!(proposer_of(Some(""), None), "unknown");
    }

    #[test]
    fn the_handler_does_not_read_proposed_by_from_the_body() {
        let src = include_str!("cluster.rs");
        let own = crate::test_src::own_code(src);
        let body = crate::test_src::fn_body(&own, "async fn cluster_propose(");
        assert!(body.contains("proposer_of("));
        assert!(!body.contains("body.get(\"proposed_by\")"), "caller-asserted provenance is back");
        assert!(!body.contains("body.get(\"conversation_id\")"));
    }
}

#[cfg(test)]
mod backend_image_ref_tests {
    use super::backend_image_ref;
    use std::collections::HashMap;

    fn with(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let m: HashMap<String, String> = vars.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        move |k| m.get(k).cloned()
    }

    const PINNED: &str = "vllm/vllm-openai:v0.25.0@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    /// desired-config (the reconciler's source) carries the lock's digest for
    /// a placement with no image of its own — from the REAL 0.6.8 signed
    /// lock rows, through the compose line that renders the gateway's env,
    /// exactly as the launcher exports them (lib-dist.sh
    /// dist_load_stack_lock: `<name>@sha256:…` → `NOO_IMAGE_DIGEST_<NAME>=@sha256:…`).
    #[test]
    fn desired_config_sends_the_lock_digest_from_a_real_lock() {
        const LOCK: &str = "# stack v0.6.8\n\
            ollama@sha256:5d3a2f25f9825628daba94dc0b1d421c7d57d6c03ae5faa9ba050e058bab8241\n\
            source:trellion@bf4de8b20df97648a6ee1150cb073e738762dcc4\n\
            vllm@sha256:fc56161ee42a011aeee78b65d0a81b6683c7d04402fd40503d14d4d6c98f07cb\n";
        let mut env: HashMap<String, String> = HashMap::new();
        for line in LOCK.lines().filter(|l| !l.starts_with('#')) {
            let Some((img, dig)) = line.split_once('@') else { continue };
            if dig.starts_with("sha256:") && img.chars().all(|c| c.is_ascii_lowercase() || c == '-') {
                env.insert(format!("NOO_IMAGE_DIGEST_{}", img.to_uppercase().replace('-', "_")), format!("@{dig}"));
            }
        }
        let compose = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../docker-compose.cluster.yml")).unwrap();
        for var in ["NOO_BACKEND_IMAGE_OLLAMA", "NOO_BACKEND_IMAGE_VLLM"] {
            let line = compose.lines().find_map(|l| l.trim().strip_prefix(&format!("- {var}="))).unwrap_or_else(|| panic!("{var} not in compose"));
            env.insert(var.into(), interpolate(line, &env));
        }
        let get = |k: &str| env.get(k).cloned();
        assert_eq!(
            super::placement_image("ollama", None, &get).as_deref(),
            Some("noomesh/ollama:latest@sha256:5d3a2f25f9825628daba94dc0b1d421c7d57d6c03ae5faa9ba050e058bab8241"),
        );
        let vllm = super::placement_image("vllm", Some(String::new()), &get).unwrap();
        assert!(vllm.starts_with("vllm/vllm-openai:") && vllm.ends_with("@sha256:fc56161ee42a011aeee78b65d0a81b6683c7d04402fd40503d14d4d6c98f07cb"), "{vllm}");
        // The operator's workaround: an override with a digest goes out as given.
        let mut over = env.clone();
        over.insert("OLLAMA_IMAGE".into(), "ollama/ollama:0.40.5@sha256:5d3a".into());
        assert_eq!(super::placement_image("ollama", None, &|k: &str| over.get(k).cloned()).as_deref(), Some("ollama/ollama:0.40.5@sha256:5d3a"));
        // A placement that names its own image keeps it.
        assert_eq!(super::placement_image("ollama", Some("my/ollama:1@sha256:cc".into()), &get).as_deref(), Some("my/ollama:1@sha256:cc"));
        // A backend the controller pins nothing for still sends nothing.
        assert_eq!(super::placement_image("reranker", None, &get), None);
    }

    /// Structural: desired-config fills every placement's image through
    /// `placement_image`, not the raw column.
    #[test]
    fn desired_config_fills_placement_images_from_the_lock() {
        let src = include_str!("cluster.rs");
        let body = src.split("async fn desired_config_get(").nth(1).unwrap().split("\nasync fn ").next().unwrap();
        assert!(body.contains("let image = placement_image(&backend, image, "), "desired-config must send placement_image(..), not the raw column");
    }

    /// i300 H3b-3: desired-config carries `node_workloads` from the placement
    /// rows, and leaves the key OUT when they are withheld (never an empty
    /// list, which the agent would read as "remove every workload").
    #[test]
    fn desired_config_carries_node_workloads_or_withholds_the_key() {
        let src = include_str!("cluster.rs");
        let body = src.split("async fn desired_config_get(").nth(1).unwrap().split("\nasync fn ").next().unwrap();
        assert!(body.contains("super::node_workload_placements::desired_for(&state, &node_id).await"), "{body}");
        assert!(body.contains("if let Some(nw) = node_workloads {\n        body[\"node_workloads\"] = Value::Array(nw);"), "only Some sets the key");
    }

    /// `${A:-default}` (nested) as compose interpolates it, for the test above.
    fn interpolate(s: &str, env: &HashMap<String, String>) -> String {
        let mut out = String::new();
        let mut rest = s;
        while let Some(i) = rest.find("${") {
            out.push_str(&rest[..i]);
            let body = &rest[i + 2..];
            let (mut depth, mut end) = (1, 0);
            for (j, c) in body.char_indices() {
                match c {
                    '{' => depth += 1,
                    '}' => { depth -= 1; if depth == 0 { end = j; break; } }
                    _ => {}
                }
            }
            let inner = &body[..end];
            let (name, default) = inner.split_once(":-").unwrap_or((inner, ""));
            match env.get(name).filter(|v| !v.is_empty()) {
                Some(v) => out.push_str(v),
                None => out.push_str(&interpolate(default, env)),
            }
            rest = &body[end + 1..];
        }
        out.push_str(rest);
        out
    }

    /// The controller sends the lock-pinned ref even when no operator override
    /// is set (until now it sent one only when VLLM_IMAGE was in its env).
    #[test]
    fn the_locked_digest_ref_is_sent_without_an_operator_override() {
        let get = with(&[("NOO_BACKEND_IMAGE_VLLM", PINNED)]);
        assert_eq!(backend_image_ref("vllm", &get).as_deref(), Some(PINNED));
    }

    #[test]
    fn an_operator_override_wins_and_blank_values_are_absent() {
        let get = with(&[("VLLM_IMAGE", "my/vllm:1@sha256:aa"), ("NOO_BACKEND_IMAGE_VLLM", PINNED)]);
        assert_eq!(backend_image_ref("vllm", &get).as_deref(), Some("my/vllm:1@sha256:aa"));
        let blank = with(&[("VLLM_IMAGE", "  "), ("NOO_BACKEND_IMAGE_VLLM", PINNED)]);
        assert_eq!(backend_image_ref("vllm", &blank).as_deref(), Some(PINNED));
        assert_eq!(backend_image_ref("vllm", &with(&[])), None);
        assert_eq!(backend_image_ref("reranker", &get), None);
    }

    #[test]
    fn each_node_backend_has_its_own_locked_variable() {
        for (b, v) in [("vllm-secondary", "NOO_BACKEND_IMAGE_VLLM_SECONDARY"), ("ollama", "NOO_BACKEND_IMAGE_OLLAMA")] {
            assert_eq!(backend_image_ref(b, &with(&[(v, "x/y:1@sha256:bb")])).as_deref(), Some("x/y:1@sha256:bb"), "{b}");
        }
        // llamacpp / embedding forward only an operator override
        assert_eq!(backend_image_ref("llamacpp", &with(&[("LLAMACPP_IMAGE", "a/b:2")])).as_deref(), Some("a/b:2"));
        assert_eq!(backend_image_ref("llamacpp", &with(&[("NOO_BACKEND_IMAGE_LLAMACPP", "a/b:2")])), None);
    }

    /// A floating override is never forwarded: `VLLM_IMAGE=…:latest` used to
    /// replace the lock's pinned ref (and compose renders it into the locked
    /// variable too, so both are skipped and the node keeps its own default).
    #[test]
    fn a_floating_ref_is_never_sent() {
        let over = with(&[("VLLM_IMAGE", "vllm/vllm-openai:latest"), ("NOO_BACKEND_IMAGE_VLLM", PINNED)]);
        assert_eq!(backend_image_ref("vllm", &over).as_deref(), Some(PINNED), "the lock's ref, not the floating override");
        let both = with(&[("VLLM_IMAGE", "vllm/vllm-openai:latest"), ("NOO_BACKEND_IMAGE_VLLM", "vllm/vllm-openai:latest")]);
        assert_eq!(backend_image_ref("vllm", &both), None, "nothing floating is sent; the node uses its versioned default");
        assert_eq!(backend_image_ref("ollama", &with(&[("OLLAMA_IMAGE", "ollama/ollama")])), None, "no tag is floating");
        // A version tag without a digest is not floating (a rail node verifies the staged tar).
        assert_eq!(backend_image_ref("vllm", &with(&[("VLLM_IMAGE", "vllm/vllm-openai:v0.29.0")])).as_deref(), Some("vllm/vllm-openai:v0.29.0"));
    }

    #[test]
    fn floating_means_latest_or_untagged_without_a_digest() {
        for f in ["vllm/vllm-openai:latest", "vllm/vllm-openai", "ollama/ollama", "registry:5000/x/y", "registry:5000/x/y:latest", "x:"] {
            assert!(super::is_floating_image_ref(f), "{f}");
        }
        for p in ["vllm/vllm-openai:v0.25.0", "registry:5000/x/y:1.2", PINNED, "vllm/vllm-openai:latest@sha256:00", "ghcr.io/noomesh/llamacpp:v0.6.7"] {
            assert!(!super::is_floating_image_ref(p), "{p}");
        }
    }
}

#[cfg(test)]
mod no_address_tests {
    use crate::node_link::no_address_message;

    #[test]
    fn a_known_node_without_an_address_is_not_called_not_found() {
        let m = no_address_message("gpu-box");
        assert!(m.contains("gpu-box") && m.contains("no reachable address"), "{m}");
        assert!(m.contains("NODE_IP"), "{m}");
        assert!(!m.contains("not found"), "{m}");
    }
}

#[cfg(test)]
mod start_over_the_bus_tests {
    /// `/start` is a bus op (`node-agent-go/internal/api/rpc.go`). A link
    /// built from an address alone has no node id and never uses the bus,
    /// so each `/start` caller must resolve its link by id. A source pin,
    /// because the handlers need an AppState no unit test can build.
    #[test]
    fn every_start_caller_resolves_its_link_by_node_id() {
        let src = include_str!("cluster.rs");
        let own = crate::test_src::own_code(src);
        for f in ["async fn start_backend_core(", "async fn models_cache(", "async fn models_pull("] {
            let body = crate::test_src::fn_body(&own, f);
            assert!(body.contains("NodeLink::for_node("), "{f} must resolve its link with for_node");
            assert!(!body.contains("NodeLink::for_base("), "{f} sends /start by address: it never rides the bus");
        }
    }
}

#[cfg(test)]
mod nodes_bus_down_tests {
    use super::*;

    /// 0.6.16-rc.3: with NATS stopped, `/api/cluster/nodes` waited out the
    /// JetStream request timeout on the KV read and `noo cluster verify`
    /// gave up before its `gateway bus` row. The KV read happens only on a
    /// connected bus, and the database nodes say why they are `unknown`.
    #[test]
    fn the_node_list_never_waits_on_kv_while_the_bus_is_down() {
        let src = include_str!("cluster.rs");
        let own = crate::test_src::own_code(src);
        let body = crate::test_src::fn_body(&own, "pub(crate) async fn collect_cluster_nodes(");
        let gate = body.find("let bus_up = crate::state::bus_connected(&state.nats);").expect("the bus is checked");
        let read = body.find("if bus_up { state.js.get_key_value(\"mesh_nodes\").await.ok() } else { None }").expect("the KV read is gated");
        assert!(gate < read, "checked before the read");
        assert_eq!(body.matches("state.js.").count(), 1, "no other JetStream call in the node list");
        assert!(body.contains("nodes_list_error(bus_up, offline_merge_error)"), "the reason reaches the response");
    }

    #[test]
    fn database_nodes_are_unknown_with_the_reason_while_the_bus_is_down() {
        assert_eq!(db_node_status(true), ("offline", Value::Null));
        let (status, detail) = db_node_status(false);
        assert_eq!(status, "unknown");
        assert!(detail.as_str().unwrap().contains("not connected to NATS"), "{detail}");
        assert_eq!(nodes_list_error(true, None), None);
        assert_eq!(nodes_list_error(true, Some("db".into())).as_deref(), Some("db"));
        assert_eq!(nodes_list_error(false, None).as_deref(), Some(NODES_BUS_DOWN));
        let both = nodes_list_error(false, Some("cannot read cluster_nodes".into())).unwrap();
        assert!(both.starts_with(NODES_BUS_DOWN) && both.ends_with("; cannot read cluster_nodes"), "{both}");
    }
}

#[cfg(test)]
mod load_carried_tests {
    use super::*;
    use crate::coordinator::classes::{build_table, node_facts_from_kv, Declarations};
    use crate::scheduler_candidates::{get_candidate_nodes, CompanionPolicies};
    use crate::scheduler_engine::snapshot_from_kv;
    use crate::scheduler_job::TaskPriority;

    /// One node's record as node_heartbeat builds it from a beat: the
    /// registration fields, then the handler's own load step.
    fn record(id: &str, ip: &str, beat: &Value) -> Value {
        let mut data = json!({
            "id": id, "ip_address": ip, "status": "online", "tier": 2, "vram_gb": 0,
            "last_heartbeat": 1000.0, "running_backends": {"ollama": "gemma4:12b"},
        });
        carry_load(&mut data, beat);
        data
    }

    /// A beat with a load stores it where every reader looks; a beat without
    /// one (an agent that cannot read it), or with one that is not a number,
    /// leaves the load UNKNOWN, never 0.0. Read back through the class table
    /// and the scheduler, which are what rank on it.
    #[test]
    fn a_beat_without_a_numeric_load_is_unknown_never_idle() {
        let mut data = record("n1", "100.64.0.1", &json!({"load": 0.4}));
        assert_eq!(data["current_load"], json!(0.4));
        assert_eq!(node_facts_from_kv("n1", &data, &[], 1000.0).load, Some(0.4));
        assert_eq!(snapshot_from_kv("n1", &data, 1000.0).current_load, Some(0.4));
        for beat in [json!({}), json!({"load": null}), json!({"load": "0"})] {
            carry_load(&mut data, &beat);
            assert!(data.get("current_load").is_none(), "{beat}: {data}");
            assert_eq!(node_facts_from_kv("n1", &data, &[], 1000.0).load, None, "{beat}");
            assert_eq!(snapshot_from_kv("n1", &data, 1000.0).current_load, None, "{beat}");
        }
        // The handler runs this step, not a 0.0 default, before its KV write.
        let code = crate::test_src::own_code(include_str!("cluster.rs"));
        let beat = crate::test_src::fn_body(&code, "async fn node_heartbeat(");
        let carry = beat.find("carry_load(&mut data, &body);").expect("the heartbeat stores the load");
        let put = beat.find("kv.put(&node_id").expect("the heartbeat's KV write");
        assert!(carry < put, "stored before the record is written");
        assert!(!beat.contains("body.get(\"load\")"), "the beat's load is read only by carry_load");
    }

    /// The node that did not report a load ranks after one that reported a
    /// high one, in routing (the derived class) and in placement (the
    /// scheduler). Named so a by-name tiebreak would put it first.
    #[test]
    fn an_unreported_load_ranks_after_a_reported_one() {
        let quiet = record("a-mac", "100.64.0.1", &json!({}));
        let busy = record("b-linux", "100.64.0.2", &json!({"load": 0.8}));
        let facts = [node_facts_from_kv("a-mac", &quiet, &[], 1000.0), node_facts_from_kv("b-linux", &busy, &[], 1000.0)];
        let t = build_table(&facts, &[], &Declarations::default());
        let order: Vec<&str> = t.class("gemma4:12b").expect("the derived class").candidates.iter().map(|c| c.node_id.as_str()).collect();
        assert_eq!(order, ["b-linux", "a-mac"], "routing");
        let snaps = [snapshot_from_kv("a-mac", &quiet, 1000.0), snapshot_from_kv("b-linux", &busy, 1000.0)];
        let placed: Vec<&str> =
            get_candidate_nodes(&snaps, None, None, TaskPriority::Medium, 0.0, &CompanionPolicies::default()).iter().map(|n| n.id.as_str()).collect();
        assert_eq!(placed, ["b-linux", "a-mac"], "placement");
    }
}

#[cfg(test)]
mod i300_beat_tests {
    use super::*;

    /// A beat carrying every A4 key (the shapes of #748's heartbeat-i300.json).
    fn full_beat() -> Value {
        json!({
            "gpu_compute_cap": "8.6",
            "os": "linux",
            "nvidia_runtime": true,
            "nvidia_driver_caps_ok": true,
            "controller_host": false,
            "data_root_free_gb": 412.5,
            "model_sets_free_bytes": 442_986_717_184u64,
            "image_store_free_bytes": 7_100_000_000u64,
            "held_images": {"reg.example/acme/llamacpp-cuda:v1": false, "reg.example/acme/ollama:v1": true},
            "addon_workloads_policy": "approve",
            "addon_workloads_approvals": [{"addon": "rhaddon", "digest": format!("sha256:{}", "a".repeat(64))}],
            "model_sets": [
                {"id": "rh-voice", "revision": "r1", "state": "verified", "bytes_total": 8_000_000_000u64},
                {"id": "rh-stt", "revision": "r2", "state": "fetching", "bytes_done": 0, "bytes_total": 3_000_000_000u64},
                {"id": "rh-tts", "revision": "r3", "state": "refused", "reason": "disk", "retry_at": "2026-11-09T14:32:00Z", "free_bytes": 4_500_000_000u64, "need_bytes": 9_600_000_000u64},
            ],
            "node_workloads": [{"addon": "rhaddon", "name": "worker", "state": "provisioned", "ready": false, "door_port": 41001}],
            "ollama_verify": [{"model": "harrier", "state": "verified", "anchor": "gguf", "model_layer": "sha256:5f26", "reason": "", "checked_at": "t"}],
            "gguf_unverified": [{"backend": "llamacpp", "model": "m.gguf", "reason": "the controller is still hashing m.gguf", "since": "2026-11-23T10:00:00Z"}],
            "llamacpp_offload": [{"backend": "llamacpp", "model": "m.gguf", "target": "gpu", "state": "gpu", "offloaded": 33, "total": 33,
                "cuda_devices": 1, "device": "NVIDIA GeForce GTX 1080", "compute_cap": "6.1", "checked_at": "t"}],
            "docker_engine": {"state": "ok", "version": "27.5.1", "kind": "dockerd"},
            "orphan_backends": [{"backend": "reranker", "container": "noo-reranker", "since": "2026-11-20T10:00:00Z"}],
            "reaped_backends": [{"backend": "vllm", "at": "2026-11-23T10:00:00.000Z", "unplaced_at": "2026-11-23T09:59:00.000Z"}],
            "leftover_backends": [{"backend": "ollama", "container": "noo-ollama", "sidecars": ["noo-stunnel-ollama"], "created": "2026-11-25T10:00:00Z",
                "seen_since": "2026-12-01T10:00:00Z", "reason": "adopted", "removes_at": "2026-12-01T10:10:00Z"}],
            "removed_leftovers": [{"backend": "ollama", "containers": ["noo-ollama", "noo-stunnel-ollama"], "reason": "adopted", "at": "2026-12-01T10:10:00Z", "by": "sweep"}],
            "node_timing": {"leftover_grace_secs": 600, "reconcile_every_secs": 300},
        })
    }

    /// i1058: each `docker_engine` state reaches the record as sent; a beat
    /// without it removes it (an agent that predates it), and an unknown
    /// state, a non-string value or a non-object is unknown, not stored.
    #[test]
    fn docker_engine_is_carried_in_each_state_and_removed_when_absent_or_misshapen() {
        let mut data = json!({"id": "n1"});
        for good in [
            json!({"state": "ok", "version": "26.1.4", "kind": "docker-desktop"}),
            json!({"state": "none"}),
            json!({"state": "down", "installed_by": "dockerd at /usr/bin/dockerd"}),
            json!({"state": "unreadable", "error": "Cannot connect to the Docker daemon"}),
        ] {
            carry_i300(&mut data, &json!({"docker_engine": good.clone()}));
            assert_eq!(data["docker_engine"], good, "{data}");
        }
        carry_i300(&mut data, &json!({"running_backends": {}}));
        assert!(data.get("docker_engine").is_none(), "absent from the beat, so gone: {data}");
        for bad in [
            json!({"state": "broken"}),
            json!({"version": "27.0.1"}),
            json!({"state": "ok", "version": 27}),
            json!({"state": "unreadable", "error": "x".repeat(257)}),
            json!("27.0.1"),
            json!([{"state": "none"}]),
        ] {
            carry_i300(&mut data, &json!({"docker_engine": {"state": "none"}}));
            carry_i300(&mut data, &json!({"docker_engine": bad.clone()}));
            assert!(data.get("docker_engine").is_none(), "{bad} is unknown, never kept: {data}");
        }
    }

    /// The agent's `llamacpp_offload` (a GPU llamacpp start's offload, read
    /// from llama-server's log) reaches the record, so `noo cluster verify`
    /// can WARN on 0 offloaded; a beat without it removes it (the llamacpp
    /// stopped or moved to cpu), and a non-list is unknown.
    #[test]
    fn llamacpp_offload_is_carried_and_removed_when_absent() {
        let mut data = json!({"id": "n1"});
        let beat = json!({"llamacpp_offload": [{"backend": "llamacpp", "model": "m.gguf", "target": "gpu", "state": "cpu",
            "cuda_devices": 0, "failure": "CUDA driver version is insufficient for CUDA runtime version", "checked_at": "t"}]});
        carry_i300(&mut data, &beat);
        assert_eq!(data["llamacpp_offload"], beat["llamacpp_offload"], "{data}");
        carry_i300(&mut data, &json!({"running_backends": {}}));
        assert!(data.get("llamacpp_offload").is_none(), "absent from the beat, so gone: {data}");
        carry_i300(&mut data, &beat);
        carry_i300(&mut data, &json!({"llamacpp_offload": {"backend": "llamacpp"}}));
        assert!(data.get("llamacpp_offload").is_none(), "a non-list is unknown: {data}");
    }

    /// Every A4 key reaches the record; a later beat without it (an older
    /// agent, or the fact became unknown) removes it rather than keeping the
    /// last value; a misshapen value is unknown, not stored.
    #[test]
    fn every_i300_key_is_stored_and_an_absent_or_misshapen_one_is_removed() {
        let mut data = json!({"id": "n1"});
        carry_i300(&mut data, &full_beat());
        for (key, _) in I300_BEAT_KEYS {
            assert_eq!(data.get(*key), full_beat().get(*key), "{key} stored");
        }
        carry_i300(&mut data, &json!({"running_backends": {}}));
        for (key, _) in I300_BEAT_KEYS {
            assert!(data.get(*key).is_none(), "{key}: absent from the beat, so unknown: {data}");
        }
        let too_many: Vec<Value> = (0..257).map(|_| json!({})).collect();
        let bad = json!({
            "gpu_compute_cap": 8.6,
            "os": "",
            "nvidia_runtime": "yes",
            "data_root_free_gb": "lots",
            "model_sets_free_bytes": -1,
            "image_store_free_bytes": "lots",
            "held_images": {"reg.example/acme/llamacpp-cuda:v1": "yes"},
            "addon_workloads_policy": "always",
            "model_sets": [1, 2],
            "node_workloads": {"addon": "rhaddon"},
            "addon_workloads_approvals": too_many,
            "node_timing": {"leftover_grace_secs": "600"},
        });
        carry_i300(&mut data, &full_beat());
        carry_i300(&mut data, &bad);
        for key in ["gpu_compute_cap", "os", "nvidia_runtime", "data_root_free_gb", "model_sets_free_bytes", "image_store_free_bytes", "held_images", "addon_workloads_policy", "model_sets", "node_workloads", "addon_workloads_approvals", "node_timing"] {
            assert!(data.get(key).is_none(), "{key}: a misshapen value is unknown, never kept: {data}");
        }
        // An empty list is a fact (no sets, no workloads), not unknown.
        carry_i300(&mut data, &json!({"model_sets": [], "node_workloads": []}));
        assert_eq!(data["model_sets"], json!([]));
        assert_eq!(data["node_workloads"], json!([]));
    }

    /// i607b: `model_sets_free_bytes` is a byte count. Zero is a fact (a full
    /// disk); a negative, a fraction, a string or a bool is unknown, and an
    /// earlier value is not kept.
    #[test]
    fn model_sets_free_bytes_keeps_a_whole_number_and_drops_anything_else() {
        let mut data = json!({"id": "n1"});
        for good in [json!(0), json!(9_000_000_000u64), json!(i64::MAX)] {
            carry_i300(&mut data, &json!({"model_sets_free_bytes": good.clone()}));
            assert_eq!(data["model_sets_free_bytes"], good, "kept");
        }
        for bad in [json!(-1), json!(1.5), json!(1.0e12), json!("9"), json!(true), json!(null), json!(u64::MAX)] {
            carry_i300(&mut data, &json!({"model_sets_free_bytes": 5}));
            carry_i300(&mut data, &json!({"model_sets_free_bytes": bad.clone()}));
            assert!(data.get("model_sets_free_bytes").is_none(), "{bad}: unknown, never kept: {data}");
        }
    }

    /// i1036: `image_store_free_bytes` is stored like `model_sets_free_bytes`:
    /// a whole byte count, zero included (a full disk); anything else is
    /// unknown and an earlier value is not kept.
    #[test]
    fn image_store_free_bytes_keeps_a_whole_number_and_drops_anything_else() {
        let mut data = json!({"id": "n1"});
        for good in [json!(0), json!(7_100_000_000u64), json!(i64::MAX)] {
            carry_i300(&mut data, &json!({"image_store_free_bytes": good.clone()}));
            assert_eq!(data["image_store_free_bytes"], good, "kept");
        }
        for bad in [json!(-1), json!(1.5), json!("9"), json!(true), json!(null), json!(u64::MAX)] {
            carry_i300(&mut data, &json!({"image_store_free_bytes": 5}));
            carry_i300(&mut data, &json!({"image_store_free_bytes": bad.clone()}));
            assert!(data.get("image_store_free_bytes").is_none(), "{bad}: unknown, never kept: {data}");
        }
        carry_i300(&mut data, &json!({"image_store_free_bytes": 5}));
        carry_i300(&mut data, &json!({"running_backends": {}}));
        assert!(data.get("image_store_free_bytes").is_none(), "an agent that stops sending it is unknown: {data}");
    }

    /// i1036: `held_images` is stored when it is an object of refs to bools
    /// (16 at most, an empty object included); a non-bool value, an empty
    /// ref, too many refs or a non-object is unknown, and is removed.
    #[test]
    fn held_images_keeps_a_map_of_bools_and_drops_anything_else() {
        let mut data = json!({"id": "n1"});
        let good = json!({"reg.example/acme/llamacpp-cuda:v1": false, "reg.example/acme/ollama:v1": true});
        carry_i300(&mut data, &json!({"held_images": good.clone()}));
        assert_eq!(data["held_images"], good);
        let many: serde_json::Map<String, Value> = (0..17).map(|i| (format!("r{i}"), json!(true))).collect();
        for bad in [json!({"r": "yes"}), json!({"r": 1}), json!({"": true}), json!([{"r": true}]), json!(true), Value::Object(many)] {
            carry_i300(&mut data, &json!({"held_images": good.clone()}));
            carry_i300(&mut data, &json!({"held_images": bad.clone()}));
            assert!(data.get("held_images").is_none(), "{bad}: unknown, never kept: {data}");
        }
    }

    /// i607b: the new row fields ride inside `model_sets` untouched.
    #[test]
    fn model_set_rows_keep_their_delivery_fields() {
        let mut data = json!({"id": "n1"});
        carry_i300(&mut data, &full_beat());
        let rows = data["model_sets"].as_array().expect("rows");
        assert_eq!(rows[1]["bytes_done"], json!(0), "a zero bytes_done survives");
        assert_eq!(rows[2]["free_bytes"], json!(4_500_000_000u64));
        assert_eq!(rows[2]["retry_at"], json!("2026-11-09T14:32:00Z"));
    }

    /// The handler runs this step before its KV write.
    #[test]
    fn the_heartbeat_handler_stores_the_i300_keys_before_its_write() {
        let code = crate::test_src::own_code(include_str!("cluster.rs"));
        let beat = crate::test_src::fn_body(&code, "async fn node_heartbeat(");
        let carry = beat.find("carry_i300(&mut data, &body);").expect("the heartbeat stores the i300 keys");
        let put = beat.find("kv.put(&node_id").expect("the heartbeat's KV write");
        assert!(carry < put, "stored before the record is written");
    }
}

#[cfg(test)]
mod lanes_carried_tests {
    use super::*;
    use crate::coordinator::classes::node_facts_from_kv;

    /// Phase 2 read `lanes` from mesh_nodes, but this handler never stored
    /// them, so every live node routed by `running_backends` and the tests,
    /// which seeded the record, passed. The agent's golden beat goes through
    /// the handler's own step into the record the class table reads.
    #[test]
    fn a_heartbeat_stores_the_agents_lanes_and_a_beat_without_them_clears_them() {
        let golden: Value = serde_json::from_str(include_str!("../coordinator/testdata/lanes_fixture.json")).expect("the fixture parses");
        let mut data = json!({"id": "n1", "ip_address": "100.64.0.1"});
        carry_lanes(&mut data, &golden);
        let lanes = node_facts_from_kv("n1", &data, &[], 0.0).lanes;
        assert!(lanes.as_ref().is_some_and(|l| l.len() >= 4), "the beat's lanes reach the class table: {lanes:?}");
        // An older agent (or a downgrade): no key, so no stale lanes.
        carry_lanes(&mut data, &json!({"running_backends": golden["running_backends"]}));
        assert!(data.get("lanes").is_none(), "{data}");
        assert_eq!(node_facts_from_kv("n1", &data, &[], 0.0).lanes, None, "falls back to running_backends");
        // `[]` is kept: an agent with no lanes routes nothing.
        carry_lanes(&mut data, &json!({"lanes": []}));
        assert_eq!(node_facts_from_kv("n1", &data, &[], 0.0).lanes.map(|l| l.len()), Some(0));
        carry_lanes(&mut data, &json!({"lanes": "garbage"}));
        assert!(data.get("lanes").is_none(), "a non-list is absent");
        // The handler runs this step before its KV write.
        let code = crate::test_src::own_code(include_str!("cluster.rs"));
        let beat = crate::test_src::fn_body(&code, "async fn node_heartbeat(");
        let carry = beat.find("carry_lanes(&mut data, &body);").expect("the heartbeat stores lanes");
        let put = beat.find("kv.put(&node_id").expect("the heartbeat's KV write");
        assert!(carry < put, "stored before the record is written");
    }
}

/// A database read's error is not "absent" on the enrolment paths (i460):
/// each is run against a pool that cannot connect.
#[cfg(test)]
mod db_read_error_tests {
    use crate::routes::AppError;

    fn dead_pool() -> sqlx::PgPool {
        sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(200))
            .connect_lazy("postgres://nobody@127.0.0.1:1/nothing")
            .expect("lazy pool")
    }

    /// An approved proposal whose host cannot be read stays `approved` and
    /// says why; it used to return `approved` silently, as if there were no
    /// row.
    #[tokio::test]
    async fn an_unreadable_proposal_host_is_reported_not_swallowed() {
        let r = super::resolve_enrolment_proposal_in(&dead_pool(), "00000000-0000-0000-0000-000000000000").await;
        assert_eq!(r.status, "approved");
        let p = r.problem.expect("the read's error is the reported problem");
        assert!(p.contains("host could not be read"), "{p}");
    }

    /// An unreadable node registry fails discover; it used to read as "no
    /// node is enrolled", so every enrolled node was offered as a new host.
    #[tokio::test]
    async fn an_unreadable_registry_fails_discover() {
        match super::enrolled_index(&dead_pool()).await {
            Err(AppError::Unavailable(m)) => assert!(m.contains("cannot read the enrolled nodes"), "{m}"),
            other => panic!("expected a 503 naming the read, got {other:?}"),
        }
    }
}

#[cfg(test)]
mod settling_after_gateway_start_tests {
    use super::*;

    fn node(hb_age: Option<f64>, bus: Option<bool>, now: f64) -> Value {
        let mut v = json!({"tier": 3});
        if let Some(a) = hb_age {
            v["last_heartbeat"] = json!(now - a);
            v["ts"] = json!(now - a);
        }
        if let Some(c) = bus {
            v["nats_status"] = json!({"connected": c, "state": if c { "connected" } else { "reconnecting" }});
        }
        v
    }

    /// i677 #17 (install matrix run 6, 43167439088): the closing verify ran
    /// seconds after the gateway restarted and read the box's own healthy
    /// node as "unknown"; a minute later it was "live from gossip". Inside the
    /// window it is SETTLING, and the detail says whether the last heartbeat
    /// reached this gateway or was stored before it started.
    #[test]
    fn inside_the_window_a_fresh_connected_node_is_settling_and_says_when_it_was_heard() {
        let now = 10_000.0;
        let start = now - 20.0;
        let after = settling_after_gateway_start(&node(Some(5.0), Some(true), now), now, start).expect("settling");
        assert!(after.contains("last heard 5s ago, by this gateway") && after.contains("started 20s ago"), "{after}");
        // Died 30 s before the restart: its stored heartbeat is still within
        // the threshold, so it is settling too, but never called alive.
        let before = settling_after_gateway_start(&node(Some(50.0), Some(true), now), now, start).expect("settling");
        assert!(before.contains("BEFORE this gateway started") && before.contains("Not confirmed alive"), "{before}");
    }

    #[test]
    fn outside_the_window_or_without_proof_it_stays_unknown() {
        let now = 10_000.0;
        let fresh = node(Some(5.0), Some(true), now);
        assert_eq!(settling_after_gateway_start(&fresh, now, now - GOSSIP_SETTLE_SECS - 1.0), None, "past the window: gossip absence is evidence again");
        assert_eq!(settling_after_gateway_start(&fresh, now, now + 5.0), None, "a clock that runs backwards proves nothing");
        assert_eq!(settling_after_gateway_start(&node(Some(5.0), Some(false), now), now, now - 20.0), None, "bus-deaf stays unknown");
        assert_eq!(settling_after_gateway_start(&node(Some(5.0), None, now), now, now - 20.0), None, "no bus report: no proof");
        assert_eq!(settling_after_gateway_start(&node(None, Some(true), now), now, now - 20.0), None, "no heartbeat at all");
        assert_eq!(settling_after_gateway_start(&node(Some(10_000.0), Some(true), now), now, now - 20.0), None, "a stale heartbeat");
    }

    /// Wired into the gossip-absent branch; the status stays "unknown" there
    /// (a display reason only, so routing and every other reader of the
    /// status are untouched), and the bus diagnosis still runs.
    #[test]
    fn the_gossip_absent_branch_asks_it_and_keeps_the_diagnosis_for_unknown() {
        let code = crate::test_src::own_code(include_str!("cluster.rs"));
        let ask_at = code.find("if let Some(detail) = settling_after_gateway_start(").expect("asks it");
        let block = &code[ask_at..ask_at + code[ask_at..].find("if data[\"status\"] == \"unknown\" && data.get(\"status_reason\").is_none()").expect("the block ends at the diagnosis")];
        assert!(block.contains("data[\"status_reason\"] = json!(\"gateway_settling\");"), "{block}");
        assert!(!block.contains("data[\"status\"]"), "the settling block never writes a status: {block}");
        let unknown = code.find("data[\"status\"] = json!(\"unknown\");\n                            data[\"status_detail\"] = json!(\n                                \"unknown — registration is present in NATS KV").expect("the absent branch");
        let ask = code.find("if let Some(detail) = settling_after_gateway_start(").expect("asks it");
        let diag = code.find("if data[\"status\"] == \"unknown\" && data.get(\"status_reason\").is_none() \u{7b}\n                            if let Some(bus) = data.get(\"nats_status\").cloned() \u{7b}").expect("the diagnosis, for an unexplained unknown only");
        assert!(unknown < ask && ask < diag);
    }
}

#[cfg(test)]
mod exporter_announcement_tests {
    //! The gateway asks for its own GPU exporter only while the exporter has
    //! announced itself (noomesh#1129 follow-up, general 2026-11-13): on a
    //! controller without one, `nvidia-exporter` is a name Docker cannot
    //! answer and forwards to the host's resolver, every 15 s while the
    //! console's Observability panel is open and all day on a kiosk.
    use super::*;
    use std::sync::{Arc, Mutex};

    /// A resolver that records every name it is asked for and answers none.
    #[derive(Default)]
    struct Recorder(Mutex<Vec<String>>);
    impl reqwest::dns::Resolve for Recorder {
        fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
            self.0.lock().unwrap().push(name.as_str().to_string());
            let err: Box<dyn std::error::Error + Send + Sync> = "this test allows no DNS".into();
            Box::pin(async move { Err::<reqwest::dns::Addrs, Box<dyn std::error::Error + Send + Sync>>(err) })
        }
    }

    /// A fresh, empty directory per test (no tempfile crate in this crate).
    fn fresh_dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("noo-gpu-announce-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("temp dir");
        d
    }

    fn recording_client() -> (reqwest::Client, Arc<Recorder>) {
        let rec = Arc::new(Recorder::default());
        let client = reqwest::Client::builder().dns_resolver(rec.clone()).no_proxy().build().expect("client");
        (client, rec)
    }

    #[tokio::test]
    async fn without_an_announcement_nothing_is_resolved_or_requested() {
        let dir = fresh_dir("none");
        let (client, rec) = recording_client();
        let got = read_exporter(&client, EXPORTER_DEFAULT_URL, &dir).await;
        assert!(matches!(got, ExporterGpus::NotAnnounced), "{got:?}");
        let asked: Vec<String> = rec.0.lock().unwrap().clone();
        assert!(asked.is_empty(), "asked a resolver for {asked:?} with no exporter announced");
    }

    #[tokio::test]
    async fn with_the_announcement_the_exporter_is_fetched() {
        let dir = fresh_dir("announced");
        std::fs::write(dir.join(EXPORTER_ANNOUNCEMENT), r#"[{"targets":["nvidia-exporter:9400"]}]"#).unwrap();
        let (client, rec) = recording_client();
        let got = read_exporter(&client, EXPORTER_DEFAULT_URL, &dir).await;
        // The recorder answers no name, so the fetch fails as unreachable:
        // what matters is that it was attempted, by name.
        assert!(matches!(got, ExporterGpus::Unreachable), "{got:?}");
        let asked: Vec<String> = rec.0.lock().unwrap().clone();
        assert_eq!(asked, vec!["nvidia-exporter".to_string()], "the announced exporter was not fetched");
    }

    #[tokio::test]
    async fn an_operator_set_url_is_fetched_without_an_announcement() {
        let dir = fresh_dir("explicit");
        let (client, rec) = recording_client();
        let got = read_exporter(&client, "https://gpu-exporter.example.internal:9400/metrics", &dir).await;
        assert!(matches!(got, ExporterGpus::Unreachable), "{got:?}");
        let asked: Vec<String> = rec.0.lock().unwrap().clone();
        assert_eq!(asked, vec!["gpu-exporter.example.internal".to_string()]);
    }

    /// rc.5's miss: the gate was skipped for any CONFIGURED URL, and every
    /// install is configured, because onboard seeds noomesh.yaml as a byte copy
    /// of noomesh.yaml.example (noo-cli/src/onboard/steps.rs ensure_mesh_yaml).
    /// So this runs the gate against what an install is seeded with, parsed
    /// the way the gateway loads it, and against the line rc.5's example
    /// shipped (installs seeded then keep it: upgrade never rewrites it).
    #[tokio::test]
    async fn the_seeded_install_config_is_gated_too() {
        // Read at test time, not include_str!: the gateway image's build
        // context does not carry the example (tests/test_rust_build_context_complete.py).
        let example = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../noomesh.yaml.example"))
            .expect("noomesh.yaml.example (what onboard seeds noomesh.yaml from) is unreadable");
        let seeded: crate::config::AppConfig = serde_yaml::from_str(&example).expect("the example parses as the gateway's config");
        let rc5_seed = "https://nvidia-exporter:9400/metrics".to_string();
        let dir = fresh_dir("seeded");
        for configured in [seeded.services.nvidia_exporter_url.clone().unwrap_or_default(), rc5_seed] {
            let url = exporter_url(&configured);
            let (client, rec) = recording_client();
            let got = read_exporter(&client, &url, &dir).await;
            assert!(matches!(got, ExporterGpus::NotAnnounced), "configured {configured:?} -> {url}: {got:?}");
            let asked: Vec<String> = rec.0.lock().unwrap().clone();
            assert!(asked.is_empty(), "configured {configured:?}: asked a resolver for {asked:?} with no exporter announced");
        }
    }

    #[test]
    fn only_our_exporter_container_needs_the_announcement() {
        for ours in ["https://nvidia-exporter:9400/metrics", "https://NVIDIA-EXPORTER:9400/metrics", "https://noo-nvidia-exporter:9400/metrics", "not a url"] {
            assert!(names_our_exporter(ours), "{ours}");
        }
        for theirs in ["https://gpu.example.internal:9400/metrics", "https://10.0.0.5:9400/metrics", "https://nvidia-exporter.lan:9400/metrics"] {
            assert!(!names_our_exporter(theirs), "{theirs}");
        }
    }

    #[test]
    fn the_handler_reads_the_compose_mount() {
        // the path the gateway reads is where compose mounts the volume,
        // read-only (tests/test_prometheus_static_targets_exist.py checks the
        // compose side against this constant's text)
        assert_eq!(EXPORTER_ANNOUNCE_DIR, "/run/noo-prom-sd");
        assert_eq!(EXPORTER_ANNOUNCEMENT, "nvidia-exporter.json");
    }
}

/// Gzip heartbeats (i675 F11): a JSON Content-Type is required as before,
/// one 256 KiB cap holds for plain and decoded gzip JSON alike, the decode
/// runs only in the handler (so only after `require_any_auth` verified the
/// token over the compressed bytes), and it yields the same `body` a plain
/// beat does.
#[cfg(test)]
mod heartbeat_gzip_tests {
    use super::*;
    use std::io::{Read, Write};

    const SECRET: &str = "fleet-secret-for-tests";
    const URI: &str = "/api/cluster/nodes/host7/heartbeat";
    const NOW: u64 = 1_800_000_000;
    const JSON: Option<&str> = Some("application/json");

    fn gz(b: &[u8]) -> Vec<u8> {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(b).unwrap();
        enc.finish().unwrap()
    }

    /// A body as the agent sends it: Content-Type application/json, and the
    /// given Content-Encoding.
    fn hb(raw: &[u8], enc: Option<&str>) -> Result<Value, BeatBodyRefusal> {
        heartbeat_body(raw, JSON, enc)
    }

    /// A JSON object of exactly `n` bytes: `{"pad":"xxx…"}`.
    fn json_of_len(n: usize) -> Vec<u8> {
        let fixed = br#"{"pad":""}"#.len();
        let mut v = br#"{"pad":""#.to_vec();
        v.extend(vec![b'x'; n - fixed]);
        v.extend_from_slice(br#""}"#);
        assert_eq!(v.len(), n);
        v
    }

    fn beat() -> Value {
        json!({
            "load": 0.42, "cpu_load": 0.5, "mem_used_gb": 3.1, "vram_used_gb": null,
            "running_backends": {"ollama": "harrier"},
            "lanes": [{"backend": "ollama", "model": "harrier", "role": "embed", "state": "serving", "reason": ""}],
            "log_ship": {"enabled": true, "queued": 1},
            "backend_leaves": {"ollama": {"dns": ["ollama", "localhost"], "not_after": 1798495662}},
            "capabilities": {"arch": "amd64", "backends": ["ollama"], "cpu_cores": 8},
            "os": "linux",
            "app_version": "stack-v0.6.23",
            // Not a key node_heartbeat names: it must reach the record from
            // neither encoding.
            "unnamed_key": {"admin": true},
        })
    }

    /// What the handler does with `body` for the keys this test can drive
    /// without an AppState: the same pure carries, in the handler's order.
    fn record_from(body: &Value) -> Value {
        let mut data = json!({"id": "host7"});
        carry_load(&mut data, body);
        data["running_backends"] = body.get("running_backends").cloned().unwrap_or(json!({}));
        carry_lanes(&mut data, body);
        carry_i300(&mut data, body);
        carry_reported(&mut data, body, "log_ship");
        carry_reported(&mut data, body, "backend_leaves");
        if let Some(v) = body.get("capabilities") { if !v.is_null() { data["capabilities"] = v.clone(); } }
        data
    }

    #[test]
    fn a_gzip_beat_is_the_plain_beat() {
        let plain = serde_json::to_vec(&beat()).unwrap();
        let from_plain = hb(&plain, None).unwrap();
        for enc in ["gzip", "GZIP", " x-gzip "] {
            assert_eq!(hb(&gz(&plain), Some(enc)).unwrap(), from_plain, "{enc}");
        }
        assert_eq!(hb(&plain, Some("identity")).unwrap(), from_plain);
        let a = record_from(&from_plain);
        let b = record_from(&hb(&gz(&plain), Some("gzip")).unwrap());
        assert_eq!(a, b, "a gzip beat must leave the record exactly as the plain one does");
        assert_eq!(b["current_load"], json!(0.42));
        assert_eq!(b["log_ship"]["queued"], 1);
    }

    /// The `Json` extractor's rule, kept: no JSON Content-Type is a 415,
    /// plain or gzip; application/json (with parameters) and
    /// application/*+json are accepted.
    #[test]
    fn a_heartbeat_without_a_json_content_type_is_415_as_before() {
        let plain = serde_json::to_vec(&beat()).unwrap();
        for ct in [None, Some("text/json"), Some("text/plain"), Some("application/x-www-form-urlencoded"), Some("json"), Some(""), Some("application/jsonx"), Some("application/x-json-ish")] {
            for (raw, enc) in [(plain.clone(), None), (gz(&plain), Some("gzip"))] {
                let r = heartbeat_body(&raw, ct, enc).unwrap_err();
                assert_eq!(r.status(), axum::http::StatusCode::UNSUPPORTED_MEDIA_TYPE, "{ct:?} {enc:?}");
            }
        }
        for ct in ["application/json", "application/json; charset=utf-8", "application/json;charset=utf-8",
                   "Application/JSON", "application/cloudevents+json"] {
            assert!(heartbeat_body(&plain, Some(ct), None).is_ok(), "plain {ct}");
            assert!(heartbeat_body(&gz(&plain), Some(ct), Some("gzip")).is_ok(), "gzip {ct}");
        }
    }

    /// The handler names each key it keeps (the allowlist); a gzip beat
    /// reaches it as the same decoded `body`, so a key it does not name is
    /// dropped from a gzip beat exactly as from a plain one.
    #[test]
    fn a_key_the_handler_does_not_name_is_dropped_from_a_gzip_beat_too() {
        let plain = serde_json::to_vec(&beat()).unwrap();
        for body in [hb(&plain, None).unwrap(), hb(&gz(&plain), Some("gzip")).unwrap()] {
            assert!(body.get("unnamed_key").is_some(), "decoding itself keeps every key");
            assert!(record_from(&body).get("unnamed_key").is_none());
        }
        // Source: the handler reads ONE `body`, decoded once from the
        // request's own headers, and never copies the body's keys wholesale
        // (which would bypass the naming).
        let code = crate::test_src::own_code(include_str!("cluster.rs"));
        let handler = crate::test_src::fn_body(&code, "async fn node_heartbeat(");
        assert_eq!(handler.matches("heartbeat_body(").count(), 1, "one decode");
        assert!(handler.contains("heartbeat_body(&raw, content_type, encoding)")
            && handler.contains("header::CONTENT_TYPE")
            && handler.contains("header::CONTENT_ENCODING"),
            "the decode reads the request's own Content-Type and Content-Encoding");
        for wholesale in ["body.as_object()", "Json(body)", "GzDecoder", "read_capped("] {
            assert!(!handler.contains(wholesale), "node_heartbeat must not contain `{wholesale}`");
        }
        let decode = handler.find("heartbeat_body(").unwrap();
        let first_read = handler.find("carry_load(").expect("the first key read");
        assert!(decode < first_read, "the body is decoded before any key is read");
    }

    /// One size rule: JSON of exactly the cap is read, one byte more is the
    /// same 413, plain or gzip. Asserted directly at the boundary.
    #[test]
    fn plain_and_gzip_share_one_cap_at_the_exact_boundary() {
        let at = json_of_len(MAX_HEARTBEAT_BODY);
        let over = json_of_len(MAX_HEARTBEAT_BODY + 1);
        assert!(hb(&at, None).is_ok(), "plain at the cap");
        assert!(hb(&gz(&at), Some("gzip")).is_ok(), "gzip decoding to the cap");
        let plain = hb(&over, None).unwrap_err();
        let gzip = hb(&gz(&over), Some("gzip")).unwrap_err();
        assert_eq!(plain.status(), axum::http::StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(plain, gzip, "the same 413, same message, whichever the encoding");
        assert!(plain.message().contains(&MAX_HEARTBEAT_BODY.to_string()), "the 413 names the cap: {}", plain.message());
    }

    /// The decoder never reads past cap + 1 bytes, whatever the stream holds.
    /// Asserted by counting what the reader handed over, so a decoder that
    /// expanded everything and only then compared sizes is caught here.
    #[test]
    fn the_decoder_reads_at_most_one_byte_past_the_cap() {
        struct Counted<R> { inner: R, given: std::rc::Rc<std::cell::Cell<u64>> }
        impl<R: Read> Read for Counted<R> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let n = self.inner.read(buf)?;
                self.given.set(self.given.get() + n as u64);
                Ok(n)
            }
        }
        let cap = MAX_HEARTBEAT_BODY;
        let given = std::rc::Rc::new(std::cell::Cell::new(0u64));
        // 4x the cap available: an unbounded read would take all of it.
        let src = Counted { inner: std::io::repeat(0).take(4 * cap as u64), given: given.clone() };
        assert!(matches!(read_capped(src, cap), Err(BeatBodyRefusal::TooLarge(_))));
        assert_eq!(given.get(), cap as u64 + 1, "read exactly cap + 1 bytes, no more");

        // The gzip path goes through it: a bomb (16 MiB of zeros, ~16 KiB on
        // the wire) is the 413, and an endless gzip stream still returns.
        let bomb = gz(&vec![0u8; 16 << 20]);
        assert!(bomb.len() < 1 << 20, "precondition: the bomb is small on the wire ({} bytes)", bomb.len());
        assert!(matches!(hb(&bomb, Some("gzip")), Err(BeatBodyRefusal::TooLarge(_))));
        let endless = flate2::read::GzEncoder::new(std::io::repeat(0), flate2::Compression::fast());
        assert!(matches!(read_capped(flate2::read::GzDecoder::new(endless), cap), Err(BeatBodyRefusal::TooLarge(_))));
        let own = crate::test_src::own_code(include_str!("cluster.rs"));
        let def = crate::test_src::fn_body(&own, "fn heartbeat_body(");
        assert!(def.contains("read_capped(flate2::read::GzDecoder::new(raw), MAX_HEARTBEAT_BODY)"), "the gzip arm is capped");
    }

    /// Margin: a measured beat is 5.7-9.7 KB. The largest plausible beat
    /// (8 backends, 40 models, every optional section) is 36.2 KiB, the cap
    /// 256 KiB: margin 7.1x. Measured in node-agent-go payload_size_test.go
    /// (TestLargestPlausibleBeatIsFarUnderTheCap, which fails at a quarter of
    /// this cap); this pins the number that test asserts against.
    #[test]
    fn the_cap_256kib_is_7x_the_largest_plausible_beat_36kib() {
        assert_eq!(MAX_HEARTBEAT_BODY, 256 * 1024, "the agent test asserts against this same number");
    }

    #[test]
    fn refusals_are_statuses_the_agent_falls_back_on() {
        let bad = hb(b"\x1f\x8bnot really gzip", Some("gzip")).unwrap_err();
        assert_eq!(bad.status(), axum::http::StatusCode::BAD_REQUEST);
        let not_json = hb(&gz(b"not json"), Some("gzip")).unwrap_err();
        assert_eq!(not_json.status(), axum::http::StatusCode::BAD_REQUEST);
        let br = hb(b"{}", Some("br")).unwrap_err();
        assert_eq!(br.status(), axum::http::StatusCode::UNSUPPORTED_MEDIA_TYPE);
        // The agent (beatgzip.go encodingRefused) re-sends plain on exactly these.
        for r in [bad, not_json, br] {
            assert!([400u16, 413, 415].contains(&r.status().as_u16()));
        }
        assert_eq!(HEARTBEAT_ACCEPT_ENCODING, &["gzip"]);
    }

    /// Auth before decode. The token is verified by `require_any_auth` over
    /// the RAW (compressed) bytes, which never decodes anything; the only
    /// decode is in the handler, behind that layer. So a bomb under a bad
    /// token is a 401 from the layer, never a 413 from the decoder.
    #[tokio::test]
    async fn an_unauthenticated_gzip_bomb_is_401_before_any_decode() {
        let bomb = gz(&vec![0u8; 16 << 20]);
        // The layer buffers the raw body up to MAX_SIGNED_BODY: the bomb fits,
        // so the layer's answer is the token verdict, not a size refusal.
        assert!(bomb.len() < crate::cluster_token_v2::MAX_SIGNED_BODY);
        let nonce = "f11a0000000000000000000000000001";
        let forged = crate::cluster_token_v2::sign("not-the-fleet-secret", "POST", URI, &bomb, "host7", NOW, nonce).unwrap();
        assert_eq!(crate::cluster_token_v2::verify_and_spend(None, SECRET, &forged, "POST", URI, &bomb, NOW).await, None,
            "a bad token over a gzip bomb is a 401 from the layer");

        // The agent signs the bytes AS SENT: a token over the compressed body
        // verifies; one over the decoded JSON does not describe the wire.
        let plain = serde_json::to_vec(&beat()).unwrap();
        let wire = gz(&plain);
        let good = crate::cluster_token_v2::sign(SECRET, "POST", URI, &wire, "host7", NOW, "f11a0000000000000000000000000002").unwrap();
        assert_eq!(crate::cluster_token_v2::verify_and_spend(None, SECRET, &good, "POST", URI, &wire, NOW).await.as_deref(), Some("host7"));
        let over_plain = crate::cluster_token_v2::sign(SECRET, "POST", URI, &plain, "host7", NOW, "f11a0000000000000000000000000003").unwrap();
        assert_eq!(crate::cluster_token_v2::verify_and_spend(None, SECRET, &over_plain, "POST", URI, &wire, NOW).await, None);

        // Structure: the auth module never decodes a body; the heartbeat
        // route is not one the middleware lets through without a credential;
        // the decoder runs only in `heartbeat_body`, called only by the handler,
        // and the cluster router is mounted under the auth layer.
        let auth = crate::test_src::own_code(include_str!("../auth.rs"));
        for d in ["GzDecoder", "heartbeat_body", "read_capped", "flate2"] {
            assert!(!auth.contains(d), "auth.rs must not decode bodies (`{d}`)");
        }
        assert!(!crate::auth::passes_without_bearer_check(URI, false, false));
        assert!(!crate::auth::passes_without_bearer_check(URI, false, true));
        let own = crate::test_src::own_code(include_str!("cluster.rs"));
        assert_eq!(own.matches("heartbeat_body(").count(), 2, "its definition and the one call in node_heartbeat");
        assert_eq!(own.matches("GzDecoder::new(").count(), 1, "one decoder, inside heartbeat_body");
        let routes = crate::test_src::own_code(include_str!("mod.rs"));
        let core = crate::test_src::fn_body(&routes, "fn core_router(");
        assert!(core.contains(".merge(cluster::router())"));
        let build = crate::test_src::fn_body(&routes, "fn build_router(");
        assert!(build.contains("core_router()") && build.contains("crate::auth::require_any_auth"),
            "the cluster routes are served under the auth layer");
    }
}

#[cfg(test)]
mod chat_context_detail_tests {
    use super::{chat_context_rows, chat_contexts_map, chat_windows_map};
    use serde_json::json;

    /// fa's one-box node: 16 GB, gemma4:e2b running at Ollama's 4,096 default.
    fn record() -> serde_json::Value {
        json!({"ram_gb": 15.6, "mem_used_gb": 9.4,
            "model_stats": [{"name": "gemma4:e2b", "size_bytes": 4_600_000_000u64, "context_length": 131072, "running_context": 4096}]})
    }

    /// i802: one row per running Ollama chat placement, decided by
    /// chat_context::decide; other backends, roles and stopped rows are not
    /// listed, and a model nothing declares a context for is listed undecided.
    #[test]
    fn rows_list_each_running_ollama_chat_model_with_the_decided_context() {
        let placements = vec![
            json!({"backend": "ollama", "role": "chat", "model": "gemma4:e2b", "env": {"OLLAMA_CONTEXT_LENGTH": "32768"}, "desired_state": "running"}),
            json!({"backend": "ollama", "role": "chat", "model": "gemma4:e2b", "env": {}, "desired_state": "running"}),
            json!({"backend": "ollama", "role": "embed", "model": "harrier", "env": {}, "desired_state": "running"}),
            json!({"backend": "vllm", "role": "chat", "model": "org/gemma", "env": {}, "desired_state": "running"}),
            json!({"backend": "ollama", "role": "chat", "model": "old:7b", "env": {}, "desired_state": "stopped"}),
            json!({"backend": "ollama", "role": "chat", "model": "qwen3:4b", "env": {}, "desired_state": "running"}),
        ];
        let rows = chat_context_rows(&placements, &record(), 0, (false, None));
        assert_eq!(rows.len(), 2, "{rows:?}");
        let r = &rows[0];
        let specs: Vec<crate::placement_fit::Spec> = placements.iter().filter_map(crate::placement_fit::spec_from_json).collect();
        let d = crate::chat_context::decide("ollama", &placements[0]["env"], "gemma4:e2b", &record(), 0, &specs, false).expect("decided");
        assert_eq!(r["model"], json!("gemma4:e2b"));
        assert_eq!(r["running"], json!(4096));
        assert_eq!(r["decided"], json!(d.tokens));
        assert_eq!(r["declared"], json!(d.declared));
        assert_eq!(r["source"], json!(d.source));
        assert_eq!(r["slots"], json!(d.slots));
        assert_eq!(r["ceiling"], json!(131072));
        let q = &rows[1];
        assert_eq!(q["model"], json!("qwen3:4b"));
        assert!(q["decided"].is_null() && q["running"].is_null() && q["ceiling"].is_null(), "{q}");

        assert_eq!(chat_contexts_map(&rows), Some(json!({"gemma4:e2b": d.tokens})), "decided rows only");
        let profile = chat_context_rows(&placements[5..], &record(), 16384, (false, None));
        assert_eq!(profile[0]["declared"], json!(16384), "the tier profile's context declares it");
        assert!(chat_contexts_map(&chat_context_rows(&placements[2..5], &record(), 16384, (false, None))).is_none(), "nothing decided: the key is omitted");
    }

    /// i1411: a running vLLM or llama.cpp chat placement ships its engine
    /// window (the key, the slots, the model's ceiling), the gateway's own
    /// reading; an Ollama, an embed row, a stopped row and an engine with no
    /// readable window ship none; with none, the key is omitted.
    #[test]
    fn chat_windows_carry_the_engine_window_of_llamacpp_and_vllm_chats() {
        let placements = vec![
            json!({"backend": "llamacpp", "role": "chat", "model": "Llama-3.2-3B-Instruct-Q4_K_M.gguf", "env": {"N_CTX": "4096"}, "desired_state": "running"}),
            json!({"backend": "vllm", "role": "chat", "model": "org/windowed", "env": {"VLLM_MAX_MODEL_LEN": 8192}, "desired_state": "running"}),
            json!({"backend": "llamacpp", "role": "chat", "model": "slots.gguf", "env": {"N_CTX": 8192, "N_PARALLEL": 2}, "desired_state": "running"}),
            json!({"backend": "ollama", "role": "chat", "model": "gemma4:e2b", "env": {"OLLAMA_CONTEXT_LENGTH": "32768"}, "desired_state": "running"}),
            json!({"backend": "llamacpp", "role": "embed", "model": "embedder.gguf", "env": {"N_CTX": 512}, "desired_state": "running"}),
            json!({"backend": "llamacpp", "role": "chat", "model": "old.gguf", "env": {"N_CTX": 2048}, "desired_state": "stopped"}),
            json!({"backend": "llamacpp", "role": "chat", "model": "nothing.gguf", "env": {}, "desired_state": "running"}),
        ];
        let map = chat_windows_map(&placements, &record(), 0).expect("some windows");
        assert_eq!(
            map,
            json!({"Llama-3.2-3B-Instruct-Q4_K_M.gguf": 4096, "org/windowed": 8192, "slots.gguf": 4096}),
            "N_CTX not the global window; slots divide it; Ollama, embed, stopped and unreadable rows ship none"
        );
        // With the profile's context, an engine that sets none gets it (as chat_window does at the gateway).
        let with_profile = chat_windows_map(&placements[6..], &record(), 16384).expect("the profile declares it");
        assert_eq!(with_profile, json!({"nothing.gguf": 16384}));
        // One model placed twice on a node: the smaller window is the one that holds.
        let twice = vec![
            json!({"backend": "llamacpp", "role": "chat", "model": "twice.gguf", "env": {"N_CTX": 8192}, "desired_state": "running"}),
            json!({"backend": "llamacpp", "role": "chat", "model": "twice.gguf", "env": {"N_CTX": 4096}, "desired_state": "running"}),
        ];
        assert_eq!(chat_windows_map(&twice, &record(), 0), Some(json!({"twice.gguf": 4096})));
        assert_eq!(chat_windows_map(&[twice[1].clone(), twice[0].clone()], &record(), 0), Some(json!({"twice.gguf": 4096})), "whichever order");
        assert!(chat_windows_map(&placements[3..6], &record(), 16384).is_none(), "nothing to ship: the key is omitted");
        assert!(chat_windows_map(&[], &record(), 16384).is_none());
    }

    /// desired-config sends both: the detail for `noo cluster show` and the
    /// map for the agent, the map only when something is decided.
    #[test]
    fn desired_config_carries_the_detail_and_the_map_only_when_decided() {
        let own = crate::test_src::own_code(include_str!("cluster.rs"));
        let body = crate::test_src::fn_body(&own, "async fn desired_config_get(");
        assert!(body.contains("chat_context_rows(&placement_json, &record, profile_context, stack)"), "computed from the placements served");
        assert!(body.contains("\"chat_context_detail\": chat_context_detail,"));
        assert!(body.contains("if let Some(map) = chat_contexts \u{7b}\n        body[\"chat_contexts\"] = map;"), "only Some sets the key");
        assert!(body.contains("chat_windows_map(&placement_json, &record, profile_context)"), "the engine windows come from the same placements and profile context");
        assert!(body.contains("body[\"chat_windows\"] = map;"), "only Some sets the key");
    }
}

#[cfg(test)]
mod agent_url_tests {
    //! A node's agent_url must be https on an explicit port at its registered
    //! address: one test per check.
    use super::{acceptable_agent_url, apply_agent_url};
    use serde_json::json;

    #[test]
    fn a_node_agent_url_at_its_registered_address_is_accepted() {
        assert!(acceptable_agent_url("https://100.64.0.5:8081", "100.64.0.5").is_ok());
        assert!(acceptable_agent_url("https://100.64.0.5:8082/", "100.64.0.5").is_ok(), "a second agent on the same host");
        assert!(acceptable_agent_url("https://[fd7a:115c::1]:8081", "fd7a:115c::1").is_ok());
    }

    #[test]
    fn a_node_agent_url_must_be_https() {
        assert_eq!(acceptable_agent_url("http://100.64.0.5:8081", "100.64.0.5"), Err("it is not https"));
    }

    #[test]
    fn a_node_agent_url_must_name_the_registered_address() {
        assert_eq!(acceptable_agent_url("https://100.64.0.6:8081", "100.64.0.5"), Err("its host is not the node's registered address"));
        assert_eq!(acceptable_agent_url("https://node-1.tail:8081", "100.64.0.5"), Err("its host is not an IP address"));
    }

    #[test]
    fn a_node_agent_url_must_name_its_port() {
        assert_eq!(acceptable_agent_url("https://100.64.0.5", "100.64.0.5"), Err("it names no port"));
    }

    #[test]
    fn a_node_agent_url_carries_no_user_info_path_query_or_fragment() {
        for bad in ["https://u:p@100.64.0.5:8081", "https://100.64.0.5:8081/api", "https://100.64.0.5:8081/?x=1", "https://100.64.0.5:8081/#f"] {
            assert_eq!(acceptable_agent_url(bad, "100.64.0.5"), Err("it carries user info, a path, a query or a fragment"), "{bad}");
        }
    }

    #[test]
    fn a_node_agent_url_needs_a_dialable_registered_address() {
        for ip in ["", "127.0.0.1", "169.254.169.254", "not-an-ip"] {
            assert!(acceptable_agent_url("https://127.0.0.1:8081", ip).is_err(), "{ip:?}");
        }
    }

    #[test]
    fn a_heartbeat_agent_url_is_stored_only_when_it_fits_and_a_refusal_is_recorded() {
        let mut data = json!({"ip_address": "100.64.0.5"});
        apply_agent_url(&mut data, Some("https://100.64.0.5:8081"), "n1");
        assert_eq!(data["agent_url"], "https://100.64.0.5:8081");
        assert!(data.get("agent_url_refused").is_none());

        apply_agent_url(&mut data, Some("https://10.9.9.9:8081"), "n1");
        assert_eq!(data["agent_url"], "https://100.64.0.5:8081", "a refused URL is not stored");
        assert_eq!(data["agent_url_refused"], "its host is not the node's registered address");

        apply_agent_url(&mut data, Some("https://100.64.0.5:8081"), "n1");
        assert!(data.get("agent_url_refused").is_none(), "a fitting URL clears the refusal");
    }

    #[test]
    fn a_stored_agent_url_that_no_longer_fits_the_address_is_removed() {
        let mut data = json!({"ip_address": "100.64.0.7", "agent_url": "https://100.64.0.5:8081"});
        apply_agent_url(&mut data, None, "n1");
        assert!(data.get("agent_url").is_none(), "{data}");
    }

    #[test]
    fn a_registration_stores_only_a_dialable_address() {
        use super::registered_ip;
        assert_eq!(registered_ip(&json!({"ip_address": "100.64.0.5"})), json!("100.64.0.5"));
        for bad in ["127.0.0.1", "169.254.169.254", "0.0.0.0", "node.example", ""] {
            assert!(registered_ip(&json!({"ip_address": bad})).is_null(), "{bad}");
        }
        let own = crate::test_src::own_code(include_str!("cluster.rs"));
        assert!(own.contains("\"ip_address\": registered_ip(&body),"), "the registration stores the address through registered_ip");
    }

    #[test]
    fn the_heartbeat_holds_agent_url_to_the_rule() {
        let own = crate::test_src::own_code(include_str!("cluster.rs"));
        assert!(own.contains("apply_agent_url(&mut data, body.get(\"agent_url\").and_then(|v| v.as_str()), &node_id);"), "the heartbeat stores agent_url through apply_agent_url");
        assert!(!own.contains("data[\"agent_url\"] = v.clone()"), "no unchecked copy of agent_url");
    }
}

#[cfg(test)]
mod backend_caps_carry_tests {
    /// A node's `backend_caps` (its backend containers' capability set and
    /// what it refused) is carried onto the record by both the heartbeat and
    /// the registration, as `data_roots` is, so `noo cluster verify` can read it.
    #[test]
    fn both_beats_carry_backend_caps_onto_the_record() {
        let own = crate::test_src::own_code(include_str!("cluster.rs"));
        assert_eq!(own.matches("carry_reported(&mut data, &body, \"backend_caps\");").count(), 2, "heartbeat and registration both carry it");
    }
}

#[cfg(test)]
mod node_local_carry_tests {
    /// A node's `node_local` report (its own declarations file: what it
    /// declares and what it refused) is carried onto the record by both the
    /// heartbeat and the registration, so `noo cluster verify` can list it.
    #[test]
    fn both_beats_carry_node_local_onto_the_record() {
        let own = crate::test_src::own_code(include_str!("cluster.rs"));
        assert_eq!(own.matches("carry_reported(&mut data, &body, \"node_local\");").count(), 2);
    }
}

#[cfg(test)]
mod vllm_compute_floor_tests {
    use super::*;

    fn cuda(vram_gb: f64, cap: Option<&str>) -> CapabilityManifest {
        CapabilityManifest {
            gpu_api: "cuda".into(),
            vram_gb,
            gpu_compute_cap: cap.map(str::to_string),
            ..CapabilityManifest::default()
        }
    }

    /// The placement advice never recommends vLLM on a GPU below the vLLM
    /// image's compute floor (a 24 GB P40 is compute 6.1): it recommends what
    /// a smaller CUDA node gets, and says why. Unknown is not recommended either:
    /// advice recommends only what is known to run.
    #[test]
    fn vllm_is_not_planned_below_the_compute_floor() {
        let low = plan_placement(&cuda(24.0, Some("6.1")), None);
        assert_eq!(low.backend, "llamacpp", "{}", low.reason);
        assert!(low.reason.contains("6.1") && low.reason.contains(VLLM_MIN_COMPUTE_CAP) && low.reason.contains("CUDA 13.0"), "{}", low.reason);
        let unknown = plan_placement(&cuda(24.0, None), None);
        assert_eq!(unknown.backend, "llamacpp", "unknown is not recommended: {}", unknown.reason);
        assert!(unknown.reason.contains("unknown"), "{}", unknown.reason);
        assert_eq!(plan_placement(&cuda(24.0, Some("8.6")), None).backend, "vllm");
        assert_eq!(plan_placement(&cuda(24.0, Some("7.5")), None).backend, "vllm", "the floor itself is usable");
        assert_eq!(plan_placement(&cuda(24.0, Some("10.0")), None).backend, "vllm", "compared as numbers");
        assert_eq!(plan_placement(&cuda(8.0, Some("8.6")), None).backend, "llamacpp", "the VRAM rule still applies");
        let forced = plan_placement(&cuda(24.0, Some("6.1")), Some("vllm"));
        assert!(forced.warnings.iter().any(|w| w.contains("override=vllm") && w.contains("6.1")), "{:?}", forced.warnings);
    }

    /// A vLLM placement's GPU ask (`--gpus N`, env GPU_COUNT) is judged at
    /// place time: a bad count, a tensor-parallel size that disagrees, and more
    /// cards than the heartbeat shows are refused (--force places with a
    /// warning); no ask, a stop, another backend and an unreported card count
    /// are not judged. The place route runs it.
    #[test]
    fn a_vllm_gpu_count_is_judged_against_the_nodes_cards_at_place_time() {
        let two = json!({"gpu_count": 2, "gpu_vram_gb": [24.0, 24.0]});
        let one = json!({"gpu_count": 1, "gpu_vram_gb": [24.0]});
        let ask = |n: Value| json!({"GPU_COUNT": n});
        let judge = |env: &Value, node: &Value, force: bool| validate_vllm_gpus("node-a", "vllm", "running", Some(env), node, force);
        assert_eq!(judge(&ask(json!("2")), &two, false), Ok(None), "two cards asked of two");
        assert_eq!(judge(&ask(json!(2)), &two, false), Ok(None), "a JSON number is a count too");
        assert_eq!(judge(&ask(json!("1")), &one, false), Ok(None));
        let e = judge(&ask(json!("2")), &one, false).unwrap_err();
        assert!(e.contains("node-a") && e.contains("2 GPUs") && e.contains("1 NVIDIA card") && e.contains("--gpus 1") && e.contains("--force"), "{e}");
        let w = judge(&ask(json!("2")), &one, true).unwrap().expect("forced: a warning, not a refusal");
        assert!(w.contains("forced") && w.contains("will not start it on fewer"), "{w}");
        for bad in [json!("0"), json!("two"), json!("-1"), json!("1.5"), json!(0), json!(true)] {
            let e = judge(&ask(bad.clone()), &two, false).unwrap_err();
            assert!(e.contains("GPU_COUNT must be a whole number"), "{bad}: {e}");
        }
        let both = json!({"GPU_COUNT": "2", "TENSOR_PARALLEL_SIZE": "2"});
        assert_eq!(judge(&both, &two, false), Ok(None), "an explicit size equal to the count is fine");
        let apart = json!({"GPU_COUNT": "2", "TENSOR_PARALLEL_SIZE": "4"});
        assert!(judge(&apart, &two, false).unwrap_err().contains("disagrees"));
        // Not judged: no ask, an empty ask, a node that reports no cards, a stop, another backend, no env sent.
        assert_eq!(judge(&json!({}), &one, false), Ok(None));
        assert_eq!(judge(&ask(json!("")), &one, false), Ok(None));
        assert_eq!(judge(&ask(json!("4")), &json!({}), false), Ok(None), "unknown is not none");
        assert_eq!(validate_vllm_gpus("node-a", "vllm", "stopped", Some(&ask(json!("4"))), &one, false), Ok(None));
        assert_eq!(validate_vllm_gpus("node-a", "ollama", "running", Some(&ask(json!("4"))), &one, false), Ok(None));
        assert_eq!(validate_vllm_gpus("node-a", "vllm", "running", None, &one, false), Ok(None));
        let own = crate::test_src::own_code(include_str!("cluster.rs"));
        let put = crate::test_src::fn_body(&own, "async fn placement_put(");
        assert!(put.contains("gpu_warning = validate_vllm_gpus(&node_id, &backend, &desired, body.env.as_ref(), &node, body.force)"), "the place route checks the GPU ask");
        assert!(put.contains("fit_warnings.extend(gpu_warning);"), "and its warning reaches the answer");
    }

    /// Placing vLLM on a node KNOWN to be below the floor is refused, naming
    /// the node, its compute capability, the floor and the alternative; at or
    /// above it, a stopped placement, or another backend is not judged. The
    /// place and fit routes both run the check.
    #[test]
    fn placing_vllm_below_the_compute_floor_is_refused() {
        let p40 = json!({"gpu_compute_cap": "6.1", "vram_gb": 24.0});
        let e = validate_vllm_compute("node-a", "vllm", "running", &p40).unwrap_err();
        assert!(e.contains("node-a") && e.contains("compute 6.1") && e.contains("7.5+") && e.contains("noo cluster place node-a ollama"), "{e}");
        assert!(validate_vllm_compute("node-a", "vllm-secondary", "running", &p40).is_err());
        assert_eq!(validate_vllm_compute("node-a", "vllm", "running", &json!({"gpu_compute_cap": "8.6"})), Ok(None));
        assert_eq!(validate_vllm_compute("node-a", "vllm", "stopped", &p40), Ok(None), "stopping is never refused");
        assert_eq!(validate_vllm_compute("node-a", "ollama", "running", &p40), Ok(None), "ollama runs on this GPU");
        let own = crate::test_src::own_code(include_str!("cluster.rs"));
        let put = crate::test_src::fn_body(&own, "async fn placement_put(");
        assert!(put.contains("compute_warning = validate_vllm_compute(&node_id, &backend, &desired, &node)"), "the place route checks the floor");
        let fit = crate::test_src::fn_body(&own, "async fn placement_fit_post(");
        assert!(fit.contains("compute_warning = validate_vllm_compute(&node_id, &w.backend, \"running\", &node)"), "and so does fit");
    }

    /// A refusal rests on a known fact: a node that does not report its compute
    /// capability (an old agent, no heartbeat yet, nvidia-smi failed) is NOT
    /// refused; the place proceeds with exactly one warning saying the
    /// capability could not be read and what vLLM needs, carried in the place
    /// and fit answers' `warnings`.
    #[test]
    fn placing_vllm_with_an_unknown_compute_cap_proceeds_with_a_warning() {
        let w = validate_vllm_compute("node-a", "vllm", "running", &json!({"vram_gb": 24.0}))
            .expect("unknown is not refused")
            .expect("one warning");
        assert!(w.contains("node-a") && w.contains("could not be read") && w.contains("vLLM v0.25.0") && w.contains("7.5+"), "{w}");
        let unparsable = validate_vllm_compute("node-a", "vllm", "running", &json!({"gpu_compute_cap": "eight"}));
        assert!(matches!(unparsable, Ok(Some(_))), "unparsable is unknown: {unparsable:?}");
        let own = crate::test_src::own_code(include_str!("cluster.rs"));
        let put = crate::test_src::fn_body(&own, "async fn placement_put(");
        assert!(put.contains("let mut fit_warnings: Vec<String> = compute_warning.into_iter().collect();"), "the place answer carries it");
        let fit = crate::test_src::fn_body(&own, "async fn placement_fit_post(");
        assert!(fit.contains("ws.push(json!(w));"), "and the fit answer");
    }
}

#[cfg(test)]
mod image_space_tests {
    use super::*;

    const CUDA: &str = "reg.example/acme/llamacpp-cuda:v1";
    const TAR: u64 = 2_600_000_000;
    const UNPACKED: u64 = 4_000_000_000;
    /// TAR + the agent's estimate (2 × TAR, larger than TAR + 2 GiB and than
    /// UNPACKED) + 512 MiB. node-agent-go TestImageLoadNeedFixedExample pins
    /// the agent to the same number.
    const NEED: u64 = 8_336_870_912;

    fn cuda(unpacked: Option<u64>) -> ImageSpaceFacts {
        ImageSpaceFacts { image: CUDA.into(), image_id: Some("sha256:cuda".into()), tar_bytes: Some(TAR), unpacked_bytes: unpacked }
    }

    /// A node whose agent inspected the CUDA ref and does not hold it.
    fn node(free: u64) -> Value {
        json!({"image_store_free_bytes": free, "held_images": {"reg.example/acme/llamacpp-cuda:v1": false}})
    }

    /// The tenths of a GB written right after `pat` in `msg` ("8.6" → 86).
    fn gbs_after(msg: &str, pat: &str, n: usize) -> Vec<u64> {
        let tail = msg.split_once(pat).unwrap_or_else(|| panic!("no {pat:?} in {msg}")).1;
        tail.split(|c: char| !(c.is_ascii_digit() || c == '.'))
            .filter(|t| t.contains('.') && t.chars().next().is_some_and(|c| c.is_ascii_digit()))
            .take(n)
            .map(|t| {
                let (whole, tenth) = t.split_once('.').unwrap();
                whole.parse::<u64>().unwrap() * 10 + tenth.parse::<u64>().unwrap()
            })
            .collect()
    }

    /// The need is the agent's same-filesystem formula: tar + load + 512 MiB,
    /// the load being the unpacked size or the agent's estimate when larger.
    #[test]
    fn the_need_formula_is_the_agents() {
        let n = image_space_need(TAR, UNPACKED);
        assert_eq!(agent_image_load_estimate(TAR), 5_200_000_000, "2 × the tar beats the tar + 2 GiB");
        assert_eq!((n.tar, n.unpacked, n.load, n.margin), (TAR, UNPACKED, 5_200_000_000, 512 << 20));
        assert_eq!(n.total, NEED);
        assert_eq!(n.total, TAR + agent_image_load_estimate(TAR) + IMAGE_SPACE_MARGIN, "what the agent's own check needs");
        // An image that unpacks to more than the estimate: its real size.
        let big = image_space_need(1 << 30, 5 << 30);
        assert_eq!((big.load, big.total), (5 << 30, 6_979_321_856));
        // A small tar: the tar + 2 GiB arm.
        assert_eq!(agent_image_load_estimate(1 << 30), 3 << 30);
    }

    /// NotHeld and known short: refused, naming the node, that it does not
    /// hold the image, the numbers and noo's reclaim before anything else;
    /// exactly enough passes.
    #[test]
    fn a_known_shortfall_on_a_node_without_the_image_is_refused() {
        let e = validate_image_space("node_a", "llamacpp", true, Some("m.gguf"), &cuda(Some(UNPACKED)), &node(7_100_000_000)).unwrap_err();
        assert!(e.starts_with("node_a has 7.1 GB free in its image store and does not hold reg.example/acme/llamacpp-cuda:v1, which needs about"), "{e}");
        let reclaim = e.find("noo autonomy decisions -l disk_watermark").expect("the reclaim preview");
        assert!(e.contains("noo autonomy live disk_watermark") && e.contains("docs/operating/disk-and-images.md"), "{e}");
        let cpu = e.find("noo cluster place node_a llamacpp m.gguf --on cpu").expect("the cpu alternative");
        assert!(reclaim < cpu, "noo's reclaim first: {e}");
        assert!(!e.contains("docker "), "never a raw docker command: {e}");
        assert!(e.contains("--force"), "{e}");
        let need = image_space_need(TAR, UNPACKED).total;
        assert_eq!(validate_image_space("node_a", "llamacpp", true, None, &cuda(Some(UNPACKED)), &node(need)), Ok(None), "exactly enough fits");
        assert_eq!(validate_image_space("node_a", "llamacpp", true, None, &cuda(Some(UNPACKED)), &node(need - 1)).map_err(|_| ()), Err(()));
    }

    /// The refusal's numbers add up: the total shown is tar + unpacked +
    /// margin as shown, each a part rounded up to 0.1 GB, and the free figure
    /// shown is below it. (A tar whose parts round up by more than the total
    /// does, so a total rounded on its own would not add up.)
    #[test]
    fn the_refusals_numbers_add_up() {
        let need = image_space_need(2_650_000_000, UNPACKED);
        let e = image_space_refusal("node_a", None, CUDA, 7_100_000_000, &need);
        let parts = gbs_after(&e, "needs about ", 4);
        let [total, tar, unpacked, margin] = parts[..] else { panic!("{e}") };
        assert_eq!(total, tar + unpacked + margin, "{e}");
        assert_eq!((tar, unpacked, margin), (27, 53, 6), "each part rounded up: {e}");
        let free = gbs_after(&e, "node_a has ", 1)[0];
        assert_eq!(free, 71, "{e}");
        assert!(free < total, "{e}");
        assert!(e.contains("<model>"), "no model named: a placeholder: {e}");
    }

    /// Whether the node holds the image is unknown (no `held_images` for the
    /// ref: an older agent, or another release tag) and it is short: a
    /// warning with the numbers, never a refusal.
    #[test]
    fn an_unknown_holding_and_a_shortfall_warns_with_the_numbers() {
        for n in [json!({"image_store_free_bytes": 7_100_000_000u64}), json!({"image_store_free_bytes": 7_100_000_000u64, "held_images": {"reg.example/acme/llamacpp-cuda:v0": false}})] {
            let w = validate_image_space("node_a", "llamacpp", true, None, &cuda(Some(UNPACKED)), &n)
                .expect("unknown is not refused")
                .expect("one warning");
            assert!(w.contains("node_a has 7.1 GB free") && w.contains("needs about 8.4 GB") && w.contains("whether the node already holds it is unknown"), "{w}");
            assert!(w.contains("held_images") && w.contains("noo autonomy decisions -l disk_watermark"), "{w}");
        }
    }

    /// An agent that does not report the free key (older than this release,
    /// or its disks unreadable) is unknown: a warning, never a refusal, and
    /// never read as 0 free.
    #[test]
    fn an_agent_without_the_key_warns_and_places() {
        let w = validate_image_space("node_a", "llamacpp", true, None, &cuda(Some(UNPACKED)), &json!({"vram_gb": 8.0, "held_images": {"reg.example/acme/llamacpp-cuda:v1": false}}))
            .expect("unknown is not refused")
            .expect("one warning");
        assert!(w.contains("node_a") && w.contains("image_store_free_bytes") && w.contains("unknown"), "{w}");
    }

    /// No unpacked size recorded (staged by an older noo): unknown, a warning
    /// naming the restage, never a guessed ratio standing in for it.
    #[test]
    fn an_unknown_unpacked_size_warns_and_places() {
        let w = validate_image_space("node_a", "llamacpp", true, None, &cuda(None), &node(1 << 30))
            .expect("unknown is not refused")
            .expect("one warning");
        assert!(w.contains("unpacked size was not recorded") && w.contains("noo cluster sync-images node_a -i reg.example/acme/llamacpp-cuda:v1"), "{w}");
        let no_tar = ImageSpaceFacts { tar_bytes: None, ..cuda(Some(UNPACKED)) };
        assert!(matches!(validate_image_space("node_a", "llamacpp", true, None, &no_tar, &node(1 << 30)), Ok(Some(_))));
    }

    /// A node that holds the CUDA image moves no tar: no check, however
    /// short. Held is `held_images[ref] == true`, or an `image_sources` row
    /// with the staged image ID (under any tag: the agent retags) or, when an
    /// ID is unknown, the same ref (a digest-pinned one included). The same
    /// ref at ANOTHER image ID is not held by that row.
    #[test]
    fn a_node_already_holding_the_cuda_image_is_not_checked() {
        assert_eq!(node_holds_image(&json!({"held_images": {"reg.example/acme/llamacpp-cuda:v1": true}}), CUDA, Some("sha256:cuda")), Holding::Held);
        assert_eq!(node_holds_image(&json!({"held_images": {"reg.example/acme/llamacpp-cuda:v1": false}}), CUDA, Some("sha256:cuda")), Holding::NotHeld);
        assert_eq!(node_holds_image(&json!({}), CUDA, Some("sha256:cuda")), Holding::Unknown);
        let short = |held: Value, rows: Value| json!({"image_store_free_bytes": 1u64 << 20, "held_images": held, "image_sources": rows});
        let check = |n: Value| validate_image_space("node_a", "llamacpp", true, None, &cuda(Some(UNPACKED)), &n);
        assert_eq!(check(short(json!({"reg.example/acme/llamacpp-cuda:v1": true}), json!([]))), Ok(None), "held_images says held");
        let not = || json!({"reg.example/acme/llamacpp-cuda:v1": false});
        assert_eq!(check(short(not(), json!([{"image": CUDA, "source": "rail", "image_id": "sha256:cuda"}]))), Ok(None), "same ref, same id");
        assert_eq!(check(short(not(), json!([{"image": "reg.example/acme/llamacpp-cuda:v0", "source": "rail", "image_id": "sha256:cuda"}]))), Ok(None), "same id, another tag");
        assert_eq!(check(short(not(), json!([{"image": CUDA, "source": "local"}]))), Ok(None), "same ref, no id reported");
        assert_eq!(check(short(not(), json!([{"image": format!("{CUDA}@sha256:{}", "d".repeat(64)), "source": "rail"}]))), Ok(None), "a digest-pinned ref");
        assert_ne!(check(short(not(), json!([{"image": CUDA, "source": "rail", "image_id": "sha256:older"}]))), Ok(None), "same ref, another id: a pull");
        assert_ne!(check(short(not(), json!([{"image": "reg.example/acme/llamacpp:v1", "source": "rail", "image_id": "sha256:cpu"}]))), Ok(None), "the cpu image is not it");
        assert_ne!(check(short(not(), json!([]))), Ok(None), "none held: checked");
    }

    /// llama.cpp on cpu pulls the cpu image, and no other backend pulls the
    /// CUDA one: neither is judged, however short the node.
    #[test]
    fn a_cpu_llamacpp_or_another_backend_is_not_checked() {
        assert_eq!(validate_image_space("node_a", "llamacpp", false, None, &cuda(Some(UNPACKED)), &node(0)), Ok(None), "llamacpp on cpu");
        for backend in ["ollama", "vllm", "harness"] {
            assert_eq!(validate_image_space("node_a", backend, true, None, &cuda(Some(UNPACKED)), &node(0)), Ok(None), "{backend}");
        }
    }

    /// The facts come from the store: the release's CUDA image for the node's
    /// arch, its tar's size on disk, and the image ID and unpacked size the
    /// staging index recorded (None from an index written before it was).
    #[test]
    fn the_facts_are_read_from_the_staging_index_and_the_store() {
        let dir = std::env::temp_dir().join(format!("noo-i1036-facts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let tar = crate::routes::artifacts::image_tar_gz_name(CUDA, "amd64");
        std::fs::write(dir.join(&tar), vec![0u8; 1234]).unwrap();
        let index = |unpacked: &str| {
            format!(r#"{{"release":{{"prefix":"reg.example/acme","tag":"v1"}},"images":[{{"ref":"{CUDA}","arch":"amd64","tar":"{tar}","image_id":"sha256:cuda"{unpacked}}}]}}"#)
        };
        std::fs::write(dir.join(crate::routes::artifacts::STAGED_INDEX), index(r#","unpacked_bytes":4000000000"#)).unwrap();
        let node = json!({"capabilities": {"arch": "amd64"}});
        let f = staged_image_space_facts(&dir, &node, "llamacpp", None, true).expect("the CUDA image is staged");
        assert_eq!((f.image.as_str(), f.image_id.as_deref(), f.tar_bytes, f.unpacked_bytes), (CUDA, Some("sha256:cuda"), Some(1234), Some(UNPACKED)));
        assert!(staged_image_space_facts(&dir, &node, "llamacpp", None, false).is_none(), "on cpu: the cpu image, not judged");
        assert!(staged_image_space_facts(&dir, &json!({}), "llamacpp", None, true).is_none(), "arch unknown");
        std::fs::write(dir.join(crate::routes::artifacts::STAGED_INDEX), index("")).unwrap();
        let old = staged_image_space_facts(&dir, &node, "llamacpp", None, true).expect("still staged");
        assert_eq!((old.tar_bytes, old.unpacked_bytes), (Some(1234), None), "an index from before: unknown, never guessed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The place route runs the check for a running llamacpp, reading the GPU
    /// the way the staging check does, and carries an unknown as a warning.
    #[test]
    fn the_place_route_runs_the_check() {
        let own = crate::test_src::own_code(include_str!("cluster.rs"));
        let put = crate::test_src::fn_body(&own, "async fn placement_put(");
        assert!(put.contains("let on_gpu = crate::placement_fit::llamacpp_runs_on_gpu(space_target, &node);"), "the GPU rule");
        assert!(put.contains("match validate_image_space(&node_id, &backend, on_gpu, body.model.as_deref(), &img, &node) {"), "the check");
        assert!(put.contains("Ok(Some(warning)) => fit_warnings.push(warning),"), "an unknown warns in the answer");
    }

    /// --force places past a known shortfall, the refusal kept as a warning;
    /// without it the shortfall is a 409.
    #[test]
    fn force_places_past_a_shortfall_with_a_warning() {
        let own = crate::test_src::own_code(include_str!("cluster.rs"));
        let put = crate::test_src::fn_body(&own, "async fn placement_put(");
        assert!(put.contains("Err(msg) if !body.force => return Err(AppError::Conflict(msg)),"), "a 409 without --force");
        assert!(put.contains("Err(msg) => fit_warnings.push(format!(\"forced past a disk shortfall: {msg}\")),"), "a warning with it");
    }
}

#[cfg(test)]
mod register_keeps_lanes_tests {
    //! An agent restart re-registers the node; the registration must keep the
    //! routing fields the node offered a second ago, or every chat to a class
    //! only it serves gets an instant 503 until its first beat.
    use super::{carry_stored, stored_for_carry, REGISTER_KEEPS_FROM_STORED};
    use crate::coordinator::classes::{
        build_table, first_beat_wait, node_facts_from_kv, select_with, DeclaredCandidate, DeclaredClass, Declarations, Refusal, Selection,
        FIRST_BEAT_MARGIN,
    };
    use serde_json::{json, Value};
    use std::time::Duration;

    fn decl() -> Declarations {
        Declarations {
            classes: vec![DeclaredClass {
                name: "fast".into(),
                candidates: vec![DeclaredCandidate { node_id: "node_a".into(), backend: "ollama".into(), model: Some("gemma4:12b".into()), degraded: false }],
                pool: false,
            }],
            aliases: vec![],
        }
    }

    /// The node's record as its last beat left it.
    fn stored(last: f64) -> Value {
        json!({
            "id": "node_a", "ip_address": "100.64.0.2", "status": "online", "last_heartbeat": last, "ts": last,
            "running_backends": {"ollama": "gemma4:12b"},
            "available_models": ["gemma4:12b"],
            "lanes": [{"backend": "ollama", "model": "gemma4:12b", "role": "chat", "state": "serving", "reason": ""}],
        })
    }

    /// The routing part of what `node_register_body` writes for `body`.
    fn registered(stored: Option<&Value>, body: &Value, now: f64) -> Value {
        let mut data = json!({"id": "node_a", "ip_address": "100.64.0.2", "status": "online", "running_backends": {}, "registered_at": now, "ts": now});
        let from = stored_for_carry(stored, "node_a", now);
        for &key in REGISTER_KEEPS_FROM_STORED {
            carry_stored(&mut data, from, body, key);
        }
        data
    }

    fn body() -> Value {
        json!({"node_id": "node_a", "hostname": "node_a"})
    }

    fn table(data: &Value, now: f64) -> crate::coordinator::classes::ClassTable {
        build_table(&[node_facts_from_kv("node_a", data, &[], now)], &[], &decl())
    }

    fn select_fast(data: &Value, now: f64) -> Result<Selection, Refusal> {
        select_with(&table(data, now), Some("fast"), None, false, &|_| false, &|_| 0, &|_| false)
    }

    #[test]
    fn a_re_registration_keeps_the_lanes_and_the_class_resolves_to_the_node() {
        let data = registered(Some(&stored(1000.0)), &body(), 1010.0);
        assert_eq!(data["lanes"], stored(1000.0)["lanes"], "the lanes the node offered a second ago");
        assert_eq!(data["running_backends"], json!({"ollama": "gemma4:12b"}));
        let sel = select_fast(&data, 1011.0).expect("a chat right after the re-registration is served");
        assert_eq!(sel.candidates[0].node_id, "node_a");
    }

    #[test]
    fn a_registration_with_no_stored_record_carries_nothing() {
        let data = registered(None, &body(), 1010.0);
        assert!(data.get("lanes").is_none(), "{data}");
        assert_eq!(data["running_backends"], json!({}));
        assert!(data.get("available_models").is_none(), "{data}");
        assert!(matches!(select_fast(&data, 1011.0), Err(Refusal::NoCandidates(_))));
    }

    #[test]
    fn an_old_or_foreign_stored_record_is_not_carried_and_the_body_wins() {
        // A node away longer than the carry window (not a restart).
        let data = registered(Some(&stored(1000.0)), &body(), 1000.0 + super::STORED_CARRY_MAX_AGE_SECS + 1.0);
        assert!(data.get("lanes").is_none(), "{data}");
        // A record under another id.
        let mut other = stored(1000.0);
        other["id"] = json!("node_b");
        assert!(registered(Some(&other), &body(), 1010.0).get("lanes").is_none());
        // What the registration itself says is never replaced.
        let b = json!({"node_id": "node_a", "lanes": []});
        assert_eq!(registered(Some(&stored(1000.0)), &b, 1010.0)["lanes"], json!([]));
    }

    #[test]
    fn a_just_registered_node_is_waited_for_and_an_old_one_is_not() {
        // Registered at 1000 with nothing to carry, no beat since: the
        // refusal is the registration's gap, held to the expected beat.
        let data = registered(None, &body(), 1000.0);
        let t = table(&data, 1005.0);
        assert_eq!(first_beat_wait(&t, Some("fast"), None), Some(Duration::from_secs(25) + FIRST_BEAT_MARGIN));
        assert_eq!(first_beat_wait(&t, Some("fast"), Some("node_a")), Some(Duration::from_secs(25) + FIRST_BEAT_MARGIN));
        // Never past the restart wait's cap.
        let t = table(&data, 1000.0);
        assert!(first_beat_wait(&t, Some("fast"), None).unwrap() <= crate::node_restart::MAX_WAIT);
        // Registered long ago: refused at once, as before.
        assert_eq!(first_beat_wait(&table(&data, 1000.0 + 31.0), Some("fast"), None), None);
        // Beaten since the registration: refused at once.
        let mut beaten = data.clone();
        beaten["last_heartbeat"] = json!(1001.0);
        assert_eq!(first_beat_wait(&table(&beaten, 1005.0), Some("fast"), None), None);
        // A record no registration wrote (no `registered_at`).
        assert_eq!(first_beat_wait(&table(&json!({"id": "node_a", "ts": 1000.0}), 1005.0), Some("fast"), None), None);
    }
}

#[cfg(test)]
mod ollama_tag_check_tests {
    use super::*;

    /// Unknown store, unknown node, unknown pull: every way a fact can be
    /// missing; each is a warning, never a refusal.
    const UNKNOWNS: [(Option<bool>, Option<bool>, Option<bool>); 3] =
        [(None, Some(false), Some(false)), (Some(false), None, Some(false)), (Some(false), Some(false), None)];

    /// Known not in the store, not on the node, and the node may not pull:
    /// a refusal naming the node, the tag and the command.
    #[test]
    fn an_unstaged_tag_the_node_cannot_get_is_refused() {
        match ollama_tag_check("node_a", "gemma4:12b", Some(false), Some(false), Some(false)) {
            OllamaTagCheck::Refuse(m) => {
                assert!(m.starts_with("node_a cannot pull gemma4:12b from the public registry (nodes pull models only from the controller's store)"), "{m}");
                assert!(m.contains("stage it first: `noo models fetch ollama:gemma4:12b`, then place again"), "{m}");
                assert!(m.contains("--force"), "{m}");
            }
            other => panic!("known facts refuse, got {other:?}"),
        }
    }

    /// The route turns the refusal into a 409 with the agreed `next` unless
    /// `--force`, which places it with the refusal kept as a warning.
    #[test]
    fn the_route_refuses_with_next_unless_forced() {
        let own = crate::test_src::own_code(include_str!("cluster.rs"));
        let put = crate::test_src::fn_body(&own, "async fn placement_put(");
        assert!(put.contains("OllamaTagCheck::Refuse(msg) if !body.force => {"), "a 409 without --force");
        assert!(put.contains("let fetch = format!(\"noo models fetch ollama:{tag}\");"), "the fetch command");
        assert!(put.contains("return Err(AppError::ConflictNext { code: OLLAMA_TAG_NOT_STAGED, msg, next: json!([super::bootstrap::next_cmd(&fetch, &[])]) });"), "next in the agreed shape");
        assert_eq!(OLLAMA_TAG_NOT_STAGED, "ollama_tag_not_staged", "the code the CLI reads");
        assert!(put.contains("OllamaTagCheck::Refuse(msg) => fit_warnings.push(format!(\"forced past an unstaged ollama tag: {msg}\")),"), "--force: a warning");
        assert!(put.contains("OllamaTagCheck::Warn(w) => fit_warnings.push(w),"), "unknown: a warning in the answer");
        let next = json!([super::super::bootstrap::next_cmd("noo models fetch ollama:gemma4:12b", &[])]);
        assert_eq!(next, json!([{"kind": "command", "command": "noo models fetch ollama:gemma4:12b"}]));
    }

    /// A backend name with the key separator is a 400 with a code; every name
    /// without one passes.
    #[tokio::test]
    async fn a_backend_name_with_the_separator_is_refused() {
        use axum::response::IntoResponse;
        for bad in ["vllm:b", "vllm:", ":b", "vllm:b:c", "a:"] {
            let r = refuse_backend_key_separator(bad).expect_err(bad).into_response();
            assert_eq!(r.status(), axum::http::StatusCode::BAD_REQUEST, "{bad}");
            let bytes = axum::body::to_bytes(r.into_body(), usize::MAX).await.expect("the body reads");
            let body: Value = serde_json::from_slice(&bytes).expect("json");
            assert_eq!(body["code"], "backend_name_is_a_kind", "{bad}");
            assert!(body["error"].as_str().unwrap().contains("engine kind"), "{bad}");
        }
        for ok in ["vllm", "vllm-secondary", "ollama", "llamacpp", "reranker", "harness", "my-addon_2"] {
            assert!(refuse_backend_key_separator(ok).is_ok(), "{ok}");
        }
        assert_eq!(BACKEND_NAME_IS_A_KIND, "backend_name_is_a_kind", "the code clients read");
    }

    /// The routes that start or pull by a backend name ask first (a lane is
    /// started and stopped by placing and unplacing it: those routes carry no
    /// cards); `placement_put` judges the whole key instead; the removal
    /// routes do not ask.
    #[test]
    fn the_routes_that_store_or_start_a_backend_refuse_the_separator() {
        let own = crate::test_src::own_code(include_str!("cluster.rs"));
        for marker in ["async fn backends_start(", "pub(crate) async fn models_pull("] {
            assert!(crate::test_src::fn_body(&own, marker).contains("refuse_backend_key_separator(&backend)?;"), "{marker}");
        }
        let put = crate::test_src::fn_body(&own, "async fn placement_put(");
        assert!(!put.contains("refuse_backend_key_separator"), "a lane key is placed, judged by lane_devices");
        assert!(put.contains("crate::lane_devices::check_key(&backend).map_err(lane_refusal)?;"), "the key is validated first");
        for marker in ["async fn placement_delete(", "pub(crate) async fn backends_stop("] {
            assert!(!crate::test_src::fn_body(&own, marker).contains("refuse_backend_key_separator"), "{marker} stays permissive");
        }
    }

    /// The 409 body carries `next` beside `error`.
    #[tokio::test]
    async fn conflict_next_answers_409_with_next() {
        use axum::response::IntoResponse;
        let r = AppError::ConflictNext { code: "k", msg: "m".into(), next: json!([{"kind": "command", "command": "c"}]) }.into_response();
        assert_eq!(r.status(), axum::http::StatusCode::CONFLICT);
        let bytes = axum::body::to_bytes(r.into_body(), usize::MAX).await.expect("the body reads");
        let body: Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(body, json!({"error": "m", "code": "k", "next": [{"kind": "command", "command": "c"}]}));
        assert_eq!(AppError::ConflictNext { code: "k", msg: "m".into(), next: Value::Null }.to_string(), "m");
    }

    #[test]
    fn an_unknown_fact_warns_never_refuses() {
        for (store, node, pull) in UNKNOWNS {
            match ollama_tag_check("node_a", "gemma4:12b", store, node, pull) {
                OllamaTagCheck::Warn(w) => {
                    assert!(w.contains("could not confirm node_a can get gemma4:12b"), "{w}");
                    assert!(w.contains("noo models fetch ollama:gemma4:12b"), "{w}");
                }
                other => panic!("{store:?}/{node:?}/{pull:?}: unknown warns, got {other:?}"),
            }
        }
        match ollama_tag_check("node_a", "t", None, Some(false), Some(false)) {
            OllamaTagCheck::Warn(w) => assert!(w.contains("unknown: whether the controller's store holds it)"), "{w}"),
            other => panic!("{other:?}"),
        }
    }

    /// The store or the node holding the tag, or a node allowed to pull it
    /// itself: nothing to say, whatever else is unknown.
    #[test]
    fn a_tag_that_can_arrive_is_fine() {
        assert_eq!(ollama_tag_check("n", "t", Some(true), Some(false), Some(false)), OllamaTagCheck::Fine, "staged");
        assert_eq!(ollama_tag_check("n", "t", Some(false), Some(true), Some(false)), OllamaTagCheck::Fine, "the node holds it");
        assert_eq!(ollama_tag_check("n", "t", None, Some(true), None), OllamaTagCheck::Fine, "the node holds it, the rest unknown");
        assert_eq!(ollama_tag_check("n", "t", Some(false), Some(false), Some(true)), OllamaTagCheck::Fine, "registry pull allowed");
    }

    /// The node holds it when its ollama lists it (`available_models`);
    /// `library/` and `:latest` do not matter. Not listed is a "no" only
    /// while the list shows its ollama answered (an ollama tag in it).
    #[test]
    fn the_node_holds_a_tag_its_heartbeat_lists() {
        let n = json!({"available_models": ["gemma4:12b", {"name": "someone/m:latest"}, "harrier"]});
        assert_eq!(node_holds_ollama_tag(Some(&n), "gemma4:12b"), Some(true));
        assert_eq!(node_holds_ollama_tag(Some(&n), "library/Gemma4:12b"), Some(true));
        assert_eq!(node_holds_ollama_tag(Some(&n), "someone/m"), Some(true));
        assert_eq!(node_holds_ollama_tag(Some(&n), "gemma4:27b"), Some(false), "its ollama answered and does not list it");
        // The LISTED side is normalised too: an untagged, mixed-case listing
        // is the same model as the asked `qwen3` (= qwen3:latest).
        let n = json!({"available_models": ["gemma4:12b", "Qwen3"]});
        assert_eq!(node_holds_ollama_tag(Some(&n), "qwen3"), Some(true), "a listed name is normalised before comparing");
    }

    /// An ollama that is down or still starting lists nothing while the tag
    /// may sit on its disk: an empty list, or one with only GGUF files, is
    /// unknown (a warning), never a refusal.
    #[test]
    fn an_empty_list_is_unknown_not_no() {
        assert_eq!(node_holds_ollama_tag(Some(&json!({"available_models": []})), "gemma4"), None, "empty: unknown");
        assert_eq!(node_holds_ollama_tag(Some(&json!({"available_models": ["harrier", {"name": "qwen-7b"}]})), "gemma4"), None, "GGUF files only: ollama did not answer");
        let held = node_holds_ollama_tag(Some(&json!({"available_models": []})), "gemma4");
        assert!(matches!(ollama_tag_check("node_a", "gemma4", Some(false), held, Some(false)), OllamaTagCheck::Warn(_)), "never refused");
        assert_eq!(node_holds_ollama_tag(Some(&json!({})), "gemma4"), None, "no list: unknown");
        assert_eq!(node_holds_ollama_tag(None, "gemma4"), None, "no record: unknown");
    }

    /// `NOO_ALLOW_OLLAMA_REGISTRY_PULL` in the node's `node_local` report:
    /// declared = may pull; a report without it = may not; no report = unknown.
    #[test]
    fn the_registry_pull_comes_from_the_node_local_report() {
        let allowed = json!({"node_local": {"state": "read", "declared": [{"key": "NOO_ALLOW_OLLAMA_REGISTRY_PULL", "source": "local file", "trust": true}]}});
        assert_eq!(node_may_pull_ollama_registry(Some(&allowed)), Some(true));
        let other = json!({"node_local": {"state": "read", "declared": [{"key": "NOO_GPU_YIELD", "source": "local file", "trust": false}]}});
        assert_eq!(node_may_pull_ollama_registry(Some(&other)), Some(false));
        let absent = json!({"node_local": {"state": "absent", "declared": []}});
        assert_eq!(node_may_pull_ollama_registry(Some(&absent)), Some(false));
        assert_eq!(node_may_pull_ollama_registry(Some(&json!({}))), None, "an older agent sends no report");
        assert_eq!(node_may_pull_ollama_registry(None), None);
    }

    /// Only a running ollama placement on a node other than the controller's
    /// own is checked.
    #[test]
    fn only_a_running_ollama_placement_off_the_controller_is_checked() {
        assert!(ollama_tag_check_applies("ollama", "running", false));
        assert!(!ollama_tag_check_applies("ollama", "running", true), "the controller's own node pulls from the registry");
        assert!(!ollama_tag_check_applies("llamacpp", "running", false), "not an ollama tag");
        assert!(!ollama_tag_check_applies("vllm", "running", false), "not an ollama tag");
        assert!(!ollama_tag_check_applies("ollama", "stopped", false), "a stopped placement pulls nothing");
        let own = crate::test_src::own_code(include_str!("cluster.rs"));
        let put = crate::test_src::fn_body(&own, "async fn placement_put(");
        assert!(put.contains("let self_node = crate::self_node::is_self_node(&node_id) || record.as_ref().is_some_and(|r| r[\"self_node\"].as_bool() == Some(true));"),
            "self is this gateway's NOO_SELF_NODE or the node's own heartbeat");
        assert!(put.contains("if ollama_tag_check_applies(&backend, &desired, self_node) {"), "the route asks");
    }
}

#[cfg(test)]
mod address_claim_tests {
    //! i1174: a heartbeat cannot claim another node's address, nor the
    //! controller's own; a tailnet peer must be the address reported; and
    //! desired-config makes a node strict only once it reports the check.
    use super::*;

    fn claims() -> AddressClaims {
        AddressClaims {
            others: vec![("node_b".into(), "100.64.0.12".into())],
            controller: vec!["100.64.0.1".into(), "ctrl.example".into()],
            self_node: Some("ctrl".into()),
        }
    }

    #[test]
    fn a_heartbeat_cannot_claim_another_nodes_address() {
        let why = address_refusal("node_a", "100.64.0.12", &claims(), &[]).expect("refused");
        assert!(why.contains("claimed by node_b"), "{why}");
        assert_eq!(address_refusal("node_a", "100.64.0.11", &claims(), &[]), None, "its own address");
    }

    #[test]
    fn an_address_the_nodes_own_leaf_carries_is_vetted() {
        let leaf = vec!["100.64.0.12".to_string()];
        assert_eq!(address_refusal("node_a", "100.64.0.12", &claims(), &leaf), None);
    }

    #[test]
    fn a_heartbeat_cannot_claim_the_controllers_address() {
        let why = address_refusal("node_a", "100.64.0.1", &claims(), &[]).expect("refused");
        assert!(why.contains("controller's own address"), "{why}");
        // Not even with a leaf that carries it.
        assert!(address_refusal("node_a", "100.64.0.1", &claims(), &["100.64.0.1".to_string()]).is_some());
        // The self node and its companion own it.
        assert_eq!(address_refusal("ctrl", "100.64.0.1", &claims(), &[]), None);
        assert_eq!(address_refusal("ctrl-sensors", "100.64.0.1", &claims(), &[]), None);
    }

    #[test]
    fn a_tailnet_peer_must_be_the_address_reported() {
        assert!(peer_refusal("100.64.0.12", Some("100.64.0.11")).is_some());
        assert_eq!(peer_refusal("100.64.0.11", Some("100.64.0.11")), None);
        // NAT, a bridge, docker's userland proxy: the peer is not the node's
        // own address and is not judged.
        assert_eq!(peer_refusal("100.64.0.12", Some("172.20.0.1")), None);
        assert_eq!(peer_refusal("192.0.2.10", Some("100.64.0.11")), None);
        assert_eq!(peer_refusal("100.64.0.12", None), None);
    }

    #[test]
    fn a_stored_address_another_node_holds_is_dropped_not_kept() {
        let stored = json!({"ip_address": "100.64.0.12", "agent_url": "https://100.64.0.12:8081"});
        let mut data = stored.clone();
        keep_stored_address(&mut data, Some(&stored), "node_a", &claims(), &[], "100.64.0.1 is the controller's own address");
        assert!(data.get("ip_address").is_none() && data.get("agent_url").is_none(), "{data}");
        assert_eq!(data["ip_address_refused"], "100.64.0.1 is the controller's own address");
        // A heartbeat: `data` is the stored record.
        let good = json!({"ip_address": "100.64.0.11", "agent_url": "https://100.64.0.11:8081"});
        let mut beat = good.clone();
        keep_stored_address(&mut beat, Some(&good), "node_a", &claims(), &[], "100.64.0.12 is claimed by node_b");
        assert_eq!(beat["ip_address"], "100.64.0.11", "the last good address stays");
        assert_eq!(beat["agent_url"], "https://100.64.0.11:8081", "with its agent_url");
        assert_eq!(beat["ip_address_refused"], "100.64.0.12 is claimed by node_b");
    }

    /// The rc.2 rehearsal: a restarted agent re-registered with an address
    /// another node holds, and the registration wiped its good stored one.
    /// A registration's refusal keeps the stored address, as a beat's does.
    #[test]
    fn a_reregistration_with_a_claimed_address_keeps_the_stored_one() {
        let stored = json!({"id": "node_a", "ip_address": "100.64.0.11"});
        // The registration rebuilt the record with the address it offered.
        let mut data = json!({"id": "node_a", "ip_address": "100.64.0.12"});
        let why = address_refusal("node_a", "100.64.0.12", &claims(), &[]).expect("refused");
        keep_stored_address(&mut data, Some(&stored), "node_a", &claims(), &[], &why);
        assert_eq!(data["ip_address"], "100.64.0.11", "{data}");
        assert_eq!(data["ip_address_refused"], "100.64.0.12 is claimed by node_b");
        assert!(!data.to_string().contains("100.64.0.12\""), "the offered address is never stored: {data}");
    }

    #[test]
    fn a_first_registration_with_a_claimed_address_stores_none() {
        let mut data = json!({"id": "node_a", "ip_address": "100.64.0.12"});
        keep_stored_address(&mut data, None, "node_a", &claims(), &[], "100.64.0.12 is claimed by node_b");
        assert!(data.get("ip_address").is_none(), "{data}");
        assert_eq!(data["ip_address_refused"], "100.64.0.12 is claimed by node_b");
    }

    #[test]
    fn a_reregistration_whose_stored_address_is_now_claimed_stores_none() {
        let stored = json!({"id": "node_a", "ip_address": "100.64.0.12", "agent_url": "https://100.64.0.12:8081"});
        let mut data = json!({"id": "node_a", "ip_address": "100.64.0.1"});
        keep_stored_address(&mut data, Some(&stored), "node_a", &claims(), &[], "100.64.0.1 is the controller's own address");
        assert!(data.get("ip_address").is_none() && data.get("agent_url").is_none(), "{data}");
    }

    /// Both paths answer a refusal with the one helper, so they cannot
    /// drift: the beat with its stored record (`data` before the offered
    /// address is written), the registration with the record it read from KV.
    #[test]
    fn the_heartbeat_and_the_registration_keep_the_stored_address_alike() {
        let code = crate::test_src::own_code(include_str!("cluster.rs"));
        let beat = crate::test_src::fn_body(&code, "async fn node_heartbeat(");
        assert!(beat.contains("keep_stored_address(&mut data, Some(&stored), &node_id, &claims, &leaf_ips, &why);"), "{beat}");
        let reg = crate::test_src::fn_body(&code, "async fn node_register_body(");
        let read = reg.find("let stored = match &kv {").expect("the stored record is read");
        let keep = reg.find("keep_stored_address(&mut data, stored.as_ref(), node_id, &claims, &[], &why);").expect("the refusal keeps it");
        assert!(read < keep, "{reg}");
        assert!(!reg.contains("data[\"ip_address\"] = Value::Null;"), "{reg}");
    }

    #[test]
    fn the_heartbeat_checks_the_claim_and_the_peer_before_storing() {
        let code = crate::test_src::own_code(include_str!("cluster.rs"));
        let beat = crate::test_src::fn_body(&code, "async fn node_heartbeat(");
        let check = beat.find("address_refusal(&node_id, ip, &claims, &leaf_ips)").expect("the claim check");
        let peer = beat.find("peer_refusal(ip, peer_ip.as_deref())").expect("the peer check");
        let store = beat.find("data[\"ip_address\"] = v.clone();").expect("the store");
        assert!(check < store && peer < store, "{beat}");
        assert!(beat.contains("crate::node_pin::note(&node_id, &data);"));
        assert!(beat.contains("carry_target_node(&mut data, &body);"));
        let reg = crate::test_src::fn_body(&code, "async fn node_register_body(");
        assert!(reg.contains("address_refusal(node_id, &ip, &claims, &[])"), "{reg}");
        assert!(reg.contains("crate::node_pin::note(node_id, &data);"));
    }

    #[test]
    fn a_node_is_told_to_require_the_target_only_once_it_checks_it() {
        assert!(require_target_node(&json!({"checks_target_node": true})));
        assert!(!require_target_node(&json!({"checks_target_node": false})));
        assert!(!require_target_node(&json!({})), "an older agent stays tolerant");
        let mut data = json!({"checks_target_node": true, "requires_target_node": true});
        carry_target_node(&mut data, &json!({}));
        assert_eq!(data["checks_target_node"], false, "a rolled-back agent never inherits true");
        assert_eq!(data["requires_target_node"], false);
        carry_target_node(&mut data, &json!({"checks_target_node": true, "requires_target_node": false}));
        assert_eq!(data["checks_target_node"], true);
    }

    /// i1174: an agent's latest `wrong_node` refusal reaches the node record
    /// (verify's `target-node check` row reads it), and leaves it the beat
    /// the agent stops reporting one.
    #[test]
    fn a_wrong_node_refusal_rides_the_record_while_reported() {
        let mut data = json!({});
        let w = json!({"target": "node_b", "path": "/start", "at": 1});
        carry_target_node(&mut data, &json!({"checks_target_node": true, "wrong_node_refused": w}));
        assert_eq!(data["wrong_node_refused"], w);
        carry_target_node(&mut data, &json!({"checks_target_node": true}));
        assert!(data.get("wrong_node_refused").is_none(), "{data}");
    }

    /// i1174: the node list carries the pin's latest refusal per node, the
    /// field verify's `node identity` row reads.
    #[test]
    fn the_node_list_carries_the_latest_identity_refusal() {
        let code = crate::test_src::own_code(include_str!("cluster.rs"));
        let list = crate::test_src::fn_body(&code, "pub(crate) async fn cluster_nodes(");
        assert!(list.contains("if let Some(m) = crate::node_pin::last_mismatch(&id) {"), "{list}");
        assert!(list.contains("n[crate::node_pin::MISMATCH_FIELD] = m;"), "{list}");
        assert_eq!(crate::node_pin::MISMATCH_FIELD, "node_identity_mismatch");
    }
}

#[cfg(test)]
mod unplace_tombstone_tests {
    //! The unplace tombstone (repo/backend_unplaced.rs): written with the
    //! DELETE, killed with the PUT, shipped beside `placements` and never in
    //! it, acknowledged by the heartbeat, written by nothing else.
    use super::*;

    fn own() -> String {
        crate::test_src::own_code(include_str!("cluster.rs"))
    }

    /// One tombstone per role a row was removed for; none without a DELETE.
    #[test]
    fn an_unplace_writes_one_tombstone_per_removed_role_and_none_without_a_delete() {
        assert!(tombstone_roles(&[]).is_empty(), "nothing removed, nothing written");
        let removed = vec!["embed".to_string(), "chat".to_string(), "embed".to_string()];
        assert_eq!(tombstone_roles(&removed), vec!["chat".to_string(), "embed".to_string()]);
    }

    /// The DELETE and the tombstones are one transaction, committed after both.
    #[test]
    fn the_unplace_writes_its_tombstones_in_the_delete_transaction() {
        let own = own();
        let del = crate::test_src::fn_body(&own, "async fn placement_delete(");
        let begin = del.find("let mut tx = state.db.begin()").expect("a transaction");
        let delete = del.find("backend_unplaced::delete_placements(&mut *tx,").expect("the DELETE in it");
        let write = del.find("crate::repo::backend_unplaced::write(&mut *tx, &node_id, &backend, &role, &unplaced_at, &by)").expect("the tombstone in it");
        let commit = del.find("tx.commit()").expect("committed");
        assert!(begin < delete && delete < write && write < commit);
        assert!(del.contains("for role in tombstone_roles(&removed) {"), "only for removed rows");
        assert!(!del[begin..commit].contains("&state.db)"), "no statement of the unplace outside its transaction");
    }

    /// A re-place deletes the slot's tombstone in the upsert's transaction.
    #[test]
    fn a_re_place_kills_the_tombstone_in_the_upsert_transaction() {
        let own = own();
        let put = crate::test_src::fn_body(&own, "async fn placement_put(");
        let begin = put.find("let mut tx = state.db.begin()").expect("a transaction");
        let upsert = put.find("(PLACEMENT_UPSERT)").expect("the upsert");
        let kill = put.find("crate::repo::backend_unplaced::kill(&mut *tx, &node_id, &backend, &role)").expect("the kill");
        let commit = put.find("tx.commit()").expect("committed");
        assert!(begin < upsert && upsert < kill && kill < commit);
        assert!(put[upsert..kill].contains(".execute(&mut *tx)"), "the upsert is in the transaction");
    }

    /// desired-config ships `unplaced` from the placements it sends (after the
    /// harness policy), as its own key, and the feature beside it.
    #[test]
    fn desired_config_ships_unplaced_beside_placements_never_in_them() {
        let own = own();
        let dc = crate::test_src::fn_body(&own, "async fn desired_config_get(");
        let policy = dc.find("let placement_json = apply_harness_policy(&harness_policy, placement_json);").expect("final placements");
        let ship = dc.find("let unplaced = unplaced_for(&state, &node_id, &placement_json).await;").expect("computed");
        assert!(policy < ship, "filtered against the placements actually sent");
        assert!(dc.contains("\"placements\": placement_json,"));
        assert!(dc.contains("\"unplaced\": unplaced,"));
        assert!(!dc.contains("placement_json.push(") && !dc.contains("placement_json.extend("), "nothing is added to placements");
        assert!(dc.contains("crate::repo::backend_unplaced::FEATURE]"), "the feature is advertised");
        let f = crate::test_src::fn_body(&own, "async fn unplaced_for(");
        assert!(f.contains("backend_unplaced::ship(&tombstones, placements, chrono::Utc::now().timestamp())"), "TTL on read");
        assert!(f.contains("delete_keys(&state.db, &expired)"), "expired ones are deleted");
        assert_eq!(crate::repo::backend_unplaced::FEATURE, "reap_unplaced_backends", "the agent reads this name");
    }

    /// The heartbeat acknowledges by deleting only; it never writes one.
    #[test]
    fn the_heartbeat_ack_only_deletes() {
        let own = own();
        let beat = crate::test_src::fn_body(&own, "async fn node_heartbeat(");
        assert!(beat.contains("ack_reaped(&state, &node_id, &body).await;"));
        let ack = crate::test_src::fn_body(&own, "async fn ack_reaped(");
        assert!(ack.contains("backend_unplaced::acked(&t, reaped)") && ack.contains("backend_unplaced::delete_keys(&state.db, &acked)"));
        assert!(!ack.contains("backend_unplaced::write(") && !ack.contains("settings::upsert("));
        let mut data = json!({"id": "n1"});
        carry_i300(&mut data, &json!({"reaped_backends": [{"backend": "vllm", "at": "t", "unplaced_at": "u"}], "orphan_backends": []}));
        assert_eq!(data["reaped_backends"][0]["backend"], "vllm", "the report reaches the record");
        assert_eq!(data["orphan_backends"], json!([]));
    }

    /// The leftover sweep: the feature is advertised beside the reaper's, the
    /// report reaches the record, and only the operator's stop asks the agent
    /// for a leftover (the autonomy engine's idle stop keeps its meaning).
    #[test]
    fn leftover_feature_report_and_stop_flag() {
        let own = own();
        let dc = crate::test_src::fn_body(&own, "async fn desired_config_get(");
        assert!(dc.contains("REMOVE_AGENT_LEFTOVERS_FEATURE, crate::repo::backend_unplaced::FEATURE]"), "the feature is advertised");
        assert_eq!(REMOVE_AGENT_LEFTOVERS_FEATURE, "remove_agent_leftovers", "the agent reads this name");
        let mut data = json!({"id": "n1"});
        carry_i300(&mut data, &json!({"leftover_backends": [{"backend": "ollama", "container": "noo-ollama", "reason": "adopted"}],
            "removed_leftovers": [{"backend": "ollama", "containers": ["noo-ollama"], "by": "sweep"}]}));
        assert_eq!(data["leftover_backends"][0]["container"], "noo-ollama");
        assert_eq!(data["removed_leftovers"][0]["by"], "sweep");
        // An agent that also sends the container id and its grace: carried as sent.
        let entry = json!({"backend": "ollama", "container": "noo-ollama", "container_id": "0123abcd", "reason": "adopted", "grace_secs": 120});
        carry_i300(&mut data, &json!({"leftover_backends": [entry.clone()]}));
        assert_eq!(data["leftover_backends"], json!([entry]));
        assert_eq!(agent_stop_body("ollama", true), json!({"backend": "ollama", "leftover": true}));
        assert_eq!(agent_stop_body("ollama", false), json!({"backend": "ollama"}));
        let core = crate::test_src::fn_body(&own, "pub(crate) async fn stop_backend_core(");
        assert!(core.contains("stop_backend_core_with(state, node_id, backend, false)"), "the autonomy path never asks for a leftover");
        let route = crate::test_src::fn_body(&own, "pub(crate) async fn backends_stop(");
        assert!(route.contains("body.leftover"), "the route passes the operator's flag");
    }

    /// Removing a whole node writes no tombstone: its agent is going away.
    #[test]
    fn node_removal_writes_no_tombstone() {
        let own = own();
        let forget = crate::test_src::fn_body(&own, "async fn node_forget(");
        assert!(forget.contains("DELETE FROM noo_backend_placements WHERE node_id = $1"), "it removes the placements");
        assert!(!forget.contains("backend_unplaced"), "and writes no unplace record");
    }

    fn rs_files(dir: &std::path::Path, out: &mut Vec<(String, String)>) {
        for e in std::fs::read_dir(dir).expect("src dir") {
            let p = e.expect("entry").path();
            if p.is_dir() {
                rs_files(&p, out);
            } else if p.extension().is_some_and(|x| x == "rs") {
                let rel = p.strip_prefix(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src")).unwrap().to_string_lossy().replace('\\', "/");
                out.push((rel, crate::test_src::own_code(&std::fs::read_to_string(&p).expect("read"))));
            }
        }
    }

    /// The unplace handler is the ONLY tombstone writer, and no route a node
    /// may call (`auth::NODE_ROUTES`: register, heartbeat, desired-config...)
    /// writes `noo_settings`: the generic setting writer is called from the
    /// settings routes alone, which are not node routes.
    #[test]
    fn only_the_unplace_handler_writes_a_tombstone_and_no_node_route_writes_settings() {
        let mut files = Vec::new();
        rs_files(&std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut files);
        let writers: Vec<&str> = files.iter().filter(|(_, c)| c.contains("backend_unplaced::write(")).map(|(f, _)| f.as_str()).collect();
        assert_eq!(writers, vec!["routes/cluster.rs"], "{writers:?}");
        let own = own();
        assert_eq!(own.matches("backend_unplaced::write(").count(), 1);
        assert!(crate::test_src::fn_body(&own, "async fn placement_delete(").contains("backend_unplaced::write("));
        let upserters: Vec<&str> = files.iter().filter(|(f, c)| !f.starts_with("repo/") && c.contains("settings::upsert(")).map(|(f, _)| f.as_str()).collect();
        assert_eq!(upserters, vec!["routes/settings.rs"], "{upserters:?}");
        for (_, pattern) in crate::auth::NODE_ROUTES {
            assert!(!pattern.starts_with("/api/settings") && !pattern.starts_with("/api/config"), "{pattern} is a node route");
        }
        for f in ["async fn node_heartbeat(", "async fn desired_config_get(", "async fn ack_reaped(", "async fn unplaced_for("] {
            let b = crate::test_src::fn_body(&own, f);
            assert!(!b.contains("settings::upsert(") && !b.contains("backend_unplaced::write("), "{f} writes no setting");
        }
    }
}

#[cfg(test)]
mod listing_backends_tests {
    use super::*;

    fn node(age_secs: f64, now: f64) -> Value {
        json!({"id": "node_a", "tier": 2, "last_heartbeat": now - age_secs,
            "running_backends": {"ollama": "old-tag", "reranker": "bge-reranker-v2-m3-Q8_0.gguf", "vllm-secondary": "small-model"}})
    }

    fn gossip() -> Vec<(String, String)> {
        vec![("ollama".to_string(), "gemma4:26b".to_string())]
    }

    #[test]
    fn a_reranker_and_a_vllm_secondary_survive_gossip_which_does_not_carry_them() {
        let now = 1_000_000.0;
        let mut n = node(5.0, now);
        merge_gossip_backends(&mut n, gossip(), now);
        let rb = n["running_backends"].as_object().unwrap();
        assert_eq!(rb.get("reranker"), Some(&json!("bge-reranker-v2-m3-Q8_0.gguf")), "{n}");
        assert_eq!(rb.get("vllm-secondary"), Some(&json!("small-model")), "{n}");
        assert_eq!(rb.get("ollama"), Some(&json!("gemma4:26b")), "gossip's model wins for a key it carries");
    }

    #[test]
    fn a_running_reranker_derives_as_serving_not_down() {
        let now = 1_000_000.0;
        let mut n = node(5.0, now);
        merge_gossip_backends(&mut n, gossip(), now);
        let fact = crate::role_capability::PlacementFact {
            node_id: "node_a".into(), backend: "reranker".into(),
            model: Some("bge-reranker-v2-m3-Q8_0.gguf".into()), role: "rerank".into(), desired_state: "running".into(),
        };
        let caps = crate::role_capability::derive(&n, &[fact]);
        assert_ne!(caps[0]["state"], json!("down"), "{caps:?}");
        assert!(crate::role_capability::serves(&caps, "rerank"), "{caps:?}");
        assert!(!crate::role_capability::summary(&caps).contains("(down)"), "status shows no (down)");
    }

    #[test]
    fn a_stale_heartbeat_keeps_none_of_its_own_backends() {
        // Past the worker offline threshold: a backend only the old beat
        // reported is not shown running; gossip's entries still are.
        let now = 1_000_000.0;
        let mut n = node(10_000.0, now);
        merge_gossip_backends(&mut n, gossip(), now);
        let rb = n["running_backends"].as_object().unwrap();
        assert!(!rb.contains_key("reranker") && !rb.contains_key("vllm-secondary"), "{n}");
        assert_eq!(rb.get("ollama"), Some(&json!("gemma4:26b")));
    }

    #[test]
    fn the_fence_is_the_node_class_offline_threshold() {
        let now = 1_000_000.0;
        let kept = |tier: u64, age: f64| {
            let mut n = node(age, now);
            n["tier"] = json!(tier);
            merge_gossip_backends(&mut n, gossip(), now);
            n["running_backends"].as_object().unwrap().contains_key("reranker")
        };
        // A worker: 120 s.
        assert!(kept(2, 119.0), "a worker beat 119 s old is current");
        assert!(!kept(2, 121.0), "a worker beat 121 s old is stale");
        // An edge node: 300 s.
        assert!(kept(4, 200.0), "an edge beat 200 s old is current");
        assert!(!kept(4, 301.0), "an edge beat 301 s old is stale");
    }

    #[test]
    fn the_listing_merges_gossip_into_the_heartbeat_map_and_never_replaces_it() {
        let src = include_str!("cluster.rs");
        let own = crate::test_src::own_code(src);
        let body = crate::test_src::fn_body(&own, "pub(crate) async fn collect_cluster_nodes(");
        assert!(body.contains("merge_gossip_backends("), "the listing merges");
        assert!(!body.contains("data[\"running_backends\"] = Value::Object("), "no wholesale replacement");
    }
}

#[cfg(test)]
mod lane_class_tests {
    use super::*;

    fn cand(node: &str, backend: &str, model: Option<&str>) -> ModelClassCandidateBody {
        ModelClassCandidateBody { node: node.into(), backend: backend.into(), model: model.map(String::from), degraded: false }
    }

    fn declare(cands: Vec<ModelClassCandidateBody>) -> Result<crate::coordinator::classes::DeclaredClass, String> {
        let body = ModelClassBody { candidates: cands, aliases: vec![], pool: false };
        validate_model_class("fast", &body, &[], &[], &|_: &str, _: &str| None)
    }

    #[test]
    fn a_lane_key_is_a_valid_candidate_backend_running_or_not() {
        let d = declare(vec![cand("node_a", "vllm", None), cand("node_a", "vllm:b", Some("org/m")), cand("node_b", "vllm:gpu2", None)]).expect("valid");
        assert_eq!(d.candidates.iter().map(|c| c.backend.as_str()).collect::<Vec<_>>(), ["vllm", "vllm:b", "vllm:gpu2"]);
        // The same node may name two lanes; only the whole key is a duplicate.
        assert!(declare(vec![cand("node_a", "vllm:b", None), cand("node_a", "vllm:b", None)]).unwrap_err().contains("listed twice"));
    }

    #[test]
    fn a_malformed_key_is_refused_with_its_code() {
        for bad in ["vllm:", ":b", "vllm:B", "vllm:b:c", "vllm:secondary", "vllm:thirteenchars1", "vllm:b-c"] {
            let e = declare(vec![cand("node_a", bad, None)]).unwrap_err();
            assert!(e.starts_with(&format!("{CLASS_BACKEND_KEY_INVALID}: ")), "{bad}: {e}");
            match class_refusal(e) {
                AppError::BadRequestCode { code, msg } => {
                    assert_eq!(code, "class_backend_key_invalid");
                    assert!(msg.contains(bad) && !msg.starts_with("class_backend_key_invalid"), "{msg}");
                }
                other => panic!("{bad}: {other:?}"),
            }
        }
        // A well-formed key of no inference kind keeps its own message.
        let e = declare(vec![cand("node_a", "harness:b", None)]).unwrap_err();
        assert!(e.contains("backend must be") && !e.starts_with(CLASS_BACKEND_KEY_INVALID), "{e}");
        assert!(matches!(class_refusal(e), AppError::BadRequest(_)));
    }

    #[test]
    fn a_lane_key_survives_the_gossip_merge() {
        let now = 1_000_000.0;
        let mut n = json!({"id": "node_a", "tier": 2, "last_heartbeat": now - 5.0,
            "running_backends": {"vllm": "org/m", "vllm:b": "org/m"}});
        merge_gossip_backends(&mut n, vec![("vllm".to_string(), "org/m2".to_string())], now);
        let rb = n["running_backends"].as_object().unwrap();
        assert_eq!(rb.get("vllm:b"), Some(&json!("org/m")), "{n}");
        assert_eq!(rb.get("vllm"), Some(&json!("org/m2")), "gossip's model wins for the key it carries");
    }

    #[test]
    fn a_drain_covers_every_vllm_lane_of_the_node() {
        // The agent reports the default lane only; its record also runs lane b.
        let rec = json!({"gpu_contention": {"gpu_backends": ["vllm"]},
            "running_backends": {"vllm": "org/m", "vllm:b": "org/m", "ollama": "gemma4:12b", "vllm-secondary": "s"}});
        let lanes = drain_lane_set(Some(&rec));
        assert!(lanes.contains(&"vllm".to_string()) && lanes.contains(&"vllm:b".to_string()) && lanes.contains(&"vllm-secondary".to_string()), "{lanes:?}");
        assert!(!lanes.contains(&"ollama".to_string()), "a CPU-capable engine is not added: {lanes:?}");
        // Every key the agent reports is kept, lanes included, once.
        let rec = json!({"gpu_contention": {"gpu_backends": ["vllm", "vllm:b", "llamacpp"]}, "running_backends": {"vllm:b": "m"}});
        assert_eq!(drain_lane_set(Some(&rec)), ["vllm", "vllm:b", "llamacpp"]);
        // Nothing reported: the caller drains the whole node.
        assert!(drain_lane_set(Some(&json!({"running_backends": {"vllm:b": "m"}}))).is_empty());
        assert!(drain_lane_set(None).is_empty());
        // What the agent answers for a node-wide hold is every lane, and the
        // marks the hold leaves are exactly that list.
        let answer = json!({"gpu_contention": {"paused_backends": ["vllm", "vllm:b"]}});
        assert_eq!(
            hold_marks("hold", true, Some(&answer), true, &lanes).lanes,
            Some(vec!["vllm".to_string(), "vllm:b".to_string()])
        );
    }
}

#[cfg(test)]
mod reconcile_refusal_alert_text_tests {
    use super::reconcile_refusal_alert_text;
    use serde_json::json;

    #[test]
    fn an_ollama_env_refusal_names_enroll_resume_on_that_node() {
        let items = vec![json!({"scope": "ollama_env", "target": "ollama", "reason": "r"})];
        let t = reconcile_refusal_alert_text("node-a", &items);
        assert!(t.contains("run `noo enroll --resume` on node-a (it asks for the Mac's admin password)"), "{t}");
        assert!(!t.contains("widen") && !t.contains("fix the instruction"), "{t}");
    }

    #[test]
    fn other_scopes_keep_the_generic_wording() {
        let items = vec![json!({"scope": "models_dir", "target": "/m", "reason": "r"})];
        let t = reconcile_refusal_alert_text("node-a", &items);
        assert!(t.contains("refused 1 desired-state instruction(s)"), "{t}");
        assert!(t.contains("fix the instruction, or widen the node's own declaration"), "{t}");
        assert!(!t.contains("enroll --resume"), "{t}");
    }

    #[test]
    fn a_mix_says_both() {
        let items = vec![
            json!({"scope": "ollama_env", "target": "ollama", "reason": "r"}),
            json!({"scope": "models_dir", "target": "/m", "reason": "r"}),
        ];
        let t = reconcile_refusal_alert_text("node-a", &items);
        assert!(t.contains("refused 2 ") && t.contains("noo enroll --resume") && t.contains("widen"), "{t}");
    }
}

#[cfg(test)]
mod lane_place_tests {
    //! A vLLM lane bound to named cards: the route's wiring (`placement_put`,
    //! the desired config, the stored columns). The rules themselves are
    //! `lane_devices`' tests.
    use super::*;

    const A: &str = "GPU-00000000-0000-0000-0000-00000000000a";

    #[tokio::test]
    async fn a_refused_lane_ask_is_a_400_with_its_code_and_message() {
        use axum::response::IntoResponse;
        let r = lane_refusal(crate::lane_devices::Refusal { code: crate::lane_devices::GPU_IN_USE, msg: "card x is already used by vllm".into() }).into_response();
        assert_eq!(r.status(), axum::http::StatusCode::BAD_REQUEST);
        let bytes = axum::body::to_bytes(r.into_body(), usize::MAX).await.expect("the body reads");
        let body: Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(body, json!({"error": "card x is already used by vllm", "code": "gpu_in_use"}));
    }

    #[test]
    fn placement_put_judges_the_key_and_the_cards_before_any_write_and_force_cannot_pass_them() {
        let own = crate::test_src::own_code(include_str!("cluster.rs"));
        let put = crate::test_src::fn_body(&own, "async fn placement_put(");
        let key = put.find("crate::lane_devices::check_key(&backend)").expect("the key check");
        let plan = put.find("crate::lane_devices::plan(&ask, &node, &peers).map_err(lane_refusal)?").expect("the card check");
        let target = put.find("validate_target(&backend, target, &node)").expect("the target check");
        let upsert = put.find("(PLACEMENT_UPSERT)").expect("the write");
        let set = put.find("repo::cluster::set_placement_gpu_devices(").expect("the card write");
        assert!(key < plan && plan < target, "the code of a cpu target or a lane is the card check's");
        assert!(plan < upsert && upsert < set, "cards are written after the row, in its transaction");
        // The card block never reads `force`: --force passes fit verdicts, not cards.
        let from = put.find("let mut gpu_devices: Option<Vec<String>> = None;").expect("the card block");
        let block = &put[from..plan];
        assert!(!block.contains("force"), "the device validation is not bypassable:\n{block}");
        let begin = put.find("let mut tx = state.db.begin()").expect("the transaction");
        let commit = put.find("tx.commit()").expect("the commit");
        assert!(begin < upsert && set < commit, "the row and its cards are written in ONE transaction: a reader sees the old pair or the new pair");
        assert!(put[begin..commit].contains("set_placement_gpu_devices(&mut tx,"), "the card write runs on the transaction's connection");
        let repo = include_str!("../repo/cluster.rs");
        let from = repo.find("pub async fn set_placement_gpu_devices(").expect("the repo fn");
        assert!(repo[from..from + 400].contains("conn: &mut sqlx::PgConnection"), "it takes a connection, never the pool, so it cannot run outside the caller's transaction");
        assert!(put.contains("\"lane\": crate::backend_key::lane_of(&backend),") && put.contains("\"gpu_devices\": gpu_devices,"), "the answer carries both");
    }

    #[test]
    fn the_card_write_is_a_separate_statement_so_every_existing_row_and_body_is_untouched() {
        let repo = include_str!("../repo/cluster.rs");
        assert!(repo.contains("UPDATE noo_backend_placements SET gpu_devices = $5 \\\n         WHERE node_id = $1 AND backend = $2 AND role = $3"), "one statement, keyed like the row");
        assert!(!PLACEMENT_UPSERT.contains("gpu_devices"), "the upsert's binds and text are as they were");
        let own = crate::test_src::own_code(include_str!("cluster.rs"));
        let put = crate::test_src::fn_body(&own, "async fn placement_put(");
        assert!(put.contains("if gpu_devices.clone().unwrap_or_default() != stored_devices {"), "written only when they change");
    }

    #[test]
    fn stored_cards_read_back_as_uuids_and_anything_else_is_none() {
        assert_eq!(gpu_devices_of(Some(&json!([A, "GPU-b"]))), vec![A.to_string(), "GPU-b".to_string()]);
        assert!(gpu_devices_of(None).is_empty(), "a row from before the column");
        assert!(gpu_devices_of(Some(&Value::Null)).is_empty());
        assert!(gpu_devices_of(Some(&json!("x"))).is_empty());
    }

    /// The agent reads `gpu_devices` (node-agent-go/internal/reconcile/reconcile.go,
    /// `GPUDevices []string json:"gpu_devices"`); `lane` is for readers.
    #[test]
    fn the_desired_config_row_carries_the_cards_only_when_set() {
        let plain = json!({"backend": "vllm", "model": "m"});
        let mut row = plain.clone();
        placement_cards_json(&mut row, "vllm", &[]);
        assert_eq!(row, plain, "an unpinned default lane row is byte for byte what it was");
        let mut ollama = json!({"backend": "ollama"});
        placement_cards_json(&mut ollama, "ollama", &[]);
        assert_eq!(ollama, json!({"backend": "ollama"}));
        let mut pinned = json!({"backend": "vllm"});
        placement_cards_json(&mut pinned, "vllm", &[A.to_string()]);
        assert_eq!(pinned, json!({"backend": "vllm", "gpu_devices": [A]}), "a pinned default lane has cards and no lane");
        let mut lane = json!({"backend": "vllm:b"});
        placement_cards_json(&mut lane, "vllm:b", &[A.to_string()]);
        assert_eq!(lane, json!({"backend": "vllm:b", "lane": "b", "gpu_devices": [A]}));
    }

    #[test]
    fn the_desired_config_filters_only_the_nodes_own_read_by_its_latest_record() {
        let own = crate::test_src::own_code(include_str!("cluster.rs"));
        let get = crate::test_src::fn_body(&own, "async fn desired_config_get(");
        assert!(get.contains("let caller_is_node = caller.is_some();"));
        assert!(get.contains("let placement_json = if caller_is_node {"), "a node's own read is filtered, the operator's is not");
        assert!(get.contains("if placement_json.iter().any(|r| r.get(\"gpu_devices\").is_some())"), "the record is read only when a row names cards");
        assert!(get.contains("crate::lane_devices::rows_for_node(placement_json, has_cards)"));
        assert!(get.contains("node_record(&state, &node_id).await.is_some_and(|n| crate::lane_devices::node_has_cards(&n))"), "the latest record decides; none is no cards");
        assert!(get.contains("gpu_devices FROM") || get.contains("keep_warm, gpu_devices"), "the column is read");
    }

    #[test]
    fn a_lane_and_the_default_lane_are_two_slots() {
        let default_lane = StoredPlacement { backend: "vllm".into(), role: "chat".into(), model: Some("m".into()), env: json!({}), desired_state: "running".into(), target: None, keep_warm: false, gpu_devices: vec![] };
        assert!(same_placement_slot(&default_lane, "vllm", "chat", Some("m")));
        assert!(!same_placement_slot(&default_lane, "vllm:b", "chat", Some("m")), "placing vllm:b never replaces vllm");
        let lane = StoredPlacement { backend: "vllm:b".into(), gpu_devices: vec![A.into()], ..default_lane.clone() };
        assert!(!same_placement_slot(&lane, "vllm", "chat", Some("m")), "placing vllm never replaces vllm:b");
        let specs = fit_specs(&[default_lane, lane], None, None);
        assert_eq!(specs.len(), 2);
        assert_eq!(specs.iter().find(|s| s.backend == "vllm:b").map(|s| s.gpu_devices.clone()), Some(vec![A.to_string()]), "the fit sees the cards");
    }
}

#[cfg(test)]
mod register_keeps_cards_tests {
    //! A re-registration of the same node keeps the cards its record listed,
    //! so the card list does not vanish between a restart and the first beat.
    use super::{carry_gpus, carry_gpus_on_register, stored_for_carry};
    use serde_json::json;

    const A: &str = "GPU-00000000-0000-0000-0000-00000000000a";

    fn card() -> serde_json::Value {
        json!({"index": 0, "uuid": A, "name": "T4", "vram_gb": 16.0})
    }

    #[test]
    fn a_registration_without_cards_keeps_the_stored_ones() {
        let stored = json!({"id": "node-a", "ts": 1000.0, "gpus": [card()]});
        let mut data = json!({"id": "node-a"});
        carry_gpus_on_register(&mut data, stored_for_carry(Some(&stored), "node-a", 1010.0), &json!({}));
        assert_eq!(data["gpus"], json!([card()]));
    }

    #[test]
    fn what_the_registration_lists_wins_and_another_node_or_an_old_record_carries_nothing() {
        let stored = json!({"id": "node-a", "ts": 1000.0, "gpus": [card()]});
        let other = json!({"uuid": "GPU-00000000-0000-0000-0000-00000000000b", "index": 1, "name": "T4", "vram_gb": 16.0});
        let mut data = json!({"id": "node-a"});
        carry_gpus_on_register(&mut data, Some(&stored), &json!({"gpus": [other.clone()]}));
        assert_eq!(data["gpus"], json!([other]));
        // A different node id, and a record past the carry age, give nothing.
        let mut d2 = json!({"id": "node-b"});
        carry_gpus_on_register(&mut d2, stored_for_carry(Some(&stored), "node-b", 1010.0), &json!({}));
        assert!(d2.get("gpus").is_none());
        let mut d3 = json!({"id": "node-a"});
        carry_gpus_on_register(&mut d3, stored_for_carry(Some(&stored), "node-a", 1_000_000.0), &json!({}));
        assert!(d3.get("gpus").is_none());
        // A record with no cards carries none.
        let mut d4 = json!({"id": "node-a"});
        carry_gpus_on_register(&mut d4, Some(&json!({"id": "node-a", "gpus": []})), &json!({}));
        assert!(d4.get("gpus").is_none());
    }

    /// Heartbeats are unchanged: a beat without cards clears them.
    #[test]
    fn a_heartbeat_without_cards_still_clears_them() {
        let mut data = json!({"id": "node-a", "gpus": [card()]});
        carry_gpus(&mut data, &json!({}));
        assert!(data.get("gpus").is_none());
    }

    #[test]
    fn the_register_path_calls_it_after_the_routing_carry() {
        let own = crate::test_src::own_code(include_str!("cluster.rs"));
        let reg = crate::test_src::fn_body(&own, "async fn node_register_body(");
        assert!(reg.contains("carry_gpus_on_register(&mut data, from, &body);"));
    }
}

#[cfg(test)]
mod hold_release_tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A node agent on loopback that records each request (method, path,
    /// body) and answers 200. The real `NodeLink` and HTTP client run against
    /// it; only the far end is fake.
    async fn recording_agent() -> (String, Arc<Mutex<Vec<(String, String, Value)>>>) {
        let seen: Arc<Mutex<Vec<(String, String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let log = seen.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let log = log.clone();
                tokio::spawn(async move {
                    let mut raw: Vec<u8> = Vec::new();
                    let mut buf = [0u8; 8192];
                    loop {
                        let n = match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => n,
                        };
                        raw.extend_from_slice(&buf[..n]);
                        let text = String::from_utf8_lossy(&raw).to_string();
                        if let Some(end) = text.find("\r\n\r\n") {
                            let want = text[..end]
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    k.trim().eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<usize>().ok())?
                                })
                                .unwrap_or(0);
                            if raw.len() >= end + 4 + want {
                                break;
                            }
                        }
                    }
                    let text = String::from_utf8_lossy(&raw).to_string();
                    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
                    let mut first = head.lines().next().unwrap_or("").split_whitespace();
                    let method = first.next().unwrap_or("").to_string();
                    let path = first.next().unwrap_or("").to_string();
                    log.lock().unwrap().push((method, path, serde_json::from_str(body).unwrap_or(Value::Null)));
                    let reply = "{}";
                    let out = format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{reply}", reply.len());
                    let _ = sock.write_all(out.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        (base, seen)
    }

    fn widened(op: &str, generation: u64) -> Value {
        json!({"gpu_contention": {"state": "held", "lease": {"operation_id": op, "generation": generation}}})
    }

    /// The release names the lease's own generation and the operation id this
    /// call sent, and asks nothing more of the agent.
    #[tokio::test]
    async fn ending_a_widened_hold_names_the_leases_own_generation_and_operation_id() {
        let (base, seen) = recording_agent().await;
        let link = crate::node_link::NodeLink::for_test_base(&base);
        let ended = end_widened_hold(&link, &widened("op-a", 7), &json!({"operation_id": "op-a"})).await;
        assert!(ended, "the agent accepted the release");
        let got = seen.lock().unwrap().clone();
        assert_eq!(got.len(), 1, "one release: {got:?}");
        assert_eq!((got[0].0.as_str(), got[0].1.as_str()), ("POST", "/gpu/release"));
        assert_eq!(got[0].2["generation"], json!(7), "the lease's generation, not a default: {:?}", got[0].2);
        assert_eq!(got[0].2["operation_id"], json!("op-a"));
        assert_eq!((got[0].2["force"].clone(), got[0].2["legacy"].clone()), (json!(false), json!(false)));
        // Another lease, another generation: the sent value follows the lease.
        let ended = end_widened_hold(&link, &widened("op-b", 12), &json!({"operation_id": "op-b"})).await;
        assert!(ended);
        assert_eq!(seen.lock().unwrap()[1].2["generation"], json!(12));
    }

    /// A lease held under a different operation id than the one this call sent
    /// is somebody else's: it is not released, and nothing is sent.
    #[tokio::test]
    async fn a_lease_under_another_operation_id_is_not_ended() {
        let (base, seen) = recording_agent().await;
        let link = crate::node_link::NodeLink::for_test_base(&base);
        assert!(!end_widened_hold(&link, &widened("op-other", 7), &json!({"operation_id": "op-a"})).await);
        // No operation id sent, a lease with none, no lease at all.
        assert!(!end_widened_hold(&link, &widened("", 7), &json!({"operation_id": ""})).await);
        assert!(!end_widened_hold(&link, &widened("op-a", 7), &json!({})).await);
        assert!(!end_widened_hold(&link, &json!({"gpu_contention": {"state": "free"}}), &json!({"operation_id": "op-a"})).await);
        assert!(!end_widened_hold(&link, &json!({"gpu_contention": {"lease": {"generation": 7}}}), &json!({"operation_id": "op-a"})).await);
        assert!(seen.lock().unwrap().is_empty(), "nothing was sent to the agent: {:?}", seen.lock().unwrap());
    }

    /// Placing onto a lent card: the handler cannot run without its stores, so
    /// the property is read from its source, and only the structure that makes
    /// the refusal unconditional is asserted: the check is one statement at
    /// the top level of the card block, whose own condition and body never
    /// name `force`, it propagates its refusal, and it runs before the first
    /// write. (The decision itself, `held_refusal`, takes no `force` and is
    /// exercised in lane_devices.)
    #[test]
    fn placement_put_judges_a_lent_card_unconditionally_before_any_write() {
        fn depth(text: &str) -> (i32, i32) {
            let (mut d, mut lo, mut in_str, mut esc) = (0i32, 0i32, false, false);
            for c in text.chars() {
                if in_str {
                    match (esc, c) {
                        (true, _) => esc = false,
                        (false, '\\') => esc = true,
                        (false, '"') => in_str = false,
                        _ => {}
                    }
                    continue;
                }
                match c {
                    '"' => in_str = true,
                    '{' => d += 1,
                    '}' => {
                        d -= 1;
                        lo = lo.min(d);
                    }
                    _ => {}
                }
            }
            (d, lo)
        }
        let own = crate::test_src::own_code(include_str!("cluster.rs"));
        let put = crate::test_src::fn_body(&own, "async fn placement_put(");
        let call = "crate::lane_devices::held_refusal(";
        assert_eq!(put.matches(call).count(), 1, "one lent-card check");
        let held = put.find(call).unwrap();
        let first_write = put.find(&format!("sqlx{}query(", "::")).expect("the placement write");
        assert!(held < first_write, "judged before the first write");
        // The card block: its header names no `force`, and it opens at the
        // function's own level (the statement before it ended with `;`).
        let header = "if crate::backend_key::is_kind(&backend, \"vllm\") || backend.contains(crate::backend_key::SEP) || body.gpu.is_some() {";
        let block = put.find(header).expect("the card block");
        assert!(block < held && !header.contains("force"));
        assert_eq!(put[..block].trim_end().chars().last(), Some(';'), "the card block is not inside another branch");
        let (outer_net, _) = depth(&put[put.find('{').unwrap() + 1..block]);
        assert_eq!(outer_net, 0, "the card block sits at the top level of the handler");
        // From the block's opening to the call: no branch opened, none closed,
        // and no `force` read.
        let between = &put[block + header.len()..held];
        assert_eq!(depth(between), (0, 0), "the check is not inside an if or match:\n{between}");
        assert!(!between.contains("force"), "no `force` between the card block and the check:\n{between}");
        // The call is its own statement and its refusal propagates.
        assert_eq!(put[..held].trim_end().chars().last(), Some(';'), "a statement of its own, not part of a condition");
        let stmt = &put[held..held + put[held..].find(';').unwrap()];
        assert!(stmt.trim_end().ends_with(".map_err(lane_refusal)?"), "the refusal is returned:\n{stmt}");
    }
}
