// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Model classes and aliases — what an external consumer may ask for, and
//! the ordered list of concrete backends that answer for it
//! phase 1.
//!
//! A *class* is a name a consumer sends as `model` (`chat-default`,
//! `gemma4:12b`, `fast`), resolving to an ORDERED list of candidates — one
//! `(node, backend, model)` each. An *alias* is a second name for a class
//! (`default`, `auto`, an operator-declared spelling of the same model).
//!
//! Two sources, one table:
//!
//! * **Declared** (`noo_model_classes` + `noo_model_aliases`, written by
//!   `noo cluster class set` / `cluster seed`). A declared candidate's
//!   `model` is NULL when it means "whatever the placement on that node
//!   serves" — the table never restates what `noo_backend_placements`
//!   already declares. Only a declared candidate may carry `degraded:
//!   true`, and only a degraded candidate may answer with a different
//!   model than the class's first one.
//! * **Derived** when nothing is declared: one class per distinct served
//!   model, holding only that model's candidates. A request that NAMES a
//!   model goes to that model's nodes first (see "Preferences" below).
//!
//! ## `chat-default` is the whole mesh (operator rule, 2026-10-17)
//!
//! An unpinned request (`model` absent, `default`, `auto`, blank) means
//! "any live chat-capable node", chosen per request. Undeclared,
//! `chat-default` is **dynamic**: every running chat-role candidate on
//! every node, whatever model it serves, ranked by [`rank_key`]. Nodes are
//! multipurpose and come and go — a busy, hot, stalled or offline node
//! drops down or out of the ranking on its own and climbs back the same
//! way; nothing is pinned to one model or one node. The yaml's
//! `cluster.backends.<x>.model` is a PLACEMENT hint (what onboarding put on
//! the local backend), never a routing pin: it does not narrow the default.
//!
//! Three things steer an unpinned request: a concrete model name (its
//! derived class), an explicit node (`node` / `X-Noo-Node`, see
//! [`select`]), or a DECLARED `chat-default` (`noo cluster class set
//! chat-default …`). `noo cluster class list` says which default is live:
//! `dynamic (all live chat nodes)` or `declared`.
//!
//! ## Preferences, not selections (operator rule, 2026-10-19)
//!
//! A model name, an alias, a declared class — all of them say which
//! candidates to try FIRST, never which are the only ones. Behind a class's
//! own candidates [`select`] appends every other live chat candidate in the
//! dynamic ranking (`fallback,` in the rank, `+mesh` in the label), and a
//! model nothing serves resolves to the dynamic default instead of a 404.
//! The mesh heals: when the node a caller preferred is off doing something
//! else, another node answers, slower or smaller, and the served-model
//! header says which. Live failure that day: trellion named node-a's vLLM
//! model while node-a's GPU ran a voice test, and every knowledge answer
//! failed with `model_not_found` although two other nodes served chat.
//! A node pin is a preference too: that node first, then the class's other
//! nodes, then the mesh. Only a STRICT node pin (`X-Noo-Node-Strict` /
//! `node_strict`, for locality or privacy) keeps a request on one node.
//!
//! The dynamic ranking, lowest first ([`rank_key`]): degraded, unhealthy
//! (stale heartbeat, unreachable, quarantined), stalled in the last
//! [`STALL_DEMOTION`] (5 min), thermal `serious`/`critical`, every slot
//! busy (the agent's `backend_containers.<b>.{in_flight, slots, queued}`,
//! the shorter queue first: [`full_rank`]), then the lane state (serving,
//! on demand, unconfirmed: [`LaneState::rank`]), GPU shared
//! with a foreign workload (`gpu_contention.state: shared`; a lane listed in
//! `gpu_contention.paused_backends` is not a candidate at all), engine (vLLM,
//! then a GPU runtime, then CPU), larger model first (parameter estimate,
//! [`quality_of`]), fewest requests in flight from this gateway, heartbeat
//! load. A quarantined node and a thermal-`critical` node are EXCLUDED
//! (`skipped`) unless nothing else is left, and then used with a warning.
//!
//! A declared class may be a **pool** (`noo cluster class set … --pool`):
//! its non-degraded candidates are peers, not a failover order. Each
//! request goes to the healthy one with the fewest requests this gateway
//! has in flight to it, then the lowest heartbeat load, then position.
//! Comparable replicas use recent completion times within idle or busy
//! groups (see `pool_speed`) —
//! so one class spreads across nodes instead of queueing on the first.
//! Peers may serve different models (the operator declared them
//! interchangeable); failover and `--degraded` work as in any class. A
//! request that names a concrete model or node still goes exactly there.
//!
//! Resolution of a `model` hint: absent / `default` / `auto` → `chat-default`;
//! an alias → its class; a class name → that class; a concrete model name →
//! the derived class of that model, then the rest of the mesh; a name
//! nothing serves → `chat-default`. Candidate order within a class:
//! non-degraded before degraded, healthy before not, declared position,
//! then load.
//!
//! The pure parts (`build_table`, `resolve_hint`, `ordered`) take plain
//! facts and are tested without NATS or Postgres; `load_table` is the thin
//! loader that reads the `mesh_nodes` KV, the placements and the
//! declarations (both cached ~30 s, operator speed, like `non_chat_backends`).

use std::collections::{BTreeMap, HashMap};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::Result;
use serde::Serialize;
use serde_json::Value;

use crate::state::AppState;

/// The class every unqualified request resolves to.
pub const CHAT_DEFAULT: &str = "chat-default";

/// Built-in aliases for [`CHAT_DEFAULT`]. `model_hint` already drops them,
/// so they reach the resolver as `None`; they are listed here so the
/// catalogue can show them as ids a consumer may send.
pub const BUILTIN_ALIASES: [&str; 2] = ["default", "auto"];

/// Purpose aliases (proposal i145): the fixed names a caller sends instead
/// of a model name, so which model serves that purpose is a preference in
/// the DB, not a value in the caller's env. trellion's answers and page
/// extraction send `knowledge`; the worker's conversation (temporal)
/// extraction sends `graph`; a decision call that names no model sends
/// `decision`. Undeclared, each one means [`CHAT_DEFAULT`] (the whole mesh)
/// and is NOT a fallback here: no preference was unmet (the decision route
/// itself asks the [`DECISION_ROLE`] placements first, and labels a chat
/// model that answers an undeclared `decision` as a fallback). Unlike the
/// built-ins they may be declared (`noo cluster class set <class> …
/// --alias knowledge`), and the declaration wins.
pub const PURPOSE_ALIASES: [&str; 3] = ["knowledge", "graph", "decision"];

/// The node agent's heartbeat cadence (node-agent-go `config.HeartbeatInterval`
/// default, seconds). A record older than twice this is a node the gateway
/// is not hearing from; its candidates sort after the ones it is.
pub const HEARTBEAT_INTERVAL_SECS: f64 = 30.0;

/// How long a candidate that stalled (connected, then produced nothing in
/// time) or timed out sorts after every candidate that did not. Five
/// minutes: long enough that a wedged engine or a node busy with something
/// else (a GPU in a VR session, a model build) stops taking every new
/// request in its first 30 s window, short enough that it rejoins on its
/// own once it recovers. Process-wide, written by the raw chat failover
/// loop and the agent loop's `send_llm_with_fallback`.
pub const STALL_DEMOTION: Duration = Duration::from_secs(300);

// ── declarations ─────────────────────────────────────────────────────────

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DeclaredCandidate {
    pub node_id: String,
    pub backend: String,
    /// `None` = the model the placement (or, failing that, the node's
    /// heartbeat) says this backend serves.
    pub model: Option<String>,
    pub degraded: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct DeclaredClass {
    pub name: String,
    pub candidates: Vec<DeclaredCandidate>,
    /// Non-degraded candidates share the load instead of failing over in
    /// order (see the module doc).
    pub pool: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Declarations {
    pub classes: Vec<DeclaredClass>,
    /// `(alias, class)`.
    pub aliases: Vec<(String, String)>,
}

/// A class or alias name an operator may declare: lowercase-insensitive
/// ASCII letters, digits and `. _ - : /`, 1..=128 chars, and not a built-in
/// alias (those always mean `chat-default`).
pub fn valid_name(name: &str) -> Result<(), String> {
    let n = name.trim();
    if n.is_empty() || n.len() > 128 {
        return Err("a class or alias name is 1-128 characters".into());
    }
    if !n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':' | '/')) {
        return Err(format!("'{n}' has characters outside [A-Za-z0-9._-:/]"));
    }
    if BUILTIN_ALIASES.iter().any(|b| b.eq_ignore_ascii_case(n)) {
        return Err(format!("'{n}' is a built-in alias of {CHAT_DEFAULT} and cannot be redeclared"));
    }
    Ok(())
}

// ── facts ────────────────────────────────────────────────────────────────

/// What the gateway knows about one node, flattened from its `mesh_nodes`
/// record and the placements table. Built by [`node_facts_from_kv`]; tests
/// build it by hand.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct NodeFacts {
    pub node_id: String,
    pub ip: String,
    /// `(backend, model)` the heartbeat reports running.
    pub running: Vec<(String, String)>,
    /// Inference backends the heartbeat lists with NO model (185a). They are
    /// not in `running` and so in no class; `load_table` says so, rate-limited.
    pub unreported: Vec<String>,
    /// Model names the node has locally (Ollama tags, GGUFs).
    pub available_models: Vec<String>,
    /// Backends whose CHAT model `model_presence` reports absent (`present:
    /// false`). An absent embed/rerank model on the backend is not counted.
    pub model_missing: Vec<String>,
    /// Backends whose placement role is not `chat`.
    pub non_chat: Vec<String>,
    /// `(backend, model)` the agent's `model_presence` reports under a role
    /// other than chat (`ollama#embed`). Empty from an agent that predates
    /// the field: the placements and the name registry still apply.
    pub reported_non_chat_models: Vec<(String, String)>,
    /// The heartbeat's `load` as stored (`current_load`, 0.0-1.0). `None`
    /// = the agent did not report a number: unknown, ranked after every
    /// reported load, never read as idle.
    pub load: Option<f64>,
    pub tier: Option<i64>,
    /// `vram_gb > 0`, or unified memory (Apple silicon).
    pub gpu: bool,
    /// Seconds since the last heartbeat; `None` = no timestamp.
    pub heartbeat_age_secs: Option<f64>,
    /// `false` only when the reachability probe RECORDED a failure.
    pub inbound_ok: bool,
    /// The heartbeat's `thermal_state` (`nominal|fair|serious|critical`).
    pub thermal: Option<String>,
    /// `status: quarantined` (the auto-quarantine evaluator's verdict).
    pub quarantined: bool,
    /// `status: offline`.
    pub offline: bool,
    /// `(model, size_bytes)` from the heartbeat's `model_stats`.
    pub model_sizes: Vec<(String, u64)>,
    /// `gpu_contention.state == "shared"`: something else on the node (a
    /// game, a model build) is using the GPU. Absent = free.
    pub gpu_shared: bool,
    /// Per backend, the agent's own count of requests in flight (every
    /// caller, not only this gateway), its slots, and how many wait queued
    /// on it: `backend_containers.<bt>.{in_flight, slots, queued}` (i159).
    /// A backend with unknown slots (0 or absent) is not listed.
    pub slots: Vec<(String, Slots)>,
    /// `gpu_contention.paused_backends`: lanes the node yielded; never
    /// candidates while listed.
    pub paused_backends: Vec<String>,
    /// `(backend, reason)` whose `backend_containers.<b>.serving` is
    /// `false`: the agent saw its model server fail to answer (185b case 2,
    /// a wedged engine behind a beating agent). Only an explicit `false`
    /// counts; an agent that predates the field reports nothing and every
    /// backend reads as serving.
    pub not_serving: Vec<(String, String)>,
    /// The heartbeat's `lanes` (i403): one per (backend, placed model), with
    /// the state the agent derived. `None` from an agent that predates the
    /// field; `running` then comes from `running_backends` as before. When it
    /// is `Some`, `running` holds only the routable chat lanes.
    pub lanes: Option<Vec<Lane>>,
    /// Seconds until this node's first heartbeat is due, while it is
    /// awaiting one: its record was written by a registration
    /// (`registered_at`) less than [`HEARTBEAT_INTERVAL_SECS`] ago and no
    /// beat has landed since (`last_heartbeat` absent or older). `None`
    /// otherwise. See [`first_beat_wait`].
    pub first_beat_due_secs: Option<f64>,
}

/// One row of `noo_backend_placements` as the table needs it:
/// `(node_id, backend, model, role)`.
pub type PlacementRow = (String, String, Option<String>, String);

/// A lane's state as its node agent derives it (i403). The gateway's own
/// overlays still win over it: liveness, a GPU hold or `paused_backends`,
/// and `backend_containers.<b>.serving: false` ([`backend_health`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LaneState {
    /// The runtime confirms the placed model.
    Serving,
    /// On disk, not loaded (ollama idle): the first call pays the load.
    OnDemand,
    /// The engine is starting or warming, or reconciling to a new placement.
    Loading,
    /// Placed, and the agent's model presence says it is not on disk.
    Missing,
    /// Running, named, and no placement explains it (a native engine).
    Unplaced,
    /// Placed, and the agent cannot tell yet (reason `no presence yet`).
    Unknown,
    /// Placed and not running, unhealthy, or running unnamed: not routed.
    Down,
    /// A word this gateway does not know (a newer agent). Not routed: a state
    /// the gateway cannot read is not a state it may assume serves.
    Other(String),
}

impl LaneState {
    pub fn parse(s: &str) -> LaneState {
        match s {
            "serving" => LaneState::Serving,
            "on_demand" => LaneState::OnDemand,
            "loading" => LaneState::Loading,
            "missing" => LaneState::Missing,
            "unplaced" => LaneState::Unplaced,
            "unknown" => LaneState::Unknown,
            "down" => LaneState::Down,
            other => LaneState::Other(other.to_string()),
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            LaneState::Serving => "serving",
            LaneState::OnDemand => "on_demand",
            LaneState::Loading => "loading",
            LaneState::Missing => "missing",
            LaneState::Unplaced => "unplaced",
            LaneState::Unknown => "unknown",
            LaneState::Down => "down",
            LaneState::Other(s) => s,
        }
    }

    /// Where the lane ranks inside a class, lowest first; `None` = not
    /// routable. Serving, then on demand (pays a load), then the lanes the
    /// agent could not confirm.
    pub fn rank(&self) -> Option<u8> {
        match self {
            LaneState::Serving => Some(0),
            LaneState::OnDemand => Some(1),
            LaneState::Unknown | LaneState::Unplaced => Some(2),
            LaneState::Loading | LaneState::Missing | LaneState::Down | LaneState::Other(_) => None,
        }
    }
}

/// One entry of the heartbeat's `lanes` (i403).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lane {
    pub backend: String,
    /// The placed model, verbatim; never empty (a lane without one is dropped).
    pub model: String,
    /// The placement role; `""` or `chat` is a chat lane.
    pub role: String,
    pub state: LaneState,
    pub reason: String,
}

impl Lane {
    pub fn is_chat(&self) -> bool {
        matches!(self.role.as_str(), "" | "chat")
    }

    /// One `lanes` entry, or `None` when it names no backend or no model.
    ///
    /// An absolute path (a llamacpp or reranker placement, `/models/x.gguf`)
    /// is named by its file, as `running_backends` names it
    /// (`docker/client.go`, MODEL_PATH after the last `/`), so the lane keeps
    /// the class name clients already send. A repo id (`google/gemma-…`) is
    /// not a path and is kept whole.
    pub fn from_value(v: &Value) -> Option<Lane> {
        let text = |k: &str| v.get(k).and_then(Value::as_str).map(str::trim).unwrap_or("").to_string();
        let backend = text("backend");
        let model = model_name(&text("model")).to_string();
        if backend.is_empty() || model.is_empty() {
            return None;
        }
        Some(Lane { backend, model, role: text("role"), state: LaneState::parse(&text("state")), reason: text("reason") })
    }
}

/// The name a placed model is served under: an absolute path is named by its
/// file, anything else is the name itself (see [`Lane::from_value`]).
fn model_name(placed: &str) -> &str {
    if placed.starts_with('/') { placed.rsplit('/').next().unwrap_or("") } else { placed }
}

/// A node's lane for `(backend, model)`, when its agent reports lanes.
/// The routing rank of a node's lane for (backend, model): its state's
/// [`LaneState::rank`], or 0 when the node sends no matching lane (an agent
/// that predates lanes). The class table's candidates and the KV-scan
/// resolver (backend.rs) both rank by this one function, so a pinned model
/// and raw chat cannot disagree on lane state.
pub fn lane_rank_of(n: &NodeFacts, backend: &str, model: &str) -> u8 {
    lane_of(n, backend, model).and_then(|l| l.state.rank()).unwrap_or(0)
}

fn lane_of<'a>(n: &'a NodeFacts, backend: &str, model: &str) -> Option<&'a Lane> {
    n.lanes.as_ref()?.iter().find(|l| l.backend == backend && same_model(&l.model, model))
}

// ── the table ────────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CandidateStatus {
    /// The node's heartbeat reports this backend serving this model.
    Placed,
    /// Not running, but the model is in the node's `available_models`; the
    /// node proxy passes a named model through, so it is routable.
    Available,
    /// Neither — skipped at routing, reported by `noo cluster verify`.
    Unplaced,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Candidate {
    pub node_id: String,
    pub backend: String,
    pub model: String,
    /// What the declaration said, when it said anything: `None` = "the
    /// placement's model". Exported by `cluster seed --export` so a seed
    /// file never restates a placement.
    pub declared_model: Option<String>,
    /// Declared position (0 = first). Derived classes number their sort order.
    pub position: usize,
    pub degraded: bool,
    pub status: CandidateStatus,
    pub healthy: bool,
    /// Why not healthy, for the operator surfaces; empty when healthy.
    pub health: String,
    /// `None` = not reported (see [`NodeFacts::load`]); sorts last.
    pub load: Option<f64>,
    /// The node-agent address work is sent to (`https://<ip>:8081`), or the
    /// controller-local docker URL when the node has no registered address.
    /// Not serialised: no API surface carries a dial address.
    #[serde(skip)]
    pub url: String,
    #[serde(skip)]
    tier: Option<i64>,
    /// `vram_gb > 0` or unified memory on the node.
    pub gpu: bool,
    /// Parameter estimate in billions ([`quality_of`]); `None` = unknown.
    pub params_b: Option<f64>,
    /// The node's `thermal_state`, when it reports one.
    pub thermal: Option<String>,
    pub quarantined: bool,
    /// The node reports its GPU shared with a foreign workload.
    pub gpu_shared: bool,
    /// This backend's occupancy from its agent; `None` = unknown (never full).
    pub slots: Option<Slots>,
    /// The class this candidate was selected through, as logs print it
    /// (`chat-default(dynamic)`); set by [`select`].
    #[serde(skip)]
    pub class_label: String,
    /// Why it ranks where it does (`rank=gpu,params=12,load=0.20`); set by
    /// [`select`] for the logs.
    #[serde(skip)]
    pub rank: String,
    /// The agent's lane state for this candidate (i403); absent from an
    /// agent that predates `lanes`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lane_state: Option<String>,
    /// [`LaneState::rank`]: 0 serving (or an older agent), 1 on demand, 2
    /// unconfirmed. Sorts right after health in every class order.
    #[serde(skip)]
    lane_rank: u8,
    /// An `unplaced` lane: in its model's derived class, never in the
    /// dynamic default (P2: an undeclared engine is not the default).
    #[serde(skip)]
    unplaced_lane: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Class {
    pub name: String,
    pub declared: bool,
    pub candidates: Vec<Candidate>,
    /// A declared pool: candidates are picked by in-flight requests and load.
    pub pool: bool,
    /// The undeclared `chat-default`: every live chat candidate on every
    /// node, ranked by [`rank_key`].
    pub dynamic: bool,
}

impl Candidate {
    /// A candidate the legacy resolver produced (the static `OLLAMA_URL`
    /// last resort on a standalone controller): routable, assumed healthy,
    /// first and only.
    pub fn synthetic(node_id: String, backend: String, model: String, url: String) -> Candidate {
        Candidate {
            node_id,
            backend,
            model,
            declared_model: None,
            position: 0,
            degraded: false,
            status: CandidateStatus::Placed,
            healthy: true,
            health: String::new(),
            load: None,
            url,
            tier: None,
            gpu: false,
            params_b: None,
            thermal: None,
            quarantined: false,
            gpu_shared: false,
            slots: None,
            class_label: String::new(),
            rank: String::new(),
            lane_state: None,
            lane_rank: 0,
            unplaced_lane: false,
        }
    }

    /// Set the lane rank, for tests outside this module that need a lane in
    /// a given state.
    #[cfg(test)]
    pub fn set_lane_rank(&mut self, rank: u8) {
        self.lane_rank = rank;
    }

    /// The lane state's rank (0 serving, then on demand, then unconfirmed):
    /// the key [`rank_key`] and [`pool_key`] order on.
    pub fn lane_rank(&self) -> u8 {
        self.lane_rank
    }

    /// Thermal `critical` or quarantined: out of a dynamic default or a pool
    /// unless nothing else is left. The reason, for the logs.
    pub fn exclusion(&self) -> Option<String> {
        if self.quarantined {
            Some("quarantined".into())
        } else if self.thermal.as_deref() == Some("critical") {
            Some("thermal critical".into())
        } else {
            None
        }
    }
}

impl Class {
    pub fn healthy_count(&self) -> usize {
        self.candidates.iter().filter(|c| c.healthy && c.status != CandidateStatus::Unplaced).count()
    }
    pub fn routable_count(&self) -> usize {
        self.candidates.iter().filter(|c| c.status != CandidateStatus::Unplaced).count()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct ClassTable {
    pub classes: Vec<Class>,
    /// `(alias, class)`, built-ins first.
    pub aliases: Vec<(String, String)>,
    /// The dynamic pool of every live chat candidate, kept even when
    /// `chat-default` is declared: a node pin with no model selects from it.
    #[serde(skip)]
    pub all_chat: Option<Class>,
    /// Every node with a heartbeat record, chat-capable or not — so a node
    /// pin can tell "no such node" (422) from "serves no chat" (409).
    #[serde(skip)]
    pub nodes: Vec<String>,
    /// Chat lanes the agents report that no class routes to (`loading`,
    /// `missing`, a state this gateway does not know), as
    /// `(node, backend, model, why)`. `load_table` logs them.
    #[serde(skip)]
    pub skipped_lanes: Vec<(String, String, String, String)>,
    /// `(node, seconds until its first beat is due)` for every node that
    /// registered and has not beaten since ([`NodeFacts::first_beat_due_secs`]).
    #[serde(skip)]
    pub first_beat_due: Vec<(String, f64)>,
}

impl ClassTable {
    pub fn class(&self, name: &str) -> Option<&Class> {
        self.classes.iter().find(|c| c.name == name)
            .or_else(|| self.classes.iter().find(|c| same_model(&c.name, name)))
    }

    /// Every id a consumer may send as `model`: classes then aliases.
    pub fn ids(&self) -> Vec<String> {
        let mut out: Vec<String> = self.classes.iter().map(|c| c.name.clone()).collect();
        for (a, _) in &self.aliases {
            if !out.iter().any(|x| same_model(x, a)) {
                out.push(a.clone());
            }
        }
        out
    }
}

/// Ollama reports `name:tag` and treats a missing tag as `:latest`; neither
/// runtime's naming is case-significant. Same rule as `model_matches_pin`.
pub fn norm_model(m: &str) -> String {
    let m = m.trim().to_ascii_lowercase();
    m.strip_suffix(":latest").map(str::to_string).unwrap_or(m)
}

pub(crate) fn same_model(a: &str, b: &str) -> bool {
    norm_model(a) == norm_model(b)
}

/// True for a model name that is an embedding or reranking model, never a
/// chat model: the registry that still works when an old agent sends no role
/// and no placement names the model (the controller's adopted
/// `noo-ollama-embed` hosts the embedder without any embed placement row).
/// Conservative on purpose: a family name or an explicit `embed`/`rerank`
/// token, nothing a chat model is called.
pub fn is_embedding_model_name(model: &str) -> bool {
    let m = norm_model(model);
    let base = m.rsplit('/').next().unwrap_or(&m);
    if base.contains("embed") || base.contains("rerank") {
        return true;
    }
    ["harrier", "bge-", "bge:", "e5-", "gte-", "all-minilm", "minilm", "snowflake"]
        .iter()
        .any(|p| base.starts_with(p))
        || base == "bge"
}

/// What a running `(backend, model)` on this node is for chat: the model to
/// list as the chat candidate, or `None` when the backend is serving a
/// non-chat model with no chat model placed beside it.
///
/// The candidate's model is the model PLACED for the chat role, not "whatever
/// the heartbeat says is loaded": on a shared ollama the loaded model flips
/// between the chat model and the embedder. Evidence the reported model is not
/// chat, in order: an embed/rerank placement row for it, the agent's own
/// `model_presence` role, then the name registry (works for an old agent that
/// sends no role at all, and for an embedder that has no placement row). A
/// model the operator placed as chat is always chat.
fn chat_model_for(n: &NodeFacts, placements: &[PlacementRow], backend: &str, reported: &str) -> Option<String> {
    let rows = || placements.iter().filter(|(node, b, _, _)| node == &n.node_id && b == backend);
    let placed_chat: Vec<&str> = rows().filter(|(_, _, _, r)| r == "chat").filter_map(|(_, _, m, _)| m.as_deref()).collect();
    if placed_chat.iter().any(|m| same_model(m, reported)) {
        return Some(reported.to_string());
    }
    let not_chat = rows().any(|(_, _, m, r)| r != "chat" && m.as_deref().is_some_and(|m| same_model(m, reported)))
        || n.reported_non_chat_models.iter().any(|(b, m)| b == backend && same_model(m, reported))
        || is_embedding_model_name(reported);
    if !not_chat {
        return Some(reported.to_string());
    }
    placed_chat.first().map(|m| m.to_string())
}

/// Lower sorts first: vLLM, then a GPU-backed runtime, then CPU.
fn engine_rank(backend: &str, gpu: bool) -> u8 {
    if crate::backend_key::is_vllm(backend) {
        0
    } else if gpu {
        1
    } else {
        2
    }
}

/// A load as a sort key: a reported load x100 (the scale is 0.0-1.0), and
/// an unreported one after every reported load. An agent that cannot read
/// its load omits it; reading that as 0.0 made the node look the least
/// loaded and drew work to it.
pub fn load_key(load: Option<f64>) -> i64 {
    load.map(|l| (l * 100.0) as i64).unwrap_or(i64::MAX)
}

fn derive_key(c: &Candidate) -> (u8, u8, i64, i64) {
    (c.lane_rank, engine_rank(&c.backend, c.gpu), c.tier.unwrap_or(i64::MAX), load_key(c.load))
}

/// The routing order within a class, lowest first: non-degraded, healthy,
/// lane state (serving, on demand, unconfirmed), declared position, load. A
/// function so the ORDER is what gets tested.
pub fn order_key(c: &Candidate) -> (u8, u8, u8, usize, i64) {
    (
        if c.degraded { 1 } else { 0 },
        if c.healthy { 0 } else { 1 },
        c.lane_rank,
        c.position,
        load_key(c.load),
    )
}

/// A backend's occupancy as its node agent reports it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Slots {
    pub in_flight: u32,
    pub total: u32,
    pub queued: u32,
}

/// 0 when the candidate can start a request now; 1 + its queue when every
/// slot is taken. Busy is the larger of the agent's count (every caller,
/// as of its last heartbeat) and this gateway's own live count, so neither
/// a stale heartbeat nor callers this gateway cannot see hide a full node.
/// Unknown slots are never "full". 2026-11-01: a console turn sat behind two
/// external callers on node-mac's ollama while node-a's vLLM was free.
pub fn full_rank(c: &Candidate, in_flight: usize) -> u32 {
    match c.slots {
        Some(s) if s.total > 0 && (s.in_flight as usize).max(in_flight) >= s.total as usize => 1 + s.queued,
        _ => 0,
    }
}

/// Can this candidate start a request well NOW: not stalled in the last
/// [`STALL_DEMOTION`], not thermally `serious`/`critical`, a free slot (a
/// full backend after every one that can start now, the shorter queue
/// first: [`full_rank`]). Ranked BEFORE the lane state in [`rank_key`] and
/// [`pool_key`]: a serving lane that is full or stalled must not beat a free
/// on-demand peer (the 2026-11-01 incident #621 fixed, which lane state
/// (#669) brought back whenever the free peer's model was not resident).
/// Among equally available candidates the lane state still decides, so a
/// serving lane wins over an on-demand one. One function, so the two keys
/// cannot order these differently.
pub fn availability_key(c: &Candidate, in_flight: usize, stalled: bool) -> (u8, u8, u32) {
    (if stalled { 1 } else { 0 }, thermal_rank(c.thermal.as_deref()), full_rank(c, in_flight))
}

/// How well a candidate stands to start a request now, lowest best: the
/// leading components of [`pool_key`] and [`rank_key`], in their order and
/// before any in-flight, load, speed, engine or position tie-break:
/// not degraded, healthy, [`availability_key`], lane state, GPU not shared.
/// Caller affinity and the batch gate's lane steering may move a candidate
/// ahead of another only when it stands no worse by this key; a test holds
/// it to be exactly the leading part of both keys.
pub type StandingKey = (u8, u8, (u8, u8, u32), u8, u8);

pub fn standing_key(c: &Candidate, in_flight: usize, stalled: bool) -> StandingKey {
    (
        if c.degraded { 1 } else { 0 },
        if c.healthy { 0 } else { 1 },
        availability_key(c, in_flight, stalled),
        c.lane_rank,
        if c.gpu_shared { 1 } else { 0 },
    )
}

/// The dynamic default's routing order, lowest first: non-degraded,
/// healthy, available now ([`availability_key`]: not stalled, not
/// thermally hot, a free slot), lane state ([`LaneState::rank`]), GPU not
/// shared with a foreign workload
/// (`gpu_contention.state: shared`), engine (vLLM < GPU runtime < CPU), the larger
/// model (`-params`, tenths of a billion), fewest requests in flight from
/// this gateway, heartbeat load, position. A function so the ORDER is what
/// gets tested.
pub fn rank_key(c: &Candidate, in_flight: usize, stalled: bool) -> (u8, u8, (u8, u8, u32), u8, u8, u8, i64, usize, i64, usize) {
    (
        if c.degraded { 1 } else { 0 },
        if c.healthy { 0 } else { 1 },
        availability_key(c, in_flight, stalled),
        c.lane_rank,
        if c.gpu_shared { 1 } else { 0 },
        engine_rank(&c.backend, c.gpu),
        -((c.params_b.unwrap_or(0.0) * 10.0) as i64),
        in_flight,
        load_key(c.load),
        c.position,
    )
}

/// `serious` and `critical` sort after every cooler candidate.
fn thermal_rank(t: Option<&str>) -> u8 {
    match t {
        Some("serious") | Some("critical") => 1,
        _ => 0,
    }
}

/// A candidate's model size in billions of parameters — the quality key of
/// the dynamic default. From the name first (`gemma4:12b`, `gemma4:e2b-it-qat`,
/// `google/gemma-4-12B-it-qat-w4a16-ct`: [`crate::placement_fit::params_b`];
/// a vLLM lane reports no sizes, so its HF name is the only source), then
/// the node's measured `model_stats[].size_bytes`, then the known-weights
/// table, both converted at [`crate::placement_fit::GB_PER_BILLION_PARAMS`].
pub fn quality_of(n: &NodeFacts, model: &str) -> Option<f64> {
    if let Some(p) = crate::placement_fit::params_b(model) {
        return Some(p);
    }
    let gb_to_b = |gb: f64| gb / crate::placement_fit::GB_PER_BILLION_PARAMS;
    if let Some((_, b)) = n.model_sizes.iter().find(|(m, b)| *b > 0 && same_model(m, model)) {
        return Some(gb_to_b(*b as f64 / 1e9));
    }
    crate::placement_fit::KNOWN_WEIGHTS_GB.iter().find(|(m, _)| same_model(m, model)).map(|(_, g)| gb_to_b(*g))
}

/// `rank=gpu,params=12,load=0.20` — why a candidate sits where it does.
pub fn rank_reason(c: &Candidate, in_flight: usize, stalled: bool) -> String {
    let engine = match engine_rank(&c.backend, c.gpu) {
        0 => "vllm",
        1 => "gpu",
        _ => "cpu",
    };
    let mut out = format!("rank={engine}");
    match c.params_b {
        Some(p) => out.push_str(&format!(",params={}", (p * 10.0).round() / 10.0)),
        None => out.push_str(",params=?"),
    }
    match c.load {
        Some(l) => out.push_str(&format!(",load={l:.2}")),
        None => out.push_str(",load=?"),
    }
    if in_flight > 0 {
        out.push_str(&format!(",in_flight={in_flight}"));
    }
    if stalled {
        out.push_str(",stalled");
    }
    if let Some(t) = c.thermal.as_deref().filter(|t| thermal_rank(Some(t)) > 0) {
        out.push_str(&format!(",thermal={t}"));
    }
    if full_rank(c, in_flight) > 0 {
        if let Some(sl) = c.slots {
            out.push_str(&format!(",slots_full={}/{},queued={}", (sl.in_flight as usize).max(in_flight), sl.total, sl.queued));
        }
    }
    if c.gpu_shared {
        out.push_str(",gpu_shared");
    }
    if !c.healthy {
        out.push_str(&format!(",unhealthy={}", c.health));
    }
    if c.degraded {
        out.push_str(",degraded");
    }
    if let Some(st) = c.lane_state.as_deref().filter(|_| c.lane_rank > 0) {
        out.push_str(&format!(",lane={st}"));
    }
    out
}

/// One backend of a `mesh_nodes` record, by the class table's rule
/// ([`backend_health`]): the definition the KV-scan resolver shares (185b).
/// `data` carries the reachability verdict already (`apply_inbound`).
pub(crate) fn node_health(key: &str, data: &Value, backend: &str, now_unix: f64) -> (bool, String) {
    backend_health(&node_facts_from_kv(key, data, &[], now_unix), backend)
}

/// The node's health ([`health_of`]), then whether the agent reports this
/// backend's model server as answering.
fn backend_health(n: &NodeFacts, backend: &str) -> (bool, String) {
    let (healthy, why) = health_of(n);
    if !healthy {
        return (healthy, why);
    }
    match n.not_serving.iter().find(|(b, _)| b == backend) {
        Some((_, reason)) if reason.is_empty() => (false, format!("{backend} not serving")),
        Some((_, reason)) => (false, format!("{backend} not serving: {reason}")),
        None => (true, String::new()),
    }
}

fn health_of(n: &NodeFacts) -> (bool, String) {
    if n.quarantined {
        return (false, "quarantined".into());
    }
    if n.offline {
        return (false, "status offline".into());
    }
    match n.heartbeat_age_secs {
        None => return (false, "no heartbeat timestamp".into()),
        Some(age) if age > 2.0 * HEARTBEAT_INTERVAL_SECS => {
            return (false, format!("heartbeat {}s old", age as i64));
        }
        _ => {}
    }
    if !n.inbound_ok {
        return (false, "agent not reachable from the controller".into());
    }
    if !n.ip.is_empty() {
        if let Err(m) = crate::node_link::NodeLink::for_node_ip(&n.node_id, &n.ip) {
            return (false, m.to_string());
        }
    }
    (true, String::new())
}

fn url_for(n: &NodeFacts, backend: &str) -> String {
    if !n.ip.is_empty() {
        // By node (i1174): an address the gateway's book gives to another
        // node yields no URL, and `health_of` keeps the node out of routing.
        crate::node_link::NodeLink::for_node_ip(&n.node_id, &n.ip).map(|l| l.base().to_string()).unwrap_or_default()
    } else {
        // No address: the controller's own node (a standalone box). Its
        // ollama is the controller's own door, which on standalone is the
        // embed ollama (i545 48/49/56), never a container that is not there.
        let port = crate::config::backend_port(backend).unwrap_or(0);
        super::backend::controller_local_backend_url(backend, port)
    }
}

fn candidate(n: &NodeFacts, backend: &str, model: &str, position: usize, degraded: bool, status: CandidateStatus) -> Candidate {
    let (healthy, health) = backend_health(n, backend);
    let lane = lane_of(n, backend, model);
    Candidate {
        node_id: n.node_id.clone(),
        backend: backend.to_string(),
        model: model.to_string(),
        declared_model: None,
        position,
        degraded,
        status,
        healthy,
        health,
        load: n.load,
        url: url_for(n, backend),
        tier: n.tier,
        gpu: n.gpu,
        params_b: quality_of(n, model),
        thermal: n.thermal.clone(),
        quarantined: n.quarantined,
        gpu_shared: n.gpu_shared,
        slots: n.slots.iter().find(|(b, _)| b == backend).map(|(_, s)| *s),
        class_label: String::new(),
        rank: String::new(),
        lane_state: lane.map(|l| l.state.as_str().to_string()),
        lane_rank: lane_rank_of(n, backend, model),
        unplaced_lane: lane.is_some_and(|l| l.state == LaneState::Unplaced),
    }
}

/// The spelling a declared class is advertised under (`/v1/models`,
/// `noo cluster class list`, routing logs).
///
/// One canonical id per model: a class whose `stored` name equals, ignoring
/// ASCII case and a `:latest` tag ([`norm_model`]), the model its candidates
/// serve takes the SERVED spelling. Which served spelling wins when the
/// candidates disagree in case, deterministically:
///   1. the first candidate, in declared order, that is placed and reports a
///      model string matching the name (`reported`);
///   2. else the first candidate's declared or placed model text matching the
///      name (`texts`, the `=<model>` the operator typed);
///   3. else the stored name.
/// A name that is no model id (`chat-default`, `fast`) matches nothing and
/// keeps its stored spelling exactly.
pub fn advertised_name(stored: &str, reported: &[Option<String>], texts: &[String]) -> String {
    reported
        .iter()
        .flatten()
        .find(|m| same_model(m, stored))
        .or_else(|| texts.iter().find(|m| !m.is_empty() && same_model(m, stored)))
        .cloned()
        .unwrap_or_else(|| stored.to_string())
}

/// `running` in lane order: per engine kind the default lane first, then the
/// named lanes by name; the kinds keep the order they were reported in. A
/// node with no named lane comes back exactly as it was.
fn lanes_in_order(running: &[(String, String)]) -> Vec<&(String, String)> {
    let mut out: Vec<&(String, String)> = running.iter().collect();
    out.sort_by_key(|(b, _)| crate::backend_key::lane_of(b).map(str::to_string));
    out
}

/// Two candidates that are lanes of one engine kind on one node.
fn same_engine_on_node(a: &Candidate, b: &Candidate) -> bool {
    a.node_id == b.node_id && crate::backend_key::kind_of(&a.backend) == crate::backend_key::kind_of(&b.backend)
}

/// A candidate's place among the lanes of its engine: the default lane
/// first, then the named lanes by name.
fn lane_order(c: &Candidate) -> (bool, String) {
    let lane = crate::backend_key::lane_of(&c.backend);
    (lane.is_some(), lane.unwrap_or("").to_string())
}

/// A declared class's candidates with the lanes each stands for, as
/// `(declared position, candidate, lane covered by a bare kind)`.
///
/// `node/vllm` covers the default lane and the node's running named lanes of
/// that kind that serve the same model, default first, then by lane name;
/// each is its own candidate on the declared position. With `=model` it
/// covers every named lane of the kind (the model check is the caller's). The
/// model to match is the default lane's running model, or, with no default
/// lane running, the first running lane's. A lane serving another model is
/// reached by naming it (`node/vllm:b`) or by `=model`. A lane the class
/// names itself (`node/vllm:b[=model][degraded]`) is the explicit entry's
/// alone, at its declared position with its attributes, whichever side of the
/// bare entry it stands on. A lane already listed is not listed again.
fn expand_declared(nodes: &[NodeFacts], d: &DeclaredClass) -> Vec<(usize, DeclaredCandidate, bool)> {
    let named = |node: &str, backend: &str| {
        d.candidates.iter().any(|x| x.node_id == node && x.backend == backend && crate::backend_key::lane_of(&x.backend).is_some())
    };
    let mut out: Vec<(usize, DeclaredCandidate, bool)> = Vec::new();
    for (i, dc) in d.candidates.iter().enumerate() {
        let bare = crate::backend_key::parse(&dc.backend).is_ok_and(|(_, lane)| lane.is_none());
        let mut found: Vec<(usize, DeclaredCandidate, bool)> = vec![(i, dc.clone(), false)];
        if bare {
            if let Some(n) = nodes.iter().find(|n| n.node_id == dc.node_id) {
                let lanes: Vec<&(String, String)> =
                    lanes_in_order(&n.running).into_iter().filter(|(b, _)| crate::backend_key::kind_of(b) == dc.backend).collect();
                let reference = lanes.iter().find(|(b, _)| b == &dc.backend).or_else(|| lanes.first()).map(|(_, m)| norm_model(m));
                for (b, m) in lanes {
                    if crate::backend_key::lane_of(b).is_none() || named(&dc.node_id, b) {
                        continue;
                    }
                    if dc.model.is_none() && reference.as_deref() != Some(norm_model(m).as_str()) {
                        continue;
                    }
                    found.push((i, DeclaredCandidate { backend: b.clone(), ..dc.clone() }, true));
                }
            }
        }
        for f in found {
            if !out.iter().any(|(_, o, _)| o.node_id == f.1.node_id && o.backend == f.1.backend) {
                out.push(f);
            }
        }
    }
    out
}

/// Build the class table from facts.
///
/// No configured default model takes part: an undeclared `chat-default` is
/// the dynamic pool of every served chat candidate (see the module doc).
pub fn build_table(nodes: &[NodeFacts], placements: &[PlacementRow], decl: &Declarations) -> ClassTable {
    // Every served chat model, as the heartbeats report it.
    let mut served: Vec<Candidate> = Vec::new();
    for n in nodes {
        for (bt, m) in lanes_in_order(&n.running) {
            if !crate::engine::serves_chat(bt) || m.is_empty() {
                continue;
            }
            if n.non_chat.iter().any(|b| b == bt) || n.model_missing.iter().any(|b| b == bt) {
                continue;
            }
            if backend_held(&n.node_id, &n.paused_backends, bt) {
                continue;
            }
            let Some(chat_model) = chat_model_for(n, placements, bt, m) else { continue };
            served.push(candidate(n, bt, &chat_model, 0, false, CandidateStatus::Placed));
        }
    }

    // The dynamic default: every served chat candidate, whatever its model,
    // positions in static rank order (in-flight and stalls are live and
    // applied per request by `rank`).
    // An `unplaced` lane joins its model's derived class only (i403 §6 q2).
    let defaultable: Vec<Candidate> = served.iter().filter(|c| !c.unplaced_lane).cloned().collect();
    let all_chat: Option<Class> = if defaultable.is_empty() {
        None
    } else {
        let mut cands = defaultable;
        cands.sort_by_key(|c| rank_key(c, 0, false));
        for (i, c) in cands.iter_mut().enumerate() {
            c.position = i;
        }
        Some(Class { name: CHAT_DEFAULT.into(), declared: false, candidates: cands, pool: false, dynamic: true })
    };

    // Derived: one class per distinct model, candidates in derive order.
    let mut groups: BTreeMap<String, Vec<Candidate>> = BTreeMap::new();
    let mut spelling: HashMap<String, String> = HashMap::new();
    for c in served {
        let key = norm_model(&c.model);
        spelling.entry(key.clone()).or_insert_with(|| c.model.clone());
        groups.entry(key).or_default().push(c);
    }
    let mut classes: Vec<Class> = Vec::new();
    for (key, mut cands) in groups {
        cands.sort_by_key(derive_key);
        // The lanes of one node's engine share a position: they rank equal
        // and `rank` orders them by in-flight, then lane order.
        let mut next = 0;
        for i in 0..cands.len() {
            if i > 0 && same_engine_on_node(&cands[i - 1], &cands[i]) && derive_key(&cands[i - 1]) == derive_key(&cands[i]) {
                cands[i].position = cands[i - 1].position;
            } else {
                cands[i].position = next;
            }
            next = cands[i].position + 1;
        }
        classes.push(Class { name: spelling[&key].clone(), declared: false, candidates: cands, pool: false, dynamic: false });
    }

    // Declared classes override a derived class of the same name.
    for d in &decl.classes {
        let mut cands = Vec::with_capacity(d.candidates.len());
        // Per candidate, in declared order: the model string its node
        // reports right now (None when it is not placed), for
        // [`advertised_name`].
        let mut reported: Vec<Option<String>> = Vec::with_capacity(d.candidates.len());
        for &(i, ref dc, lane_of_kind) in &expand_declared(nodes, d) {
            let placed_model = placements
                .iter()
                .filter(|(n, b, _, role)| n == &dc.node_id && b == &dc.backend && role != DECISION_ROLE)
                // Several roles may share the backend: a chat class names
                // the CHAT row's model, else the first row. A decision
                // model joins a class only when the class names it
                // (`=model`).
                .min_by_key(|(_, _, _, role)| if role == "chat" { 0 } else { 1 })
                .and_then(|(_, _, m, _)| m.clone());
            let node = nodes.iter().find(|n| n.node_id == dc.node_id);
            // What the backend runs, as a CHAT model: an embedder it reports
            // is never the declared candidate's model (see `chat_model_for`).
            // With two chat lanes on one backend, the one this candidate
            // names comes first.
            let wanted = dc.model.clone().or_else(|| placed_model.clone());
            let running_model = node.and_then(|n| {
                let mine = n.running.iter().filter(|(b, _)| b == &dc.backend);
                let mut ordered: Vec<&(String, String)> = mine.clone().filter(|(_, m)| wanted.as_deref().is_some_and(|w| same_model(w, m))).collect();
                ordered.extend(mine);
                ordered.into_iter().find_map(|(_, m)| chat_model_for(n, placements, &dc.backend, m))
            });
            // A named lane a bare declaration covers is a candidate for a
            // model-qualified one only while it serves that model.
            if lane_of_kind && dc.model.as_deref().is_some_and(|w| !running_model.as_deref().is_some_and(|m| same_model(w, m))) {
                continue;
            }
            let model = dc.model.clone().or(placed_model).or_else(|| running_model.clone()).unwrap_or_default();
            let (status, facts) = match node {
                Some(n) => {
                    let placed = running_model.as_deref().is_some_and(|m| same_model(m, &model))
                        && !n.model_missing.iter().any(|b| b == &dc.backend);
                    let available = n.available_models.iter().any(|a| same_model(a, &model));
                    let status = if model.is_empty() {
                        CandidateStatus::Unplaced
                    } else if placed {
                        CandidateStatus::Placed
                    } else if available {
                        CandidateStatus::Available
                    } else {
                        CandidateStatus::Unplaced
                    };
                    (status, n.clone())
                }
                None => (
                    CandidateStatus::Unplaced,
                    NodeFacts { node_id: dc.node_id.clone(), inbound_ok: true, ..Default::default() },
                ),
            };
            let mut c = candidate(&facts, &dc.backend, &model, i, dc.degraded, status);
            c.declared_model = dc.model.clone();
            if node.is_none() {
                c.health = "no heartbeat record".into();
            }
            // The agent says this lane cannot answer yet (i403): not routable,
            // whatever `available_models` says, and the state is the reason.
            if let Some(l) = lane_of(&facts, &dc.backend, &model).filter(|l| l.state.rank().is_none()) {
                c.status = CandidateStatus::Unplaced;
                c.health = lane_why(l);
            }
            reported.push(if c.status == CandidateStatus::Placed { running_model.clone() } else { None });
            cands.push(c);
        }
        let texts: Vec<String> = cands.iter().map(|c| c.model.clone()).collect();
        let name = advertised_name(&d.name, &reported, &texts);
        let class = Class { name, declared: true, candidates: cands, pool: d.pool, dynamic: false };
        // A declared name may be stored in any case; a class named after its
        // model is advertised under the spelling the nodes serve
        // (`google/gemma-4-12B-…`, see [`advertised_name`]). Same model, one
        // class — the declaration replaces the derived one.
        if let Some(existing) = classes.iter_mut().find(|c| same_model(&c.name, &d.name)) {
            *existing = class;
        } else {
            classes.push(class);
        }
    }
    if !classes.iter().any(|c| c.name == CHAT_DEFAULT) {
        if let Some(d) = all_chat.clone() {
            classes.insert(0, d);
        }
    } else {
        // Declared chat-default goes first for the catalogue.
        if let Some(i) = classes.iter().position(|c| c.name == CHAT_DEFAULT) {
            let d = classes.remove(i);
            classes.insert(0, d);
        }
    }

    let mut aliases: Vec<(String, String)> = BUILTIN_ALIASES.iter().map(|a| (a.to_string(), CHAT_DEFAULT.to_string())).collect();
    for (a, c) in &decl.aliases {
        if !aliases.iter().any(|(x, _)| x == a) {
            // An alias names its class under the class's advertised spelling.
            let target = classes.iter().find(|k| same_model(&k.name, c)).map(|k| k.name.clone()).unwrap_or_else(|| c.clone());
            aliases.push((a.clone(), target));
        }
    }
    for p in PURPOSE_ALIASES {
        if !aliases.iter().any(|(x, _)| x.eq_ignore_ascii_case(p)) {
            aliases.push((p.to_string(), CHAT_DEFAULT.to_string()));
        }
    }
    let mut node_ids: Vec<String> = nodes.iter().map(|n| n.node_id.clone()).collect();
    node_ids.sort();
    node_ids.dedup();
    let skipped_lanes = nodes
        .iter()
        .flat_map(|n| {
            n.lanes.iter().flatten().filter(|l| l.is_chat() && l.state.rank().is_none()).map(move |l| {
                (n.node_id.clone(), l.backend.clone(), l.model.clone(), lane_why(l))
            })
        })
        .collect();
    let first_beat_due = nodes.iter().filter_map(|n| Some((n.node_id.clone(), n.first_beat_due_secs?))).collect();
    ClassTable { classes, aliases, all_chat, nodes: node_ids, skipped_lanes, first_beat_due }
}

// ── the decision role ────────────────────────────────────────────────────

/// The placement role of a model that answers decision calls. Such a
/// placement is in no chat class ([`build_table`] admits chat models only);
/// the decision route asks for it here ([`load_decision_pool`]).
pub const DECISION_ROLE: &str = "decision";

/// The `class_label` of a [`DecisionPool`] candidate: how the logs name it,
/// and how the decision route tells it from a chat candidate.
pub const DECISION_PLACED: &str = "decision(placed)";

/// The running placements with role [`DECISION_ROLE`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DecisionPool {
    /// Those that can be asked now, in the dynamic default's order
    /// ([`rank_key`]), each labelled [`DECISION_PLACED`].
    pub serving: Vec<Candidate>,
    /// The rest, as `(node, model, why)`.
    pub waiting: Vec<(String, String, String)>,
}

/// Whether an agent that sends no `lanes` reports `backend` running `model`.
/// One ollama holds several models and names one of them, so there the node's
/// model list decides, when it sends one.
fn reported_running(n: &NodeFacts, backend: &str, model: &str) -> bool {
    let mut running = n.running.iter().filter(|(b, _)| b == backend);
    if crate::backend_key::is_kind(backend, "ollama") {
        running.next().is_some() && (n.available_models.is_empty() || n.available_models.iter().any(|m| same_model(m, model)))
    } else {
        running.any(|(_, m)| same_model(m, model))
    }
}

/// One decision placement as a candidate, or why it cannot be asked now.
fn decision_candidate(node: Option<&NodeFacts>, backend: &str, model: &str) -> Result<Candidate, String> {
    let n = node.ok_or("no heartbeat record")?;
    if model.is_empty() {
        return Err("the placement names no model".into());
    }
    if !crate::engine::has_constrained_choice(backend) {
        return Err(format!("{backend} cannot hold an answer to a list of choices"));
    }
    if backend_held(&n.node_id, &n.paused_backends, backend) {
        return Err("its GPU is held by another workload".into());
    }
    if n.lanes.is_some() {
        match lane_of(n, backend, model) {
            None => return Err("its agent does not report it yet".into()),
            Some(l) if l.state.rank().is_none() => return Err(lane_why(l)),
            Some(_) => {}
        }
    } else if !reported_running(n, backend, model) {
        return Err("its agent does not report it running".into());
    }
    let c = candidate(n, backend, model, 0, false, CandidateStatus::Placed);
    if c.healthy { Ok(c) } else { Err(c.health) }
}

/// The decision placements among `placements` (running rows), split by
/// whether they can be asked now. An unhealthy one waits rather than ranking
/// last: a chat model that is up answers before a node that is not. Pure but
/// for the two live callbacks, as [`select_with`].
pub fn decision_pool(
    nodes: &[NodeFacts],
    placements: &[PlacementRow],
    busy: &dyn Fn(&Candidate) -> usize,
    stalled: &dyn Fn(&Candidate) -> bool,
) -> DecisionPool {
    let mut serving: Vec<Candidate> = Vec::new();
    let mut waiting: Vec<(String, String, String)> = Vec::new();
    for (node_id, backend, placed, _) in placements.iter().filter(|(_, _, _, role)| role == DECISION_ROLE) {
        let model = model_name(placed.as_deref().unwrap_or("").trim());
        match decision_candidate(nodes.iter().find(|n| &n.node_id == node_id), backend, model) {
            Ok(c) => serving.push(c),
            Err(why) => waiting.push((node_id.clone(), model.to_string(), why)),
        }
    }
    let class = Class { name: DECISION_ROLE.into(), declared: false, candidates: serving, pool: false, dynamic: true };
    let serving = rank(&class, &|_| false, busy, stalled)
        .order
        .into_iter()
        .map(|c| Candidate { class_label: DECISION_PLACED.into(), rank: rank_reason(c, busy(c), stalled(c)), ..c.clone() })
        .collect();
    DecisionPool { serving, waiting }
}

/// [`decision_pool`] over the live facts. A mesh with no such placement is
/// answered from the cached placements, with no read of the nodes.
pub async fn load_decision_pool(state: &AppState) -> Result<DecisionPool> {
    let (_, placements) = declared_and_placements(state).await?;
    if !placements.iter().any(|(_, _, _, role)| role == DECISION_ROLE) {
        return Ok(DecisionPool::default());
    }
    let nodes = kv_node_facts(state, &placements).await;
    Ok(decision_pool(&nodes, &placements, &|c| in_flight(&c.url, &c.backend), &|c| recently_stalled(&c.url, &c.backend)))
}

/// The chat model behind a node's reported `(backend, model)`: `reported`,
/// unless it is placed there for another role and a chat model is placed
/// beside it. One ollama serves every role and reports one model, which may
/// be the other role's. `reported` stands when the placements cannot be read.
pub async fn placed_chat_model(state: &AppState, node: &str, backend: &str, reported: String) -> String {
    match declared_and_placements(state).await {
        Ok((_, placements)) => chat_model_beside(&placements, node, backend, reported),
        Err(_) => reported,
    }
}

fn chat_model_beside(placements: &[PlacementRow], node: &str, backend: &str, reported: String) -> String {
    let n = NodeFacts { node_id: node.to_string(), ..Default::default() };
    chat_model_for(&n, placements, backend, &reported).unwrap_or(reported)
}

/// Past the expected first beat, how much longer a held request waits for
/// it (the agent beats right after registering; the beat's own round trip
/// and the gateway's KV write land within this).
pub const FIRST_BEAT_MARGIN: Duration = Duration::from_secs(2);

/// How long a request the class table refuses (`NoCandidates`) may wait for
/// a just-registered node's first beat, or `None` to refuse at once as
/// before. `Some` only when the class the request resolves to (narrowed to
/// the pinned `node`'s candidates when one is named) has candidates and
/// EVERY one is on a node awaiting its first beat: such a refusal is the
/// registration's gap, not a node without the model (an agent restart
/// left the record with no lanes until the beat). A node that registered
/// long ago, or that has beaten since, is not waited for. The wait is the
/// longest remaining time to an expected beat plus [`FIRST_BEAT_MARGIN`],
/// never past [`crate::node_restart::MAX_WAIT`] (the bound on waiting out
/// one node's restart).
pub fn first_beat_wait(table: &ClassTable, hint: Option<&str>, node: Option<&str>) -> Option<Duration> {
    let class = resolve_hint(table, hint)?;
    let node = node.map(str::trim).filter(|n| !n.is_empty());
    let mut longest: Option<f64> = None;
    for c in class.candidates.iter().filter(|c| node.is_none_or(|n| c.node_id.eq_ignore_ascii_case(n))) {
        let due = table.first_beat_due.iter().find(|(n, _)| n == &c.node_id).map(|(_, s)| *s)?;
        longest = Some(longest.map_or(due, |l: f64| l.max(due)));
    }
    let secs = longest?.max(0.0);
    Some((Duration::from_secs_f64(secs) + FIRST_BEAT_MARGIN).min(crate::node_restart::MAX_WAIT))
}

/// `lane loading: warming` — why a lane is not routed, for logs and verify.
fn lane_why(l: &Lane) -> String {
    if l.reason.is_empty() {
        format!("lane {}", l.state.as_str())
    } else {
        format!("lane {}: {}", l.state.as_str(), l.reason)
    }
}

/// The class a `model` hint names, if any. `hint` has been through
/// `model_hint` (placeholders and blank are already `None`).
pub fn resolve_hint<'a>(table: &'a ClassTable, hint: Option<&str>) -> Option<&'a Class> {
    let name = match hint {
        None => CHAT_DEFAULT,
        Some(h) => h,
    };
    // A class or a served model by that name wins over an alias: an alias
    // may not shadow a concrete model (PUT refuses one that would), and if
    // a model of that name starts being served after the alias was
    // declared, the exact pin still means the model.
    if let Some(c) = table.class(name) {
        return Some(c);
    }
    let (_, class) = table.aliases.iter().find(|(a, _)| a.eq_ignore_ascii_case(name))?;
    table.class(class)
}

/// What a declared `model` may look like: the charset of an HF id or an
/// Ollama tag (`org/name:tag`, dots, dashes, underscores), 1..=256 chars.
pub fn valid_model(model: &str) -> Result<(), String> {
    let m = model.trim();
    if m.is_empty() || m.len() > 256 {
        return Err("a model name is 1-256 characters".into());
    }
    if !m.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':' | '/' | '@' | '+')) {
        return Err(format!("model '{m}' has characters outside [A-Za-z0-9._-:/@+]"));
    }
    Ok(())
}

/// The candidates to try, in order, minus unplaced ones and any that
/// already failed this request. `exclude` holds `(url, backend)` pairs:
/// every backend on a node is dialled at the same node-agent address
/// (`https://<ip>:8081`), so a URL alone would take a node's ollama out
/// with its vLLM. A dynamic default or a pool leaves out quarantined and
/// thermal-`critical` candidates unless nothing else is left ([`rank`]).
pub fn ordered<'a>(class: &'a Class, exclude: &[(String, String)]) -> Vec<&'a Candidate> {
    let ex = |c: &Candidate| exclude.iter().any(|(u, b)| u == &c.url && b == &c.backend);
    rank(class, &ex, &|c| in_flight(&c.url, &c.backend), &|c| recently_stalled(&c.url, &c.backend)).order
}

/// [`ordered`] with the in-flight count supplied and no stall memory, so a
/// pool's order is tested without the process-wide registries.
pub fn ordered_by<'a>(class: &'a Class, exclude: &[(String, String)], busy: &dyn Fn(&Candidate) -> usize) -> Vec<&'a Candidate> {
    let ex = |c: &Candidate| exclude.iter().any(|(u, b)| u == &c.url && b == &c.backend);
    rank(class, &ex, busy, &|_| false).order
}

/// A class's routable candidates, ranked.
#[derive(Debug, Default)]
pub struct Ranked<'a> {
    /// The routing order.
    pub order: Vec<&'a Candidate>,
    /// Left out of a dynamic default or a pool (quarantined, thermal
    /// critical) with the reason. When nothing else was left they are in
    /// `order` instead and `last_resort` is true.
    pub skipped: Vec<(&'a Candidate, String)>,
    pub last_resort: bool,
}

/// Rank a class: drop unplaced and `exclude`d candidates; a dynamic default
/// or a pool sets quarantined / thermal-critical ones aside unless nothing
/// else is left; then sort — the dynamic default by [`rank_key`], a pool by
/// [`pool_key`], any other class by [`order_key`] (declared position).
pub fn rank<'a>(
    class: &'a Class,
    exclude: &dyn Fn(&Candidate) -> bool,
    busy: &dyn Fn(&Candidate) -> usize,
    stalled: &dyn Fn(&Candidate) -> bool,
) -> Ranked<'a> {
    let routable: Vec<&Candidate> = class
        .candidates
        .iter()
        .filter(|c| c.status != CandidateStatus::Unplaced)
        .filter(|c| !exclude(c))
        .collect();
    let mut out = Ranked::default();
    if class.dynamic || class.pool {
        let (mut eligible, set_aside): (Vec<&Candidate>, Vec<&Candidate>) =
            routable.into_iter().partition(|c| c.exclusion().is_none());
        if eligible.is_empty() && !set_aside.is_empty() {
            out.last_resort = true;
            eligible = set_aside;
        } else {
            out.skipped = set_aside.into_iter().map(|c| (c, c.exclusion().unwrap_or_default())).collect();
        }
        if class.dynamic {
            eligible.sort_by_key(|c| rank_key(c, busy(c), stalled(c)));
        } else {
            super::pool_speed::order(&mut eligible, busy, stalled);
        }
        out.order = eligible;
    } else {
        let mut v = routable;
        // Lanes of one declared candidate share its position: they stand
        // after a stall, then after a lane the agent reports full (every
        // caller counts, not only this gateway), then fewest in flight, then
        // lane order. Candidates on different positions keep their declared
        // order: the position is part of `order_key`, ahead of all of this.
        v.sort_by_key(|c| (order_key(c), stalled(c), full_rank(c, busy(c)), busy(c), lane_order(c)));
        out.order = v;
    }
    out
}

/// A pool's routing order, lowest first: non-degraded, healthy, available
/// now ([`availability_key`]: not recently stalled, not thermally hot, a
/// free slot), lane state, GPU not shared, fewest requests in flight from
/// this gateway, heartbeat load, declared position. No engine or model-size key:
/// declaring a pool says its peers are interchangeable, and a size key
/// would send every request to the biggest peer and never spread.
pub fn pool_key(c: &Candidate, in_flight: usize, stalled: bool) -> (u8, u8, (u8, u8, u32), u8, u8, usize, i64, usize) {
    (
        if c.degraded { 1 } else { 0 },
        if c.healthy { 0 } else { 1 },
        availability_key(c, in_flight, stalled),
        c.lane_rank,
        if c.gpu_shared { 1 } else { 0 },
        in_flight,
        load_key(c.load),
        c.position,
    )
}

// ── selection (one function for raw chat and the agent loop) ────────────

/// The candidates a request goes to, in order, with what the logs need.
#[derive(Clone, Debug)]
pub struct Selection {
    /// The class name a consumer sees (`chat-default`, a model, a class).
    pub class: String,
    /// The same for the logs: `chat-default(dynamic)` / `chat-default(declared)`.
    pub label: String,
    /// In routing order; each carries `class_label` and `rank`.
    pub candidates: Vec<Candidate>,
    /// `node/backend: reason` for every candidate left out or demoted.
    pub skipped: Vec<String>,
    pub last_resort: bool,
    /// The class is a declared pool (its candidates are interchangeable).
    pub pool: bool,
}

/// Why a request has no candidate.
#[derive(Clone, Debug, PartialEq)]
pub enum Refusal {
    /// The hint names no class, alias or served model (404).
    UnknownModel(String),
    /// The pinned node has no heartbeat record (422).
    UnknownNode(String),
    /// The pinned node is there and serves no chat model (422, the same
    /// status `/api/inference` gives a node pin with no chat backend).
    NodeServesNoChat(String),
    /// The pinned node serves chat, but not the named model (409).
    NodeCannotServe(String),
    /// The class exists and nothing in it is routable (503).
    NoCandidates(String),
}

impl Refusal {
    pub fn message(&self) -> &str {
        match self {
            Refusal::UnknownModel(m)
            | Refusal::UnknownNode(m)
            | Refusal::NodeServesNoChat(m)
            | Refusal::NodeCannotServe(m)
            | Refusal::NoCandidates(m) => m,
        }
    }
}

/// How the logs name a class.
pub fn class_label(class: &Class) -> String {
    if class.name == CHAT_DEFAULT {
        if class.dynamic {
            format!("{CHAT_DEFAULT}(dynamic)")
        } else {
            format!("{CHAT_DEFAULT}(declared)")
        }
    } else {
        class.name.clone()
    }
}

/// [`select_with`] on the live in-flight and stall registries.
pub fn select(table: &ClassTable, hint: Option<&str>, node: Option<&str>, strict: bool, exclude: &dyn Fn(&Candidate) -> bool) -> Result<Selection, Refusal> {
    select_with(table, hint, node, strict, exclude, &|c| in_flight(&c.url, &c.backend), &|c| recently_stalled(&c.url, &c.backend))
}

/// Resolve a request to its ordered candidates: the class the hint names
/// (absent → `chat-default`), the pinned `node`'s share of it first when
/// one is named. A node pin with no model selects from every live chat
/// candidate on that node (the dynamic pool), even when `chat-default` is
/// declared — the caller named where, and the declaration is about where
/// NOT named.
///
/// Everything named is a preference (operator, 2026-10-19): behind the
/// preferred candidates come the class's other nodes (when a node was
/// pinned), then every other live chat candidate in the dynamic ranking,
/// all with a `fallback,` rank so the answer says it is a fallback. A
/// model nothing serves is answered the same way. `strict` (the caller's
/// `X-Noo-Node-Strict` / `node_strict`) keeps a node pin to that node
/// alone, for locality or privacy: no fallback, and the refusals below. A
/// name that is no node of this mesh is refused either way — a typo must
/// not silently become "any node". Pure but for the two live callbacks, so
/// raw chat and the agent loop share it and a test drives it with facts.
pub fn select_with(
    table: &ClassTable,
    hint: Option<&str>,
    node: Option<&str>,
    strict: bool,
    exclude: &dyn Fn(&Candidate) -> bool,
    busy: &dyn Fn(&Candidate) -> usize,
    stalled: &dyn Fn(&Candidate) -> bool,
) -> Result<Selection, Refusal> {
    let node = node.map(str::trim).filter(|n| !n.is_empty());
    if let Some(n) = node {
        if !table.nodes.iter().any(|x| x.eq_ignore_ascii_case(n)) {
            return Err(node_refusal(table, n, hint));
        }
    }
    let strict_pin = strict && node.is_some();
    let named = resolve_hint(table, hint);
    // Said once, logged with the selection: where the request could not go
    // where it asked and the mesh answered instead.
    let mut notes: Vec<String> = Vec::new();
    // Every candidate stands in for a model the caller named.
    let mut substituted = false;
    let base: &Class = if let (Some(n), None) = (node, hint) {
        match table.all_chat.as_ref() {
            Some(c) => c,
            None => return Err(node_refusal(table, n, None)),
        }
    } else if let Some(c) = named {
        c
    } else if let (Some(h), false, Some(all)) = (hint, strict_pin, table.all_chat.as_ref()) {
        // A model nothing serves is a preference the mesh cannot meet right
        // now (its node is off doing something else): any live chat node
        // answers, and the served-model header says which.
        substituted = true;
        notes.push(format!("model '{h}' is not served by any live node; any live chat node answers"));
        all
    } else {
        return Err(Refusal::UnknownModel(format!(
            "model '{}' is not a class, alias or served model; ids: {}",
            hint.unwrap_or(CHAT_DEFAULT),
            table.ids().join(", ")
        )));
    };
    let filtered: Class;
    let class: &Class = match node {
        Some(n) => {
            let cands: Vec<Candidate> = base.candidates.iter().filter(|c| c.node_id.eq_ignore_ascii_case(n)).cloned().collect();
            if cands.iter().all(|c| c.status == CandidateStatus::Unplaced) {
                let why = node_refusal(table, n, hint);
                if strict {
                    return Err(why);
                }
                notes.push(format!("{}; the mesh answers instead", why.message()));
            }
            filtered = Class { candidates: cands, ..base.clone() };
            &filtered
        }
        None => base,
    };
    let label = class_label(class);
    let ranked = rank(class, exclude, busy, stalled);
    // Behind the preferred candidates: the class's other nodes when a node
    // was pinned, then every other live chat candidate in the dynamic
    // ranking. A strict node pin goes without them — the caller said where
    // and nowhere else.
    let mut fallback: Vec<&Candidate> = Vec::new();
    if !strict_pin {
        let mut tiers: Vec<Vec<&Candidate>> = Vec::new();
        if node.is_some() {
            tiers.push(rank(base, exclude, busy, stalled).order);
        }
        if let Some(all) = table.all_chat.as_ref() {
            if node.is_some() || !class.dynamic {
                tiers.push(rank(all, exclude, busy, stalled).order);
            }
        }
        for f in tiers.into_iter().flatten() {
            let listed = |c: &&Candidate| c.url == f.url && c.backend == f.backend;
            if !ranked.order.iter().any(listed) && !fallback.iter().any(listed) {
                fallback.push(f);
            }
        }
    }
    if ranked.order.is_empty() && !fallback.is_empty() && node.is_none() {
        notes.push(format!("class '{}' has nothing routable right now; any live chat node answers", class.name));
    }
    if ranked.order.is_empty() && fallback.is_empty() {
        let declared = class.candidates.len();
        return Err(Refusal::NoCandidates(if class.declared && declared > 0 {
            format!(
                "class '{}' has {declared} declared candidate(s) and none is placed or available: {}",
                class.name,
                class.candidates.iter().map(|c| format!("{}/{}={} ({})", c.node_id, c.backend, c.model, c.health)).collect::<Vec<_>>().join("; ")
            )
        } else {
            format!("class '{}' has no candidates", class.name)
        }));
    }
    let mut skipped: Vec<String> = notes;
    skipped.extend(ranked.skipped.iter().map(|(c, why)| format!("{}/{}: {why}", c.node_id, c.backend)));
    let mut candidates = Vec::with_capacity(ranked.order.len() + fallback.len());
    for c in &ranked.order {
        let (b, st) = (busy(c), stalled(c));
        let mut c = (*c).clone();
        c.class_label = label.clone();
        c.rank = if substituted { format!("fallback,{}", rank_reason(&c, b, st)) } else { rank_reason(&c, b, st) };
        if st {
            skipped.push(format!("{}/{}: stalled in the last {}s (demoted)", c.node_id, c.backend, STALL_DEMOTION.as_secs()));
        } else if !c.healthy {
            skipped.push(format!("{}/{}: {} (demoted)", c.node_id, c.backend, c.health));
        } else if thermal_rank(c.thermal.as_deref()) > 0 {
            skipped.push(format!("{}/{}: thermal {} (demoted)", c.node_id, c.backend, c.thermal.as_deref().unwrap_or("?")));
        } else if full_rank(&c, b) > 0 {
            let sl = c.slots.unwrap_or_default();
            skipped.push(format!(
                "{}/{}: all {} slots busy, {} queued (demoted)",
                c.node_id, c.backend, sl.total, sl.queued
            ));
        } else if c.gpu_shared {
            skipped.push(format!("{}/{}: GPU shared with another workload (demoted)", c.node_id, c.backend));
        }
        candidates.push(c);
    }
    for f in fallback {
        let mut c = f.clone();
        c.class_label = format!("{label}+mesh");
        c.rank = format!("fallback,{}", rank_reason(&c, busy(f), stalled(f)));
        candidates.push(c);
    }
    Ok(Selection { class: class.name.clone(), label, candidates, skipped, last_resort: ranked.last_resort, pool: class.pool })
}

/// Why a pinned node cannot take this request: unknown (422), present
/// without a chat backend (422), or without the named model (409).
fn node_refusal(table: &ClassTable, node: &str, hint: Option<&str>) -> Refusal {
    if !table.nodes.iter().any(|x| x.eq_ignore_ascii_case(node)) {
        return Refusal::UnknownNode(format!("node '{node}' is not a node of this mesh (no heartbeat record)"));
    }
    let serves: Vec<String> = table
        .all_chat
        .iter()
        .flat_map(|c| c.candidates.iter())
        .filter(|c| c.node_id.eq_ignore_ascii_case(node))
        .map(|c| format!("{}={}", c.backend, c.model))
        .collect();
    if serves.is_empty() {
        return Refusal::NodeServesNoChat(format!("node '{node}' serves no chat model right now"));
    }
    Refusal::NodeCannotServe(format!(
        "node '{node}' does not serve '{}'; it serves {}",
        hint.unwrap_or(CHAT_DEFAULT),
        serves.join(", ")
    ))
}

// ── GPU holds in progress (routes/cluster.rs gpu_hold) ──────────────────
//
// A drain hold must route nothing new to the node BEFORE the agent stops
// anything, and the heartbeat that lists the paused lanes is up to a poll
// away; the hold route marks the gateway's own view here. Nodes marked
// draining lose every lane for the drain (at most the hold's timeout); a
// held node's paused lanes are kept out until the release, which is what
// the heartbeat's `paused_backends` says by then too.

static GPU_DRAINING: OnceLock<Mutex<std::collections::HashSet<String>>> = OnceLock::new();
static GPU_PAUSED_LANES: OnceLock<Mutex<HashMap<String, Vec<String>>>> = OnceLock::new();

/// Mark (or unmark) a node as draining for a GPU hold: no lane of it is a
/// candidate while marked.
pub fn set_node_draining(node_id: &str, on: bool) {
    let set = GPU_DRAINING.get_or_init(Default::default);
    if let Ok(mut g) = set.lock() {
        if on {
            g.insert(node_id.to_string());
        } else {
            g.remove(node_id);
        }
    }
    tracing::info!(node_id, draining = on, "gpu_hold_routing_mark");
}

/// Record the lanes a GPU hold paused on the node (empty = none, on release).
pub fn set_lanes_paused(node_id: &str, backends: &[String]) {
    let m = GPU_PAUSED_LANES.get_or_init(Default::default);
    if let Ok(mut g) = m.lock() {
        if backends.is_empty() {
            g.remove(node_id);
        } else {
            g.insert(node_id.to_string(), backends.to_vec());
        }
    }
}

/// Replace the node's marks with `new` only when they are still exactly
/// `expected` (what the caller judged them by): a hold call that set marks
/// meanwhile is never overwritten. True when replaced.
pub fn replace_lanes_if(node_id: &str, expected: &[String], new: &[String]) -> bool {
    let m = GPU_PAUSED_LANES.get_or_init(Default::default);
    let Ok(mut g) = m.lock() else { return false };
    let mut cur = g.get(node_id).cloned().unwrap_or_default();
    cur.sort();
    let mut want = expected.to_vec();
    want.sort();
    if cur != want {
        return false;
    }
    if new.is_empty() {
        g.remove(node_id);
    } else {
        g.insert(node_id.to_string(), new.to_vec());
    }
    true
}

static GPU_HOLD_GENERATION: OnceLock<Mutex<HashMap<String, u64>>> = OnceLock::new();

/// Remember the `gpu_contention.generation` a hold or release answer returned
/// for the node (the highest seen): the marks that call set belong to it.
pub fn note_hold_generation(node_id: &str, generation: u64) {
    let m = GPU_HOLD_GENERATION.get_or_init(Default::default);
    if let Ok(mut g) = m.lock() {
        let e = g.entry(node_id.to_string()).or_insert(0);
        *e = (*e).max(generation);
    }
}

/// The generation [`note_hold_generation`] last kept for the node, if any.
pub fn hold_generation(node_id: &str) -> Option<u64> {
    GPU_HOLD_GENERATION.get().and_then(|m| m.lock().ok()).and_then(|g| g.get(node_id).copied())
}

/// The lanes the gateway itself has marked paused on a node (what a hold call
/// set), sorted; not the heartbeat's own list.
pub fn lanes_marked(node_id: &str) -> Vec<String> {
    let mut v = GPU_PAUSED_LANES
        .get()
        .and_then(|m| m.lock().ok())
        .and_then(|g| g.get(node_id).cloned())
        .unwrap_or_default();
    v.sort();
    v
}

/// Is `(node, backend)` kept out of routing by a GPU hold in progress or in
/// force, as the gateway marked it?
pub fn lane_held(node_id: &str, backend: &str) -> bool {
    if GPU_DRAINING.get().and_then(|s| s.lock().ok()).is_some_and(|g| g.contains(node_id)) {
        return true;
    }
    GPU_PAUSED_LANES
        .get()
        .and_then(|m| m.lock().ok())
        .is_some_and(|g| g.get(node_id).is_some_and(|v| v.iter().any(|b| b == backend)))
}

/// The lanes a node's heartbeat says it yielded (`gpu_contention.paused_backends`).
/// Read defensively: an older agent sends no `gpu_contention` (= none).
pub fn paused_backends_of(data: &Value) -> Vec<String> {
    data.pointer("/gpu_contention/paused_backends")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
        .unwrap_or_default()
}

/// Is this lane out of routing because of a GPU hold: the heartbeat lists it
/// as paused, or the gateway's own mark says so ([`lane_held`])? The ONE
/// definition of "held", used by the class table and by the pinned-model scan.
pub fn backend_held(node_id: &str, paused_backends: &[String], backend: &str) -> bool {
    paused_backends.iter().any(|b| b == backend) || lane_held(node_id, backend)
}

// ── stall memory ─────────────────────────────────────────────────────────

/// When each `(node-agent address, backend)` last stalled or timed out. The
/// address is one per node (`https://<ip>:8081`), so this is per node and
/// backend; both callers hold the address, not always the node id.
static STALLS: OnceLock<Mutex<HashMap<(String, String), Instant>>> = OnceLock::new();

fn stalls() -> &'static Mutex<HashMap<(String, String), Instant>> {
    STALLS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Record a stall/timeout failover of `(url, backend)`: the candidate sorts
/// after every non-stalled one for [`STALL_DEMOTION`].
pub fn note_stall(url: &str, backend: &str) {
    if let Ok(mut m) = stalls().lock() {
        let now = Instant::now();
        m.retain(|_, at| !stall_expired(*at, now));
        m.insert((url.to_string(), backend.to_string()), now);
    }
    tracing::warn!(url, backend, demotion_secs = STALL_DEMOTION.as_secs(), "backend_stall_noted");
}

/// Did `(url, backend)` stall within [`STALL_DEMOTION`]?
pub fn recently_stalled(url: &str, backend: &str) -> bool {
    let now = Instant::now();
    stalls()
        .lock()
        .ok()
        .and_then(|m| m.get(&(url.to_string(), backend.to_string())).copied())
        .is_some_and(|at| !stall_expired(at, now))
}

/// A stall noted at `at` no longer demotes at `now`.
pub fn stall_expired(at: Instant, now: Instant) -> bool {
    now.saturating_duration_since(at) >= STALL_DEMOTION
}

// ── requests in flight ───────────────────────────────────────────────────

/// Requests this gateway has open to each `(url, backend)`. A pool reads it
/// to pick the least busy peer; the heartbeat load alone is up to 30 s old
/// and does not see a burst.
static IN_FLIGHT: OnceLock<Mutex<HashMap<(String, String), usize>>> = OnceLock::new();

fn in_flight_map() -> &'static Mutex<HashMap<(String, String), usize>> {
    IN_FLIGHT.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Open requests to `(url, backend)` right now.
pub fn in_flight(url: &str, backend: &str) -> usize {
    in_flight_map().lock().map(|m| m.get(&(url.to_string(), backend.to_string())).copied().unwrap_or(0)).unwrap_or(0)
}

/// Model calls open now, of any kind, whose `(url, backend)` is `wanted`:
/// the routed ones ([`InFlight`]) and the rest ([`OpenCall`]).
pub(crate) fn open_calls(wanted: impl Fn(&str, &str) -> bool) -> usize {
    [in_flight_map(), call_map()]
        .into_iter()
        .filter_map(|m| m.lock().ok().map(|m| m.iter().filter(|((url, b), _)| wanted(url, b)).map(|(_, n)| *n).sum::<usize>()))
        .sum()
}

/// Model calls outside the raw chat routing: agent turns, summaries, single
/// questions. Kept apart from [`IN_FLIGHT`], which a pool ranks its peers by.
static CALLS: OnceLock<Mutex<HashMap<(String, String), usize>>> = OnceLock::new();

fn call_map() -> &'static Mutex<HashMap<(String, String), usize>> {
    CALLS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// One such call; dropping it closes it. Hold it until the answer is read.
#[derive(Debug)]
pub struct OpenCall((String, String));

impl OpenCall {
    pub fn open(url: &str, backend: &str) -> OpenCall {
        let key = (url.to_string(), backend.to_string());
        if let Ok(mut m) = call_map().lock() {
            *m.entry(key.clone()).or_insert(0) += 1;
        }
        OpenCall(key)
    }

    /// `stream`, with this call open until the stream is dropped.
    pub fn hold<S: futures::Stream>(self, stream: S) -> impl futures::Stream<Item = S::Item> {
        futures::StreamExt::map(stream, move |item| {
            let _held = &self;
            item
        })
    }
}

impl Drop for OpenCall {
    fn drop(&mut self) {
        if let Ok(mut m) = call_map().lock() {
            if let Some(n) = m.get_mut(&self.0) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    m.remove(&self.0);
                }
            }
        }
    }
}

/// One open request; dropping it closes it. Held for the whole answer,
/// including a stream the client is still reading.
#[derive(Debug)]
pub struct InFlight((String, String));

impl InFlight {
    pub fn open(url: &str, backend: &str) -> InFlight {
        let key = (url.to_string(), backend.to_string());
        if let Ok(mut m) = in_flight_map().lock() {
            *m.entry(key.clone()).or_insert(0) += 1;
        }
        InFlight(key)
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        if let Ok(mut m) = in_flight_map().lock() {
            if let Some(n) = m.get_mut(&self.0) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    m.remove(&self.0);
                }
            }
        }
    }
}

// ── loaders ──────────────────────────────────────────────────────────────

/// `backend_containers.<bt>.{in_flight, slots, queued}` for each backend
/// whose slots the agent knows (an older agent, or an engine with unknown
/// parallelism, reports none and is never treated as full).
fn slots_of(data: &Value) -> Vec<(String, Slots)> {
    let n = |c: &Value, k: &str| c.get(k).and_then(Value::as_u64).unwrap_or(0).min(u64::from(u32::MAX)) as u32;
    data.get("backend_containers")
        .and_then(Value::as_object)
        .map(|o| {
            o.iter()
                .filter(|(_, c)| n(c, "slots") > 0)
                .map(|(b, c)| (b.clone(), Slots { in_flight: n(c, "in_flight"), total: n(c, "slots"), queued: n(c, "queued") }))
                .collect()
        })
        .unwrap_or_default()
}

/// One node's facts from its `mesh_nodes` record.
pub fn node_facts_from_kv(key: &str, data: &Value, non_chat: &[(String, String)], now_unix: f64) -> NodeFacts {
    let node_id = data.get("id").and_then(Value::as_str).unwrap_or(key).to_string();
    // i403: an agent that sends `lanes` (even `[]`) is read from them alone.
    // Only an ABSENT key falls back to `running_backends`.
    let lanes: Option<Vec<Lane>> = data.get("lanes").and_then(Value::as_array).map(|a| a.iter().filter_map(Lane::from_value).collect());
    let running: Vec<(String, String)> = match &lanes {
        Some(ls) => {
            let mut r: Vec<(String, String)> = ls
                .iter()
                .filter(|l| l.is_chat() && l.state.rank().is_some())
                .map(|l| (l.backend.clone(), l.model.clone()))
                .collect();
            r.dedup();
            r
        }
        None => data
            .get("running_backends")
            .or_else(|| data.get("backends"))
            .and_then(Value::as_object)
            .map(|o| {
                o.iter()
                    .filter_map(|(bt, m)| m.as_str().filter(|s| !s.is_empty()).map(|s| (bt.clone(), s.to_string())))
                    .collect()
            })
            .unwrap_or_default(),
    };
    // A lane always names its model, so there is nothing unreported to warn
    // about; a nameless engine is in a lane's `reason` instead.
    let unreported = if lanes.is_some() { Vec::new() } else { unreported_backends(data, &node_id, non_chat) };
    // The role is on the lane: a backend is non-chat when every lane it has
    // is. Without lanes, the placement join (`non_chat_pairs`) as before.
    let non_chat_backends: Vec<String> = match &lanes {
        Some(ls) => {
            let mut b: Vec<String> = ls
                .iter()
                .filter(|l| !ls.iter().any(|o| o.backend == l.backend && o.is_chat()))
                .map(|l| l.backend.clone())
                .collect();
            b.sort();
            b.dedup();
            b
        }
        None => non_chat.iter().filter(|(n, _)| n == &node_id).map(|(_, b)| b.clone()).collect(),
    };
    let available_models = data
        .get("available_models")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string).or_else(|| v.get("name").and_then(Value::as_str).map(str::to_string)))
                .collect()
        })
        .unwrap_or_default();
    // Keys are `<backend>` or `<backend>#<role>`; only an absent CHAT model
    // takes a backend out of the chat pool (an absent embed model is embed's).
    let mut model_missing: Vec<String> = data
        .get("model_presence")
        .and_then(Value::as_object)
        .map(|o| {
            o.keys()
                .filter_map(|k| k.split('#').next())
                .filter(|b| crate::model_presence::backend_chat_model_missing(data, b))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    model_missing.sort();
    model_missing.dedup();
    let reported_non_chat_models: Vec<(String, String)> = data
        .get("model_presence")
        .and_then(Value::as_object)
        .map(|o| {
            o.iter()
                .filter(|(_, e)| !matches!(e["role"].as_str(), None | Some("") | Some("chat")))
                .filter_map(|(k, e)| Some((k.split('#').next()?.to_string(), e["model"].as_str().filter(|m| !m.is_empty())?.to_string())))
                .collect()
        })
        .unwrap_or_default();
    let vram = data.get("vram_gb").and_then(Value::as_f64).unwrap_or(0.0);
    let unified = data
        .pointer("/capabilities/unified_memory")
        .or_else(|| data.pointer("/capabilities/facts/unified_memory"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let last = data.get("last_heartbeat").or_else(|| data.get("ts")).and_then(Value::as_f64);
    let slots = slots_of(data);
    let first_beat_due_secs = first_beat_due_secs(data, now_unix);
    NodeFacts {
        slots,
        ip: data.get("ip_address").and_then(Value::as_str).unwrap_or("").to_string(),
        running,
        available_models,
        model_missing,
        reported_non_chat_models,
        non_chat: non_chat_backends,
        // `current_load` is the key node_heartbeat stores (`carry_load`);
        // this read `load`, which nothing writes, so every live node
        // ranked at 0.0. Absent or not a number = unknown.
        load: data.get("current_load").and_then(Value::as_f64).map(|l| l.clamp(0.0, 1.0)),
        tier: data.get("tier").and_then(Value::as_i64),
        gpu: vram > 0.0 || unified,
        heartbeat_age_secs: last.map(|t| (now_unix - t).max(0.0)),
        inbound_ok: data.get("inbound").and_then(Value::as_str) != Some("failed"),
        thermal: data.get("thermal_state").and_then(Value::as_str).map(|t| t.trim().to_ascii_lowercase()).filter(|t| !t.is_empty()),
        quarantined: data.get("status").and_then(Value::as_str) == Some("quarantined"),
        offline: data.get("status").and_then(Value::as_str) == Some("offline"),
        model_sizes: data
            .get("model_stats")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|s| Some((s.get("name")?.as_str()?.to_string(), s.get("size_bytes")?.as_u64()?)))
                    .collect()
            })
            .unwrap_or_default(),
        // Read defensively: an older agent sends no `gpu_contention` (= free).
        gpu_shared: data.pointer("/gpu_contention/state").and_then(Value::as_str) == Some("shared"),
        paused_backends: paused_backends_of(data),
        not_serving: data
            .get("backend_containers")
            .and_then(Value::as_object)
            .map(|o| {
                o.iter()
                    .filter(|(_, c)| c.get("serving").and_then(Value::as_bool) == Some(false))
                    .map(|(b, c)| (b.clone(), c.get("serving_reason").and_then(Value::as_str).unwrap_or("").to_string()))
                    .collect()
            })
            .unwrap_or_default(),
        unreported,
        lanes,
        node_id,
        first_beat_due_secs,
    }
}

/// [`NodeFacts::first_beat_due_secs`] from a `mesh_nodes` record.
fn first_beat_due_secs(data: &Value, now_unix: f64) -> Option<f64> {
    let registered = data.get("registered_at").and_then(Value::as_f64)?;
    if data.get("last_heartbeat").and_then(Value::as_f64).is_some_and(|b| b >= registered) {
        return None;
    }
    let age = (now_unix - registered).max(0.0);
    (age < HEARTBEAT_INTERVAL_SECS).then_some(HEARTBEAT_INTERVAL_SECS - age)
}

/// The chat-capable inference backends a heartbeat lists with an empty (or
/// non-string) model: alive as far as the agent knows, but invisible to
/// routing (185a). Left out, so the warning stays trustworthy: a backend
/// placed for embed or rerank only (`non_chat`, never a chat lane), and one
/// still warming up (`backend_containers.<bt>`: `warmup` running or `health`
/// starting, #546), which every vLLM start would otherwise report.
fn unreported_backends(data: &Value, node_id: &str, non_chat: &[(String, String)]) -> Vec<String> {
    let warming = |bt: &str| {
        let c = data.pointer(&format!("/backend_containers/{bt}"));
        c.and_then(|c| c.get("warmup")).and_then(Value::as_str) == Some("running")
            || c.and_then(|c| c.get("health")).and_then(Value::as_str) == Some("starting")
    };
    data.get("running_backends")
        .or_else(|| data.get("backends"))
        .and_then(Value::as_object)
        .map(|o| {
            o.iter()
                .filter(|(bt, m)| crate::engine::serves_chat(bt) && m.as_str().is_none_or(str::is_empty))
                .filter(|(bt, _)| !non_chat.iter().any(|(n, b)| n == node_id && b == *bt))
                .filter(|(bt, _)| !warming(bt.as_str()))
                .map(|(bt, _)| bt.clone())
                .collect()
        })
        .unwrap_or_default()
}

/// Warn for a node's unreported backends, only while the node itself is live
/// by the table's own rule ([`health_of`]): a dead node's record lingers in
/// the KV for its TTL and is not news. Both skip points call this.
pub(crate) fn note_unreported(n: &NodeFacts) {
    for bt in unreported_to_note(n) {
        note_model_unreported(&n.node_id, bt);
    }
}

/// The backends [`note_unreported`] warns for: none while the node is not live.
fn unreported_to_note(n: &NodeFacts) -> &[String] {
    if health_of(n).0 { &n.unreported } else { &[] }
}

/// How often one `(node, backend)` may log `backend_model_unreported`.
const UNREPORTED_LOG_WINDOW: Duration = Duration::from_secs(3600);

/// Rate limiter for [`note_model_unreported`]: true when `key` may log now,
/// recording the time. Pure over `seen`, so the window is tested.
fn unreported_due(seen: &mut HashMap<String, Instant>, key: &str, now: Instant, window: Duration) -> bool {
    match seen.get(key) {
        Some(prev) if now.duration_since(*prev) < window => false,
        _ => {
            seen.insert(key.to_string(), now);
            true
        }
    }
}

/// 185a: a backend that reports no model is left out of chat routing (the
/// class table groups by model, and the KV fallback needs one to send). That
/// used to be silent, so a node with a loading vLLM or an old agent simply
/// vanished from the pool. Said at WARN, once per `(node, backend)` per hour,
/// from both skip points (`load_table`, `backend::resolve_backend_excluding`).
pub(crate) fn note_model_unreported(node: &str, backend: &str) {
    static SEEN: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();
    let due = {
        let mut seen = SEEN.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner());
        unreported_due(&mut seen, &format!("{node}/{backend}"), Instant::now(), UNREPORTED_LOG_WINDOW)
    };
    if due {
        tracing::warn!(
            node = %node, backend = %backend,
            "backend_model_unreported: the node lists this backend but names no model, so chat routing \
             leaves it out (a vLLM still loading, or an agent that cannot read its model)"
        );
    }
}

/// `(node, backend)` pairs that serve NO chat role. Placements are keyed
/// (node, backend, role): one ollama hosting a chat model and an embedder has
/// a chat row, so it stays a chat candidate; only a backend whose every row is
/// non-chat (a dedicated embedder) is excluded. `placements` are the RUNNING
/// rows ([`load_placements`]).
pub fn non_chat_pairs(placements: &[PlacementRow]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = placements
        .iter()
        .filter(|(n, b, _, role)| {
            role != "chat" && !placements.iter().any(|(n2, b2, _, r2)| n2 == n && b2 == b && r2 == "chat")
        })
        .map(|(n, b, _, _)| (n.clone(), b.clone()))
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The `mesh_nodes` records as last read OK: key to the stored JSON, as the
/// bucket holds it (never the computed [`NodeFacts`]: those carry a heartbeat
/// AGE, which must be taken again from the record's own timestamp on every
/// read, or a node that stopped beating would stay young in the cache).
type LastGood = Vec<(String, Value)>;

/// One key's `get` in a listing that itself succeeded.
enum KeyRead {
    Found(Value),
    /// A real absence (the bucket answered "no such key"): stays absent.
    Absent,
    /// The `get` failed: says nothing about whether the key exists.
    Failed(String),
}

/// What one pass over the `mesh_nodes` bucket saw.
enum KvRead {
    /// The bucket or its key listing failed: nothing was learned.
    Failed(String),
    /// The listing worked; one result per listed key.
    Listed(Vec<(String, KeyRead)>),
}

/// The first error in a read, for the one WARN per streak.
fn kv_read_error(read: &KvRead) -> Option<&str> {
    match read {
        KvRead::Failed(e) => Some(e),
        KvRead::Listed(rs) => rs.iter().find_map(|(_, r)| match r {
            KeyRead::Failed(e) => Some(e.as_str()),
            _ => None,
        }),
    }
}

/// Node facts survive a KV read error: what to serve, and the next last-good.
/// A read that failed as a whole serves the last good set. In a listing that
/// worked, a key whose `get` failed serves its cached record (if it has one),
/// and a key that is absent stays absent. Never a union: the served set is
/// the listed keys at most, and a listing that worked replaces the cache.
fn merge_kv_read(prev: &LastGood, read: KvRead) -> (Vec<(String, Value)>, LastGood) {
    match read {
        KvRead::Failed(_) => (prev.clone(), prev.clone()),
        KvRead::Listed(results) => {
            let mut served: Vec<(String, Value)> = Vec::new();
            for (key, r) in results {
                match r {
                    KeyRead::Found(v) => served.push((key, v)),
                    KeyRead::Absent => {}
                    KeyRead::Failed(_) => {
                        if let Some(p) = prev.iter().find(|(k, _)| *k == key) {
                            served.push(p.clone());
                        }
                    }
                }
            }
            let next = served.clone();
            (served, next)
        }
    }
}

#[derive(Default)]
struct KvLastGood {
    records: LastGood,
    /// An error streak is open (the WARN went out, the recovery INFO has not).
    erroring: bool,
}

static KV_LAST_GOOD: OnceLock<Mutex<KvLastGood>> = OnceLock::new();

/// The facts of `records` at `now`, the reachability verdict (Redis) of each
/// applied. Every read, fresh or cached, goes through here with the CURRENT
/// `now`, so the heartbeat age comes from the record's own stored timestamp.
fn facts_from_records(records: &[(String, Value)], inbound: &[Option<String>], non_chat: &[(String, String)], now: f64) -> Vec<NodeFacts> {
    records
        .iter()
        .zip(inbound)
        .map(|((key, stored), inbound)| {
            let mut data = stored.clone();
            // The reachability probe's verdict lives in Redis, not the KV.
            crate::node_reachability::apply_inbound(&mut data, inbound.as_deref());
            node_facts_from_kv(key, &data, non_chat, now)
        })
        .collect()
}

/// One pass over the `mesh_nodes` bucket.
async fn read_mesh_nodes(state: &AppState) -> KvRead {
    let kv = match state.js.get_key_value("mesh_nodes").await {
        Ok(kv) => kv,
        Err(e) => return KvRead::Failed(format!("{e}")),
    };
    let listing = match kv.keys().await {
        Ok(k) => k,
        Err(e) => return KvRead::Failed(format!("{e}")),
    };
    use tokio_stream::StreamExt;
    let listed: Vec<_> = listing.collect::<Vec<_>>().await;
    let mut keys: Vec<String> = Vec::new();
    for k in listed {
        match k {
            Ok(k) => keys.push(k),
            // A listing that broke part-way is not a listing.
            Err(e) => return KvRead::Failed(format!("{e}")),
        }
    }
    let mut results = Vec::new();
    for key in keys {
        if key == "gateway" {
            continue;
        }
        let r = match kv.get(&key).await {
            Ok(Some(entry)) => match serde_json::from_slice::<Value>(&entry) {
                Ok(data) => KeyRead::Found(data),
                // An unreadable record is dropped, as it always was.
                Err(_) => KeyRead::Absent,
            },
            Ok(None) => KeyRead::Absent,
            Err(e) => KeyRead::Failed(format!("{e}")),
        };
        results.push((key, r));
    }
    KvRead::Listed(results)
}

async fn kv_node_facts(state: &AppState, placements: &[PlacementRow]) -> Vec<NodeFacts> {
    let non_chat = non_chat_pairs(placements);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0);
    let read = read_mesh_nodes(state).await;
    let error = kv_read_error(&read).map(str::to_string);
    let records = {
        let mut g = KV_LAST_GOOD.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner());
        let (served, next) = merge_kv_read(&g.records, read);
        match &error {
            // One WARN per streak, one INFO when it ends.
            Some(e) if !g.erroring => {
                tracing::warn!(error = %e, nodes = served.len(), "mesh_nodes_kv_error_serving_last_good");
            }
            None if g.erroring => {
                tracing::info!(nodes = served.len(), "mesh_nodes_kv_read_recovered");
            }
            _ => {}
        }
        g.erroring = error.is_some();
        g.records = next;
        served
    };
    let mut inbound = Vec::with_capacity(records.len());
    for (key, _) in &records {
        inbound.push(crate::node_reachability::read_inbound(state, key).await);
    }
    facts_from_records(&records, &inbound, &non_chat, now)
}

/// Operator-speed cache: declarations and placements change by `noo cluster
/// class set` / `place`, not per request. Stale beats wrong-by-omission (a
/// DB blip must not turn a declared class into a derived one mid-request),
/// so an error serves the last copy and refuses only with none to serve.
struct Cached {
    at: Instant,
    decl: Declarations,
    placements: Vec<PlacementRow>,
}

const CACHE_TTL: Duration = Duration::from_secs(30);
static CACHE: OnceLock<Mutex<Option<Cached>>> = OnceLock::new();

fn cache() -> &'static Mutex<Option<Cached>> {
    CACHE.get_or_init(|| Mutex::new(None))
}

/// Forget the cached declarations. The class and alias writers announce on the
/// feed (`Kind::Class`), whose listener runs [`invalidate_placement_caches`]
/// here and in every other gateway process, so a `class set` is visible on the
/// next request, not 30 s later.
pub fn invalidate_cache() {
    if let Ok(mut g) = cache().lock() {
        *g = None;
    }
}

/// Forget every copy of the placement table the router keeps (this class
/// table's and the non-chat purpose map's): called after a placement is
/// written or removed, so a placement change takes effect in routing at once.
/// The copies are per gateway process: the writers do not call this, they
/// announce on the change feed, whose default listener for placement, class
/// and node changes is this function, run in this process before the writer
/// returns and in every other process when the message arrives.
pub fn invalidate_placement_caches() {
    invalidate_cache();
    super::backend::invalidate_non_chat_cache();
}

/// The cached declarations and placements while they are within the TTL.
fn cached_copy() -> Option<(Declarations, Vec<PlacementRow>)> {
    let g = cache().lock().ok()?;
    let c = g.as_ref()?;
    if c.at.elapsed() < CACHE_TTL {
        Some((c.decl.clone(), c.placements.clone()))
    } else {
        None
    }
}

async fn declared_and_placements(state: &AppState) -> Result<(Declarations, Vec<PlacementRow>)> {
    if let Some(hit) = cached_copy() {
        return Ok(hit);
    }
    let fresh = async {
        let decl = load_declarations(&state.db).await?;
        let placements = load_placements(&state.db).await?;
        Ok::<_, sqlx::Error>((decl, placements))
    }
    .await;
    match fresh {
        Ok((decl, placements)) => {
            if let Ok(mut g) = cache().lock() {
                *g = Some(Cached { at: Instant::now(), decl: decl.clone(), placements: placements.clone() });
            }
            Ok((decl, placements))
        }
        Err(e) => {
            let stale = cache().lock().ok().and_then(|g| g.as_ref().map(|c| (c.decl.clone(), c.placements.clone())));
            match stale {
                Some(s) => {
                    tracing::warn!(error = %e, "model_classes_db_error_serving_stale");
                    Ok(s)
                }
                None => anyhow::bail!("model class declarations unavailable: {e}"),
            }
        }
    }
}

/// The node a backend URL belongs to and that backend's slots, for the
/// console's `routed` frame. `None` when no live node serves `url` (a static
/// or discovered backend).
pub fn route_of(nodes: &[NodeFacts], url: &str, backend: &str) -> Option<(String, Option<Slots>)> {
    nodes
        .iter()
        .find(|n| url_for(n, backend) == url)
        .map(|n| (n.node_id.clone(), n.slots.iter().find(|(b, _)| b == backend).map(|(_, s)| *s)))
}

/// [`route_of`] over the live KV facts.
pub async fn route_facts(state: &AppState, url: &str, backend: &str) -> Option<(String, Option<Slots>)> {
    let (_, placements) = declared_and_placements(state).await.ok()?;
    route_of(&kv_node_facts(state, &placements).await, url, backend)
}

/// A node's chat backend and its slots, for the `routed` frame dispatch
/// sends when a harness takes a turn: the first backend the node runs that
/// is not a non-chat lane.
pub async fn node_chat_route(state: &AppState, node: &str) -> Option<(String, String, Option<Slots>)> {
    let (_, placements) = declared_and_placements(state).await.ok()?;
    let nodes = kv_node_facts(state, &placements).await;
    let n = nodes.iter().find(|n| n.node_id == node)?;
    let (b, m) = n.running.iter().find(|(b, _)| !n.non_chat.contains(b))?;
    Some((b.clone(), m.clone(), n.slots.iter().find(|(x, _)| x == b).map(|(_, s)| *s)))
}

/// The live table: KV facts + placements + declarations.
pub async fn load_table(state: &AppState) -> Result<ClassTable> {
    let (decl, placements) = declared_and_placements(state).await?;
    let nodes = kv_node_facts(state, &placements).await;
    for n in &nodes {
        note_unreported(n);
    }
    note_yaml_model_is_a_hint(state);
    let table = build_table(&nodes, &placements, &decl);
    note_skipped_lanes(&nodes, &table);
    Ok(table)
}

/// Say, once per lane and state per hour, that a live node's chat lane is
/// left out of routing and why (`loading`, `missing`). A dead node's record
/// is not news, as for [`note_unreported`].
fn note_skipped_lanes(nodes: &[NodeFacts], table: &ClassTable) {
    static SEEN: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();
    for (node, backend, model, why) in &table.skipped_lanes {
        if !nodes.iter().any(|n| &n.node_id == node && health_of(n).0) {
            continue;
        }
        let due = {
            let mut seen = SEEN.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner());
            unreported_due(&mut seen, &format!("{node}/{backend}/{model}/{why}"), Instant::now(), UNREPORTED_LOG_WINDOW)
        };
        if due {
            tracing::info!(node = %node, backend = %backend, model = %model, why = %why, "lane_not_routed: {why}");
        }
    }
}

/// Existing installs carry `cluster.default_backend: ollama` and
/// `cluster.backends.ollama.model: <tag>` from onboarding. That used to be
/// the undeclared `chat-default`; it no longer narrows unpinned routing.
/// Said once per process so an operator who reads the yaml knows.
fn note_yaml_model_is_a_hint(state: &AppState) {
    static ONCE: OnceLock<()> = OnceLock::new();
    let cfg = &state.config.cluster;
    let Some(model) = cfg.backends.get(cfg.default_backend.as_str()).map(|b| b.model.clone()).filter(|m| !m.is_empty()) else { return };
    ONCE.get_or_init(|| {
        tracing::info!(
            backend = %cfg.default_backend,
            model = %model,
            "cluster.backends.{}.model is a placement hint, not a routing pin: unpinned chat goes to every live chat node (chat-default dynamic); declare chat-default to narrow it",
            cfg.default_backend
        );
    });
}

// ── storage ──────────────────────────────────────────────────────────────

pub async fn load_placements(db: &sqlx::PgPool) -> Result<Vec<PlacementRow>, sqlx::Error> {
    let rows: Vec<(String, String, Option<String>, String)> = sqlx::query_as(
        "SELECT node_id, backend, model, COALESCE(role, 'chat') FROM noo_backend_placements WHERE desired_state = 'running'",
    )
    .fetch_all(db)
    .await?;
    Ok(rows)
}

pub async fn load_declarations(db: &sqlx::PgPool) -> Result<Declarations, sqlx::Error> {
    let rows: Vec<(String, i32, String, String, Option<String>, bool, bool)> = sqlx::query_as(
        "SELECT class, position, node_id, backend, model, degraded, pool FROM noo_model_classes ORDER BY class, position",
    )
    .fetch_all(db)
    .await?;
    let mut classes: Vec<DeclaredClass> = Vec::new();
    for (class, _pos, node_id, backend, model, degraded, pool) in rows {
        let c = match classes.iter_mut().find(|c| c.name.eq_ignore_ascii_case(&class)) {
            Some(c) => c,
            None => {
                classes.push(DeclaredClass { name: class.clone(), candidates: Vec::new(), pool: false });
                classes.last_mut().expect("just pushed")
            }
        };
        // Written on every row of the class; any row saying pool means pool.
        c.pool |= pool;
        c.candidates.push(DeclaredCandidate { node_id, backend, model, degraded });
    }
    let aliases: Vec<(String, String)> = sqlx::query_as("SELECT alias, class FROM noo_model_aliases ORDER BY alias")
        .fetch_all(db)
        .await?;
    Ok(Declarations { classes, aliases })
}

/// Replace one class's declaration (candidates in order) and the aliases
/// that point at it. One transaction: a half-written class is never read.
pub async fn save_class(db: &sqlx::PgPool, class: &DeclaredClass, aliases: &[String]) -> Result<(), sqlx::Error> {
    let mut tx = db.begin().await?;
    sqlx::query("DELETE FROM noo_model_classes WHERE lower(class) = lower($1)").bind(&class.name).execute(&mut *tx).await?;
    for (i, c) in class.candidates.iter().enumerate() {
        sqlx::query(
            "INSERT INTO noo_model_classes (class, position, node_id, backend, model, degraded, pool, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, NOW()) \
             ON CONFLICT (class, node_id, backend) DO UPDATE SET position = EXCLUDED.position, \
               model = EXCLUDED.model, degraded = EXCLUDED.degraded, pool = EXCLUDED.pool, updated_at = NOW()",
        )
        .bind(&class.name)
        .bind(i as i32)
        .bind(&c.node_id)
        .bind(&c.backend)
        .bind(&c.model)
        .bind(c.degraded)
        .bind(class.pool)
        .execute(&mut *tx)
        .await?;
    }
    sqlx::query("DELETE FROM noo_model_aliases WHERE lower(class) = lower($1)").bind(&class.name).execute(&mut *tx).await?;
    for a in aliases {
        sqlx::query(
            "INSERT INTO noo_model_aliases (alias, class, updated_at) VALUES ($1, $2, NOW()) \
             ON CONFLICT (alias) DO UPDATE SET class = EXCLUDED.class, updated_at = NOW()",
        )
        .bind(a)
        .bind(&class.name)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    crate::feed::changed(crate::feed::Kind::Class, crate::feed::ANY);
    Ok(())
}

/// Remove a class and its aliases. Returns how many candidate rows went.
pub async fn delete_class(db: &sqlx::PgPool, name: &str) -> Result<u64, sqlx::Error> {
    let mut tx = db.begin().await?;
    let res = sqlx::query("DELETE FROM noo_model_classes WHERE lower(class) = lower($1)").bind(name).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM noo_model_aliases WHERE lower(class) = lower($1)").bind(name).execute(&mut *tx).await?;
    tx.commit().await?;
    crate::feed::changed(crate::feed::Kind::Class, crate::feed::ANY);
    Ok(res.rows_affected())
}

/// Point one alias at a class (declared, or a served model's derived
/// class): the purpose-preference write (i145 phase D,
/// `noo cluster prefer`). Replaces whatever the alias pointed at.
pub async fn save_alias(db: &sqlx::PgPool, alias: &str, class: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO noo_model_aliases (alias, class, updated_at) VALUES ($1, $2, NOW()) \
         ON CONFLICT (alias) DO UPDATE SET class = EXCLUDED.class, updated_at = NOW()",
    )
    .bind(alias)
    .bind(class)
    .execute(db)
    .await?;
    crate::feed::changed(crate::feed::Kind::Class, crate::feed::ANY);
    Ok(())
}

/// Forget one alias. A purpose alias then means `chat-default` again.
pub async fn delete_alias(db: &sqlx::PgPool, alias: &str) -> Result<bool, sqlx::Error> {
    let res = sqlx::query("DELETE FROM noo_model_aliases WHERE lower(alias) = lower($1)").bind(alias).execute(db).await?;
    crate::feed::changed(crate::feed::Kind::Class, crate::feed::ANY);
    Ok(res.rows_affected() > 0)
}

/// What an alias write may not do: shadow a class or served model by the
/// same name (a request naming it must keep meaning it), or point at itself.
/// `None` = allowed. A target nothing serves is allowed: it is a preference
/// the mesh answers for until something serves it.
pub fn alias_refusal(table: &ClassTable, alias: &str, class: &str) -> Option<String> {
    if alias.eq_ignore_ascii_case(class) {
        return Some(format!("'{alias}' cannot be an alias of itself"));
    }
    if table.class(alias).is_some() {
        return Some(format!("'{alias}' is already a class or a served model; an alias by that name would hide it"));
    }
    None
}

// ── the public catalogue shape ───────────────────────────────────────────

/// The OpenAI `/v1/models` list for a table: every class and alias as an id
/// a consumer may send, owned by `noomesh`, with the class's candidate and
/// healthy counts. Never a node id, address or URL.
pub fn catalogue(table: &ClassTable) -> Vec<Value> {
    let mut out: Vec<Value> = Vec::new();
    for c in &table.classes {
        // One entry per normalised id, under the advertised spelling.
        if out.iter().any(|v| v["id"].as_str().is_some_and(|id| same_model(id, &c.name))) {
            continue;
        }
        out.push(serde_json::json!({
            "id": c.name,
            "object": "model",
            "owned_by": "noomesh",
            "noo": {"class": c.name, "candidates": c.routable_count(), "healthy": c.healthy_count(), "declared": c.declared},
        }));
    }
    for (alias, class) in &table.aliases {
        if out.iter().any(|v| v["id"].as_str().is_some_and(|id| same_model(id, alias))) {
            continue;
        }
        let (n, h) = table.class(class).map(|c| (c.routable_count(), c.healthy_count())).unwrap_or((0, 0));
        let class = table.class(class).map(|c| c.name.as_str()).unwrap_or(class.as_str());
        out.push(serde_json::json!({
            "id": alias,
            "object": "model",
            "owned_by": "noomesh",
            "noo": {"class": class, "alias": true, "candidates": n, "healthy": h},
        }));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const HF: &str = "google/gemma-4-12B-it-qat-w4a16-ct";

    fn node(id: &str, ip: &str, running: &[(&str, &str)], available: &[&str], gpu: bool, tier: i64, load: f64) -> NodeFacts {
        NodeFacts {
            node_id: id.into(),
            ip: ip.into(),
            running: running.iter().map(|(b, m)| (b.to_string(), m.to_string())).collect(),
            available_models: available.iter().map(|s| s.to_string()).collect(),
            model_missing: vec![],
            non_chat: vec![],
            load: Some(load),
            tier: Some(tier),
            gpu,
            heartbeat_age_secs: Some(5.0),
            inbound_ok: true,
            ..Default::default()
        }
    }

    /// The live fleet on 2026-10-07: host3 vLLM 12B, host6 ollama 26B
    /// running with the 12B pulled, host8 ollama e2b.
    fn fleet() -> Vec<NodeFacts> {
        vec![
            node("host3", "100.64.0.10", &[("vllm", HF)], &[], true, 1, 0.3),
            node("host6", "100.64.0.11", &[("ollama", "gemma4:26b")], &["gemma4:26b", "gemma4:12b"], true, 2, 0.1),
            node("host8", "100.64.0.12", &[("ollama", "gemma4:e2b-it-qat")], &["gemma4:e2b-it-qat"], false, 2, 0.2),
        ]
    }

    fn placements() -> Vec<PlacementRow> {
        vec![
            ("host3".into(), "vllm".into(), Some(HF.into()), "chat".into()),
            ("host6".into(), "ollama".into(), Some("gemma4:26b".into()), "chat".into()),
            ("host8".into(), "ollama".into(), Some("gemma4:e2b-it-qat".into()), "chat".into()),
        ]
    }

    fn names(cands: &[&Candidate]) -> Vec<String> {
        cands.iter().map(|c| format!("{}/{}={}", c.node_id, c.backend, c.model)).collect()
    }

    // ── derived defaults ─────────────────────────────────────────────

    #[test]
    fn nothing_declared_derives_one_class_per_model_and_a_dynamic_default_over_all_of_them() {
        let t = build_table(&fleet(), &placements(), &Declarations::default());
        let ids = t.ids();
        assert!(ids.contains(&CHAT_DEFAULT.to_string()), "{ids:?}");
        assert!(ids.contains(&HF.to_string()) && ids.contains(&"gemma4:26b".to_string()) && ids.contains(&"gemma4:e2b-it-qat".to_string()), "{ids:?}");
        assert!(ids.contains(&"default".to_string()) && ids.contains(&"auto".to_string()));
        // chat-default = every live chat candidate on every node, ranked:
        // vLLM, then the GPU ollama (26B), then the CPU e2b.
        let d = t.class(CHAT_DEFAULT).expect("chat-default");
        assert!(d.dynamic && !d.declared && !d.pool);
        assert_eq!(names(&ordered(d, &[])), vec![
            format!("host3/vllm={HF}"),
            "host6/ollama=gemma4:26b".to_string(),
            "host8/ollama=gemma4:e2b-it-qat".to_string(),
        ]);
        // Every MODEL class holds exactly one model — a concrete name narrows.
        for c in t.classes.iter().filter(|c| c.name != CHAT_DEFAULT) {
            let models: std::collections::HashSet<String> = c.candidates.iter().map(|c| norm_model(&c.model)).collect();
            assert_eq!(models.len(), 1, "class {} mixes models: {models:?}", c.name);
            assert!(!c.dynamic);
        }
        assert_eq!(t.classes.len(), 4, "{:?}", t.classes.iter().map(|c| &c.name).collect::<Vec<_>>());
    }

    #[test]
    fn derived_order_is_vllm_then_gpu_runtime_then_cpu_then_tier_then_load() {
        let nodes = vec![
            node("cpu", "10.0.0.1", &[("ollama", "m")], &[], false, 2, 0.0),
            node("gpu-busy", "10.0.0.2", &[("ollama", "m")], &[], true, 2, 0.9),
            node("gpu-idle-t3", "10.0.0.3", &[("ollama", "m")], &[], true, 3, 0.0),
            node("gpu-idle", "10.0.0.4", &[("ollama", "m")], &[], true, 2, 0.1),
            node("v", "10.0.0.5", &[("vllm", "m")], &[], true, 2, 0.99),
        ];
        let t = build_table(&nodes, &[], &Declarations::default());
        let c = t.class("m").unwrap();
        let order: Vec<&str> = ordered(c, &[]).iter().map(|c| c.node_id.as_str()).collect();
        assert_eq!(order, ["v", "gpu-idle", "gpu-busy", "gpu-idle-t3", "cpu"]);
    }


    #[test]
    fn an_ollama_with_a_chat_row_and_an_embed_row_stays_a_chat_target() {
        let rows: Vec<PlacementRow> = vec![
            ("host6".into(), "ollama".into(), Some("gemma4:26b-a4b-it-qat".into()), "chat".into()),
            ("host6".into(), "ollama".into(), Some("harrier".into()), "embed".into()),
            ("host2".into(), "ollama".into(), Some("harrier".into()), "embed".into()),
        ];
        assert_eq!(non_chat_pairs(&rows), vec![("host2".to_string(), "ollama".to_string())],
            "only the dedicated embedder is excluded from chat; host6 serves both");
    }

    /// rehearsal 0.6.7-rc.1 F1: the controller's adopted ollama hosts the
    /// embedder; the heartbeat reports whatever it has loaded.
    fn embed_node(reported: &str) -> NodeFacts {
        node("ctl", "10.0.0.2", &[("ollama", reported)], &["qwen2.5:0.5b", "harrier:latest"], false, 2, 0.1)
    }

    fn pool_has_only_chat(t: &ClassTable, model: &str) {
        let d = t.class(CHAT_DEFAULT).expect("chat-default");
        let got: Vec<String> = d.candidates.iter().map(|c| format!("{}={}", c.backend, c.model)).collect();
        assert_eq!(got, vec![format!("ollama={model}")], "{got:?}");
        assert!(t.class("harrier:latest").is_none() && t.class("harrier").is_none(), "no derived class for the embedder");
    }

    /// 185a: an inference backend listed with no model is recorded as
    /// unreported (so `load_table` warns), stays out of `running` and so out
    /// of every class; a non-inference backend is not counted.
    #[test]
    fn a_backend_with_no_model_is_unreported_and_in_no_class() {
        let data = serde_json::json!({
            "id": "host3", "ip_address": "10.0.0.3", "last_heartbeat": 1000.0,
            "running_backends": {"vllm": "", "llamacpp": null, "ollama": "gemma4:12b", "reranker": ""},
        });
        let f = node_facts_from_kv("host3", &data, &[], 1001.0);
        let mut unreported = f.unreported.clone();
        unreported.sort();
        assert_eq!(unreported, vec!["llamacpp".to_string(), "vllm".to_string()]);
        assert_eq!(f.running, vec![("ollama".to_string(), "gemma4:12b".to_string())]);
        let t = build_table(&[f], &[], &Declarations::default());
        let d = t.class(CHAT_DEFAULT).expect("chat-default");
        let got: Vec<&str> = d.candidates.iter().map(|c| c.backend.as_str()).collect();
        assert_eq!(got, vec!["ollama"], "no routing change: the unreported backends are in no class");
    }

    /// harness's review of #619: the warning is only trustworthy if it is not
    /// noise. An embed/rerank-only backend is never a chat lane; a vLLM
    /// warming up names no model on every start; a dead node's record lingers.
    #[test]
    fn unreported_skips_non_chat_warming_and_dead_nodes() {
        let rec = |containers: Value, hb: f64| serde_json::json!({
            "id": "host3", "ip_address": "10.0.0.3", "last_heartbeat": hb,
            "running_backends": {"vllm": "", "llamacpp": "", "ollama": ""},
            "backend_containers": containers,
        });
        let non_chat = [("host3".to_string(), "llamacpp".to_string())];
        let sorted = |mut v: Vec<String>| { v.sort(); v };

        // llamacpp is placed for embed only: not a chat lane, no warning.
        let f = node_facts_from_kv("host3", &rec(serde_json::json!({}), 1000.0), &non_chat, 1001.0);
        assert_eq!(sorted(f.unreported.clone()), vec!["ollama".to_string(), "vllm".to_string()]);

        // vLLM warming (#546) by either signal: not yet news.
        for warm in [serde_json::json!({"vllm": {"warmup": "running"}}), serde_json::json!({"vllm": {"health": "starting"}})] {
            let f = node_facts_from_kv("host3", &rec(warm, 1000.0), &non_chat, 1001.0);
            assert_eq!(f.unreported, vec!["ollama".to_string()]);
        }
        // Warm and healthy, still no model: that is the case to report.
        let f = node_facts_from_kv("host3", &rec(serde_json::json!({"vllm": {"warmup": "ok", "health": "healthy"}}), 1000.0), &non_chat, 1001.0);
        assert_eq!(sorted(f.unreported.clone()), vec!["ollama".to_string(), "vllm".to_string()]);
        assert_eq!(unreported_to_note(&f).len(), 2, "a live node is noted");

        // The same record 10 minutes stale (dead, lingering in the KV): nothing noted.
        let dead = node_facts_from_kv("host3", &rec(serde_json::json!({}), 1000.0), &non_chat, 1600.0);
        assert!(!dead.unreported.is_empty());
        assert!(unreported_to_note(&dead).is_empty(), "a dead node is not news");
    }

    #[test]
    fn model_unreported_logs_once_per_node_backend_per_window() {
        let mut seen = HashMap::new();
        let t0 = Instant::now();
        let w = Duration::from_secs(3600);
        assert!(unreported_due(&mut seen, "host3/vllm", t0, w));
        assert!(!unreported_due(&mut seen, "host3/vllm", t0 + Duration::from_secs(60), w), "not per request");
        assert!(unreported_due(&mut seen, "host3/llamacpp", t0 + Duration::from_secs(60), w), "per backend");
        assert!(unreported_due(&mut seen, "host8/vllm", t0 + Duration::from_secs(60), w), "per node");
        assert!(unreported_due(&mut seen, "host3/vllm", t0 + w, w), "window elapsed");
    }

    #[test]
    fn a_loaded_embedder_is_never_the_chat_candidate_the_placed_chat_model_is() {
        let rows: Vec<PlacementRow> = vec![
            ("ctl".into(), "ollama".into(), Some("qwen2.5:0.5b".into()), "chat".into()),
            ("ctl".into(), "ollama".into(), Some("harrier:latest".into()), "embed".into()),
        ];
        let t = build_table(&[embed_node("harrier:latest")], &rows, &Declarations::default());
        pool_has_only_chat(&t, "qwen2.5:0.5b");
        // And it does not flip when the chat model is the loaded one.
        let t = build_table(&[embed_node("qwen2.5:0.5b")], &rows, &Declarations::default());
        pool_has_only_chat(&t, "qwen2.5:0.5b");
    }

    #[test]
    fn an_old_agent_without_roles_still_excludes_the_embedder_by_placement_or_name() {
        // No model_presence at all (reported_non_chat_models empty): the
        // embed placement row names it.
        let placed_embed: Vec<PlacementRow> = vec![
            ("ctl".into(), "ollama".into(), Some("qwen2.5:0.5b".into()), "chat".into()),
            ("ctl".into(), "ollama".into(), Some("my-embedder".into()), "embed".into()),
        ];
        let t = build_table(&[embed_node("my-embedder")], &placed_embed, &Declarations::default());
        pool_has_only_chat(&t, "qwen2.5:0.5b");
        // No embed row either (the adopted noo-ollama-embed): the name does.
        let chat_only: Vec<PlacementRow> = vec![("ctl".into(), "ollama".into(), Some("qwen2.5:0.5b".into()), "chat".into())];
        let t = build_table(&[embed_node("harrier:latest")], &chat_only, &Declarations::default());
        pool_has_only_chat(&t, "qwen2.5:0.5b");
        // No chat placement at all: the embedder alone is no candidate.
        let t = build_table(&[embed_node("harrier:latest")], &[], &Declarations::default());
        assert!(t.class(CHAT_DEFAULT).is_none(), "{:?}", t.classes);
    }

    #[test]
    fn an_agent_reported_embed_role_excludes_a_model_no_placement_or_name_gives_away() {
        let data = serde_json::json!({"id": "ctl", "ip_address": "10.0.0.2", "running_backends": {"ollama": "zzz-model"},
            "model_presence": {"ollama": {"model": "qwen2.5:0.5b", "role": "chat", "present": true},
                               "ollama#embed": {"model": "zzz-model", "role": "embed", "present": true}}});
        let n = node_facts_from_kv("ctl", &data, &[], 0.0);
        assert_eq!(n.reported_non_chat_models, vec![("ollama".to_string(), "zzz-model".to_string())]);
        let rows: Vec<PlacementRow> = vec![("ctl".into(), "ollama".into(), Some("qwen2.5:0.5b".into()), "chat".into())];
        let t = build_table(&[n], &rows, &Declarations::default());
        pool_has_only_chat(&t, "qwen2.5:0.5b");
    }

    #[test]
    fn a_model_placed_as_chat_is_chat_whatever_its_name_and_chat_models_are_untouched() {
        assert!(is_embedding_model_name("harrier:latest") && is_embedding_model_name("nomic-embed-text") && is_embedding_model_name("BAAI/bge-m3"));
        for m in ["qwen2.5:0.5b", "gemma4:12b", "llama3.2:1b"] {
            assert!(!is_embedding_model_name(m), "{m}");
        }
        // i1182a: `tei` was the engine's name, not an embedding model's; a model
        // called that is a chat model like any other.
        assert!(!is_embedding_model_name("tei"));
        let rows: Vec<PlacementRow> = vec![("ctl".into(), "ollama".into(), Some("harrier-chat".into()), "chat".into())];
        let t = build_table(&[embed_node("harrier-chat")], &rows, &Declarations::default());
        pool_has_only_chat(&t, "harrier-chat");
    }

    #[test]
    fn non_chat_and_model_missing_backends_are_not_candidates() {
        let mut n = node("embedder", "10.0.0.9", &[("ollama", "harrier")], &[], false, 2, 0.0);
        n.non_chat = vec!["ollama".into()];
        let mut m = node("host9", "10.0.0.8", &[("ollama", "gemma3:1b")], &[], false, 4, 0.0);
        m.model_missing = vec!["ollama".into()];
        let t = build_table(&[n, m], &[], &Declarations::default());
        assert!(t.classes.is_empty(), "{:?}", t.classes);
    }

    /// 0.6.18 rc.2 rehearsal: a single-ollama box whose embed model (harrier)
    /// is absent still serves chat; only the embed role is out.
    #[test]
    fn an_absent_embed_model_does_not_drop_the_backend_from_chat() {
        let data = serde_json::json!({
            "id": "solo", "ip_address": "127.0.0.1", "status": "online",
            "running_backends": {"ollama": "qwen2.5:0.5b"},
            "model_presence": {
                "ollama": {"model": "qwen2.5:0.5b", "role": "chat", "present": true},
                "ollama#embed": {"model": "harrier", "role": "embed", "present": false, "import_only": true}},
            "last_heartbeat": 1000.0,
        });
        let f = node_facts_from_kv("solo", &data, &[], 1010.0);
        assert!(f.model_missing.is_empty(), "{:?}", f.model_missing);
        let t = build_table(&[f], &[], &Declarations::default());
        assert!(!t.classes.is_empty(), "chat must still have a class: {:?}", t.classes);
        assert!(crate::model_presence::role_model_missing(&data, "embed"), "embed is still out");
        // The chat model absent: the backend is out of the chat pool, once.
        let gone = serde_json::json!({
            "id": "solo", "running_backends": {"ollama": "qwen2.5:0.5b"},
            "model_presence": {
                "ollama": {"model": "qwen2.5:0.5b", "role": "chat", "present": false},
                "ollama#embed": {"model": "harrier", "role": "embed", "present": false}},
        });
        assert_eq!(node_facts_from_kv("solo", &gone, &[], 1010.0).model_missing, vec!["ollama"]);
    }

    // ── declared classes, aliases, degraded ───────────────────────────

    fn declared() -> Declarations {
        Declarations {
            classes: vec![DeclaredClass {
                name: CHAT_DEFAULT.into(),
                pool: false,
                candidates: vec![
                    DeclaredCandidate { node_id: "host3".into(), backend: "vllm".into(), model: None, degraded: false },
                    DeclaredCandidate { node_id: "host6".into(), backend: "ollama".into(), model: Some("gemma4:12b".into()), degraded: false },
                    DeclaredCandidate { node_id: "host8".into(), backend: "ollama".into(), model: None, degraded: true },
                ],
            }],
            aliases: vec![("gemma4:12b-any".into(), CHAT_DEFAULT.into())],
        }
    }

    #[test]
    fn alias_resolves_to_class_to_ordered_candidates() {
        let t = build_table(&fleet(), &placements(), &declared());
        let c = resolve_hint(&t, Some("gemma4:12b-any")).expect("alias resolves");
        assert_eq!(c.name, CHAT_DEFAULT);
        assert!(c.declared);
        let got = names(&ordered(c, &[]));
        assert_eq!(got, vec![
            format!("host3/vllm={HF}"),
            "host6/ollama=gemma4:12b".to_string(),
            "host8/ollama=gemma4:e2b-it-qat".to_string(),
        ]);
        // NULL model took the placement's; the declared one stayed.
        assert_eq!(c.candidates[0].model, HF);
        assert_eq!(c.candidates[1].status, CandidateStatus::Available, "12b is pulled, not running");
        assert_eq!(c.candidates[0].status, CandidateStatus::Placed);
        // The hint forms: absent and the built-ins land on the same class.
        assert_eq!(resolve_hint(&t, None).unwrap().name, CHAT_DEFAULT);
        assert_eq!(resolve_hint(&t, Some("chat-default")).unwrap().name, CHAT_DEFAULT);
        // A concrete model name is its own derived class (exact filter).
        assert_eq!(resolve_hint(&t, Some("gemma4:e2b-it-qat")).unwrap().candidates[0].node_id, "host8");
        assert_eq!(resolve_hint(&t, Some("GEMMA4:E2B-IT-QAT:latest")).unwrap().candidates[0].node_id, "host8", "ollama tag rules");
        assert!(resolve_hint(&t, Some("llama3.2:1b")).is_none(), "unknown concrete name is not served");
    }

    #[test]
    fn degraded_candidates_come_only_after_every_non_degraded_one_even_when_healthier() {
        let mut nodes = fleet();
        // Both non-degraded nodes are unhealthy; the degraded one is fine.
        nodes[0].heartbeat_age_secs = Some(500.0);
        nodes[1].inbound_ok = false;
        let t = build_table(&nodes, &placements(), &declared());
        let c = t.class(CHAT_DEFAULT).unwrap();
        let order: Vec<&str> = ordered(c, &[]).iter().map(|c| c.node_id.as_str()).collect();
        assert_eq!(order, ["host3", "host6", "host8"]);
        assert!(!c.candidates[0].healthy && !c.candidates[1].healthy && c.candidates[2].healthy);
        assert_eq!(c.healthy_count(), 1);
        // Healthy outranks declared position among the non-degraded.
        let mut nodes = fleet();
        nodes[0].heartbeat_age_secs = Some(500.0);
        let t = build_table(&nodes, &placements(), &declared());
        let order: Vec<&str> = ordered(t.class(CHAT_DEFAULT).unwrap(), &[]).iter().map(|c| c.node_id.as_str()).collect();
        assert_eq!(order, ["host6", "host3", "host8"]);
    }

    #[test]
    fn same_model_failover_across_nodes_excludes_the_failed_address() {
        let nodes = vec![
            node("a", "10.0.0.1", &[("ollama", "gemma4:12b")], &[], true, 2, 0.1),
            node("b", "10.0.0.2", &[("ollama", "gemma4:12b")], &[], true, 2, 0.2),
        ];
        let t = build_table(&nodes, &[], &Declarations::default());
        let c = resolve_hint(&t, Some("gemma4:12b")).unwrap();
        let first = ordered(c, &[]);
        assert_eq!(first.len(), 2);
        assert_eq!(first[0].url, "https://10.0.0.1:8081");
        let after = ordered(c, &[("https://10.0.0.1:8081".to_string(), "ollama".to_string())]);
        assert_eq!(after.len(), 1, "the failed node is out");
        assert_eq!(after[0].node_id, "b");
        assert_eq!(after[0].model, "gemma4:12b", "same model, other node — never another model");
    }

    /// vLLM and ollama on one node share the node-agent address; a vLLM
    /// failure must not take the node's ollama out of the class.
    #[test]
    fn exclusion_is_per_backend_not_per_node_address() {
        let nodes = vec![node("host3", "10.0.0.1", &[("vllm", "m"), ("ollama", "m")], &[], true, 1, 0.1)];
        let t = build_table(&nodes, &[], &Declarations::default());
        let c = t.class("m").unwrap();
        assert_eq!(ordered(c, &[]).len(), 2);
        let after = ordered(c, &[("https://10.0.0.1:8081".to_string(), "vllm".to_string())]);
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].backend, "ollama");
    }

    /// An exact pin names the model even when an alias of the same spelling
    /// exists (PUT refuses such an alias; this is the belt to that brace).
    #[test]
    fn a_class_or_served_model_outranks_an_alias_of_the_same_name() {
        let decl = Declarations { classes: vec![], aliases: vec![("gemma4:26b".into(), CHAT_DEFAULT.into())] };
        let t = build_table(&fleet(), &placements(), &decl);
        let c = resolve_hint(&t, Some("gemma4:26b")).unwrap();
        assert_eq!(c.name, "gemma4:26b");
        assert_eq!(c.candidates[0].model, "gemma4:26b");
    }

    /// A declaration named after the HF id in another case replaces the
    /// derived class: one class, declared, and the exact pin routes to the
    /// declared candidates (the regression of #807 review fix 8).
    #[test]
    fn a_declared_class_replaces_the_derived_one_whatever_the_case() {
        let decl = Declarations {
            classes: vec![DeclaredClass {
                name: HF.to_ascii_lowercase(),
                pool: false,
                candidates: vec![
                    DeclaredCandidate { node_id: "host3".into(), backend: "vllm".into(), model: None, degraded: false },
                    DeclaredCandidate { node_id: "host6".into(), backend: "ollama".into(), model: Some("gemma4:12b".into()), degraded: true },
                ],
            }],
            aliases: vec![],
        };
        let t = build_table(&fleet(), &placements(), &decl);
        let matching: Vec<&Class> = t.classes.iter().filter(|c| same_model(&c.name, HF)).collect();
        assert_eq!(matching.len(), 1, "one class, not a derived and a declared one: {:?}", t.classes.iter().map(|c| &c.name).collect::<Vec<_>>());
        assert!(matching[0].declared);
        assert_eq!(matching[0].name, HF, "advertised under the spelling the node serves");
        let c = resolve_hint(&t, Some(HF)).unwrap();
        assert!(c.declared, "the exact pin reaches the declaration");
        assert_eq!(ordered(c, &[]).len(), 2);
        assert_eq!(ordered(c, &[])[1].node_id, "host6");
        let ids = t.ids();
        assert_eq!(ids.iter().filter(|i| same_model(i, HF)).count(), 1, "{ids:?}");
    }

    // ── one spelling per model ────────────────────────────────────────

    const MIXED: &str = "org/model-12B-it";

    fn dc(node: &str, model: Option<&str>) -> DeclaredCandidate {
        DeclaredCandidate { node_id: node.into(), backend: "vllm".into(), model: model.map(str::to_string), degraded: false }
    }

    fn decl_of(name: &str, pool: bool, cands: Vec<DeclaredCandidate>) -> Declarations {
        Declarations { classes: vec![DeclaredClass { name: name.into(), pool, candidates: cands }], aliases: vec![] }
    }

    fn ids(t: &ClassTable) -> Vec<String> {
        catalogue(t).iter().map(|v| v["id"].as_str().unwrap().to_string()).collect()
    }

    /// The standing key is the leading part of both ranking keys, whatever the
    /// candidate's state: affinity and lane steering cannot judge "stands no
    /// worse" by anything else than dev's own order does.
    #[test]
    fn the_standing_key_is_the_leading_part_of_the_pool_and_dynamic_keys() {
        let slots = |total, in_flight| Some(Slots { in_flight, total, queued: 1 });
        for degraded in [false, true] {
            for healthy in [true, false] {
                for lane_rank in [0u8, 1, 2] {
                    for shared in [false, true] {
                        for (sl, busy, stalled, thermal) in [(None, 0, false, None), (slots(2, 2), 0, false, None), (None, 3, true, None), (None, 1, false, Some("serious"))] {
                            let mut c = Candidate::synthetic("n".into(), "vllm".into(), "m".into(), "https://n.example".into());
                            c.degraded = degraded;
                            c.healthy = healthy;
                            c.lane_rank = lane_rank;
                            c.gpu_shared = shared;
                            c.slots = sl;
                            c.thermal = thermal.map(str::to_string);
                            let s = standing_key(&c, busy, stalled);
                            let p = pool_key(&c, busy, stalled);
                            assert_eq!((p.0, p.1, p.2, p.3, p.4), s);
                            let r = rank_key(&c, busy, stalled);
                            assert_eq!((r.0, r.1, r.2, r.3, r.4), s);
                        }
                    }
                }
            }
        }
    }

    /// A serving lane that has just stalled stands behind a free on-demand
    /// one (availability comes before lane state), and a GPU shared with a
    /// foreign workload stands behind an unshared one.
    #[test]
    fn availability_outranks_lane_state_and_a_shared_gpu_stands_behind() {
        let mk = || Candidate::synthetic("n".into(), "vllm".into(), "m".into(), "https://n.example".into());
        let (serving, mut on_demand) = (mk(), mk());
        on_demand.lane_rank = 1;
        assert!(standing_key(&serving, 0, true) > standing_key(&on_demand, 0, false), "a stalled serving lane stands behind a free on-demand one");
        assert!(standing_key(&serving, 0, false) < standing_key(&on_demand, 0, false), "equally available: serving first");
        let mut shared = mk();
        shared.gpu_shared = true;
        assert!(standing_key(&shared, 0, false) > standing_key(&mk(), 0, false));
    }

    /// The class's pool flag reaches the selection that affinity reads.
    #[test]
    fn the_selection_carries_the_classes_pool_flag() {
        let nodes = vec![
            node("a", "10.0.0.1", &[("vllm", MIXED)], &[], true, 1, 0.1),
            node("b", "10.0.0.2", &[("vllm", MIXED)], &[], true, 1, 0.1),
        ];
        for pool in [true, false] {
            let decl = decl_of("duo", pool, vec![dc("a", Some(MIXED)), dc("b", Some(MIXED))]);
            let t = build_table(&nodes, &[], &decl);
            let sel = select_with(&t, Some("duo"), None, false, &|_| false, &|_| 0, &|_| false).unwrap();
            assert_eq!(sel.pool, pool);
            assert_eq!(sel.pool, t.class("duo").unwrap().pool);
        }
    }

    /// A pool stored lowercase whose nodes serve a mixed-case id is
    /// advertised under the served spelling: one entry, no derived twin, and
    /// every ASCII case of the id reaches it.
    #[test]
    fn a_lowercase_declared_pool_is_advertised_under_the_served_spelling() {
        let nodes = vec![
            node("a", "10.0.0.1", &[("vllm", MIXED)], &[], true, 1, 0.1),
            node("b", "10.0.0.2", &[("vllm", MIXED)], &[], true, 1, 0.1),
        ];
        let decl = decl_of(&MIXED.to_ascii_lowercase(), true, vec![dc("a", Some(&MIXED.to_ascii_lowercase())), dc("b", Some(&MIXED.to_ascii_lowercase()))]);
        let t = build_table(&nodes, &[], &decl);
        let listed = ids(&t);
        assert_eq!(listed.iter().filter(|i| same_model(i, MIXED)).count(), 1, "{listed:?}");
        assert!(listed.iter().any(|i| i == MIXED), "{listed:?}");
        let entry = catalogue(&t).into_iter().find(|v| v["id"] == MIXED).unwrap();
        assert_eq!(entry["noo"]["class"], MIXED);
        assert_eq!(entry["noo"]["declared"], true);
        assert_eq!(t.classes.iter().filter(|c| same_model(&c.name, MIXED)).count(), 1, "no derived twin");
        for hint in [MIXED.to_string(), MIXED.to_ascii_lowercase(), MIXED.to_ascii_uppercase()] {
            let c = resolve_hint(&t, Some(&hint)).unwrap_or_else(|| panic!("{hint} resolves"));
            assert_eq!(c.name, MIXED);
            assert!(c.declared && c.pool, "{hint} reaches the declared pool");
            assert_eq!(class_label(c), MIXED);
        }
    }

    /// Candidates that report the id in different cases: the first one in
    /// declared order that is reporting wins.
    #[test]
    fn candidates_disagreeing_in_case_pick_the_first_reporting_in_declared_order() {
        let upper = "Org/Model-12B-it";
        let lower = "org/model-12b-it";
        let nodes = vec![
            node("a", "10.0.0.1", &[("vllm", upper)], &[], true, 1, 0.1),
            node("b", "10.0.0.2", &[("vllm", lower)], &[], true, 1, 0.1),
        ];
        let ab = build_table(&nodes, &[], &decl_of(lower, false, vec![dc("a", Some(lower)), dc("b", Some(lower))]));
        assert_eq!(ab.class(lower).unwrap().name, upper);
        let ba = build_table(&nodes, &[], &decl_of(lower, false, vec![dc("b", Some(lower)), dc("a", Some(lower))]));
        assert_eq!(ba.class(upper).unwrap().name, lower);
        // The first candidate is not reporting: the next one that is decides.
        let only_a = vec![node("a", "10.0.0.1", &[("vllm", upper)], &[], true, 1, 0.1)];
        let t = build_table(&only_a, &[], &decl_of(lower, false, vec![dc("zz", Some(lower)), dc("a", Some(lower))]));
        assert_eq!(t.class(lower).unwrap().name, upper);
        // The same input twice gives the same answer.
        assert_eq!(ids(&ab), ids(&build_table(&nodes, &[], &decl_of(lower, false, vec![dc("a", Some(lower)), dc("b", Some(lower))]))));
    }

    /// Nothing reports: the declared `=<model>` text, else the stored name;
    /// the class still lists.
    #[test]
    fn a_class_with_no_live_candidate_falls_back_to_the_declared_text_then_the_stored_name() {
        let lower = MIXED.to_ascii_lowercase();
        let t = build_table(&[], &[], &decl_of(&lower, false, vec![dc("a", Some(MIXED))]));
        assert_eq!(t.class(&lower).unwrap().name, MIXED);
        assert!(ids(&t).iter().any(|i| i == MIXED), "{:?}", ids(&t));
        let t = build_table(&[], &[], &decl_of(&lower, false, vec![dc("a", None)]));
        assert_eq!(t.class(MIXED).unwrap().name, lower);
        assert!(ids(&t).contains(&lower), "{:?}", ids(&t));
    }

    /// A name that is no model id keeps its stored spelling; an alias works
    /// in any case and names the class under its advertised spelling.
    #[test]
    fn a_non_model_name_is_untouched_and_an_alias_works_in_any_case() {
        let nodes = vec![node("a", "10.0.0.1", &[("vllm", MIXED)], &[], true, 1, 0.1)];
        let mut decl = decl_of("Fast", false, vec![dc("a", Some(MIXED))]);
        decl.classes.push(DeclaredClass { name: MIXED.to_ascii_lowercase(), pool: false, candidates: vec![dc("a", Some(MIXED))] });
        decl.aliases = vec![("quick".into(), MIXED.to_ascii_lowercase())];
        let t = build_table(&nodes, &[], &decl);
        assert!(t.classes.iter().any(|c| c.name == "Fast"), "stored name kept");
        assert_eq!(resolve_hint(&t, Some("fast")).unwrap().name, "Fast");
        assert_eq!(resolve_hint(&t, Some("QUICK")).unwrap().name, MIXED);
        let quick = catalogue(&t).into_iter().find(|v| v["id"] == "quick").unwrap();
        assert_eq!(quick["noo"]["class"], MIXED);
        assert_eq!(advertised_name("chat-default", &[Some(MIXED.into())], &[MIXED.into()]), "chat-default");
        assert_eq!(advertised_name("x:latest", &[Some("X".into())], &[]), "X", "the :latest rule applies");
    }

    // ── pools ────────────────────────────────────────────────────────

    /// chat-default as a pool of host3's vLLM 12B and host6's ollama 12B,
    /// with host8's e2b as a degraded last resort — the shape the operator
    /// asked for on 2026-10-16 (node-a + node-mac sharing chat).
    fn pool_decl(pool: bool) -> Declarations {
        Declarations {
            classes: vec![DeclaredClass {
                name: CHAT_DEFAULT.into(),
                pool,
                candidates: vec![
                    DeclaredCandidate { node_id: "host3".into(), backend: "vllm".into(), model: None, degraded: false },
                    DeclaredCandidate { node_id: "host6".into(), backend: "ollama".into(), model: Some("gemma4:12b".into()), degraded: false },
                    DeclaredCandidate { node_id: "host8".into(), backend: "ollama".into(), model: None, degraded: true },
                ],
            }],
            aliases: vec![],
        }
    }

    fn order_with(t: &ClassTable, busy: &[(&str, usize)]) -> Vec<String> {
        let c = t.class(CHAT_DEFAULT).unwrap();
        ordered_by(c, &[], &|cand| busy.iter().find(|(n, _)| *n == cand.node_id).map(|(_, b)| *b).unwrap_or(0))
            .iter()
            .map(|c| c.node_id.clone())
            .collect()
    }

    #[test]
    fn a_pool_sends_the_next_request_to_the_least_busy_peer() {
        let t = build_table(&fleet(), &placements(), &pool_decl(true));
        assert!(t.class(CHAT_DEFAULT).unwrap().pool);
        // Idle: heartbeat load breaks the tie (host6 0.1 < host3 0.3).
        assert_eq!(order_with(&t, &[]), ["host6", "host3", "host8"]);
        // host6 busy with two requests, host3 with one: host3 goes first.
        assert_eq!(order_with(&t, &[("host6", 2), ("host3", 1)]), ["host3", "host6", "host8"]);
        // The degraded candidate stays last however idle it is.
        assert_eq!(order_with(&t, &[("host6", 5), ("host3", 5)]), ["host6", "host3", "host8"]);
    }

    #[test]
    fn a_pool_still_puts_an_unhealthy_peer_after_a_healthy_one() {
        let mut nodes = fleet();
        nodes[1].heartbeat_age_secs = Some(600.0); // host6 silent
        let t = build_table(&nodes, &placements(), &pool_decl(true));
        assert_eq!(order_with(&t, &[("host3", 9)]), ["host3", "host6", "host8"]);
    }

    #[test]
    fn a_class_that_is_not_a_pool_keeps_its_declared_order_under_load() {
        let t = build_table(&fleet(), &placements(), &pool_decl(false));
        assert!(!t.class(CHAT_DEFAULT).unwrap().pool);
        assert_eq!(order_with(&t, &[("host3", 9)]), ["host3", "host6", "host8"]);
    }

    #[test]
    fn a_derived_class_is_never_a_pool() {
        let t = build_table(&fleet(), &placements(), &Declarations::default());
        assert!(t.classes.iter().all(|c| !c.pool));
    }

    #[test]
    fn an_in_flight_ticket_counts_until_dropped() {
        let (url, be) = ("https://192.0.2.77:8081", "pool-test-backend");
        assert_eq!(in_flight(url, be), 0);
        let a = InFlight::open(url, be);
        let b = InFlight::open(url, be);
        assert_eq!(in_flight(url, be), 2);
        drop(a);
        assert_eq!(in_flight(url, be), 1);
        drop(b);
        assert_eq!(in_flight(url, be), 0);
    }

    /// The answer's body holds the call: while it is read, and until the
    /// client is gone.
    #[tokio::test]
    async fn a_streamed_answer_is_an_open_call_until_its_body_is_dropped() {
        let (url, be) = ("https://192.0.2.79:8081", "open-stream-backend");
        let here = |u: &str, b: &str| u == url && b == be;
        let chunks = futures::stream::iter(["one", "two"].map(Ok::<_, std::io::Error>));
        let body = axum::body::Body::from_stream(OpenCall::open(url, be).hold(chunks));
        assert_eq!(open_calls(here), 1, "before it is read");
        let mut read = body.into_data_stream();
        let first = futures::StreamExt::next(&mut read).await.expect("a chunk").expect("readable");
        assert_eq!(&first[..], b"one", "the answer passes through");
        assert_eq!(open_calls(here), 1, "half read");
        drop(read);
        assert_eq!(open_calls(here), 0);
    }

    #[test]
    fn both_kinds_of_open_call_are_counted_and_only_one_ranks_a_pool() {
        let (url, be) = ("https://192.0.2.78:8081", "open-call-backend");
        let here = |u: &str, b: &str| u == url && b == be;
        let routed = InFlight::open(url, be);
        let turn = OpenCall::open(url, be);
        let again = OpenCall::open(url, be);
        assert_eq!(open_calls(here), 3);
        assert_eq!(in_flight(url, be), 1);
        drop(turn);
        drop(routed);
        assert_eq!(open_calls(here), 1);
        drop(again);
        assert_eq!(open_calls(here), 0);
    }

    #[test]
    fn a_declared_model_is_carried_separately_from_the_resolved_one() {
        let t = build_table(&fleet(), &placements(), &declared());
        let c = t.class(CHAT_DEFAULT).unwrap();
        assert_eq!(c.candidates[0].declared_model, None, "the placement's");
        assert_eq!(c.candidates[0].model, HF);
        assert_eq!(c.candidates[1].declared_model.as_deref(), Some("gemma4:12b"));
        assert!(valid_model("google/gemma-4-12B-it-qat-w4a16-ct").is_ok() && valid_model("gemma4:12b").is_ok());
        assert!(valid_model("").is_err() && valid_model("has space").is_err());
    }

    #[test]
    fn an_unplaced_declared_candidate_is_skipped_at_routing_and_visible_in_the_table() {
        let decl = Declarations {
            classes: vec![DeclaredClass {
                name: "fast".into(),
                pool: false,
                candidates: vec![
                    DeclaredCandidate { node_id: "host8".into(), backend: "ollama".into(), model: Some("qwen2.5:0.5b".into()), degraded: false },
                    DeclaredCandidate { node_id: "ghost".into(), backend: "ollama".into(), model: Some("gemma4:12b".into()), degraded: false },
                    DeclaredCandidate { node_id: "host6".into(), backend: "ollama".into(), model: Some("gemma4:12b".into()), degraded: false },
                ],
            }],
            aliases: vec![],
        };
        let t = build_table(&fleet(), &placements(), &decl);
        let c = t.class("fast").unwrap();
        assert_eq!(c.candidates[0].status, CandidateStatus::Unplaced, "not pulled on host8");
        assert_eq!(c.candidates[1].status, CandidateStatus::Unplaced, "no such node");
        assert_eq!(c.candidates[1].health, "no heartbeat record");
        assert_eq!(c.candidates[2].status, CandidateStatus::Available);
        let routable = ordered(c, &[]);
        assert_eq!(routable.len(), 1, "{:?}", names(&routable));
        assert_eq!(routable[0].node_id, "host6");
        assert_eq!(c.routable_count(), 1);
    }

    #[test]
    fn the_catalogue_names_classes_and_aliases_and_no_topology() {
        let t = build_table(&fleet(), &placements(), &declared());
        let list = catalogue(&t);
        let ids: Vec<&str> = list.iter().filter_map(|v| v["id"].as_str()).collect();
        for want in [CHAT_DEFAULT, "default", "auto", "gemma4:12b-any", HF, "gemma4:26b"] {
            assert!(ids.contains(&want), "{want} missing from {ids:?}");
        }
        let text = serde_json::to_string(&list).unwrap();
        for forbidden in ["100.64", "host3", "host6", "host8", ":8081", "https://"] {
            assert!(!text.contains(forbidden), "catalogue leaks {forbidden}: {text}");
        }
        let d = list.iter().find(|v| v["id"] == CHAT_DEFAULT).unwrap();
        assert_eq!(d["owned_by"], "noomesh");
        assert_eq!(d["noo"]["candidates"], 3);
        assert_eq!(d["noo"]["healthy"], 3);
        let a = list.iter().find(|v| v["id"] == "default").unwrap();
        assert_eq!(a["noo"]["alias"], true);
        assert_eq!(a["noo"]["class"], CHAT_DEFAULT);
    }

    #[test]
    fn names_are_validated_and_builtins_are_reserved() {
        assert!(valid_name("chat-default").is_ok());
        assert!(valid_name("google/gemma-4-12B-it-qat-w4a16-ct").is_ok());
        assert!(valid_name("gemma4:12b").is_ok());
        assert!(valid_name("").is_err());
        assert!(valid_name("has space").is_err());
        assert!(valid_name("default").is_err());
        assert!(valid_name("AUTO").is_err());
    }

    fn kv_rec(id: &str, beat: f64) -> Value {
        serde_json::json!({"id": id, "last_heartbeat": beat, "running_backends": {"ollama": "gemma4:26b"}})
    }

    fn kv_good(ids: &[&str]) -> KvRead {
        KvRead::Listed(ids.iter().map(|i| (i.to_string(), KeyRead::Found(kv_rec(i, 1000.0)))).collect())
    }

    fn kv_keys(set: &[(String, Value)]) -> Vec<String> {
        let mut k: Vec<String> = set.iter().map(|(k, _)| k.clone()).collect();
        k.sort();
        k
    }

    #[test]
    fn a_whole_kv_error_serves_the_last_good_set() {
        let (_, last) = merge_kv_read(&Vec::new(), kv_good(&["a", "b"]));
        let (served, last) = merge_kv_read(&last, KvRead::Failed("bus reload".into()));
        assert_eq!(kv_keys(&served), vec!["a", "b"]);
        assert_eq!(kv_keys(&last), vec!["a", "b"], "an error leaves the cache as it was");
    }

    #[test]
    fn a_failed_get_serves_that_nodes_cached_record_and_the_rest_fresh() {
        let (_, last) = merge_kv_read(&Vec::new(), kv_good(&["a", "b"]));
        let read = KvRead::Listed(vec![
            ("a".into(), KeyRead::Failed("timeout".into())),
            ("b".into(), KeyRead::Found(kv_rec("b", 2000.0))),
        ]);
        let (served, _) = merge_kv_read(&last, read);
        assert_eq!(kv_keys(&served), vec!["a", "b"]);
        let beat = |k: &str| served.iter().find(|(n, _)| n == k).and_then(|(_, v)| v["last_heartbeat"].as_f64());
        assert_eq!(beat("a"), Some(1000.0), "a is the cached record");
        assert_eq!(beat("b"), Some(2000.0), "b is the new read");
    }

    #[test]
    fn a_failed_get_with_nothing_cached_adds_no_node() {
        let (_, last) = merge_kv_read(&Vec::new(), kv_good(&["a"]));
        let read = KvRead::Listed(vec![
            ("a".into(), KeyRead::Found(kv_rec("a", 1000.0))),
            ("new".into(), KeyRead::Failed("timeout".into())),
        ]);
        let (served, _) = merge_kv_read(&last, read);
        assert_eq!(kv_keys(&served), vec!["a"]);
    }

    #[test]
    fn an_absent_key_stays_absent_and_leaves_the_cache() {
        let (_, last) = merge_kv_read(&Vec::new(), kv_good(&["a", "b"]));
        let read = KvRead::Listed(vec![("a".into(), KeyRead::Found(kv_rec("a", 1000.0))), ("b".into(), KeyRead::Absent)]);
        let (served, last) = merge_kv_read(&last, read);
        assert_eq!(kv_keys(&served), vec!["a"]);
        let (served, _) = merge_kv_read(&last, KvRead::Failed("down".into()));
        assert_eq!(kv_keys(&served), vec!["a"], "b was seen absent: an error never brings it back");
    }

    #[test]
    fn a_later_error_never_serves_keys_a_good_read_dropped() {
        let (_, last) = merge_kv_read(&Vec::new(), kv_good(&["a", "b"]));
        let (served, last) = merge_kv_read(&last, kv_good(&["a"]));
        assert_eq!(kv_keys(&served), vec!["a"]);
        let (served, _) = merge_kv_read(&last, KvRead::Failed("down".into()));
        assert_eq!(kv_keys(&served), vec!["a"], "never b: the last good read did not list it");
    }

    #[test]
    fn a_successful_read_of_zero_keys_clears_the_cache() {
        let (_, last) = merge_kv_read(&Vec::new(), kv_good(&["a", "b"]));
        let (served, last) = merge_kv_read(&last, KvRead::Listed(Vec::new()));
        assert!(served.is_empty());
        let (served, _) = merge_kv_read(&last, KvRead::Failed("down".into()));
        assert!(served.is_empty(), "the last good read was empty");
    }

    #[test]
    fn an_error_with_no_last_good_serves_nothing() {
        let (served, last) = merge_kv_read(&Vec::new(), KvRead::Failed("down".into()));
        assert!(served.is_empty() && last.is_empty());
    }

    #[test]
    fn the_error_text_of_a_read_is_the_first_failure() {
        assert_eq!(kv_read_error(&KvRead::Failed("bucket".into())), Some("bucket"));
        assert_eq!(kv_read_error(&kv_good(&["a"])), None);
        let read = KvRead::Listed(vec![("a".into(), KeyRead::Absent), ("b".into(), KeyRead::Failed("get".into()))]);
        assert_eq!(kv_read_error(&read), Some("get"));
    }

    #[test]
    fn a_cached_record_ages_out_by_its_own_heartbeat() {
        let (_, last) = merge_kv_read(&Vec::new(), kv_good(&["a"]));
        let (served, _) = merge_kv_read(&last, KvRead::Failed("down".into()));
        let inbound: Vec<Option<String>> = vec![None; served.len()];
        let at = |now: f64| facts_from_records(&served, &inbound, &[], now).remove(0);
        let young = at(1010.0);
        assert_eq!(young.heartbeat_age_secs, Some(10.0));
        assert_eq!(health_of(&young), (true, String::new()));
        // The error has lasted past two heartbeat intervals: the record's own
        // stored timestamp is now too old, whatever the cache was told.
        let old = at(1000.0 + 2.0 * HEARTBEAT_INTERVAL_SECS + 100.0);
        assert_eq!(old.heartbeat_age_secs, Some(2.0 * HEARTBEAT_INTERVAL_SECS + 100.0));
        let (healthy, reason) = health_of(&old);
        assert!(!healthy);
        assert!(reason.starts_with("heartbeat ") && reason.ends_with("s old"), "{reason}");
    }

    #[test]
    fn kv_record_becomes_facts() {
        let data = serde_json::json!({
            "id": "host6", "ip_address": "100.64.0.11", "current_load": 0.2, "tier": 2, "vram_gb": 0,
            "capabilities": {"unified_memory": true},
            "running_backends": {"ollama": "gemma4:26b"},
            "available_models": ["gemma4:26b", {"name": "gemma4:12b"}],
            "model_presence": {"ollama": {"model": "gemma4:26b", "present": true}},
            "last_heartbeat": 1000.0,
            "inbound": "failed",
        });
        let f = node_facts_from_kv("host6", &data, &[("host6".into(), "llamacpp".into())], 1010.0);
        assert_eq!(f.node_id, "host6");
        assert_eq!(f.ip, "100.64.0.11");
        assert_eq!(f.running, vec![("ollama".to_string(), "gemma4:26b".to_string())]);
        assert_eq!(f.available_models, vec!["gemma4:26b", "gemma4:12b"]);
        assert!(f.model_missing.is_empty());
        assert_eq!(f.non_chat, vec!["llamacpp"]);
        assert!(f.gpu, "unified memory counts as GPU-backed");
        assert_eq!(f.heartbeat_age_secs, Some(10.0));
        assert!(!f.inbound_ok);
        assert_eq!(f.tier, Some(2));
        // Absent on an older agent: nominal, not quarantined, GPU free.
        assert_eq!(f.thermal, None);
        assert!(!f.quarantined && !f.offline && !f.gpu_shared && f.paused_backends.is_empty());
    }

    // ── the dynamic default (operator rule 2026-10-17) ────────────────

    /// The 2026-10-17 fleet: the controller ctrl serving `gemma4:e2b-it-qat`
    /// from a CPU ollama (idle-looking load), node-mac an M4 (unified memory)
    /// serving `gemma4:12b`, busier by heartbeat. Onboarding wrote
    /// `ollama` + `gemma4:e2b-it-qat` into ctrl's yaml.
    fn incident() -> Vec<NodeFacts> {
        vec![
            node("ctrl", "100.64.0.100", &[("ollama", "gemma4:e2b-it-qat")], &[], false, 1, 0.05),
            node("node-mac", "100.64.0.101", &[("ollama", "gemma4:12b")], &[], true, 3, 0.4),
        ]
    }

    fn first_node(sel: &Selection) -> &str {
        sel.candidates[0].node_id.as_str()
    }

    fn idle(_: &Candidate) -> usize {
        0
    }

    fn fresh(_: &Candidate) -> bool {
        false
    }

    /// Reverting the dynamic default to a one-model derivation sends this to
    /// ctrl (the only model group that matches the yaml, or the single
    /// best group) and fails here.
    #[test]
    fn incident_node_mac_12b_gpu_beats_ctrl_e2b_cpu() {
        let t = build_table(&incident(), &[], &Declarations::default());
        let sel = select_with(&t, None, None, false, &|_| false, &idle, &fresh).unwrap();
        assert_eq!(sel.class, CHAT_DEFAULT);
        assert_eq!(sel.label, "chat-default(dynamic)");
        let order: Vec<&str> = sel.candidates.iter().map(|c| c.node_id.as_str()).collect();
        assert_eq!(order, ["node-mac", "ctrl"], "both nodes are candidates, the GPU 12B first");
        assert_eq!(sel.candidates[0].rank, "rank=gpu,params=12,load=0.40");
        assert_eq!(sel.candidates[1].rank, "rank=cpu,params=2,load=0.05");
        // Even with a GPU on ctrl the bigger model wins (quality key).
        let mut nodes = incident();
        nodes[0].gpu = true;
        let t = build_table(&nodes, &[], &Declarations::default());
        assert_eq!(first_node(&select_with(&t, None, None, false, &|_| false, &idle, &fresh).unwrap()), "node-mac");
        // The built-in aliases land on the same dynamic class.
        let t = build_table(&incident(), &[], &Declarations::default());
        for alias in BUILTIN_ALIASES {
            assert_eq!(first_node(&select_with(&t, Some(alias), None, false, &|_| false, &idle, &fresh).unwrap()), "node-mac");
        }
    }

    /// i145: a caller sends a purpose, the DB says what it means. Undeclared,
    /// a purpose is the whole mesh and NOT a fallback; declared, it is that
    /// preference first and the mesh behind it.
    #[test]
    fn a_purpose_alias_is_the_mesh_until_declared_and_then_a_preference() {
        let t = build_table(&incident(), &[], &Declarations::default());
        for p in PURPOSE_ALIASES {
            let sel = select_with(&t, Some(p), None, false, &|_| false, &idle, &fresh).unwrap();
            assert_eq!(sel.class, CHAT_DEFAULT, "{p}");
            assert_eq!(sel.label, "chat-default(dynamic)", "{p}");
            assert!(sel.candidates.iter().all(|c| !c.rank.starts_with("fallback,")), "{p}: no preference was unmet: {:?}", sel.candidates);
        }
        assert!(t.ids().iter().any(|i| i == "knowledge") && t.ids().iter().any(|i| i == "graph"), "{:?}", t.ids());
        // Declared: `knowledge` prefers ctrl's model, node-mac stays behind it.
        let decl = Declarations { classes: vec![], aliases: vec![("knowledge".into(), "gemma4:e2b-it-qat".into())] };
        let t = build_table(&incident(), &[], &decl);
        let sel = select_with(&t, Some("knowledge"), None, false, &|_| false, &idle, &fresh).unwrap();
        let order: Vec<&str> = sel.candidates.iter().map(|c| c.node_id.as_str()).collect();
        assert_eq!(order, ["ctrl", "node-mac"], "{:?}", sel.candidates);
        assert!(sel.candidates[1].rank.starts_with("fallback,"), "{:?}", sel.candidates[1]);
        // `graph` is still undeclared: the mesh, best node first.
        assert_eq!(first_node(&select_with(&t, Some("graph"), None, false, &|_| false, &idle, &fresh).unwrap()), "node-mac");
        // The class of a decision call that names none is one of the purposes.
        assert!(PURPOSE_ALIASES.contains(&crate::decision::DEFAULT_CLASS));
        // Purposes are declarable (the built-ins are not).
        assert!(valid_name("knowledge").is_ok());
    }

    /// i145 phase D: `noo cluster prefer` may point a purpose at a served
    /// model or a class, but no alias may hide a class or model by its name.
    #[test]
    fn an_alias_may_not_shadow_a_class_or_served_model() {
        let t = build_table(&incident(), &[], &Declarations::default());
        assert_eq!(alias_refusal(&t, "knowledge", "gemma4:12b"), None);
        assert_eq!(alias_refusal(&t, "knowledge", "not-served-yet"), None, "a preference the mesh answers for until served");
        assert!(alias_refusal(&t, "gemma4:12b", CHAT_DEFAULT).is_some(), "a served model's name stays the model");
        assert!(alias_refusal(&t, CHAT_DEFAULT, "gemma4:12b").is_some());
        assert!(alias_refusal(&t, "x", "x").is_some());
    }

    #[test]
    fn thermal_critical_is_excluded_unless_it_is_the_only_one_left() {
        let mut nodes = incident();
        nodes[1].thermal = Some("critical".into());
        let t = build_table(&nodes, &[], &Declarations::default());
        let sel = select_with(&t, None, None, false, &|_| false, &idle, &fresh).unwrap();
        let order: Vec<&str> = sel.candidates.iter().map(|c| c.node_id.as_str()).collect();
        assert_eq!(order, ["ctrl"], "the critical node is out while another is left");
        assert!(sel.skipped.iter().any(|s| s.starts_with("node-mac/ollama: thermal critical")), "{:?}", sel.skipped);
        assert!(!sel.last_resort);
        // ctrl already failed this request: node-mac is all that is left.
        let sel = select_with(&t, None, None, false, &|c| c.node_id == "ctrl", &idle, &fresh).unwrap();
        assert_eq!(first_node(&sel), "node-mac");
        assert!(sel.last_resort);
        // `serious` is a demotion, not an exclusion.
        let mut nodes = incident();
        nodes[1].thermal = Some("serious".into());
        let t = build_table(&nodes, &[], &Declarations::default());
        let order: Vec<String> = select_with(&t, None, None, false, &|_| false, &idle, &fresh).unwrap().candidates.iter().map(|c| c.node_id.clone()).collect();
        assert_eq!(order, ["ctrl", "node-mac"]);
    }

    #[test]
    fn a_stalled_node_is_demoted_for_five_minutes_then_back() {
        let t = build_table(&incident(), &[], &Declarations::default());
        let node_mac_stalled = |c: &Candidate| c.node_id == "node-mac";
        let sel = select_with(&t, None, None, false, &|_| false, &idle, &node_mac_stalled).unwrap();
        let order: Vec<&str> = sel.candidates.iter().map(|c| c.node_id.as_str()).collect();
        assert_eq!(order, ["ctrl", "node-mac"], "demoted, not dropped");
        assert!(sel.candidates[1].rank.contains("stalled"));
        assert!(sel.skipped.iter().any(|s| s.starts_with("node-mac/ollama: stalled")), "{:?}", sel.skipped);
        // The memory itself: 5 minutes from the stall, then gone.
        let at = Instant::now();
        assert_eq!(STALL_DEMOTION, Duration::from_secs(300));
        assert!(!stall_expired(at, at + Duration::from_secs(299)));
        assert!(stall_expired(at, at + Duration::from_secs(300)));
        // Through the process-wide registry, on an address no other test uses.
        let mut nodes = incident();
        nodes[1].ip = "192.0.2.201".into();
        let t = build_table(&nodes, &[], &Declarations::default());
        let d = t.class(CHAT_DEFAULT).unwrap();
        assert_eq!(ordered(d, &[])[0].node_id, "node-mac");
        note_stall("https://192.0.2.201:8081", "ollama");
        assert!(recently_stalled("https://192.0.2.201:8081", "ollama"));
        assert!(!recently_stalled("https://192.0.2.201:8081", "vllm"), "per backend");
        assert_eq!(ordered(d, &[])[0].node_id, "ctrl");
    }

    #[test]
    fn a_quarantined_node_is_excluded_unless_it_is_the_only_one_left() {
        let rec = |status: &str| {
            serde_json::json!({
                "id": "node-mac", "ip_address": "100.64.0.101", "status": status, "current_load": 0.1,
                "capabilities": {"unified_memory": true},
                "running_backends": {"ollama": "gemma4:12b"}, "last_heartbeat": 1000.0,
            })
        };
        let q = node_facts_from_kv("node-mac", &rec("quarantined"), &[], 1001.0);
        assert!(q.quarantined);
        let mut nodes = incident();
        nodes[1] = q;
        let t = build_table(&nodes, &[], &Declarations::default());
        let sel = select_with(&t, None, None, false, &|_| false, &idle, &fresh).unwrap();
        assert_eq!(sel.candidates.iter().map(|c| c.node_id.as_str()).collect::<Vec<_>>(), ["ctrl"]);
        assert!(sel.skipped.iter().any(|s| s == "node-mac/ollama: quarantined"), "{:?}", sel.skipped);
        let only = build_table(&nodes[1..], &[], &Declarations::default());
        let sel = select_with(&only, None, None, false, &|_| false, &idle, &fresh).unwrap();
        assert_eq!(first_node(&sel), "node-mac");
        assert!(sel.last_resort);
        assert!(!node_facts_from_kv("node-mac", &rec("online"), &[], 1001.0).quarantined);
    }

    #[test]
    fn a_concrete_model_name_narrows_to_its_group() {
        let t = build_table(&incident(), &[], &Declarations::default());
        let sel = select_with(&t, Some("gemma4:e2b-it-qat"), None, false, &|_| false, &idle, &fresh).unwrap();
        assert_eq!(sel.class, "gemma4:e2b-it-qat");
        // The named model first, then the rest of the mesh behind it.
        assert_eq!(sel.candidates.iter().map(|c| c.node_id.as_str()).collect::<Vec<_>>(), ["ctrl", "node-mac"]);
        assert!(!sel.candidates[0].rank.starts_with("fallback"));
        assert!(sel.candidates[1].rank.starts_with("fallback,"), "{}", sel.candidates[1].rank);
        assert_eq!(sel.candidates[1].class_label, "gemma4:e2b-it-qat+mesh");
        // A model class is not ranked by the dynamic key.
        assert!(!t.class("gemma4:12b").unwrap().dynamic);
    }

    /// 2026-10-19: trellion named node-a's vLLM model while node-a's GPU ran
    /// a voice test; every knowledge answer was a `model_not_found` although
    /// node-mac and ctrl served chat. A model name is a preference.
    #[test]
    fn a_model_nothing_serves_is_answered_by_the_mesh_not_refused() {
        let t = build_table(&incident(), &[], &Declarations::default());
        let sel = select_with(&t, Some("google/gemma-4-12B-it-qat-w4a16-ct"), None, false, &|_| false, &idle, &fresh).unwrap();
        assert_eq!(sel.class, CHAT_DEFAULT);
        assert_eq!(sel.candidates.iter().map(|c| c.node_id.as_str()).collect::<Vec<_>>(), ["node-mac", "ctrl"]);
        assert!(sel.skipped.iter().any(|s| s.contains("not served by any live node")), "{:?}", sel.skipped);
        // Every one of them is a fallback for the caller (raw chat's `noo.fallback`).
        assert!(sel.candidates.iter().all(|c| c.rank.starts_with("fallback,")), "{:?}", sel.candidates.iter().map(|c| &c.rank).collect::<Vec<_>>());
        // With nothing serving chat at all there is still nothing to answer with.
        let empty = build_table(&[], &[], &Declarations::default());
        assert!(matches!(select_with(&empty, Some("x"), None, false, &|_| false, &idle, &fresh), Err(Refusal::UnknownModel(_))));
    }

    /// A declared class whose every candidate is offline (node-a down,
    /// ctrl-ma gone) still answers from whatever is live.
    #[test]
    fn a_declared_class_with_nothing_live_falls_through_to_the_mesh() {
        let decl = Declarations {
            classes: vec![DeclaredClass {
                name: "fast".into(),
                pool: false,
                candidates: vec![DeclaredCandidate { node_id: "node-a".into(), backend: "vllm".into(), model: Some("google/gemma-4-12B-it-qat-w4a16-ct".into()), degraded: false }],
            }],
            aliases: vec![],
        };
        let t = build_table(&incident(), &[], &decl);
        let sel = select_with(&t, Some("fast"), None, false, &|_| false, &idle, &fresh).unwrap();
        assert_eq!(sel.candidates.iter().map(|c| c.node_id.as_str()).collect::<Vec<_>>(), ["node-mac", "ctrl"]);
        assert!(sel.candidates.iter().all(|c| c.rank.starts_with("fallback,")));
        assert!(sel.skipped.iter().any(|s| s.contains("class 'fast' has nothing routable")), "{:?}", sel.skipped);
        // Excluded (already failed this request) stays excluded in the fallback too.
        let sel = select_with(&t, Some("fast"), None, false, &|c| c.node_id == "node-mac", &idle, &fresh).unwrap();
        assert_eq!(first_node(&sel), "ctrl");
        assert!(matches!(select_with(&t, Some("fast"), None, false, &|_| true, &idle, &fresh), Err(Refusal::NoCandidates(_))));
    }

    #[test]
    fn a_declared_chat_default_is_respected() {
        let decl = Declarations {
            classes: vec![DeclaredClass {
                name: CHAT_DEFAULT.into(),
                pool: false,
                candidates: vec![DeclaredCandidate { node_id: "ctrl".into(), backend: "ollama".into(), model: None, degraded: false }],
            }],
            aliases: vec![],
        };
        let t = build_table(&incident(), &[], &decl);
        let d = t.class(CHAT_DEFAULT).unwrap();
        assert!(d.declared && !d.dynamic);
        let sel = select_with(&t, None, None, false, &|_| false, &idle, &fresh).unwrap();
        assert_eq!(sel.label, "chat-default(declared)");
        // The operator's choice first, not the ranking's; the mesh behind it.
        assert_eq!(sel.candidates.iter().map(|c| c.node_id.as_str()).collect::<Vec<_>>(), ["ctrl", "node-mac"]);
        assert!(sel.candidates[1].rank.starts_with("fallback,"));
        // The dynamic pool is still there for a node pin.
        assert_eq!(first_node(&select_with(&t, None, Some("node-mac"), true, &|_| false, &idle, &fresh).unwrap()), "node-mac");
    }

    #[test]
    fn a_node_pin_filters_and_refuses_clearly() {
        let mut nodes = incident();
        let mut embedder = node("host2", "100.64.0.102", &[("ollama", "harrier")], &[], false, 2, 0.0);
        embedder.non_chat = vec!["ollama".into()];
        nodes.push(embedder);
        let t = build_table(&nodes, &[], &Declarations::default());
        let sel = select_with(&t, None, Some("ctrl"), true, &|_| false, &idle, &fresh).unwrap();
        // A strict node pin: no mesh fallback behind it.
        assert_eq!(sel.candidates.iter().map(|c| c.node_id.as_str()).collect::<Vec<_>>(), ["ctrl"]);
        assert_eq!(first_node(&select_with(&t, Some("default"), Some("CTRL"), true, &|_| false, &idle, &fresh).unwrap()), "ctrl");
        assert!(matches!(select_with(&t, None, Some("ghost"), true, &|_| false, &idle, &fresh), Err(Refusal::UnknownNode(_))));
        assert!(matches!(select_with(&t, None, Some("host2"), true, &|_| false, &idle, &fresh), Err(Refusal::NodeServesNoChat(_))));
        match select_with(&t, Some("gemma4:12b"), Some("ctrl"), true, &|_| false, &idle, &fresh) {
            Err(Refusal::NodeCannotServe(m)) => assert!(m.contains("ollama=gemma4:e2b-it-qat"), "{m}"),
            other => panic!("{other:?}"),
        }
        // A pinned node that is thermal critical is still served: the caller named it.
        let mut nodes = incident();
        nodes[0].thermal = Some("critical".into());
        let t = build_table(&nodes, &[], &Declarations::default());
        assert_eq!(first_node(&select_with(&t, None, Some("ctrl"), true, &|_| false, &idle, &fresh).unwrap()), "ctrl");
    }

    /// Operator 2026-10-19 (option 1): a node pin is a preference — that node
    /// first, then the pool, flagged — and strict is the opt-in.
    #[test]
    fn a_node_pin_is_a_preference_unless_strict() {
        let mut nodes = incident();
        let mut embedder = node("host2", "100.64.0.102", &[("ollama", "harrier")], &[], false, 2, 0.0);
        embedder.non_chat = vec!["ollama".into()];
        nodes.push(embedder);
        let t = build_table(&nodes, &[], &Declarations::default());
        let order = |sel: &Selection| sel.candidates.iter().map(|c| c.node_id.clone()).collect::<Vec<_>>();

        // The preferred node is up: it answers first, not as a fallback.
        let sel = select_with(&t, None, Some("ctrl"), false, &|_| false, &idle, &fresh).unwrap();
        assert_eq!(order(&sel), ["ctrl", "node-mac"]);
        assert!(!sel.candidates[0].rank.starts_with("fallback"));
        assert!(sel.candidates[1].rank.starts_with("fallback,"));

        // The preferred node already failed this request (busy, down): the pool.
        let sel = select_with(&t, None, Some("ctrl"), false, &|c| c.node_id == "ctrl", &idle, &fresh).unwrap();
        assert_eq!(order(&sel), ["node-mac"]);
        assert!(sel.candidates[0].rank.starts_with("fallback,"), "flagged");

        // A node serving no chat (an embedder): the pool answers, the embedder never does.
        let sel = select_with(&t, None, Some("host2"), false, &|_| false, &idle, &fresh).unwrap();
        assert_eq!(order(&sel), ["node-mac", "ctrl"]);
        assert!(sel.candidates.iter().all(|c| c.rank.starts_with("fallback,")));
        assert!(sel.skipped.iter().any(|s| s.contains("the mesh answers instead")), "{:?}", sel.skipped);

        // Node + model, the node does not serve it: the model's nodes, then the pool.
        let sel = select_with(&t, Some("gemma4:12b"), Some("ctrl"), false, &|_| false, &idle, &fresh).unwrap();
        assert_eq!(order(&sel), ["node-mac", "ctrl"]);
        assert!(sel.candidates.iter().all(|c| c.rank.starts_with("fallback,")));

        // A name that is no node of this mesh: refused either way, a typo is not "any node".
        for strict in [false, true] {
            assert!(matches!(select_with(&t, None, Some("mcmnii"), strict, &|_| false, &idle, &fresh), Err(Refusal::UnknownNode(_))));
        }

        // Strict keeps today's refusals and never leaves the node.
        assert!(matches!(select_with(&t, None, Some("host2"), true, &|_| false, &idle, &fresh), Err(Refusal::NodeServesNoChat(_))));
        assert!(matches!(select_with(&t, Some("gemma4:12b"), Some("ctrl"), true, &|_| false, &idle, &fresh), Err(Refusal::NodeCannotServe(_))));
        let stalled_pop = |c: &Candidate| c.node_id == "ctrl";
        let sel = select_with(&t, None, Some("ctrl"), true, &|_| false, &idle, &stalled_pop).unwrap();
        assert_eq!(order(&sel), ["ctrl"], "a stalled strict node is still the only one");
        assert!(matches!(select_with(&t, None, Some("ctrl"), true, &|c| c.node_id == "ctrl", &idle, &fresh), Err(Refusal::NoCandidates(_))));
        // strict with no node means nothing.
        assert_eq!(order(&select_with(&t, None, None, true, &|_| false, &idle, &fresh).unwrap()), ["node-mac", "ctrl"]);
    }

    /// A GPU hold in progress keeps the node out of routing before the
    /// heartbeat says so: the whole node while it drains, the paused lanes
    /// once held, nothing once released.
    #[test]
    fn a_gpu_hold_marks_lanes_out_of_routing_before_the_heartbeat() {
        let id = "hold-mark-test";
        let n = node(id, "100.64.0.103", &[("vllm", "m"), ("llamacpp", "m")], &[], true, 1, 0.1);
        let lanes = |t: &ClassTable| -> Vec<String> {
            t.classes.iter().find(|c| c.name == CHAT_DEFAULT).map(|c| c.candidates.iter().map(|c| c.backend.clone()).collect()).unwrap_or_default()
        };
        let mut all = lanes(&build_table(std::slice::from_ref(&n), &[], &Declarations::default()));
        all.sort();
        assert_eq!(all, ["llamacpp", "vllm"], "both lanes before the hold");
        set_node_draining(id, true);
        assert!(lanes(&build_table(std::slice::from_ref(&n), &[], &Declarations::default())).is_empty(), "draining: no lane of the node");
        set_node_draining(id, false);
        set_lanes_paused(id, &["vllm".to_string()]);
        assert_eq!(lanes(&build_table(std::slice::from_ref(&n), &[], &Declarations::default())), ["llamacpp"], "held: only the paused lane is out");
        set_lanes_paused(id, &[]);
        assert_eq!(lanes(&build_table(std::slice::from_ref(&n), &[], &Declarations::default())).len(), 2, "released: both back");
    }

    /// The pinned-model scan asks the same question as the class table: the
    /// gateway's mark or the heartbeat's `paused_backends` holds the lane.
    #[test]
    fn backend_held_reads_both_the_gateway_mark_and_the_heartbeat() {
        let id = "backend-held-test";
        let hb = serde_json::json!({"gpu_contention": {"state": "shared", "paused_backends": ["vllm"]}});
        let paused = paused_backends_of(&hb);
        assert_eq!(paused, vec!["vllm"]);
        assert!(paused_backends_of(&serde_json::json!({})).is_empty(), "an old agent sends none");
        assert!(backend_held(id, &paused, "vllm"), "the heartbeat says paused");
        assert!(!backend_held(id, &paused, "llamacpp"), "another lane is untouched");
        assert!(!backend_held(id, &[], "vllm"), "not held: unchanged");
        set_lanes_paused(id, &["vllm".to_string()]);
        assert!(backend_held(id, &[], "vllm"), "the gateway mark alone, heartbeat still listing vLLM");
        set_lanes_paused(id, &[]);
        set_node_draining(id, true);
        assert!(backend_held(id, &[], "llamacpp"), "draining holds every lane");
        set_node_draining(id, false);
        assert!(!backend_held(id, &[], "vllm"), "released");
    }

    #[test]
    fn gpu_contention_shared_demotes_and_a_paused_lane_is_no_candidate() {
        let rec = serde_json::json!({
            "id": "node-mac", "ip_address": "100.64.0.101", "current_load": 0.1, "last_heartbeat": 1000.0,
            "capabilities": {"unified_memory": true},
            "running_backends": {"ollama": "gemma4:12b", "llamacpp": "gemma4:26b-a4b-it-qat"},
            "gpu_contention": {"state": "shared", "foreign_mb": 4000, "paused_backends": ["llamacpp"]},
            "thermal_state": "Serious",
            "model_stats": [{"name": "mystery-model", "size_bytes": 7_200_000_000u64}],
        });
        let f = node_facts_from_kv("node-mac", &rec, &[], 1001.0);
        assert!(f.gpu_shared);
        assert_eq!(f.paused_backends, vec!["llamacpp"]);
        assert_eq!(f.thermal.as_deref(), Some("serious"));
        assert_eq!(f.model_sizes, vec![("mystery-model".to_string(), 7_200_000_000)]);
        // size_bytes is the quality fallback when the name says nothing.
        assert!(quality_of(&f, "mystery-model").is_some_and(|q| (q - 12.0).abs() < 1e-6), "{:?}", quality_of(&f, "mystery-model"));
        let mut m = incident()[1].clone();
        m.gpu_shared = true;
        m.paused_backends = vec!["llamacpp".into()];
        m.running.push(("llamacpp".into(), "gemma4:26b-a4b-it-qat".into()));
        let mut gpu_pop = incident()[0].clone();
        gpu_pop.gpu = true;
        let t = build_table(&[gpu_pop, m], &[], &Declarations::default());
        let sel = select_with(&t, None, None, false, &|_| false, &idle, &fresh).unwrap();
        let order: Vec<String> = sel.candidates.iter().map(|c| format!("{}/{}", c.node_id, c.backend)).collect();
        assert_eq!(order, ["ctrl/ollama", "node-mac/ollama"], "shared GPU sorts after a free one; the paused lane is gone");
    }

    /// 2026-11-01: a console turn sat "answering on node-mac" behind two
    /// external callers on node-mac's ollama (2/2 slots busy) while node-a's vLLM
    /// was free but demoted as "GPU shared". A full backend sorts after every
    /// one that can start now, shared GPU or not.
    #[test]
    fn a_backend_with_every_slot_busy_sorts_after_a_free_one_on_a_shared_gpu() {
        let node_mac = serde_json::json!({
            "id": "node-mac", "ip_address": "100.64.0.101", "current_load": 0.2, "last_heartbeat": 1000.0,
            "capabilities": {"unified_memory": true},
            "running_backends": {"ollama": "gemma4:12b"},
            "backend_containers": {"ollama": {"running": true, "serving": true, "in_flight": 2, "slots": 2, "queued": 1}},
        });
        let node_a = serde_json::json!({
            "id": "node-a", "ip_address": "100.64.0.102", "current_load": 0.1, "last_heartbeat": 1000.0, "vram_gb": 16.0,
            "running_backends": {"vllm": "google/gemma-4-12B-it-qat-w4a16-ct"},
            "gpu_contention": {"state": "shared", "foreign_mb": 11000},
            "backend_containers": {"vllm": {"running": true, "serving": true, "in_flight": 0, "slots": 4, "queued": 0}},
        });
        let m = node_facts_from_kv("node-mac", &node_mac, &[], 1001.0);
        let a = node_facts_from_kv("node-a", &node_a, &[], 1001.0);
        assert_eq!(m.slots, vec![("ollama".to_string(), Slots { in_flight: 2, total: 2, queued: 1 })]);
        assert!(a.gpu_shared);
        let order = |nodes: &[NodeFacts]| {
            let t = build_table(nodes, &[], &Declarations::default());
            let sel = select_with(&t, None, None, false, &|_| false, &idle, &fresh).unwrap();
            (sel.candidates.iter().map(|c| c.node_id.clone()).collect::<Vec<_>>(), sel)
        };
        let (got, sel) = order(&[m.clone(), a.clone()]);
        assert_eq!(got, ["node-a", "node-mac"], "the free shared-GPU vLLM goes first");
        assert!(sel.candidates[1].rank.contains("slots_full=2/2,queued=1"), "{}", sel.candidates[1].rank);
        assert!(sel.skipped.iter().any(|s| s == "node-mac/ollama: all 2 slots busy, 1 queued (demoted)"), "{:?}", sel.skipped);
        // The same nodes with a free slot on node-mac: the shared GPU demotes node-a
        // again. The slot count, not the fixture, moved it.
        let mut m_free = m.clone();
        m_free.slots = vec![("ollama".to_string(), Slots { in_flight: 1, total: 2, queued: 0 })];
        assert_eq!(order(&[m_free, a.clone()]).0, ["node-mac", "node-a"]);
        // An older agent (no slots reported) is never treated as full.
        let mut m_old = m;
        m_old.slots.clear();
        assert_eq!(order(&[m_old, a]).0, ["node-mac", "node-a"]);
    }

    /// Every candidate full: the shorter queue first. This gateway's own live
    /// count fills a node whose last heartbeat still showed a free slot.
    #[test]
    fn when_every_backend_is_full_the_shorter_queue_goes_first() {
        let n = |id: &str, ip: &str, s: Slots| NodeFacts {
            slots: vec![("ollama".to_string(), s)],
            ..node(id, ip, &[("ollama", "gemma4:12b")], &[], true, 2, 0.1)
        };
        let nodes = [
            n("a", "100.64.0.1", Slots { in_flight: 2, total: 2, queued: 3 }),
            n("b", "100.64.0.2", Slots { in_flight: 2, total: 2, queued: 0 }),
        ];
        let t = build_table(&nodes, &[], &Declarations::default());
        let sel = select_with(&t, None, None, false, &|_| false, &idle, &fresh).unwrap();
        let got: Vec<&str> = sel.candidates.iter().map(|c| c.node_id.as_str()).collect();
        assert_eq!(got, ["b", "a"]);
        let stale = n("c", "100.64.0.3", Slots { in_flight: 0, total: 1, queued: 0 });
        let c = t.class(CHAT_DEFAULT).unwrap().candidates.first().cloned().map(|mut c| {
            c.slots = stale.slots.first().map(|(_, s)| *s);
            c
        });
        let c = c.unwrap();
        assert_eq!(full_rank(&c, 0), 0, "a free slot");
        assert_eq!(full_rank(&c, 1), 1, "this gateway's one request fills it");
    }

    /// The `routed` frame names the node a URL belongs to and that
    /// backend's slots; a URL no live node serves is unknown.
    #[test]
    fn route_of_finds_the_node_and_its_backends_slots_by_url() {
        let s = Slots { in_flight: 2, total: 2, queued: 1 };
        let mut m = node("node-mac", "100.64.0.101", &[("ollama", "gemma4:12b")], &[], true, 2, 0.1);
        m.slots = vec![("ollama".into(), s)];
        let a = node("node-a", "100.64.0.102", &[("vllm", HF)], &[], true, 1, 0.1);
        let nodes = [a.clone(), m.clone()];
        assert_eq!(route_of(&nodes, &url_for(&m, "ollama"), "ollama"), Some(("node-mac".to_string(), Some(s))));
        assert_eq!(route_of(&nodes, &url_for(&a, "vllm"), "vllm"), Some(("node-a".to_string(), None)), "no slots reported");
        assert_eq!(route_of(&nodes, "http://10.9.9.9:11434", "ollama"), None);
    }

    /// 185b case 2: node-mac's agent beats, but its ollama stopped answering.
    /// The GPU 12B would win on rank; reported not serving, it sorts after
    /// ctrl and says why. Its llamacpp on the same node is untouched.
    #[test]
    fn a_backend_the_agent_reports_not_serving_sorts_last_and_says_why() {
        let rec = serde_json::json!({
            "id": "node-mac", "ip_address": "100.64.0.101", "current_load": 0.4, "last_heartbeat": 1000.0,
            "running_backends": {"ollama": "gemma4:12b", "llamacpp": "gemma4:26b-a4b-it-qat"},
            "backend_containers": {
                "ollama": {"running": true, "serving": false, "serving_reason": "probe timed out after 60s"},
                "llamacpp": {"running": true, "serving": true},
            },
        });
        let f = node_facts_from_kv("node-mac", &rec, &[], 1001.0);
        assert_eq!(f.not_serving, vec![("ollama".to_string(), "probe timed out after 60s".to_string())]);
        let mut m = incident()[1].clone();
        m.not_serving = f.not_serving.clone();
        let t = build_table(&[incident()[0].clone(), m], &[], &Declarations::default());
        let sel = select_with(&t, None, None, false, &|_| false, &idle, &fresh).unwrap();
        let order: Vec<&str> = sel.candidates.iter().map(|c| c.node_id.as_str()).collect();
        assert_eq!(order, ["ctrl", "node-mac"], "the wedged GPU 12B no longer wins");
        assert!(!sel.candidates[1].healthy);
        assert_eq!(sel.candidates[1].health, "ollama not serving: probe timed out after 60s");
        // Without the report the same table puts node-mac first: the sort, not the fixture, moved it.
        let t = build_table(&incident(), &[], &Declarations::default());
        assert_eq!(first_node(&select_with(&t, None, None, false, &|_| false, &idle, &fresh).unwrap()), "node-mac");
        let other = backend_health(&f, "llamacpp");
        assert!(other.0, "{other:?}");
    }
}

/// Storage round trip against a real Postgres. Opt-in: `NOO_TEST_DSN` names a
/// scratch database (a pgvector container); without it the test says so and
/// passes, so CI without a database is not red for the wrong reason — but
/// a run WITH the variable asserts every step, including that migration
/// the chain head is what stamped the schema.
#[cfg(test)]
mod db_tests {
    use super::*;

    #[tokio::test]
    async fn declarations_round_trip_through_postgres() {
        let Some(dsn) = std::env::var("NOO_TEST_DSN").ok().filter(|v| !v.trim().is_empty()) else {
            eprintln!("NOO_TEST_DSN unset — model-class storage round trip not exercised");
            return;
        };
        // Migrations land in schema `mesh` on a fresh install; the runtime
        // role finds them through its search_path, so this pool sets the same.
        use std::str::FromStr as _;
        let opts = sqlx::postgres::PgConnectOptions::from_str(&dsn).expect("dsn").options([("search_path", "mesh,public")]);
        let admin = sqlx::postgres::PgPoolOptions::new().max_connections(1).connect_with(opts.clone()).await.expect("connect scratch db");
        crate::mesh_migrate::apply_baseline(&admin).await.expect("baseline");
        crate::mesh_migrate::apply(&admin).await.expect("migrations");
        let rev = crate::mesh_migrate::current_revision(&admin).await.expect("revision").expect("stamped");
        assert_eq!(Some(rev.as_str()), crate::mesh_migrate::MIGRATIONS.last().map(|m| m.revision), "the head revision stamped the schema");
        // A fresh pool: the migrator resets search_path on the connection it used.
        let db = sqlx::postgres::PgPoolOptions::new().max_connections(2).connect_with(opts).await.expect("connect scratch db");

        // Empty on a fresh schema.
        let d = load_declarations(&db).await.expect("load");
        assert!(d.classes.is_empty() && d.aliases.is_empty(), "{d:?}");

        let class = DeclaredClass {
            name: CHAT_DEFAULT.into(),
            pool: false,
            candidates: vec![
                DeclaredCandidate { node_id: "host3".into(), backend: "vllm".into(), model: None, degraded: false },
                DeclaredCandidate { node_id: "host6".into(), backend: "ollama".into(), model: Some("gemma4:12b".into()), degraded: false },
                DeclaredCandidate { node_id: "host8".into(), backend: "ollama".into(), model: None, degraded: true },
            ],
        };
        save_class(&db, &class, &["gemma4:12b-any".to_string()]).await.expect("save");
        let d = load_declarations(&db).await.expect("load");
        assert_eq!(d.classes, vec![class.clone()], "order, NULL model and degraded survive the round trip");
        assert_eq!(d.aliases, vec![("gemma4:12b-any".to_string(), CHAT_DEFAULT.to_string())]);

        // Replacing drops the candidates and aliases that are no longer named.
        let shorter = DeclaredClass { name: CHAT_DEFAULT.into(), candidates: class.candidates[..1].to_vec(), pool: false };
        save_class(&db, &shorter, &[]).await.expect("replace");
        let d = load_declarations(&db).await.expect("load");
        assert_eq!(d.classes, vec![shorter]);
        assert!(d.aliases.is_empty());

        let n = delete_class(&db, CHAT_DEFAULT).await.expect("delete");
        assert_eq!(n, 1);
        assert_eq!(delete_class(&db, CHAT_DEFAULT).await.expect("delete again"), 0);
        let d = load_declarations(&db).await.expect("load");
        assert!(d.classes.is_empty());
    }
}

#[cfg(test)]
mod lane_tests {
    use super::*;
    use serde_json::json;

    /// A heartbeat record with `lanes` (i403), live at t=1000.
    fn rec(id: &str, ip: &str, lanes: Value, extra: Value) -> Value {
        let mut r = json!({
            "id": id, "ip_address": ip, "last_heartbeat": 1000.0, "vram_gb": 12.0,
            "running_backends": {"ollama": "gemma4:12b"},
            "lanes": lanes,
        });
        if let (Some(o), Some(e)) = (r.as_object_mut(), extra.as_object()) {
            for (k, v) in e {
                o.insert(k.clone(), v.clone());
            }
        }
        r
    }

    fn facts(r: &Value) -> NodeFacts {
        node_facts_from_kv(r["id"].as_str().unwrap(), r, &[], 1001.0)
    }

    fn lane(backend: &str, model: &str, role: &str, state: &str, reason: &str) -> Value {
        json!({"backend": backend, "model": model, "role": role, "state": state, "reason": reason})
    }

    const RERANKER_GGUF: &str = "bge-reranker-v2-m3-Q8_0.gguf";

    /// What an rc.5 gateway stored for `noo cluster place n1 reranker <file>`:
    /// both rows role chat.
    fn chat_roled_reranker_rows() -> Vec<PlacementRow> {
        vec![
            ("n1".into(), "llamacpp".into(), Some("/models/chat.gguf".into()), "chat".into()),
            ("n1".into(), "reranker".into(), Some(format!("/models/{RERANKER_GGUF}")), "chat".into()),
        ]
    }

    fn assert_reranker_not_chat_default(t: &ClassTable, file: &str, case: &str) {
        let cands = &t.all_chat.as_ref().unwrap_or_else(|| panic!("{case}: a chat-default")).candidates;
        assert!(cands.iter().any(|c| c.backend == "llamacpp" && c.model == "chat.gguf"), "{case}: the chat model is a candidate: {cands:?}");
        assert!(!cands.iter().any(|c| c.backend == "reranker"), "{case}: the reranker never is: {cands:?}");
        assert!(t.class(file).is_none(), "{case}: no class is named after the reranker's file");
    }

    /// A running reranker whose placement (and, from an agent that copies
    /// it, lane) says role chat is never a chat-default candidate. Not a live
    /// misroute: `build_table` admits only the kinds `engine::serves_chat` names, and this module's
    /// chat path reads the role exactly as before; this guards that filter.
    #[test]
    fn a_running_reranker_stored_with_role_chat_is_not_in_chat_default() {
        let placements = chat_roled_reranker_rows();
        // Case 1, lanes as the agent sends them, the placement role copied.
        let lanes = json!([
            lane("llamacpp", "/models/chat.gguf", "chat", LaneState::Serving.as_str(), ""),
            lane("reranker", &format!("/models/{RERANKER_GGUF}"), "chat", LaneState::Serving.as_str(), ""),
        ]);
        let running = json!({"running_backends": {"llamacpp": "chat.gguf", "reranker": RERANKER_GGUF}});
        let with_lanes = facts(&rec("n1", "100.64.0.1", lanes, running.clone()));
        assert_reranker_not_chat_default(&build_table(&[with_lanes], &placements, &Declarations::default()), RERANKER_GGUF, "lanes");
        // Case 2, no lanes: running_backends only, with no placement join to
        // help (dev's `non_chat_pairs` never listed a chat-roled row).
        let mut bare = rec("n1", "100.64.0.1", json!([]), running);
        bare.as_object_mut().expect("a record").remove("lanes");
        let no_lanes = node_facts_from_kv("n1", &bare, &[], 1001.0);
        assert!(no_lanes.lanes.is_none() && no_lanes.running.iter().any(|(b, _)| b == "reranker"), "{:?}", no_lanes.running);
        assert_reranker_not_chat_default(&build_table(&[no_lanes], &placements, &Declarations::default()), RERANKER_GGUF, "no lanes");
        // Case 3: a cross-encoder file the name registry does not know, no
        // lanes, no placement rows: only `engine::serves_chat` keeps it out.
        let mut unknown = rec("n1", "100.64.0.1", json!([]), json!({"running_backends": {"llamacpp": "chat.gguf", "reranker": "cross-encoder-q8.gguf"}}));
        unknown.as_object_mut().expect("a record").remove("lanes");
        let unknown = node_facts_from_kv("n1", &unknown, &[], 1001.0);
        assert_reranker_not_chat_default(&build_table(&[unknown], &[], &Declarations::default()), "cross-encoder-q8.gguf", "unknown file name");
    }

    #[test]
    fn running_comes_from_the_routable_chat_lanes_only() {
        let f = facts(&rec(
            "n1",
            "100.64.0.1",
            json!([
                lane("ollama", "gemma4:12b", "chat", "on_demand", "not loaded"),
                lane("ollama", "harrier-embed", "embed", "serving", ""),
                lane("vllm", "google/gemma-4-12B-it-qat-w4a16-ct", "chat", "loading", "warming"),
                lane("llamacpp", "qwen.gguf", "", "missing", "not on disk"),
                lane("llamacpp", "", "chat", "serving", ""),
            ]),
            json!({}),
        ));
        assert_eq!(f.running, vec![("ollama".to_string(), "gemma4:12b".to_string())]);
        assert_eq!(f.lanes.as_ref().map(Vec::len), Some(4), "a lane with no model is dropped");
        assert!(f.non_chat.is_empty(), "ollama has a chat lane beside its embedder");
        assert!(f.unreported.is_empty());
    }

    #[test]
    fn a_backend_with_only_non_chat_lanes_is_non_chat() {
        let f = facts(&rec("n1", "100.64.0.1", json!([lane("ollama", "harrier-embed", "embed", "serving", "")]), json!({})));
        assert_eq!(f.non_chat, vec!["ollama".to_string()]);
        assert!(f.running.is_empty());
    }

    #[test]
    fn an_empty_lanes_array_routes_nothing_and_an_absent_one_falls_back() {
        let f = facts(&rec("n1", "100.64.0.1", json!([]), json!({})));
        assert!(f.running.is_empty(), "`lanes: []` is the agent saying it has none");
        let mut old = rec("n1", "100.64.0.1", json!([]), json!({}));
        old.as_object_mut().unwrap().remove("lanes");
        let f = facts(&old);
        assert_eq!(f.lanes, None);
        assert_eq!(f.running, vec![("ollama".to_string(), "gemma4:12b".to_string())], "an older agent reads as before");
    }

    #[test]
    fn a_loading_lane_is_in_no_class_and_says_why() {
        let n = facts(&rec("n1", "100.64.0.1", json!([lane("vllm", "HF-12B", "chat", "loading", "warming")]), json!({})));
        let t = build_table(&[n], &[], &Declarations::default());
        assert!(t.class("HF-12B").is_none());
        assert!(t.all_chat.is_none());
        assert_eq!(t.skipped_lanes, vec![("n1".into(), "vllm".into(), "HF-12B".into(), "lane loading: warming".into())]);
    }

    #[test]
    fn an_absolute_path_is_named_by_its_file_and_a_repo_id_is_kept_whole() {
        let n = facts(&rec(
            "n1",
            "100.64.0.1",
            json!([
                lane("llamacpp", "/models/sub/x.gguf", "chat", "serving", ""),
                lane("vllm", "google/gemma-4-12B-it-qat-w4a16-ct", "chat", "serving", ""),
                lane("ollama", "/", "chat", "serving", ""),
            ]),
            json!({}),
        ));
        let models: Vec<&str> = n.lanes.as_ref().unwrap().iter().map(|l| l.model.as_str()).collect();
        assert_eq!(models, ["x.gguf", "google/gemma-4-12B-it-qat-w4a16-ct"], "a bare `/` names nothing and is dropped");
        let t = build_table(&[n], &[], &Declarations::default());
        assert!(t.class("x.gguf").is_some(), "the class clients already name");
    }

    /// The node agent's own golden heartbeat (noomesh/noomesh#673, Phase 1),
    /// read as the gateway reads it. The copy under `testdata/` is inside the
    /// gateway's build context; `tests/test_lanes_fixture_parity.py` fails
    /// when it differs by a byte from the agent's
    /// `node-agent-go/internal/heartbeat/testdata/lanes_fixture.json`, so a
    /// contract change on either side fails one of the two.
    #[test]
    fn the_node_agents_golden_lanes_route_as_agreed() {
        let golden: Value = serde_json::from_str(include_str!("testdata/lanes_fixture.json")).expect("the fixture parses");
        let mut r = rec("n1", "100.64.0.1", golden["lanes"].clone(), json!({}));
        r["running_backends"] = golden["running_backends"].clone();
        let f = facts(&r);
        let states: Vec<&str> = f.lanes.as_ref().unwrap().iter().map(|l| l.state.as_str()).collect();
        for st in ["serving", "on_demand", "loading", "missing", "unplaced", "unknown", "down"] {
            assert!(states.contains(&st), "the fixture covers {st}: {states:?}");
        }
        assert!(states.iter().all(|s| !matches!(LaneState::parse(s), LaneState::Other(_))), "every state is one this gateway names: {states:?}");
        let mut running = f.running.clone();
        running.sort();
        assert_eq!(
            running,
            [("llamacpp", "m.gguf"), ("ollama", "gemma4:12b"), ("ollama", "mystery:7b"), ("ollama", "qwen3:4b")]
                .map(|(b, m)| (b.to_string(), m.to_string()))
        );
        assert!(!f.running.iter().any(|(b, _)| b == "vllm"), "the stale running_backends.vllm is ignored while lanes are sent");
        assert!(f.non_chat.contains(&"reranker".to_string()) && f.non_chat.contains(&"embedding".to_string()));
        let t = build_table(&[f], &[], &Declarations::default());
        assert!(t.class("org/old-model").is_none() && t.class("org/new-model").is_none());
        assert_eq!(t.skipped_lanes, vec![
            ("n1".to_string(), "vllm".to_string(), "org/new-model".to_string(), "lane loading: reconciling: runtime runs org/old-model".to_string()),
            ("n1".to_string(), "airllm".to_string(), "org/air-model".to_string(), "lane down: no health report".to_string()),
        ]);
        let order: Vec<&str> = t.all_chat.as_ref().unwrap().candidates.iter().map(|c| c.model.as_str()).collect();
        assert_eq!(&order[2..], ["qwen3:4b", "mystery:7b"], "on demand, then unconfirmed, after both serving lanes: {order:?}");
    }

    #[test]
    fn a_down_lane_is_not_routed_and_says_why() {
        let n = facts(&rec("n1", "100.64.0.1", json!([lane("llamacpp", "x.gguf", "chat", "down", "not running")]), json!({})));
        assert_eq!(n.lanes.as_ref().unwrap()[0].state, LaneState::Down);
        let t = build_table(&[n], &[], &Declarations::default());
        assert!(t.all_chat.is_none());
        assert_eq!(t.skipped_lanes[0].3, "lane down: not running");
    }

    #[test]
    fn a_state_this_gateway_does_not_know_is_not_routed() {
        let n = facts(&rec("n1", "100.64.0.1", json!([lane("ollama", "gemma4:12b", "chat", "frobbing", "")]), json!({})));
        let t = build_table(&[n], &[], &Declarations::default());
        assert!(t.all_chat.is_none());
        assert_eq!(t.skipped_lanes[0].3, "lane frobbing");
    }

    #[test]
    fn on_demand_ranks_after_serving_and_unknown_after_both() {
        // The GPU node would win on engine; its lane state puts it last.
        let gpu = facts(&rec("gpu", "100.64.0.1", json!([lane("ollama", "gemma4:12b", "chat", "unknown", "no presence yet")]), json!({})));
        let idle = facts(&rec("idle", "100.64.0.2", json!([lane("ollama", "gemma4:12b", "chat", "on_demand", "not loaded")]), json!({"vram_gb": 0.0})));
        let hot = facts(&rec("hot", "100.64.0.3", json!([lane("ollama", "gemma4:12b", "chat", "serving", "")]), json!({"vram_gb": 0.0})));
        let t = build_table(&[gpu, idle, hot], &[], &Declarations::default());
        let order = |c: &Class| c.candidates.iter().map(|c| c.node_id.clone()).collect::<Vec<_>>();
        assert_eq!(order(t.class("gemma4:12b").unwrap()), ["hot", "idle", "gpu"]);
        assert_eq!(order(t.all_chat.as_ref().unwrap()), ["hot", "idle", "gpu"]);
        let r = rank(t.all_chat.as_ref().unwrap(), &|_| false, &|_| 0, &|_| false);
        assert_eq!(r.order.iter().map(|c| c.node_id.as_str()).collect::<Vec<_>>(), ["hot", "idle", "gpu"]);
        let idle_c = &t.all_chat.as_ref().unwrap().candidates[1];
        assert_eq!(idle_c.lane_state.as_deref(), Some("on_demand"));
        assert!(rank_reason(idle_c, 0, false).contains(",lane=on_demand"));
    }

    #[test]
    fn an_unplaced_lane_serves_its_own_model_but_not_the_default() {
        let n = facts(&rec("n1", "100.64.0.1", json!([lane("llamacpp", "native-7b.gguf", "", "unplaced", "")]), json!({})));
        let t = build_table(&[n], &[], &Declarations::default());
        assert_eq!(t.class("native-7b.gguf").map(|c| c.candidates.len()), Some(1));
        assert!(t.all_chat.is_none(), "an undeclared engine is not the default (P2)");
    }

    #[test]
    fn the_gateway_serving_overlay_still_wins_over_a_serving_lane() {
        let n = facts(&rec(
            "n1",
            "100.64.0.1",
            json!([lane("ollama", "gemma4:12b", "chat", "serving", "")]),
            json!({"backend_containers": {"ollama": {"serving": false, "serving_reason": "probe timed out"}}}),
        ));
        let t = build_table(&[n], &[], &Declarations::default());
        let c = &t.class("gemma4:12b").unwrap().candidates[0];
        assert!(!c.healthy);
        assert!(c.health.contains("probe timed out"), "{}", c.health);
    }

    #[test]
    fn a_declared_candidate_whose_lane_is_missing_is_unplaced_with_the_reason() {
        let n = facts(&rec(
            "n1",
            "100.64.0.1",
            json!([lane("ollama", "gemma4:12b", "chat", "missing", "not on disk")]),
            json!({"available_models": ["gemma4:12b"]}),
        ));
        let decl = Declarations {
            classes: vec![DeclaredClass {
                name: "fast".into(),
                candidates: vec![DeclaredCandidate { node_id: "n1".into(), backend: "ollama".into(), model: Some("gemma4:12b".into()), degraded: false }],
                pool: false,
            }],
            aliases: vec![],
        };
        let t = build_table(&[n], &[], &decl);
        let c = &t.class("fast").unwrap().candidates[0];
        assert_eq!(c.status, CandidateStatus::Unplaced, "available_models does not override the agent's `missing`");
        assert_eq!(c.health, "lane missing: not on disk");
    }

    #[test]
    fn two_chat_lanes_on_one_ollama_make_two_classes() {
        let n = facts(&rec(
            "n1",
            "100.64.0.1",
            json!([lane("ollama", "gemma4:12b", "chat", "serving", ""), lane("ollama", "gemma4:e2b", "chat", "on_demand", "")]),
            json!({}),
        ));
        let t = build_table(&[n], &[], &Declarations::default());
        assert!(t.class("gemma4:12b").is_some() && t.class("gemma4:e2b").is_some());
        assert_eq!(t.all_chat.as_ref().unwrap().candidates[0].model, "gemma4:12b");
    }

    // ── the decision role ──

    fn row(node: &str, backend: &str, model: &str, role: &str) -> PlacementRow {
        (node.into(), backend.into(), Some(model.into()), role.into())
    }

    fn pool(nodes: &[NodeFacts], placements: &[PlacementRow]) -> DecisionPool {
        decision_pool(nodes, placements, &|_| 0, &|_| false)
    }

    /// An older agent's record: `running_backends` and no lanes. The non-chat
    /// pairs come from the placements, as [`kv_node_facts`] passes them.
    fn laneless(id: &str, running: Value, extra: Value, placements: &[PlacementRow]) -> NodeFacts {
        let mut r = rec(id, "100.64.0.1", json!([]), extra);
        r["running_backends"] = running;
        r.as_object_mut().expect("a record").remove("lanes");
        node_facts_from_kv(id, &r, &non_chat_pairs(placements), 1001.0)
    }

    fn chat_models(t: &ClassTable) -> Vec<&str> {
        t.classes.iter().flat_map(|c| &c.candidates).chain(t.all_chat.iter().flat_map(|c| &c.candidates)).map(|c| c.model.as_str()).collect()
    }

    /// A model placed for decisions is in no chat class and not in the
    /// default, alone on its node or beside a chat model, from an agent that
    /// sends lanes and from one that does not.
    #[test]
    fn a_decision_model_is_never_a_chat_candidate() {
        let alone = [row("n1", "ollama", "small-decider:4b", "decision")];
        let both = [row("n1", "ollama", "small-decider:4b", "decision"), row("n1", "ollama", "local-chat:12b", "chat")];
        let table =|n: NodeFacts, p: &[PlacementRow]| build_table(&[n], p, &Declarations::default());
        let decider = || lane("ollama", "small-decider:4b", "decision", "serving", "");
        let running = || json!({"ollama": "small-decider:4b"});

        let t = table(facts(&rec("n1", "100.64.0.1", json!([decider()]), json!({}))), &alone);
        assert!(t.all_chat.is_none() && t.classes.is_empty(), "lanes, alone: {t:?}");
        let t = table(laneless("n1", running(), json!({}), &alone), &alone);
        assert!(t.all_chat.is_none() && t.classes.is_empty(), "no lanes, alone: {t:?}");
        let lanes = json!([decider(), lane("ollama", "local-chat:12b", "chat", "serving", "")]);
        for (case, n) in [("lanes", facts(&rec("n1", "100.64.0.1", lanes, json!({})))), ("no lanes", laneless("n1", running(), json!({}), &both))] {
            let t = table(n, &both);
            let models = chat_models(&t);
            assert!(!models.is_empty() && models.iter().all(|m| *m == "local-chat:12b"), "{case}, beside a chat model: {models:?}");
        }
        // Placed for both roles, it is a chat model as well.
        let twice = [row("n1", "ollama", "small-decider:4b", "decision"), row("n1", "ollama", "small-decider:4b", "chat")];
        assert!(chat_models(&table(laneless("n1", running(), json!({}), &twice), &twice)).contains(&"small-decider:4b"));

        // A declared class that names the backend only takes its chat model,
        // and has nothing to route to while the decision model is alone there.
        // One that names the model has it.
        let declared = |n: NodeFacts, p: &[PlacementRow], model: Option<&str>| {
            let c = DeclaredCandidate { node_id: "n1".into(), backend: "ollama".into(), model: model.map(str::to_string), degraded: false };
            let d = DeclaredClass { name: "fast".into(), candidates: vec![c], pool: false };
            let t = build_table(&[n], p, &Declarations { classes: vec![d], aliases: Vec::new() });
            t.classes.into_iter().find(|c| c.name == "fast").expect("the declared class")
        };
        // The node has the model on disk, so naming it would make it routable.
        let on_disk = || json!({"available_models": ["small-decider:4b", "local-chat:12b"]});
        let with_lanes = |chat: bool| {
            let mut lanes = vec![decider()];
            if chat {
                lanes.push(lane("ollama", "local-chat:12b", "chat", "serving", ""));
            }
            facts(&rec("n1", "100.64.0.1", json!(lanes), on_disk()))
        };
        for (case, n) in [("lanes", with_lanes(false)), ("no lanes", laneless("n1", running(), on_disk(), &alone))] {
            let c = declared(n.clone(), &alone, None);
            assert_eq!((c.routable_count(), c.candidates[0].model.as_str()), (0, ""), "{case}, alone: {c:?}");
            let c = declared(n, &alone, Some("small-decider:4b"));
            assert_eq!((c.routable_count(), c.candidates[0].model.as_str()), (1, "small-decider:4b"), "{case}, named: {c:?}");
        }
        for (case, n) in [("lanes", with_lanes(true)), ("no lanes", laneless("n1", running(), on_disk(), &both))] {
            let c = declared(n, &both, None);
            assert_eq!((c.routable_count(), c.candidates[0].model.as_str()), (1, "local-chat:12b"), "{case}, beside a chat model: {c:?}");
        }
    }

    /// A decider is in no chat class whatever role its row and its lane say,
    /// from an agent that sends lanes and from one that does not. Placed for
    /// decisions and serving, it is in the decision pool.
    #[test]
    fn a_decider_is_never_a_chat_candidate() {
        for role in ["decision", "chat"] {
            let rows = [row("n1", "decider", "rh-decider-model", role), row("n1", "ollama", "local-chat:12b", "chat")];
            let chat = || lane("ollama", "local-chat:12b", "chat", "serving", "");
            let lanes = json!([lane("decider", "rh-decider-model", role, "serving", ""), chat()]);
            let running = json!({"decider": "rh-decider-model", "ollama": "local-chat:12b"});
            for (case, n) in [
                ("lanes", facts(&rec("n1", "100.64.0.1", lanes, json!({"running_backends": running.clone()})))),
                ("no lanes", laneless("n1", running.clone(), json!({}), &rows)),
            ] {
                let t = build_table(&[n], &rows, &Declarations::default());
                let models = chat_models(&t);
                assert!(!models.is_empty() && models.iter().all(|m| *m == "local-chat:12b"), "role {role}, {case}: {models:?}");
            }
            // No placement row either: only the engine keeps it out.
            let t = build_table(&[laneless("n1", running, json!({}), &[])], &[], &Declarations::default());
            assert!(!chat_models(&t).contains(&"rh-decider-model"), "role {role}, no row");
        }
        let place = [row("n1", "decider", "rh-decider-model", "decision")];
        let on = |state: &str| pool(&[facts(&rec("n1", "100.64.0.1", json!([lane("decider", "rh-decider-model", "decision", state, "")]), json!({})))], &place);
        let p = on("serving");
        let c = &p.serving[0];
        assert_eq!((c.backend.as_str(), c.model.as_str(), c.class_label.as_str()), ("decider", "rh-decider-model", DECISION_PLACED));
        assert!(on("loading").serving.is_empty(), "a loading one is not asked");
    }

    /// A chat pinned to a node is sent to the node's chat model, not to the
    /// decision model its one ollama reports.
    #[test]
    fn a_pinned_chat_takes_the_placed_chat_model() {
        let both = [row("n1", "ollama", "small-decider:4b", "decision"), row("n1", "ollama", "local-chat:12b", "chat")];
        let on = |node: &str, reported: &str| chat_model_beside(&both, node, "ollama", reported.to_string());
        assert_eq!(on("n1", "small-decider:4b"), "local-chat:12b");
        assert_eq!(on("n1", "local-chat:12b"), "local-chat:12b");
        assert_eq!(on("n2", "small-decider:4b"), "small-decider:4b", "another node's placement says nothing here");
    }

    #[test]
    fn the_decision_pool_is_the_placements_that_serve() {
        let place = [row("n1", "ollama", "small-decider:4b", "decision")];
        let on = |state: &str, extra: Value| {
            let lanes = json!([lane("ollama", "local-chat:12b", "chat", "serving", ""), lane("ollama", "small-decider:4b", "decision", state, "why")]);
            pool(&[facts(&rec("n1", "100.64.0.1", lanes, extra))], &place)
        };
        for state in ["serving", "on_demand"] {
            let p = on(state, json!({}));
            assert!(p.waiting.is_empty(), "{state}: {:?}", p.waiting);
            let c = &p.serving[0];
            assert_eq!((c.node_id.as_str(), c.backend.as_str(), c.model.as_str(), c.class_label.as_str()), ("n1", "ollama", "small-decider:4b", DECISION_PLACED));
            assert!(c.rank.starts_with("rank="), "{}", c.rank);
        }
        let held = json!({"gpu_contention": {"paused_backends": ["ollama"]}});
        let old = json!({"last_heartbeat": 100.0});
        for (state, extra, why) in [
            ("loading", json!({}), "lane loading: why"),
            ("down", json!({}), "lane down: why"),
            ("serving", held, "its GPU is held by another workload"),
            ("serving", old, "heartbeat 901s old"),
        ] {
            let p = on(state, extra);
            assert!(p.serving.is_empty(), "{state}: {:?}", p.serving);
            assert_eq!(p.waiting, vec![("n1".to_string(), "small-decider:4b".to_string(), why.to_string())]);
        }
        // Placed, and the node or its lane is not reported.
        assert_eq!(pool(&[], &place).waiting[0].2, "no heartbeat record");
        let n = facts(&rec("n1", "100.64.0.1", json!([lane("ollama", "local-chat:12b", "chat", "serving", "")]), json!({})));
        assert_eq!(pool(&[n], &place).waiting[0].2, "its agent does not report it yet");
        // An engine that cannot do it, whatever the row says.
        let n = facts(&rec("n1", "100.64.0.1", json!([lane("airllm", "m", "decision", "serving", "")]), json!({})));
        let p = pool(&[n], &[row("n1", "airllm", "m", "decision")]);
        assert!(p.serving.is_empty() && p.waiting[0].2.contains("list of choices"), "{p:?}");
        // No other role is in it.
        let n = facts(&rec("n1", "100.64.0.1", json!([lane("ollama", "local-chat:12b", "chat", "serving", "")]), json!({})));
        assert_eq!(pool(&[n], &[row("n1", "ollama", "local-chat:12b", "chat")]), DecisionPool::default());
    }

    /// A node that drains for a GPU hold is out of the pool although its
    /// heartbeat still says it serves; the next placement answers, and the
    /// node is back once the drain ends.
    #[test]
    fn a_draining_card_is_not_in_the_decision_pool() {
        let (draining, other) = ("decision-drain-a", "decision-drain-b");
        let n = |id: &str, ip: &str, state: &str| facts(&rec(id, ip, json!([lane("ollama", "small-decider:4b", "decision", state, "")]), json!({})));
        let nodes = [n(draining, "100.64.0.1", "serving"), n(other, "100.64.0.2", "on_demand")];
        let place = [row(draining, "ollama", "small-decider:4b", "decision"), row(other, "ollama", "small-decider:4b", "decision")];
        let serving = |p: &DecisionPool| p.serving.iter().map(|c| c.node_id.clone()).collect::<Vec<_>>();
        assert_eq!(serving(&pool(&nodes, &place)), [draining, other]);
        set_node_draining(draining, true);
        let during = pool(&nodes, &place);
        set_node_draining(draining, false);
        assert_eq!(serving(&during), [other]);
        assert_eq!(during.waiting, vec![(draining.to_string(), "small-decider:4b".to_string(), "its GPU is held by another workload".to_string())]);
        assert_eq!(serving(&pool(&nodes, &place)), [draining, other], "the drain is over");
    }

    /// Without lanes, the runtime must report the placed model itself, or (an
    /// ollama, which names one of its models) hold it.
    #[test]
    fn the_decision_pool_reads_an_agent_without_lanes() {
        let serves = |backend: &str, running: Value, extra: Value| {
            let place = [row("n1", backend, "/models/small-decider.gguf", "decision")];
            !pool(&[laneless("n1", running, extra, &place)], &place).serving.is_empty()
        };
        assert!(serves("llamacpp", json!({"llamacpp": "small-decider.gguf"}), json!({})));
        assert!(!serves("llamacpp", json!({"llamacpp": "chat.gguf"}), json!({})), "still on the model before it");
        assert!(serves("ollama", json!({"ollama": "local-chat:12b"}), json!({"available_models": ["small-decider.gguf"]})));
        assert!(!serves("ollama", json!({"ollama": "local-chat:12b"}), json!({"available_models": ["local-chat:12b"]})), "not on the node");
        assert!(!serves("ollama", json!({"vllm": "m"}), json!({})), "the engine is not running");
    }

    /// The pool is ranked as the dynamic default is: a serving lane before
    /// one that pays a load.
    #[test]
    fn the_decision_pool_is_ranked() {
        let n = |id: &str, ip: &str, state: &str| facts(&rec(id, ip, json!([lane("ollama", "small-decider:4b", "decision", state, "")]), json!({})));
        let place = [row("a", "ollama", "small-decider:4b", "decision"), row("b", "ollama", "small-decider:4b", "decision")];
        let p = pool(&[n("a", "100.64.0.1", "on_demand"), n("b", "100.64.0.2", "serving")], &place);
        assert_eq!(p.serving.iter().map(|c| c.node_id.as_str()).collect::<Vec<_>>(), ["b", "a"]);
    }
}

#[cfg(test)]
mod availability_before_lane_tests {
    use super::*;
    use serde_json::json;

    /// One ollama node at t=1000 with a chat lane in `state` and its slots.
    fn node(id: &str, ip: &str, state: &str, in_flight: u32, queued: u32) -> NodeFacts {
        let r = json!({
            "id": id, "ip_address": ip, "last_heartbeat": 1000.0, "vram_gb": 0.0,
            "running_backends": {"ollama": "gemma4:12b"},
            "lanes": [{"backend": "ollama", "model": "gemma4:12b", "role": "chat", "state": state, "reason": ""}],
            "backend_containers": {"ollama": {"running": true, "serving": true, "in_flight": in_flight, "slots": 2, "queued": queued}},
        });
        node_facts_from_kv(id, &r, &[], 1001.0)
    }

    fn default_order(nodes: &[NodeFacts], stalled: &dyn Fn(&Candidate) -> bool) -> Vec<String> {
        let t = build_table(nodes, &[], &Declarations::default());
        let sel = select_with(&t, None, None, false, &|_| false, &|_| 0, stalled).expect("a selection");
        sel.candidates.iter().map(|c| c.node_id.clone()).collect()
    }

    /// The 2026-11-01 shape again, through lane state (#669): the serving
    /// lane is full and queued, its peer's model is not resident (on demand)
    /// but it has free slots. The free peer goes first; among free lanes
    /// the serving one still wins.
    #[test]
    fn a_full_serving_lane_ranks_after_a_free_on_demand_one() {
        let full = node("a-serving", "100.64.0.1", "serving", 2, 3);
        let free = node("b-ondemand", "100.64.0.2", "on_demand", 0, 0);
        assert_eq!(default_order(&[full, free.clone()], &|_| false), ["b-ondemand", "a-serving"]);
        let idle = node("a-serving", "100.64.0.1", "serving", 0, 0);
        assert_eq!(default_order(&[idle.clone(), free.clone()], &|_| false), ["a-serving", "b-ondemand"], "equally free: serving wins");
        // Stalled in the last few minutes: the same demotion as full.
        assert_eq!(default_order(&[idle, free], &|c| c.node_id == "a-serving"), ["b-ondemand", "a-serving"]);
    }

    /// The pool key orders availability before lane state the same way,
    /// through the same function.
    #[test]
    fn the_pool_key_ranks_availability_before_lane_state() {
        let mk = |id: &str, lane_rank: u8, in_flight: u32, queued: u32| {
            let mut c = Candidate::synthetic(id.into(), "ollama".into(), "m".into(), String::new());
            c.lane_rank = lane_rank;
            c.slots = Some(Slots { in_flight, total: 2, queued });
            c
        };
        let full_serving = mk("a", 0, 2, 3);
        let free_on_demand = mk("b", 1, 0, 0);
        assert!(pool_key(&free_on_demand, 0, false) < pool_key(&full_serving, 0, false));
        assert!(rank_key(&free_on_demand, 0, false) < rank_key(&full_serving, 0, false));
        let free_serving = mk("a", 0, 0, 0);
        assert!(pool_key(&free_serving, 0, false) < pool_key(&free_on_demand, 0, false));
        assert!(pool_key(&free_on_demand, 0, false) < pool_key(&free_serving, 0, true), "stalled");
        let mut hot = free_serving.clone();
        hot.thermal = Some("serious".into());
        assert!(pool_key(&free_on_demand, 0, false) < pool_key(&hot, 0, false), "thermally serious");
    }
}

/// Lanes of one node's engine (`vllm`, `vllm:b`) as separate candidates: a
/// declared `node/vllm` covers every running lane of the kind, the lanes of
/// one candidate share its position and its load, and each is held, stalled,
/// counted and slotted by its own full key.
#[cfg(test)]
mod lane_routing_tests {
    use super::*;
    use serde_json::json;

    const M1: &str = "org/model-a-12B";
    const M2: &str = "org/model-b-12B";

    fn n(id: &str, ip: &str, running: &[(&str, &str)]) -> NodeFacts {
        NodeFacts {
            node_id: id.into(),
            ip: ip.into(),
            running: running.iter().map(|(b, m)| (b.to_string(), m.to_string())).collect(),
            load: Some(0.3),
            tier: Some(1),
            gpu: true,
            heartbeat_age_secs: Some(5.0),
            inbound_ok: true,
            ..Default::default()
        }
    }

    fn rows(r: &[(&str, &str, &str)]) -> Vec<PlacementRow> {
        r.iter().map(|(node, b, m)| (node.to_string(), b.to_string(), Some(m.to_string()), "chat".to_string())).collect()
    }

    fn dcand(node: &str, backend: &str, model: Option<&str>) -> DeclaredCandidate {
        DeclaredCandidate { node_id: node.into(), backend: backend.into(), model: model.map(str::to_string), degraded: false }
    }

    fn decl(pool: bool, cands: Vec<DeclaredCandidate>) -> Declarations {
        Declarations { classes: vec![DeclaredClass { name: "lanes".into(), pool, candidates: cands }], aliases: vec![] }
    }

    /// `node/backend=model position status`, in the class's own order.
    fn view(c: &Class) -> Vec<String> {
        c.candidates
            .iter()
            .map(|c| {
                let st = match c.status {
                    CandidateStatus::Placed => "placed",
                    CandidateStatus::Available => "available",
                    CandidateStatus::Unplaced => "unplaced",
                };
                format!("{}/{}={} {} {st}", c.node_id, c.backend, c.model, c.position)
            })
            .collect()
    }

    fn two_lanes(id: &str, ip: &str) -> (NodeFacts, Vec<PlacementRow>) {
        (n(id, ip, &[("vllm", M1), ("vllm:b", M2)]), rows(&[(id, "vllm", M1), (id, "vllm:b", M2)]))
    }

    /// Both lanes serve one model, as a second card joining a pool does.
    fn same_lanes(id: &str, ip: &str) -> (NodeFacts, Vec<PlacementRow>) {
        (n(id, ip, &[("vllm", M1), ("vllm:b", M1)]), rows(&[(id, "vllm", M1), (id, "vllm:b", M1)]))
    }

    fn by_backend<'a>(busy: &'a [(&'a str, usize)]) -> impl Fn(&Candidate) -> usize + 'a {
        move |c: &Candidate| busy.iter().find(|(b, _)| *b == c.backend).map(|(_, n)| *n).unwrap_or(0)
    }

    fn backends(order: &[&Candidate]) -> Vec<String> {
        order.iter().map(|c| format!("{}/{}", c.node_id, c.backend)).collect()
    }

    // A fixture, written out from the unmodified function's behaviour: one
    // default lane, one degraded candidate that is only available.
    #[test]
    fn a_node_with_only_the_default_lane_yields_exactly_the_one_candidate_it_always_did() {
        let a = n("golden-a", "100.64.0.201", &[("vllm", M1)]);
        let mut b = n("golden-b", "100.64.0.202", &[("ollama", "gemma4:26b")]);
        b.load = Some(0.1);
        b.tier = Some(2);
        b.available_models = vec!["gemma4:12b".into()];
        let placements = rows(&[("golden-a", "vllm", M1), ("golden-b", "ollama", "gemma4:26b")]);
        let declaration = decl(
            false,
            vec![dcand("golden-a", "vllm", None), DeclaredCandidate { degraded: true, ..dcand("golden-b", "ollama", Some("gemma4:12b")) }],
        );
        let t = build_table(&[a.clone(), b.clone()], &placements, &declaration);
        let want_a = Candidate {
            node_id: "golden-a".into(),
            backend: "vllm".into(),
            model: M1.into(),
            declared_model: None,
            position: 0,
            degraded: false,
            status: CandidateStatus::Placed,
            healthy: true,
            health: String::new(),
            load: Some(0.3),
            url: url_for(&a, "vllm"),
            tier: Some(1),
            gpu: true,
            params_b: quality_of(&a, M1),
            thermal: None,
            quarantined: false,
            gpu_shared: false,
            slots: None,
            class_label: String::new(),
            rank: String::new(),
            lane_state: None,
            lane_rank: 0,
            unplaced_lane: false,
        };
        let want_b = Candidate {
            node_id: "golden-b".into(),
            backend: "ollama".into(),
            model: "gemma4:12b".into(),
            declared_model: Some("gemma4:12b".into()),
            position: 1,
            degraded: true,
            status: CandidateStatus::Available,
            healthy: true,
            health: String::new(),
            load: Some(0.1),
            url: url_for(&b, "ollama"),
            tier: Some(2),
            gpu: true,
            params_b: quality_of(&b, "gemma4:12b"),
            thermal: None,
            quarantined: false,
            gpu_shared: false,
            slots: None,
            class_label: String::new(),
            rank: String::new(),
            lane_state: None,
            lane_rank: 0,
            unplaced_lane: false,
        };
        let class = t.class("lanes").expect("declared");
        assert_eq!(class.candidates, vec![want_a, want_b]);
        assert_eq!((class.declared, class.pool, class.dynamic), (true, false, false));
    }

    #[test]
    fn a_bare_kind_covers_the_default_lane_then_the_named_lanes_serving_its_model() {
        let (node, placements) = same_lanes("lane-a", "100.64.0.203");
        // Declared with the named lane reported first: the order is the lanes', not the report's.
        let mut node = node;
        node.running.reverse();
        let t = build_table(&[node], &placements, &decl(false, vec![dcand("lane-a", "vllm", None)]));
        assert_eq!(view(t.class("lanes").unwrap()), [format!("lane-a/vllm={M1} 0 placed"), format!("lane-a/vllm:b={M1} 0 placed")]);
        // A lane serving another model is not covered: it is reached by naming it or by `=model`.
        let (other, placements) = two_lanes("lane-a2", "100.64.0.231");
        let t = build_table(&[other], &placements, &decl(false, vec![dcand("lane-a2", "vllm", None)]));
        assert_eq!(view(t.class("lanes").unwrap()), [format!("lane-a2/vllm={M1} 0 placed")], "lane b serves another model");
        // The model is compared as the class table spells models, not byte for byte.
        let mut node = n("lane-a3", "100.64.0.232", &[("vllm", M1), ("vllm:b", "ORG/Model-A-12b")]);
        node.running.reverse();
        let t = build_table(&[node], &rows(&[("lane-a3", "vllm", M1), ("lane-a3", "vllm:b", "ORG/Model-A-12b")]), &decl(false, vec![dcand("lane-a3", "vllm", None)]));
        assert_eq!(t.class("lanes").unwrap().candidates.len(), 2, "the same model in another spelling is the same model");
        // No default lane running: the first running lane in lane order is the reference.
        let only = n("lane-a4", "100.64.0.233", &[("vllm:c", M2), ("vllm:b", M1)]);
        let t = build_table(&[only], &rows(&[("lane-a4", "vllm:c", M2), ("lane-a4", "vllm:b", M1)]), &decl(false, vec![dcand("lane-a4", "vllm", None)]));
        assert_eq!(view(t.class("lanes").unwrap()), ["lane-a4/vllm= 0 unplaced".to_string(), format!("lane-a4/vllm:b={M1} 0 placed")]);
    }

    #[test]
    fn a_model_qualified_bare_kind_keeps_only_the_lanes_serving_that_model() {
        let (node, placements) = two_lanes("lane-b", "100.64.0.204");
        let t = build_table(std::slice::from_ref(&node), &placements, &decl(false, vec![dcand("lane-b", "vllm", Some(M1))]));
        assert_eq!(view(t.class("lanes").unwrap()), [format!("lane-b/vllm={M1} 0 placed")], "lane b serves another model");
        let t = build_table(std::slice::from_ref(&node), &placements, &decl(false, vec![dcand("lane-b", "vllm", Some(M2))]));
        // The default lane's own candidate is as it always was (its model is not
        // what it runs: only available); the named lane serving M2 joins it.
        assert_eq!(view(t.class("lanes").unwrap()), [format!("lane-b/vllm={M2} 0 unplaced"), format!("lane-b/vllm:b={M2} 0 placed")]);
    }

    #[test]
    fn a_named_lane_in_the_declaration_is_exactly_that_lane() {
        let (node, placements) = two_lanes("lane-c", "100.64.0.205");
        let t = build_table(std::slice::from_ref(&node), &placements, &decl(false, vec![dcand("lane-c", "vllm:b", None)]));
        assert_eq!(view(t.class("lanes").unwrap()), [format!("lane-c/vllm:b={M2} 0 placed")]);
        // With a model: as for any candidate, the declaration says what it expects.
        let t = build_table(std::slice::from_ref(&node), &placements, &decl(false, vec![dcand("lane-c", "vllm:b", Some(M1))]));
        let c = &t.class("lanes").unwrap().candidates;
        assert_eq!((c.len(), c[0].backend.as_str(), c[0].status), (1, "vllm:b", CandidateStatus::Unplaced));
    }

    #[test]
    fn a_lane_that_is_not_running_is_a_candidate_that_is_unplaced() {
        let (node, placements) = two_lanes("lane-d", "100.64.0.206");
        let t = build_table(std::slice::from_ref(&node), &placements, &decl(false, vec![dcand("lane-d", "vllm:c", None)]));
        let c = &t.class("lanes").unwrap().candidates;
        assert_eq!((c.len(), c[0].backend.as_str(), c[0].status), (1, "vllm:c", CandidateStatus::Unplaced));
        // A bare kind with no default lane running: its own (unplaced) candidate stays, the running lane joins it.
        let only_b = n("lane-d", "100.64.0.206", &[("vllm:b", M2)]);
        let t = build_table(&[only_b], &rows(&[("lane-d", "vllm:b", M2)]), &decl(false, vec![dcand("lane-d", "vllm", None)]));
        assert_eq!(view(t.class("lanes").unwrap()), ["lane-d/vllm= 0 unplaced".to_string(), format!("lane-d/vllm:b={M2} 0 placed")]);
        assert_eq!(ordered_by(t.class("lanes").unwrap(), &[], &|_| 0).len(), 1, "only the running lane routes");
    }

    #[test]
    fn other_kinds_and_a_lane_listed_twice_are_untouched() {
        let node = n("lane-e", "100.64.0.207", &[("ollama", "gemma4:12b"), ("vllm:b", M2), ("vllm", M1)]);
        let placements = rows(&[("lane-e", "ollama", "gemma4:12b"), ("lane-e", "vllm:b", M2), ("lane-e", "vllm", M1)]);
        let t = build_table(std::slice::from_ref(&node), &placements, &decl(false, vec![dcand("lane-e", "ollama", None)]));
        assert_eq!(view(t.class("lanes").unwrap()), ["lane-e/ollama=gemma4:12b 0 placed".to_string()]);
        // `vllm:b` named first, then the bare kind that also covers it: once.
        let t = build_table(std::slice::from_ref(&node), &placements, &decl(false, vec![dcand("lane-e", "vllm:b", None), dcand("lane-e", "vllm", None)]));
        assert_eq!(view(t.class("lanes").unwrap()), [format!("lane-e/vllm:b={M2} 0 placed"), format!("lane-e/vllm={M1} 1 placed")]);
    }

    #[test]
    fn a_pool_splits_across_the_lanes_of_one_node_and_across_nodes() {
        let (la, pa) = same_lanes("pool-a", "100.64.0.208");
        let lb = n("pool-b", "100.64.0.209", &[("vllm", M1)]);
        let mut placements = pa;
        placements.extend(rows(&[("pool-b", "vllm", M1)]));
        let t = build_table(&[la, lb], &placements, &decl(true, vec![dcand("pool-a", "vllm", None), dcand("pool-b", "vllm", None)]));
        let c = t.class("lanes").unwrap();
        let busy_of = |c: &Candidate| match (c.node_id.as_str(), c.backend.as_str()) {
            ("pool-a", "vllm") => 2,
            ("pool-a", "vllm:b") => 0,
            _ => 1,
        };
        // Fewest in flight first; each lane has its own count.
        assert_eq!(backends(&ordered_by(c, &[], &busy_of)), ["pool-a/vllm:b", "pool-b/vllm", "pool-a/vllm"]);
        // Idle: one node's lanes stay together in lane order behind the lower load.
        let idle = backends(&ordered_by(c, &[], &|_| 0));
        assert_eq!(idle[0..2], ["pool-a/vllm", "pool-a/vllm:b"], "{idle:?}");
        // Excluding by (url, backend) takes one lane out, not the node's other lane.
        let (url, b) = (c.candidates[0].url.clone(), "vllm".to_string());
        assert_eq!(backends(&ordered(c, &[(url, b)])).len(), 2);
    }

    #[test]
    fn pool_speed_compares_a_lane_with_its_kind_and_keeps_samples_per_full_key() {
        use crate::repo::request_trace::ReplicaSample;
        let sample = |node: &str, backend: &str, ms: i64| ReplicaSample {
            node: node.into(),
            backend: backend.into(),
            model: M1.into(),
            ms,
            prompt: 500,
            completion: 40,
        };
        // Case 1: the plain replica on another node is quick, the lanes slow.
        // Case 2: lane b of the first node is quick, the others slow. Samples
        // are per (node, backend, model): vllm and vllm:b of one node carry
        // their own. One update: the snapshot is process-wide.
        crate::coordinator::pool_speed::update(vec![
            sample("sp1-a", "vllm", 9000),
            sample("sp1-a", "vllm:b", 9000),
            sample("sp1-b", "vllm", 3000),
            sample("sp2-a", "vllm", 9000),
            sample("sp2-a", "vllm:b", 3000),
            sample("sp2-b", "vllm", 9000),
            sample("sp3-a", "vllm", 9000),
            sample("sp3-b", "ollama", 3000),
        ]);
        let pool = |a: &str, b: &str, b_backend: &str| {
            let (la, pa) = same_lanes(a, "100.64.0.210");
            let lb = n(b, "100.64.0.241", &[(b_backend, M1)]);
            let mut placements = pa;
            placements.extend(rows(&[(b, b_backend, M1)]));
            build_table(&[la, lb], &placements, &decl(true, vec![dcand(a, "vllm", None), dcand(b, b_backend, None)]))
        };
        let t = pool("sp1-a", "sp1-b", "vllm");
        // A/vllm, A/vllm:b and B/vllm are one group: the quick one goes first.
        assert_eq!(backends(&ordered_by(t.class("lanes").unwrap(), &[], &|_| 0)), ["sp1-b/vllm", "sp1-a/vllm", "sp1-a/vllm:b"]);
        let t = pool("sp2-a", "sp2-b", "vllm");
        assert_eq!(backends(&ordered_by(t.class("lanes").unwrap(), &[], &|_| 0)), ["sp2-a/vllm:b", "sp2-a/vllm", "sp2-b/vllm"]);
        // Occupancy still decides ahead of speed: a busy quick lane stands behind an idle slow one.
        assert_eq!(
            backends(&ordered_by(t.class("lanes").unwrap(), &[], &by_backend(&[("vllm:b", 1)]))),
            ["sp2-a/vllm", "sp2-b/vllm", "sp2-a/vllm:b"]
        );
        // A different engine kind is never compared: the order is the pool's own.
        let t = pool("sp3-a", "sp3-b", "ollama");
        assert_eq!(backends(&ordered_by(t.class("lanes").unwrap(), &[], &|_| 0)), ["sp3-a/vllm", "sp3-a/vllm:b", "sp3-b/ollama"]);
    }

    // Written from the unmodified base functions (`derive_key`, `pool_key`):
    // plain keys only, no lane anywhere.
    #[test]
    fn derived_and_pool_orders_of_plain_keys_are_the_base_orders() {
        let m = "gemma4:12b";
        let mut cpu = n("gold-r", "100.64.0.251", &[("ollama", m)]);
        cpu.gpu = false;
        cpu.tier = Some(1);
        cpu.load = Some(0.1);
        let mut p = n("gold-p", "100.64.0.252", &[("ollama", m)]);
        p.tier = Some(1);
        p.load = Some(0.2);
        let mut s = n("gold-s", "100.64.0.253", &[("ollama", m)]);
        s.tier = Some(1);
        s.load = Some(0.1);
        let mut q = n("gold-q", "100.64.0.254", &[("vllm", m)]);
        q.tier = Some(3);
        q.load = Some(0.8);
        let nodes = [cpu, p, s, q];
        let placements = rows(&[("gold-r", "ollama", m), ("gold-p", "ollama", m), ("gold-s", "ollama", m), ("gold-q", "vllm", m)]);
        let t = build_table(&nodes, &placements, &Declarations::default());
        // derive_key = (lane_rank, engine_rank, tier, load x100): vLLM first;
        // then a GPU runtime by tier then load (s .1 before p .2); the CPU one last.
        let derived = t.class(m).unwrap();
        let pos = |c: &Class| c.candidates.iter().map(|c| format!("{}/{}@{}", c.node_id, c.backend, c.position)).collect::<Vec<_>>();
        assert_eq!(pos(derived), ["gold-q/vllm@0", "gold-s/ollama@1", "gold-p/ollama@2", "gold-r/ollama@3"]);
        let busy_any = |c: &Candidate| if c.node_id == "gold-q" { 9 } else { 0 };
        assert_eq!(backends(&ordered_by(derived, &[], &busy_any)), ["gold-q/vllm", "gold-s/ollama", "gold-p/ollama", "gold-r/ollama"], "positions differ: the derived order holds under any load");

        // A pool of three plain replicas: pool_key = (degraded, healthy,
        // (stalled, thermal, full), lane, shared, in_flight, load x100, position).
        let mk = |id: &str, ip: &str, load: f64| {
            let mut f = n(id, ip, &[("vllm", M1)]);
            f.load = Some(load);
            f
        };
        let pool_nodes = [mk("gold-pa", "100.64.0.161", 0.5), mk("gold-pb", "100.64.0.162", 0.2), mk("gold-pc", "100.64.0.163", 0.2)];
        let pool_rows = rows(&[("gold-pa", "vllm", M1), ("gold-pb", "vllm", M1), ("gold-pc", "vllm", M1)]);
        let d = decl(true, vec![dcand("gold-pa", "vllm", None), dcand("gold-pb", "vllm", None), dcand("gold-pc", "vllm", None)]);
        let t = build_table(&pool_nodes, &pool_rows, &d);
        let c = t.class("lanes").unwrap();
        fn by<'a>(busy: &'a [(&'a str, usize)]) -> impl Fn(&Candidate) -> usize + 'a {
            move |c: &Candidate| busy.iter().find(|(id, _)| *id == c.node_id).map(|(_, n)| *n).unwrap_or(0)
        }
        // Idle: load, then position (b before c on the load tie).
        assert_eq!(backends(&ordered_by(c, &[], &|_| 0)), ["gold-pb/vllm", "gold-pc/vllm", "gold-pa/vllm"]);
        // In flight comes before load: a 0, c 1, b 2.
        assert_eq!(backends(&ordered_by(c, &[], &by(&[("gold-pb", 2), ("gold-pc", 1)]))), ["gold-pa/vllm", "gold-pc/vllm", "gold-pb/vllm"]);
        // A stalled replica is after every non-stalled one.
        let stalled = |c: &Candidate| c.node_id == "gold-pb";
        assert_eq!(backends(&rank(c, &|_| false, &|_| 0, &stalled).order), ["gold-pc/vllm", "gold-pa/vllm", "gold-pb/vllm"]);
    }

    #[test]
    fn in_a_declared_order_class_lanes_share_one_position_and_balance_among_themselves() {
        let (la, pa) = same_lanes("order-a", "100.64.0.211");
        let lb = n("order-b", "100.64.0.212", &[("ollama", "gemma4:12b")]);
        let mut placements = pa;
        placements.extend(rows(&[("order-b", "ollama", "gemma4:12b")]));
        let t = build_table(&[la, lb], &placements, &decl(false, vec![dcand("order-a", "vllm", None), dcand("order-b", "ollama", None)]));
        let c = t.class("lanes").unwrap();
        assert_eq!(c.candidates.iter().map(|c| c.position).collect::<Vec<_>>(), [0, 0, 1]);
        assert!(!c.pool);
        let order = |busy: &[(&str, usize)]| backends(&rank(c, &|_| false, &by_backend(busy), &|_| false).order);
        // Equal: default lane, then the named lane, then the next declared candidate.
        assert_eq!(order(&[]), ["order-a/vllm", "order-a/vllm:b", "order-b/ollama"]);
        // The lane with fewer in flight goes first; the next declared candidate stays after both.
        assert_eq!(order(&[("vllm", 3)]), ["order-a/vllm:b", "order-a/vllm", "order-b/ollama"]);
        assert_eq!(order(&[("vllm", 9), ("vllm:b", 9), ("ollama", 0)]), ["order-a/vllm", "order-a/vllm:b", "order-b/ollama"]);
        // A stalled lane stands behind its sibling whatever the counts.
        let stalled = |c: &Candidate| c.backend == "vllm";
        assert_eq!(backends(&rank(c, &|_| false, &by_backend(&[("vllm:b", 5)]), &stalled).order), ["order-a/vllm:b", "order-a/vllm", "order-b/ollama"]);
    }

    #[test]
    fn a_lane_the_agent_reports_full_stands_after_a_sibling_with_room() {
        // The default lane is full from callers this gateway cannot see: its
        // own count is 0, the agent's is the whole slot count.
        let rec = json!({"id": "full-lane-node", "ip_address": "100.64.0.237", "last_heartbeat": 1000.0,
            "running_backends": {"vllm": M1, "vllm:b": M1},
            "backend_containers": {
                "vllm": {"running": true, "serving": true, "in_flight": 4, "slots": 4, "queued": 1},
                "vllm:b": {"running": true, "serving": true, "in_flight": 1, "slots": 4, "queued": 0}}});
        let f = node_facts_from_kv("full-lane-node", &rec, &[], 1005.0);
        let other = n("full-lane-other", "100.64.0.238", &[("vllm", M1)]);
        let mut placements = rows(&[("full-lane-node", "vllm", M1), ("full-lane-node", "vllm:b", M1)]);
        placements.extend(rows(&[("full-lane-other", "vllm", M1)]));
        let d = decl(false, vec![dcand("full-lane-node", "vllm", None), dcand("full-lane-other", "vllm", None)]);
        let t = build_table(&[f, other], &placements, &d);
        let c = t.class("lanes").unwrap();
        // One position, so the full lane stands after its sibling; the next declared candidate stays after both.
        let got = backends(&rank(c, &|_| false, &|_| 0, &|_| false).order);
        assert_eq!(got, ["full-lane-node/vllm:b", "full-lane-node/vllm", "full-lane-other/vllm"]);
        // Free on both: lane order, as before. (A sibling with room beats a full one whatever the in-flight counts.)
        let by = by_backend(&[("vllm:b", 3)]);
        assert_eq!(backends(&rank(c, &|_| false, &by, &|_| false).order)[..2], ["full-lane-node/vllm:b", "full-lane-node/vllm"]);
    }

    #[test]
    fn declared_candidates_on_different_positions_keep_their_declared_order_under_any_load() {
        let (la, pa) = same_lanes("keep-a", "100.64.0.213");
        let lb = n("keep-b", "100.64.0.214", &[("vllm", M1)]);
        let mut placements = pa;
        placements.extend(rows(&[("keep-b", "vllm", M1)]));
        let d = decl(false, vec![dcand("keep-b", "vllm", None), dcand("keep-a", "vllm", None)]);
        let t = build_table(&[la, lb], &placements, &d);
        let c = t.class("lanes").unwrap();
        for busy in [vec![], vec![("vllm", 7)], vec![("vllm:b", 7)]] {
            let got = backends(&rank(c, &|_| false, &by_backend(&busy), &|_| false).order);
            assert_eq!(got[0], "keep-b/vllm", "{busy:?}: {got:?}");
        }
    }

    #[test]
    fn dynamic_and_derived_lanes_of_one_node_and_model_tie_break_on_in_flight_then_lane_order() {
        let node = n("dyn-a", "100.64.0.215", &[("vllm:b", M1), ("vllm", M1)]);
        let placements = rows(&[("dyn-a", "vllm", M1), ("dyn-a", "vllm:b", M1)]);
        let t = build_table(&[node], &placements, &Declarations::default());
        // The dynamic default: lane order when idle, the less busy lane first otherwise.
        let dynamic = t.class(CHAT_DEFAULT).unwrap();
        assert!(dynamic.dynamic);
        let order = |c: &Class, busy: &[(&str, usize)]| backends(&rank(c, &|_| false, &by_backend(busy), &|_| false).order);
        assert_eq!(order(dynamic, &[]), ["dyn-a/vllm", "dyn-a/vllm:b"]);
        assert_eq!(order(dynamic, &[("vllm", 1)]), ["dyn-a/vllm:b", "dyn-a/vllm"]);
        // The model's derived class: both lanes on one position.
        let derived = t.class(M1).unwrap();
        assert_eq!(derived.candidates.iter().map(|c| c.position).collect::<Vec<_>>(), [0, 0]);
        assert_eq!(order(derived, &[]), ["dyn-a/vllm", "dyn-a/vllm:b"]);
        assert_eq!(order(derived, &[("vllm", 2)]), ["dyn-a/vllm:b", "dyn-a/vllm"]);
        // Another node's engine of the same model still has a position of its own.
        let other = n("dyn-b", "100.64.0.216", &[("vllm", M1)]);
        let both = rows(&[("dyn-a", "vllm", M1), ("dyn-a", "vllm:b", M1), ("dyn-b", "vllm", M1)]);
        let t = build_table(&[n("dyn-a", "100.64.0.215", &[("vllm", M1), ("vllm:b", M1)]), other], &both, &Declarations::default());
        let positions: Vec<usize> = t.class(M1).unwrap().candidates.iter().map(|c| c.position).collect();
        assert_eq!(positions, [0, 0, 1], "the other node's candidate is after the lanes");
    }

    #[test]
    fn a_ticket_stall_and_slot_count_belong_to_one_lane() {
        // In flight: a ticket on lane b is not a request on the default lane.
        let url = "https://192.0.2.91:8081";
        let ticket = InFlight::open(url, "vllm:b");
        assert_eq!((in_flight(url, "vllm:b"), in_flight(url, "vllm")), (1, 0));
        drop(ticket);
        // Stalled: one lane at a time.
        let (la, pa) = same_lanes("stall-lane-node", "100.64.0.217");
        let t = build_table(&[la], &pa, &decl(true, vec![dcand("stall-lane-node", "vllm", None)]));
        let url = t.class("lanes").unwrap().candidates[0].url.clone();
        note_stall(&url, "vllm:b");
        assert!(recently_stalled(&url, "vllm:b") && !recently_stalled(&url, "vllm"));
        let sel = select(&t, Some("lanes"), None, false, &|_| false).expect("selects");
        assert_eq!(sel.candidates.iter().map(|c| c.backend.as_str()).collect::<Vec<_>>(), ["vllm", "vllm:b"], "the stalled lane stands behind its sibling");
        assert!(sel.skipped.iter().any(|s| s.contains("vllm:b") && s.contains("stalled")), "{:?}", sel.skipped);
        assert!(!sel.skipped.iter().any(|s| s.ends_with("/vllm: stalled in the last 300s (demoted)")), "{:?}", sel.skipped);
        // Slots: each lane's own occupancy from its own `backend_containers` entry.
        let rec = json!({"id": "slot-lane-node", "ip_address": "100.64.0.218", "last_heartbeat": 1000.0,
            "running_backends": {"vllm": M1, "vllm:b": M1},
            "backend_containers": {
                "vllm": {"running": true, "serving": true, "in_flight": 4, "slots": 4, "queued": 2},
                "vllm:b": {"running": true, "serving": true, "in_flight": 0, "slots": 4, "queued": 0}}});
        let f = node_facts_from_kv("slot-lane-node", &rec, &[], 1005.0);
        let t = build_table(std::slice::from_ref(&f), &[], &Declarations::default());
        let by: Vec<(String, Option<Slots>)> = t.class(CHAT_DEFAULT).unwrap().candidates.iter().map(|c| (c.backend.clone(), c.slots)).collect();
        assert!(by.contains(&("vllm".into(), Some(Slots { in_flight: 4, total: 4, queued: 2 }))), "{by:?}");
        assert!(by.contains(&("vllm:b".into(), Some(Slots { in_flight: 0, total: 4, queued: 0 }))), "{by:?}");
        // The full lane ranks after the free one in the dynamic default.
        let order = rank(t.class(CHAT_DEFAULT).unwrap(), &|_| false, &|_| 0, &|_| false).order;
        assert_eq!(backends(&order), ["slot-lane-node/vllm:b", "slot-lane-node/vllm"]);
    }

    #[test]
    fn a_held_lane_is_skipped_and_a_node_wide_hold_takes_every_lane() {
        let (la, pa) = two_lanes("held-lane-node", "100.64.0.219");
        let served = |t: &ClassTable| -> Vec<String> {
            t.class(CHAT_DEFAULT).map(|c| c.candidates.iter().map(|c| c.backend.clone()).collect()).unwrap_or_default()
        };
        let with = |paused: &[&str]| {
            let mut f = la.clone();
            f.paused_backends = paused.iter().map(|s| s.to_string()).collect();
            build_table(&[f], &pa, &Declarations::default())
        };
        assert_eq!(served(&with(&["vllm:b"])), ["vllm"], "lane b held, the default keeps serving");
        assert_eq!(served(&with(&["vllm"])), ["vllm:b"], "and the other way round");
        assert!(served(&with(&["vllm", "vllm:b"])).is_empty(), "the node-wide hold's paused list names every lane");
        // The gateway's own marks, before the heartbeat says so.
        let id = "held-lane-node";
        set_lanes_paused(id, &["vllm:b".to_string()]);
        assert!(lane_held(id, "vllm:b") && !lane_held(id, "vllm"));
        assert_eq!(served(&with(&[])), ["vllm"]);
        set_lanes_paused(id, &["vllm".to_string(), "vllm:b".to_string()]);
        assert!(served(&with(&[])).is_empty());
        set_lanes_paused(id, &[]);
        set_node_draining(id, true);
        assert!(lane_held(id, "vllm") && lane_held(id, "vllm:b") && served(&with(&[])).is_empty(), "a drain holds every lane");
        set_node_draining(id, false);
        assert_eq!(served(&with(&[])).len(), 2, "released");
    }

    // The hold marks take lanes out of the dynamic default and the derived
    // classes. A declared class never reads them: its lanes stay listed and a
    // held node refuses at its own admission, where the request fails over.
    #[test]
    fn a_declared_class_keeps_its_lanes_listed_through_a_hold_and_a_drain() {
        let (la, pa) = same_lanes("held-decl-node", "100.64.0.234");
        let id = "held-decl-node";
        let listed = |f: NodeFacts| {
            let t = build_table(&[f], &pa, &decl(false, vec![dcand(id, "vllm", None)]));
            view(t.class("lanes").unwrap())
        };
        let all = [format!("{id}/vllm={M1} 0 placed"), format!("{id}/vllm:b={M1} 0 placed")];
        assert_eq!(listed(la.clone()), all);
        let mut paused = la.clone();
        paused.paused_backends = vec!["vllm".into(), "vllm:b".into()];
        assert_eq!(listed(paused), all, "the heartbeat's paused list does not take a declared candidate out");
        set_node_draining(id, true);
        assert_eq!(listed(la.clone()), all, "a drain does not either");
        // The dynamic default and the derived class of the same facts do drop them.
        assert!(build_table(std::slice::from_ref(&la), &pa, &Declarations::default()).class(CHAT_DEFAULT).is_none());
        assert!(build_table(&[la], &pa, &Declarations::default()).class(M1).is_none());
        set_node_draining(id, false);
    }

    #[test]
    fn an_explicit_lane_entry_wins_over_the_bare_kinds_expansion_in_either_order() {
        let id = "explicit-node";
        let (node, placements) = same_lanes(id, "100.64.0.235");
        let bare = dcand(id, "vllm", None);
        let degraded_b = DeclaredCandidate { degraded: true, ..dcand(id, "vllm:b", None) };
        let other = n("explicit-other", "100.64.0.236", &[("vllm", M1)]);
        let mut placements = placements;
        placements.extend(rows(&[("explicit-other", "vllm", M1)]));
        let nodes = [node, other];
        let table = |cands: Vec<DeclaredCandidate>| build_table(&nodes, &placements, &decl(false, cands));
        let shape = |t: &ClassTable| {
            t.class("lanes").unwrap().candidates.iter().map(|c| format!("{}/{}@{}{}", c.node_id, c.backend, c.position, if c.degraded { " degraded" } else { "" })).collect::<Vec<_>>()
        };
        // Bare first: lane b is the explicit entry's, once, degraded, on its own position.
        let t = table(vec![bare.clone(), dcand("explicit-other", "vllm", None), degraded_b.clone()]);
        assert_eq!(shape(&t), [format!("{id}/vllm@0"), "explicit-other/vllm@1".to_string(), format!("{id}/vllm:b@2 degraded")]);
        // Explicit first: the same candidate, on its earlier position, and the bare entry covers no lane b.
        let t = table(vec![degraded_b.clone(), bare.clone(), dcand("explicit-other", "vllm", None)]);
        assert_eq!(shape(&t), [format!("{id}/vllm:b@0 degraded"), format!("{id}/vllm@1"), "explicit-other/vllm@2".to_string()]);
        // The explicit entry's model qualifier is the lane's expectation.
        let t = table(vec![bare, DeclaredCandidate { model: Some(M2.into()), ..dcand(id, "vllm:b", None) }]);
        let c = &t.class("lanes").unwrap().candidates;
        assert_eq!((c.len(), c[1].backend.as_str(), c[1].declared_model.as_deref(), c[1].status), (2, "vllm:b", Some(M2), CandidateStatus::Unplaced));
    }

    #[test]
    fn a_lane_key_ranks_and_filters_as_its_kind_and_a_malformed_key_is_no_engine() {
        assert_eq!(engine_rank("vllm", true), 0);
        assert_eq!(engine_rank("vllm:b", false), 0);
        assert_eq!(engine_rank("vllm-secondary", false), 0);
        assert_eq!(engine_rank("ollama", true), 1);
        assert_eq!(engine_rank("vllm:", true), 1, "a malformed key names no engine");
        let node = n("kind-lane-node", "100.64.0.220", &[("vllm:b", M1), ("vllm:", M1), ("vllm:B", M1)]);
        let t = build_table(std::slice::from_ref(&node), &[], &Declarations::default());
        let all: Vec<&str> = t.class(CHAT_DEFAULT).unwrap().candidates.iter().map(|c| c.backend.as_str()).collect();
        assert_eq!(all, ["vllm:b"], "{all:?}");
        // A lane that lists no model is `unreported` like any backend.
        let rec = json!({"id": "kind-lane-node", "running_backends": {"vllm:b": "", "vllm": M1}});
        assert_eq!(node_facts_from_kv("kind-lane-node", &rec, &[], 0.0).unreported, ["vllm:b"]);
    }

    #[test]
    fn the_touched_classes_functions_name_no_engine_on_a_backend_variable() {
        use crate::test_src::{fn_body, own_code};
        let code = own_code(include_str!("classes.rs"));
        for marker in ["fn engine_rank(", "pub fn build_table(", "fn unreported_backends(", "fn expand_declared(", "fn lanes_in_order(", "pub fn rank<'a>("] {
            let body = fn_body(&code, marker);
            for pat in ["starts_with(\"vllm", "== \"vllm", "== \"ollama", "== \"llamacpp", "!= \"vllm", "INFERENCE_TYPES.contains(&bt.as_str())", "INFERENCE_TYPES.contains(&c.backend"] {
                assert!(!body.contains(pat), "{marker} compares a backend with an engine name: {pat}");
            }
        }
        assert!(fn_body(&code, "fn engine_rank(").contains("crate::backend_key::is_vllm(backend)"));
        assert!(fn_body(&code, "pub fn build_table(").contains("crate::engine::serves_chat(bt)"));
        assert!(fn_body(&code, "fn unreported_backends(").contains("crate::engine::serves_chat(bt)"));
    }
}

/// The placement-table cache: a resolve right after a placement write or
/// removal must read the table, not the copy up to one TTL old.
#[cfg(test)]
mod placement_cache_tests {
    use super::*;

    // The cache is process-wide; these tests take turns.
    static TURN: Mutex<()> = Mutex::new(());

    fn seed(placements: Vec<PlacementRow>) {
        *cache().lock().unwrap() = Some(Cached { at: Instant::now(), decl: Declarations::default(), placements });
    }

    fn row(node: &str, backend: &str, model: &str) -> PlacementRow {
        (node.to_string(), backend.to_string(), Some(model.to_string()), "chat".to_string())
    }

    #[test]
    fn a_fresh_copy_is_served_until_a_placement_change_forgets_it() {
        let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
        seed(vec![row("node_a", "ollama", "m1")]);
        let hit = cached_copy().expect("a copy within the TTL is served");
        assert_eq!(hit.1, vec![row("node_a", "ollama", "m1")]);
        // A removed placement: the next resolve reads the table, not the copy.
        invalidate_placement_caches();
        assert!(cached_copy().is_none(), "after a removal the router does not wait out the TTL");
        // A new placement is seen the same way after a write.
        seed(vec![]);
        assert_eq!(cached_copy().expect("served").1, Vec::<PlacementRow>::new());
        invalidate_placement_caches();
        assert!(cached_copy().is_none(), "after a write the next resolve reloads");
    }

    #[test]
    fn an_expired_copy_is_not_served() {
        let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
        *cache().lock().unwrap() = Some(Cached {
            at: Instant::now().checked_sub(CACHE_TTL + Duration::from_secs(1)).expect("a past instant"),
            decl: Declarations::default(),
            placements: vec![],
        });
        assert!(cached_copy().is_none());
        invalidate_cache();
    }

    #[test]
    fn the_placement_writers_announce_the_change_after_the_commit() {
        use crate::test_src::{fn_body, own_code};
        let routes = own_code(include_str!("../routes/cluster.rs"));
        let announce = "crate::feed::changed(crate::feed::Kind::Placement, crate::feed::ANY)";
        for (marker, commit) in [
            ("async fn placement_put(", "tx.commit()"),
            ("async fn placement_delete(", "tx.commit()"),
        ] {
            let body = fn_body(&routes, marker);
            let at = body.find(announce).unwrap_or_else(|| panic!("{marker} does not announce the placement change"));
            let committed = body.find(commit).expect("the commit");
            assert!(committed < at, "{marker}: announce after the commit, not before");
            assert!(at < body.find("Ok(Json(").expect("the response"), "{marker}: announce before the response");
            assert_eq!(body.matches("crate::feed::changed(").count(), 1, "{marker}: one announcement");
        }
        let forget = fn_body(&routes, "async fn node_forget(");
        let del = forget.find("DELETE FROM noo_backend_placements WHERE node_id = $1").expect("the placement delete");
        let at = forget.find("crate::feed::changed(crate::feed::Kind::Node, crate::feed::ANY)").expect("node removal announces the change");
        assert!(del < at, "announce after the placements are deleted");
        let own = own_code(include_str!("classes.rs"));
        let both = fn_body(&own, "pub fn invalidate_placement_caches(");
        assert!(both.contains("invalidate_cache()") && both.contains("invalidate_non_chat_cache()"));
    }

    /// Every class and alias writer announces `Kind::Class` after its write
    /// has committed, and no longer calls the local invalidation itself.
    #[test]
    fn the_class_and_alias_writers_announce_the_change_after_the_write() {
        use crate::test_src::{fn_body, own_code};
        let own = own_code(include_str!("classes.rs"));
        let announce = "crate::feed::changed(crate::feed::Kind::Class, crate::feed::ANY)";
        for (marker, write) in [
            ("pub async fn save_class(", "tx.commit()"),
            ("pub async fn delete_class(", "tx.commit()"),
            ("pub async fn save_alias(", ".execute(db)"),
            ("pub async fn delete_alias(", ".execute(db)"),
        ] {
            let body = fn_body(&own, marker);
            let at = body.find(announce).unwrap_or_else(|| panic!("{marker} does not announce the class change"));
            assert!(body.find(write).expect("the write") < at, "{marker}: announce after the write");
            assert!(!body.contains("invalidate_cache()"), "{marker}: the local forget is the feed listener's job");
        }
    }

    /// A message from another process runs the default listener: the cached
    /// copy is forgotten for a placement, class or node change.
    #[test]
    fn a_placement_class_or_node_message_from_another_process_forgets_the_copy() {
        let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
        for kind in [crate::feed::Kind::Placement, crate::feed::Kind::Class, crate::feed::Kind::Node] {
            seed(vec![row("node_a", "ollama", "m1")]);
            assert!(cached_copy().is_some());
            assert!(crate::feed::hear_from_another_process(kind, crate::feed::ANY), "{} message runs the listeners", kind.as_str());
            assert!(cached_copy().is_none(), "{} message forgets the cached copy", kind.as_str());
        }
        invalidate_cache();
    }

    /// With no bus (nothing drains the queue) a change on this process still
    /// forgets this process's copy, before the call returns; so does a change
    /// whose id cannot be published.
    #[test]
    fn a_change_with_the_bus_down_or_an_unpublishable_id_still_forgets_the_local_copy() {
        let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
        seed(vec![row("node_a", "ollama", "m1")]);
        assert_eq!(crate::feed::change_here_with_no_bus(crate::feed::Kind::Placement, crate::feed::ANY), 0);
        assert!(cached_copy().is_none(), "the local copy is forgotten with no bus");
        seed(vec![row("node_a", "ollama", "m1")]);
        assert_eq!(crate::feed::change_here_with_no_bus(crate::feed::Kind::Class, "org/model alias"), 1, "the id is refused for the wire");
        assert!(cached_copy().is_none(), "the local copy is forgotten whatever the id");
    }
}
