// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC
//! The cards a vLLM placement is bound to: `noo cluster place <node> vllm
//! <model> --lane b --gpu 1`.
//!
//! The body's `gpu` is a list of selectors, each a card index (an integer) or
//! a GPU UUID (a string). They resolve against the cards the node's latest
//! heartbeat reported (`gpus`, see `routes::cluster::carry_gpus`), index to
//! UUID ONCE, at place time; the placement stores UUIDs (`gpu_devices`) and
//! the node agent receives UUIDs. The node agent stays the final judge: it
//! reads its OWN live card list and refuses what it cannot honour
//! (`gpu_device_refused:`, `gpu_count_refused:`, `gpu_device_busy:`,
//! `backend_lane_refused:` lead its refusal text). The checks here are the
//! same rules, run at place time so the operator hears it from the place
//! command and not from a node minutes later:
//!
//! - a lane is for kind `vllm` only, and a named lane names its cards;
//! - every card is on the node's card list, named once;
//! - the count of cards agrees with `GPU_COUNT` / `TENSOR_PARALLEL_SIZE`
//!   (the node derives both from the list when the env sets neither, so the
//!   gateway stores neither);
//! - two vLLM placements share a card only when both set
//!   `GPU_MEMORY_UTILIZATION` and the two sum to at most 1.0 (an unset value
//!   counts as the engine's 0.9); a vLLM placement with no cards holds card
//!   indices `0..N-1` (`GPU_COUNT`, default one card);
//! - a vLLM placement with no cards that asks for more than one GPU is not
//!   placed beside a placement pinned to cards: its cards are implicit.
//!
//! Where the two could disagree: the node's live card list (the gateway reads
//! a heartbeat that can be a few minutes old), a node workload pinned to a
//! card (the node knows it, the gateway does not), and the order in which the
//! node judges placements. The gateway refuses a placement that overlaps ANY
//! stored one, so it is never more permissive than the node on overlap; where
//! the node still refuses, the refusal is recorded on the node as a start
//! refusal and `noo cluster verify` shows it.

use serde_json::{Map, Value};

/// The node's latest record has no `gpus` list (an agent that does not report
/// cards, or a node with no NVIDIA card).
pub const NODE_REPORTS_NO_CARDS: &str = "node_reports_no_cards";
/// A selector names an index or UUID the node's card list does not hold.
pub const GPU_NOT_ON_NODE: &str = "gpu_not_on_node";
/// The same card is named twice (an index and its UUID count as twice).
pub const GPU_DUPLICATE: &str = "gpu_duplicate";
/// A `gpu` that is not a list of card indices and `GPU-...` UUIDs.
pub const GPU_SELECTOR_INVALID: &str = "gpu_selector_invalid";
/// A lane on a backend that is not kind `vllm`.
pub const LANE_NOT_VLLM: &str = "lane_not_vllm";
/// A named lane with no cards.
pub const LANE_NEEDS_GPU: &str = "lane_needs_gpu";
/// `gpu` on a backend that is not kind `vllm`.
pub const GPU_NOT_FOR_BACKEND: &str = "gpu_not_for_backend";
/// `gpu` with a cpu target.
pub const GPU_WITH_CPU_TARGET: &str = "gpu_with_cpu_target";
/// `GPU_COUNT` or `TENSOR_PARALLEL_SIZE` disagrees with the number of cards.
pub const GPU_COUNT_MISMATCH: &str = "gpu_count_mismatch";
/// A card another stored vLLM placement already holds.
pub const GPU_IN_USE: &str = "gpu_in_use";
/// A placement with no cards that asks for several GPUs, beside placements
/// pinned to cards (either one the one being placed).
pub const GPU_UNPINNED_MULTI: &str = "gpu_unpinned_multi";
/// A backend key that is not `<kind>` or `<kind>:<lane>`.
pub const BACKEND_KEY_INVALID: &str = "backend_key_invalid";
/// A placement onto a card that is lent (`noo cluster gpu hold --gpu`).
pub const GPU_HELD: &str = "gpu_held";
/// A hold or release naming cards, for a node whose agent does not take them.
pub const GPU_CARD_HOLD_UNSUPPORTED: &str = "gpu_card_hold_unsupported";

/// Every code this module answers with, for the docs and the tests.
#[allow(dead_code)] // read by the tests and by the docs check
pub const CODES: &[&str] = &[
    NODE_REPORTS_NO_CARDS,
    GPU_NOT_ON_NODE,
    GPU_DUPLICATE,
    GPU_SELECTOR_INVALID,
    LANE_NOT_VLLM,
    LANE_NEEDS_GPU,
    GPU_NOT_FOR_BACKEND,
    GPU_WITH_CPU_TARGET,
    GPU_COUNT_MISMATCH,
    GPU_IN_USE,
    GPU_UNPINNED_MULTI,
    BACKEND_KEY_INVALID,
    GPU_HELD,
];

/// The codes only a per-card hold or release answers with, beside the
/// selector codes above (`gpu_not_on_node`, `node_reports_no_cards`,
/// `gpu_selector_invalid`, `gpu_duplicate`).
#[allow(dead_code)] // read by the tests and by the docs check
pub const HOLD_CODES: &[&str] = &[GPU_CARD_HOLD_UNSUPPORTED];

/// vLLM's default share of a card when the placement sets none.
const DEFAULT_UTIL: f64 = 0.9;
/// Float noise in a sum such as 0.5 + 0.5.
const UTIL_SLACK: f64 = 1e-9;

/// A refused ask: the machine-readable code and the sentence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub code: &'static str,
    pub msg: String,
}

fn refuse<T>(code: &'static str, msg: String) -> Result<T, Refusal> {
    Err(Refusal { code, msg })
}

/// One card selector from the body's `gpu`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selector {
    Index(u64),
    Uuid(String),
}

/// The body's `gpu` as selectors. An integer, or a string of digits, is a card
/// index; a string starting `GPU-` is a UUID. An empty list is an empty
/// selection (it clears the placement's cards).
pub fn parse_selectors(v: &Value) -> Result<Vec<Selector>, Refusal> {
    let Some(items) = v.as_array() else {
        return refuse(GPU_SELECTOR_INVALID, "gpu is a list of cards: indices (1) or GPU UUIDs (GPU-...), for example [0, 1]".into());
    };
    let mut out = Vec::new();
    for item in items {
        match item {
            Value::Number(n) => match n.as_u64() {
                Some(i) => out.push(Selector::Index(i)),
                None => return refuse(GPU_SELECTOR_INVALID, format!("gpu entry {n} is not a card index: a whole number from 0")),
            },
            Value::String(s) => {
                let s = s.trim();
                if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
                    match s.parse::<u64>() {
                        Ok(i) => out.push(Selector::Index(i)),
                        Err(_) => return refuse(GPU_SELECTOR_INVALID, format!("gpu entry {s:?} is not a card index")),
                    }
                } else if s.starts_with("GPU-") && s.len() > 4 {
                    out.push(Selector::Uuid(s.to_string()));
                } else {
                    return refuse(GPU_SELECTOR_INVALID, format!("gpu entry {s:?} is neither a card index nor a GPU UUID (GPU-...)"));
                }
            }
            other => return refuse(GPU_SELECTOR_INVALID, format!("gpu entry {other} is neither a card index nor a GPU UUID (GPU-...)")),
        }
    }
    Ok(out)
}

/// The cards the node's latest record reports: `(index, uuid)` in the order
/// reported. Empty when it reports none.
pub fn node_cards(node: &Value) -> Vec<(u64, String)> {
    node.get("gpus")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|c| Some((c.get("index")?.as_u64()?, c.get("uuid")?.as_str()?.to_string()))).collect())
        .unwrap_or_default()
}

/// Whether the node's latest record reports any card.
pub fn node_has_cards(node: &Value) -> bool {
    !node_cards(node).is_empty()
}

fn cards_text(cards: &[(u64, String)]) -> String {
    cards.iter().map(|(i, u)| format!("{i}={u}")).collect::<Vec<_>>().join(", ")
}

/// Selectors to UUIDs, in the order given. Index to UUID happens here, once.
pub fn resolve(selectors: &[Selector], node: &Value, node_id: &str) -> Result<Vec<String>, Refusal> {
    let cards = node_cards(node);
    if cards.is_empty() {
        return refuse(
            NODE_REPORTS_NO_CARDS,
            format!("{node_id} reports no GPU cards (an agent that predates card reporting, or a node with no NVIDIA card), so no card can be named: update the node's agent, or place without --lane and --gpu"),
        );
    }
    let mut out: Vec<String> = Vec::new();
    for s in selectors {
        let uuid = match s {
            Selector::Index(i) => match cards.iter().find(|(ci, _)| ci == i) {
                Some((_, u)) => u.clone(),
                None => return refuse(GPU_NOT_ON_NODE, format!("{node_id} has no card with index {i} (cards: {})", cards_text(&cards))),
            },
            Selector::Uuid(u) => match cards.iter().find(|(_, cu)| cu == u) {
                Some((_, cu)) => cu.clone(),
                None => return refuse(GPU_NOT_ON_NODE, format!("{u} is not a card on {node_id} (cards: {})", cards_text(&cards))),
            },
        };
        if out.contains(&uuid) {
            return refuse(GPU_DUPLICATE, format!("card {uuid} is named twice (an index and its UUID are the same card)"));
        }
        out.push(uuid);
    }
    Ok(out)
}

fn env_f64(env: &Map<String, Value>, key: &str) -> Option<f64> {
    match env.get(key)? {
        Value::String(s) => s.trim().parse().ok(),
        v => v.as_f64(),
    }
}

fn env_present(env: &Map<String, Value>, key: &str) -> Option<String> {
    match env.get(key)? {
        Value::String(s) => Some(s.trim().to_string()).filter(|s| !s.is_empty()),
        Value::Null => None,
        v => Some(v.to_string()),
    }
}

/// `GPU_MEMORY_UTILIZATION` when the placement sets a positive one.
fn mem_util(env: &Map<String, Value>) -> Option<f64> {
    env_f64(env, "GPU_MEMORY_UTILIZATION").filter(|v| *v > 0.0)
}

/// `backend` is `<kind>` or `<kind>:<lane>`.
pub fn check_key(backend: &str) -> Result<(), Refusal> {
    match crate::backend_key::parse(backend) {
        Ok(_) => Ok(()),
        Err(_) => refuse(
            BACKEND_KEY_INVALID,
            format!("backend '{backend}' is not an engine kind or a <kind>:<lane> key: a lane name is 1 to 12 lowercase letters or digits and is not 'secondary'"),
        ),
    }
}

/// The cards an unpinned vLLM placement is taken to hold: `GPU_COUNT` when it
/// is a whole number above one, else one card (the node agent's
/// `implicitCards`).
fn implicit_cards(env: &Map<String, Value>) -> usize {
    env_present(env, "GPU_COUNT").and_then(|s| s.parse::<usize>().ok()).filter(|n| *n > 1).unwrap_or(1)
}

/// The placement's own env asks for more than one GPU (the node agent's
/// `asksMultiGPU`).
fn asks_multi(env: &Map<String, Value>) -> bool {
    ["GPU_COUNT", "TENSOR_PARALLEL_SIZE"]
        .iter()
        .any(|k| env_present(env, k).and_then(|s| s.parse::<i64>().ok()).is_some_and(|n| n > 1))
}

/// A stored running vLLM placement, as the card-in-use rule reads it.
pub struct Peer<'a> {
    pub backend: &'a str,
    pub env: &'a Map<String, Value>,
    pub gpu_devices: &'a [String],
}

/// One placement being placed.
pub struct Ask<'a> {
    pub node_id: &'a str,
    pub backend: &'a str,
    pub desired_running: bool,
    /// The body's `gpu`, when it sent one.
    pub gpu: Option<&'a Value>,
    /// The cards this slot has stored now.
    pub stored: &'a [String],
    /// The hardware target the row will have.
    pub target: Option<&'a str>,
    /// The env the row will have.
    pub env: &'a Map<String, Value>,
}

/// Judge a placement's cards. `Ok(None)`: the placement names no cards (as
/// every placement did before lanes). `Ok(Some(uuids))`: the cards to store.
/// `node` is the node's latest record; `peers` are the OTHER stored
/// placements of the node that want to run (any may be passed; only vLLM
/// ones with another backend key are read).
pub fn plan(ask: &Ask, node: &Value, peers: &[Peer]) -> Result<Option<Vec<String>>, Refusal> {
    check_key(ask.backend)?;
    let (kind, lane) = crate::backend_key::parse(ask.backend).unwrap_or((ask.backend, None));
    let selectors = ask.gpu.map(parse_selectors).transpose()?;
    let given: &[Selector] = selectors.as_deref().unwrap_or(&[]);
    if lane.is_some() && kind != "vllm" {
        return refuse(LANE_NOT_VLLM, format!("a lane is for vllm only: '{}' is not a vllm key (vllm-secondary is a kind of its own)", ask.backend));
    }
    if !given.is_empty() && kind != "vllm" {
        return refuse(GPU_NOT_FOR_BACKEND, format!("gpu names cards for a vllm placement: {kind} does not take them"));
    }
    if !given.is_empty() && ask.target == Some("cpu") {
        return refuse(GPU_WITH_CPU_TARGET, "gpu names GPU cards and the placement's target is cpu: drop one of them".into());
    }
    let stopped_edit = !ask.desired_running && given.is_empty() && selectors.is_none();
    let needs_node = !given.is_empty() || (lane.is_some() && !stopped_edit);
    if needs_node && !node_has_cards(node) {
        return refuse(
            NODE_REPORTS_NO_CARDS,
            format!(
                "{} reports no GPU cards (an agent that predates card reporting, or a node with no NVIDIA card), so no card can be named: update the node's agent, or place without --lane and --gpu",
                ask.node_id
            ),
        );
    }
    let cards: Vec<String> = if !given.is_empty() {
        resolve(given, node, ask.node_id)?
    } else if selectors.is_some() {
        Vec::new()
    } else {
        ask.stored.to_vec()
    };
    if let Some(l) = lane {
        if cards.is_empty() {
            return refuse(
                LANE_NEEDS_GPU,
                format!("lane '{l}' names no cards: a named lane runs on the cards you give it, for example: noo cluster place {} vllm <model> --lane {l} --gpu 1", ask.node_id),
            );
        }
    }
    if kind != "vllm" || stopped_edit {
        return Ok((!cards.is_empty()).then_some(cards));
    }
    if !cards.is_empty() {
        let n = cards.len();
        for key in ["GPU_COUNT", "TENSOR_PARALLEL_SIZE"] {
            if let Some(raw) = env_present(ask.env, key) {
                if raw.parse::<usize>().ok() != Some(n) {
                    return refuse(
                        GPU_COUNT_MISMATCH,
                        format!("{key}={raw} disagrees with gpu, which names {n} card(s): drop {key} and the node derives it from the list"),
                    );
                }
            }
        }
    }
    if ask.desired_running {
        judge_peers(ask, node, &cards, peers)?;
    }
    Ok((!cards.is_empty()).then_some(cards))
}

/// The card-in-use rules of the module doc, against the other stored vLLM
/// placements. A node whose record has no cards has no peers to overlap.
fn judge_peers(ask: &Ask, node: &Value, mine: &[String], peers: &[Peer]) -> Result<(), Refusal> {
    let cards = node_cards(node);
    if cards.is_empty() {
        return Ok(());
    }
    let by_index = |i: usize| cards.iter().find(|(ci, _)| *ci as usize == i).map(|(_, u)| u.clone());
    let index_of = |u: &str| cards.iter().find(|(_, cu)| cu == u).map(|(i, _)| *i);
    let held_by = |env: &Map<String, Value>, devices: &[String]| -> Vec<String> {
        if !devices.is_empty() {
            devices.to_vec()
        } else {
            (0..implicit_cards(env)).filter_map(by_index).collect()
        }
    };
    let me = held_by(ask.env, mine);
    let i_am_pinned = !mine.is_empty();
    let (mine_util, i_set_util) = (mem_util(ask.env).unwrap_or(DEFAULT_UTIL), mem_util(ask.env).is_some());
    for q in peers {
        if !crate::backend_key::is_kind(q.backend, "vllm") || q.backend == ask.backend {
            continue;
        }
        let q_pinned = !q.gpu_devices.is_empty();
        if !i_am_pinned && q_pinned && asks_multi(ask.env) {
            return refuse(
                GPU_UNPINNED_MULTI,
                format!(
                    "{} asks for more than one GPU with no cards named while {} is pinned to named cards: its cards would be implicit and could overlap {}. Name its cards with --gpu",
                    ask.backend, q.backend, q.backend
                ),
            );
        }
        if i_am_pinned && !q_pinned && asks_multi(q.env) {
            return refuse(
                GPU_UNPINNED_MULTI,
                format!(
                    "{} uses more than one GPU with no cards named, so its cards are implicit and {} is not placed on named cards beside it. Name {}'s cards with --gpu first",
                    q.backend, ask.backend, q.backend
                ),
            );
        }
        let theirs = held_by(q.env, q.gpu_devices);
        for u in me.iter().filter(|u| theirs.contains(u)) {
            let (q_util, q_set_util) = (mem_util(q.env).unwrap_or(DEFAULT_UTIL), mem_util(q.env).is_some());
            if i_set_util && q_set_util && mine_util + q_util <= 1.0 + UTIL_SLACK {
                continue;
            }
            let at = index_of(u).map(|i| format!(" (index {i})")).unwrap_or_default();
            return refuse(
                GPU_IN_USE,
                format!(
                    "card {u}{at} is already used by {}: two vLLM placements share a card only when both set GPU_MEMORY_UTILIZATION and the two sum to at most 1.0 (unset counts as {DEFAULT_UTIL}). Name another card, or unplace {}",
                    q.backend, q.backend
                ),
            );
        }
    }
    Ok(())
}

// ── lending one card (`noo cluster gpu hold --gpu`) ──────────────────────

/// The agent advertises per-card holds in its `gpu_contention`
/// (`card_hold_capable`); an agent that predates them, and every Mac, omits it.
pub fn card_hold_capable(node: &Value) -> bool {
    node.pointer("/gpu_contention/card_hold_capable").and_then(Value::as_bool).unwrap_or(false)
}

/// The card UUIDs the node reports lent one by one (`gpu_contention.held_cards`).
pub fn held_cards(node: &Value) -> Vec<String> {
    node.pointer("/gpu_contention/held_cards")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|h| h.get("uuid").and_then(Value::as_str).map(str::to_string)).collect())
        .unwrap_or_default()
}

/// Every backend key a lent card keeps paused, from a record or an agent
/// answer: the union of `gpu_contention.held_cards[*].backends`, sorted.
pub fn held_card_backends(node: &Value) -> Vec<String> {
    let mut out: Vec<String> = node
        .pointer("/gpu_contention/held_cards")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|h| h.get("backends").and_then(Value::as_array))
        .flatten()
        .filter_map(|b| b.as_str().map(str::to_string))
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The agent's answer names every card asked as held (`held_cards`): an agent
/// that took a hold on named cards says so; one that took the ask for the whole
/// node does not.
pub fn answer_holds_cards(answer: &Value, cards: &[String]) -> bool {
    let held = held_cards(answer);
    cards.iter().all(|c| held.contains(c))
}

/// The backend keys whose cards (`gpu_contention.backend_cards`) intersect
/// `cards`, sorted: the engines a hold on those cards yields.
pub fn engines_on_cards(node: &Value, cards: &[String]) -> Vec<String> {
    let mut out: Vec<String> = node
        .pointer("/gpu_contention/backend_cards")
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .filter(|(_, v)| v.as_array().is_some_and(|a| a.iter().filter_map(Value::as_str).any(|u| cards.iter().any(|c| c == u))))
                .map(|(k, _)| k.clone())
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out
}

/// The body's `gpu` of a hold or release as card UUIDs: the selector grammar
/// and resolver of `noo cluster place --gpu`, then the agent's advertised
/// capability. The gateway never turns a per-card ask into a node-wide one:
/// a node whose agent does not take cards is refused.
pub fn plan_card_hold(gpu: &Value, node: &Value, node_id: &str) -> Result<Vec<String>, Refusal> {
    let selectors = parse_selectors(gpu)?;
    if selectors.is_empty() {
        return refuse(GPU_SELECTOR_INVALID, "gpu names the cards to lend or release: indices (1) or GPU UUIDs (GPU-...), for example [1]".into());
    }
    let cards = resolve(&selectors, node, node_id)?;
    if !card_hold_capable(node) {
        return refuse(
            GPU_CARD_HOLD_UNSUPPORTED,
            format!("{node_id}'s agent does not take a hold on single cards (an older agent, or a node with no card control): update it, or hold the whole node without --gpu"),
        );
    }
    Ok(cards)
}

/// `plan_card_hold` for a release: a card that is held but no longer on the
/// node's card list (it left the node) can still be named by its full UUID.
pub fn plan_card_release(gpu: &Value, node: &Value, node_id: &str) -> Result<Vec<String>, Refusal> {
    let have: Vec<String> = node_cards(node).into_iter().map(|(_, u)| u).collect();
    let gone: Vec<String> = held_cards(node).into_iter().filter(|u| !have.contains(u)).collect();
    if gone.is_empty() {
        return plan_card_hold(gpu, node, node_id);
    }
    let mut n = node.clone();
    let mut gpus = n.get("gpus").and_then(Value::as_array).cloned().unwrap_or_default();
    for (i, u) in gone.iter().enumerate() {
        // An index no real card has: such a card is named by its UUID only.
        gpus.push(serde_json::json!({"index": u64::MAX - i as u64, "uuid": u}));
    }
    n["gpus"] = Value::Array(gpus);
    plan_card_hold(gpu, &n, node_id)
}

/// A vLLM placement is not placed onto a lent card. The cards it asks for
/// are the pinned ones (`planned`) or, unpinned, `0..N-1` for its GPU_COUNT
/// (`env`); the cards it already occupies are `stored` (or, unpinned,
/// `prev_env`'s) while it runs, none while it is stopped. Only a card it
/// newly takes is judged: a stopped placement set running is judged on all of
/// its cards, a running one on the cards a pin or a raised count adds, and a
/// tuning edit that takes no new card passes. There is no bypass: `force`
/// passes fit verdicts, never a card. `Ok(())` when no card is lent.
#[allow(clippy::too_many_arguments)]
pub fn held_refusal(
    node: &Value,
    node_id: &str,
    backend: &str,
    desired_running: bool,
    planned: Option<&[String]>,
    stored: &[String],
    env: &Map<String, Value>,
    prev_env: Option<&Map<String, Value>>,
    was_running: bool,
) -> Result<(), Refusal> {
    let held = held_cards(node);
    if !desired_running || held.is_empty() || !crate::backend_key::is_kind(backend, "vllm") {
        return Ok(());
    }
    let cards = node_cards(node);
    let implicit = |e: &Map<String, Value>| -> Vec<String> {
        (0..implicit_cards(e)).filter_map(|i| cards.iter().find(|(ci, _)| *ci as usize == i).map(|(_, u)| u.clone())).collect()
    };
    let wants: Vec<String> = match planned {
        Some(p) if !p.is_empty() => p.to_vec(),
        _ => implicit(env),
    };
    let had: Vec<String> = match (was_running, stored.is_empty()) {
        (false, _) => Vec::new(),
        (true, false) => stored.to_vec(),
        (true, true) => prev_env.map(implicit).unwrap_or_default(),
    };
    let asked: Vec<&String> = wants.iter().filter(|u| !had.contains(u)).collect();
    if let Some(u) = asked.into_iter().find(|u| held.contains(u)) {
        let at = cards.iter().find(|(_, cu)| cu == u).map(|(i, _)| format!(" (index {i})")).unwrap_or_default();
        return refuse(
            GPU_HELD,
            format!("card {u}{at} on {node_id} is lent: {backend} is not placed on it until the hold ends (noo cluster gpu release {node_id} --gpu {u})"),
        );
    }
    Ok(())
}

/// Placements for the node agent (`desired-config`), minus the rows it must
/// not be handed:
///
/// - a named-lane row with no cards (NULL or empty, however it got that way),
///   because a lane exists only on named cards and a node that started it
///   would run it unpinned;
/// - when the node's latest record reports no cards, a row that names cards
///   (an agent that predates cards would run it on every card; one that has
///   lost its cards cannot honour it).
///
/// Nothing is deleted: a withheld row stays stored and comes back as soon as
/// it names cards (or the record reports them).
pub fn rows_for_node(rows: Vec<Value>, node_has_cards: bool) -> Vec<Value> {
    let names_cards = |r: &Value| r.get("gpu_devices").and_then(Value::as_array).is_some_and(|d| !d.is_empty());
    rows.into_iter()
        .filter(|r| {
            let lane_without_cards = r.get("lane").and_then(Value::as_str).is_some_and(|l| !l.is_empty()) && !names_cards(r);
            !lane_without_cards && (node_has_cards || !names_cards(r))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const A: &str = "GPU-00000000-0000-0000-0000-00000000000a";
    const B: &str = "GPU-00000000-0000-0000-0000-00000000000b";
    const C: &str = "GPU-00000000-0000-0000-0000-00000000000c";

    fn node() -> Value {
        json!({"gpus": [
            {"index": 0, "uuid": A, "name": "T", "vram_gb": 24.0},
            {"index": 1, "uuid": B, "name": "T", "vram_gb": 24.0},
            {"index": 2, "uuid": C, "name": "T", "vram_gb": 24.0},
        ]})
    }

    fn env(v: Value) -> Map<String, Value> {
        v.as_object().cloned().unwrap_or_default()
    }

    fn ask<'a>(backend: &'a str, gpu: Option<&'a Value>, env: &'a Map<String, Value>, stored: &'a [String]) -> Ask<'a> {
        Ask { node_id: "n1", backend, desired_running: true, gpu, stored, target: None, env }
    }

    fn code(r: Result<Option<Vec<String>>, Refusal>) -> &'static str {
        r.expect_err("a refusal").code
    }

    #[test]
    fn selectors_parse_indices_uuids_and_digit_strings() {
        assert_eq!(parse_selectors(&json!([1, "2", A])).unwrap(), vec![Selector::Index(1), Selector::Index(2), Selector::Uuid(A.into())]);
        assert_eq!(parse_selectors(&json!([])).unwrap(), vec![]);
        for bad in [json!("1"), json!({"a": 1}), json!([-1]), json!([1.5]), json!(["x"]), json!([null]), json!([""]), json!(["GPU-"])] {
            assert_eq!(parse_selectors(&bad).expect_err(&bad.to_string()).code, GPU_SELECTOR_INVALID, "{bad}");
        }
    }

    #[test]
    fn index_resolves_to_uuid_uuid_passes_through_and_mixed_keeps_order() {
        assert_eq!(resolve(&[Selector::Index(1)], &node(), "n1").unwrap(), vec![B.to_string()]);
        assert_eq!(resolve(&[Selector::Uuid(C.into())], &node(), "n1").unwrap(), vec![C.to_string()]);
        assert_eq!(
            resolve(&[Selector::Uuid(C.into()), Selector::Index(0)], &node(), "n1").unwrap(),
            vec![C.to_string(), A.to_string()]
        );
    }

    #[test]
    fn resolution_refuses_unknown_duplicate_and_no_cards() {
        assert_eq!(resolve(&[Selector::Index(7)], &node(), "n1").unwrap_err().code, GPU_NOT_ON_NODE);
        let other = "GPU-00000000-0000-0000-0000-0000000000ff";
        assert_eq!(resolve(&[Selector::Uuid(other.into())], &node(), "n1").unwrap_err().code, GPU_NOT_ON_NODE);
        assert_eq!(resolve(&[Selector::Index(1), Selector::Index(1)], &node(), "n1").unwrap_err().code, GPU_DUPLICATE);
        assert_eq!(resolve(&[Selector::Index(1), Selector::Uuid(B.into())], &node(), "n1").unwrap_err().code, GPU_DUPLICATE, "an index and its UUID are one card");
        assert_eq!(resolve(&[Selector::Index(0)], &json!({}), "n1").unwrap_err().code, NODE_REPORTS_NO_CARDS);
        assert_eq!(resolve(&[Selector::Index(0)], &json!({"gpus": []}), "n1").unwrap_err().code, NODE_REPORTS_NO_CARDS);
    }

    #[test]
    fn a_lane_with_cards_resolves_and_stores_uuids() {
        let e = env(json!({}));
        let g = json!([1]);
        assert_eq!(plan(&ask("vllm:b", Some(&g), &e, &[]), &node(), &[]).unwrap(), Some(vec![B.to_string()]));
        let g2 = json!([2, A]);
        assert_eq!(plan(&ask("vllm:b", Some(&g2), &e, &[]), &node(), &[]).unwrap(), Some(vec![C.to_string(), A.to_string()]));
    }

    #[test]
    fn the_default_lane_may_be_pinned_and_an_unpinned_one_is_untouched() {
        let e = env(json!({}));
        let g = json!([0]);
        assert_eq!(plan(&ask("vllm", Some(&g), &e, &[]), &node(), &[]).unwrap(), Some(vec![A.to_string()]));
        // No gpu, no lane, no stored cards: exactly what every placement was.
        assert_eq!(plan(&ask("vllm", None, &e, &[]), &node(), &[]).unwrap(), None);
        // ... also on a node that reports no cards, and for another engine.
        assert_eq!(plan(&ask("vllm", None, &e, &[]), &json!({}), &[]).unwrap(), None);
        assert_eq!(plan(&ask("ollama", None, &e, &[]), &json!({}), &[]).unwrap(), None);
    }

    #[test]
    fn a_stored_row_keeps_its_cards_unless_the_body_says_otherwise() {
        let e = env(json!({}));
        let stored = vec![B.to_string()];
        assert_eq!(plan(&ask("vllm:b", None, &e, &stored), &node(), &[]).unwrap(), Some(stored.clone()), "a re-place without gpu keeps them");
        let g = json!([2]);
        assert_eq!(plan(&ask("vllm:b", Some(&g), &e, &stored), &node(), &[]).unwrap(), Some(vec![C.to_string()]), "gpu replaces them");
        let clear = json!([]);
        assert_eq!(plan(&ask("vllm", Some(&clear), &e, &[B.to_string()]), &node(), &[]).unwrap(), None, "an empty list clears the default lane's cards");
        assert_eq!(code(plan(&ask("vllm:b", Some(&clear), &e, &stored), &node(), &[])), LANE_NEEDS_GPU, "but a named lane keeps naming cards");
        // A stop never needs the node's cards.
        let mut stop = ask("vllm:b", None, &e, &stored);
        stop.desired_running = false;
        assert_eq!(plan(&stop, &json!({}), &[]).unwrap(), Some(stored));
    }

    #[test]
    fn every_refusal_has_its_own_code() {
        let e = env(json!({}));
        let g = json!([1]);
        assert_eq!(code(plan(&ask("vllm:b", Some(&g), &e, &[]), &json!({}), &[])), NODE_REPORTS_NO_CARDS);
        assert_eq!(code(plan(&ask("vllm", Some(&g), &e, &[]), &json!({"gpus": []}), &[])), NODE_REPORTS_NO_CARDS);
        assert_eq!(code(plan(&ask("vllm:b", None, &e, &[]), &json!({}), &[])), NODE_REPORTS_NO_CARDS, "a lane on a node with no cards");
        let nine = json!([9]);
        assert_eq!(code(plan(&ask("vllm:b", Some(&nine), &e, &[]), &node(), &[])), GPU_NOT_ON_NODE);
        let dup = json!([1, 1]);
        assert_eq!(code(plan(&ask("vllm:b", Some(&dup), &e, &[]), &node(), &[])), GPU_DUPLICATE);
        assert_eq!(code(plan(&ask("ollama:b", Some(&g), &e, &[]), &node(), &[])), LANE_NOT_VLLM);
        assert_eq!(code(plan(&ask("vllm-secondary:b", Some(&g), &e, &[]), &node(), &[])), LANE_NOT_VLLM);
        assert_eq!(code(plan(&ask("vllm:b", None, &e, &[]), &node(), &[])), LANE_NEEDS_GPU);
        assert_eq!(code(plan(&ask("ollama", Some(&g), &e, &[]), &node(), &[])), GPU_NOT_FOR_BACKEND);
        let mut cpu = ask("vllm:b", Some(&g), &e, &[]);
        cpu.target = Some("cpu");
        assert_eq!(code(plan(&cpu, &node(), &[])), GPU_WITH_CPU_TARGET);
        let bad = json!("1");
        assert_eq!(code(plan(&ask("vllm:b", Some(&bad), &e, &[]), &node(), &[])), GPU_SELECTOR_INVALID);
        for key in ["vllm:B", "vllm:", ":b", "vllm:a:b", "vllm:secondary", "vllm:thirteenchars1"] {
            assert_eq!(code(plan(&ask(key, Some(&g), &e, &[]), &node(), &[])), BACKEND_KEY_INVALID, "{key}");
        }
        for c in CODES {
            assert!(c.chars().all(|ch| ch.is_ascii_lowercase() || ch == '_'), "{c}");
        }
        let mut sorted = CODES.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), CODES.len(), "one code per case");
    }

    #[test]
    fn the_count_must_agree_with_the_cards_and_is_derived_when_unset() {
        let two = json!([0, 1]);
        let ok = env(json!({"GPU_COUNT": "2", "TENSOR_PARALLEL_SIZE": 2}));
        assert!(plan(&ask("vllm", Some(&two), &ok, &[]), &node(), &[]).is_ok());
        let none = env(json!({}));
        assert!(plan(&ask("vllm", Some(&two), &none, &[]), &node(), &[]).is_ok(), "derived from the list");
        for bad in [json!({"GPU_COUNT": "1"}), json!({"TENSOR_PARALLEL_SIZE": "4"}), json!({"GPU_COUNT": "x"})] {
            let e = env(bad);
            assert_eq!(code(plan(&ask("vllm", Some(&two), &e, &[]), &node(), &[])), GPU_COUNT_MISMATCH);
        }
        // A blank GPU_COUNT is unset, as the node reads it.
        let blank = env(json!({"GPU_COUNT": " "}));
        assert!(plan(&ask("vllm", Some(&two), &blank, &[]), &node(), &[]).is_ok());
        // The stored cards are judged against the env too.
        let stale = env(json!({"GPU_COUNT": "3"}));
        assert_eq!(code(plan(&ask("vllm:b", None, &stale, &[B.to_string()]), &node(), &[])), GPU_COUNT_MISMATCH);
    }

    fn peer<'a>(backend: &'a str, env: &'a Map<String, Value>, devices: &'a [String]) -> Peer<'a> {
        Peer { backend, env, gpu_devices: devices }
    }

    #[test]
    fn a_card_another_placement_holds_is_in_use_unless_both_split_it() {
        let g = json!([1]);
        let unset = env(json!({}));
        let b = vec![B.to_string()];
        let held = peer("vllm:c", &unset, &b);
        let err = plan(&ask("vllm:b", Some(&g), &unset, &[]), &node(), &[held]).unwrap_err();
        assert_eq!(err.code, GPU_IN_USE);
        assert!(err.msg.contains("vllm:c") && err.msg.contains(B), "{}", err.msg);
        // Both set a share, and the shares fit in one card.
        let half = env(json!({"GPU_MEMORY_UTILIZATION": "0.5"}));
        let fit = peer("vllm:c", &half, &b);
        assert!(plan(&ask("vllm:b", Some(&g), &half, &[]), &node(), &[fit]).is_ok(), "0.5 + 0.5 shares");
        // Sums over 1.0 do not.
        let big = env(json!({"GPU_MEMORY_UTILIZATION": 0.6}));
        let over = peer("vllm:c", &big, &b);
        assert_eq!(code(plan(&ask("vllm:b", Some(&g), &big, &[]), &node(), &[over])), GPU_IN_USE, "0.6 + 0.6");
        // One side unset: never shares (the engine takes 0.9).
        let only_theirs = peer("vllm:c", &half, &b);
        assert_eq!(code(plan(&ask("vllm:b", Some(&g), &unset, &[]), &node(), &[only_theirs])), GPU_IN_USE);
        let only_mine = peer("vllm:c", &unset, &b);
        assert_eq!(code(plan(&ask("vllm:b", Some(&g), &half, &[]), &node(), &[only_mine])), GPU_IN_USE);
        // Another card is free.
        let other = json!([2]);
        let held_b = peer("vllm:c", &unset, &b);
        assert!(plan(&ask("vllm:b", Some(&other), &unset, &[]), &node(), &[held_b]).is_ok());
    }

    #[test]
    fn an_unpinned_placement_holds_indices_zero_to_n_minus_one() {
        let unset = env(json!({}));
        // The default lane, unpinned, one card: holds index 0 (card A).
        let g0 = json!([0]);
        let default_lane = peer("vllm", &unset, &[]);
        let err = plan(&ask("vllm:b", Some(&g0), &unset, &[]), &node(), &[default_lane]).unwrap_err();
        assert_eq!(err.code, GPU_IN_USE);
        assert!(err.msg.contains(A));
        let g1 = json!([1]);
        assert!(plan(&ask("vllm:b", Some(&g1), &unset, &[]), &node(), &[peer("vllm", &unset, &[])]).is_ok(), "card 1 is free beside a one-card default lane");
        // GPU_COUNT=2 holds 0 and 1.
        let two = env(json!({"GPU_COUNT": "2"}));
        let two_default = peer("vllm", &two, &[]);
        assert_eq!(code(plan(&ask("vllm:b", Some(&g1), &unset, &[]), &node(), &[two_default])), GPU_UNPINNED_MULTI, "named cards beside an unpinned multi-GPU engine");
        // The new placement being the unpinned one: it takes 0 (or 0..N-1).
        let b0 = vec![A.to_string()];
        assert_eq!(code(plan(&ask("vllm", None, &unset, &[]), &node(), &[peer("vllm:b", &unset, &b0)])), GPU_IN_USE, "the default lane lands on a held card 0");
        let b1 = vec![B.to_string()];
        assert!(plan(&ask("vllm", None, &unset, &[]), &node(), &[peer("vllm:b", &unset, &b1)]).is_ok(), "card 0 is free");
        assert_eq!(code(plan(&ask("vllm", None, &two, &[]), &node(), &[peer("vllm:b", &unset, &b1)])), GPU_UNPINNED_MULTI, "unpinned multi beside a pinned lane");
        let tp = env(json!({"TENSOR_PARALLEL_SIZE": "2"}));
        assert_eq!(code(plan(&ask("vllm", None, &tp, &[]), &node(), &[peer("vllm:b", &unset, &b1)])), GPU_UNPINNED_MULTI);
    }

    #[test]
    fn this_slot_never_conflicts_with_itself_and_a_stopped_one_holds_nothing() {
        let unset = env(json!({}));
        let g = json!([1]);
        let b = vec![B.to_string()];
        // A re-place of vllm:b with the same cards: the caller passes its own row among the peers.
        assert!(plan(&ask("vllm:b", Some(&g), &unset, &b), &node(), &[peer("vllm:b", &unset, &b)]).is_ok());
        // A stopped placement is not judged against the others.
        let mut stop = ask("vllm:b", Some(&g), &unset, &[]);
        stop.desired_running = false;
        assert!(plan(&stop, &node(), &[peer("vllm:c", &unset, &b)]).is_ok());
        // Another engine's placements are not peers.
        assert!(plan(&ask("vllm:b", Some(&g), &unset, &[]), &node(), &[peer("ollama", &unset, &[])]).is_ok());
        assert!(plan(&ask("vllm:b", Some(&g), &unset, &[]), &node(), &[peer("vllm-secondary", &unset, &b)]).is_ok(), "vllm-secondary is a kind of its own");
    }

    #[test]
    fn a_node_with_no_cards_is_not_handed_a_row_that_names_cards() {
        let rows = vec![
            json!({"backend": "vllm", "model": "m"}),
            json!({"backend": "vllm:b", "model": "m", "gpu_devices": [A]}),
            json!({"backend": "ollama", "gpu_devices": []}),
        ];
        let kept: Vec<_> = rows_for_node(rows.clone(), false).iter().map(|r| r["backend"].as_str().unwrap().to_string()).collect();
        assert_eq!(kept, ["vllm", "ollama"]);
        assert_eq!(rows_for_node(rows.clone(), true), rows, "a node that reports cards gets every row");
    }

    #[test]
    fn a_named_lane_row_with_no_cards_is_never_handed_to_a_node() {
        let rows = vec![
            json!({"backend": "vllm", "model": "m"}),
            json!({"backend": "vllm:b", "lane": "b", "model": "m"}),
            json!({"backend": "vllm:c", "lane": "c", "model": "m", "gpu_devices": []}),
            json!({"backend": "vllm:d", "lane": "d", "model": "m", "gpu_devices": [A]}),
        ];
        for has_cards in [true, false] {
            let kept: Vec<_> = rows_for_node(rows.clone(), has_cards).iter().map(|r| r["backend"].as_str().unwrap().to_string()).collect();
            let want: &[&str] = if has_cards { &["vllm", "vllm:d"] } else { &["vllm"] };
            assert_eq!(kept, want, "has_cards={has_cards}");
        }
    }

    // ── lending one card ──

    fn lending_node() -> Value {
        let mut n = node();
        n["gpu_contention"] = json!({
            "card_hold_capable": true,
            "backend_cards": {"vllm": [A], "vllm:b": [B], "llamacpp": [A, B]},
            "held_cards": [{"uuid": B, "backends": ["vllm:b", "llamacpp"]}],
        });
        n
    }

    #[test]
    fn a_card_hold_resolves_the_place_selectors_and_each_refusal_has_its_code() {
        let n = lending_node();
        assert_eq!(plan_card_hold(&json!([1]), &n, "node_a").unwrap(), [B]);
        assert_eq!(plan_card_hold(&json!(["0", C]), &n, "node_a").unwrap(), [A, C], "index or UUID, in the order given");
        let code = |r: Result<Vec<String>, Refusal>| r.unwrap_err().code;
        assert_eq!(code(plan_card_hold(&json!([9]), &n, "node_a")), GPU_NOT_ON_NODE);
        assert_eq!(code(plan_card_hold(&json!([1, B]), &n, "node_a")), GPU_DUPLICATE, "an index and its UUID are one card");
        assert_eq!(code(plan_card_hold(&json!("1"), &n, "node_a")), GPU_SELECTOR_INVALID);
        assert_eq!(code(plan_card_hold(&json!([]), &n, "node_a")), GPU_SELECTOR_INVALID, "an empty list never widens to the whole node");
        assert_eq!(code(plan_card_hold(&json!(["x"]), &n, "node_a")), GPU_SELECTOR_INVALID);
        assert_eq!(code(plan_card_hold(&json!([0]), &json!({"gpu_contention": {"card_hold_capable": true}}), "node_a")), NODE_REPORTS_NO_CARDS);
    }

    #[test]
    fn a_node_whose_agent_does_not_advertise_card_holds_is_refused_never_widened() {
        for gc in [json!({}), json!({"card_hold_capable": false}), json!({"state": "free"})] {
            let mut n = node();
            n["gpu_contention"] = gc;
            let r = plan_card_hold(&json!([0]), &n, "node_a").unwrap_err();
            assert_eq!(r.code, GPU_CARD_HOLD_UNSUPPORTED);
        }
        assert_eq!(plan_card_hold(&json!([0]), &node(), "node_a").unwrap_err().code, GPU_CARD_HOLD_UNSUPPORTED, "no gpu_contention at all (an older agent)");
        assert!(!card_hold_capable(&node()));
        assert!(HOLD_CODES.contains(&GPU_CARD_HOLD_UNSUPPORTED) && CODES.contains(&GPU_HELD));
    }

    #[test]
    fn the_engines_a_card_hold_yields_are_the_keys_on_those_cards_only() {
        let n = lending_node();
        assert_eq!(engines_on_cards(&n, &[B.to_string()]), ["llamacpp", "vllm:b"]);
        assert_eq!(engines_on_cards(&n, &[A.to_string()]), ["llamacpp", "vllm"]);
        assert_eq!(engines_on_cards(&n, &[C.to_string()]), Vec::<String>::new(), "a card no engine sits on yields nothing");
        assert!(engines_on_cards(&node(), &[A.to_string()]).is_empty(), "an agent that reports no backend cards");
        assert_eq!(held_cards(&n), [B]);
        assert_eq!(held_card_backends(&n), ["llamacpp", "vllm:b"]);
        assert!(held_cards(&node()).is_empty() && held_card_backends(&json!({})).is_empty());
    }

    #[test]
    fn a_held_card_that_left_the_node_is_released_by_its_uuid() {
        let mut n = lending_node();
        let gone = "GPU-00000000-0000-0000-0000-0000000000ee";
        n["gpu_contention"]["held_cards"] = json!([{"uuid": gone, "backends": []}, {"uuid": B, "backends": ["vllm:b"]}]);
        assert_eq!(plan_card_release(&json!([gone]), &n, "node_a").unwrap(), [gone]);
        assert_eq!(plan_card_release(&json!([1, gone]), &n, "node_a").unwrap(), [B, gone]);
        assert_eq!(plan_card_hold(&json!([gone]), &n, "node_a").unwrap_err().code, GPU_NOT_ON_NODE, "a hold still names cards on the node");
        assert_eq!(plan_card_release(&json!(["GPU-00000000-0000-0000-0000-0000000000dd"]), &n, "node_a").unwrap_err().code, GPU_NOT_ON_NODE, "a card that was never held");
        assert_eq!(plan_card_release(&json!([5]), &n, "node_a").unwrap_err().code, GPU_NOT_ON_NODE);
        // Nothing gone: exactly the hold's resolution.
        assert_eq!(plan_card_release(&json!([0]), &lending_node(), "node_a").unwrap(), [A]);
    }

    /// A Linux agent with a card source and no holds sends two additive keys
    /// (`card_hold_capable`, `backend_cards`) and no `held_cards`: the gateway
    /// reads that as no hold at all.
    #[test]
    fn the_additive_keys_of_a_node_with_no_holds_read_as_no_hold() {
        let mut n = node();
        n["gpu_contention"] = json!({"state": "free", "paused_backends": [], "gpu_backends": ["vllm", "vllm:b"],
            "card_hold_capable": true, "backend_cards": {"vllm": [A], "vllm:b": [B]}});
        assert!(card_hold_capable(&n) && held_cards(&n).is_empty() && held_card_backends(&n).is_empty());
        let b = [B.to_string()];
        assert!(held_refusal(&n, "node_a", "vllm:b", true, Some(&b), &[], &Map::new(), None, false).is_ok(), "no card is lent");
        assert!(crate::coordinator::classes::paused_backends_of(&n).is_empty());
    }

    #[test]
    fn a_placement_is_refused_onto_a_lent_card_and_only_when_it_would_take_it() {
        let n = lending_node();
        let e = Map::new();
        let held = |planned: Option<&[String]>, stored: &[String], running: bool, was: bool| {
            held_refusal(&n, "node_a", "vllm:b", running, planned, stored, &e, Some(&e), was).map_err(|r| r.code)
        };
        let b = [B.to_string()];
        let a = [A.to_string()];
        assert_eq!(held(Some(&b), &[], true, false), Err(GPU_HELD), "a pinned placement onto the lent card");
        assert_eq!(held(Some(&a), &[], true, false), Ok(()), "another card is free");
        assert_eq!(held(Some(&b), &b, true, true), Ok(()), "a running placement already on the card: a tuning edit takes nothing new");
        assert_eq!(held(Some(&b), &b, true, false), Err(GPU_HELD), "a STOPPED placement set running on the lent card is judged on all its cards");
        assert_eq!(held(Some(&b), &[], false, false), Ok(()), "a placement left stopped takes nothing");
        assert_eq!(held(Some(&a), &b, true, true), Ok(()), "moved off the lent card");
        // Unpinned: card 0 (free). With GPU_COUNT 2 it takes card 1 too.
        assert_eq!(held(None, &[], true, false), Ok(()));
        let two = env(json!({"GPU_COUNT": "2"}));
        let r = held_refusal(&n, "node_a", "vllm", true, None, &[], &two, None, false);
        assert_eq!(r.unwrap_err().code, GPU_HELD, "an unpinned engine of count 2 holds cards 0 and 1");
        let one = env(json!({"GPU_COUNT": "1"}));
        assert!(held_refusal(&n, "node_a", "vllm", true, None, &[], &two, Some(&two), true).is_ok(), "count unchanged on a running engine: no new card");
        assert_eq!(
            held_refusal(&n, "node_a", "vllm", true, None, &[], &two, Some(&one), true).unwrap_err().code,
            GPU_HELD,
            "raising the count of a running unpinned engine onto the lent card"
        );
        assert!(held_refusal(&n, "node_a", "vllm", true, None, &[], &one, Some(&two), true).is_ok(), "lowering it is fine");
        assert!(held_refusal(&n, "node_a", "ollama", true, None, &[], &two, None, false).is_ok(), "only vllm names cards");
        assert!(held_refusal(&node(), "node_a", "vllm:b", true, Some(&b), &[], &e, None, false).is_ok(), "no card lent");
    }
}
