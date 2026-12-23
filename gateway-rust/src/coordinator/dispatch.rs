// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Handing a turn to a node-hosted harness.
//!
//! The rule: a turn runs on the node that holds its model, when that node
//! has a running `harness` placement and the harness answers. Otherwise it
//! runs here, in the gateway, exactly as before. The operator arms
//! dispatch by placing a harness (`noo cluster place <node> harness
//! <model|auto>`); nothing here fires without that row.
//!
//! What crosses the bus:
//!
//! - `harness.run.<node>` — a request carrying the [`TurnRequest`]; the
//!   harness acks it (or nobody does, and the gateway runs the turn).
//! - `harness.turn.<node>.<conversation>` — the loop's events, relayed onto
//!   the caller's sink by [`crate::websocket::relay_turn`], ending with the
//!   harness's `harness_result` carrying the `CoordinatorResult`.
//!
//! The credential the harness gets is a user JWT for the turn
//! (`auth::mint_harness_jwt`), so everything it does on the rail is done
//! as the person. Unattended turns (no user — heartbeat, research) are not
//! dispatched: a harness acts as someone.

use std::time::Duration;

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::auth::Role;
use crate::state::AppState;
use crate::websocket::{relay_turn, TurnEvents, TurnSink, HARNESS_RESULT_EVENT};

use super::turn_cancel;
use super::CoordinatorResult;

/// One turn, as handed to a harness.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TurnRequest {
    pub conversation_id: String,
    pub prompt: String,
    pub channel: String,
    pub max_iterations: u32,
    #[serde(default)]
    pub model: Option<String>,
    pub user: String,
    #[serde(default)]
    pub enable_thinking: bool,
    #[serde(default)]
    pub role_prompt: Option<String>,
    /// Stream events on `harness.turn.<node>.<conversation>` (a dashboard
    /// socket is waiting) or run quietly and send only the result.
    #[serde(default)]
    pub stream: bool,
    /// The rail credential for this turn.
    pub token: String,
    /// One random id per dispatch, so the gateway can tell the harness to
    /// stop THIS turn if it abandons it (`turn_cancel`). Absent from an
    /// older gateway's request: the turn then cannot be cancelled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_id: Option<String>,
    /// The id the caller knows the conversation by, when it is not
    /// `conversation_id`: the turn's log lines name this one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shown_conversation_id: Option<String>,
}

impl TurnRequest {
    /// The id this turn's log lines name.
    pub(crate) fn shown(&self) -> &str {
        self.shown_conversation_id.as_deref().unwrap_or(&self.conversation_id)
    }

    /// The conversation the gateway resolved for this turn.
    pub(crate) fn turn_conversation(&self) -> crate::conversation_owner::TurnConversation {
        crate::conversation_owner::TurnConversation {
            shown: self.shown().to_string(),
            stored: self.conversation_id.clone(),
            account: Some(self.user.clone()),
        }
    }
}

/// The subject a node's harness takes turns on.
pub fn harness_run_subject(node: &str) -> String {
    format!("harness.run.{}", node.replace(['.', '*', '>', ' '], "_"))
}

/// A request a node's principal answers, with its reply addressed to that
/// node's own inbox prefix (`_INBOX_gw.node.<token>.<nuid>`).
///
/// `allow_responses` alone does not survive a NATS config reload (the
/// server rebuilds each connection's reply map empty on every SIGHUP), so
/// a node that took a request before a reload could not answer it. The
/// node's grant carries a static publish on exactly this prefix, and no
/// other node's (noo-cli `nats_users.rs`, i70).
pub fn node_request(nats: &async_nats::Client, node: &str, payload: Vec<u8>) -> async_nats::Request {
    async_nats::Request::new()
        .payload(payload.into())
        .inbox(crate::nats_credentials::scoped_inbox(nats, &crate::nats_credentials::node_reply_prefix(node)))
}

/// `NOO_HARNESS_DISPATCH=0` keeps every turn on the controller even
/// where a harness is placed — the operator's brake.
pub fn dispatch_enabled() -> bool {
    !matches!(std::env::var("NOO_HARNESS_DISPATCH").as_deref(), Ok("0") | Ok("false") | Ok("off"))
}

/// How long the harness has to ack a handoff before the gateway runs
/// the turn itself.
const ACK_TIMEOUT: Duration = Duration::from_secs(3);

/// How long a dispatched turn may take end to end.
pub fn turn_deadline() -> Duration {
    Duration::from_secs(
        std::env::var("NOO_HARNESS_TURN_TIMEOUT_SECS").ok().and_then(|v| v.parse().ok()).unwrap_or(900),
    )
}

/// The harness policy a node gets when nothing was said about it: the
/// cluster-wide default (`NOO_HARNESS_DEFAULT_POLICY`, a `noo_settings`
/// override or the env), `auto` when UNSET. Stamped onto a node's config
/// row when provisioning creates it, and applied to a node that has no row
/// at all.
///
/// WHY AUTO AND NOT MANUAL. A harness is not a worker pool an operator
/// sizes — dispatch requires it to be on the node that already serves the
/// task's model (`harness_node_explained`). So a node serving a chat
/// backend WITHOUT a harness does not shed load; it makes every task for
/// that model fall back to running in the gateway process, silently.
///
/// That fallback is the fragile path: an in-process run is stamped with the
/// controller's own name, so a container recreate orphans it. Five tasks
/// were sitting stale that way when this was found.
///
/// The cost the other way is small. A harness is a thin agent-loop process
/// of kind `noo` (the node-agent's own default); the model is already
/// running on that node either way, and one nobody dispatches to idles.
/// Trading a silent fallback for an idle process is the right side of that.
///
/// An operator who wants the old behaviour sets the value explicitly, and
/// `off` still means off.
pub fn harness_default_policy() -> String {
    match crate::settings::get("NOO_HARNESS_DEFAULT_POLICY") {
        Some(v) if !v.trim().is_empty() => parse_policy(Some(v.as_str())),
        // UNSET is the new-install default, and it is not the same as a
        // value that failed to parse — see `parse_policy`.
        _ => "auto".into(),
    }
}

/// `auto|manual|off`; anything else is `manual`.
///
/// A typo stays conservative on purpose. "The operator meant something and
/// mistyped it" must not resolve to the wider behaviour, so only an UNSET
/// policy takes the `auto` default — not a misspelled one.
pub fn parse_policy(v: Option<&str>) -> String {
    match v.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
        Some("auto") => "auto".into(),
        Some("off") => "off".into(),
        _ => "manual".into(),
    }
}

/// Does `node` have a harness, as the operator declared it: an explicit
/// running `harness` placement, or `harness_policy = auto` on the node's
/// config with a running chat backend to follow. `off` wins over both.
/// The same rule the desired-config route uses to tell the node agent.
///
/// `Err` when the database cannot answer. It used to read a failed query
/// as "no row" (i436): the policy became the fleet default (`auto`), so a
/// node whose operator set `off` could be dispatched to while Postgres was
/// unreachable. A caller that gets `Err` does not dispatch and says why.
pub async fn harness_effective(state: &AppState, node: &str) -> Result<bool, String> {
    let is_self = is_controller_node(node);
    let runner = is_self && self_node_runner_reported(node_record(state, node).await.as_ref(), crate::scheduler_engine::now_unix_secs());
    harness_effective_in(&state.db, node, is_self, runner).await
}

/// Does the controller's own node's agent report a harness RUNNER there, in a
/// fresh heartbeat? `host_services.harness.state` other than `absent`, from a
/// record whose `last_heartbeat` is at most [`SELF_RUNNER_HEARTBEAT_MAX_AGE_SECS`]
/// old. A missing record, field or timestamp, or a stale heartbeat, reads as
/// absent: never as present.
pub(crate) fn self_node_runner_reported(record: Option<&Value>, now: f64) -> bool {
    let Some(rec) = record else { return false };
    let age = crate::scheduler_engine::snapshot_from_kv("", rec, now).heartbeat_age_secs;
    let fresh = age.is_some_and(|a| (0.0..=SELF_RUNNER_HEARTBEAT_MAX_AGE_SECS).contains(&a));
    fresh && matches!(reported_harness_state(Some(rec)), Some(s) if s != "absent")
}

/// How old the self node's heartbeat may be for its harness report to count
/// (the worker heartbeat timeout the scheduler uses).
const SELF_RUNNER_HEARTBEAT_MAX_AGE_SECS: f64 = 120.0;

/// The harness policy as it applies to `node` (i545 #38). On the
/// controller's own node `auto` synthesises a harness only when that node's
/// agent reports a harness runner ([`self_node_runner_reported`]): provision
/// never ships the runner there (the gateway runs those turns in process), so
/// `auto` alone told the agent to run a harness it cannot, and every reconcile
/// logged `harness_kind_refused` while `noo cluster status` warned "its runner
/// \"noo-gateway\" is not installed on this node" on a fresh one-box install.
/// `auto` there then reads as `manual`: a harness placed explicitly is kept,
/// none is synthesised. `off` and `manual` are unchanged; other nodes are
/// unchanged. desired-config and dispatch both apply this, so they agree.
pub(crate) fn policy_for_node(policy: String, is_self: bool, runner_reported: bool) -> String {
    if is_self && policy == "auto" && !runner_reported {
        return "manual".into();
    }
    policy
}

async fn harness_effective_in(db: &sqlx::PgPool, node: &str, is_self: bool, runner_reported: bool) -> Result<bool, String> {
    let unread = |what: &str, e: sqlx::Error| format!("cannot read {what} for node '{node}': {e}");
    // No row is a real answer (the fleet default applies); an error is not.
    let policy: Option<String> = sqlx::query_scalar("SELECT harness_policy FROM noo_node_config WHERE node_id = $1")
        .bind(node)
        .fetch_optional(db)
        .await
        .map_err(|e| unread("its harness policy", e))?;
    let policy = policy_for_node(policy.unwrap_or_else(harness_default_policy), is_self, runner_reported);
    if policy == "off" {
        return Ok(false);
    }
    let placed: Option<String> = sqlx::query_scalar(
        "SELECT desired_state FROM noo_backend_placements WHERE node_id = $1 AND backend = 'harness'",
    )
    .bind(node)
    .fetch_optional(db)
    .await
    .map_err(|e| unread("its harness placement", e))?;
    if placed.as_deref() == Some("running") {
        return Ok(true);
    }
    if policy != "auto" || placed.is_some() {
        return Ok(false);
    }
    let chat: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM noo_backend_placements WHERE node_id = $1 AND backend <> 'harness'          AND desired_state = 'running' AND (role IS NULL OR role = '' OR role = 'chat')",
    )
    .bind(node)
    .fetch_one(db)
    .await
    .map_err(|e| unread("its chat placements", e))?;
    Ok(chat > 0)
}

/// Which node, if any, should run a turn for `model`: the node holding
/// the resolved backend, provided it has a harness ([`harness_effective`]).
pub async fn harness_node_for(state: &AppState, model: Option<&str>) -> Option<String> {
    harness_node_explained(state, model).await.ok()
}

/// The same answer, with the reason when there is none.
///
/// Both questions come off ONE derivation on purpose. A separate "why"
/// that re-derived the decision could disagree with the decision — and a
/// diagnostic that contradicts what happened is worse than no diagnostic,
/// because it is believed.
///
/// The reasons exist because "it ran in process" is invisible from the
/// outside: the task record carries the controller's container id, which
/// reads as a node nobody recognises. An operator with a GPU node, a
/// placed harness and a running service saw exactly that and concluded
/// their credentials were wrong.
pub async fn harness_node_explained(state: &AppState, model: Option<&str>) -> Result<String, String> {
    let named = model.map(|m| format!("'{m}'")).unwrap_or_else(|| "the default model".into());
    if let Some(why) = early_refusal(model, dispatch_enabled()) {
        return Err(why);
    }
    let (backend, known_node) = super::backend::resolve_backend_and_node(state, model, &[]).await.map_err(|e| {
        format!("no backend resolved for {named}: {e}")
    })?;
    // Prefer the name the resolver already had. Only a discovery offer or a
    // static backend leaves us with just an address, and only then do we
    // resolve it — refusing an ambiguous one rather than guessing (two
    // `noo_node_config` rows shared the controller's IP on 2026-09-22 and
    // the guess landed on the stale one).
    let node = match known_node {
        Some(n) => n,
        None => {
            let Some(host) = super::backend::node_from_backend_url(&backend.url) else {
                return Err(format!(
                    "{named} is served by a backend that is not on a node ({}), so there is no harness to dispatch to",
                    backend.url
                ));
            };
            resolve_node_id(state, &host).await.map_err(|why| format!("{named} is served by {host}: {why}"))?
        }
    };
    // The controller's own node is a node like any other (the controller box
    // runs a node role beside the controller role), so it takes a harness
    // like any other — but only one it has actually placed AND reports
    // running. Without that, its gateway runs the turn in process, and the
    // reason says which half is missing rather than "has no harness".
    if let Err(why) = self_node_dispatchable(state, &node).await {
        return Err(format!("{named} is served by the controller's own node ('{node}'), which runs turns in process — {why}"));
    }
    match harness_effective(state, &node).await {
        Ok(true) => {}
        Ok(false) => {
            return Err(format!(
                "node '{node}' serves {named} but has no harness: place one with `noo cluster place {node} harness`"
            ))
        }
        Err(e) => return Err(format!("{named} is served by node '{node}', but {e}, so it is not dispatched there")),
    }
    Ok(node)
}

/// The refusals that need no lookup, in order: a cloud model first (its
/// turn runs where the provider keys are: here), then the brake — here and
/// not only in `try_dispatch`, so a task (which asks
/// [`harness_node_explained`] directly) honours it too. Pure, so the order
/// is testable.
fn early_refusal(model: Option<&str>, enabled: bool) -> Option<String> {
    if let Some(m) = super::backend::model_hint(model).filter(|m| super::backend::is_cloud_model(m)) {
        return Some(format!("'{m}' is a cloud model, served by its provider from the controller — nothing to dispatch"));
    }
    if !enabled {
        return Some("NOO_HARNESS_DISPATCH=0 on the controller keeps every turn here — nothing is dispatched".into());
    }
    None
}

/// May a turn for `node` go to a harness on it, as far as the controller's
/// own node is concerned? The ONE policy for the self node, consulted by
/// [`harness_node_explained`] — which every dispatcher (chat turns via
/// [`try_dispatch`], tasks via `tasks::start`) asks.
///
/// - `Ok(false)`: `node` is not the controller's own node; this rule says
///   nothing and the ordinary harness check applies.
/// - `Ok(true)`: it is, and it is dispatchable: a `harness` placement
///   running on it (declared, or synthesised by `harness_policy: auto`) AND
///   its agent's last heartbeat reports `host_services.harness.state ==
///   "running"`.
/// - `Err(why)`: it is, and the turn runs in process; `why` names which
///   half is missing.
pub async fn self_node_dispatchable(state: &AppState, node: &str) -> Result<bool, String> {
    if !is_controller_node(node) {
        return Ok(false);
    }
    let placed = harness_effective(state, node).await?;
    let record = if placed { node_record(state, node).await } else { None };
    self_node_verdict(node, placed, record.as_ref()).map(|()| true)
}

/// The node's record as its agent last reported it (`mesh_nodes`).
pub(crate) async fn node_record(state: &AppState, node: &str) -> Option<Value> {
    let kv = state.js.get_key_value("mesh_nodes").await.ok()?;
    let raw = kv.get(node).await.ok().flatten()?;
    serde_json::from_slice(&raw).ok()
}

/// What a node's agent reports its harness doing: the heartbeat's
/// `host_services.harness.state` (`running`, `stopped`, `absent`, ...), as
/// carried onto the node record. `None` = not reported.
fn reported_harness_state(record: Option<&Value>) -> Option<&str> {
    record?.get("host_services")?.get("harness")?.get("state")?.as_str().filter(|s| !s.is_empty())
}

/// The self-node rule, pure: `placed` is [`harness_effective`] for the
/// node, `record` its heartbeat record.
fn self_node_verdict(node: &str, placed: bool, record: Option<&Value>) -> Result<(), String> {
    if !placed {
        return Err(format!(
            "no harness placed on the controller's node; place a harness on it to change that (`noo cluster place {node} harness auto`)"
        ));
    }
    match reported_harness_state(record) {
        Some("running") => Ok(()),
        st => Err(format!(
            "the controller's harness is placed but not running (host_services.harness: {}); see `noo cluster logs {node} harness`",
            st.unwrap_or("not reported")
        )),
    }
}

/// Is `node` the controller's own node?
///
/// It read `NOO_CONTROLLER_NODE_ID` / `NODE_ID` here while compose exports
/// `NOO_CONTROLLER_HOSTNAME`, so the controller never recognised itself:
/// every controller-placed turn tried the bus, waited 3 s, and fell back in
/// process. One reader now, `self_node`.
fn is_controller_node(node: &str) -> bool {
    crate::self_node::is_self_node(node)
}

/// Choose the node a backend ADDRESS belongs to, given what the registry
/// knows. Pure, so the ambiguity rule is testable without a database.
///
/// `live` is `(node_id, ip_address)` for every node in `cluster_nodes` —
/// the nodes that are actually enrolled and reporting. `configured` is
/// every `noo_node_config.node_id` sharing the address — rows that can
/// outlive the node they described. A live match wins outright. Among
/// configured-only rows, one is an answer and two is a refusal that names
/// both: guessing between a live node's row and a stale twin of it is how
/// the second dispatched turn was told the model lived on 'host8'.
pub(crate) fn choose_node_for_address(live: &[(String, String)], configured: &[String], host: &str) -> Result<String, String> {
    // Already a node id, and a live one.
    if live.iter().any(|(id, _)| id == host) {
        return Ok(host.to_string());
    }
    let live_hits: Vec<&String> = live.iter().filter(|(_, ip)| ip == host).map(|(id, _)| id).collect();
    match live_hits.as_slice() {
        [one] => return Ok((*one).clone()),
        [_, _, ..] => {
            return Err(format!(
                "address {host} is registered to more than one live node ({}) — cannot pick one",
                live_hits.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
            ))
        }
        [] => {}
    }
    match configured {
        [] => Err(format!("{host} matches no enrolled node")),
        [one] => Ok(one.clone()),
        many => Err(format!(
            "{host} matches {} node config rows and none is live ({}) — a stale row is shadowing a real node; remove it before dispatching here",
            many.len(),
            many.join(", ")
        )),
    }
}

/// Map an address or name onto a `node_id`, through the live registry
/// first. See `choose_node_for_address` for the rule.
pub async fn resolve_node_id(state: &AppState, host: &str) -> Result<String, String> {
    // An unreadable registry is the reason, never "no live node": that let a
    // lone (possibly stale) config row win, the misroute this rule prevents.
    let live: Vec<(String, String)> = crate::repo::cluster::all_nodes(&state.db)
        .await
        .map(|rows| rows.into_iter().map(|(id, ip, _)| (id, ip)).collect())
        .map_err(|e| format!("cannot read the live node registry to resolve {host}: {e}"))?;
    let configured: Vec<String> = sqlx::query_scalar(
        "SELECT node_id FROM noo_node_config WHERE node_id = $1 OR ip_address = $1 ORDER BY node_id",
    )
    .bind(host)
    .fetch_all(&state.db)
    .await
    .map_err(|e| format!("cannot read the node config to resolve {host}: {e}"))?;
    choose_node_for_address(&live, &configured, host)
}

#[cfg(test)]
mod node_choice_tests {
    use super::choose_node_for_address;

    fn live() -> Vec<(String, String)> {
        vec![("node-1".into(), "100.64.0.11".into()), ("node-2".into(), "100.64.0.12".into())]
    }

    /// The bug: two config rows share the controller's IP, one of them a
    /// stale twin. The live registry knows which is real.
    #[test]
    fn a_live_node_wins_over_a_stale_config_twin_on_the_same_address() {
        let got = choose_node_for_address(&live(), &["node-2".into(), "node2".into()], "100.64.0.12");
        assert_eq!(got.as_deref(), Ok("node-2"));
    }

    /// With NO live node on the address, two config rows is a refusal that
    /// names both — never a pick.
    #[test]
    fn two_stale_rows_and_no_live_node_is_a_named_refusal() {
        let err = choose_node_for_address(&[], &["node-2".into(), "node2".into()], "100.64.0.12").unwrap_err();
        assert!(err.contains("node2") && err.contains("node-2"), "must name both rows: {err}");
        assert!(err.contains("stale"), "must say why: {err}");
    }

    #[test]
    fn a_single_config_row_is_an_answer_and_none_is_a_refusal() {
        assert_eq!(choose_node_for_address(&[], &["node-3".into()], "100.64.0.13").as_deref(), Ok("node-3"));
        assert!(choose_node_for_address(&[], &[], "10.0.0.9").is_err());
    }

    #[test]
    fn a_live_node_id_passes_straight_through() {
        assert_eq!(choose_node_for_address(&live(), &[], "node-1").as_deref(), Ok("node-1"));
    }
}

pub async fn role_of(state: &AppState, user: &str) -> Option<Role> {
    match crate::repo::users::enabled_role(&state.db, user).await {
        Ok(role) => role.and_then(|r| r.parse().ok()),
        // Not "unknown or disabled": the role could not be read. The turn
        // still runs in process (fail closed), but the log names the cause.
        Err(e) => {
            tracing::warn!(user, error = %e, "harness dispatch: the user's role could not be read; running in process");
            None
        }
    }
}

/// The kind a harness named in its ack. A harness older than 0.6.13
/// names none, and the event then carries the node alone.
fn ack_kind(body: &Value) -> Option<String> {
    body.get("kind").and_then(|k| k.as_str()).map(str::trim).filter(|k| !k.is_empty()).map(str::to_string)
}

/// The `harness_dispatched` frame the console shows while the node runs
/// the turn.
fn dispatched_event(node: &str, kind: Option<&str>) -> Value {
    match kind {
        Some(k) => json!({"node": node, "kind": k}),
        None => json!({"node": node}),
    }
}

/// Try to run this turn on a node. `Ok(None)` = not dispatched (no
/// harness for the model's node, no user, the brake, nobody acked, or the
/// harness said its CLI never reached the model): the caller runs the turn
/// in process. `Ok(Some(result))` = the node ran it. `Err` = the node took
/// it and failed or timed out — the turn is NOT re-run here, because its
/// tools may already have executed. The one exception is the `retry_safe`
/// error (i233): a vendor CLI killed before its first model call ran no
/// tool, so the gateway runs the turn itself and the person gets an
/// answer instead of a 15-minute failure.
#[allow(clippy::too_many_arguments)]
pub async fn try_dispatch<S: TurnSink>(
    state: &AppState,
    sink: &S,
    stream: bool,
    prompt: &str,
    conversation_id: &str,
    channel: &str,
    max_iterations: u32,
    model: Option<&str>,
    user_id: Option<&str>,
    role_prompt: Option<&str>,
    enable_thinking: bool,
) -> Result<Option<CoordinatorResult>> {
    if !dispatch_enabled() {
        return Ok(None);
    }
    let Some(user) = user_id.filter(|u| !u.is_empty()) else { return Ok(None) };
    // With no model named, the turn runs on the user's saved preference; a
    // cloud preference runs in process (the keys are here), not on the node
    // that serves the default model.
    if super::backend::model_hint(model).is_none() {
        if let Some(pref) = super::backend::fetch_user_model_preference(state, user).await {
            if super::backend::is_cloud_model(&pref) {
                return Ok(None);
            }
        }
    }
    let Some(node) = harness_node_for(state, model).await else { return Ok(None) };
    let Some(live) = role_of(state, user).await else {
        tracing::warn!(user, node = %node, "harness dispatch: unknown or disabled user; running in process");
        return Ok(None);
    };
    // i538: a turn submitted under a perspective mints at min(live role,
    // the snapshot it was submitted with) — never the live role alone, which
    // would hand a `user` view's turn an operator's harness credential.
    let role = crate::perspective::snapshot_role(live, crate::perspective::current().as_ref());
    let deadline = turn_deadline();
    let Some(token) = crate::auth::mint_harness_jwt(user, role, &node, conversation_id, deadline.as_secs() + 60) else {
        tracing::warn!("harness dispatch: cannot mint a harness token (NOO_JWT_SECRET unset or insecure); running in process");
        return Ok(None);
    };

    // Subscribe BEFORE the handoff so no event can slip past.
    //
    // The subject names the node we are handing this turn to, and turns are
    // accepted only there.
    let events = TurnEvents::subscribe(&state.nats, &node, conversation_id).await?;
    let turn_id = turn_cancel::new_turn_id();
    let shown = crate::conversation_owner::shown(conversation_id);
    let req = TurnRequest {
        conversation_id: conversation_id.to_string(),
        prompt: prompt.to_string(),
        channel: channel.to_string(),
        max_iterations,
        model: model.map(str::to_string),
        user: user.to_string(),
        enable_thinking,
        role_prompt: role_prompt.map(str::to_string),
        stream,
        token,
        turn_id: Some(turn_id.clone()),
        shown_conversation_id: (shown != conversation_id).then(|| shown.clone()),
    };
    // From here the node may be running the turn. If this future is dropped
    // before the turn ends (tab closed, client gone, revoke) or the deadline
    // passes, the guard tells the node's harness to stop it. Disarmed when
    // the node refuses, has no responder, or ends the turn itself.
    let mut cancel = turn_cancel::nats_guard(turn_id, &node, state.nats.clone());
    let ack = tokio::time::timeout(
        ACK_TIMEOUT,
        // The ack comes back on THIS node's reply prefix, which its principal
        // holds a static grant on: it survives a NATS reload (i70).
        state.nats.send_request(harness_run_subject(&node), node_request(&state.nats, &node, serde_json::to_vec(&req)?)),
    )
    .await;
    let kind = match ack {
        Ok(Ok(msg)) => {
            let body: Value = serde_json::from_slice(&msg.payload).unwrap_or(Value::Null);
            if body.get("ack").and_then(|a| a.as_bool()) != Some(true) {
                tracing::warn!(node = %node, reply = %body, "harness dispatch: refused; running in process");
                cancel.disarm();
                return Ok(None);
            }
            ack_kind(&body)
        }
        Ok(Err(e)) => {
            tracing::info!(node = %node, error = %e, "harness dispatch: no responder; running in process");
            cancel.disarm();
            return Ok(None);
        }
        Err(_) => {
            tracing::info!(node = %node, "harness dispatch: no ack within {:?}; running in process", ACK_TIMEOUT);
            return Ok(None);
        }
    };
    tracing::info!(node = %node, kind = kind.as_deref().unwrap_or("?"), conversation = %super::log_conversation_id(&shown), user, stream, "harness_dispatched");
    // Say who is answering before the wait starts (i233 fix 3): a vendor
    // CLI turn can run for minutes, and a silent wait reads as a hang.
    sink.send_event("harness_dispatched", dispatched_event(&node, kind.as_deref())).await;
    // The console's phase line (#624): the node's chat backend and its
    // slots, so a turn waiting on a full node says so.
    if let Some((backend, served, slots)) = super::classes::node_chat_route(state, &node).await {
        let f = super::phase::routed(&node, &backend, model.unwrap_or(served.as_str()), slots, 0, 1, None, "harness");
        sink.send_event("phase", f).await;
    }

    // The turn's tools run on the rail, in another task, where this
    // task's approval task-locals are unset. Register where this turn came
    // from (the dashboard socket, the channel that asked) for as long as
    // it is in flight, so the rail can route approval cards back here.
    let origin = crate::routes::communication::TurnOrigin::capture();
    let _guard = crate::routes::communication::register_origin(conversation_id, origin.clone());

    let terminal = relay_turn(events, sink, deadline).await;
    // A terminal event (result or error) means the node's turn is over. No
    // terminal means the deadline passed: the guard stays armed and stops it.
    turn_cancel::disarm_on_terminal(&mut cancel, terminal.as_ref());
    // Whatever the turn's tools did NOT do, the channel pipeline reads
    // from THIS task's locals after we return: replay the remote record.
    origin.gated_record().replay();
    let terminal = terminal.ok_or_else(|| anyhow!("harness on {node} did not finish the turn within {deadline:?}"))?;
    let kind = terminal.get("type").and_then(|t| t.as_str()).unwrap_or("");
    if kind != HARNESS_RESULT_EVENT {
        let msg = terminal.get("text").and_then(|t| t.as_str()).unwrap_or("harness error");
        if crate::websocket::retry_safe(&terminal) {
            tracing::warn!(node = %node, conversation = %super::log_conversation_id(&shown), error = %msg, "harness dispatch: the node's CLI never reached its model; running the turn in process");
            return Ok(None);
        }
        return Err(anyhow!("harness on {node}: {msg}"));
    }
    let result: CoordinatorResult = serde_json::from_value(terminal.get("result").cloned().unwrap_or(json!(null)))
        .map_err(|e| anyhow!("harness on {node}: unreadable result: {e}"))?;
    Ok(Some(result))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The console names the node and kind answering (i233 fix 3). A
    /// harness older than 0.6.13 acks without a kind: the event then names
    /// the node alone rather than guessing.
    #[test]
    fn the_dispatched_event_names_node_and_kind_from_the_ack() {
        let new = json!({"ack": true, "node": "node-mac", "kind": "copilot"});
        assert_eq!(dispatched_event("node-mac", ack_kind(&new).as_deref()), json!({"node": "node-mac", "kind": "copilot"}));
        for old in [json!({"ack": true, "node": "node-mac"}), json!({"ack": true, "node": "node-mac", "kind": " "})] {
            assert_eq!(ack_kind(&old), None);
            assert_eq!(dispatched_event("node-mac", None), json!({"node": "node-mac"}));
        }
        let src = include_str!("dispatch.rs").split("mod tests").next().unwrap();
        assert!(src.contains("sink.send_event(\"harness_dispatched\", dispatched_event(&node, kind.as_deref())).await;"));
        let harness = include_str!("../harness_main.rs");
        assert!(harness.contains(r#"json!({"ack": true, "node": node, "kind": kind})"#), "the turn ack carries the kind");
    }

    #[test]
    fn turn_requests_round_trip_and_subjects_are_safe() {
        let req = TurnRequest {
            conversation_id: "c1".into(),
            prompt: "hi".into(),
            channel: "dashboard".into(),
            max_iterations: 5,
            model: None,
            user: "alice".into(),
            enable_thinking: true,
            role_prompt: None,
            stream: true,
            token: "t".into(),
            turn_id: Some("t-1".into()),
            shown_conversation_id: Some("cli-1".into()),
        };
        let back: TurnRequest = serde_json::from_value(serde_json::to_value(&req).unwrap()).unwrap();
        assert_eq!(back, req);
        assert_eq!(harness_run_subject("host8"), "harness.run.host8");
        assert_eq!(harness_run_subject("a.b c"), "harness.run.a_b_c");
    }

    #[test]
    fn policy_parses_strictly_but_an_unset_default_is_auto() {
        // `parse_policy` is UNCHANGED and still strict: a value it does not
        // recognise is `manual`, so a typo never widens behaviour.
        assert_eq!(parse_policy(Some("auto")), "auto");
        assert_eq!(parse_policy(Some(" OFF ")), "off");
        assert_eq!(parse_policy(Some("manual")), "manual");
        assert_eq!(parse_policy(Some("yes")), "manual");
        assert_eq!(parse_policy(None), "manual");

        std::env::set_var("NOO_HARNESS_DEFAULT_POLICY", "auto");
        assert_eq!(harness_default_policy(), "auto");

        // CHANGED, deliberately. This used to assert `manual`, and that
        // contract is what left a node serving a chat backend with no
        // harness — which does not shed load, because dispatch requires the
        // harness to be ON the node serving the model. It makes every task
        // for that model fall back into the gateway process, where an
        // in-process run is stamped with the controller's own name and a
        // recreate orphans it. Five tasks were stale that way.
        //
        // Only an UNSET policy takes the wide default; the strict parsing
        // above is what keeps that safe.
        std::env::remove_var("NOO_HARNESS_DEFAULT_POLICY");
        assert_eq!(harness_default_policy(), "auto");
    }

    fn record(state: &str) -> Value {
        json!({"id": "ctl", "status": "online", "host_services": {"harness": {"state": state, "runtime": "systemd"}}})
    }

    /// i83 D: the controller's own node with a running harness placement
    /// and an agent reporting it running is dispatchable like any node.
    #[test]
    fn the_self_node_with_a_placed_running_harness_is_dispatchable() {
        assert_eq!(self_node_verdict("ctl", true, Some(&record("running"))), Ok(()));
    }

    #[test]
    fn the_self_node_placed_but_not_running_stays_in_process_and_says_so() {
        for st in ["stopped", "absent"] {
            let why = self_node_verdict("ctl", true, Some(&record(st))).unwrap_err();
            assert!(why.contains("the controller's harness is placed but not running"), "{why}");
            assert!(why.contains(&format!("host_services.harness: {st}")), "{why}");
        }
        // No heartbeat record, or one with no host_services: not reported
        // is not running.
        let why = self_node_verdict("ctl", true, None).unwrap_err();
        assert!(why.contains("host_services.harness: not reported"), "{why}");
        let bare = json!({"id": "ctl", "status": "online"});
        assert!(self_node_verdict("ctl", true, Some(&bare)).is_err());
        let blank = record("");
        assert!(self_node_verdict("ctl", true, Some(&blank)).unwrap_err().contains("not reported"));
    }

    #[test]
    fn the_self_node_with_no_placement_stays_in_process_and_says_so() {
        // A running service with no placement still does not count: the
        // placement is the operator's arming of dispatch.
        let why = self_node_verdict("ctl", false, Some(&record("running"))).unwrap_err();
        assert!(why.contains("no harness placed on the controller's node"), "{why}");
        assert!(why.contains("place a harness on it to change that"), "{why}");
        assert!(why.contains("noo cluster place ctl harness"), "{why}");
    }

    /// Cloud first, then the brake; a local model with the brake off has
    /// no early refusal and goes on to the node checks (self node included).
    #[test]
    fn a_cloud_model_refuses_before_the_brake_and_the_brake_before_any_node() {
        for enabled in [true, false] {
            let why = early_refusal(Some("claude-sonnet-4"), enabled).expect("cloud stays here");
            assert!(why.contains("is a cloud model"), "{why}");
        }
        let why = early_refusal(Some("gemma-4-12b"), false).expect("the brake");
        assert!(why.contains("NOO_HARNESS_DISPATCH=0"), "{why}");
        assert_eq!(early_refusal(Some("gemma-4-12b"), true), None);
        assert_eq!(early_refusal(None, true), None);
        assert!(early_refusal(None, false).is_some());
    }

    #[test]
    fn the_brake_is_an_explicit_off() {
        std::env::remove_var("NOO_HARNESS_DISPATCH");
        assert!(dispatch_enabled());
        std::env::set_var("NOO_HARNESS_DISPATCH", "0");
        assert!(!dispatch_enabled());
        std::env::set_var("NOO_HARNESS_DISPATCH", "1");
        assert!(dispatch_enabled());
        std::env::remove_var("NOO_HARNESS_DISPATCH");
    }
}

#[cfg(test)]
mod node_address_tests {
    use super::super::backend::node_from_backend_url;

    /// The bug that kept every turn on the controller: a node backend is
    /// addressed by IP, and the host was handed straight to a lookup keyed
    /// on `node_id`. It matched nothing, which reads as "that node has no
    /// harness" — for every node, every model, always.
    ///
    /// This pins the SHAPE that made translation necessary: what comes out
    /// of a node's backend URL is an address, not a name.
    #[test]
    fn a_node_backend_url_yields_an_address_not_a_node_id() {
        let host = node_from_backend_url("http://100.64.0.11:8000/v1").expect("a host");
        assert_eq!(host, "100.64.0.11");
        assert!(
            host.parse::<std::net::IpAddr>().is_ok(),
            "a node backend is addressed by IP, so this must be translated to a node_id before any \
             node_id-keyed lookup — see resolve_node_id"
        );
    }

    /// Loopback still means "here", which is what keeps a controller-local
    /// backend from being mistaken for a node.
    #[test]
    fn loopback_is_not_a_node_address() {
        let h = node_from_backend_url("http://127.0.0.1:11434").expect("a host");
        assert!(h == "controller" || !h.contains('.'), "loopback resolved to {h}");
    }
}

#[cfg(test)]
mod harness_policy_default_tests {
    use super::parse_policy;

    #[test]
    fn the_three_real_values_round_trip() {
        assert_eq!(parse_policy(Some("auto")), "auto");
        assert_eq!(parse_policy(Some("off")), "off");
        assert_eq!(parse_policy(Some("manual")), "manual");
    }

    #[test]
    fn case_and_padding_do_not_matter() {
        assert_eq!(parse_policy(Some("  AUTO ")), "auto");
        assert_eq!(parse_policy(Some("Off")), "off");
    }

    #[test]
    fn a_typo_stays_conservative() {
        // The asymmetry that makes defaulting to `auto` safe: only an UNSET
        // policy takes the wide default. "The operator meant something and
        // mistyped it" must not resolve to the wider behaviour.
        for typo in ["atuo", "on", "yes", "true", "AUTOMATIC", ""] {
            assert_eq!(parse_policy(Some(typo)), "manual", "{typo:?}");
        }
    }

    #[test]
    fn off_is_still_off() {
        // An operator who turned harnesses off must keep them off through a
        // default change.
        assert_eq!(parse_policy(Some("off")), "off");
    }
}

#[cfg(test)]
mod harness_effective_db_error_tests {
    use super::harness_effective_in;

    /// i436: with the database unreachable, the policy read used to fail
    /// into the fleet default (`auto`), so an operator's `off` could act as
    /// `auto`. An unreadable policy is now an error, never a default.
    #[tokio::test]
    async fn an_unreachable_database_is_an_error_not_the_default_policy() {
        let db = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(300))
            .connect_lazy("postgres://nobody@127.0.0.1:1/nothing")
            .expect("lazy pool");
        let r = harness_effective_in(&db, "node-1", false, false).await;
        let e = r.expect_err("no answer from the database is not an answer");
        assert!(e.contains("cannot read its harness policy for node 'node-1'"), "{e}");
    }

    /// And the dispatcher's reason carries it, so the in-process run says why.
    #[test]
    fn the_dispatch_reason_names_the_unread_policy() {
        let src = include_str!("dispatch.rs");
        let code = &src[..src.find("mod harness_effective_db_error_tests").expect("this module")];
        assert!(code.contains("Err(e) => return Err(format!(\"{named} is served by node '{node}', but {e}"));
    }
}

/// role_of's error is logged as what it is (i460, P3: no wrong reason).
#[cfg(test)]
mod role_read_error_tests {
    #[test]
    fn an_unreadable_role_is_logged_as_unreadable_not_as_unknown() {
        let own = crate::test_src::own_code(include_str!("dispatch.rs"));
        let body = crate::test_src::fn_body(&own, "pub async fn role_of(");
        // The read is matched, not swallowed: no default chained after its
        // `.await` (the Ok arm's `r.parse().ok()` parses the role string).
        assert!(body.contains("match crate::repo::users::enabled_role(&state.db, user).await {"), "{body}");
        assert!(!body.contains(".await.ok()") && !body.contains(".await.unwrap_or"), "the read's error must not become None silently: {body}");
        let err = &body[body.find("Err(e) =>").expect("the error arm, binding the error")..];
        assert!(err.contains("the user's role could not be read"), "{err}");
    }
}
