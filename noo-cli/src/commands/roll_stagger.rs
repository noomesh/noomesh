// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! The roll's node stagger (noomesh-internal followup i949).
//!
//! The nodes stage stages a bundle for each node and each agent applies it,
//! and restarts, at its own next poll. On the 0.6.26 roll, node_c and node_b,
//! the two candidates of `chat-default`, restarted 29 s apart. The class had
//! node_b alone, then node_c alone, and the one call in flight to node_b had no
//! second candidate to fail over to.
//!
//! The rule: **a group never has zero serving candidates**. A group is what
//! callers fail over within, read from the gateway's own views (no new
//! endpoint):
//!
//! - a model class: the node is in that class's `routing_order` in `GET
//!   /api/cluster/model-classes` AND its candidate row there [`serves`]: the
//!   router would send it a request and get an answer (placed or available,
//!   healthy, lane serving or on demand);
//! - an embedding space (`embed:<space>`): the node is in that space's pool
//!   in `GET /api/cluster/embedding-spaces`, running and `advertising`. The
//!   embedder is on every RAG request.
//!
//! Membership alone is not serving (0.6.29-rc.4 rehearsal): a restarted
//! agent keeps its lanes until its first beat (#1424), and a candidate the
//! controller cannot reach is demoted in `routing_order`, not removed. The
//! stagger released the second node of a pair on membership, and the pair's
//! class answered nothing for 12 minutes. A staged node is back only when it
//! has applied its sha, serves again in every class it started in, and the
//! controller's reachability probe has reached its agent since it was staged
//! ([`reached_since`]).
//!
//! Before staging node N, for each group N was in at the start of the roll,
//! the candidates that serve NOW and are not staged-and-pending (staged,
//! not yet back) are counted, N excluded. N is staged when every group
//! keeps at least [`keep_for`] of them: one, or two for a group of four or
//! more, so one surprise failure does not empty it. Otherwise the roll waits
//! for a pending node to serve again, bounded: [`APPLY_BUDGET_SECS`] for it
//! to apply, then [`SERVING_BUDGET_SECS`] to serve. A group N was the only
//! candidate of cannot be protected. Such a node ([`sole_groups`]) is staged
//! after every other rail node ([`sole_last`]), so every other node rolls
//! while it still serves. With [`KEEP_SERVED`] the roll is refused instead
//! ([`Notice::refusal`]): before the stack stage, and again on the read the
//! node phase starts from, before any node is staged. The roll names it and
//! its groups up front ([`Notice`]), and when it serves again says how long those
//! groups had no candidate (from its staging until a read of the views sees it
//! serving again; [`Stagger::finish`] reads once more after the combined wait).
//!
//! A bound that is hit STOPS the node phase: N and every node after it are
//! not staged, the nodes already staged are waited for as usual, and the
//! roll says which node does not serve which group and how to resume. The
//! roll never knowingly leaves a group with nothing serving.
//! `noo upgrade --allow-unserved` stages on instead, saying so.
//!
//! The order ([`stagger_order`]) keeps two nodes of one group apart when
//! another node can sit between them, so a wait overlaps staging that other
//! node.
//!
//! Views that were read and show no serving candidate in any group are not
//! taken as "nothing to keep served" when the roll has rail nodes, or named
//! a sole server before the stack stage ([`Notice::expects_servers`]): a
//! gateway that has just restarted answers before its nodes are seen serving
//! again. The read the node phase starts from is repeated for up to
//! [`NONE_SERVING_BUDGET_SECS`] ([`first_views`]). Views still without a
//! serving candidate are said once and the roll goes on; with
//! [`KEEP_SERVED`] the roll is refused as it is for a view that cannot be
//! read, before any node is staged ([`Notice::refusal_none`]).
//!
//! A node the roll named as a sole server before the stack stage, staged
//! when the node phase's read does not show it as the only server of those
//! groups, has no gap to measure: [`Stagger::finish`] says that instead
//! (`sole_unmeasured`), so every named node that was staged gets a closing
//! line.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::Globals;
use crate::ui::{self, Glyph};

/// How long a staging waits for pending nodes to serve again, counted from
/// the first of them reporting it applied. An agent restart leaves its
/// engines running, and an image pull leaves the old engine serving until
/// the new image is in (the agent's start ensures the image before it
/// replaces the container), so a healthy node serves again within a beat
/// and one reachability probe (120 s). The bound covers the slow cases: an
/// engine recreated after a long pull over the rail (20 min on the 0.6.29-rc.4
/// rehearsal's disk), then a model load from a slow disk. 15 min.
pub(crate) const SERVING_BUDGET_SECS: u64 = 900;
/// How long a staging waits for a pending node to report applying at all.
pub(crate) const APPLY_BUDGET_SECS: u64 = 600;
/// How long the read the node phase starts from is repeated while the views
/// answer and show no serving candidate in any group: one interval of the
/// controller's reachability probe (120 s), the slowest of the signals a
/// candidate needs to read as serving after the gateway restarts.
pub(crate) const NONE_SERVING_BUDGET_SECS: u64 = 120;
const POLL_SECS: u64 = 3;
/// At most one progress line this often while a staging waits.
const PROGRESS_SECS: u64 = 60;

/// Whether a candidate row of a class (`candidates[]` in `GET
/// /api/cluster/model-classes`) is one the router sends a request to and
/// gets an answer from: placed or available (the router skips `unplaced`),
/// healthy (a fresh heartbeat, the controller's probe reaches the agent, the
/// agent does not report the engine failing: the gateway's
/// `backend_health`), and its lane serving or on demand (the lane states
/// the router ranks as answering; an agent that reports no lane state is
/// read as the router reads it, serving).
pub(crate) fn serves(cand: &Value) -> bool {
    let listed = matches!(cand["status"].as_str(), Some("placed" | "available"));
    let healthy = cand["healthy"].as_bool() == Some(true);
    let lane = cand["lane_state"].as_str().is_none_or(|s| matches!(s, "serving" | "on_demand"));
    listed && healthy && lane
}

/// Whether `node`'s candidate in class `c` (on `backend`, when the routing
/// entry names one) [`serves`].
fn serving_in(c: &Value, node: &str, backend: Option<&str>) -> bool {
    c["candidates"].as_array().into_iter().flatten().any(|k| {
        k["node_id"].as_str() == Some(node) && backend.is_none_or(|b| k["backend"].as_str() == Some(b)) && serves(k)
    })
}

/// Group -> its members serving now: every class's `routing_order` entries
/// whose candidate [`serves`], and `embed:<space>` for each embedding
/// space's pool nodes running and advertising. An unreadable view adds
/// nothing.
pub(crate) fn groups_now(classes: &Value, spaces: &Value) -> BTreeMap<String, BTreeSet<String>> {
    let mut by: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for c in classes["classes"].as_array().into_iter().flatten() {
        let Some(name) = c["name"].as_str() else { continue };
        let e = by.entry(name.to_string()).or_default();
        for x in c["routing_order"].as_array().into_iter().flatten() {
            let Some(n) = x["node_id"].as_str() else { continue };
            if serving_in(c, n, x["backend"].as_str()) {
                e.insert(n.to_string());
            }
        }
    }
    for s in spaces["spaces"].as_array().into_iter().flatten() {
        let Some(space) = s["space"].as_str() else { continue };
        let e = by.entry(format!("embed:{space}")).or_default();
        for p in s["pool"].as_array().into_iter().flatten() {
            if p["advertising"] == Value::Bool(true) && p["desired_state"].as_str() == Some("running") {
                if let Some(n) = p["node"].as_str() {
                    e.insert(n.to_string());
                }
            }
        }
    }
    by
}

/// The node records of `GET /api/cluster/nodes` (`{"nodes": [...]}` or a
/// bare array); `None` when the view is unreadable.
fn node_records(nodes: &Value) -> Option<&Vec<Value>> {
    nodes["nodes"].as_array().or_else(|| nodes.as_array())
}

/// `node`'s `inbound_checked_at` now, when its record carries one.
fn inbound_checked_at(nodes: &Value, node: &str) -> Option<String> {
    node_records(nodes)?.iter().find(|r| r["id"].as_str() == Some(node))?["inbound_checked_at"].as_str().map(str::to_string)
}

/// Whether the controller's reachability probe (the same dial the work
/// takes) has reached `node`'s agent since it was staged: `rec` is its
/// record now (`None`: not listed), `at_stage` the `inbound_checked_at` it
/// carried when it was staged. A failed probe never passes; no probe since
/// the staging does not pass yet (the probe runs every 120 s, so a node can
/// read healthy on a result from before its restart); a record that carries
/// no probe at all (no Redis, never probed) passes: there is nothing to
/// wait for.
pub(crate) fn reached_since(rec: Option<&Value>, at_stage: Option<&str>) -> bool {
    let Some(r) = rec else { return false };
    match (r["inbound"].as_str(), r["inbound_checked_at"].as_str()) {
        (Some("failed"), _) => false,
        (None, _) | (_, None) => true,
        (Some(_), Some(now)) => at_stage != Some(now),
    }
}

/// Node -> the groups it is in, from [`groups_now`].
pub(crate) fn node_groups(groups: &BTreeMap<String, BTreeSet<String>>) -> BTreeMap<String, BTreeSet<String>> {
    let mut by: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (g, ns) in groups {
        for n in ns {
            by.entry(n.clone()).or_default().insert(g.clone());
        }
    }
    by
}

/// The candidates a group keeps serving while one of them restarts: one, or
/// two for a group of four or more at the start of the roll.
pub(crate) fn keep_for(size_at_start: usize) -> usize {
    if size_at_start >= 4 { 2 } else { 1 }
}

/// A group that stops a node from being staged now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Blocked {
    pub group: String,
    /// Other candidates serving now and not pending.
    pub have: Vec<String>,
    pub need: usize,
    /// The pending candidates whose return would unblock it.
    pub pending: Vec<String>,
}

/// The groups that `node` may not leave yet. `start` is who served where
/// when the roll began (it decides the groups and their size), `now` who
/// serves now, `pending` the nodes staged and not yet back. A group `node`
/// was the only candidate of never blocks (nothing can keep it). Pure.
pub(crate) fn blocked(
    node: &str,
    start: &BTreeMap<String, BTreeSet<String>>,
    now: &BTreeMap<String, BTreeSet<String>>,
    pending: &BTreeSet<String>,
) -> Vec<Blocked> {
    let empty = BTreeSet::new();
    start
        .iter()
        .filter(|(_, members)| members.contains(node) && members.len() >= 2)
        .filter_map(|(g, members)| {
            let need = keep_for(members.len());
            let have: Vec<String> = now.get(g).unwrap_or(&empty).iter()
                .filter(|n| n.as_str() != node && !pending.contains(*n))
                .cloned()
                .collect();
            (have.len() < need).then(|| Blocked {
                group: g.clone(),
                have,
                need,
                pending: members.iter().filter(|n| pending.contains(*n)).cloned().collect(),
            })
        })
        .collect()
}

/// The groups `node` was the only candidate of at the start: no order can
/// keep them served while it restarts. Said, not waited on.
pub(crate) fn sole_groups(node: &str, start: &BTreeMap<String, BTreeSet<String>>) -> Vec<String> {
    start.iter().filter(|(_, m)| m.len() == 1 && m.contains(node)).map(|(g, _)| g.clone()).collect()
}

/// `order` with the nodes that were the only candidate of some group at the
/// start moved after every other node, each part keeping its order. Pure.
pub(crate) fn sole_last(order: Vec<String>, start: &BTreeMap<String, BTreeSet<String>>) -> Vec<String> {
    let (sole, rest): (Vec<String>, Vec<String>) = order.into_iter().partition(|n| !sole_groups(n, start).is_empty());
    rest.into_iter().chain(sole).collect()
}

/// The staging order: `names` (sorted, the roll's own order) rearranged so a
/// node never directly follows one it shares a group with while some other
/// remaining node does not. Each step takes the first remaining node (by
/// name) sharing nothing with the one just placed, else the first remaining.
/// Pure.
pub(crate) fn stagger_order(names: &[String], of: &BTreeMap<String, BTreeSet<String>>) -> Vec<String> {
    let none = BTreeSet::new();
    let mut left: Vec<String> = names.to_vec();
    let mut out: Vec<String> = Vec::with_capacity(left.len());
    while !left.is_empty() {
        let pick = match out.last() {
            None => 0,
            Some(prev) => {
                let theirs = of.get(prev).unwrap_or(&none);
                left.iter().position(|n| of.get(n).unwrap_or(&none).is_disjoint(theirs)).unwrap_or(0)
            }
        };
        out.push(left.remove(pick));
    }
    out
}

/// What a staging does after its wait.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Release {
    /// Stage the node.
    Stage,
    /// Stop the node phase: this node and every node after it are not
    /// staged. The line says which node does not serve which group, and how
    /// to resume.
    Stop(String),
}

/// What the wait reads and how it passes time. [`Live`] asks the gateway
/// and sleeps; the tests drive a fake.
pub(crate) trait Probe {
    /// The model classes, the embedding spaces and the node records, each
    /// `Null` when unreadable.
    fn views(&mut self) -> (Value, Value, Value);
    /// Whether `node` reports applying the bundle staged as `sha`.
    fn applied(&mut self, node: &str, sha: &str) -> bool;
    /// Seconds since this wait began.
    fn elapsed(&mut self) -> u64;
    /// Seconds on the roll's clock, which runs across waits.
    fn now_secs(&mut self) -> u64;
    /// Wait one poll.
    fn pause(&mut self);
}

/// The gateway and the wall clock.
struct Live<'a> {
    g: &'a Globals,
    t0: std::time::Instant,
    /// When the stagger was read: the clock behind [`Probe::now_secs`].
    origin: std::time::Instant,
}

impl Probe for Live<'_> {
    fn views(&mut self) -> (Value, Value, Value) {
        let (classes, spaces) = read_views(self.g);
        (classes, spaces, crate::http::get_json_opt(self.g, "/api/cluster/nodes", true, 15).unwrap_or(Value::Null))
    }
    fn applied(&mut self, node: &str, sha: &str) -> bool {
        applied(self.g, node, sha)
    }
    fn elapsed(&mut self) -> u64 {
        self.t0.elapsed().as_secs()
    }
    fn now_secs(&mut self) -> u64 {
        self.origin.elapsed().as_secs()
    }
    fn pause(&mut self) {
        std::thread::sleep(std::time::Duration::from_secs(POLL_SECS));
    }
}

/// Whether both views were read and no group in them has a serving member.
/// A view that could not be read is not this: it is said, and refused, as
/// unread ([`unread_views`]).
pub(crate) fn none_serving(classes: &Value, spaces: &Value) -> bool {
    unread_views(classes, spaces).is_empty() && groups_now(classes, spaces).values().all(|m| m.is_empty())
}

/// The (classes, spaces) the node phase starts from. `first` is the read
/// just made. When `expected` (the roll has nodes that should be serving:
/// [`Notice::expects_servers`]) and the views show [`none_serving`], they are
/// read again each poll until a group has a serving member, a view cannot be
/// read, or [`NONE_SERVING_BUDGET_SECS`] have passed; the last read is
/// returned either way.
fn first_views(p: &mut dyn Probe, first: (Value, Value), expected: bool) -> (Value, Value) {
    let mut views = first;
    let mut said = false;
    while expected && none_serving(&views.0, &views.1) && p.elapsed() < NONE_SERVING_BUDGET_SECS {
        if !said {
            ui::say(&ui::status_line(Glyph::Step, &format!(
                "no node is seen serving a model class or embedding space yet: reading again for up to {NONE_SERVING_BUDGET_SECS}s before the first node is staged")));
            said = true;
        }
        p.pause();
        let (classes, spaces, _) = p.views();
        views = (classes, spaces);
    }
    views
}

/// The roll's stagger state across the nodes loop.
pub(crate) struct Stagger {
    /// Group -> members serving when the roll started.
    pub start: BTreeMap<String, BTreeSet<String>>,
    /// The rail nodes in staging order, then the self node.
    pub order: Vec<String>,
    /// Staged and not yet back: node -> the sha it was staged with.
    pending: BTreeMap<String, String>,
    /// Node -> its `inbound_checked_at` when it was staged (`None`: its
    /// record carried none).
    probed_at_stage: BTreeMap<String, Option<String>>,
    /// Sole server -> the roll clock's seconds when it was staged.
    staged_at: BTreeMap<String, u64>,
    /// Node -> the groups the notice named it the only server of that
    /// `start` does not show it as the only server of.
    named_before: BTreeMap<String, Vec<String>>,
    /// The nodes of `named_before` that were staged, with those groups: no
    /// gap is measured for them, and [`Stagger::finish`] says so.
    unmeasured: BTreeMap<String, Vec<String>>,
    /// The roll clock's origin.
    origin: std::time::Instant,
    /// `--allow-unserved`: a bound that is hit stages the node anyway
    /// (said) instead of stopping the node phase.
    allow_unserved: bool,
    /// `--keep-served`: the resume commands carry it.
    pub keep_served: bool,
    /// Lines for the node report: bounds hit, groups that cannot be kept.
    pub notes: Vec<String>,
    pub json: Vec<Value>,
}

impl Stagger {
    /// `rail` is the roll's rail names (sorted); `self_node` is staged after
    /// them. [`Stagger::order`] is the order to stage in. `notice` says the
    /// sole servers it has not said yet. `None`: the roll was started with
    /// `--keep-served` and this read refuses it (said here); stage nothing.
    pub(crate) fn start(g: &Globals, rail: &[String], self_node: Option<&str>, allow_unserved: bool, notice: &mut Notice) -> Option<Stagger> {
        let t0 = std::time::Instant::now();
        let views = first_views(&mut Live { g, t0, origin: t0 }, read_views(g), notice.expects_servers(rail));
        let mut st = Stagger::begin(g, &views, rail, self_node, notice)?;
        st.allow_unserved = allow_unserved;
        Some(st)
    }

    /// [`Stagger::start`] from the (classes, spaces) already read (after
    /// [`first_views`]: views that still show no serving candidate where one
    /// is expected are said, or refuse a `--keep-served` roll).
    fn begin(g: &Globals, views: &(Value, Value), rail: &[String], self_node: Option<&str>, notice: &mut Notice) -> Option<Stagger> {
        let (classes, spaces) = views;
        let mut st = Stagger::from_views(classes, spaces, rail, self_node);
        st.keep_served = notice.keep_served;
        let seen = SoleView { sole: st.sole_servers(), unread: unread_views(classes, spaces) };
        let none = none_serving(classes, spaces) && notice.expects_servers(rail);
        if let Some(r) = notice.refusal(&seen, true).or_else(|| notice.refusal_none(none)) {
            r.print(g);
            return None;
        }
        notice.say(g, &seen);
        if none {
            notice.say_none(g);
        }
        st.carry_named(&notice.named());
        st.announce();
        Some(st)
    }

    /// `named` is every (node, group) the notice named a sole server of:
    /// those `start` does not show as that are kept, for the closing line.
    fn carry_named(&mut self, named: &[(String, String)]) {
        for (node, grp) in named {
            if !sole_groups(node, &self.start).contains(grp) {
                self.named_before.entry(node.clone()).or_default().push(grp.clone());
            }
        }
    }

    pub(crate) fn from_views(classes: &Value, spaces: &Value, rail: &[String], self_node: Option<&str>) -> Stagger {
        let start: BTreeMap<String, BTreeSet<String>> =
            groups_now(classes, spaces).into_iter().filter(|(_, m)| !m.is_empty()).collect();
        let mut order = sole_last(stagger_order(rail, &node_groups(&start)), &start);
        order.extend(self_node.map(str::to_string));
        Stagger {
            start,
            order,
            pending: BTreeMap::new(),
            probed_at_stage: BTreeMap::new(),
            staged_at: BTreeMap::new(),
            named_before: BTreeMap::new(),
            unmeasured: BTreeMap::new(),
            origin: std::time::Instant::now(),
            allow_unserved: false,
            keep_served: false,
            notes: Vec::new(),
            json: Vec::new(),
        }
    }

    /// The nodes that were the only candidate of a group at the start, with
    /// those groups, in staging order.
    pub(crate) fn sole_servers(&self) -> Vec<(String, Vec<String>)> {
        self.order.iter().map(|n| (n.clone(), sole_groups(n, &self.start))).filter(|(_, gs)| !gs.is_empty()).collect()
    }

    /// Before the node phase: one `sole` row per node that is the only server
    /// of a group. The lines a person reads are [`Notice`]'s.
    pub(crate) fn announce(&mut self) {
        for (node, groups) in self.sole_servers() {
            self.json.push(serde_json::json!({"node": node, "outcome": "sole", "groups": groups}));
        }
    }

    /// Before staging `node` without a wait: keep when the controller's
    /// probe last reached it, from its record `rec`, so that it counts as
    /// back only on a later probe ([`reached_since`]).
    pub(crate) fn note_probe(&mut self, node: &str, rec: Option<&Value>) {
        let at = rec.and_then(|r| r["inbound_checked_at"].as_str()).map(str::to_string);
        self.probed_at_stage.insert(node.to_string(), at);
    }

    /// Before staging `node`: wait (bounded) until every group it is in
    /// keeps enough other serving, not-pending candidates. [`Release::Stop`]
    /// when a bound is hit (unless `--allow-unserved`).
    pub(crate) fn before(&mut self, g: &Globals, node: &str) -> Release {
        self.wait(&mut Live { g, t0: std::time::Instant::now(), origin: self.origin }, node)
    }

    /// [`Stagger::before`] against any [`Probe`].
    pub(crate) fn wait(&mut self, p: &mut dyn Probe, node: &str) -> Release {
        let mut first_applied: Option<u64> = None;
        let mut said = false;
        let mut said_serving = false;
        let mut last_line = 0u64;
        // On a terminal the wait is ONE live line, its reason rewritten in
        // place; anywhere else the lines below print exactly as before.
        let mut live = crate::progress::Poll::live_only("");
        loop {
            let (classes, spaces, nodes) = p.views();
            let now = groups_now(&classes, &spaces);
            self.collect_returned(p, &now, &nodes);
            let pending: BTreeSet<String> = self.pending.keys().cloned().collect();
            let b = blocked(node, &self.start, &now, &pending);
            let secs = p.elapsed();
            if b.is_empty() {
                live.clear();
                if said {
                    ui::say(&ui::sub(&ui::status_line(Glyph::Ok,
                        &format!("{node}: its groups keep enough candidates after {secs}s; staging"))));
                    self.json.push(serde_json::json!({"node": node, "outcome": "waited", "secs": secs}));
                }
                self.probed_at_stage.insert(node.to_string(), inbound_checked_at(&nodes, node));
                return Release::Stage;
            }
            if !said && !live.live() {
                ui::say(&ui::sub(&ui::status_line(Glyph::Step, &format!(
                    "{node}: waiting before staging: {} (up to {APPLY_BUDGET_SECS}s for it to apply, then {SERVING_BUDGET_SECS}s to serve)",
                    describe(&b)))));
                said = true;
                last_line = secs;
            }
            if first_applied.is_none() && self.any_applied(p, &b) {
                first_applied = Some(secs);
            }
            let groups = b.iter().map(|x| x.group.as_str()).collect::<Vec<_>>().join(", ");
            let back: Vec<String> =
                b.iter().flat_map(|x| x.pending.clone()).collect::<BTreeSet<_>>().into_iter().collect();
            let back = if back.is_empty() { "no restarting node".to_string() } else { back.join(", ") };
            if live.live() {
                said = true; // the outcome line and the json row follow it
                let limit = first_applied.map_or(APPLY_BUDGET_SECS, |t| t + SERVING_BUDGET_SECS);
                live.set_msg(&format!("{node}: waiting for {groups} to be served again by {back}"));
                live.set_limit(limit);
                live.set_reason(&describe(&b));
                live.tick(secs);
            } else if first_applied.is_some() && !said_serving {
                ui::say(&ui::sub(&ui::status_line(Glyph::Step, &format!(
                    "{node}: waiting for {groups} to be served again by {back} (applied after {secs}s; up to {SERVING_BUDGET_SECS}s more to serve) …"))));
                said_serving = true;
                last_line = secs;
            } else if secs.saturating_sub(last_line) >= PROGRESS_SECS {
                let (limit, phase) = match first_applied {
                    Some(t) => (t + SERVING_BUDGET_SECS, "to serve"),
                    None => (APPLY_BUDGET_SECS, "to apply"),
                };
                ui::say(&ui::sub(&ui::status_line(Glyph::Step, &format!(
                    "{node}: still waiting after {secs}s of {limit}s ({phase}): {}", describe(&b)))));
                last_line = secs;
            }
            let over = match first_applied {
                Some(t) => secs.saturating_sub(t) >= SERVING_BUDGET_SECS,
                None => secs >= APPLY_BUDGET_SECS,
            };
            if over {
                let why = match first_applied {
                    Some(_) => format!("{back} is not serving {groups} {} min after it applied", SERVING_BUDGET_SECS / 60),
                    None => format!("{back} has not applied its bundle after {} min", APPLY_BUDGET_SECS / 60),
                };
                let blocked_json: Vec<Value> = b.iter()
                    .map(|x| serde_json::json!({"group": x.group, "have": x.have, "need": x.need, "pending": x.pending}))
                    .collect();
                live.clear();
                if self.allow_unserved {
                    let line = format!(
                        "{node}: staged after {secs}s although {why} (--allow-unserved): {}. `noo cluster class list` and `noo cluster embedding-space list` show who serves now",
                        describe(&b));
                    ui::say(&ui::sub(&ui::status_line(Glyph::Warn, &line)));
                    self.notes.push(line);
                    self.json.push(serde_json::json!({"node": node, "outcome": "bound", "secs": secs, "blocked": blocked_json}));
                    self.probed_at_stage.insert(node.to_string(), inbound_checked_at(&nodes, node));
                    return Release::Stage;
                }
                let resume = roll_command("--nodes", self.keep_served);
                // Refused beside --keep-served, so not offered there.
                let past = if self.keep_served { "" } else { "; `noo upgrade --nodes --allow-unserved` rolls on without it" };
                let line = format!(
                    "{node} not staged: {why}, and staging {node} would leave {groups} with nothing serving; the nodes after it are not rolled either. Once {back} serves again (`noo cluster class list`), `{resume}` resumes{past}");
                ui::say(&ui::sub(&ui::status_line(Glyph::Err, &line)));
                self.json.push(serde_json::json!({"node": node, "outcome": "stopped", "secs": secs, "blocked": blocked_json}));
                return Release::Stop(line);
            }
            p.pause();
        }
    }

    /// `p` was staged: it is pending until it has applied and serves again
    /// in every group it started in. The time a sole server is staged at is
    /// kept, to measure how long its groups had no candidate.
    pub(crate) fn staged(&mut self, p: &super::provision::PendingApply) {
        let at = self.origin.elapsed().as_secs();
        self.staged_at_secs(p, at);
    }

    /// [`Stagger::staged`] at `at` seconds on the roll clock.
    fn staged_at_secs(&mut self, p: &super::provision::PendingApply, at: u64) {
        if !sole_groups(&p.node, &self.start).is_empty() {
            self.staged_at.insert(p.node.clone(), at);
        }
        if let Some(groups) = self.named_before.get(&p.node) {
            self.unmeasured.insert(p.node.clone(), groups.clone());
        }
        if node_groups(&self.start).contains_key(&p.node) {
            self.pending.insert(p.node.clone(), p.sha.clone());
        }
    }

    /// Drop from `pending` every node that has applied its staged sha,
    /// serves again in every group it started in, and has been reached by
    /// the controller's probe since it was staged.
    fn collect_returned(&mut self, p: &mut dyn Probe, now: &BTreeMap<String, BTreeSet<String>>, nodes: &Value) {
        let mine = node_groups(&self.start);
        let records = node_records(nodes);
        let mut back: Vec<String> = Vec::new();
        for (n, sha) in &self.pending {
            let serving = mine.get(n).into_iter().flatten().all(|grp| now.get(grp).is_some_and(|m| m.contains(n)));
            // An unreadable node list blocks nothing (as the other views).
            let reached = records.is_none_or(|rs| reached_since(
                rs.iter().find(|r| r["id"].as_str() == Some(n.as_str())),
                self.probed_at_stage.get(n).and_then(|o| o.as_deref()),
            ));
            if serving && reached && p.applied(n, sha) {
                back.push(n.clone());
            }
        }
        for n in back {
            self.pending.remove(&n);
            let groups = sole_groups(&n, &self.start);
            if let (Some(at), false) = (self.staged_at.remove(&n), groups.is_empty()) {
                let secs = p.now_secs().saturating_sub(at);
                let list = groups.join(", ");
                self.notes.push(format!("{list}: no candidate from the staging of {n} until it was seen serving again {secs}s later"));
                self.json.push(serde_json::json!({"node": n, "outcome": "sole_gap", "groups": groups, "secs": secs}));
            }
        }
    }

    /// After the roll's combined wait: one more read of the views (no new
    /// wait), so a sole server staged last, with no staging after it to see
    /// it return, still gets its gap said. One this read does not see serving
    /// is said as not yet seen, with how long since it was staged. A staged
    /// node the notice named for groups the node phase's read did not show
    /// it as the only server of is said as not measured (no read needed).
    pub(crate) fn finish(&mut self, g: &Globals) {
        self.finish_with(&mut Live { g, t0: std::time::Instant::now(), origin: self.origin });
    }

    /// [`Stagger::finish`] against any [`Probe`].
    pub(crate) fn finish_with(&mut self, p: &mut dyn Probe) {
        if !self.staged_at.is_empty() {
            let (classes, spaces, nodes) = p.views();
            let now = groups_now(&classes, &spaces);
            self.collect_returned(p, &now, &nodes);
            let left: Vec<(String, u64)> = std::mem::take(&mut self.staged_at).into_iter().collect();
            for (n, at) in left {
                let groups = sole_groups(&n, &self.start);
                let secs = p.now_secs().saturating_sub(at);
                let list = groups.join(", ");
                self.notes.push(format!("{list}: {n} not yet seen serving it {secs}s after it was staged (`noo cluster class list`)"));
                self.json.push(serde_json::json!({"node": n, "outcome": "sole_unserved", "groups": groups, "secs": secs}));
            }
        }
        for (n, groups) in std::mem::take(&mut self.unmeasured) {
            let list = groups.join(", ");
            self.notes.push(format!("{list}: {n} was named as its only server, and was not seen as that when the node phase began, so no gap was measured (`noo cluster class list`)"));
            self.json.push(serde_json::json!({"node": n, "outcome": "sole_unmeasured", "groups": groups}));
        }
    }

    fn any_applied(&self, p: &mut dyn Probe, b: &[Blocked]) -> bool {
        b.iter().flat_map(|x| x.pending.iter()).any(|n| self.pending.get(n).is_some_and(|sha| p.applied(n, sha)))
    }
}

/// Whether `node` reports applying the bundle staged as `sha` (the status
/// route the combined wait judges).
fn applied(g: &Globals, node: &str, sha: &str) -> bool {
    crate::http::get_json_opt(g, &format!("/api/cluster/provision-bundle/{}/status", super::urlencode(node)), true, 10)
        .is_some_and(|s| s["applied_sha"].as_str() == Some(sha))
}

fn describe(b: &[Blocked]) -> String {
    b.iter()
        .map(|x| format!("{} keeps {} of the {} other candidate(s) it needs (serving: {}; restarting: {})",
            x.group, x.have.len(), x.need,
            if x.have.is_empty() { "none".into() } else { x.have.join(", ") },
            if x.pending.is_empty() { "none".into() } else { x.pending.join(", ") }))
        .collect::<Vec<_>>()
        .join("; ")
}

/// The flag that refuses a roll which would leave a group with nothing
/// serving while its only server restarts. Without it such a node is rolled
/// last, and named.
pub(crate) const KEEP_SERVED: &str = "--keep-served";

/// The command that runs a roll again: `stages` is `--all`, `--nodes`, …,
/// and `keep_served` whether the roll was started with [`KEEP_SERVED`]. Every
/// line that names a roll to resume or re-run takes it from here.
pub(crate) fn roll_command(stages: &str, keep_served: bool) -> String {
    let mut c = String::from("noo upgrade ");
    c.push_str(stages);
    if keep_served {
        c.push(' ');
        c.push_str(KEEP_SERVED);
    }
    c
}

/// The guidance after the stagger stopped the node phase: (command, why).
pub(crate) fn stop_guide(keep_served: bool) -> Vec<(String, &'static str)> {
    let mut v = vec![
        ("noo cluster class list".to_string(), "shows which candidates serve now (placed and healthy)"),
        (roll_command("--nodes", keep_served), "resumes once they serve: restages every node, the rolled ones at the release they already run"),
    ];
    if !keep_served {
        v.push(("noo upgrade --nodes --allow-unserved".to_string(), "rolls the held nodes without waiting for a serving candidate"));
    }
    v
}

/// Which nodes to be rolled are a group's only server, and what could not be
/// read to tell.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct SoleView {
    /// Node and the groups only it serves, in staging order.
    pub sole: Vec<(String, Vec<String>)>,
    /// The views that could not be read: `sole` may miss a node.
    pub unread: Vec<&'static str>,
}

/// The views without the list a group is read from, by name.
fn unread_views(classes: &Value, spaces: &Value) -> Vec<&'static str> {
    [(classes["classes"].is_array(), "model classes"), (spaces["spaces"].is_array(), "embedding spaces")]
        .into_iter()
        .filter(|(read, _)| !read)
        .map(|(_, name)| name)
        .collect()
}

/// [`SoleView`] of the nodes to be rolled (`rail`, then `self_node`) in
/// these views. Pure.
pub(crate) fn sole_view_in(classes: &Value, spaces: &Value, rail: &[String], self_node: Option<&str>) -> SoleView {
    SoleView {
        sole: Stagger::from_views(classes, spaces, rail, self_node).sole_servers(),
        unread: unread_views(classes, spaces),
    }
}

/// [`sole_view_in`] from the gateway. `rail` is `None` when the enrollments
/// could not be read: which nodes roll is then not known either.
pub(crate) fn sole_view(g: &Globals, rail: Option<&[String]>, self_node: Option<&str>) -> SoleView {
    let Some(rail) = rail else {
        return SoleView { sole: Vec::new(), unread: vec!["node enrollments"] };
    };
    let (classes, spaces) = read_views(g);
    sole_view_in(&classes, &spaces, rail, self_node)
}

/// The line that names a sole server before the roll reaches it.
pub(crate) fn sole_line(node: &str, groups: &[String]) -> String {
    let list = groups.join(", ");
    format!("{node}: the only node serving {list}; it rolls last, and {list} has no candidate while it restarts (longer if an image or model must load)")
}

/// `sole` as JSON rows: `{"node", "groups"}`.
fn sole_rows(sole: &[(String, Vec<String>)]) -> Vec<Value> {
    sole.iter().map(|(node, groups)| serde_json::json!({"node": node, "groups": groups})).collect()
}

/// What one [`Notice::take`] has to say.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct ToSay {
    /// The `!` lines.
    pub lines: Vec<String>,
    /// The command that refuses instead, once per roll.
    pub hint: Option<String>,
    /// The `--json` line.
    pub json: Option<Value>,
}

/// The up-front notice of a roll: the sole servers, each said once however
/// often the views are read (before the stack stage, then by the stagger).
/// With `--keep-served` it holds the refusal instead, for both reads.
pub(crate) struct Notice {
    /// `--all`: the stack stage runs before the node phase.
    stack: bool,
    pub keep_served: bool,
    hinted: bool,
    said: BTreeSet<(String, String)>,
    said_unread: bool,
    said_none: bool,
}

impl Notice {
    pub(crate) fn new(stack: bool, keep_served: bool) -> Notice {
        Notice { stack, keep_served, hinted: false, said: BTreeSet::new(), said_unread: false, said_none: false }
    }

    fn stages(&self) -> &'static str {
        if self.stack { "--all" } else { "--nodes" }
    }

    /// Whether the read the node phase starts from should show a serving
    /// node: the roll has rail nodes, or an earlier read named a sole
    /// server. A controller with no other node and nothing named may serve
    /// nothing at all.
    pub(crate) fn expects_servers(&self, rail: &[String]) -> bool {
        !rail.is_empty() || !self.said.is_empty()
    }

    /// Every (node, group) named so far, sorted.
    pub(crate) fn named(&self) -> Vec<(String, String)> {
        self.said.iter().cloned().collect()
    }

    /// The refusal of the read the node phase starts from when `none`: its
    /// views show no serving candidate where one is expected. `None` without
    /// `--keep-served`.
    pub(crate) fn refusal_none(&self, none: bool) -> Option<SoleRefusal> {
        if !self.keep_served || !none {
            return None;
        }
        let mut r = none_serving_refusal(&roll_command(self.stages(), false));
        self.at_node_phase(&mut r);
        Some(r)
    }

    /// Adds what has run already to a refusal made at the node phase.
    fn at_node_phase(&self, r: &mut SoleRefusal) {
        r.msg.push_str(if self.stack { "; the stack stage has already run and no node was staged" } else { "; no node was staged" });
        r.json["error"] = Value::String(r.msg.clone());
    }

    /// The line for views that show no serving candidate where one is
    /// expected, once per roll.
    pub(crate) fn take_none(&mut self) -> ToSay {
        if self.said_none {
            return ToSay::default();
        }
        self.said_none = true;
        ToSay {
            lines: vec![format!(
                "the gateway shows no node serving any model class or embedding space after {NONE_SERVING_BUDGET_SECS}s: the roll goes on, and cannot keep a model class or embedding space served while its nodes restart")],
            hint: None,
            json: Some(serde_json::json!({ "sole_servers": null, "none_serving": true })),
        }
    }

    /// [`Notice::take_none`], printed as [`Notice::say`] prints.
    pub(crate) fn say_none(&mut self, g: &Globals) {
        self.take_none().print(g);
    }

    /// Why `v` refuses this roll: `None` without `--keep-served`, else
    /// [`refusal_of`]. `node_phase`: on the read the node phase starts from,
    /// where the message also says what has run already.
    pub(crate) fn refusal(&self, v: &SoleView, node_phase: bool) -> Option<SoleRefusal> {
        if !self.keep_served {
            return None;
        }
        let mut r = refusal_of(v, &roll_command(self.stages(), false))?;
        if node_phase {
            self.at_node_phase(&mut r);
        }
        Some(r)
    }

    /// What `v` adds to what was said already.
    pub(crate) fn take(&mut self, v: &SoleView) -> ToSay {
        let mut fresh: Vec<(String, Vec<String>)> = Vec::new();
        for (node, groups) in &v.sole {
            let mut new: Vec<String> = Vec::new();
            for grp in groups {
                if self.said.insert((node.clone(), grp.clone())) {
                    new.push(grp.clone());
                }
            }
            if !new.is_empty() {
                fresh.push((node.clone(), new));
            }
        }
        let unread = !v.unread.is_empty() && !self.said_unread;
        if fresh.is_empty() && !unread {
            return ToSay::default();
        }
        let mut lines: Vec<String> = fresh.iter().map(|(n, gs)| sole_line(n, gs)).collect();
        // Null, not an empty list, when nothing is named and a view is missing.
        let rows = if fresh.is_empty() { Value::Null } else { Value::Array(sole_rows(&fresh)) };
        let mut json = serde_json::json!({ "sole_servers": rows });
        if unread {
            self.said_unread = true;
            lines.push(format!(
                "could not read the {} from the gateway: the roll goes on, and cannot tell every node that is the only server of a model class or embedding space",
                v.unread.join(" and the ")));
            json["unread"] = serde_json::json!(v.unread);
        }
        let hint = (!fresh.is_empty() && !self.keep_served && !self.hinted).then(|| roll_command(self.stages(), true));
        self.hinted |= hint.is_some();
        ToSay { lines, hint, json: Some(json) }
    }

    /// [`Notice::take`], printed: one stdout line with `--json`, else the
    /// `!` lines and the hint.
    pub(crate) fn say(&mut self, g: &Globals, v: &SoleView) {
        self.take(v).print(g);
    }
}

impl ToSay {
    /// One stdout line with `--json`, else the `!` lines and the hint.
    fn print(&self, g: &Globals) {
        if g.json {
            if let Some(j) = &self.json {
                println!("{j}");
            }
            return;
        }
        for line in &self.lines {
            ui::say(&ui::status_line(Glyph::Warn, line));
        }
        if let Some(h) = &self.hint {
            ui::guide(&[(h.as_str(), "refuses the roll instead, before anything is staged")]);
        }
    }
}

/// Why a `--keep-served` roll is refused before any node is staged: a node
/// to be rolled is a group's only server, or a view could not be read.
/// `again` is the operator's own roll command, without the flag.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct SoleRefusal {
    /// The `✗` line.
    pub msg: String,
    /// One line per node: `<node>: <groups>`.
    pub nodes: Vec<String>,
    /// The guidance: (command, why).
    pub guide: Vec<(String, String)>,
    /// The `--json` error object.
    pub json: Value,
}

/// [`SoleRefusal`] for `sole`, or `None` when no node to be rolled is a
/// group's only server. Pure.
pub(crate) fn sole_refusal(sole: &[(String, Vec<String>)], again: &str) -> Option<SoleRefusal> {
    if sole.is_empty() {
        return None;
    }
    let n = sole.len();
    let msg = if n == 1 {
        format!("roll refused ({KEEP_SERVED}): {} is the only server of {}, which would have nothing serving while it restarts", sole[0].0, sole[0].1.join(", "))
    } else {
        format!("roll refused ({KEEP_SERVED}): {n} nodes are each the only server of a model class or embedding space, which would have nothing serving while that node restarts")
    };
    let nodes: Vec<String> = sole.iter().map(|(node, groups)| format!("{node}: {}", groups.join(", "))).collect();
    let guide = vec![
        ("noo cluster class list".to_string(),
         "names the model each group serves; place it on a second node (`noo cluster place <node> <backend> <model>`) and the roll keeps it served".to_string()),
        (again.to_string(),
         format!("without {KEEP_SERVED}, rolls anyway: those nodes go last, and the roll says how long each group had no candidate")),
    ];
    let json = serde_json::json!({
        "error": msg,
        "code": "sole_server",
        "hint": again,
        "sole_servers": sole_rows(sole),
        "next": [crate::output::next_cmd("noo cluster class list", &[]), crate::output::next_cmd(again, &[])],
    });
    Some(SoleRefusal { msg, nodes, guide, json })
}

/// [`SoleRefusal`] when a view could not be read (`v.unread` names it), or
/// `None` when all were: what cannot be told is not taken as served. The sole
/// servers a readable view names are listed too. Pure.
pub(crate) fn unknown_refusal(v: &SoleView, again: &str) -> Option<SoleRefusal> {
    let unread = &v.unread;
    if unread.is_empty() {
        return None;
    }
    let msg = format!(
        "roll refused ({KEEP_SERVED}): could not read the {} from the gateway, so which nodes are the only server of a model class or embedding space is not known",
        unread.join(" and the "));
    let (status, login) = ("noo stack status", "noo auth login");
    let guide = vec![
        (status.to_string(), "shows whether the gateway is up; once it answers, run the same command again".to_string()),
        (login.to_string(), "an expired login reads the same as a gateway that does not answer".to_string()),
        (again.to_string(), format!("without {KEEP_SERVED}, rolls every node, the only server of a model class included")),
    ];
    let mut json = serde_json::json!({
        "error": msg,
        "code": "serving_unknown",
        "hint": status,
        "unread": unread,
        "next": [crate::output::next_cmd(status, &[]), crate::output::next_cmd(login, &[]), crate::output::next_cmd(again, &[])],
    });
    if !v.sole.is_empty() {
        json["sole_servers"] = Value::Array(sole_rows(&v.sole));
    }
    let nodes = v.sole.iter().map(|(node, groups)| format!("{node}: {}", groups.join(", "))).collect();
    Some(SoleRefusal { msg, nodes, guide, json })
}

/// [`SoleRefusal`] when the views were read and, after the repeated read,
/// show no serving candidate in any group where one is expected: who serves
/// what is not known, as for a view that could not be read (the same code,
/// with an empty `unread` and `none_serving`). Pure.
pub(crate) fn none_serving_refusal(again: &str) -> SoleRefusal {
    let msg = format!(
        "roll refused ({KEEP_SERVED}): the gateway shows no node serving any model class or embedding space after {NONE_SERVING_BUDGET_SECS}s, so which nodes are the only server of one is not known");
    let list = "noo cluster class list";
    let guide = vec![
        (list.to_string(), "shows which candidates serve now; once the nodes serve again, run the same command again".to_string()),
        (again.to_string(), format!("without {KEEP_SERVED}, rolls every node, the only server of a model class included")),
    ];
    let json = serde_json::json!({
        "error": msg,
        "code": "serving_unknown",
        "hint": list,
        "unread": [],
        "none_serving": true,
        "next": [crate::output::next_cmd(list, &[]), crate::output::next_cmd(again, &[])],
    });
    SoleRefusal { msg, nodes: Vec::new(), guide, json }
}

/// The refusal of a `--keep-served` roll on `v`: a view that could not be
/// read first (the list may miss a node), then a sole server. Pure.
pub(crate) fn refusal_of(v: &SoleView, again: &str) -> Option<SoleRefusal> {
    unknown_refusal(v, again).or_else(|| sole_refusal(&v.sole, again))
}

impl SoleRefusal {
    /// To stderr in every mode: one JSON object with `--json`, else the `✗`
    /// line, the nodes and the guidance. The caller then ends the roll with
    /// [`REFUSED`].
    pub(crate) fn print(&self, g: &Globals) {
        if g.json {
            eprintln!("{}", self.json);
            return;
        }
        eprintln!("{}", ui::status_line(Glyph::Err, &self.msg));
        for line in &self.nodes {
            eprintln!("    {}", ui::muted(line));
        }
        let entries: Vec<(&str, &str)> = self.guide.iter().map(|(c, w)| (c.as_str(), w.as_str())).collect();
        for line in ui::guide_lines(&entries) {
            eprintln!("{line}");
        }
    }
}

/// The exit code of a refused roll: a decision for the operator.
pub(crate) const REFUSED: i32 = crate::output::ExitCode::NeedsDecision as i32;

/// The two views a group is read from. Either may be unreadable (Null).
fn read_views(g: &Globals) -> (Value, Value) {
    (
        crate::http::get_json_opt(g, "/api/cluster/model-classes", true, 15).unwrap_or(Value::Null),
        crate::http::get_json_opt(g, "/api/cluster/embedding-spaces", true, 15).unwrap_or(Value::Null),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn classes(rows: &[(&str, &[&str])]) -> Value {
        classes_with(rows, &[])
    }
    /// `down`: (class, node) pairs listed in `routing_order` whose candidate
    /// row does not serve (unhealthy: the controller cannot reach its agent).
    fn classes_with(rows: &[(&str, &[&str])], down: &[(&str, &str)]) -> Value {
        json!({"classes": rows.iter().map(|(c, ns)| json!({
            "name": c,
            "routing_order": ns.iter().map(|n| json!({"node_id": n, "backend": "ollama"})).collect::<Vec<_>>(),
            "candidates": ns.iter().map(|n| json!({
                "node_id": n, "backend": "ollama", "model": "m", "status": "placed",
                "healthy": !down.contains(&(*c, *n)), "lane_state": "serving",
            })).collect::<Vec<_>>(),
        })).collect::<Vec<_>>()})
    }
    fn spaces(rows: &[(&str, &[(&str, bool)])]) -> Value {
        json!({"spaces": rows.iter().map(|(sp, ns)| json!({
            "space": sp, "model": "harrier",
            "pool": ns.iter().map(|(n, adv)| json!({"node": n, "backend": "ollama", "model": "harrier", "desired_state": "running", "advertising": adv})).collect::<Vec<_>>(),
        })).collect::<Vec<_>>()})
    }
    fn names(v: &[&str]) -> Vec<String> { v.iter().map(|s| s.to_string()).collect() }
    fn set(v: &[&str]) -> BTreeSet<String> { v.iter().map(|s| s.to_string()).collect() }

    /// A fleet shaped like the one the 0.6.26 roll hit: chat-default on node_b + node_c (node_c
    /// also fast, node_b also its 12B), the knowledge space on node_a, node_c,
    /// ctrl and node_d. Rail nodes sorted: node_a, node_b, node_c, node_d;
    /// ctrl is the controller's own (self) node, staged last.
    fn fleet() -> Stagger {
        Stagger::from_views(
            &classes(&[("chat-default", &["node_b", "node_c"]), ("fast", &["node_c"]), ("gemma-12b", &["node_b"])]),
            &spaces(&[("knowledge", &[("node_a", true), ("node_c", true), ("ctrl", true), ("node_d", true)])]),
            &names(&["node_a", "node_b", "node_c", "node_d"]),
            Some("ctrl"),
        )
    }

    #[test]
    fn the_order_keeps_the_two_chat_candidates_apart() {
        // Sorted, node_b and node_c (chat-default) would be adjacent. Each step
        // takes the first node sharing nothing with the one just placed:
        // node_a; node_b (nothing with node_a); node_d (nothing with node_b;
        // node_c shares chat); node_c; then the self node. node_b and node_c
        // each serve a group alone, so they move after node_a and node_d
        // (and so follow each other: the wait holds node_c until node_b serves).
        assert_eq!(fleet().order, names(&["node_a", "node_d", "node_b", "node_c", "ctrl"]));
    }

    /// Walk the fleet's roll with nobody back yet: who may go at once.
    #[test]
    fn a_group_never_drops_below_what_it_keeps() {
        let st = fleet();
        let now = st.start.clone(); // nobody has restarted yet: all still offered
        let mut pending = BTreeSet::new();
        // node_a: knowledge (4) keeps node_c, ctrl, node_d >= 2.
        assert!(blocked("node_a", &st.start, &now, &pending).is_empty());
        pending.insert("node_a".to_string());
        // node_b: chat-default (2) keeps node_c >= 1; its 12B it serves alone.
        assert!(blocked("node_b", &st.start, &now, &pending).is_empty());
        pending.insert("node_b".to_string());
        // node_d: knowledge keeps node_c, ctrl = 2: two of four go together.
        assert!(blocked("node_d", &st.start, &now, &pending).is_empty());
        pending.insert("node_d".to_string());
        // node_c: chat-default would keep nobody (node_b restarting) and
        // knowledge only ctrl (< 2): it waits, naming both.
        let b = blocked("node_c", &st.start, &now, &pending);
        assert_eq!(b.iter().map(|x| x.group.as_str()).collect::<Vec<_>>(), vec!["chat-default", "embed:knowledge"]);
        assert_eq!(b[0], Blocked { group: "chat-default".into(), have: vec![], need: 1, pending: names(&["node_b"]) });
        assert_eq!((b[1].have.clone(), b[1].need), (names(&["ctrl"]), 2));
        // node_b back, and one of node_a/node_d: node_c may go.
        pending.remove("node_b");
        pending.remove("node_a");
        assert!(blocked("node_c", &st.start, &now, &pending).is_empty());
        // ctrl after node_c (pending) with node_a back and node_d pending:
        // knowledge keeps only node_a (< 2): it waits for node_d or node_c.
        pending.insert("node_c".to_string());
        let b = blocked("ctrl", &st.start, &now, &pending);
        assert_eq!(b.len(), 1);
        assert_eq!(b[0].pending, names(&["node_c", "node_d"]));
    }

    #[test]
    fn a_candidate_that_is_not_offered_now_does_not_count() {
        let st = fleet();
        // node_b dropped out of chat-default on its own (not restarting):
        // node_c may not leave it empty.
        let mut now = st.start.clone();
        now.get_mut("chat-default").unwrap().remove("node_b");
        let b = blocked("node_c", &st.start, &now, &BTreeSet::new());
        assert_eq!(b.len(), 1);
        assert_eq!(b[0].group, "chat-default");
    }

    #[test]
    fn a_group_of_four_keeps_two_smaller_ones_keep_one() {
        assert_eq!((keep_for(2), keep_for(3), keep_for(4), keep_for(7)), (1, 1, 2, 2));
    }

    #[test]
    fn a_group_served_alone_never_blocks_and_is_named() {
        let st = fleet();
        assert!(blocked("node_b", &st.start, &st.start, &set(&["node_c"])).iter().all(|b| b.group != "gemma-12b"));
        assert_eq!(sole_groups("node_c", &st.start), names(&["fast"]));
        assert_eq!(sole_groups("node_b", &st.start), names(&["gemma-12b"]));
        assert!(sole_groups("node_a", &st.start).is_empty());
    }

    /// node_c and node_b are each the only server of a group in `fleet()`;
    /// node_a and node_d are not. They roll after node_a and node_d, the
    /// self node after everything.
    #[test]
    fn a_groups_only_server_rolls_after_every_other_node() {
        let st = fleet();
        assert_eq!(st.order, names(&["node_a", "node_d", "node_b", "node_c", "ctrl"]));
        let start = st.start.clone();
        assert_eq!(sole_last(names(&["node_b", "node_a", "node_c", "node_d"]), &start), names(&["node_a", "node_d", "node_b", "node_c"]));
        assert_eq!(sole_last(names(&["node_a", "node_d"]), &start), names(&["node_a", "node_d"]), "no sole server: unchanged");
    }

    #[test]
    fn the_self_node_stays_last_even_when_it_is_a_sole_server() {
        let st = Stagger::from_views(&classes(&[("solo", &["ctrl"]), ("pair", &["node_a", "node_b"])]), &Value::Null,
            &names(&["node_a", "node_b"]), Some("ctrl"));
        assert_eq!(st.order, names(&["node_a", "node_b", "ctrl"]));
    }

    #[test]
    fn the_start_names_each_sole_server_and_its_groups() {
        let mut st = fleet();
        assert_eq!(st.sole_servers(), vec![("node_b".to_string(), names(&["gemma-12b"])), ("node_c".to_string(), names(&["fast"]))]);
        st.announce();
        assert_eq!(st.json, vec![
            json!({"node": "node_b", "outcome": "sole", "groups": ["gemma-12b"]}),
            json!({"node": "node_c", "outcome": "sole", "groups": ["fast"]}),
        ]);
        let mut none = Stagger::from_views(&classes(PAIR), &Value::Null, &names(&["node_a", "node_b"]), None);
        none.announce();
        assert!(none.json.is_empty(), "no sole server, no row");
    }

    /// node_a is the only server of `solo`. Staged at 100 s, it is seen
    /// serving again at 160 s: the gap is the 60 s between.
    #[test]
    fn the_gap_of_a_sole_server_is_measured_from_staging_to_return() {
        let rows: &[(&str, &[&str])] = &[("solo", &["node_a"]), ("pair", &["node_a", "node_b"])];
        let serving = classes(rows);
        let down = classes_with(rows, &[("solo", "node_a")]);
        let mut st = Stagger::from_views(&serving, &Value::Null, &names(&["node_a", "node_b"]), None);
        st.staged_at_secs(&pend("node_a"), 100);
        let mut p = Fake::new(vec![down.clone(), down, serving], 30);
        p.t = 100;
        assert_eq!(st.wait(&mut p, "node_b"), Release::Stage);
        assert!(st.pending.is_empty());
        assert_eq!(st.notes, vec!["solo: no candidate from the staging of node_a until it was seen serving again 60s later".to_string()]);
        assert_eq!(st.json.iter().find(|r| r["outcome"] == "sole_gap").unwrap()["secs"], 60);
        // a node that is not a sole server records no gap
        let mut st = Stagger::from_views(&classes(PAIR), &Value::Null, &names(&["node_a", "node_b"]), None);
        st.staged_at_secs(&pend("node_a"), 0);
        let mut p = Fake::new(vec![classes(PAIR)], 30);
        st.wait(&mut p, "node_b");
        assert!(st.notes.is_empty());
    }

    /// A sole server staged last has no staging after it to see it return:
    /// the read after the combined wait says its gap, or that it does not
    /// serve yet.
    #[test]
    fn the_last_sole_server_gets_its_gap_said_after_the_combined_wait() {
        let rows: &[(&str, &[&str])] = &[("solo", &["node_a"])];
        let serving = classes(rows);
        let down = classes_with(rows, &[("solo", "node_a")]);
        let mut st = Stagger::from_views(&serving, &Value::Null, &names(&["node_a"]), None);
        st.staged_at_secs(&pend("node_a"), 10);
        let mut p = Fake::new(vec![serving.clone()], 30);
        p.t = 95;
        st.finish_with(&mut p);
        assert_eq!(st.notes, vec!["solo: no candidate from the staging of node_a until it was seen serving again 85s later".to_string()]);
        assert!(st.pending.is_empty());

        let mut st = Stagger::from_views(&serving, &Value::Null, &names(&["node_a"]), None);
        st.staged_at_secs(&pend("node_a"), 10);
        let mut p = Fake::new(vec![down], 30);
        p.t = 70;
        st.finish_with(&mut p);
        assert_eq!(st.notes, vec!["solo: node_a not yet seen serving it 60s after it was staged (`noo cluster class list`)".to_string()]);
        assert_eq!(st.json.iter().find(|r| r["outcome"] == "sole_unserved").unwrap()["secs"], 60);
    }

    /// The controller's own node is the only server of `solo`, with other
    /// nodes and as the only node: staged, its gap is said like any other's.
    #[test]
    fn the_self_nodes_gap_is_said_after_the_combined_wait() {
        let serving = classes(&[("solo", &["ctrl"]), ("chat-pair", &["node_a", "node_b"])]);
        for rail in [names(&["node_a", "node_b"]), Vec::new()] {
            let mut st = Stagger::from_views(&serving, &spaces(&[]), &rail, Some("ctrl"));
            st.staged_at_secs(&pend("ctrl"), 20);
            let mut p = Fake::new(vec![serving.clone()], 30);
            p.t = 110;
            st.finish_with(&mut p);
            assert_eq!(st.notes, vec!["solo: no candidate from the staging of ctrl until it was seen serving again 90s later".to_string()]);
            assert_eq!(st.json, vec![json!({"node": "ctrl", "outcome": "sole_gap", "groups": ["solo"], "secs": 90})]);
        }
    }

    /// The controller's own node with no other: the probe on its record from
    /// before the staging does not count as serving again, a later one does.
    #[test]
    fn the_only_node_is_back_on_a_probe_made_after_its_staging() {
        let serving = classes(&[("solo", &["ctrl"])]);
        let rec = |at: &str| json!({"id": "ctrl", "inbound": "ok", "inbound_checked_at": at});
        for (now, outcome) in [("t1", "sole_unserved"), ("t2", "sole_gap")] {
            let mut st = Stagger::from_views(&serving, &spaces(&[]), &[], Some("ctrl"));
            st.note_probe("ctrl", Some(&rec("t1")));
            st.staged_at_secs(&pend("ctrl"), 20);
            let mut p = Fake::with_nodes(vec![(serving.clone(), json!({"nodes": [rec(now)]}))], 30);
            p.t = 45;
            st.finish_with(&mut p);
            assert_eq!(st.json, vec![json!({"node": "ctrl", "outcome": outcome, "groups": ["solo"], "secs": 25})], "probe {now}");
        }
    }

    /// The default: a sole server is named, with what it leaves without a
    /// candidate, and the command that refuses instead is hinted once. The
    /// second read of the same views adds nothing; a new group is said.
    #[test]
    fn the_notice_names_each_sole_server_once() {
        let c = classes(&[("fast", &["node_c"]), ("chat", &["node_a", "node_c"])]);
        let v = sole_view_in(&c, &spaces(&[]), &names(&["node_a", "node_c"]), None);
        assert_eq!(v, SoleView { sole: vec![("node_c".to_string(), names(&["fast"]))], unread: vec![] });
        let mut n = Notice::new(true, false);
        assert_eq!(n.take(&v), ToSay {
            lines: vec!["node_c: the only node serving fast; it rolls last, and fast has no candidate while it restarts (longer if an image or model must load)".to_string()],
            hint: Some("noo upgrade --all --keep-served".to_string()),
            json: Some(json!({"sole_servers": [{"node": "node_c", "groups": ["fast"]}]})),
        });
        assert_eq!(n.take(&v), ToSay::default(), "said once");
        let more = SoleView { sole: vec![("node_c".to_string(), names(&["fast", "tiny"]))], unread: vec![] };
        let s = n.take(&more);
        assert_eq!(s.json, Some(json!({"sole_servers": [{"node": "node_c", "groups": ["tiny"]}]})));
        assert_eq!((s.lines.len(), s.hint), (1, None), "the hint is said once");
        assert_eq!(Notice::new(false, false).take(&v).hint.as_deref(), Some("noo upgrade --nodes --keep-served"));
        assert_eq!(Notice::new(true, true).take(&v).hint, None, "--keep-served is already given");
        assert_eq!(Notice::new(true, false).take(&SoleView::default()), ToSay::default(), "no sole server, no line");
    }

    /// Every command that resumes or re-runs a roll carries `--keep-served`
    /// when the roll was started with it, and only then.
    #[test]
    fn a_keep_served_roll_is_resumed_with_the_flag() {
        assert_eq!(roll_command("--all", true), "noo upgrade --all --keep-served");
        assert_eq!(roll_command("--stack --seats", false), "noo upgrade --stack --seats");
        let cmds = |keep: bool| stop_guide(keep).into_iter().map(|(c, _)| c).collect::<Vec<_>>();
        assert_eq!(cmds(false), names(&["noo cluster class list", "noo upgrade --nodes", "noo upgrade --nodes --allow-unserved"]));
        assert_eq!(cmds(true), names(&["noo cluster class list", "noo upgrade --nodes --keep-served"]), "--allow-unserved is refused beside it");
        let up = crate::test_src::own_code(include_str!("upgrade.rs"));
        assert!(crate::test_src::fn_body(&up, "fn run_fleet_stages(").contains("let mut resume = super::roll_stagger::roll_command(stages, keep_served);"));
        assert!(crate::test_src::fn_body(&up, "fn upgrade_nodes(").contains("super::roll_stagger::stop_guide(notice.keep_served)"));
    }

    /// The read the node phase starts from refuses a `--keep-served` roll
    /// too: a server the first read did not see serving is seen here. The
    /// message says what has run. Without the flag the roll goes on.
    #[test]
    fn the_node_phase_read_refuses_a_keep_served_roll_before_any_node() {
        let g = Globals { json: true, verbose: false, gateway_override: None, timeout_secs: None, token: None, quiet: true };
        let sole = (classes(&[("fast", &["node_a"])]), spaces(&[]));
        let unread = (classes(PAIR), Value::Null);
        let covered = (classes(PAIR), spaces(&[]));
        let rail = names(&["node_a", "node_b"]);
        for v in [&sole, &unread] {
            assert!(Stagger::begin(&g, v, &rail, None, &mut Notice::new(true, true)).is_none(), "refused");
            let st = Stagger::begin(&g, v, &rail, None, &mut Notice::new(true, false)).expect("the default goes on");
            assert!(!st.keep_served);
        }
        let alone = (classes(&[("fast", &["ctrl"])]), spaces(&[]));
        assert!(Stagger::begin(&g, &alone, &[], Some("ctrl"), &mut Notice::new(false, true)).is_none(), "the controller's own node too");
        let st = Stagger::begin(&g, &covered, &rail, None, &mut Notice::new(true, true)).expect("nothing to refuse");
        assert!(st.keep_served, "its stop line resumes with the flag");

        let seen = sole_view_in(&sole.0, &sole.1, &rail, None);
        let msg = |stack: bool, node_phase: bool| {
            let r = Notice::new(stack, true).refusal(&seen, node_phase).expect("refused");
            assert_eq!(r.json["error"], r.msg.as_str());
            assert_eq!(r.json["code"], "sole_server");
            r.msg
        };
        assert!(msg(true, false).ends_with("while it restarts"));
        assert!(msg(true, true).ends_with("; the stack stage has already run and no node was staged"));
        assert!(msg(false, true).ends_with("while it restarts; no node was staged"), "--nodes rolls no stack");
        assert!(Notice::new(true, false).refusal(&seen, true).is_none(), "only under --keep-served");
    }

    /// `--keep-served` and one node to be rolled is a group's only server:
    /// the roll is refused, naming it and its group, with both ways on (a
    /// second server, or the operator's own command without the flag).
    #[test]
    fn a_single_sole_server_refuses_a_keep_served_roll_and_names_it() {
        let c = classes(&[("fast", &["node_c"]), ("chat", &["node_a", "node_c"])]);
        let v = sole_view_in(&c, &spaces(&[]), &names(&["node_a", "node_c"]), None);
        let r = refusal_of(&v, "noo upgrade --all").expect("a sole server refuses");
        assert_eq!(r.msg, "roll refused (--keep-served): node_c is the only server of fast, which would have nothing serving while it restarts");
        assert_eq!(r.nodes, names(&["node_c: fast"]));
        assert_eq!(r.guide[0].0, "noo cluster class list");
        assert!(r.guide[0].1.contains("place it on a second node"), "{}", r.guide[0].1);
        assert_eq!(r.guide[1].0, "noo upgrade --all");
        assert!(r.guide[1].1.starts_with("without --keep-served"), "{}", r.guide[1].1);
        assert_eq!(r.json, json!({
            "error": r.msg,
            "code": "sole_server",
            "hint": "noo upgrade --all",
            "sole_servers": [{"node": "node_c", "groups": ["fast"]}],
            "next": [
                {"kind": "command", "command": "noo cluster class list"},
                {"kind": "command", "command": "noo upgrade --all"},
            ],
        }));
    }

    /// Several sole servers (the self node among the nodes rolled): one
    /// refusal, every node and its groups, in staging order.
    #[test]
    fn several_sole_servers_are_all_named_in_one_refusal() {
        let c = classes(&[("chat-default", &["node_b", "node_c"]), ("fast", &["node_c"]), ("gemma-12b", &["node_b"]), ("tiny", &["ctrl"])]);
        let v = sole_view_in(&c, &spaces(&[]), &names(&["node_a", "node_b", "node_c"]), Some("ctrl"));
        let r = refusal_of(&v, "noo upgrade --nodes").expect("refused");
        assert!(r.msg.starts_with("roll refused (--keep-served): 3 nodes are each the only server"), "{}", r.msg);
        assert_eq!(r.nodes, names(&["node_b: gemma-12b", "node_c: fast", "ctrl: tiny"]));
        assert_eq!(r.json["sole_servers"].as_array().map(Vec::len), Some(3));
        assert_eq!(r.json["hint"], "noo upgrade --nodes");
    }

    /// Every group keeps a second server, or a sole server that is not being
    /// rolled: nothing to refuse.
    #[test]
    fn no_refusal_when_every_group_has_a_second_server() {
        let rail = names(&["node_a", "node_b"]);
        assert!(refusal_of(&sole_view_in(&classes(PAIR), &spaces(&[]), &rail, None), "noo upgrade --all").is_none());
        let elsewhere = classes(&[("fast", &["node_z"]), ("chat-pair", &["node_a", "node_b"])]);
        assert!(refusal_of(&sole_view_in(&elsewhere, &spaces(&[]), &rail, None), "noo upgrade --all").is_none(), "node_z is not rolled");
    }

    /// Views that cannot be read, by default: one line, said once, and the
    /// roll goes on. What the readable view names is still named.
    #[test]
    fn unreadable_views_are_said_once_and_do_not_name_a_node() {
        let v = sole_view_in(&Value::Null, &Value::Null, &names(&["node_a"]), None);
        assert_eq!(v, SoleView { sole: vec![], unread: vec!["model classes", "embedding spaces"] });
        let mut n = Notice::new(true, false);
        assert_eq!(n.take(&v), ToSay {
            lines: vec!["could not read the model classes and the embedding spaces from the gateway: the roll goes on, and cannot tell every node that is the only server of a model class or embedding space".to_string()],
            hint: None,
            json: Some(json!({"sole_servers": null, "unread": ["model classes", "embedding spaces"]})),
        });
        assert_eq!(n.take(&v), ToSay::default(), "said once");
        let half = sole_view_in(&classes(&[("fast", &["node_a"])]), &Value::Null, &names(&["node_a"]), None);
        let s = Notice::new(true, false).take(&half);
        assert_eq!(s.lines.len(), 2, "the sole server and the unread view: {:?}", s.lines);
        assert_eq!(s.json, Some(json!({"sole_servers": [{"node": "node_a", "groups": ["fast"]}], "unread": ["embedding spaces"]})));
    }

    /// Views that cannot be read, with `--keep-served`: refused under their
    /// own code, naming the view, even when the other view names no node.
    #[test]
    fn unreadable_views_refuse_a_keep_served_roll() {
        for (c, s, unread) in [
            (Value::Null, spaces(&[]), "model classes"),
            (classes(PAIR), Value::Null, "embedding spaces"),
        ] {
            let v = sole_view_in(&c, &s, &names(&["node_a", "node_b"]), None);
            let r = refusal_of(&v, "noo upgrade --all").expect("not known is refused");
            assert_eq!(r.msg, format!("roll refused (--keep-served): could not read the {unread} from the gateway, so which nodes are the only server of a model class or embedding space is not known"));
            assert_eq!(r.json, json!({
                "error": r.msg,
                "code": "serving_unknown",
                "hint": "noo stack status",
                "unread": [unread],
                "next": [
                    {"kind": "command", "command": "noo stack status"},
                    {"kind": "command", "command": "noo auth login"},
                    {"kind": "command", "command": "noo upgrade --all"},
                ],
            }));
            assert_eq!(r.guide[1].0, "noo auth login", "an expired login reads the same");
        }
        // One view unread, the other naming a node: refused as not known,
        // and the node it names is said and in the JSON.
        let half = sole_view_in(&classes(&[("fast", &["node_a"])]), &Value::Null, &names(&["node_a"]), None);
        let r = refusal_of(&half, "noo upgrade --all").expect("refused");
        assert_eq!(r.json["code"], "serving_unknown");
        assert_eq!(r.json["unread"], json!(["embedding spaces"]));
        assert_eq!(r.json["sole_servers"], json!([{"node": "node_a", "groups": ["fast"]}]));
        assert_eq!(r.nodes, names(&["node_a: fast"]));
        let g = Globals { json: true, verbose: false, gateway_override: None, timeout_secs: None, token: None, quiet: true };
        let v = sole_view(&g, None, None);
        assert_eq!(v.unread, vec!["node enrollments"], "an unread rail is not an empty one");
        assert_eq!(refusal_of(&v, "noo upgrade --all").expect("refused").json["code"], "serving_unknown");
    }

    // ── views that answer and show nobody serving ────────────────────────

    /// A fake gateway for the read the node phase starts from: one
    /// (classes, spaces) per read; each pause moves to the next (the last
    /// repeats) and advances the clock by `step` seconds.
    struct Reads {
        frames: Vec<(Value, Value)>,
        i: usize,
        t: u64,
        step: u64,
    }
    impl Probe for Reads {
        fn views(&mut self) -> (Value, Value, Value) {
            let (c, s) = self.frames[self.i.min(self.frames.len() - 1)].clone();
            (c, s, Value::Null)
        }
        fn applied(&mut self, _node: &str, _sha: &str) -> bool {
            true
        }
        fn elapsed(&mut self) -> u64 {
            self.t
        }
        fn now_secs(&mut self) -> u64 {
            self.t
        }
        fn pause(&mut self) {
            self.t += self.step;
            self.i += 1;
        }
    }

    /// [`first_views`] over `frames` (the first is the read already made),
    /// 30 s a poll: what it returns, and the seconds it took.
    fn read_first(frames: Vec<(Value, Value)>, expected: bool) -> ((Value, Value), u64) {
        let first = frames[0].clone();
        let mut p = Reads { frames, i: 0, t: 0, step: 30 };
        let views = first_views(&mut p, first, expected);
        (views, p.t)
    }

    /// Both candidates of `chat-pair` listed, neither serving; the spaces
    /// view answers with no space.
    fn nobody_serving() -> (Value, Value) {
        (classes_with(PAIR, &[("chat-pair", "node_a"), ("chat-pair", "node_b")]), spaces(&[]))
    }

    fn quiet_json() -> Globals {
        Globals { json: true, verbose: false, gateway_override: None, timeout_secs: None, token: None, quiet: true }
    }

    const SOLO_AND_PAIR: &[(&str, &[&str])] = &[("solo", &["node_a"]), ("chat-pair", &["node_a", "node_b"])];
    const UNMEASURED_SOLO: &str = "solo: node_a was named as its only server, and was not seen as that when the node phase began, so no gap was measured (`noo cluster class list`)";

    /// Views that were read and have no serving member in any group: nothing
    /// listed, or listed and not serving. One serving member, or a view that
    /// could not be read, is not that.
    #[test]
    fn views_that_answer_with_no_serving_candidate_are_told_from_unread_ones() {
        let (down, no_spaces) = nobody_serving();
        assert!(none_serving(&classes(&[]), &no_spaces), "nothing listed");
        assert!(none_serving(&down, &no_spaces), "listed, none serving");
        assert!(none_serving(&down, &spaces(&[("knowledge", &[("node_a", false)])])), "a pool node not advertising");
        assert!(!none_serving(&classes(PAIR), &no_spaces), "a class is served");
        assert!(!none_serving(&down, &spaces(&[("knowledge", &[("node_a", true)])])), "a space is served");
        assert!(!none_serving(&Value::Null, &no_spaces), "an unread view is said as unread");
        assert!(!none_serving(&down, &Value::Null), "an unread view is said as unread");
    }

    /// The gateway answers before its nodes are seen serving again: the read
    /// is repeated, and the first one that shows a serving node is the one
    /// the stagger starts from, with its usual protection.
    #[test]
    fn the_node_phase_read_is_repeated_until_a_node_is_seen_serving() {
        let none = nobody_serving();
        let up = (classes(PAIR), spaces(&[]));
        let ((c, s), took) = read_first(vec![none.clone(), none.clone(), up.clone()], true);
        assert_eq!(((&c, &s), took), ((&up.0, &up.1), 60), "the third read, two polls later");
        let rail = names(&["node_a", "node_b"]);
        let mut notice = Notice::new(true, true);
        let mut st = Stagger::begin(&quiet_json(), &(c, s), &rail, None, &mut notice).expect("nothing to refuse");
        assert_ne!(notice.take_none(), ToSay::default(), "no line about nobody serving was said");
        assert_eq!(st.start.get("chat-pair"), Some(&set(&["node_a", "node_b"])));
        st.staged(&pend("node_a"));
        let now = groups_now(&classes_with(PAIR, &[("chat-pair", "node_a")]), &Value::Null);
        let pending: BTreeSet<String> = st.pending.keys().cloned().collect();
        assert_eq!(blocked("node_b", &st.start, &now, &pending).len(), 1, "node_b waits for node_a");
    }

    /// Nobody is seen serving to the end of the bound: the last read is
    /// returned once the bound has passed, not before and not a poll later.
    #[test]
    fn the_repeated_read_is_bounded() {
        let none = nobody_serving();
        let (views, took) = read_first(vec![none.clone()], true);
        assert_eq!(views, none);
        assert_eq!(took, NONE_SERVING_BUDGET_SECS, "polled every 30 s up to the bound, and no further");
        assert_eq!(NONE_SERVING_BUDGET_SECS, 120);
    }

    /// No wait at all: when a node serves on the first read, when a view
    /// cannot be read (said and refused as unread, as before), and when the
    /// roll has nothing that should be serving. A repeated read that comes
    /// back unread ends the wait and is handled as unread.
    #[test]
    fn the_read_is_not_repeated_when_a_node_serves_or_a_view_is_unread_or_none_is_expected() {
        let none = nobody_serving();
        let up = (classes(PAIR), spaces(&[]));
        assert_eq!(read_first(vec![up.clone(), none.clone()], true), (up, 0));
        let unread = (Value::Null, spaces(&[]));
        assert_eq!(read_first(vec![unread.clone(), none.clone()], true), (unread.clone(), 0));
        let half = (none.0.clone(), Value::Null);
        assert_eq!(read_first(vec![half.clone(), none.clone()], true), (half, 0));
        assert_eq!(read_first(vec![none.clone()], false), (none.clone(), 0), "nothing is expected to serve");

        let ((c, s), took) = read_first(vec![none, unread.clone(), unread], true);
        assert_eq!(took, 30);
        let rail = names(&["node_a", "node_b"]);
        let seen = sole_view_in(&c, &s, &rail, None);
        assert_eq!(seen.unread, vec!["model classes"]);
        let r = Notice::new(true, true).refusal(&seen, true).expect("refused as unread");
        assert_eq!(r.json["unread"], json!(["model classes"]));
        assert!(r.json.get("none_serving").is_none(), "{}", r.json);
        assert!(Stagger::begin(&quiet_json(), &(c.clone(), s.clone()), &rail, None, &mut Notice::new(true, true)).is_none());
        let mut notice = Notice::new(true, false);
        assert!(Stagger::begin(&quiet_json(), &(c, s), &rail, None, &mut notice).is_some(), "the default goes on");
        assert_eq!(notice.take(&seen), ToSay::default(), "the unread view was said by the read");
        assert_ne!(notice.take_none(), ToSay::default(), "and not as nobody serving");
    }

    /// A roll expects a serving node when it has rail nodes, or when an
    /// earlier read named a sole server; a controller with no other node and
    /// nothing named may serve nothing.
    #[test]
    fn a_roll_with_rail_nodes_or_a_named_sole_server_expects_a_serving_node() {
        let mut n = Notice::new(true, false);
        assert!(n.expects_servers(&names(&["node_a"])));
        assert!(!n.expects_servers(&[]));
        assert!(n.named().is_empty());
        n.take(&sole_view_in(&classes(&[("solo", &["ctrl"])]), &spaces(&[]), &[], Some("ctrl")));
        assert!(n.expects_servers(&[]), "ctrl was named");
        assert_eq!(n.named(), vec![("ctrl".to_string(), "solo".to_string())]);
    }

    /// Nobody seen serving after the repeated read, by default: one line,
    /// said once, and the roll goes on with nothing to hold back. A node
    /// named before the stack stage still gets its closing line.
    #[test]
    fn nobody_seen_serving_is_said_once_and_the_roll_goes_on() {
        let mut n = Notice::new(true, false);
        assert_eq!(n.take_none(), ToSay {
            lines: vec!["the gateway shows no node serving any model class or embedding space after 120s: the roll goes on, and cannot keep a model class or embedding space served while its nodes restart".to_string()],
            hint: None,
            json: Some(json!({"sole_servers": null, "none_serving": true})),
        });
        assert_eq!(n.take_none(), ToSay::default(), "said once");
        assert!(n.refusal_none(true).is_none(), "refused only under --keep-served");

        let none = nobody_serving();
        let rail = names(&["node_a", "node_b"]);
        let mut notice = Notice::new(true, false);
        notice.take(&sole_view_in(&classes(SOLO_AND_PAIR), &spaces(&[]), &rail, None));
        let mut st = Stagger::begin(&quiet_json(), &none, &rail, None, &mut notice).expect("the default goes on");
        assert_eq!(notice.take_none(), ToSay::default(), "said by the read the node phase starts from");
        assert!(st.start.is_empty() && st.json.is_empty());
        assert_eq!(st.order, rail);
        st.staged_at_secs(&pend("node_a"), 0);
        st.staged_at_secs(&pend("node_b"), 0);
        st.finish_with(&mut Fake::new(vec![none.0.clone()], 30));
        assert_eq!(st.notes, vec![UNMEASURED_SOLO.to_string()]);
        assert_eq!(st.json, vec![json!({"node": "node_a", "outcome": "sole_unmeasured", "groups": ["solo"]})]);
    }

    /// Nobody seen serving after the repeated read, with `--keep-served`:
    /// refused before any node is staged, under the code of a view that
    /// could not be read, saying what has run. A controller with no other
    /// node and nothing named is not refused; one that was named is.
    #[test]
    fn nobody_seen_serving_refuses_a_keep_served_roll_before_any_node() {
        let r = none_serving_refusal("noo upgrade --all");
        assert_eq!(r.msg, "roll refused (--keep-served): the gateway shows no node serving any model class or embedding space after 120s, so which nodes are the only server of one is not known");
        assert!(r.nodes.is_empty());
        assert_eq!(r.json, json!({
            "error": r.msg,
            "code": "serving_unknown",
            "hint": "noo cluster class list",
            "unread": [],
            "none_serving": true,
            "next": [
                {"kind": "command", "command": "noo cluster class list"},
                {"kind": "command", "command": "noo upgrade --all"},
            ],
        }));
        assert_eq!(r.guide.iter().map(|(c, _)| c.as_str()).collect::<Vec<_>>(), vec!["noo cluster class list", "noo upgrade --all"]);
        assert!(r.guide[1].1.starts_with("without --keep-served"), "{}", r.guide[1].1);

        assert!(Notice::new(true, true).refusal_none(false).is_none(), "a node is seen serving");
        let at = |stack: bool| {
            let r = Notice::new(stack, true).refusal_none(true).expect("refused");
            assert_eq!(r.json["error"], r.msg.as_str());
            assert_eq!(r.json["code"], "serving_unknown");
            assert_eq!(r.json["next"][1]["command"], if stack { "noo upgrade --all" } else { "noo upgrade --nodes" });
            r.msg
        };
        assert!(at(true).ends_with("is not known; the stack stage has already run and no node was staged"));
        assert!(at(false).ends_with("is not known; no node was staged"));

        let g = quiet_json();
        let none = nobody_serving();
        let rail = names(&["node_a", "node_b"]);
        assert!(Stagger::begin(&g, &none, &rail, None, &mut Notice::new(true, true)).is_none(), "refused");
        let mut alone = Notice::new(false, true);
        assert!(Stagger::begin(&g, &none, &[], Some("ctrl"), &mut alone).is_some(), "nothing is expected to serve");
        assert_ne!(alone.take_none(), ToSay::default(), "and nothing was said");
        let mut named = Notice::new(true, true);
        named.take(&sole_view_in(&classes(&[("solo", &["ctrl"])]), &spaces(&[]), &[], Some("ctrl")));
        assert!(Stagger::begin(&g, &none, &[], Some("ctrl"), &mut named).is_none(), "ctrl was named as serving solo alone");
        assert_eq!(REFUSED, 6);
    }

    /// node_a was named as the only server of `solo` before the stack stage.
    /// At the node phase node_b serves `solo` too: node_a is staged with no
    /// gap to measure, and the end of the node phase says so, once. A named
    /// node that is not staged gets no line.
    #[test]
    fn a_named_node_that_is_not_a_sole_server_at_the_node_phase_gets_a_closing_line() {
        let g = quiet_json();
        let rail = names(&["node_a", "node_b"]);
        let both: &[(&str, &[&str])] = &[("solo", &["node_a", "node_b"]), ("chat-pair", &["node_a", "node_b"])];
        let after = (classes(both), spaces(&[]));
        let begin = || {
            let mut notice = Notice::new(true, false);
            notice.take(&sole_view_in(&classes(SOLO_AND_PAIR), &spaces(&[]), &rail, None));
            Stagger::begin(&g, &after, &rail, None, &mut notice).expect("goes on")
        };
        let mut st = begin();
        assert!(st.json.is_empty(), "no sole server at the node phase: no row");
        st.staged_at_secs(&pend("node_b"), 5);
        st.staged_at_secs(&pend("node_a"), 10);
        let mut p = Fake::new(vec![after.0.clone()], 30);
        p.t = 70;
        st.finish_with(&mut p);
        assert_eq!(st.notes, vec![UNMEASURED_SOLO.to_string()]);
        assert_eq!(st.json, vec![json!({"node": "node_a", "outcome": "sole_unmeasured", "groups": ["solo"]})]);
        st.finish_with(&mut p);
        assert_eq!((st.notes.len(), st.json.len()), (1, 1), "said once");

        let mut st = begin();
        st.staged_at_secs(&pend("node_b"), 5);
        st.finish_with(&mut p);
        assert!(st.notes.is_empty() && st.json.is_empty(), "node_a was not staged: {:?}", st.notes);
    }

    /// node_a was named for `solo` and `tiny`; at the node phase it is still
    /// the only server of `tiny`. The gap of `tiny` is measured as usual, and
    /// `solo` is said as not measured.
    #[test]
    fn a_node_still_sole_for_some_of_its_named_groups_gets_both_lines() {
        let rail = names(&["node_a", "node_b"]);
        let before = classes(&[("solo", &["node_a"]), ("tiny", &["node_a"])]);
        let after = (classes(&[("solo", &["node_a", "node_b"]), ("tiny", &["node_a"])]), spaces(&[]));
        let mut notice = Notice::new(true, false);
        notice.take(&sole_view_in(&before, &spaces(&[]), &rail, None));
        let mut st = Stagger::begin(&quiet_json(), &after, &rail, None, &mut notice).expect("goes on");
        st.staged_at_secs(&pend("node_a"), 10);
        let mut p = Fake::new(vec![after.0.clone()], 30);
        p.t = 70;
        st.finish_with(&mut p);
        assert_eq!(st.notes, vec![
            "tiny: no candidate from the staging of node_a until it was seen serving again 60s later".to_string(),
            UNMEASURED_SOLO.to_string(),
        ]);
        assert_eq!(st.json, vec![
            json!({"node": "node_a", "outcome": "sole", "groups": ["tiny"]}),
            json!({"node": "node_a", "outcome": "sole_gap", "groups": ["tiny"], "secs": 60}),
            json!({"node": "node_a", "outcome": "sole_unmeasured", "groups": ["solo"]}),
        ]);
    }

    /// Source guard for what only the live roll runs: the read the node
    /// phase starts from goes through the repeated read, on the same
    /// expectation `begin` judges by, and `begin` refuses before it says.
    #[test]
    fn the_node_phase_starts_from_the_repeated_read() {
        let own = crate::test_src::own_code(include_str!("roll_stagger.rs"));
        let start = crate::test_src::fn_body(&own, "fn start(");
        let read = start.find("let views = first_views(&mut Live { g, t0, origin: t0 }, read_views(g), notice.expects_servers(rail));")
            .expect("the first read is repeated while nobody is seen serving");
        assert!(read < start.find("Stagger::begin(g, &views, rail, self_node, notice)?").expect("begin"), "{start}");
        assert_eq!(start.matches("read_views(g)").count(), 1, "no other read to start from");
        let begin = crate::test_src::fn_body(&own, "fn begin(");
        let none = begin.find("let none = none_serving(classes, spaces) && notice.expects_servers(rail);").expect("judged from the views begin was given");
        let refuse = begin.find("notice.refusal(&seen, true).or_else(|| notice.refusal_none(none))").expect("refuses");
        let say = begin.find("notice.say(g, &seen);").expect("says");
        assert!(none < refuse && refuse < say, "{begin}");
        assert!(begin[say..].contains("if none {\n            notice.say_none(g);\n        }"), "{begin}");
        let carried = begin.find("st.carry_named(&notice.named());").expect("the named nodes reach the stagger");
        assert!(say < carried, "after this read's own sole servers are named");
        let wait = crate::test_src::fn_body(&own, "fn first_views(");
        assert!(wait.contains("while expected && none_serving(&views.0, &views.1) && p.elapsed() < NONE_SERVING_BUDGET_SECS {"), "{wait}");
    }

    /// The notice and the refusal run before the stack roll and anything of
    /// the node phase, and the stagger's own read refuses before any node is
    /// staged; the refusal exits 6 and is reached only under `keep_served`.
    #[test]
    fn the_roll_names_sole_servers_before_the_stack_and_refuses_only_under_keep_served() {
        let up = crate::test_src::own_code(include_str!("upgrade.rs"));
        let f = crate::test_src::fn_body(&up, "fn run_fleet_stages(");
        let gate = f.find("if nodes && (stack || keep_served) {").expect("read when the stack rolls first, or when asked to refuse");
        let refuse = f.find("        if let Some(r) = notice.refusal(&seen, false) {\n            r.print(g);\n            return Ok(super::roll_stagger::REFUSED);\n        }").expect("the refusal ends the run");
        let say = f.find("notice.say(g, &seen);").expect("the notice");
        let stack = f.find("upgrade_stack(g,").expect("the stack roll");
        let node_phase = f.find("upgrade_nodes(g, allow_unserved,").expect("the node phase");
        assert!(gate < refuse && refuse < say && say < stack && stack < node_phase, "before anything is staged");
        assert!(f.contains("roll_stagger::Notice::new(stack, keep_served)"));
        assert!(up.contains("\"--keep-served\" => keep_served = true"));
        assert_eq!(REFUSED, 6);
        // The node phase: each read of the stagger returns REFUSED at once,
        // and no staging precedes it on its own path.
        let n = crate::test_src::fn_body(&up, "fn upgrade_nodes(");
        let refused = |from: &str, indent: &str| {
            let at = n.find(from).unwrap_or_else(|| panic!("{from} not in upgrade_nodes"));
            let end = format!("allow_unserved, notice) else {{\n{indent}    return Ok(super::roll_stagger::REFUSED);\n{indent}}};");
            assert!(n[at + from.len()..].trim_start().starts_with(&end), "the refusal ends the node phase after {from}");
            at
        };
        let alone = refused("roll_stagger::Stagger::start(g, &names, Some(&me),", "            ");
        let fleet = refused("roll_stagger::Stagger::start(g, &names, me.as_deref(),", "    ");
        assert_eq!(n.matches("Stagger::start(").count(), 2);
        for stage in ["provision_one(", "upgrade_self_node("] {
            assert!(!n[..alone].contains(stage), "{stage} before the first read");
        }
        assert!(!n[..fleet].contains("provision_one("), "a rail node staged before the read");
        assert_eq!(n[..fleet].matches("upgrade_self_node(").count(), 1, "the self-only path's own");
        let own = crate::test_src::own_code(include_str!("roll_stagger.rs"));
        let start = crate::test_src::fn_body(&own, "fn start(");
        assert!(start.contains("Stagger::begin(g, &views, rail, self_node, notice)?"), "{start}");
        let begin = crate::test_src::fn_body(&own, "fn begin(");
        assert!(begin.find("notice.refusal(&seen, true)").expect("refuses") < begin.find("notice.say(g, &seen)").expect("or says"), "{begin}");
    }

    #[test]
    fn a_pair_is_split_whenever_a_third_node_can_sit_between() {
        let of = node_groups(&groups_now(&classes(&[("chat", &["a", "b"])]), &Value::Null));
        assert_eq!(stagger_order(&names(&["a", "b", "c"]), &of), names(&["a", "c", "b"]));
        assert_eq!(stagger_order(&names(&["a", "b"]), &of), names(&["a", "b"]));
    }

    #[test]
    fn an_embed_node_not_advertising_is_not_offered() {
        let g = groups_now(&Value::Null, &spaces(&[("knowledge", &[("node_a", true), ("node_d", false)])]));
        assert_eq!(g.get("embed:knowledge"), Some(&set(&["node_a"])));
    }

    #[test]
    fn unreadable_views_block_nothing_and_keep_the_order() {
        let st = Stagger::from_views(&Value::Null, &Value::Null, &names(&["b", "a"]), Some("c"));
        assert_eq!(st.order, names(&["b", "a", "c"]));
        assert!(st.start.is_empty());
        assert!(blocked("a", &st.start, &BTreeMap::new(), &set(&["b"])).is_empty());
    }

    /// The loop's contract, from the source: the views are read before the
    /// first staging, the rail is staged in the stagger's order, every
    /// staging (rail and self node) is preceded by the wait, and every staged
    /// node is recorded, the self node of a controller with no other included.
    #[test]
    fn upgrade_nodes_waits_before_every_staging_and_records_every_staged_node() {
        let src = include_str!("upgrade.rs");
        let body = crate::test_src::fn_body(src, "fn upgrade_nodes(");
        let start = body.find("roll_stagger::Stagger::start(g, &names, me.as_deref(),").expect("the stagger is read in upgrade_nodes");
        let first_stage = body.find("provision_one(g, n, &[\"--stage-only\"])").expect("the rail staging");
        assert!(start < first_stage, "the views must be read before anything is staged");
        assert!(body.contains("for n in &rail_order"), "the rail is staged in the stagger's order");
        let before_rail = body.find("stagger.before(g, n)").expect("a wait before each rail staging");
        assert!(before_rail < first_stage);
        assert!(body.contains("stagger.staged(&p)"), "every staged rail node is recorded");
        let before_self = body.find("stagger.before(g, me)").expect("a wait before the self node");
        let self_stage = body.find("upgrade_self_node(g, me, &mut failed, &mut pending)").expect("the self node");
        assert!(before_self < self_stage);
        let self_recorded = self_stage + body[self_stage..].find("if let Some(p) = pending.iter().find(|p| p.node == *me) {\n                stagger.staged(p);")
            .expect("the staged self node is recorded");
        let settled = body.find("wait_and_settle_nodes(g, &pending, me.as_deref(),").expect("the combined wait");
        let finish = body.rfind("stagger.finish(g)").expect("the views are read once more after the combined wait");
        let notes = body.rfind("print_stagger(g, &stagger)").expect("the stagger's notes are printed");
        assert!(self_recorded < settled && settled < finish && finish < notes, "finish runs after the combined wait and before the notes print");
        // A controller with no other node: the same three steps on its own path.
        let alone = &body[body.find("if names.is_empty() {").expect("no other node")..start];
        let at = |s: &str| alone.find(s).unwrap_or_else(|| panic!("{s} not on the self-only path"));
        let read = at("roll_stagger::Stagger::start(g, &names, Some(&me), allow_unserved, notice)");
        let probed = at("stagger.note_probe(&me, before[0].1.as_ref());");
        let stage = at("upgrade_self_node(g, &me, &mut failed, &mut pending)");
        let recorded = at("stagger.staged(p)");
        assert!(read < probed && probed < stage, "its last probe is kept before it is staged");
        assert!(stage < recorded && recorded < at("wait_and_settle_nodes(g, &pending, Some(&me),"));
        assert!(at("wait_and_settle_nodes(") < at("stagger.finish(g)") && at("stagger.finish(g)") < at("print_stagger(g, &stagger)"));
        let print = crate::test_src::fn_body(src, "fn print_stagger(");
        assert!(print.contains("json!({\"stagger\": stagger.json})") && print.contains("for line in &stagger.notes"), "{print}");
    }

    // ── the serving wait (0.6.29-rc.4 rehearsal) ─────────────────────────

    /// A fake gateway: one frame (classes, node records) per read; each
    /// pause moves to the next frame (the last one repeats) and advances
    /// the clock by `step` seconds.
    struct Fake {
        frames: Vec<(Value, Value)>,
        i: usize,
        t: u64,
        step: u64,
        applied: bool,
    }
    impl Fake {
        fn new(classes: Vec<Value>, step: u64) -> Fake {
            Fake::with_nodes(classes.into_iter().map(|c| (c, Value::Null)).collect(), step)
        }
        fn with_nodes(frames: Vec<(Value, Value)>, step: u64) -> Fake {
            Fake { frames, i: 0, t: 0, step, applied: true }
        }
    }
    impl Probe for Fake {
        fn views(&mut self) -> (Value, Value, Value) {
            let (c, n) = self.frames[self.i.min(self.frames.len() - 1)].clone();
            (c, Value::Null, n)
        }
        fn applied(&mut self, _node: &str, _sha: &str) -> bool {
            self.applied
        }
        fn elapsed(&mut self) -> u64 {
            self.t
        }
        fn now_secs(&mut self) -> u64 {
            self.t
        }
        fn pause(&mut self) {
            self.t += self.step;
            self.i += 1;
        }
    }

    fn pend(n: &str) -> crate::commands::provision::PendingApply {
        crate::commands::provision::PendingApply { node: n.into(), sha: "sha-1".into(), legacy: false, applier_first: false }
    }

    const PAIR: &[(&str, &[&str])] = &[("chat-pair", &["node_a", "node_b"])];

    /// node_a was staged, has applied and is listed in the class again (its
    /// agent re-registered and kept its lanes), but its candidate does not
    /// serve. node_b waits until a read has node_a serving, not before.
    #[test]
    fn a_node_listed_but_not_serving_keeps_the_next_one_waiting() {
        let both = classes(PAIR);
        let a_down = classes_with(PAIR, &[("chat-pair", "node_a")]);
        let mut st = Stagger::from_views(&both, &Value::Null, &names(&["node_a", "node_b"]), None);
        st.staged(&pend("node_a"));
        let mut p = Fake::new(vec![a_down.clone(), a_down.clone(), a_down, both], 30);
        assert_eq!(st.wait(&mut p, "node_b"), Release::Stage);
        assert_eq!(p.t, 90, "released on the first read with node_a serving");
        assert!(st.pending.is_empty(), "node_a is back");
        assert_eq!(st.json.last().unwrap()["outcome"], "waited");
    }

    #[test]
    fn a_serving_node_releases_the_next_at_once() {
        let both = classes(PAIR);
        let mut st = Stagger::from_views(&both, &Value::Null, &names(&["node_a", "node_b"]), None);
        st.staged(&pend("node_a"));
        let mut p = Fake::new(vec![both], 30);
        assert_eq!(st.wait(&mut p, "node_b"), Release::Stage);
        assert_eq!(p.t, 0);
        assert!(st.json.is_empty(), "no wait, no row");
    }

    /// node_a applied and never serves again: after the bound the node
    /// phase stops, naming who does not serve what and how to resume.
    #[test]
    fn a_node_that_never_serves_again_stops_the_node_phase() {
        let a_down = classes_with(PAIR, &[("chat-pair", "node_a")]);
        let mut st = Stagger::from_views(&classes(PAIR), &Value::Null, &names(&["node_a", "node_b"]), None);
        st.staged(&pend("node_a"));
        let mut p = Fake::new(vec![a_down.clone()], 60);
        match st.wait(&mut p, "node_b") {
            Release::Stop(line) => {
                assert!(line.starts_with("node_b not staged: node_a is not serving chat-pair 15 min after it applied"), "{line}");
                assert!(line.contains("the nodes after it are not rolled"), "{line}");
                assert!(line.contains("`noo upgrade --nodes` resumes") && line.contains("--allow-unserved"), "{line}");
            }
            r => panic!("the roll must stop, got {r:?}"),
        }
        assert!(p.t >= SERVING_BUDGET_SECS && p.t < SERVING_BUDGET_SECS + 60, "bounded: {}", p.t);
        assert!(st.pending.contains_key("node_a"));
        assert_eq!(st.json.last().unwrap()["outcome"], "stopped");

        // Started with --keep-served: resumed with it, and the flag it
        // cannot be combined with is not offered.
        let mut st = Stagger::from_views(&classes(PAIR), &Value::Null, &names(&["node_a", "node_b"]), None);
        st.keep_served = true;
        st.staged(&pend("node_a"));
        match st.wait(&mut Fake::new(vec![a_down.clone()], 60), "node_b") {
            Release::Stop(line) => assert!(line.ends_with("`noo upgrade --nodes --keep-served` resumes"), "{line}"),
            r => panic!("the roll must stop, got {r:?}"),
        }

        // Never applied at all: the apply bound, then the same stop.
        let mut st = Stagger::from_views(&classes(PAIR), &Value::Null, &names(&["node_a", "node_b"]), None);
        st.staged(&pend("node_a"));
        let mut p = Fake::new(vec![a_down], 60);
        p.applied = false;
        match st.wait(&mut p, "node_b") {
            Release::Stop(line) => assert!(line.contains("node_a has not applied its bundle after 10 min"), "{line}"),
            r => panic!("the roll must stop, got {r:?}"),
        }
        assert!(p.t >= APPLY_BUDGET_SECS && p.t < APPLY_BUDGET_SECS + 60);
    }

    /// `--allow-unserved`: the bound stages anyway, said (the 0.6.27 shape).
    #[test]
    fn allow_unserved_stages_after_the_bound_and_says_so() {
        let a_down = classes_with(PAIR, &[("chat-pair", "node_a")]);
        let mut st = Stagger::from_views(&classes(PAIR), &Value::Null, &names(&["node_a", "node_b"]), None);
        st.allow_unserved = true;
        st.staged(&pend("node_a"));
        let mut p = Fake::new(vec![a_down], 60);
        assert_eq!(st.wait(&mut p, "node_b"), Release::Stage);
        assert!(st.notes.iter().any(|l| l.contains("--allow-unserved") && l.contains("node_a is not serving chat-pair")), "{:?}", st.notes);
        assert_eq!(st.json.last().unwrap()["outcome"], "bound");
    }

    /// The class table can read healthy on a probe from before the restart
    /// (the probe runs every 120 s): node_a is back only once a probe made
    /// after it was staged reached it.
    #[test]
    fn a_probe_from_before_the_restart_does_not_count() {
        let both = classes(PAIR);
        let rec = |at: &str, how: &str| json!({"nodes": [{"id": "node_a", "inbound": how, "inbound_checked_at": at}]});
        let mut st = Stagger::from_views(&both, &Value::Null, &names(&["node_a", "node_b"]), None);
        let mut p = Fake::with_nodes(vec![(both.clone(), rec("t1", "ok"))], 30);
        assert_eq!(st.wait(&mut p, "node_a"), Release::Stage, "node_b serves: node_a may go");
        st.staged(&pend("node_a"));
        let mut p = Fake::with_nodes(vec![
            (both.clone(), rec("t1", "ok")),
            (both.clone(), rec("t2", "failed")),
            (both, rec("t3", "ok")),
        ], 30);
        assert_eq!(st.wait(&mut p, "node_b"), Release::Stage);
        assert_eq!(p.t, 60, "neither the old probe nor a failed one counts");
    }

    #[test]
    fn reached_since_needs_a_fresh_probe_that_did_not_fail() {
        let r = |how: &str, at: &str| json!({"inbound": how, "inbound_checked_at": at});
        assert!(!reached_since(None, None), "not listed: not back");
        assert!(!reached_since(Some(&r("ok", "t1")), Some("t1")), "no probe since the staging");
        assert!(reached_since(Some(&r("ok", "t2")), Some("t1")));
        assert!(!reached_since(Some(&r("failed", "t2")), Some("t1")));
        assert!(reached_since(Some(&r("ok", "t1")), None), "no probe recorded at the staging");
        assert!(reached_since(Some(&json!({"id": "x"})), Some("t1")), "never probed: nothing to wait for");
    }

    #[test]
    fn a_listed_candidate_counts_only_when_it_serves() {
        let row = |status: &str, healthy: bool, lane: Option<&str>| {
            let mut c = json!({"node_id": "node_a", "backend": "ollama", "status": status, "healthy": healthy});
            if let Some(l) = lane {
                c["lane_state"] = json!(l);
            }
            c
        };
        assert!(serves(&row("placed", true, Some("serving"))));
        assert!(serves(&row("available", true, Some("on_demand"))));
        assert!(serves(&row("placed", true, None)), "an agent without lanes reads as the router reads it");
        assert!(!serves(&row("placed", false, Some("serving"))), "unhealthy: not reached, stale beat, engine failing");
        assert!(!serves(&row("placed", true, Some("loading"))));
        assert!(!serves(&row("placed", true, Some("down"))));
        assert!(!serves(&row("unplaced", true, Some("serving"))));
        let g = groups_now(&classes_with(PAIR, &[("chat-pair", "node_a")]), &Value::Null);
        assert_eq!(g.get("chat-pair"), Some(&set(&["node_b"])), "listed in routing_order, not serving: not counted");
    }

    /// Source guard: the stagger reads the serving signal, never bare
    /// membership; a pending node needs a fresh probe; the nodes loop stops
    /// on a stop.
    #[test]
    fn the_stagger_reads_the_serving_signal_not_membership() {
        let own = crate::test_src::own_code(include_str!("roll_stagger.rs"));
        let now = crate::test_src::fn_body(&own, "fn groups_now(");
        assert!(now.contains("if serving_in(c, n, x[\"backend\"].as_str()) {"), "{now}");
        let si = crate::test_src::fn_body(&own, "fn serving_in(");
        assert!(si.contains("&& serves(k)"), "{si}");
        let sv = crate::test_src::fn_body(&own, "fn serves(");
        for f in ["cand[\"status\"]", "cand[\"healthy\"]", "cand[\"lane_state\"]", "listed && healthy && lane"] {
            assert!(sv.contains(f), "serves() reads {f}: {sv}");
        }
        let back = crate::test_src::fn_body(&own, "fn collect_returned(");
        assert!(back.contains("reached_since(") && back.contains("serving && reached && p.applied(n, sha)"), "{back}");
        let up = crate::test_src::own_code(include_str!("upgrade.rs"));
        let nodes = crate::test_src::fn_body(&up, "fn upgrade_nodes(");
        assert!(nodes.contains("roll_stagger::Stagger::start(g, &names, me.as_deref(), allow_unserved, notice)"), "{nodes}");
        for at in ["Release::Stop(line) = stagger.before(g, n)", "Release::Stop(line) = stagger.before(g, me)"] {
            assert!(nodes.contains(at), "a stop is honoured at {at}");
        }
        let rail = &nodes[nodes.find("for n in &rail_order").unwrap()..];
        assert!(rail.find("if stopped.is_some()").unwrap() < rail.find("provision_one(g, n, &[\"--stage-only\"])").unwrap(),
            "after a stop no rail node is staged");
    }
}
