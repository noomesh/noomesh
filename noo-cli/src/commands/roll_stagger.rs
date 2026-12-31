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
//! for a pending node to serve again, bounded: `apply_wait_secs` for it to
//! apply, then `serve_wait_secs` to serve ([`RollTiming`]; the defaults are
//! [`APPLY_BUDGET_SECS`] and [`SERVING_BUDGET_SECS`]). A group N was the only
//! candidate of cannot be protected. Such a node ([`sole_groups`]) is staged
//! after every other rail node ([`sole_last`]), so every other node rolls
//! while it still serves. With [`KEEP_SERVED`] the roll is refused instead
//! ([`Notice::refusal`]): before the stack stage, and again on the read the
//! node phase starts from, before any node is staged. The roll names it and
//! its groups up front ([`Notice`]), and when it serves again says how long those
//! groups had no candidate (from its staging until a read of the views sees it
//! serving again; [`Stagger::finish`] reads once more after the combined wait).
//!
//! A bound that is hit does not stop the roll, whatever keeps the member
//! away: N is staged, with a note and a `bound` row that name each group and
//! its members not back in service, and no later node waits for the same
//! member again ([`Stagger::given_up`]). A group this leaves with no
//! candidate gets a closing line with how long it had none, as a sole
//! server's groups do. With [`KEEP_SERVED`] a bound that is hit STOPS the
//! node phase instead: N and every node after it are not staged, the nodes
//! already staged are waited for as usual, and the roll says which node does
//! not serve which group and how to resume. A group that nobody serves, with
//! no member on its way back, holds no node (its staging takes nothing away).
//!
//! The order ([`stagger_order`]) keeps two nodes of one group apart when
//! another node can sit between them, so a wait overlaps staging that other
//! node.
//!
//! A gateway that has just restarted answers before its nodes are seen
//! serving again, and they come back one by one. So after the stack stage the
//! read the node phase starts from is repeated for up to
//! [`NONE_SERVING_BUDGET_SECS`] ([`first_views`]) while it does not show what
//! it should ([`Notice::awaited`]):
//!
//! - no group has a serving candidate, and the roll has rail nodes or named a
//!   sole server ([`Notice::expects_servers`]). Views still like that are
//!   said once and the roll goes on; with [`KEEP_SERVED`] the roll is refused
//!   as it is for a view that cannot be read, before any node is staged
//!   ([`Notice::refusal_none`]);
//! - a group has fewer members than the read before the stack stage showed,
//!   and a node of this roll is missing from it ([`Notice::short`]; a node
//!   skipped as offline is not rolled). Groups still short are said once, and
//!   the missing nodes are carried as members of the groups they share
//!   ([`Stagger::from_groups`]): the node that is left is not taken for a
//!   sole server, and waits for them within the bounds above. With
//!   `--allow-unserved` there is no wait for a carried node. One seen serving
//!   is a member like any other from then on;
//! - the read before the stack stage told nothing to compare with: two reads
//!   in a row that agree are asked for.
//!
//! When the last of these reads cannot be read, that is said, and the roll
//! starts from the last answer each view gave.
//!
//! A roll that did not restart the gateway and named no sole server takes one
//! read. With [`KEEP_SERVED`], the read before the stack stage refuses views
//! with no serving candidate at once ([`Notice::refusal_none_before`]).
//!
//! A node the roll named as a sole server before the stack stage, staged
//! when the node phase's read does not show it as the only server of those
//! groups, has no gap to measure: [`Stagger::finish`] says that instead
//! (`sole_unmeasured`), so every named node that was staged gets a closing
//! line.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::roll_timing::{wait_words, RollTiming};
use crate::Globals;
use crate::ui::{self, Glyph};

/// How long a staging waits for pending nodes to serve again when
/// `roll_timing.serve_wait_secs` does not say otherwise, counted from
/// the first of them reporting it applied. An agent restart leaves its
/// engines running, and an image pull leaves the old engine serving until
/// the new image is in (the agent's start ensures the image before it
/// replaces the container), so a healthy node serves again within a beat
/// and one reachability probe (120 s). The bound covers the slow cases: an
/// engine recreated after a long pull over the rail (20 min on the 0.6.29-rc.4
/// rehearsal's disk), then a model load from a slow disk. 15 min.
pub(crate) const SERVING_BUDGET_SECS: u64 = 900;
/// How long a staging waits for a pending node to report applying at all when
/// `roll_timing.apply_wait_secs` does not say otherwise.
pub(crate) const APPLY_BUDGET_SECS: u64 = 600;
/// How long the read the node phase starts from is repeated while the views
/// do not show the nodes serving that they should ([`Notice::awaited`]): one
/// interval of the controller's reachability probe (120 s), the slowest of
/// the signals a candidate needs to read as serving after the gateway
/// restarts.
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

/// A member of a blocking group that is not back in service.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Missing {
    group: String,
    node: String,
    /// Seen serving the group in the node phase; `false`: missing since the
    /// stack stage ([`Stagger::carried`]).
    seen: bool,
}

/// What a staging does after its wait.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Release {
    /// Stage the node.
    Stage,
    /// Stop the node phase (only with [`KEEP_SERVED`]): this node and every
    /// node after it are not staged. The line says which node does not serve
    /// which group, and how to resume.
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
    /// Print one line of the wait.
    fn say(&mut self, line: &str) {
        ui::say(line);
    }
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
/// just made; it is returned as it is when the roll does not wait
/// ([`Notice::waits`]) or a view in it could not be read. Else the views are
/// read again each poll while they do not show what they should
/// ([`Notice::awaited`]; a repeated read that cannot be read is one more
/// reason to go on), until [`NONE_SERVING_BUDGET_SECS`] have passed. The last
/// read is returned either way, and beside it the last answer each view gave
/// (the same, when the last read could be read). The reason is said once; on
/// a terminal a live line follows it.
fn first_views(p: &mut dyn Probe, first: (Value, Value), notice: &Notice, rail: &[String], self_node: Option<&str>) -> ((Value, Value), (Value, Value)) {
    let mut views = first;
    let mut readable = views.clone();
    if !notice.waits() || !unread_views(&views.0, &views.1).is_empty() {
        return (views, readable);
    }
    let mut live = crate::progress::Poll::live_only("waiting for the nodes to be seen serving");
    live.set_limit(NONE_SERVING_BUDGET_SECS);
    let mut said = false;
    let mut last: Option<BTreeMap<String, BTreeSet<String>>> = None;
    while let Some(why) = notice.awaited(&views, last.as_ref(), rail, self_node) {
        let secs = p.elapsed();
        if secs >= NONE_SERVING_BUDGET_SECS {
            break;
        }
        if !said {
            p.say(&ui::status_line(Glyph::Step, &format!(
                "{why}: reading again for up to {NONE_SERVING_BUDGET_SECS}s before the first node is staged")));
            said = true;
        }
        live.set_reason(&why);
        live.tick(secs);
        p.pause();
        if unread_views(&views.0, &views.1).is_empty() {
            last = Some(groups_now(&views.0, &views.1));
        }
        let (classes, spaces, _) = p.views();
        if classes["classes"].is_array() {
            readable.0 = classes.clone();
        }
        if spaces["spaces"].is_array() {
            readable.1 = spaces.clone();
        }
        views = (classes, spaces);
    }
    live.clear();
    (views, readable)
}

/// The roll's stagger state across the nodes loop.
pub(crate) struct Stagger {
    /// Group -> members serving when the roll started, with the nodes
    /// counted as members though not seen serving yet ([`Notice::short`]).
    pub start: BTreeMap<String, BTreeSet<String>>,
    /// The rail nodes in staging order, then the self node.
    pub order: Vec<String>,
    /// (group, node) counted in `start` though the node has not been seen
    /// serving that group since the stack stage. A read that sees it serve
    /// takes the pair out ([`Stagger::collect_returned`]).
    carried: BTreeSet<(String, String)>,
    /// (group, node) a bound ran out on: no node waits for it again until it
    /// is back in that group or is staged itself ([`Stagger::give_up`]).
    given_up: BTreeSet<(String, String)>,
    /// Released node -> the groups its staging leaves with no candidate.
    emptied: BTreeMap<String, BTreeSet<String>>,
    /// Group with no candidate -> the node whose staging left it so, and the
    /// roll clock's seconds then. Out once a member in service serves it.
    unserved: BTreeMap<String, (String, u64)>,
    /// Staged and not yet back: node -> the sha it was staged with.
    pending: BTreeMap<String, String>,
    /// The nodes of `pending` that are back in every group but those they
    /// are carried in or given up on in: they count where they serve.
    settled: BTreeSet<String>,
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
    /// How long a staging waits.
    pub timing: RollTiming,
    /// `--allow-unserved`: no wait for a carried node.
    allow_unserved: bool,
    /// `--keep-served`: a bound that is hit stops the node phase, and the
    /// resume commands carry the flag.
    pub keep_served: bool,
    /// Lines for the node report: bounds hit, groups that cannot be kept.
    pub notes: Vec<String>,
    pub json: Vec<Value>,
}

impl Stagger {
    /// `rail` is the roll's rail names (sorted); `self_node` is staged after
    /// them. [`Stagger::order`] is the order to stage in. `skipped` is the
    /// rail nodes this roll does not stage (offline before it): nothing waits
    /// for them. `notice` says the sole servers it has not said yet. `None`:
    /// the roll was started with `--keep-served` and this read refuses it
    /// (said here); stage nothing.
    pub(crate) fn start(g: &Globals, rail: &[String], self_node: Option<&str>, skipped: &[String], allow_unserved: bool, notice: &mut Notice) -> Option<Stagger> {
        notice.skipped = skipped.iter().cloned().collect();
        notice.allow_unserved = allow_unserved;
        let t0 = std::time::Instant::now();
        let (views, readable) = first_views(&mut Live { g, t0, origin: t0 }, read_views(g), notice, rail, self_node);
        notice.readable = Some(readable);
        Stagger::begin(g, &views, rail, self_node, notice)
    }

    /// [`Stagger::start`] from the (classes, spaces) already read (after
    /// [`first_views`]: views that still show no serving candidate where one
    /// is expected are said, or refuse a `--keep-served` roll; groups still
    /// short of a node are said, and judged with it). A view that could not
    /// be read is said, or refuses; the default roll then starts from the
    /// last answer that view gave ([`Notice::readable`]).
    fn begin(g: &Globals, views: &(Value, Value), rail: &[String], self_node: Option<&str>, notice: &mut Notice) -> Option<Stagger> {
        let unread = unread_views(&views.0, &views.1);
        let kept = if unread.is_empty() || notice.keep_served { None } else { notice.readable.take() };
        let (classes, spaces) = kept.as_ref().unwrap_or(views);
        let short = notice.short(classes, spaces, rail, self_node);
        let mut st = Stagger::from_groups(groups_now(classes, spaces), &short, rail, self_node);
        st.keep_served = notice.keep_served;
        st.allow_unserved = notice.allow_unserved;
        st.timing = notice.timing;
        let seen = SoleView { sole: st.sole_servers(), unread };
        let none = none_serving(classes, spaces) && notice.expects_servers(rail);
        if let Some(r) = notice.refusal(&seen, true).or_else(|| notice.refusal_none(none)) {
            r.print(g);
            return None;
        }
        notice.say(g, &seen);
        if none {
            notice.say_none(g);
        }
        notice.short_line(&short).print(g);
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
        Stagger::from_groups(groups_now(classes, spaces), &[], rail, self_node)
    }

    /// The stagger that starts from the groups `start`. `short` is
    /// [`Notice::short`]: its nodes are counted as members of each group that
    /// has another member with them (a group one node served alone has no
    /// other node to hold back). Those missing from a group that a member
    /// still serves are staged first, while it does, except a node that is
    /// itself the only server of another group: it keeps its place after
    /// every other node.
    fn from_groups(mut start: BTreeMap<String, BTreeSet<String>>, short: &[(String, Vec<String>)], rail: &[String], self_node: Option<&str>) -> Stagger {
        let mut carried: BTreeSet<(String, String)> = BTreeSet::new();
        let mut missing: BTreeSet<String> = BTreeSet::new();
        for (grp, nodes) in short {
            let members = start.entry(grp.clone()).or_default();
            if members.len() + nodes.len() >= 2 {
                if !members.is_empty() {
                    missing.extend(nodes.iter().cloned());
                }
                members.extend(nodes.iter().cloned());
                carried.extend(nodes.iter().map(|n| (grp.clone(), n.clone())));
            }
        }
        start.retain(|_, m| !m.is_empty());
        let (first, rest): (Vec<String>, Vec<String>) = sole_last(stagger_order(rail, &node_groups(&start)), &start)
            .into_iter()
            .partition(|n| missing.contains(n) && sole_groups(n, &start).is_empty());
        let mut order: Vec<String> = first.into_iter().chain(rest).collect();
        order.extend(self_node.map(str::to_string));
        Stagger {
            start,
            order,
            carried,
            given_up: BTreeSet::new(),
            emptied: BTreeMap::new(),
            unserved: BTreeMap::new(),
            pending: BTreeMap::new(),
            settled: BTreeSet::new(),
            probed_at_stage: BTreeMap::new(),
            staged_at: BTreeMap::new(),
            named_before: BTreeMap::new(),
            unmeasured: BTreeMap::new(),
            origin: std::time::Instant::now(),
            timing: RollTiming::default(),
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
    /// keeps enough other serving, not-pending candidates, or a bound is hit
    /// (said, with a `bound` row). [`Release::Stop`] when a bound is hit in a
    /// `--keep-served` roll, and only then.
    pub(crate) fn before(&mut self, g: &Globals, node: &str) -> Release {
        self.wait(&mut Live { g, t0: std::time::Instant::now(), origin: self.origin }, node)
    }

    /// [`Stagger::before`] against any [`Probe`].
    pub(crate) fn wait(&mut self, p: &mut dyn Probe, node: &str) -> Release {
        let RollTiming { apply_wait_secs, serve_wait_secs, .. } = self.timing;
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
            let b = self.held_by(node, &now, &classes, &spaces);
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
            let groups = b.iter().map(|x| x.group.as_str()).collect::<Vec<_>>().join(", ");
            // Not waited for: a node a bound has run out on already and, with
            // --allow-unserved, one missing since the stack stage.
            let missing = self.missing(node, &b);
            let at_once = !missing.is_empty()
                && missing.iter().all(|m| (self.allow_unserved && !m.seen) || self.is_given_up(&m.group, &m.node));
            if at_once {
                live.clear();
                let names = missing.iter().map(|m| m.node.as_str()).collect::<BTreeSet<_>>().into_iter().collect::<Vec<_>>().join(", ");
                let why = if missing.iter().all(|m| !m.seen) {
                    format!("{names} is not seen serving {groups} since the stack stage")
                } else {
                    format!("{names} is not back in {groups}, and is no longer waited for")
                };
                self.stage_without(node, secs, &why, &missing, &b, &nodes);
                self.give_up(&missing, &now);
                self.note_emptied(node, &b, &now, &classes, &spaces);
                return Release::Stage;
            }
            if !said && !live.live() {
                ui::say(&ui::sub(&ui::status_line(Glyph::Step, &format!(
                    "{node}: waiting before staging: {} (up to {apply_wait_secs}s for it to apply, then {serve_wait_secs}s to serve)",
                    describe(&b)))));
                said = true;
                last_line = secs;
            }
            if first_applied.is_none() && self.any_applied(p, &b) {
                first_applied = Some(secs);
            }
            let restarting: BTreeSet<String> = b.iter().flat_map(|x| x.pending.clone()).collect();
            // Nothing staged to wait for: the members not seen serving now.
            let none_restarting = restarting.is_empty();
            let back: BTreeSet<String> = if none_restarting {
                b.iter().flat_map(|x| self.absent(&x.group, node, &now)).collect()
            } else {
                restarting
            };
            let back = back.into_iter().collect::<Vec<_>>().join(", ");
            if live.live() {
                said = true; // the outcome line and the json row follow it
                let limit = first_applied.map_or(apply_wait_secs, |t| t + serve_wait_secs);
                live.set_msg(&format!("{node}: waiting for {groups} to be served again by {back}"));
                live.set_limit(limit);
                live.set_reason(&describe(&b));
                live.tick(secs);
            } else if first_applied.is_some() && !said_serving {
                ui::say(&ui::sub(&ui::status_line(Glyph::Step, &format!(
                    "{node}: waiting for {groups} to be served again by {back} (applied after {secs}s; up to {serve_wait_secs}s more to serve) …"))));
                said_serving = true;
                last_line = secs;
            } else if secs.saturating_sub(last_line) >= PROGRESS_SECS {
                let (limit, phase) = match first_applied {
                    Some(t) => (t + serve_wait_secs, "to serve"),
                    None => (apply_wait_secs, "to apply"),
                };
                ui::say(&ui::sub(&ui::status_line(Glyph::Step, &format!(
                    "{node}: still waiting after {secs}s of {limit}s ({phase}): {}", describe(&b)))));
                last_line = secs;
            }
            let over = match first_applied {
                Some(t) => secs.saturating_sub(t) >= serve_wait_secs,
                None => secs >= apply_wait_secs,
            };
            if over {
                let why = match first_applied {
                    Some(_) => format!("{back} is not serving {groups} {} after it applied", wait_words(serve_wait_secs)),
                    None if none_restarting => format!("{back} is not seen serving {groups} after {}", wait_words(apply_wait_secs)),
                    None => format!("{back} has not applied its bundle after {}", wait_words(apply_wait_secs)),
                };
                live.clear();
                if !self.keep_served {
                    self.stage_without(node, secs, &why, &missing, &b, &nodes);
                    self.give_up(&missing, &now);
                    self.note_emptied(node, &b, &now, &classes, &spaces);
                    return Release::Stage;
                }
                let resume = roll_command("--nodes", true);
                let line = format!(
                    "{node} not staged: {why}, and staging {node} would leave {groups} with nothing serving; the nodes after it are not rolled either. Once {back} serves again (`noo cluster class list`), `{resume}` resumes");
                ui::say(&ui::sub(&ui::status_line(Glyph::Err, &line)));
                self.json.push(serde_json::json!({"node": node, "outcome": "stopped", "secs": secs, "blocked": blocked_rows(&b)}));
                return Release::Stop(line);
            }
            p.pause();
        }
    }

    /// The groups that hold `node` back now: [`blocked`], less three cases a
    /// staging takes nothing away in:
    /// - nobody serves the group, and no member is on its way back;
    /// - `node` is carried in the group, so it does not serve it, and another
    ///   member does;
    /// - the group is not listed (its view was read), and none of its members
    ///   has been seen serving it since the stack stage: this release may not
    ///   have it.
    ///
    /// A member staged and settled ([`Stagger::settled`]) counts where it
    /// serves, and is still on its way back where it does not.
    fn held_by(&self, node: &str, now: &BTreeMap<String, BTreeSet<String>>, classes: &Value, spaces: &Value) -> Vec<Blocked> {
        let away: BTreeSet<String> = self.pending.keys().filter(|&n| !self.settled.contains(n)).cloned().collect();
        let mut held = blocked(node, &self.start, now, &away);
        for x in &mut held {
            let back: Vec<String> = self.start.get(&x.group).into_iter().flatten()
                .filter(|&n| self.pending.contains_key(n) && !x.have.contains(n))
                .cloned()
                .collect();
            x.pending = back;
        }
        held.retain(|x| {
            let read = group_read(&x.group, classes, spaces);
            let unserved = read && now.get(&x.group).is_none_or(|m| m.is_empty()) && x.pending.is_empty();
            let not_serving_it = self.is_carried(&x.group, node) && !x.have.is_empty();
            !unserved && !not_serving_it && !self.unlisted(&x.group, now, classes, spaces)
        });
        held
    }

    /// Whether `group` is not listed by a view that was read, with none of
    /// its members seen serving it since the stack stage.
    fn unlisted(&self, group: &str, now: &BTreeMap<String, BTreeSet<String>>, classes: &Value, spaces: &Value) -> bool {
        group_read(group, classes, spaces)
            && !now.contains_key(group)
            && self.start.get(group).into_iter().flatten().all(|n| self.is_carried(group, n))
    }

    /// Whether a read that shows `node` serving `group` is taken as it is:
    /// the node is not restarting, or a bound ran out on it there, long after
    /// its staging.
    fn in_service(&self, group: &str, node: &str) -> bool {
        !self.pending.contains_key(node) || self.settled.contains(node) || self.is_given_up(group, node)
    }

    /// Whether a bound ran out on `node` in `group`, and it is not back yet.
    fn is_given_up(&self, group: &str, node: &str) -> bool {
        self.given_up.iter().any(|(grp, n)| grp == group && n == node)
    }

    /// A bound ran out on `missing`: none of them is waited for again. A node
    /// that is still restarting, or serves none of its groups, costs one wait
    /// in all; one that serves some of its groups is given up on only in
    /// those it does not serve. A group a node serves alone holds no other.
    fn give_up(&mut self, missing: &[Missing], now: &BTreeMap<String, BTreeSet<String>>) {
        for m in missing {
            let away = self.pending.contains_key(&m.node) && !self.settled.contains(&m.node);
            for (grp, members) in &self.start {
                let serves = now.get(grp).is_some_and(|s| s.contains(&m.node));
                if members.len() >= 2 && members.contains(&m.node) && (away || !serves) {
                    self.given_up.insert((grp.clone(), m.node.clone()));
                }
            }
        }
    }

    /// `node` is about to be staged though `b` holds it: keep the groups of
    /// `b` with no other member in service, for [`Stagger::staged`]. A group
    /// whose view could not be read is not judged.
    fn note_emptied(&mut self, node: &str, b: &[Blocked], now: &BTreeMap<String, BTreeSet<String>>, classes: &Value, spaces: &Value) {
        let mut groups: BTreeSet<String> = BTreeSet::new();
        for x in b {
            let covered = now.get(&x.group).into_iter().flatten().any(|n| n != node && self.in_service(&x.group, n));
            if group_read(&x.group, classes, spaces) && !covered {
                groups.insert(x.group.clone());
            }
        }
        self.emptied.insert(node.to_string(), groups);
    }

    /// Whether `node` counts in `group` without having been seen serving it
    /// since the stack stage.
    fn is_carried(&self, group: &str, node: &str) -> bool {
        self.carried.iter().any(|(grp, n)| grp == group && n == node)
    }

    /// The members other than `node` that the groups of `b` do not have in
    /// service.
    fn missing(&self, node: &str, b: &[Blocked]) -> Vec<Missing> {
        let mut out: Vec<Missing> = Vec::new();
        for x in b {
            for n in self.start.get(&x.group).into_iter().flatten() {
                if n != node && !x.have.contains(n) {
                    out.push(Missing { group: x.group.clone(), node: n.clone(), seen: !self.is_carried(&x.group, n) });
                }
            }
        }
        out
    }

    /// `node` is staged though `missing` are not back in its groups `b`
    /// (`why`): said, with a `bound` row.
    fn stage_without(&mut self, node: &str, secs: u64, why: &str, missing: &[Missing], b: &[Blocked], nodes: &Value) {
        let flag = if self.allow_unserved { " (--allow-unserved)" } else { "" };
        let away: Vec<(String, Vec<String>)> = b.iter()
            .map(|x| (x.group.clone(), missing.iter().filter(|m| m.group == x.group).map(|m| m.node.clone()).collect()))
            .collect();
        let line = format!(
            "{node}: staged after {secs}s although {why}{flag}: {}; not back in service: {}. `noo cluster class list` and `noo cluster embedding-space list` show who serves now",
            describe(b), short_list(&away));
        ui::say(&ui::sub(&ui::status_line(Glyph::Warn, &line)));
        self.notes.push(line);
        let rows: Vec<Value> = missing.iter()
            .map(|m| serde_json::json!({"group": m.group, "node": m.node, "seen_serving": m.seen}))
            .collect();
        self.json.push(serde_json::json!({"node": node, "outcome": "bound", "secs": secs, "missing": rows, "blocked": blocked_rows(b)}));
        self.probed_at_stage.insert(node.to_string(), inbound_checked_at(nodes, node));
    }

    /// `node` could not be staged: no node waits for it in the groups it is
    /// carried in. A `--keep-served` roll keeps it there: the node that is
    /// left may be the group's only server.
    pub(crate) fn staging_failed(&mut self, node: &str) {
        if self.keep_served {
            return;
        }
        let groups: Vec<String> = self.carried.iter().filter(|(_, n)| n == node).map(|(grp, _)| grp.clone()).collect();
        for grp in groups {
            if let Some(members) = self.start.get_mut(&grp) {
                members.remove(node);
            }
            self.carried.remove(&(grp, node.to_string()));
        }
        self.start.retain(|_, m| !m.is_empty());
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
        // A node given up on before its own staging is waited for after it.
        self.given_up.retain(|(_, n)| *n != p.node);
        // A group already without a candidate keeps its earlier start.
        for grp in self.emptied.remove(&p.node).unwrap_or_default() {
            self.unserved.entry(grp).or_insert_with(|| (p.node.clone(), at));
        }
        if node_groups(&self.start).contains_key(&p.node) {
            self.pending.insert(p.node.clone(), p.sha.clone());
        }
    }

    /// Drop from `pending` every node that has applied its staged sha,
    /// serves again in every group it started in, and has been reached by
    /// the controller's probe since it was staged. A group it is carried in
    /// does not keep it from counting in the others: it is settled, and stays
    /// in `pending` for that group. First, a node this read sees serving a
    /// group is no longer carried in it. Last, a group that had no candidate
    /// and is served by a member in service gets its closing line.
    fn collect_returned(&mut self, p: &mut dyn Probe, now: &BTreeMap<String, BTreeSet<String>>, nodes: &Value) {
        self.carried.retain(|(grp, n)| now.get(grp).is_none_or(|m| !m.contains(n)));
        let mine = node_groups(&self.start);
        let records = node_records(nodes);
        let mut back: Vec<String> = Vec::new();
        for (n, sha) in &self.pending {
            let serving = mine.get(n).into_iter().flatten()
                .all(|grp| self.is_carried(grp, n) || now.get(grp).is_some_and(|m| m.contains(n)));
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
            if self.carried.iter().any(|(_, c)| *c == n) {
                self.settled.insert(n.clone());
            } else {
                self.settled.remove(&n);
                self.pending.remove(&n);
            }
            let groups = sole_groups(&n, &self.start);
            if groups.iter().any(|grp| self.is_carried(grp, &n)) {
                continue; // the last member left, and it does not serve yet
            }
            if let (Some(at), false) = (self.staged_at.remove(&n), groups.is_empty()) {
                let secs = p.now_secs().saturating_sub(at);
                let list = groups.join(", ");
                self.notes.push(format!("{list}: no candidate from the staging of {n} until it was seen serving again {secs}s later"));
                self.json.push(serde_json::json!({"node": n, "outcome": "sole_gap", "groups": groups, "secs": secs}));
            }
        }
        // Back in a group: waited for there again, if it drops out later.
        let (pending, settled) = (&self.pending, &self.settled);
        self.given_up.retain(|(grp, n)| {
            let serves = now.get(grp).is_some_and(|m| m.contains(n));
            !serves || (pending.contains_key(n) && !settled.contains(n))
        });
        let served: Vec<(String, String)> = self.unserved.keys()
            .filter_map(|grp| {
                let by = now.get(grp)?.iter().find(|n| self.in_service(grp, n))?;
                Some((grp.clone(), by.clone()))
            })
            .collect();
        for (grp, by) in served {
            if let Some((n, at)) = self.unserved.remove(&grp) {
                let secs = p.now_secs().saturating_sub(at);
                self.notes.push(format!("{grp}: no candidate from the staging of {n} until {by} was seen serving it {secs}s later"));
                self.json.push(serde_json::json!({"node": n, "outcome": "group_served", "groups": [grp], "by": by, "secs": secs}));
            }
        }
    }

    /// After the roll's combined wait: one more read of the views (no new
    /// wait), so a sole server staged last, with no staging after it to see
    /// it return, still gets its gap said. One this read does not see serving
    /// is said as not yet seen, with how long since it was staged. A staged
    /// node the notice named for groups the node phase's read did not show
    /// it as the only server of is said as not measured (no read needed).
    /// The groups left with no candidate by a staging after a bound are
    /// closed by the same read.
    pub(crate) fn finish(&mut self, g: &Globals) {
        self.finish_with(&mut Live { g, t0: std::time::Instant::now(), origin: self.origin });
    }

    /// [`Stagger::finish`] against any [`Probe`].
    pub(crate) fn finish_with(&mut self, p: &mut dyn Probe) {
        if !self.staged_at.is_empty() || !self.unserved.is_empty() {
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
            for (grp, (n, at)) in std::mem::take(&mut self.unserved) {
                let secs = p.now_secs().saturating_sub(at);
                self.notes.push(format!("{grp}: no member seen back in service {secs}s after {n} was staged (`noo cluster class list`)"));
                self.json.push(serde_json::json!({"node": n, "outcome": "group_unserved", "groups": [grp], "secs": secs}));
            }
        }
        for (n, groups) in std::mem::take(&mut self.unmeasured) {
            let list = groups.join(", ");
            self.notes.push(format!("{list}: {n} was named as its only server, and was not seen as that when the node phase began, so no gap was measured (`noo cluster class list`)"));
            self.json.push(serde_json::json!({"node": n, "outcome": "sole_unmeasured", "groups": groups}));
        }
    }

    /// The members of `group` other than `node` that do not serve it now.
    fn absent(&self, group: &str, node: &str, now: &BTreeMap<String, BTreeSet<String>>) -> Vec<String> {
        let seen = now.get(group);
        self.start.get(group).into_iter().flatten()
            .filter(|n| n.as_str() != node && !seen.is_some_and(|s| s.contains(*n)))
            .cloned()
            .collect()
    }

    fn any_applied(&self, p: &mut dyn Probe, b: &[Blocked]) -> bool {
        b.iter().flat_map(|x| x.pending.iter().map(move |n| (&x.group, n)))
            .filter(|(grp, n)| !self.is_given_up(grp, n))
            .any(|(_, n)| self.pending.get(n).is_some_and(|sha| p.applied(n, sha)))
    }
}

/// `b` as the `blocked` rows of a `--json` outcome.
fn blocked_rows(b: &[Blocked]) -> Vec<Value> {
    b.iter()
        .map(|x| serde_json::json!({"group": x.group, "have": x.have, "need": x.need, "pending": x.pending}))
        .collect()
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

/// The guidance after the stagger stopped the node phase of a
/// [`KEEP_SERVED`] roll: (command, why).
pub(crate) fn stop_guide() -> Vec<(String, &'static str)> {
    vec![
        ("noo cluster class list".to_string(), "shows which candidates serve now (placed and healthy)"),
        (roll_command("--nodes", true), "resumes once they serve: restages every node, the rolled ones at the release they already run"),
    ]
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

/// Whether the view `group` is read from was read.
fn group_read(group: &str, classes: &Value, spaces: &Value) -> bool {
    if group.starts_with("embed:") { spaces["spaces"].is_array() } else { classes["classes"].is_array() }
}

/// [`SoleView`] of the nodes to be rolled (`rail`, then `self_node`) in
/// these views. Pure.
pub(crate) fn sole_view_in(classes: &Value, spaces: &Value, rail: &[String], self_node: Option<&str>) -> SoleView {
    SoleView {
        sole: Stagger::from_views(classes, spaces, rail, self_node).sole_servers(),
        unread: unread_views(classes, spaces),
    }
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

/// Groups with the nodes missing from them, as one phrase:
/// `chat (node_b), fast (node_b, node_c)`.
fn short_list(short: &[(String, Vec<String>)]) -> String {
    short.iter().map(|(grp, nodes)| format!("{grp} ({})", nodes.join(", "))).collect::<Vec<_>>().join(", ")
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
    /// Group -> members serving on the read before the stack stage.
    before: BTreeMap<String, BTreeSet<String>>,
    /// That read was made, whole, and showed a serving node.
    before_tells: bool,
    /// That read was whole and showed no serving node, with rail nodes to
    /// roll.
    before_none: bool,
    /// The rail nodes this roll does not stage: offline before it.
    skipped: BTreeSet<String>,
    /// The waits of this roll, handed to its [`Stagger`].
    pub timing: RollTiming,
    /// `--allow-unserved`.
    allow_unserved: bool,
    /// The last answer each view gave to the reads the node phase starts
    /// from ([`first_views`]).
    readable: Option<(Value, Value)>,
}

impl Notice {
    pub(crate) fn new(stack: bool, keep_served: bool) -> Notice {
        Notice {
            stack,
            keep_served,
            hinted: false,
            said: BTreeSet::new(),
            said_unread: false,
            said_none: false,
            before: BTreeMap::new(),
            before_tells: false,
            before_none: false,
            skipped: BTreeSet::new(),
            timing: RollTiming::default(),
            allow_unserved: false,
            readable: None,
        }
    }

    /// Takes this roll's waits from the noomesh.yaml at `path`. The line to
    /// print when one is not the default (a row with `json`), or why the roll
    /// is refused; the caller prints and ends the roll.
    pub(crate) fn read_timing(&mut self, path: &std::path::Path, json: bool) -> Result<Option<String>, String> {
        let (timing, said) = super::roll_timing::for_roll(path, json)?;
        self.timing = timing;
        Ok(said)
    }

    /// The read before the stack stage: the sole servers among the nodes to
    /// be rolled, and who serves what, kept for the node phase. `rail` is
    /// `None` when the enrollments could not be read: which nodes roll is
    /// then not known either.
    pub(crate) fn read_before(&mut self, g: &Globals, rail: Option<&[String]>, self_node: Option<&str>) -> SoleView {
        let Some(rail) = rail else {
            return SoleView { sole: Vec::new(), unread: vec!["node enrollments"] };
        };
        let (classes, spaces) = read_views(g);
        self.keep_before(&classes, &spaces, rail, self_node)
    }

    /// [`Notice::read_before`] on views already read.
    fn keep_before(&mut self, classes: &Value, spaces: &Value, rail: &[String], self_node: Option<&str>) -> SoleView {
        let none = none_serving(classes, spaces);
        self.before = groups_now(classes, spaces);
        self.before_tells = !none && unread_views(classes, spaces).is_empty();
        self.before_none = none && !rail.is_empty();
        sole_view_in(classes, spaces, rail, self_node)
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

    /// Whether the read the node phase starts from may be repeated: the stack
    /// stage of this roll restarted the gateway, or an earlier read named a
    /// sole server. Any other roll takes one read.
    fn waits(&self) -> bool {
        self.stack || !self.said.is_empty()
    }

    /// The groups that show fewer members in these views than before the
    /// stack stage, each with the nodes of this roll missing from it (not one
    /// skipped as offline: it is not staged, and is not waited for). Empty
    /// without a stack stage, and when no group has a serving member
    /// ([`none_serving`] is its own case). A group with a member it did not
    /// have before has changed, and is taken as it is now; one whose view
    /// could not be read is not judged.
    pub(crate) fn short(&self, classes: &Value, spaces: &Value, rail: &[String], self_node: Option<&str>) -> Vec<(String, Vec<String>)> {
        if !self.stack || none_serving(classes, spaces) {
            return Vec::new();
        }
        let now = groups_now(classes, spaces);
        let nobody = BTreeSet::new();
        self.before
            .iter()
            .filter_map(|(grp, earlier)| {
                let seen = now.get(grp).unwrap_or(&nobody);
                if !group_read(grp, classes, spaces) || !seen.is_subset(earlier) {
                    return None;
                }
                let missing: Vec<String> = earlier
                    .difference(seen)
                    .filter(|n| rail.contains(*n) || Some(n.as_str()) == self_node)
                    .filter(|n| !self.skipped.contains(*n))
                    .cloned()
                    .collect();
                (!missing.is_empty()).then(|| (grp.clone(), missing))
            })
            .collect()
    }

    /// The line for the groups still short of a node ([`Notice::short`])
    /// when the node phase starts: who is missing, and what the roll does
    /// when they do not come back. Nothing for none.
    fn short_line(&self, short: &[(String, Vec<String>)]) -> ToSay {
        if short.is_empty() {
            return ToSay::default();
        }
        let then = if self.allow_unserved {
            "the roll goes on without waiting for them (--allow-unserved)".to_string()
        } else {
            let end = if self.keep_served {
                "; the node phase stops there if they still do not serve (--keep-served)"
            } else {
                ", and is then staged even if they still do not serve"
            };
            format!(
                "the roll goes on, and a node such a group cannot spare waits for them (up to {} to apply, then {} to serve){end}",
                wait_words(self.timing.apply_wait_secs), wait_words(self.timing.serve_wait_secs))
        };
        let rows: Vec<Value> = short.iter().map(|(grp, nodes)| serde_json::json!({"group": grp, "missing": nodes})).collect();
        ToSay {
            lines: vec![format!("fewer nodes are seen serving than before the stack stage, missing: {}; {then}", short_list(short))],
            hint: None,
            json: Some(serde_json::json!({ "sole_servers": null, "short_groups": rows })),
        }
    }

    /// Why the node phase does not start from `views` yet, or `None` when it
    /// may. `last` is the groups of the read before this one.
    fn awaited(&self, views: &(Value, Value), last: Option<&BTreeMap<String, BTreeSet<String>>>, rail: &[String], self_node: Option<&str>) -> Option<String> {
        let (classes, spaces) = views;
        let unread = unread_views(classes, spaces);
        if !unread.is_empty() {
            return Some(format!("could not read the {} from the gateway", unread.join(" and the ")));
        }
        if none_serving(classes, spaces) {
            return self.expects_servers(rail).then(|| "no node is seen serving a model class or embedding space yet".to_string());
        }
        let short = self.short(classes, spaces, rail, self_node);
        if !short.is_empty() {
            return Some(format!("fewer nodes are seen serving than before the stack stage, missing: {}", short_list(&short)));
        }
        let agrees = last == Some(&groups_now(classes, spaces));
        (self.stack && !self.before_tells && !agrees)
            .then(|| "the gateway has restarted, and no read from before it tells which nodes serve".to_string())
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
        let again = roll_command(self.stages(), false);
        let mut r = if self.waits() { none_serving_refusal(&again) } else { none_refusal(&again, "") };
        self.at_node_phase(&mut r);
        Some(r)
    }

    /// The refusal of the read before the stack stage when its views show no
    /// serving candidate and there are rail nodes to roll. `None` without
    /// `--keep-served`.
    pub(crate) fn refusal_none_before(&self) -> Option<SoleRefusal> {
        (self.keep_served && self.before_none).then(|| none_refusal(&roll_command(self.stages(), false), ""))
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
        let after = if self.waits() { format!(" after {NONE_SERVING_BUDGET_SECS}s") } else { String::new() };
        ToSay {
            lines: vec![format!(
                "the gateway shows no node serving any model class or embedding space{after}: the roll goes on, and cannot keep a model class or embedding space served while its nodes restart")],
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
    none_refusal(again, &format!(" after {NONE_SERVING_BUDGET_SECS}s"))
}

/// [`none_serving_refusal`], with `after` in place of how long the views
/// were read: empty for a single read. Pure.
fn none_refusal(again: &str, after: &str) -> SoleRefusal {
    let msg = format!(
        "roll refused ({KEEP_SERVED}): the gateway shows no node serving any model class or embedding space{after}, so which nodes are the only server of one is not known");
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
        let cmds = stop_guide().into_iter().map(|(c, _)| c).collect::<Vec<_>>();
        assert_eq!(cmds, names(&["noo cluster class list", "noo upgrade --nodes --keep-served"]), "only a --keep-served roll stops");
        let up = crate::test_src::own_code(include_str!("upgrade.rs"));
        assert!(crate::test_src::fn_body(&up, "fn run_fleet_stages(").contains("let mut resume = super::roll_stagger::roll_command(stages, keep_served);"));
        assert!(crate::test_src::fn_body(&up, "fn upgrade_nodes(").contains("super::roll_stagger::stop_guide()"));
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
        let v = Notice::new(true, false).read_before(&g, None, None);
        assert_eq!(v.unread, vec!["node enrollments"], "an unread rail is not an empty one");
        assert_eq!(refusal_of(&v, "noo upgrade --all").expect("refused").json["code"], "serving_unknown");
    }

    // ── views that answer and show nobody serving ────────────────────────

    /// A fake gateway for the read the node phase starts from: one
    /// (classes, spaces) per read; each pause moves to the next (the last
    /// repeats) and advances the clock by `step` seconds. `said` keeps the
    /// lines of the wait.
    struct Reads {
        frames: Vec<(Value, Value)>,
        i: usize,
        t: u64,
        step: u64,
        said: Vec<String>,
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
        fn say(&mut self, line: &str) {
            self.said.push(line.to_string());
        }
    }

    /// [`first_views`] over `frames` (the first is the read already made),
    /// 30 s a poll, for a roll of `rail`: what it returns, and the fake.
    fn read_for(notice: &Notice, rail: &[&str], frames: Vec<(Value, Value)>) -> ((Value, Value), Reads) {
        let first = frames[0].clone();
        let mut p = Reads { frames, i: 0, t: 0, step: 30, said: Vec::new() };
        let (views, _) = first_views(&mut p, first, notice, &names(rail), None);
        (views, p)
    }

    /// The notice of a roll whose read before the stack stage showed `rows`,
    /// all serving, with node_a and node_b to roll.
    fn after_stack(rows: &[(&str, &[&str])], keep_served: bool) -> Notice {
        let mut n = Notice::new(true, keep_served);
        n.keep_before(&classes(rows), &spaces(&[]), &names(&["node_a", "node_b"]), None);
        n
    }

    /// [`read_for`] after the stack stage, `chat-pair` served by both nodes
    /// before it. `expected`: the roll has node_a and node_b to roll, else
    /// no rail node. What it returns, and the seconds it took.
    fn read_first(frames: Vec<(Value, Value)>, expected: bool) -> ((Value, Value), u64) {
        let rail: &[&str] = if expected { &["node_a", "node_b"] } else { &[] };
        let (views, p) = read_for(&after_stack(PAIR, false), rail, frames);
        (views, p.t)
    }

    /// `chat-pair` with node_a serving and node_b listed, not serving.
    fn only_a_serving() -> (Value, Value) {
        (classes_with(PAIR, &[("chat-pair", "node_b")]), spaces(&[]))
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
    /// back unread does not end the wait; views still unread when the bound
    /// has passed are handled as unread.
    #[test]
    fn the_read_is_not_repeated_when_a_node_serves_or_a_view_is_unread_or_none_is_expected() {
        let none = nobody_serving();
        let up = (classes(PAIR), spaces(&[]));
        assert_eq!(read_first(vec![up.clone(), none.clone()], true), (up.clone(), 0));
        let unread = (Value::Null, spaces(&[]));
        assert_eq!(read_first(vec![unread.clone(), none.clone()], true), (unread.clone(), 0));
        let half = (none.0.clone(), Value::Null);
        assert_eq!(read_first(vec![half.clone(), none.clone()], true), (half, 0));
        assert_eq!(read_first(vec![none.clone()], false), (none.clone(), 0), "nothing is expected to serve");

        let ((c, s), took) = read_first(vec![none.clone(), unread.clone(), up.clone()], true);
        assert_eq!(((&c, &s), took), ((&up.0, &up.1), 60), "read again after the unread one");
        let ((c, s), took) = read_first(vec![none, unread.clone(), unread], true);
        assert_eq!(took, NONE_SERVING_BUDGET_SECS);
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

    // ── groups short of a node after the stack stage ────────────────────

    /// node_b comes back after node_a: the views are read until the group is
    /// whole, and the stagger starts with both members.
    #[test]
    fn a_group_short_of_a_node_is_read_again_until_it_is_whole() {
        let up = (classes(PAIR), spaces(&[]));
        let mut notice = after_stack(PAIR, true);
        let (views, p) = read_for(&notice, &["node_a", "node_b"], vec![only_a_serving(), only_a_serving(), up.clone()]);
        assert_eq!((&views, p.t), (&up, 60));
        assert_eq!(p.said.len(), 1, "{:?}", p.said);
        assert!(p.said[0].contains("missing: chat-pair (node_b): reading again for up to 120s"), "{}", p.said[0]);
        let st = Stagger::begin(&quiet_json(), &views, &names(&["node_a", "node_b"]), None, &mut notice).expect("nothing to refuse");
        assert_eq!(st.order, names(&["node_a", "node_b"]), "the usual order");
    }

    /// node_b is still missing when the bound has passed: it counts as a
    /// member, so node_a is no sole server. node_b goes first, while node_a
    /// serves, and node_a waits until node_b serves.
    #[test]
    fn a_node_still_missing_is_held_apart_from_its_group() {
        let rail = names(&["node_a", "node_b"]);
        let mut notice = after_stack(PAIR, false);
        let (views, p) = read_for(&notice, &["node_a", "node_b"], vec![only_a_serving()]);
        assert_eq!((&views, p.t), (&only_a_serving(), NONE_SERVING_BUDGET_SECS));
        let mut st = Stagger::begin(&quiet_json(), &views, &rail, None, &mut notice).expect("the default goes on");
        assert_eq!(st.start.get("chat-pair"), Some(&set(&["node_a", "node_b"])));
        assert_eq!(st.order, names(&["node_b", "node_a"]), "the missing node first");
        assert!(st.json.is_empty() && notice.named().is_empty(), "no sole server: {:?}", st.json);

        let mut p = Fake::new(vec![views.0.clone()], 30);
        assert_eq!((st.wait(&mut p, "node_b"), p.t), (Release::Stage, 0), "node_a serves");
        st.staged(&pend("node_b"));
        let mut p = Fake::new(vec![views.0.clone(), views.0.clone(), classes(PAIR)], 30);
        assert_eq!((st.wait(&mut p, "node_a"), p.t), (Release::Stage, 60), "held until node_b serves");
    }

    /// The same partial view under `--keep-served`: judged on the members
    /// from before the stack stage, node_a is not the only server and the
    /// roll is not refused. A group one node served alone still refuses.
    #[test]
    fn a_short_group_does_not_refuse_a_keep_served_roll() {
        let g = quiet_json();
        let rail = names(&["node_a", "node_b"]);
        let st = Stagger::begin(&g, &only_a_serving(), &rail, None, &mut after_stack(PAIR, true)).expect("not a sole server");
        assert!(st.keep_served && st.sole_servers().is_empty());
        let solo = (classes(&[("solo", &["node_a"])]), spaces(&[]));
        assert!(Stagger::begin(&g, &solo, &rail, None, &mut after_stack(SOLO_AND_PAIR, true)).is_none(), "solo has one server");
    }

    /// The line for the groups still short, and its `--json` line; none for
    /// whole groups.
    #[test]
    fn short_groups_are_said_with_their_missing_nodes() {
        let short = vec![("chat-pair".to_string(), names(&["node_b"])), ("fast".to_string(), names(&["node_b", "node_c"]))];
        assert_eq!(Notice::new(true, false).short_line(&short), ToSay {
            lines: vec!["fewer nodes are seen serving than before the stack stage, missing: chat-pair (node_b), fast (node_b, node_c); the roll goes on, and a node such a group cannot spare waits for them (up to 10 min to apply, then 15 min to serve), and is then staged even if they still do not serve".to_string()],
            hint: None,
            json: Some(json!({"sole_servers": null, "short_groups": [
                {"group": "chat-pair", "missing": ["node_b"]},
                {"group": "fast", "missing": ["node_b", "node_c"]},
            ]})),
        });
        assert_eq!(Notice::new(true, false).short_line(&[]), ToSay::default());
        let keep = Notice::new(true, true).short_line(&short);
        assert!(keep.lines[0].ends_with("; the node phase stops there if they still do not serve (--keep-served)"), "{:?}", keep.lines);
        let mut allow = Notice::new(true, false);
        allow.allow_unserved = true;
        let allow = allow.short_line(&short);
        assert!(allow.lines[0].ends_with("; the roll goes on without waiting for them (--allow-unserved)"), "{:?}", allow.lines);
    }

    /// What makes a group short: a node of this roll (the controller's own
    /// included) that served it before the stack stage and does not now,
    /// though the group is no longer listed (read again within the budget,
    /// then it holds no node: `a_class_no_longer_listed_holds_no_node`). Not:
    /// a node that is not rolled, a node skipped as offline, a group with a
    /// new member, a view that was not read, views with nobody serving, or a
    /// roll without a stack stage.
    #[test]
    fn a_group_is_short_only_of_nodes_this_roll_stages() {
        let rail = names(&["node_a", "node_b"]);
        let before = (classes(&[("chat", &["node_a", "node_b", "ctrl", "node_z"])]), spaces(&[("knowledge", &[("node_a", true), ("node_b", true)])]));
        let read = |stack: bool| {
            let mut n = Notice::new(stack, false);
            n.keep_before(&before.0, &before.1, &rail, Some("ctrl"));
            n
        };
        let whole = spaces(&[("knowledge", &[("node_a", true), ("node_b", true)])]);
        let half = spaces(&[("knowledge", &[("node_a", true), ("node_b", false)])]);
        let chat = |ns: &[&str]| classes(&[("chat", ns)]);
        let n = read(true);
        let short = |c: &Value, s: &Value| n.short(c, s, &rail, Some("ctrl"));
        let row = |grp: &str, ns: &[&str]| (grp.to_string(), names(ns));
        assert_eq!(short(&chat(&["node_a", "node_z"]), &whole), vec![row("chat", &["ctrl", "node_b"])]);
        assert_eq!(short(&classes(&[]), &whole), vec![row("chat", &["ctrl", "node_a", "node_b"])], "no longer listed");
        assert!(short(&chat(&["node_a", "node_b", "ctrl"]), &whole).is_empty(), "node_z is not rolled");
        assert!(short(&chat(&["node_a", "node_y"]), &whole).is_empty(), "node_y is new: the group has changed");
        assert_eq!(short(&Value::Null, &half), vec![row("embed:knowledge", &["node_b"])], "the classes were not read");
        assert!(short(&classes(&[]), &spaces(&[])).is_empty(), "nobody serving is its own case");
        assert!(read(false).short(&chat(&["node_a"]), &whole, &rail, Some("ctrl")).is_empty(), "no stack stage");
        let mut offline = read(true);
        offline.skipped = set(&["node_b"]);
        assert_eq!(offline.short(&chat(&["node_a"]), &whole, &rail, Some("ctrl")), vec![row("chat", &["ctrl"])], "node_b is skipped");
    }

    /// The stack stage ran and the read before it told nothing (not read, or
    /// nobody serving): the node phase starts from two reads in a row that
    /// agree on who serves what.
    #[test]
    fn without_an_earlier_read_two_reads_must_agree_after_a_stack_stage() {
        let rail = names(&["node_a", "node_b"]);
        let up = (classes(PAIR), spaces(&[]));
        let mut unread = Notice::new(true, false);
        unread.keep_before(&Value::Null, &spaces(&[]), &rail, None);
        let mut nobody = Notice::new(true, false);
        let none = nobody_serving();
        nobody.keep_before(&none.0, &none.1, &rail, None);
        for notice in [Notice::new(true, false), unread, nobody] {
            let (views, p) = read_for(&notice, &["node_a", "node_b"], vec![only_a_serving(), up.clone(), up.clone()]);
            assert_eq!((&views, p.t), (&up, 60), "the second and third read agree");
            let (_, p) = read_for(&notice, &["node_a", "node_b"], vec![up.clone()]);
            assert_eq!(p.t, 30, "one more read");
        }
    }

    /// A `--nodes` roll did not restart the gateway: one read, whatever it
    /// shows, and views with nobody serving are said, or refused, without
    /// naming a wait. A named sole server is waited for.
    #[test]
    fn a_nodes_only_roll_takes_one_read() {
        let g = quiet_json();
        let rail = names(&["node_a", "node_b"]);
        let none = nobody_serving();
        for first in [none.clone(), only_a_serving()] {
            let (views, p) = read_for(&Notice::new(false, false), &["node_a", "node_b"], vec![first.clone(), (classes(PAIR), spaces(&[]))]);
            assert_eq!((views, p.t, p.said.len()), (first, 0, 0));
        }
        let mut notice = Notice::new(false, false);
        assert_eq!(notice.take_none().lines, vec!["the gateway shows no node serving any model class or embedding space: the roll goes on, and cannot keep a model class or embedding space served while its nodes restart".to_string()]);
        let mut notice = Notice::new(false, false);
        assert!(Stagger::begin(&g, &none, &rail, None, &mut notice).is_some());
        assert_eq!(notice.take_none(), ToSay::default(), "said by the one read");
        assert!(Stagger::begin(&g, &none, &rail, None, &mut Notice::new(false, true)).is_none(), "refused under --keep-served");
        let r = Notice::new(false, true).refusal_none(true).expect("refused");
        assert!(r.msg.contains("embedding space, so which nodes"), "{}", r.msg);

        let mut named = Notice::new(false, false);
        named.take(&sole_view_in(&classes(SOLO_AND_PAIR), &spaces(&[]), &rail, None));
        assert_eq!(read_for(&named, &["node_a", "node_b"], vec![none]).1.t, NONE_SERVING_BUDGET_SECS, "node_a was named");
    }

    /// The reason for reading again is said once, however many reads follow
    /// and whatever they show.
    #[test]
    fn reading_again_is_said_once() {
        let (_, p) = read_for(&after_stack(PAIR, false), &["node_a", "node_b"], vec![nobody_serving(), nobody_serving(), only_a_serving()]);
        assert_eq!(p.t, NONE_SERVING_BUDGET_SECS, "four polls");
        assert_eq!(p.said.len(), 1, "{:?}", p.said);
        assert!(p.said[0].contains("a model class or embedding space yet: reading again for up to 120s before the first node is staged"), "{}", p.said[0]);
    }

    /// The read before the stack stage shows nobody serving: a
    /// `--keep-served` roll with rail nodes is refused there, with nothing
    /// said to have run. Not without the flag, without a rail node, or when
    /// a node serves.
    #[test]
    fn nobody_serving_before_the_stack_stage_refuses_a_keep_served_roll() {
        let none = nobody_serving();
        let rail = names(&["node_a", "node_b"]);
        let refusal = |views: &(Value, Value), rail: &[String], keep: bool| {
            let mut n = Notice::new(true, keep);
            n.keep_before(&views.0, &views.1, rail, Some("ctrl"));
            n.refusal_none_before()
        };
        let r = refusal(&none, &rail, true).expect("refused");
        assert_eq!(r.msg, "roll refused (--keep-served): the gateway shows no node serving any model class or embedding space, so which nodes are the only server of one is not known");
        assert_eq!((&r.json["code"], &r.json["none_serving"]), (&json!("serving_unknown"), &json!(true)));
        assert_eq!(r.json["next"][1]["command"], "noo upgrade --all");
        assert!(refusal(&none, &rail, false).is_none(), "only under --keep-served");
        assert!(refusal(&none, &[], true).is_none(), "no rail node");
        assert!(refusal(&only_a_serving(), &rail, true).is_none(), "node_a serves");
        assert!(refusal(&(Value::Null, spaces(&[])), &rail, true).is_none(), "refused as unread instead");

        let up = crate::test_src::own_code(include_str!("upgrade.rs"));
        let f = crate::test_src::fn_body(&up, "fn run_fleet_stages(");
        let read = f.find("let seen = notice.read_before(g, rail.as_deref(), me.as_deref());").expect("the read before the stack stage");
        let refuse = f.find("        if let Some(r) = notice.refusal_none_before() {\n            r.print(g);\n            return Ok(super::roll_stagger::REFUSED);\n        }").expect("the refusal ends the run");
        assert!(read < refuse && refuse < f.find("upgrade_stack(g,").expect("the stack roll"), "before the stack stage");
    }

    /// node_b is staged, comes back, and drops out again while the roll goes
    /// on (its GPU is held): nothing is restarting, and node_a waits for it
    /// for one bound. The default stages node_a, with a note and a row that
    /// name node_b; `--keep-served` stops, naming it too.
    #[test]
    fn a_member_that_drops_out_mid_roll_stops_only_a_keep_served_roll() {
        let rows: &[(&str, &[&str])] = &[("chat-pair", &["node_a", "node_b"]), ("other", &["node_c"])];
        let b_out = classes_with(rows, &[("chat-pair", "node_b")]);
        for keep_served in [false, true] {
            let mut st = Stagger::from_views(&classes(rows), &Value::Null, &names(&["node_a", "node_b", "node_c"]), None);
            st.keep_served = keep_served;
            st.staged(&pend("node_b"));
            assert_eq!(st.wait(&mut Fake::new(vec![classes(rows)], 60), "node_c"), Release::Stage);
            assert!(st.pending.is_empty(), "node_b came back");
            let mut p = Fake::new(vec![b_out.clone()], 60);
            let r = st.wait(&mut p, "node_a");
            assert_eq!(p.t, APPLY_BUDGET_SECS);
            if keep_served {
                assert!(matches!(&r, Release::Stop(line) if line.starts_with("node_a not staged: node_b is not seen serving chat-pair after 10 min, and staging node_a")), "{r:?}");
                continue;
            }
            assert_eq!(r, Release::Stage);
            assert!(st.notes[0].starts_with("node_a: staged after 600s although node_b is not seen serving chat-pair after 10 min: chat-pair keeps 0 of the 1"), "{}", st.notes[0]);
            assert!(st.notes[0].contains("; not back in service: chat-pair (node_b)."), "{}", st.notes[0]);
            assert_eq!(st.json, vec![json!({
                "node": "node_a", "outcome": "bound", "secs": 600,
                "missing": [{"group": "chat-pair", "node": "node_b", "seen_serving": true}],
                "blocked": [{"group": "chat-pair", "have": [], "need": 1, "pending": []}],
            })]);
        }
    }

    /// node_x was seen serving and never applies: node_a waits for it and
    /// node_b, in another of its groups, does not. Once it is back it is
    /// waited for like any other member.
    #[test]
    fn a_node_seen_serving_and_then_gone_is_waited_for_once() {
        let rows: &[(&str, &[&str])] = &[("p1", &["node_a", "node_x"]), ("p2", &["node_b", "node_x"])];
        let down = classes_with(rows, &[("p1", "node_x"), ("p2", "node_x")]);
        let mut st = Stagger::from_views(&classes(rows), &Value::Null, &names(&["node_a", "node_b", "node_x"]), None);
        st.staged(&pend("node_x"));
        for (n, secs) in [("node_a", APPLY_BUDGET_SECS), ("node_b", 0)] {
            let mut p = Fake::new(vec![down.clone()], 60);
            p.applied = false;
            assert_eq!((st.wait(&mut p, n), p.t), (Release::Stage, secs), "{n}");
            assert_eq!(st.json.last().unwrap()["missing"][0]["seen_serving"], json!(true), "{n}");
        }
        assert!(st.notes[1].contains("node_x is not back in p2, and is no longer waited for"), "{}", st.notes[1]);
        assert_eq!(st.wait(&mut Fake::new(vec![classes(rows)], 60), "node_b"), Release::Stage);
        assert!(st.given_up.is_empty(), "back: {:?}", st.given_up);
    }

    /// node_a is staged after a bound, which leaves `chat-pair` with no
    /// candidate: the read after the combined wait says for how long, or
    /// that nobody is back yet.
    #[test]
    fn a_group_left_without_a_candidate_gets_a_closing_line() {
        let nobody = classes_with(PAIR, &[("chat-pair", "node_a"), ("chat-pair", "node_b")]);
        for (last, line, row) in [
            (classes(PAIR), "chat-pair: no candidate from the staging of node_a until node_a was seen serving it 100s later",
                json!({"node": "node_a", "outcome": "group_served", "groups": ["chat-pair"], "by": "node_a", "secs": 100})),
            (nobody, "chat-pair: no member seen back in service 100s after node_a was staged (`noo cluster class list`)",
                json!({"node": "node_a", "outcome": "group_unserved", "groups": ["chat-pair"], "secs": 100})),
        ] {
            let mut st = Stagger::from_views(&classes(PAIR), &Value::Null, &names(&["node_a", "node_b"]), None);
            st.staged_at_secs(&pend("node_b"), 0);
            let mut p = Fake::new(vec![only_a_serving().0], 60);
            assert_eq!((st.wait(&mut p, "node_a"), p.t), (Release::Stage, SERVING_BUDGET_SECS));
            st.staged_at_secs(&pend("node_a"), 900);
            let mut p = Fake::new(vec![last], 60);
            p.t = 1000;
            st.finish_with(&mut p);
            assert_eq!((st.notes.len(), st.notes[1].as_str()), (2, line));
            assert_eq!(st.json.last(), Some(&row));
        }
    }

    // ── a node still missing: what it costs the roll ────────────────────

    /// The stagger of a roll whose read before the stack stage showed
    /// `before`, all serving, and whose node phase starts from `now`.
    fn begun(before: &[(&str, &[&str])], now: &Value, rail: &[&str], me: Option<&str>, keep_served: bool, allow_unserved: bool) -> Stagger {
        let rail = names(rail);
        let mut n = Notice::new(true, keep_served);
        n.allow_unserved = allow_unserved;
        n.keep_before(&classes(before), &spaces(&[]), &rail, me);
        Stagger::begin(&quiet_json(), &(now.clone(), spaces(&[])), &rail, me, &mut n).expect("goes on")
    }

    /// `chat-pair` with node_b missing since the stack stage.
    fn b_missing(keep_served: bool, allow_unserved: bool) -> Stagger {
        begun(PAIR, &only_a_serving().0, &["node_a", "node_b"], None, keep_served, allow_unserved)
    }

    /// node_b is staged and never seen serving: node_a waits the bound once
    /// and is then staged, with a note and a `bound` row. The roll goes on.
    #[test]
    fn a_missing_node_that_never_returns_costs_one_bounded_wait() {
        let mut st = b_missing(false, false);
        assert_eq!(st.wait(&mut Fake::new(vec![only_a_serving().0], 60), "node_b"), Release::Stage);
        st.staged(&pend("node_b"));
        let mut p = Fake::new(vec![only_a_serving().0], 60);
        assert_eq!((st.wait(&mut p, "node_a"), p.t), (Release::Stage, SERVING_BUDGET_SECS));
        assert_eq!(st.notes.len(), 1);
        assert!(st.notes[0].starts_with("node_a: staged after 900s although node_b is not serving chat-pair 15 min after it applied: chat-pair keeps 0 of the 1"), "{}", st.notes[0]);
        assert_eq!(st.json, vec![json!({
            "node": "node_a", "outcome": "bound", "secs": 900,
            "missing": [{"group": "chat-pair", "node": "node_b", "seen_serving": false}],
            "blocked": [{"group": "chat-pair", "have": [], "need": 1, "pending": ["node_b"]}],
        })]);
    }

    /// node_x shares a class with node_a and another with node_b, and never
    /// applies: node_a waits for it, node_b does not wait again.
    #[test]
    fn a_node_that_is_gone_is_waited_for_once() {
        let rows: &[(&str, &[&str])] = &[("p1", &["node_a", "node_x"]), ("p2", &["node_b", "node_x"])];
        let down = classes_with(rows, &[("p1", "node_x"), ("p2", "node_x")]);
        let mut st = begun(rows, &down, &["node_a", "node_b", "node_x"], None, false, false);
        assert_eq!(st.order, names(&["node_x", "node_a", "node_b"]));
        let mut secs = Vec::new();
        for n in ["node_x", "node_a", "node_b"] {
            let mut p = Fake::new(vec![down.clone()], 60);
            p.applied = false;
            assert_eq!(st.wait(&mut p, n), Release::Stage, "{n}");
            secs.push(p.t);
            st.staged(&pend(n));
        }
        assert_eq!(secs, vec![0, APPLY_BUDGET_SECS, 0]);
        assert_eq!(st.json.iter().filter(|r| r["outcome"] == "bound").count(), 2, "both are said: {:?}", st.json);
    }

    /// node_b was missing when the node phase began and was seen serving
    /// after that, then never again: the row says it was seen, and the bound
    /// that runs out on it stops only a `--keep-served` roll.
    #[test]
    fn a_missing_node_seen_serving_once_stops_only_a_keep_served_roll() {
        for keep_served in [false, true] {
            let mut st = b_missing(keep_served, false);
            assert_eq!(st.wait(&mut Fake::new(vec![classes(PAIR)], 60), "node_b"), Release::Stage);
            st.staged(&pend("node_b"));
            let mut p = Fake::new(vec![only_a_serving().0], 60);
            let r = st.wait(&mut p, "node_a");
            assert_eq!((matches!(r, Release::Stop(_)), p.t), (keep_served, SERVING_BUDGET_SECS), "{r:?}");
            let row = st.json.last().unwrap();
            assert_eq!(row["outcome"], if keep_served { "stopped" } else { "bound" });
            if !keep_served {
                assert_eq!(row["missing"], json!([{"group": "chat-pair", "node": "node_b", "seen_serving": true}]));
            }
        }
    }

    /// node_b was skipped as offline: the roll does not read again for it,
    /// and node_a is staged at once, as the only server left.
    #[test]
    fn a_skipped_missing_node_does_not_hold_its_partner() {
        let mut notice = after_stack(PAIR, false);
        notice.skipped = set(&["node_b"]);
        let (views, p) = read_for(&notice, &["node_a", "node_b"], vec![only_a_serving()]);
        assert_eq!(p.t, 0, "no repeated read");
        let mut st = Stagger::begin(&quiet_json(), &views, &names(&["node_a", "node_b"]), None, &mut notice).expect("goes on");
        assert_eq!(st.start.get("chat-pair"), Some(&set(&["node_a"])));
        assert_eq!(notice.named(), vec![("node_a".to_string(), "chat-pair".to_string())]);
        let mut p = Fake::new(vec![views.0], 60);
        assert_eq!((st.wait(&mut p, "node_a"), p.t), (Release::Stage, 0));
        assert!(st.notes.is_empty(), "{:?}", st.notes);
    }

    /// node_b's staging failed: node_a is staged without a wait. With
    /// `--keep-served` node_a is still the last server, and is held.
    #[test]
    fn a_missing_node_whose_staging_fails_releases_its_partner() {
        let mut st = b_missing(false, false);
        st.staging_failed("node_b");
        let mut p = Fake::new(vec![only_a_serving().0], 60);
        assert_eq!((st.wait(&mut p, "node_a"), p.t), (Release::Stage, 0));
        assert_eq!(st.start.get("chat-pair"), Some(&set(&["node_a"])));

        let mut st = b_missing(true, false);
        st.staging_failed("node_b");
        let r = st.wait(&mut Fake::new(vec![only_a_serving().0], 60), "node_a");
        assert!(matches!(r, Release::Stop(_)), "{r:?}");

        // A node that served when the node phase began still serves after a
        // failed staging: its groups keep it.
        let mut st = Stagger::from_views(&classes(PAIR), &Value::Null, &names(&["node_a", "node_b"]), None);
        st.staging_failed("node_b");
        assert_eq!(st.start.get("chat-pair"), Some(&set(&["node_a", "node_b"])));
    }

    /// Nobody serves `chat-pair` and nothing is on its way back: node_a is
    /// staged at once. node_b then waits for node_a, bounded.
    #[test]
    fn with_every_member_missing_the_first_is_staged_without_the_hold() {
        let rows: &[(&str, &[&str])] = &[("chat-pair", &["node_a", "node_b"]), ("other", &["node_c"])];
        let down = classes_with(rows, &[("chat-pair", "node_a"), ("chat-pair", "node_b")]);
        let a_up = classes_with(rows, &[("chat-pair", "node_b")]);
        for (frames, secs) in [(vec![down.clone(), down.clone(), a_up], 120), (vec![down.clone()], SERVING_BUDGET_SECS)] {
            let mut st = begun(rows, &down, &["node_a", "node_b", "node_c"], None, false, false);
            assert_eq!(st.order, names(&["node_a", "node_b", "node_c"]));
            let mut p = Fake::new(vec![down.clone()], 60);
            assert_eq!((st.wait(&mut p, "node_a"), p.t), (Release::Stage, 0));
            assert!(st.notes.is_empty(), "{:?}", st.notes);
            st.staged(&pend("node_a"));
            let mut p = Fake::new(frames, 60);
            assert_eq!((st.wait(&mut p, "node_b"), p.t), (Release::Stage, secs));
        }
    }

    /// Views that could not be read are not "nobody serves": the node waits.
    #[test]
    fn an_unread_view_does_not_release_a_node() {
        let mut st = Stagger::from_views(&classes(PAIR), &Value::Null, &names(&["node_a", "node_b"]), None);
        let mut p = Fake::new(vec![Value::Null, classes(PAIR)], 30);
        assert_eq!((st.wait(&mut p, "node_a"), p.t), (Release::Stage, 30));
    }

    /// `old` was served before the stack stage and this release does not
    /// list it: it holds no node, and does not keep node_a from counting as
    /// back in `chat-pair`.
    #[test]
    fn a_class_no_longer_listed_holds_no_node() {
        let before: &[(&str, &[&str])] = &[("old", &["node_a", "node_b"]), ("chat-pair", &["node_a", "node_b"])];
        let mut st = begun(before, &classes(PAIR), &["node_a", "node_b"], None, false, false);
        let mut p = Fake::new(vec![classes(PAIR)], 30);
        assert_eq!((st.wait(&mut p, "node_a"), p.t), (Release::Stage, 0));
        st.staged(&pend("node_a"));
        let mut p = Fake::new(vec![classes_with(PAIR, &[("chat-pair", "node_a")]), classes(PAIR)], 30);
        assert_eq!((st.wait(&mut p, "node_b"), p.t), (Release::Stage, 30), "held for chat-pair only");
        assert!(st.notes.is_empty(), "{:?}", st.notes);
    }

    /// A group of four with node_a alone seen serving: the three missing
    /// nodes take nothing from it and are staged without a wait. node_a then
    /// waits for two of them, or for the bound.
    #[test]
    fn a_group_of_four_with_one_member_seen_waits_once() {
        let rows: &[(&str, &[&str])] = &[("quad", &["node_a", "node_b", "node_c", "node_d"])];
        let one = classes_with(rows, &[("quad", "node_b"), ("quad", "node_c"), ("quad", "node_d")]);
        let two = classes_with(rows, &[("quad", "node_c"), ("quad", "node_d")]);
        let three = classes_with(rows, &[("quad", "node_d")]);
        for (frames, secs, bound) in [(vec![one.clone(), two.clone(), three], 120, false), (vec![two], SERVING_BUDGET_SECS, true)] {
            let mut st = begun(rows, &one, &["node_a", "node_b", "node_c", "node_d"], None, false, false);
            assert_eq!(st.order, names(&["node_b", "node_c", "node_d", "node_a"]));
            for n in ["node_b", "node_c", "node_d"] {
                let mut p = Fake::new(vec![one.clone()], 60);
                assert_eq!((st.wait(&mut p, n), p.t), (Release::Stage, 0), "{n}");
                st.staged(&pend(n));
            }
            let mut p = Fake::new(frames, 60);
            assert_eq!((st.wait(&mut p, "node_a"), p.t), (Release::Stage, secs));
            assert_eq!(st.json.last().unwrap()["outcome"], if bound { "bound" } else { "waited" });
            if bound {
                assert_eq!(st.json.last().unwrap()["missing"], json!([
                    {"group": "quad", "node": "node_c", "seen_serving": false},
                    {"group": "quad", "node": "node_d", "seen_serving": false},
                ]));
                assert_eq!(st.json.last().unwrap()["blocked"][0]["have"], json!(["node_b"]));
                st.staged(&pend("node_a"));
                assert!(st.unserved.is_empty(), "node_b still serves it: {:?}", st.unserved);
            }
        }
    }

    /// The controller's own node is the missing one: it is staged last, so
    /// node_a waits for it with nothing restarting, is staged after the
    /// bound, and the controller's node follows once node_a serves.
    #[test]
    fn the_controllers_own_missing_node_does_not_stop_the_roll() {
        let rows: &[(&str, &[&str])] = &[("duo", &["ctrl", "node_a"])];
        let only_a = classes_with(rows, &[("duo", "ctrl")]);
        let nobody = classes_with(rows, &[("duo", "ctrl"), ("duo", "node_a")]);
        let mut st = begun(rows, &only_a, &["node_a"], Some("ctrl"), false, false);
        assert_eq!(st.order, names(&["node_a", "ctrl"]), "not first: the controller's node is always last");
        let mut p = Fake::new(vec![only_a.clone()], 60);
        assert_eq!((st.wait(&mut p, "node_a"), p.t), (Release::Stage, APPLY_BUDGET_SECS));
        assert_eq!(st.json, vec![json!({
            "node": "node_a", "outcome": "bound", "secs": 600,
            "missing": [{"group": "duo", "node": "ctrl", "seen_serving": false}],
            "blocked": [{"group": "duo", "have": [], "need": 1, "pending": []}],
        })]);
        st.staged(&pend("node_a"));
        let mut p = Fake::new(vec![nobody, only_a], 60);
        assert_eq!((st.wait(&mut p, "ctrl"), p.t), (Release::Stage, 60));
    }

    /// The controller's own node is the one held, for a partner that never
    /// serves again: staged after the bound, held with `--keep-served`.
    #[test]
    fn the_controllers_own_node_is_staged_after_the_bound() {
        let rows: &[(&str, &[&str])] = &[("duo", &["ctrl", "node_a"])];
        let a_down = classes_with(rows, &[("duo", "node_a")]);
        for keep_served in [false, true] {
            let mut st = Stagger::from_views(&classes(rows), &Value::Null, &names(&["node_a"]), Some("ctrl"));
            st.keep_served = keep_served;
            st.staged(&pend("node_a"));
            let mut p = Fake::new(vec![a_down.clone()], 60);
            let r = st.wait(&mut p, "ctrl");
            assert_eq!((matches!(r, Release::Stop(_)), p.t), (keep_served, SERVING_BUDGET_SECS), "{r:?}");
            assert_eq!(st.json.last().unwrap()["outcome"], if keep_served { "stopped" } else { "bound" });
        }
    }

    /// node_b is missing from `chat` and the only server of `solo`: it
    /// keeps its place after every other node. node_c, only missing, goes
    /// first.
    #[test]
    fn a_missing_node_that_is_a_sole_server_still_rolls_last() {
        let rows: &[(&str, &[&str])] = &[("chat", &["node_a", "node_b", "node_c"]), ("solo", &["node_b"])];
        let now = classes_with(rows, &[("chat", "node_b"), ("chat", "node_c")]);
        let st = begun(rows, &now, &["node_a", "node_b", "node_c"], None, false, false);
        assert_eq!(st.order, names(&["node_c", "node_a", "node_b"]));
    }

    /// node_b is missing from `chat-pair` and serves `fast`: once it serves
    /// `fast` again after its staging it counts there, though `chat-pair`
    /// still misses it.
    #[test]
    fn a_missing_node_counts_as_back_where_it_serves() {
        let rows: &[(&str, &[&str])] = &[("chat-pair", &["node_a", "node_b"]), ("fast", &["node_b", "node_c"])];
        let missing = classes_with(rows, &[("chat-pair", "node_b")]);
        let down = classes_with(rows, &[("chat-pair", "node_b"), ("fast", "node_b")]);
        let mut st = begun(rows, &missing, &["node_a", "node_b", "node_c"], None, false, false);
        st.staged(&pend("node_b"));
        let mut p = Fake::new(vec![down, missing.clone()], 60);
        assert_eq!((st.wait(&mut p, "node_c"), p.t), (Release::Stage, 60));
        let mut p = Fake::new(vec![missing], 60);
        assert_eq!((st.wait(&mut p, "node_a"), p.t), (Release::Stage, SERVING_BUDGET_SECS), "still on its way back in chat-pair");
        assert_eq!(st.json.last().unwrap()["outcome"], "bound");
    }

    /// `--allow-unserved` does not wait for a missing node: staged at once,
    /// said, with the row.
    #[test]
    fn allow_unserved_does_not_wait_for_a_missing_node() {
        let mut st = b_missing(false, true);
        st.staged(&pend("node_b"));
        let mut p = Fake::new(vec![only_a_serving().0], 60);
        assert_eq!((st.wait(&mut p, "node_a"), p.t), (Release::Stage, 0));
        assert!(st.notes[0].contains("since the stack stage (--allow-unserved)"), "{:?}", st.notes);
        assert_eq!((&st.json[0]["outcome"], &st.json[0]["secs"]), (&json!("bound"), &json!(0)));
    }

    /// `--keep-served` still stops on a missing node, with the command that
    /// resumes under the flag. The exit code of a stop is held by
    /// `the_stagger_reads_the_serving_signal_not_membership`.
    #[test]
    fn keep_served_stops_on_a_missing_node() {
        let mut st = b_missing(true, false);
        st.staged(&pend("node_b"));
        let mut p = Fake::new(vec![only_a_serving().0], 60);
        match st.wait(&mut p, "node_a") {
            Release::Stop(line) => {
                assert!(line.starts_with("node_a not staged: node_b is not serving chat-pair 15 min after it applied"), "{line}");
                assert!(line.ends_with("`noo upgrade --nodes --keep-served` resumes"), "{line}");
            }
            r => panic!("the roll must stop, got {r:?}"),
        }
        assert_eq!(p.t, SERVING_BUDGET_SECS);
        assert_eq!(st.json.last().unwrap()["outcome"], "stopped");
        assert!(st.notes.is_empty(), "{:?}", st.notes);
    }

    /// The last repeated read cannot be read: the default roll says so and
    /// starts from the last answer each view gave; `--keep-served` refuses.
    #[test]
    fn an_unread_last_read_keeps_the_last_answer_for_the_default_roll() {
        let rail = names(&["node_a", "node_b"]);
        let last = (only_a_serving().0, spaces(&[("knowledge", &[("node_a", true)])]));
        let frames = vec![only_a_serving(), last.clone(), (last.0.clone(), Value::Null), (Value::Null, Value::Null)];
        for keep_served in [false, true] {
            let mut notice = after_stack(PAIR, keep_served);
            let mut p = Reads { frames: frames.clone(), i: 0, t: 0, step: 30, said: Vec::new() };
            let (views, readable) = first_views(&mut p, frames[0].clone(), &notice, &rail, None);
            assert_eq!((&views, p.t), (&(Value::Null, Value::Null), NONE_SERVING_BUDGET_SECS));
            assert_eq!(readable, last);
            notice.readable = Some(readable);
            let st = Stagger::begin(&quiet_json(), &views, &rail, None, &mut notice);
            if keep_served {
                assert!(st.is_none(), "refused as unread");
                continue;
            }
            let st = st.expect("the default goes on");
            assert_eq!(st.start.get("chat-pair"), Some(&set(&["node_a", "node_b"])), "node_b is still counted");
            assert_eq!(st.start.get("embed:knowledge"), Some(&set(&["node_a"])));
            let unread = SoleView { sole: vec![], unread: vec!["model classes", "embedding spaces"] };
            assert_eq!(notice.take(&unread), ToSay::default(), "the unread views were said");
        }
    }

    /// The read after the combined wait is made for a staged sole server (or
    /// a group a bound left with no candidate): none when there is neither.
    #[test]
    fn the_views_are_read_at_the_end_only_for_a_staged_sole_server() {
        let rows = classes(SOLO_AND_PAIR);
        for (node, reads) in [("node_a", 1), ("node_b", 0)] {
            let mut st = Stagger::from_views(&rows, &spaces(&[]), &names(&["node_a", "node_b"]), None);
            st.staged_at_secs(&pend(node), 0);
            let mut p = Fake::new(vec![rows.clone()], 30);
            st.finish_with(&mut p);
            assert_eq!(p.reads, reads, "{node}");
        }
    }

    /// Source guard for what only the live roll runs: the read the node
    /// phase starts from goes through the repeated read, on the notice
    /// `begin` judges by, and `begin` refuses before it says.
    #[test]
    fn the_node_phase_starts_from_the_repeated_read() {
        let own = crate::test_src::own_code(include_str!("roll_stagger.rs"));
        let start = crate::test_src::fn_body(&own, "fn start(");
        let read = start.find("let (views, readable) = first_views(&mut Live { g, t0, origin: t0 }, read_views(g), notice, rail, self_node);")
            .expect("the first read is repeated while it does not show who should serve");
        assert!(read < start.find("Stagger::begin(g, &views, rail, self_node, notice)").expect("begin"), "{start}");
        assert!(start.find("notice.skipped = skipped.iter().cloned().collect();").expect("the skipped nodes reach the notice") < read, "{start}");
        assert!(start[read..].contains("notice.readable = Some(readable);"), "{start}");
        assert_eq!(start.matches("read_views(g)").count(), 1, "no other read to start from");
        let begin = crate::test_src::fn_body(&own, "fn begin(");
        let none = begin.find("let none = none_serving(classes, spaces) && notice.expects_servers(rail);").expect("judged from the views begin was given");
        let refuse = begin.find("notice.refusal(&seen, true).or_else(|| notice.refusal_none(none))").expect("refuses");
        let say = begin.find("notice.say(g, &seen);").expect("says");
        assert!(none < refuse && refuse < say, "{begin}");
        assert!(begin[say..].contains("if none {\n            notice.say_none(g);\n        }"), "{begin}");
        assert!(begin.find("notice.short_line(&short).print(g);").expect("says the short groups") > say, "{begin}");
        let carried = begin.find("st.carry_named(&notice.named());").expect("the named nodes reach the stagger");
        assert!(say < carried, "after this read's own sole servers are named");
        let wait = crate::test_src::fn_body(&own, "fn first_views(");
        assert!(wait.contains("while let Some(why) = notice.awaited(&views, last.as_ref(), rail, self_node) {"), "{wait}");
        assert!(wait.contains("if secs >= NONE_SERVING_BUDGET_SECS {\n            break;"), "{wait}");
        assert!(wait.contains("live.tick(secs);"), "a live line on a terminal: {wait}");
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
        let alone = refused("roll_stagger::Stagger::start(g, &names, Some(&me), &[],", "            ");
        let fleet = refused("roll_stagger::Stagger::start(g, &names, me.as_deref(), &skipped_names,", "    ");
        assert_eq!(n.matches("Stagger::start(").count(), 2);
        for stage in ["provision_one(", "upgrade_self_node("] {
            assert!(!n[..alone].contains(stage), "{stage} before the first read");
        }
        assert!(!n[..fleet].contains("provision_one("), "a rail node staged before the read");
        assert_eq!(n[..fleet].matches("upgrade_self_node(").count(), 1, "the self-only path's own");
        let own = crate::test_src::own_code(include_str!("roll_stagger.rs"));
        let start = crate::test_src::fn_body(&own, "fn start(");
        assert!(start.trim_end_matches(|c: char| c == '}' || c.is_whitespace()).ends_with("Stagger::begin(g, &views, rail, self_node, notice)"), "its refusal is returned: {start}");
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
        assert!(body.contains("stage_rail(\n        &rail_order, &skipped, &mut stagger, &mut reads,"), "the rail is staged in the stagger's order");
        let before_rail = body.find("stagger.before(g, n)").expect("a wait before each rail staging");
        assert!(before_rail < first_stage);
        assert!(crate::test_src::fn_body(src, "fn stage_rail<R>(").contains("stagger.staged(&p)"), "every staged rail node is recorded");
        let before_self = body.find("stagger.before(g, me)").expect("a wait before the self node");
        let self_stage = body.find("upgrade_self_node(g, me, &mut failed, &mut pending, &mut reads)").expect("the self node");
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
        let read = at("roll_stagger::Stagger::start(g, &names, Some(&me), &[], allow_unserved, notice)");
        let probed = at("stagger.note_probe(&me, before[0].1.as_ref());");
        let stage = at("upgrade_self_node(g, &me, &mut failed, &mut pending, &mut reads)");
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
        /// How many times the views were read.
        reads: usize,
    }
    impl Fake {
        fn new(classes: Vec<Value>, step: u64) -> Fake {
            Fake::with_nodes(classes.into_iter().map(|c| (c, Value::Null)).collect(), step)
        }
        fn with_nodes(frames: Vec<(Value, Value)>, step: u64) -> Fake {
            Fake { frames, i: 0, t: 0, step, applied: true, reads: 0 }
        }
    }
    impl Probe for Fake {
        fn views(&mut self) -> (Value, Value, Value) {
            self.reads += 1;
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

    /// node_a never serves again after its own restart, having applied its
    /// bundle or not: after the bound the default stages node_b and says
    /// why. `--keep-served` stops the node phase, naming who does not serve
    /// what and how to resume.
    #[test]
    fn a_node_that_never_serves_again_stops_only_a_keep_served_roll() {
        let a_down = classes_with(PAIR, &[("chat-pair", "node_a")]);
        for (applied, secs, why) in [
            (true, SERVING_BUDGET_SECS, "node_a is not serving chat-pair 15 min after it applied"),
            (false, APPLY_BUDGET_SECS, "node_a has not applied its bundle after 10 min"),
        ] {
            for keep_served in [false, true] {
                let mut st = Stagger::from_views(&classes(PAIR), &Value::Null, &names(&["node_a", "node_b"]), None);
                st.keep_served = keep_served;
                st.staged(&pend("node_a"));
                let mut p = Fake::new(vec![a_down.clone()], 60);
                p.applied = applied;
                let r = st.wait(&mut p, "node_b");
                assert_eq!(p.t, secs, "bounded");
                assert!(st.pending.contains_key("node_a"));
                let outcome = st.json.last().unwrap()["outcome"].clone();
                match r {
                    Release::Stop(line) => {
                        assert!(keep_served, "the default does not stop: {line}");
                        assert!(line.starts_with(&format!("node_b not staged: {why}")), "{line}");
                        assert!(line.contains("the nodes after it are not rolled"), "{line}");
                        assert!(line.ends_with("`noo upgrade --nodes --keep-served` resumes") && !line.contains("--allow-unserved"), "{line}");
                        assert_eq!(outcome, "stopped");
                    }
                    Release::Stage => {
                        assert!(!keep_served, "--keep-served stops");
                        assert!(st.notes[0].starts_with(&format!("node_b: staged after {secs}s although {why}: ")), "{}", st.notes[0]);
                        assert_eq!(outcome, "bound");
                    }
                }
            }
        }
    }

    /// The waits a roll was given are the ones its stagings wait, whichever
    /// phase runs out and with or without `--keep-served`, and the lines name
    /// them. Mutations: in `wait`, compare with a default constant instead of
    /// the setting; in `begin`, do not hand the notice's timing on.
    #[test]
    fn a_roll_waits_as_long_as_its_timing_says() {
        let a_down = classes_with(PAIR, &[("chat-pair", "node_a")]);
        let rail = names(&["node_a", "node_b"]);
        for (applied, secs, why) in [
            (true, 200, "node_a is not serving chat-pair 200 s after it applied"),
            (false, 120, "node_a has not applied its bundle after 2 min"),
        ] {
            for keep_served in [false, true] {
                let mut notice = Notice::new(false, keep_served);
                notice.timing = RollTiming { apply_wait_secs: 120, serve_wait_secs: 200, ..RollTiming::default() };
                let mut st = Stagger::begin(&quiet_json(), &(classes(PAIR), spaces(&[])), &rail, None, &mut notice).expect("nothing to refuse");
                st.staged(&pend("node_a"));
                let mut p = Fake::new(vec![a_down.clone()], 20);
                p.applied = applied;
                let r = st.wait(&mut p, "node_b");
                assert_eq!((matches!(r, Release::Stop(_)), p.t), (keep_served, secs), "{r:?}");
                let said = match &r {
                    Release::Stop(line) => line,
                    Release::Stage => &st.notes[0],
                };
                assert!(said.contains(why), "{said}");
            }
        }
        // A member that is away without having been staged: the apply wait.
        let mut st = Stagger::from_views(&classes(PAIR), &Value::Null, &rail, None);
        st.timing = RollTiming { apply_wait_secs: 120, serve_wait_secs: 200, ..RollTiming::default() };
        let mut p = Fake::new(vec![a_down], 20);
        assert_eq!((st.wait(&mut p, "node_b"), p.t), (Release::Stage, 120));
        let mut notice = Notice::new(true, false);
        notice.timing = st.timing;
        let line = notice.short_line(&[("chat-pair".to_string(), names(&["node_a"]))]).lines.remove(0);
        assert!(line.contains("(up to 2 min to apply, then 200 s to serve)"), "{line}");
    }

    /// From the file to the wait: what noomesh.yaml sets is said once, handed
    /// to the stagger and waited for; a value that is refused gives the line
    /// the roll ends with, and leaves the waits as they were. Mutation: drop
    /// `self.timing = timing` in `read_timing`.
    #[test]
    fn a_roll_takes_its_waits_from_the_file() {
        let path = std::env::temp_dir().join(format!("noo-roll-timing-{}.yaml", std::process::id()));
        let read = |text: &str, json: bool| {
            std::fs::write(&path, text).unwrap();
            let mut n = Notice::new(false, false);
            let said = n.read_timing(&path, json);
            (n, said)
        };
        let (n, said) = read("cluster:\n  monitoring: lean\n", false);
        assert_eq!((n.timing, said), (RollTiming::default(), Ok(None)), "the defaults say nothing");
        let (n, said) = read("roll_timing:\n  serve_wait_secs: 60\n", true);
        assert_eq!(said, Err("roll refused: roll_timing.serve_wait_secs out of range: 60 (allowed 180 to 7200 whole seconds)".to_string()));
        assert_eq!(n.timing, RollTiming::default());

        let set = "roll_timing:\n  serve_wait_secs: 200\n  report_wait_secs: 180\n";
        let (_, said) = read(set, true);
        let row: Value = serde_json::from_str(&said.unwrap().expect("a row")).expect("one JSON line");
        assert_eq!(row["roll_timing"]["not_default"], json!(["serve_wait_secs", "report_wait_secs"]));
        let (mut n, said) = read(set, false);
        assert_eq!(said.unwrap().as_deref(), Some("roll_timing in noomesh.yaml sets this roll's waits: serve_wait_secs 200 s (default 900 s), report_wait_secs 180 s (default 600 s)"));
        assert_eq!(n.timing.report_wait_secs, 180);
        let _ = std::fs::remove_file(&path);

        let mut st = Stagger::begin(&quiet_json(), &(classes(PAIR), spaces(&[])), &names(&["node_a", "node_b"]), None, &mut n).expect("nothing to refuse");
        st.staged(&pend("node_a"));
        let mut p = Fake::new(vec![classes_with(PAIR, &[("chat-pair", "node_a")])], 20);
        assert_eq!((st.wait(&mut p, "node_b"), p.t), (Release::Stage, 200));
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
        assert!(nodes.contains("roll_stagger::Stagger::start(g, &names, me.as_deref(), &skipped_names, allow_unserved, notice)"), "{nodes}");
        assert!(nodes.contains("let skipped_names: Vec<String> = skipped.iter().map(|(n, _)| n.clone()).collect();"), "{nodes}");
        let rail = crate::test_src::fn_body(&up, "fn stage_rail<R>(");
        assert_eq!(rail.matches("out.failed.push(n.clone());\n                stagger.staging_failed(n);").count(), 2,
            "a staging that failed, or whose read did, is told to the stagger: {rail}");
        assert!(nodes.contains("Some(line) => (1, line.clone()),"), "a stop ends the node phase with exit 1 and its own line");
        for at in ["Release::Stop(line) = stagger.before(g, n)", "Release::Stop(line) = stagger.before(g, me)"] {
            assert!(nodes.contains(at), "a stop is honoured at {at}");
        }
        assert!(nodes.contains("&mut reads);\n            if let Some(p) = pending.iter().find(|p| p.node == *me) {\n                stagger.staged(p);\n            }\n            stopped = reads.stop_line();"),
            "refused sign-ins that end with the controller's own node close the phase with their line");
    }
}
