// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Moves GPU services back to the card once it answers again, and says so.
//!
//! The launcher starts the stack without a GPU it cannot use and records what
//! runs without it. The host helper carries that record in its heartbeat and
//! has an operation, `gpu-recover`, that restarts the recorded
//! `nvidia-exporter` and `ollama-embed` with the GPU. The helper does not
//! decide when. This module does:
//!
//! - the card has answered in several heartbeats in a row of the controller's
//!   own node (`gpu_contention`) and is not lent or yielded;
//! - no other recovery is queued, running or unfinished;
//! - the embedder is away while its container is replaced ([`gate`]), so either
//!   another embed target embeds, or the embedder has had no request for a
//!   while; a chat its container is answering is not cut either;
//! - a try that did not work is followed by a wait, and after a few of them
//!   the gateway stops until the card is lost again or the host restarts. A
//!   card that is lost on every move does not get round that: moves that did
//!   not work are also bounded by the day.
//!
//! State decides, not the moment the card came back: the record and the results
//! in the spool are read on every look, and the time of the last loss is kept
//! in Redis, so a gateway restart loses only the count of good readings and of
//! the tries whose file in the spool is not read ([`with_refused`]). A look
//! is woken by each heartbeat of the controller's node; the loop's own period
//! (`gpu_recovery.interval_secs`) covers the time without one.
//!
//! [`decide`], [`gate`], [`health`] and [`plan`] are pure; [`look_on`] is one
//! look over [`World`], which a test replaces.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::config::GpuRecoveryConfig;
use crate::host_daemon::{GpuFacts, GpuLine};
use crate::operator_alert::OperatorAlert;
use crate::spool_read;
use crate::state::AppState;

const OP: &str = "gpu-recover";
const EMBEDDER: &str = "ollama-embed";
/// What the operation restarts. Any other recorded service is reported to the
/// operator and never asked for.
const MOVABLE: [&str; 2] = ["nvidia-exporter", EMBEDDER];
/// `requested_by` of the gateway's own commands.
const ASKED_BY: &str = "gpu_recover";
// How the helper's reasons say three things (node-agent-go/internal/hostd/
// gpu_recover.go; tests/test_gpu_recover_contract.py compares the two).
/// The setting keeps the embedder on CPU.
const BY_CHOICE: &str = "NOO_COMPOSE_GPU=0";
/// The recovery ended before it touched the service.
const UNCHANGED: &str = "nothing was changed";
/// The recovery found an earlier move it could not end.
const EARLIER_MOVE: &str = "an earlier move of the embedder is not finished";

/// A node report older than this says nothing about the card now.
const REPORT_LIFE_SECS: i64 = 90;
/// A result older than this is not announced any more.
const RECENT_SECS: i64 = 3600;
/// How long the embedder may take to embed after its move (it loads its model).
const FIRST_ANSWER_SECS: i64 = 300;
/// A move of the embedder that has not ended after this long is told.
const UNRESOLVED_AFTER_SECS: i64 = 600;
/// The card is back and the services are not, for this long: told once.
const WAIT_TOLD_SECS: i64 = 4 * 3600;
/// A claimed command without a result this long after it was written is of a
/// helper that is gone: a live one answers at once.
const CLAIM_LIFE_SECS: i64 = 600;
const DAY_SECS: i64 = 86_400;
/// Waits in units of `retry_after_secs` (1 minute by default), by how many
/// came before. After a try that did not work, and after an answer that
/// changed nothing because something else was going on.
const SOON: [i64; 3] = [1, 5, 15];
/// After an answer that disagrees with what the gateway sees.
const RARELY: [i64; 3] = [15, 30, 60];
/// An event is told once: its key is kept this long.
const TOLD_FOR_SECS: i64 = 30 * DAY_SECS;
/// The longest a look may take, and within it the question to other targets.
const LOOK_LIMIT: Duration = Duration::from_secs(120);
const OTHERS_LIMIT: Duration = Duration::from_secs(30);
/// The most of a helper's reason that is kept.
const REASON_BYTES: usize = 400;

pub const KIND_DEGRADED: &str = "gpu_services.degraded";
pub const KIND_MOVED: &str = "gpu_services.moved";
pub const KIND_NOT_MOVED: &str = "gpu_services.not_moved";
pub const KIND_UNRESOLVED: &str = "gpu_services.move_unresolved";
pub const KIND_WAITING: &str = "gpu_services.waiting";
pub const KIND_OFF: &str = "gpu_services.recovery_off";
pub const KIND_SILENT: &str = "gpu_services.embedder_silent";

// ── What is known ───────────────────────────────────────────────────────

/// The card as the controller's own node last reported it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Card {
    /// The heartbeat carried no GPU state.
    #[default]
    Unknown,
    /// The driver lost it.
    Lost,
    /// The node could not measure it.
    NoAnswer,
    /// It answers, and is lent to someone or yielded to other work.
    Taken,
    Good,
}

/// Read `gpu_contention` (node agent, `internal/gpuyield`) in a heartbeat as it
/// was sent. The stored node record does not do: it keeps the last value when a
/// heartbeat carries none.
pub fn card_reading(beat: &Value) -> Card {
    let gc = &beat["gpu_contention"];
    let (Some(state), Some(method)) = (gc["state"].as_str(), gc["method"].as_str()) else {
        return Card::Unknown;
    };
    let unmeasured = gc["unmeasured"].as_str().unwrap_or("");
    if unmeasured == "driver-lost" {
        return Card::Lost;
    }
    if !unmeasured.is_empty() || method.is_empty() || method == "not-measured" {
        return Card::NoAnswer;
    }
    let lent = gc["held_cards"].as_array().is_some_and(|h| !h.is_empty());
    match state {
        "free" | "shared" if !lent => Card::Good,
        _ => Card::Taken,
    }
}

/// The card over the heartbeats this gateway has received.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CardSeen {
    pub card: Card,
    /// When the last heartbeat came, unix seconds.
    pub at: i64,
    /// Good readings in a row.
    pub good: u32,
    /// When the card was last reported lost; 0 = not since the start.
    pub lost_at: i64,
}

impl CardSeen {
    const NEVER: CardSeen = CardSeen { card: Card::Unknown, at: 0, good: 0, lost_at: 0 };

    fn read(&mut self, card: Card, at: i64) {
        self.card = card;
        self.at = at;
        self.good = if card == Card::Good { self.good.saturating_add(1) } else { 0 };
        if card == Card::Lost {
            self.lost_at = at;
        }
    }
}

/// One service in a finished recovery (`gpu_recover.services[]`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Moved {
    pub service: String,
    pub outcome: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub down_s: i64,
}

/// A finished recovery (`gpu_recover` in the helper's result).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Outcome {
    pub outcome: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub services: Vec<Moved>,
}

impl Outcome {
    fn clipped(mut self) -> Self {
        self.reason = crate::text::clip(&self.reason, REASON_BYTES).to_string();
        for s in &mut self.services {
            s.reason = crate::text::clip(&s.reason, REASON_BYTES).to_string();
        }
        self
    }
}

/// One `gpu-recover` in the spool, whoever asked for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Past {
    pub name: String,
    /// When its file was last written, unix seconds.
    pub at: i64,
    /// Asked for by the gateway and not picked up by the helper yet.
    pub ours_queued: bool,
    /// `None` while it is queued or running.
    pub done: Option<Outcome>,
}

/// Everything one look sees.
#[derive(Debug, Clone)]
pub struct Seen {
    pub now: i64,
    /// When the helper's heartbeat was written.
    pub helper_at: i64,
    pub lines: Vec<GpuLine>,
    /// Since when a move of the embedder has not ended.
    pub pending: Option<i64>,
    /// Oldest first.
    pub past: Vec<Past>,
    /// False when the spool could not be read: `past` is then empty and says
    /// nothing.
    pub past_known: bool,
    pub card: CardSeen,
    /// When the host started.
    pub boot: i64,
}

/// A command of this gateway.
#[derive(Debug, Clone)]
struct Asked {
    name: String,
    at: i64,
    /// When its result was first seen and not read.
    refused_at: Option<i64>,
}

/// What is remembered between looks.
#[derive(Debug, Clone, Default)]
pub struct Memory {
    /// When the card was last seen lost, by this gateway or the one before it.
    lost_at: i64,
    /// `lost_at` was read from, and last written to, where it is kept.
    lost_read: bool,
    lost_saved: i64,
    /// Nothing is degraded and nothing is left to say: no need to read the spool.
    settled: bool,
    /// The newest time a movable service was recorded.
    newest_line: i64,
    /// Since when the card is back and the services are not.
    waiting_since: Option<i64>,
    told_waiting: Option<i64>,
    /// The result whose move was announced.
    told_moved: Option<String>,
    /// The result that said the setting keeps the embedder on CPU.
    told_off: Option<String>,
    /// The result after which the embedder embedded.
    answered: Option<String>,
    /// The embedder's line (its `since`) that the setting explains.
    chosen: Option<i64>,
    /// When the last move that did not end at once began.
    move_since: Option<i64>,
    /// The gateway's last command, by name.
    asked: Option<String>,
    /// Every command of this gateway, as long as its result can be there.
    asks: Vec<Asked>,
    /// Why files of the spool were not read at the last look, as logged.
    refused: Vec<String>,
    /// Why the last command could not be written.
    not_queued: Option<String>,
    /// The last result, for the status of a look that reads none.
    last: Value,
    /// Why the spool could not be read, as logged.
    unread: Option<String>,
    files: SpoolCache,
}

// ── What to do ──────────────────────────────────────────────────────────

/// Why nothing is asked for now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// A recovery is queued or running.
    Running,
    /// The helper has not ended an earlier move of the embedder yet.
    Unfinished,
    /// The helper left the recorded services alone, and nothing changed since.
    LeftAlone,
    /// The spool could not be read, so what went before is not known.
    SpoolUnreadable,
    /// No recent report of the card.
    NoReport,
    CardLost,
    CardNoAnswer,
    CardTaken,
    /// The card answers, not often enough in a row yet.
    Counting,
    /// The last answer was not a success; the next try is not before this time.
    Until(i64),
    /// A chat is being answered on the controller's node.
    ChatOpen,
    /// An embed request is open and no other target embeds.
    EmbedsInUse,
    /// The embedder was used a moment ago and no other target embeds.
    NoOtherTarget,
    /// The command could not be written to the spool.
    NotQueued,
}

impl Why {
    pub fn as_str(self) -> &'static str {
        match self {
            Why::Running => "running",
            Why::Unfinished => "unfinished_move",
            Why::LeftAlone => "left_alone",
            Why::SpoolUnreadable => "spool_unreadable",
            Why::NoReport => "no_card_report",
            Why::CardLost => "card_lost",
            Why::CardNoAnswer => "card_not_measured",
            Why::CardTaken => "card_lent_or_yielded",
            Why::Counting => "counting_readings",
            Why::Until(_) => "waiting_to_retry",
            Why::ChatOpen => "chat_open",
            Why::EmbedsInUse => "embeds_in_use",
            Why::NoOtherTarget => "no_other_embed_target",
            Why::NotQueued => "not_queued",
        }
    }

    /// The card is back and only this is in the way: what it is, in words.
    fn holds_back(self) -> Option<&'static str> {
        match self {
            Why::Until(_) => Some("the last request did not move them, and the next one is due later"),
            Why::ChatOpen => Some("a chat is being answered on the controller's node"),
            Why::EmbedsInUse => Some("the embedder is in use and no other embed target answers"),
            Why::NoOtherTarget => Some("the embedder was used a moment ago and no other embed target answers"),
            Why::NotQueued => Some("the request could not be written for the host helper (`noo cluster verify --controller` says why)"),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Next {
    /// Nothing recorded that can be moved.
    Nothing,
    /// The operator's setting keeps the embedder on CPU.
    Off,
    /// This many tries did not work; no more until something changes. `day`:
    /// it is the bound on a day that was reached, which a new loss does not lift.
    GaveUp { tries: u32, day: bool },
    Wait(Why),
    Ask,
}

fn movable(l: &GpuLine) -> bool {
    MOVABLE.contains(&l.service.as_str())
}

/// Zero for a time in the future: the clock was set back, or the value is bad.
/// Taken as it is, or as now, it would make every result one of another loss.
fn not_future(at: i64, now: i64) -> i64 {
    if at > now { 0 } else { at }
}

/// When a movable service was last recorded.
fn recorded_at(lines: &[GpuLine], now: i64) -> i64 {
    lines.iter().filter(|l| movable(l)).map(|l| not_future(l.since, now)).max().unwrap_or(0)
}

/// Results from before this time are of another loss: a line was recorded
/// since, the card was seen lost since, or the host restarted.
fn since_when(seen: &Seen, mem: &Memory) -> i64 {
    recorded_at(&seen.lines, seen.now).max(not_future(mem.lost_at, seen.now)).max(not_future(seen.boot, seen.now))
}

/// The finished recoveries since then, newest first.
fn finished(past: &[Past], from: i64) -> impl Iterator<Item = (&Past, &Outcome)> {
    past.iter().rev().filter(move |p| p.at >= from).filter_map(|p| p.done.as_ref().map(|d| (p, d)))
}

fn in_flight(past: &[Past]) -> bool {
    past.iter().any(|p| p.done.is_none())
}

/// Did this recovery touch a service and not get it on the GPU? One that
/// ended before it changed anything (`busy`, `still_lost`, Docker or the
/// launcher did not answer) is no try.
fn is_failed_try(o: &Outcome) -> bool {
    !o.reason.contains(EARLIER_MOVE)
        && o.services
            .iter()
            .any(|s| matches!(s.outcome.as_str(), "fell_back" | "failed") && !s.reason.contains(UNCHANGED))
}

/// Tries in a row that did not work.
fn failed_tries(past: &[Past], from: i64) -> u32 {
    finished(past, from).take_while(|(_, o)| o.outcome != "recovered").filter(|(_, o)| is_failed_try(o)).count() as u32
}

/// Tries that did not work in the last day, whatever happened between them.
fn failed_today(seen: &Seen) -> u32 {
    finished(&seen.past, seen.boot.max(seen.now - DAY_SECS)).filter(|(_, o)| is_failed_try(o)).count() as u32
}

/// The services the last recovery skipped for a reason of their own. In a
/// recovery that did not work, a skip only means "not reached".
fn left_alone(past: &[Past], from: i64) -> Vec<Moved> {
    match finished(past, from).next() {
        Some((_, o)) if matches!(o.outcome.as_str(), "recovered" | "skipped") => {
            o.services.iter().filter(|s| s.outcome == "skipped").cloned().collect()
        }
        _ => Vec::new(),
    }
}

/// Does the operator's setting keep the embedder on CPU?
fn by_choice(alone: &[Moved]) -> bool {
    alone.iter().any(|s| s.service == EMBEDDER && s.reason.contains(BY_CHOICE))
}

fn embedder_line(seen: &Seen) -> Option<i64> {
    seen.lines.iter().find(|l| l.service == EMBEDDER).map(|l| l.since)
}

/// [`by_choice`] now, or, when the spool could not be read, as last known for
/// the same line.
fn is_chosen(seen: &Seen, mem: &Memory) -> bool {
    if seen.past_known {
        by_choice(&left_alone(&seen.past, since_when(seen, mem)))
    } else {
        mem.chosen.is_some() && mem.chosen == embedder_line(seen)
    }
}

fn step(steps: [i64; 3], nth: usize) -> i64 {
    steps[nth.saturating_sub(1).min(steps.len() - 1)]
}

/// When a recovery may be asked for again. A try that did not work holds the
/// next one off whatever was lost since; an answer that changed nothing only
/// within the same loss, and longer each time it repeats.
fn next_at(seen: &Seen, from: i64, first: i64) -> i64 {
    let tries = failed_tries(&seen.past, seen.boot) as usize;
    let after_try = finished(&seen.past, seen.boot)
        .find(|(_, o)| tries > 0 && is_failed_try(o))
        .map_or(0, |(p, _)| p.at + step(SOON, tries) * first);
    let same: Vec<_> = finished(&seen.past, from).take_while(|(_, o)| !is_failed_try(o)).collect();
    let after_answer = same.first().map_or(0, |(p, o)| {
        let steps = if matches!(o.outcome.as_str(), "busy" | "failed") { SOON } else { RARELY };
        p.at + step(steps, same.len()) * first
    });
    after_try.max(after_answer)
}

fn card_gate(seen: &Seen, set: &GpuRecoveryConfig) -> Option<Why> {
    if seen.now - seen.card.at > REPORT_LIFE_SECS {
        return Some(Why::NoReport);
    }
    match seen.card.card {
        Card::Unknown => Some(Why::NoReport),
        Card::Lost => Some(Why::CardLost),
        Card::NoAnswer => Some(Why::CardNoAnswer),
        Card::Taken => Some(Why::CardTaken),
        Card::Good => (seen.card.good < set.good_readings()).then_some(Why::Counting),
    }
}

/// Everything but the embedder's own condition ([`gate`]), which can cost a
/// request to find out and is looked at only on `Ask`.
pub fn decide(seen: &Seen, mem: &Memory, set: &GpuRecoveryConfig) -> Next {
    if in_flight(&seen.past) {
        return Next::Wait(Why::Running);
    }
    if seen.pending.is_some() {
        return Next::Wait(Why::Unfinished);
    }
    let mut mine = seen.lines.iter().filter(|l| movable(l)).peekable();
    if mine.peek().is_none() {
        return Next::Nothing;
    }
    if !seen.past_known {
        return Next::Wait(Why::SpoolUnreadable);
    }
    let from = since_when(seen, mem);
    let alone = left_alone(&seen.past, from);
    if mine.all(|l| alone.iter().any(|s| s.service == l.service)) {
        return if by_choice(&alone) { Next::Off } else { Next::Wait(Why::LeftAlone) };
    }
    let (tries, today) = (failed_tries(&seen.past, from), failed_today(seen));
    if today >= 2 * set.max_tries() {
        return Next::GaveUp { tries: today, day: true };
    }
    if tries >= set.max_tries() {
        return Next::GaveUp { tries, day: false };
    }
    if let Some(why) = card_gate(seen, set) {
        return Next::Wait(why);
    }
    let at = next_at(seen, from, set.retry_after_secs());
    if seen.now < at {
        return Next::Wait(Why::Until(at));
    }
    Next::Ask
}

/// How the embedder is used now.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Usage {
    /// Chats its container, or the controller's own node, is answering.
    pub chats: usize,
    /// Embed requests open to it, and when one last began or ended.
    pub open: usize,
    pub last: i64,
    /// When the gateway began to count: before it, unknown.
    pub watched_from: i64,
}

/// May the embedder's container be replaced now? No chat may be cut, and
/// embedding must go on: another target answers, or nobody has asked for
/// `idle` seconds. There is no time limit.
pub fn gate(u: Usage, now: i64, idle: i64, other_answers: bool) -> Option<Why> {
    if u.chats > 0 {
        return Some(Why::ChatOpen);
    }
    if other_answers {
        return None;
    }
    if u.open > 0 {
        return Some(Why::EmbedsInUse);
    }
    (now - u.last.max(u.watched_from) < idle).then_some(Why::NoOtherTarget)
}

/// Is a model call to `backend` at `url` one the embedder's container may be
/// answering? Its own door, or an ollama behind an agent of the controller's
/// node (`hosts`), which may pass the call on to it.
fn may_be_its_chat(url: &str, backend: &str, hosts: &[String]) -> bool {
    if crate::embedding_client::is_stack_embedder_url(url) {
        return true;
    }
    let ollama = backend.is_empty() || backend.split(':').next() == Some("ollama");
    ollama
        && reqwest::Url::parse(url).is_ok_and(|u| u.host_str().is_some_and(|h| hosts.iter().any(|x| x.eq_ignore_ascii_case(h))))
}

// ── After a move ────────────────────────────────────────────────────────

/// `recovered` says that the container runs, not that it embeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Health {
    /// Nothing to watch.
    NotWatched,
    Answers,
    /// Not yet; it may still be loading its model.
    Loading,
    Silent,
    /// Its silence was announced, and the gateway has no endpoint for it now.
    NoEndpoint,
}

/// `moved_at` is a recent move; `silent_open` says that its silence was
/// announced and not closed.
pub fn health(moved_at: Option<i64>, silent_open: bool, now: i64, answers: Option<bool>) -> Health {
    match answers {
        None if silent_open => Health::NoEndpoint,
        None => Health::NotWatched,
        Some(true) => Health::Answers,
        Some(false) if moved_at.is_some_and(|t| now - t < FIRST_ANSWER_SECS) => Health::Loading,
        Some(false) => Health::Silent,
    }
}

/// The newest finished recovery, when it moved the embedder.
fn moved_embedder(past: &[Past]) -> Option<&Past> {
    let (p, o) = finished(past, 0).next()?;
    o.services.iter().any(|s| s.service == EMBEDDER && s.outcome == "recovered").then_some(p)
}

/// The recent move to watch the embedder after, until it embedded.
fn to_watch<'a>(past: &'a [Past], mem: &Memory, now: i64) -> Option<&'a Past> {
    moved_embedder(past).filter(|p| mem.answered.as_deref() != Some(p.name.as_str()) && now - p.at <= RECENT_SECS)
}

/// A move that has not ended, for long or with the embedder down: it may not be
/// running, on the GPU or on CPU.
fn unresolved(seen: &Seen) -> bool {
    let Some(since) = seen.pending else { return false };
    if seen.now - since >= UNRESOLVED_AFTER_SECS {
        return true;
    }
    !in_flight(&seen.past)
        && finished(&seen.past, 0).next().is_some_and(|(p, o)| {
            seen.helper_at > p.at && o.services.iter().any(|s| s.service == EMBEDDER && s.outcome == "failed")
        })
}

/// What is known of a move of the embedder that was announced as not ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Move {
    /// None, or nothing new about it.
    Quiet,
    Unresolved,
    /// The helper does not name it any more, and nothing says that the
    /// embedder runs: after a day the helper drops it without looking.
    Dropped,
    Ended,
}

/// Did a result since the move began say where the embedder runs?
fn result_ends_move(seen: &Seen, mem: &Memory) -> bool {
    mem.move_since.is_some_and(|since| {
        finished(&seen.past, since)
            .find_map(|(_, o)| o.services.iter().find(|s| s.service == EMBEDDER))
            .is_some_and(|s| matches!(s.outcome.as_str(), "recovered" | "fell_back"))
    })
}

/// `open`: it was announced and not closed. `answers`: whether the embedder
/// embeds now, `None` when the gateway has no endpoint for it.
fn move_state(seen: &Seen, mem: &Memory, open: bool, answers: Option<bool>) -> Move {
    if unresolved(seen) {
        return Move::Unresolved;
    }
    if !open || !is_current(seen) {
        return Move::Quiet;
    }
    // Without an endpoint, only the helper can say it: within a day it lets go
    // of a move that it ended.
    let by_helper = || mem.move_since.is_some_and(|since| seen.now - since < DAY_SECS);
    if result_ends_move(seen, mem) || answers.unwrap_or_else(by_helper) {
        Move::Ended
    } else {
        Move::Dropped
    }
}

// ── What to say ─────────────────────────────────────────────────────────

/// One thing to tell the operator. The alert funnel says a standing condition
/// once, reminds of it, and closes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Say {
    /// `why`: what the gateway waits for, for the reminders.
    Degraded { lines: Vec<GpuLine>, why: Option<Why> },
    /// Closes `Degraded`.
    NotDegraded(String),
    /// Some services moved; others are still recorded.
    Moved { result: String, text: String },
    GaveUp { tries: u32, day: bool, last: Outcome },
    /// Closes `GaveUp`.
    NothingLeft,
    Unresolved,
    /// The same condition, once the helper does not name the move any more.
    Dropped,
    /// Closes `Unresolved` and `Dropped`.
    Resolved,
    /// The card has been back since then and the services have not.
    Waiting { since: i64, hours: i64, why: Why },
    Off { result: String },
    Silent,
    /// Closes `Silent`.
    NotSilent(&'static str),
}

fn names<'a>(services: impl Iterator<Item = &'a str>) -> String {
    services.collect::<Vec<_>>().join(", ")
}

/// "GPU is back: moved …", when the recovery moved anything.
fn moved_text(o: &Outcome) -> Option<String> {
    let moved: Vec<&Moved> = o.services.iter().filter(|s| s.outcome == "recovered").collect();
    if moved.is_empty() {
        return None;
    }
    let down = match moved.iter().find(|s| s.service == EMBEDDER && s.down_s > 0) {
        Some(s) => format!(" (the embedder was down {} s)", s.down_s),
        None => String::new(),
    };
    Some(format!("GPU is back: moved {}{down}.", names(moved.iter().map(|s| s.service.as_str()))))
}

const ON_GPU_AGAIN: &str = "No service is recorded as running without the GPU any more.";
const OFF_BY_SETTING: &str = "The embedder stays on CPU: the setting that turns its GPU off is on.";
const EMBEDS_AGAIN: &str = "The embedder answers embedding requests again.";
const NOT_ASKED: &str = "The gateway has no endpoint for the stack's own embedder any more, so it does not ask it.";

/// Does what is recorded now follow the last result? Not while a recovery or a
/// move goes on, not when the spool could not be read, and not in a heartbeat
/// from before the result.
fn is_current(seen: &Seen) -> bool {
    seen.past_known
        && seen.pending.is_none()
        && !in_flight(&seen.past)
        && finished(&seen.past, 0).next().is_none_or(|(p, _)| seen.helper_at > p.at)
}

/// What to say after a look. Repeating a line is harmless: the funnel and the
/// memory keep each message to one.
pub fn plan(seen: &Seen, mem: &Memory, next: Next, health: Health, moving: Move) -> Vec<Say> {
    let mut out = Vec::new();
    match health {
        Health::Silent => out.push(Say::Silent),
        Health::Answers => out.push(Say::NotSilent(EMBEDS_AGAIN)),
        Health::NoEndpoint => out.push(Say::NotSilent(NOT_ASKED)),
        Health::NotWatched | Health::Loading => {}
    }

    // An embedder that may be down is not the end of anything.
    let current = is_current(seen) && moving != Move::Dropped;
    let embeds = !matches!(health, Health::Loading | Health::Silent);
    let last = finished(&seen.past, 0).next();
    // By the operator's choice is not degraded.
    let chosen = is_chosen(seen, mem);
    let wanting: Vec<GpuLine> = seen.lines.iter().filter(|l| !(chosen && l.service == EMBEDDER)).cloned().collect();
    let moved = last
        .filter(|(p, _)| seen.now - p.at <= RECENT_SECS && p.at >= mem.newest_line)
        .and_then(|(p, o)| moved_text(o).map(|t| (p.name.clone(), t)));
    let why = match next {
        Next::Wait(w) => Some(w),
        _ => None,
    };

    if !wanting.is_empty() {
        out.push(Say::Degraded { lines: wanting, why });
        if let Some((result, text)) = moved.filter(|(r, _)| current && embeds && mem.told_moved.as_ref() != Some(r)) {
            out.push(Say::Moved { result, text });
        }
    } else if current && embeds {
        let text = match moved {
            Some((_, text)) => text,
            None if chosen => OFF_BY_SETTING.to_string(),
            None => ON_GPU_AGAIN.to_string(),
        };
        out.push(Say::NotDegraded(text));
    }

    match moving {
        Move::Unresolved => out.push(Say::Unresolved),
        Move::Dropped => out.push(Say::Dropped),
        Move::Ended => out.push(Say::Resolved),
        Move::Quiet => {}
    }
    if let (Some(since), Some(why)) = (mem.waiting_since, why.filter(|w| w.holds_back().is_some())) {
        if seen.now - since >= WAIT_TOLD_SECS && mem.told_waiting != Some(since) {
            out.push(Say::Waiting { since, hours: (seen.now - since) / 3600, why });
        }
    }
    if let (true, Some((p, _))) = (chosen, last) {
        if mem.told_off.as_ref() != Some(&p.name) {
            out.push(Say::Off { result: p.name.clone() });
        }
    }
    match next {
        Next::GaveUp { tries, day } => {
            if let Some((_, o)) = finished(&seen.past, 0).find(|(_, o)| is_failed_try(o)) {
                out.push(Say::GaveUp { tries, day, last: o.clone() });
            }
        }
        Next::Nothing | Next::Off if current => out.push(Say::NothingLeft),
        _ => {}
    }
    out
}

/// Nothing recorded, running or left to say.
fn is_settled(seen: &Seen, health: Health) -> bool {
    seen.lines.is_empty() && is_current(seen) && !matches!(health, Health::Loading | Health::Silent)
}

/// Keep since when the card is back and something else is in the way. Only a
/// lost card or an end of the work ends the wait: a card lent for a moment, a
/// missing report or a recovery that did not work does not.
fn note_wait(mem: &mut Memory, next: Next, now: i64) {
    match next {
        Next::Wait(Why::CardLost) | Next::Nothing | Next::Off => mem.waiting_since = None,
        Next::Wait(w) if w.holds_back().is_some() => {
            mem.waiting_since.get_or_insert(now);
        }
        _ => {}
    }
}

// ── The alerts ──────────────────────────────────────────────────────────

const NEXT: &str = "noo cluster verify --controller";

fn degraded_alert(lines: &[GpuLine], why: Option<Why>) -> OperatorAlert {
    let services = names(lines.iter().map(|l| l.service.as_str()));
    let evidence: Vec<String> = lines.iter().map(|l| format!("{} {} since {}", l.service, l.reason, l.since)).collect();
    let waits = match why {
        Some(Why::SpoolUnreadable) => " The gateway cannot read the host helper's results, so it does not ask for a move.".to_string(),
        Some(w) => w.holds_back().map(|t| format!(" The card answers again; the gateway waits to move them back: {t}.")).unwrap_or_default(),
        None => String::new(),
    };
    OperatorAlert::new(
        KIND_DEGRADED,
        "cluster",
        format!("GPU services on the controller are running degraded: {services} started without the GPU.{waits}"),
    )
    .detail(evidence.join("; "))
    .investigate(NEXT)
    .persisting()
}

fn not_moved_alert(tries: u32, day: bool, last: &Outcome) -> OperatorAlert {
    let embedder = last.services.iter().find(|s| s.service == EMBEDDER).map(|s| s.outcome.as_str());
    let how = match embedder {
        _ if last.reason == NOT_READ => "the host helper's result is not read, so what the last one did is not known",
        _ if last.outcome == "fell_back" => "the embedder did not start with the GPU and runs on CPU again",
        Some("failed") => "a restart with the GPU did not work, so check that the embedder is running",
        _ => "a restart of nvidia-exporter with the GPU did not work",
    };
    let until = if day {
        "That is the limit for 24 hours; the gateway tries again when the first of them is a day old, or the host restarted"
    } else {
        "The gateway tries again only after the GPU was lost once more or the host restarted"
    };
    let evidence: Vec<String> =
        last.services.iter().map(|s| format!("{}: {} ({})", s.service, s.outcome, s.reason)).collect();
    OperatorAlert::new(
        KIND_NOT_MOVED,
        "cluster",
        format!("GPU services could not be moved back after {tries} tries: {how}. {until}; `noo stack start` tries now."),
    )
    .detail(format!("{} {}; {}", last.outcome, last.reason, evidence.join("; ")))
    .investigate(NEXT)
    .persisting()
}

fn unresolved_alert() -> OperatorAlert {
    OperatorAlert::new(
        KIND_UNRESOLVED,
        "cluster",
        "The embedder may not be running: its move to the GPU has not ended. The host helper tries to end it every \
         5 minutes; `noo stack start` starts the embedder now.",
    )
    .investigate("noo stack status")
    .persisting()
}

fn dropped_alert() -> OperatorAlert {
    OperatorAlert::new(
        KIND_UNRESOLVED,
        "cluster",
        "The embedder may not be running: its move to the GPU did not end as far as the gateway knows, and the host \
         helper no longer tries to end it. `noo stack start` starts the embedder.",
    )
    .investigate("noo stack status")
    .persisting()
}

fn silent_alert() -> OperatorAlert {
    OperatorAlert::new(
        KIND_SILENT,
        "cluster",
        "The embedder was moved back to the GPU and does not answer embedding requests.",
    )
    .investigate("noo stack logs ollama-embed --tail 200")
    .persisting()
}

fn waiting_text(hours: i64, why: Why) -> String {
    let what = why.holds_back().unwrap_or("it has not said why");
    format!("The GPU came back {hours} hours ago and GPU services are still without it. The gateway waits: {what}.")
}

fn event(kind: &str, summary: &str, detail: &str) -> OperatorAlert {
    OperatorAlert::new(kind, "cluster", summary).detail(detail).investigate(NEXT)
}

// ── Status ──────────────────────────────────────────────────────────────

static STATUS: Mutex<Value> = Mutex::new(Value::Null);

/// What the last look decided, for `GET /api/mesh/operations`
/// (`gpu_recovery`). Null until the first look.
pub fn status() -> Value {
    STATUS.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn unknown_status(now: i64) -> Value {
    json!({"state": "unknown", "why": "helper_not_reporting", "checked_at": now})
}

/// The newest result, as the status shows it.
fn last_result(past: &[Past]) -> Value {
    finished(past, 0).next().map_or(Value::Null, |(p, o)| json!({"at": p.at, "result": o}))
}

/// `answers`: whether the embedder embeds, when it was asked. The counts are
/// null when the results were not read.
fn status_of(seen: &Seen, mem: &Memory, next: Next, answers: Option<bool>, set: &GpuRecoveryConfig) -> Value {
    let (state, why) = match next {
        Next::Nothing if seen.lines.is_empty() => ("none", None),
        Next::Nothing => ("not_recoverable", None),
        Next::Off => ("off", None),
        Next::GaveUp { .. } => ("gave_up", None),
        Next::Wait(Why::Running) | Next::Ask => ("running", None),
        Next::Wait(w) => ("waiting", Some(w)),
    };
    let read = seen.past_known;
    let last = if read { last_result(&seen.past) } else { mem.last.clone() };
    let services: Vec<Value> = seen
        .lines
        .iter()
        .map(|l| json!({"service": l.service, "reason": l.reason, "since": l.since, "recoverable": movable(l)}))
        .collect();
    let retry_at = match why {
        Some(Why::Until(t)) => Some(t),
        _ => None,
    };
    json!({
        "state": state,
        "why": why.map(Why::as_str),
        "why_detail": mem.not_queued.as_ref().filter(|_| why == Some(Why::NotQueued)),
        "retry_at": retry_at,
        "waiting_since": mem.waiting_since,
        "move_unresolved_since": seen.pending,
        "services": services,
        "good_readings": seen.card.good,
        "good_readings_needed": set.good_readings(),
        "failed_tries": read.then(|| failed_tries(&seen.past, since_when(seen, mem))),
        "max_tries": set.max_tries(),
        "failed_tries_24h": read.then(|| failed_today(seen)),
        "max_tries_24h": 2 * set.max_tries(),
        "embedder_answers": answers,
        "last": last,
        "checked_at": seen.now,
    })
}

// ── The spool ───────────────────────────────────────────────────────────

/// Files that do not change any more, by name: when they were written, and
/// the recovery they are of. A look reads only what is new.
type SpoolCache = HashMap<String, (i64, Option<Past>)>;

/// One spool file as a recovery: a command of this operation, or its result.
/// `Err` when it cannot be told.
fn past_from(file: &str, content: Value, written: i64) -> Result<Option<Past>, serde_json::Error> {
    #[derive(Deserialize)]
    struct SpoolFile {
        #[serde(default)]
        op: String,
        #[serde(default)]
        status: String,
        #[serde(default)]
        stderr: String,
        #[serde(default)]
        requested_by: String,
        gpu_recover: Option<Outcome>,
    }
    let Some(stem) = stem_of(file) else { return Ok(None) };
    let f: SpoolFile = serde_json::from_value(content)?;
    if f.op != OP {
        return Ok(None);
    }
    let ended = file.ends_with(".result.json") && f.status != "running";
    let ours_queued = file.ends_with(".cmd.json") && f.requested_by == ASKED_BY;
    let refused = Outcome { outcome: "failed".into(), reason: f.stderr, services: Vec::new() };
    let done = ended.then(|| f.gpu_recover.unwrap_or(refused).clipped());
    Ok(Some(Past { name: stem.to_string(), at: written, ours_queued, done }))
}

/// The command's name in a queued command, a claimed one, or a result.
fn stem_of(file: &str) -> Option<&str> {
    [".cmd.json", ".cmd.json.processing", ".result.json"].into_iter().find_map(|s| file.strip_suffix(s))
}

/// What a listing of the spool gave.
#[derive(Debug, Default, PartialEq, Eq)]
struct Found {
    /// The recoveries, oldest first.
    past: Vec<Past>,
    /// The command each file that was not read is named after, and why it was
    /// not. What such a file says is not in `past`.
    refused: Vec<(String, String)>,
}

/// The reason of a request of the gateway whose file is not read.
const NOT_READ: &str = "its file in the spool is not read";

/// The recoveries found, and as a try that did not work each request of this
/// gateway whose file is there and not read: what it did is not known, and
/// the limits on tries have to hold all the same. A file that is not read and
/// is named after any other request counts for nothing. Each is logged once.
fn with_refused(mem: &mut Memory, found: Found, now: i64) -> Vec<Past> {
    let Found { mut past, refused } = found;
    for (name, why) in &refused {
        if !mem.refused.contains(why) {
            tracing::warn!(%name, error = %why, "gpu_recover_file_not_read");
        }
    }
    for ask in &mut mem.asks {
        if !refused.iter().any(|(name, _)| *name == ask.name) {
            continue;
        }
        let at = *ask.refused_at.get_or_insert(now);
        // Still claimed: it is running.
        if past.iter().any(|p| p.name == ask.name) {
            continue;
        }
        // Not the reason in the log: it can quote the file, and the reasons
        // here are searched for the helper's words.
        let service = Moved { service: OP.into(), outcome: "failed".into(), reason: NOT_READ.into(), down_s: 0 };
        let done = Outcome { outcome: "failed".into(), reason: NOT_READ.into(), services: vec![service] };
        past.push(Past { name: ask.name.clone(), at, ours_queued: false, done: Some(done) });
    }
    past.sort_by(|a, b| (a.at, &a.name).cmp(&(b.at, &b.name)));
    mem.refused = refused.into_iter().map(|(_, why)| why).collect();
    past
}

/// Why a listing could not be read.
struct Unread {
    /// A file was gone when its turn came.
    vanished: bool,
    why: String,
}

impl Unread {
    fn new(file: &str, e: &std::io::Error) -> Self {
        Unread { vanished: e.kind() == std::io::ErrorKind::NotFound, why: format!("{file}: {e}") }
    }

    fn of(file: &str, e: spool_read::Unread) -> Self {
        match e {
            spool_read::Unread::Absent => Unread { vanished: true, why: format!("{file}: there is none") },
            spool_read::Unread::Refused(why) => Unread { vanished: false, why },
        }
    }
}

/// The recoveries in the spool whose file was written at or after `from`, and
/// the files that are not read. `Err` when the spool itself could not be read:
/// what went before is then not known.
async fn read_past(dir: &Path, from: i64, now: i64, cache: &mut SpoolCache) -> Result<Found, String> {
    let first = read_listing(dir, from, now, cache).await;
    if matches!(&first, Err(e) if e.vanished) {
        // The helper renamed or removed one meanwhile: the next listing has it.
        return read_listing(dir, from, now, cache).await.map_err(|e| e.why);
    }
    first.map_err(|e| e.why)
}

async fn read_listing(dir: &Path, from: i64, now: i64, cache: &mut SpoolCache) -> Result<Found, Unread> {
    spool_read::listable(dir).map_err(|e| Unread::of("the spool", e))?;
    let mut entries = tokio::fs::read_dir(dir).await.map_err(|e| Unread::new("the spool", &e))?;
    let mut kept = SpoolCache::new();
    let mut out: Vec<Past> = Vec::new();
    let mut claimed: Vec<Past> = Vec::new();
    let mut refused: Vec<(String, String)> = Vec::new();
    while let Some(e) = entries.next_entry().await.map_err(|e| Unread::new("the spool", &e))? {
        let file = e.file_name().to_string_lossy().into_owned();
        let Some(stem) = stem_of(&file).map(str::to_string) else { continue };
        let meta = e.metadata().await.map_err(|e| Unread::new(&file, &e))?;
        let result = file.strip_suffix(".result.json").map(str::to_string);
        // No requester writes anything else. A result's name is the helper's,
        // and what else has one is refused below.
        if !meta.is_file() && result.is_none() {
            continue;
        }
        let modified = meta.modified().map_err(|e| Unread::new(&file, &e))?;
        let written = modified.duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
        if written < from {
            continue;
        }
        if let Some(known) = cache.get(&file).filter(|(at, _)| *at == written) {
            out.extend(known.1.clone());
            kept.insert(file, known.clone());
            continue;
        }
        let (spool, name) = (dir.to_path_buf(), file.clone());
        let read = spool_read::off_thread(move || match result {
            Some(request) => spool_read::result(&spool, &request),
            None => spool_read::request(&spool, &name),
        });
        let content = match read.await {
            Ok(content) => content,
            Err(spool_read::Unread::Refused(why)) => {
                refused.push((stem, why));
                continue;
            }
            Err(gone) => return Err(Unread::of(&file, gone)),
        };
        let past = match past_from(&file, content, written) {
            Ok(past) => past,
            Err(e) => {
                refused.push((stem, format!("{file}: {e}")));
                continue;
            }
        };
        if file.ends_with(".processing") {
            claimed.extend(past);
            continue;
        }
        if file.ends_with(".result.json") && past.as_ref().is_none_or(|p| p.done.is_some()) {
            kept.insert(file, (written, past.clone()));
        }
        out.extend(past);
    }
    // The result says more than the claimed command it is of.
    let open: Vec<Past> =
        claimed.into_iter().filter(|c| now - c.at < CLAIM_LIFE_SECS && !out.iter().any(|p| p.name == c.name)).collect();
    out.extend(open);
    out.sort_by(|a, b| (a.at, &a.name).cmp(&(b.at, &b.name)));
    *cache = kept;
    Ok(Found { past: out, refused })
}

// ── One look ────────────────────────────────────────────────────────────

/// What a look needs from outside.
#[allow(async_fn_in_trait)]
trait World: Sync {
    fn now(&self) -> i64;
    /// When the host started; 0 when it cannot be read.
    fn boot(&self) -> i64;
    fn card(&self) -> CardSeen;
    /// The host helper's record; `None` = it does not report.
    async fn facts(&self) -> Option<GpuFacts>;
    /// The recoveries written since `from`; `Err` says why they are not known.
    async fn past(&self, from: i64, cache: &mut SpoolCache) -> Result<Found, String>;
    /// When the card was last seen lost, as kept across restarts.
    async fn saved_loss(&self) -> Result<i64, String>;
    async fn save_loss(&self, at: i64) -> bool;
    fn usage(&self) -> Usage;
    async fn other_target_embeds(&self) -> bool;
    /// `None` = the gateway has no endpoint for it.
    async fn embedder_embeds(&self) -> Option<bool>;
    /// Is this standing alert announced and not closed?
    async fn is_open(&self, kind: &str) -> bool;
    /// Ask for a recovery. Returns the command's name; `Err` says why it was
    /// not written.
    async fn ask(&self) -> Result<String, String>;
    /// Take back a command the helper has not picked up. False = it has.
    async fn withdraw(&self, name: &str) -> bool;
    async fn tell(&self, what: Say);
}

/// [`decide`], and for the embedder [`gate`]. Other targets are asked only when
/// the answer matters.
async fn judge<W: World>(w: &W, seen: &Seen, mem: &Memory, set: &GpuRecoveryConfig) -> Next {
    let next = decide(seen, mem, set);
    if next != Next::Ask || !seen.lines.iter().any(|l| l.service == EMBEDDER) {
        return next;
    }
    let idle = set.embed_idle_secs();
    let held = match gate(w.usage(), seen.now, idle, false) {
        Some(Why::ChatOpen) => Some(Why::ChatOpen),
        Some(_) => {
            let other = w.other_target_embeds().await;
            // Counted again: asking took a while.
            gate(w.usage(), w.now(), idle, other)
        }
        None => None,
    };
    held.map_or(Next::Ask, Next::Wait)
}

/// Take the gateway's own request back without judging it: nobody can say
/// whether it still holds, or when the helper will pick it up. It is made again
/// when that is known.
async fn take_back<W: World>(w: &W, mem: &mut Memory, past: Option<&[Past]>) {
    let ours: Vec<String> = match past {
        Some(past) => past.iter().filter(|p| p.ours_queued).map(|p| p.name.clone()).collect(),
        None => mem.asked.iter().cloned().collect(),
    };
    mem.asked = None;
    for name in ours {
        if w.withdraw(&name).await {
            tracing::info!(%name, "gpu_recover_withdrawn_unjudged");
        }
    }
}

/// The results since `from`. A failure is logged once, until it changes.
async fn read_spool<W: World>(w: &W, mem: &mut Memory, from: i64) -> Option<Vec<Past>> {
    match w.past(from, &mut mem.files).await {
        Ok(found) => {
            mem.unread = None;
            Some(with_refused(mem, found, w.now()))
        }
        Err(why) => {
            if mem.unread.as_ref() != Some(&why) {
                tracing::warn!(error = %why, "gpu_recover_spool_unreadable");
                mem.unread = Some(why);
            }
            None
        }
    }
}

/// One look: read, decide, ask, tell. Returns the status.
async fn look_on<W: World>(w: &W, mem: &mut Memory, set: &GpuRecoveryConfig) -> Value {
    let now = w.now();
    let card = w.card();
    if !mem.lost_read {
        if let Ok(at) = w.saved_loss().await {
            mem.lost_read = true;
            mem.lost_saved = at;
            mem.lost_at = mem.lost_at.max(not_future(at, now));
        }
    }
    mem.lost_saved = not_future(mem.lost_saved, now);
    mem.lost_at = not_future(mem.lost_at, now).max(not_future(card.lost_at, now));
    if mem.lost_at > mem.lost_saved && w.save_loss(mem.lost_at).await {
        mem.lost_saved = mem.lost_at;
    }

    let Some(facts) = w.facts().await else {
        // A long operation of the helper keeps it from reporting, and it picks
        // commands up when that ends, minutes later.
        if !mem.settled {
            let past = read_spool(w, mem, now - DAY_SECS).await;
            take_back(w, mem, past.as_deref()).await;
        }
        // Not "nothing is degraded": an open alert stays open.
        return unknown_status(now);
    };
    if !facts.degraded.is_empty() || facts.pending.is_some() {
        mem.settled = false;
    }
    if let Some(since) = facts.pending {
        mem.move_since = (since > 0).then_some(since);
    }
    mem.newest_line = recorded_at(&facts.degraded, now).max(not_future(mem.newest_line, now));
    let mut seen = Seen {
        now,
        helper_at: facts.at,
        lines: facts.degraded,
        pending: facts.pending,
        past: Vec::new(),
        past_known: true,
        card,
        boot: not_future(w.boot(), now),
    };
    if mem.settled {
        seen.past_known = false;
        return status_of(&seen, mem, Next::Nothing, None, set);
    }
    // At least a day, whatever was lost since: the bound on a day needs it.
    let from = since_when(&seen, mem).min(now - DAY_SECS);
    match read_spool(w, mem, from).await {
        Some(past) => seen.past = past,
        None => {
            seen.past_known = false;
            take_back(w, mem, None).await;
        }
    }

    let mut next = judge(w, &seen, mem, set).await;
    if next == Next::Wait(Why::Running) {
        // Asked for and not picked up yet: does it still hold?
        let mut before = seen.clone();
        before.past.retain(|p| !p.ours_queued);
        let ours = seen.past.iter().find(|p| p.ours_queued);
        if let Some(ours) = ours.filter(|_| !in_flight(&before.past)) {
            let again = judge(w, &before, mem, set).await;
            if again != Next::Ask && w.withdraw(&ours.name).await {
                tracing::info!(name = %ours.name, ?again, "gpu_recover_withdrawn");
                next = again;
                seen = before;
            }
        }
    }

    // Asked whenever its silence is announced, whatever the spool still holds.
    let silent_open = w.is_open(KIND_SILENT).await;
    let move_open = w.is_open(KIND_UNRESOLVED).await;
    let moved_at = to_watch(&seen.past, mem, now).map(|p| p.at);
    let watched = !in_flight(&seen.past) && (moved_at.is_some() || silent_open);
    let ending = move_open && is_current(&seen) && !result_ends_move(&seen, mem);
    let answers = if watched || ending { w.embedder_embeds().await } else { None };
    let health = if watched { health(moved_at, silent_open, now, answers) } else { Health::NotWatched };
    let moving = move_state(&seen, mem, move_open, answers);

    if next == Next::Ask {
        let asked = w.ask().await;
        mem.not_queued = asked.as_ref().err().cloned();
        mem.asked = asked.ok();
        next = if let Some(name) = mem.asked.clone() {
            mem.asks.retain(|a| now - a.at <= TOLD_FOR_SECS);
            mem.asks.push(Asked { name, at: now, refused_at: None });
            tracing::info!(good_readings = card.good, "gpu_recover_asked");
            Next::Wait(Why::Running)
        } else {
            Next::Wait(Why::NotQueued)
        };
    }

    note_wait(mem, next, now);
    if seen.past_known {
        mem.chosen = if is_chosen(&seen, mem) { embedder_line(&seen) } else { None };
        mem.last = last_result(&seen.past);
    }
    for what in plan(&seen, mem, next, health, moving) {
        match &what {
            Say::Moved { result, .. } => mem.told_moved = Some(result.clone()),
            Say::Off { result } => mem.told_off = Some(result.clone()),
            Say::Waiting { since, .. } => mem.told_waiting = Some(*since),
            _ => {}
        }
        w.tell(what).await;
    }
    if health == Health::Answers {
        mem.answered = moved_embedder(&seen.past).map(|p| p.name.clone());
    }
    mem.settled = is_settled(&seen, health) && moving != Move::Dropped;
    status_of(&seen, mem, next, answers, set)
}

// ── The gateway's own world ─────────────────────────────────────────────

/// The controller's own node: the one whose agent says so, else the one this
/// process is configured with.
fn own_node() -> Option<String> {
    crate::node_pin::self_node().or_else(crate::self_node::self_node_id)
}

/// The card over the heartbeats received.
static CARD: Mutex<CardSeen> = Mutex::new(CardSeen::NEVER);
/// The memory, and one look at a time.
static MEMORY: LazyLock<tokio::sync::Mutex<Memory>> = LazyLock::new(Default::default);
/// When the gateway began to count embed requests.
static WATCHED_FROM: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
/// Where the time of the last loss is kept.
const LOSS_KEY: &str = "noo:gpu_recover:lost_at";

fn unix_now() -> i64 {
    jiff::Timestamp::now().as_second()
}

struct Gateway<'a> {
    state: &'a AppState,
    own: String,
}

impl World for Gateway<'_> {
    fn now(&self) -> i64 {
        unix_now()
    }

    fn boot(&self) -> i64 {
        std::fs::read_to_string("/proc/stat").ok().and_then(|s| crate::proc_self::parse_btime(&s)).unwrap_or(0) as i64
    }

    fn card(&self) -> CardSeen {
        *CARD.lock().unwrap_or_else(|e| e.into_inner())
    }

    async fn facts(&self) -> Option<GpuFacts> {
        crate::host_daemon::gpu_facts().await
    }

    async fn past(&self, from: i64, cache: &mut SpoolCache) -> Result<Found, String> {
        read_past(Path::new(&crate::routes::admin::host_spool_dir()), from, unix_now(), cache).await
    }

    async fn saved_loss(&self) -> Result<i64, String> {
        // Filled by the first connection, which can come after the start: until
        // then it is not read, and not "no loss".
        let Some(r) = self.state.redis.as_ref() else { return Err("Redis is not connected yet".into()) };
        let kept = r.get_string_checked(LOSS_KEY).await?;
        Ok(kept.and_then(|s| s.parse().ok()).unwrap_or(0))
    }

    async fn save_loss(&self, at: i64) -> bool {
        match self.state.redis.as_ref() {
            Some(r) => r.set_string_ex(LOSS_KEY, &at.to_string(), TOLD_FOR_SECS).await,
            None => false,
        }
    }

    fn usage(&self) -> Usage {
        let hosts = crate::node_pin::self_node_hosts();
        let chats = crate::coordinator::classes::open_calls(|url, backend| may_be_its_chat(url, backend, &hosts));
        let (open, last) = crate::embedding_client::stack_embedder_use(&self.own);
        Usage { chats, open, last, watched_from: *WATCHED_FROM.get_or_init(unix_now) }
    }

    async fn other_target_embeds(&self) -> bool {
        let asked = crate::embedding_client::another_target_answers(self.state, &self.own);
        tokio::time::timeout(OTHERS_LIMIT, asked).await.unwrap_or(false)
    }

    async fn embedder_embeds(&self) -> Option<bool> {
        crate::embedding_client::stack_embedder_answers().await
    }

    async fn is_open(&self, kind: &str) -> bool {
        crate::operator_alert::condition_open(self.state, kind, "cluster").await
    }

    async fn ask(&self) -> Result<String, String> {
        let path = crate::routes::admin::host_spool_queue(OP, "stack", &[], ASKED_BY).await?;
        let file = Path::new(&path).file_name().and_then(|f| f.to_str());
        file.and_then(stem_of).map(str::to_string).ok_or_else(|| format!("{path} is not a command file"))
    }

    /// The helper picks a command up by renaming it, and passes over one that
    /// is gone: either this removal or its rename wins, never both.
    async fn withdraw(&self, name: &str) -> bool {
        let file = Path::new(&crate::routes::admin::host_spool_dir()).join(format!("{name}.cmd.json"));
        tokio::fs::remove_file(file).await.is_ok()
    }

    async fn tell(&self, what: Say) {
        use crate::operator_alert::{clear_operator_alert, cooldown_acquired, send_operator_alert_with};
        let state = self.state;
        // One key per event, so a gateway restart does not tell it again.
        let once = |kind: &str, of: &str| format!("noo:alerts:told:{kind}:{of}");
        match what {
            Say::Degraded { lines, why } => {
                send_operator_alert_with(state, degraded_alert(&lines, why), 0).await;
            }
            Say::NotDegraded(text) => {
                clear_operator_alert(state, event(KIND_DEGRADED, &text, "")).await;
            }
            Say::Moved { result, text } => {
                if cooldown_acquired(state, &once(KIND_MOVED, &result), TOLD_FOR_SECS).await {
                    send_operator_alert_with(state, event(KIND_MOVED, &text, &result), 0).await;
                }
            }
            Say::GaveUp { tries, day, last } => {
                send_operator_alert_with(state, not_moved_alert(tries, day, &last), 0).await;
            }
            Say::NothingLeft => {
                clear_operator_alert(state, event(KIND_NOT_MOVED, "No GPU service is waiting to be moved back any more.", "")).await;
            }
            Say::Unresolved => {
                send_operator_alert_with(state, unresolved_alert(), 0).await;
            }
            Say::Dropped => {
                send_operator_alert_with(state, dropped_alert(), 0).await;
            }
            Say::Resolved => {
                clear_operator_alert(state, event(KIND_UNRESOLVED, "The move of the embedder has ended.", "")).await;
            }
            Say::Waiting { hours, why, .. } => {
                send_operator_alert_with(state, event(KIND_WAITING, &waiting_text(hours, why), why.as_str()), 0).await;
            }
            Say::Off { .. } => {
                if cooldown_acquired(state, &once(KIND_OFF, "embedder"), TOLD_FOR_SECS).await {
                    let text = format!("GPU recovery is off by setting. {OFF_BY_SETTING}");
                    send_operator_alert_with(state, event(KIND_OFF, &text, BY_CHOICE), 0).await;
                }
            }
            Say::Silent => {
                send_operator_alert_with(state, silent_alert(), 0).await;
            }
            Say::NotSilent(text) => {
                clear_operator_alert(state, event(KIND_SILENT, text, "")).await;
            }
        }
    }
}

/// One bounded look. One that finds another running has nothing to add.
pub async fn look(state: &AppState) -> anyhow::Result<()> {
    let Ok(mut slot) = MEMORY.try_lock() else { return Ok(()) };
    let mem: &mut Memory = &mut slot;
    let w = Gateway { state, own: own_node().unwrap_or_default() };
    let Ok(seen) = tokio::time::timeout(LOOK_LIMIT, look_on(&w, mem, &state.config.gpu_recovery)).await else {
        anyhow::bail!("the look did not end within {} s", LOOK_LIMIT.as_secs());
    };
    *STATUS.lock().unwrap_or_else(|e| e.into_inner()) = seen;
    Ok(())
}

/// A heartbeat came, `beat` as it was sent. The controller's own node: count
/// its card and look now.
pub fn on_beat(state: &Arc<AppState>, node_id: &str, beat: &Value) {
    if own_node().as_deref() != Some(node_id) {
        return;
    }
    CARD.lock().unwrap_or_else(|e| e.into_inner()).read(card_reading(beat), unix_now());
    let state = state.clone();
    tokio::spawn(async move {
        if let Err(e) = look(&state).await {
            tracing::warn!(error = %e, "gpu_recover_error");
        }
    });
}

pub fn spawn(state: Arc<AppState>) {
    let _ = WATCHED_FROM.get_or_init(unix_now);
    crate::managed_loop::ManagedLoop::new("gpu_recover", state.config.gpu_recovery.interval_secs())
        .spawn(state, move |state| async move { look(&state).await });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operator_alert::{persisting_step, Step};

    const T0: i64 = 1_800_000_000;
    const GAVE_UP: Next = Next::GaveUp { tries: 3, day: false };

    fn set() -> GpuRecoveryConfig {
        GpuRecoveryConfig::default()
    }

    /// Without an announced move of the embedder.
    fn plan(seen: &Seen, mem: &Memory, next: Next, health: Health) -> Vec<Say> {
        super::plan(seen, mem, next, health, Move::Quiet)
    }

    fn line(service: &str, since: i64) -> GpuLine {
        GpuLine { service: service.into(), reason: "lost".into(), since }
    }

    fn moved(service: &str, outcome: &str, reason: &str, down_s: i64) -> Moved {
        Moved { service: service.into(), outcome: outcome.into(), reason: reason.into(), down_s }
    }

    fn done(name: &str, at: i64, outcome: &str, services: Vec<Moved>) -> Past {
        let done = Outcome { outcome: outcome.into(), reason: String::new(), services };
        Past { name: name.into(), at, ours_queued: false, done: Some(done) }
    }

    fn running(name: &str, at: i64) -> Past {
        Past { name: name.into(), at, ours_queued: false, done: None }
    }

    fn fell_back(name: &str, at: i64) -> Past {
        done(name, at, "fell_back", vec![moved(EMBEDDER, "fell_back", "no GPU", 40)])
    }

    /// The embedder runs neither with the GPU nor on CPU.
    fn down(name: &str, at: i64) -> Past {
        done(name, at, "failed", vec![moved(EMBEDDER, "failed", "it runs neither with the GPU nor on CPU", 90)])
    }

    fn off(at: i64) -> Past {
        done("off", at, "skipped", vec![moved(EMBEDDER, "skipped", "NOO_COMPOSE_GPU=0 keeps it on CPU, so it is not recovered", 0)])
    }

    fn ok(at: i64) -> Past {
        done("ok", at, "recovered", vec![moved("nvidia-exporter", "recovered", "", 0), moved(EMBEDDER, "recovered", "", 42)])
    }

    fn good(at: i64) -> CardSeen {
        CardSeen { card: Card::Good, at, good: 4, lost_at: 0 }
    }

    /// The embedder recorded an hour ago, the card good, nothing asked yet.
    fn seen() -> Seen {
        Seen {
            now: T0,
            helper_at: T0 - 5,
            lines: vec![line(EMBEDDER, T0 - 3600)],
            pending: None,
            past: Vec::new(),
            past_known: true,
            card: good(T0 - 5),
            boot: T0 - 90_000,
        }
    }

    fn mem() -> Memory {
        Memory { newest_line: T0 - 3600, ..Memory::default() }
    }

    fn with(past: Vec<Past>) -> Seen {
        Seen { past, ..seen() }
    }

    // ── the card ──

    #[test]
    fn a_heartbeat_reads_as_what_the_card_did() {
        let read = |gc: Value| card_reading(&json!({"gpu_contention": gc}));
        assert_eq!(read(json!({"state": "free", "method": "nvidia-smi"})), Card::Good);
        assert_eq!(read(json!({"state": "shared", "method": "memory-accounting"})), Card::Good);
        assert_eq!(read(json!({"state": "free", "method": "not-measured", "unmeasured": "driver-lost"})), Card::Lost);
        assert_eq!(read(json!({"state": "free", "method": "not-measured", "unmeasured": "probe-timeout"})), Card::NoAnswer);
        assert_eq!(read(json!({"state": "free", "method": "not-measured"})), Card::NoAnswer, "an agent that has not measured yet");
        for state in ["held", "draining", "yielded", "something-new"] {
            assert_eq!(read(json!({"state": state, "method": "nvidia-smi"})), Card::Taken, "{state}");
        }
        assert_eq!(read(json!({"state": "free", "method": "nvidia-smi", "held_cards": [{"uuid": "GPU-1"}]})), Card::Taken, "one lent card");
        assert_eq!(card_reading(&json!({"status": "online"})), Card::Unknown, "a heartbeat that does not say");
    }

    #[test]
    fn good_readings_start_over_after_any_other() {
        let mut c = CardSeen::default();
        c.read(Card::Good, 10);
        c.read(Card::Good, 40);
        assert_eq!((c.good, c.at), (2, 40));
        for (at, other) in [(70, Card::NoAnswer), (130, Card::Taken), (190, Card::Unknown), (250, Card::Lost)] {
            c.read(Card::Good, at - 30);
            c.read(other, at);
            assert_eq!(c.good, 0, "{other:?}");
        }
        assert_eq!(c.lost_at, 250, "only a lost card dates a loss");
    }

    #[test]
    fn the_card_must_answer_the_set_number_of_times() {
        let at = |good_count: u32| Seen { card: CardSeen { good: good_count, ..good(T0 - 5) }, ..seen() };
        assert_eq!(decide(&at(3), &mem(), &set()), Next::Wait(Why::Counting));
        assert_eq!(decide(&at(4), &mem(), &set()), Next::Ask);
        let two = GpuRecoveryConfig { good_readings: 2, ..set() };
        assert_eq!(decide(&at(2), &mem(), &two), Next::Ask, "the setting is read");
    }

    #[test]
    fn a_card_that_is_not_good_now_is_not_asked_for() {
        for (card, why) in [
            (Card::Unknown, Why::NoReport),
            (Card::Lost, Why::CardLost),
            (Card::NoAnswer, Why::CardNoAnswer),
            (Card::Taken, Why::CardTaken),
        ] {
            let s = Seen { card: CardSeen { card, ..good(T0 - 5) }, ..seen() };
            assert_eq!(decide(&s, &mem(), &set()), Next::Wait(why));
        }
        let old = Seen { card: good(T0 - REPORT_LIFE_SECS - 1), ..seen() };
        assert_eq!(decide(&old, &mem(), &set()), Next::Wait(Why::NoReport), "good readings of a node that went quiet");
    }

    // ── what is asked for ──

    #[test]
    fn only_services_the_helper_can_move_are_asked_for() {
        assert_eq!(decide(&Seen { lines: vec![], ..seen() }, &mem(), &set()), Next::Nothing);
        let other = Seen { lines: vec![line("vllm", T0 - 3600)], ..seen() };
        assert_eq!(decide(&other, &mem(), &set()), Next::Nothing, "a tier service is not the helper's to move");
        for s in MOVABLE {
            let both = Seen { lines: vec![line("vllm", T0 - 3600), line(s, T0 - 3600)], ..seen() };
            assert_eq!(decide(&both, &mem(), &set()), Next::Ask, "{s}");
        }
    }

    #[test]
    fn nothing_is_asked_while_a_recovery_is_queued_running_or_unfinished() {
        assert_eq!(decide(&with(vec![running("r", T0 - 10)]), &mem(), &set()), Next::Wait(Why::Running));
        let older_loss = with(vec![running("r", T0 - 7200)]);
        assert_eq!(decide(&older_loss, &mem(), &set()), Next::Wait(Why::Running), "running counts whenever it began");
        assert_eq!(decide(&Seen { pending: Some(T0 - 60), ..seen() }, &mem(), &set()), Next::Wait(Why::Unfinished));
        let no_line = Seen { pending: Some(T0 - 60), lines: vec![], ..seen() };
        assert_eq!(decide(&no_line, &mem(), &set()), Next::Wait(Why::Unfinished), "an unended move is not nothing");
    }

    #[test]
    fn an_unreadable_spool_is_not_an_empty_one() {
        let s = Seen { past_known: false, ..seen() };
        assert_eq!(decide(&s, &mem(), &set()), Next::Wait(Why::SpoolUnreadable));
        let none = Seen { lines: vec![], ..s };
        assert!(plan(&none, &mem(), Next::Nothing, Health::NotWatched).is_empty(), "and closes nothing");
        assert!(!is_settled(&none, Health::NotWatched));
    }

    #[test]
    fn what_the_setting_keeps_on_cpu_is_not_asked_for_again() {
        assert_eq!(decide(&with(vec![off(T0 - 3000)]), &mem(), &set()), Next::Off);
        // Recorded anew after that answer: ask once more.
        let again = Seen { lines: vec![line(EMBEDDER, T0 - 100)], ..with(vec![off(T0 - 3000)]) };
        assert_eq!(decide(&again, &mem(), &set()), Next::Ask);
        // The exporter is still wanted.
        let both = Seen { lines: vec![line(EMBEDDER, T0 - 3600), line("nvidia-exporter", T0 - 3600)], ..with(vec![off(T0 - 3000)]) };
        assert_eq!(decide(&both, &mem(), &set()), Next::Ask);
    }

    #[test]
    fn any_other_skip_is_left_alone_and_is_not_the_setting() {
        let stopped = with(vec![done("s", T0 - 3000, "skipped", vec![moved(EMBEDDER, "skipped", "it was stopped", 0)])]);
        assert_eq!(decide(&stopped, &mem(), &set()), Next::Wait(Why::LeftAlone));
        // Skipped because the exporter failed first: not reached, so tried again.
        let unreached = with(vec![done(
            "f",
            T0 - 3000,
            "failed",
            vec![moved("nvidia-exporter", "failed", "x", 0), moved(EMBEDDER, "skipped", "not touched", 0)],
        )]);
        assert_eq!(decide(&unreached, &mem(), &set()), Next::Ask);
    }

    // ── tries ──

    #[test]
    fn a_try_that_did_not_work_waits_1_5_then_15_steps() {
        assert_eq!([0, 1, 2, 3, 9].map(|n| step(SOON, n)), [1, 1, 5, 15, 15]);
        let one = |ago| with(vec![fell_back("a", T0 - ago)]);
        assert_eq!(decide(&one(59), &mem(), &set()), Next::Wait(Why::Until(T0 + 1)));
        assert_eq!(decide(&one(60), &mem(), &set()), Next::Ask);
        let two = with(vec![fell_back("a", T0 - 800), fell_back("b", T0 - 299)]);
        assert_eq!(decide(&two, &mem(), &set()), Next::Wait(Why::Until(T0 + 1)));
        let slow = GpuRecoveryConfig { retry_after_secs: 100, ..set() };
        assert_eq!(decide(&one(60), &mem(), &slow), Next::Wait(Why::Until(T0 + 40)), "the setting is read");
    }

    #[test]
    fn a_loss_in_between_does_not_shorten_the_wait_after_a_try() {
        let two = with(vec![fell_back("a", T0 - 800), fell_back("b", T0 - 200)]);
        let lost_since = Memory { lost_at: T0 - 150, ..mem() };
        assert_eq!(decide(&two, &lost_since, &set()), Next::Wait(Why::Until(T0 + 100)));
    }

    #[test]
    fn it_gives_up_at_the_limit() {
        let three = with(vec![fell_back("a", T0 - 3000), down("b", T0 - 2500), fell_back("c", T0 - 2000)]);
        assert_eq!(decide(&three, &mem(), &set()), GAVE_UP);
        let five = GpuRecoveryConfig { max_tries: 5, ..set() };
        assert_eq!(decide(&three, &mem(), &five), Next::Ask, "the setting is read");
    }

    #[test]
    fn losses_in_between_do_not_lift_the_limit_of_a_day() {
        let tries = |n: i64| with((0..n).map(|i| fell_back("f", T0 - 40_000 + i * 5000)).collect());
        let lost_since = Memory { lost_at: T0 - 1000, ..mem() };
        assert_eq!(decide(&tries(5), &lost_since, &set()), Next::Ask);
        assert_eq!(decide(&tries(6), &lost_since, &set()), Next::GaveUp { tries: 6, day: true });
        // A success in between does not lift it either; a host restart does.
        let mut one_worked = tries(6);
        one_worked.past.insert(5, ok(T0 - 16_000));
        assert_eq!(decide(&one_worked, &lost_since, &set()), Next::GaveUp { tries: 6, day: true });
        let restarted = Seen { boot: T0 - 1000, ..tries(6) };
        assert_eq!(decide(&restarted, &mem(), &set()), Next::Ask);
        let mut yesterday = tries(6);
        yesterday.past[0].at = T0 - DAY_SECS - 1;
        assert_eq!(decide(&yesterday, &lost_since, &set()), Next::Ask, "the oldest is a day old");
    }

    #[test]
    fn a_recovery_that_changed_nothing_is_no_try() {
        let failed = |reason: &str, services| {
            is_failed_try(&Outcome { outcome: "failed".into(), reason: reason.into(), services })
        };
        let silent = "Docker does not answer about its container; nothing was changed";
        assert!(!failed("the launcher did not answer", vec![]));
        assert!(!failed("", vec![moved(EMBEDDER, "failed", silent, 0)]));
        assert!(!failed(EARLIER_MOVE, vec![moved(EMBEDDER, "failed", "Docker does not answer", 0)]));
        assert!(failed("", vec![moved(EMBEDDER, "failed", "it does not run", 0)]));
        assert!(failed("", vec![moved("nvidia-exporter", "failed", "x", 0), moved(EMBEDDER, "failed", silent, 0)]));
        let busy: Vec<Past> = (0..5).map(|i| done("b", T0 - 5000 + i * 100, "busy", vec![])).collect();
        assert_eq!(failed_tries(&busy, 0), 0);
        assert_eq!(decide(&with(busy), &mem(), &set()), Next::Ask, "five busy answers later it still asks");
    }

    #[test]
    fn an_answer_that_changed_nothing_waits_longer_each_time() {
        let wait = |outcome: &str, n: i64| {
            let past = (0..n).map(|i| done("x", T0 - 100 - (n - 1 - i) * 10, outcome, vec![])).collect();
            next_at(&with(past), 0, 60) - (T0 - 100)
        };
        assert_eq!([1, 2, 3, 7].map(|n| wait("busy", n)), [60, 300, 900, 900]);
        assert_eq!([1, 2, 3, 7].map(|n| wait("still_lost", n)), [900, 1800, 3600, 3600], "the helper sees no card where the node does");
        assert_eq!(wait("failed", 1), 60);
        let of_another_loss = Seen { lines: vec![line(EMBEDDER, T0 - 50)], ..with(vec![done("x", T0 - 100, "still_lost", vec![])]) };
        assert_eq!(decide(&of_another_loss, &mem(), &set()), Next::Ask);
    }

    #[test]
    fn a_new_loss_a_restart_of_the_host_or_a_success_starts_the_count_again() {
        let tries = || vec![fell_back("a", T0 - 3000), fell_back("b", T0 - 2500), fell_back("c", T0 - 2000)];
        let lost_since = Memory { lost_at: T0 - 1000, ..mem() };
        assert_eq!(decide(&with(tries()), &lost_since, &set()), Next::Ask);
        let restarted = Seen { boot: T0 - 1000, ..with(tries()) };
        assert_eq!(decide(&restarted, &mem(), &set()), Next::Ask);
        let recorded_since = Seen { lines: vec![line(EMBEDDER, T0 - 1000)], ..with(tries()) };
        assert_eq!(decide(&recorded_since, &mem(), &set()), Next::Ask);
        let mut past = tries();
        past.insert(2, ok(T0 - 2200));
        assert_eq!(failed_tries(&past, 0), 1);
    }

    // ── the embedder ──

    #[test]
    fn the_gate_names_what_is_in_the_way() {
        let idle = Usage { chats: 0, open: 0, last: T0 - 60, watched_from: 0 };
        assert_eq!(gate(idle, T0, 60, false), None);
        assert_eq!(gate(Usage { last: T0 - 59, ..idle }, T0, 60, false), Some(Why::NoOtherTarget), "used a moment ago");
        assert_eq!(gate(Usage { last: 0, watched_from: T0 - 10, ..idle }, T0, 60, false), Some(Why::NoOtherTarget), "a gateway that just started does not know");
        assert_eq!(gate(Usage { open: 1, last: T0 - 600, ..idle }, T0, 60, false), Some(Why::EmbedsInUse));
        assert_eq!(gate(Usage { open: 1, last: T0, ..idle }, T0, 60, true), None, "another target takes over");
        assert_eq!(gate(Usage { chats: 1, ..idle }, T0, 60, true), Some(Why::ChatOpen), "no other target finishes a chat");
    }

    #[test]
    fn a_chat_at_the_embedders_own_door_is_its_chat() {
        let hosts = ["100.64.0.7".to_string()];
        let door = "https://noo-stunnel-ollama-embed:11434";
        assert!(may_be_its_chat(door, "ollama", &[]), "a node without an address is dialled there");
        assert!(may_be_its_chat("https://100.64.0.7:8081", "ollama", &hosts));
        assert!(may_be_its_chat("https://100.64.0.7:8081", "", &hosts), "a call that names no engine");
        assert!(!may_be_its_chat("https://100.64.0.7:8081", "vllm", &hosts));
        assert!(!may_be_its_chat("https://100.64.0.8:8081", "ollama", &hosts));
        // Counted through both kinds of call.
        let here = |url: &str, b: &str| url.ends_with("ollama-embed:22434") && may_be_its_chat(url, b, &[]);
        let url = "https://door-test-ollama-embed:22434";
        let raw = crate::coordinator::classes::InFlight::open(url, "ollama");
        let turn = crate::coordinator::classes::OpenCall::open(url, "ollama");
        assert_eq!(crate::coordinator::classes::open_calls(here), 2);
        drop(raw);
        assert_eq!(crate::coordinator::classes::open_calls(here), 1);
        drop(turn);
        assert_eq!(crate::coordinator::classes::open_calls(here), 0);
    }

    #[test]
    fn a_moved_embedder_must_embed_within_the_window() {
        let at = |ago| Some(T0 - ago);
        assert_eq!(health(at(10), false, T0, Some(true)), Health::Answers);
        assert_eq!(health(at(10), false, T0, Some(false)), Health::Loading);
        assert_eq!(health(at(FIRST_ANSWER_SECS), false, T0, Some(false)), Health::Silent);
        assert_eq!(health(None, true, T0, Some(false)), Health::Silent);
        assert_eq!(health(at(10), false, T0, None), Health::NotWatched);
        assert_eq!(health(None, true, T0, None), Health::NoEndpoint, "its alert can still be closed");
    }

    #[test]
    fn the_embedder_is_watched_after_a_recent_move_until_it_embedded() {
        let past = vec![ok(T0 - 60)];
        assert!(to_watch(&past, &Memory::default(), T0).is_some());
        let answered = Memory { answered: Some("ok".into()), ..Memory::default() };
        assert!(to_watch(&past, &answered, T0).is_none());
        assert!(to_watch(&[ok(T0 - RECENT_SECS - 1)], &Memory::default(), T0).is_none());
        assert!(to_watch(&[fell_back("f", T0 - 60)], &Memory::default(), T0).is_none(), "it was not moved");
    }

    #[test]
    fn a_move_is_unresolved_when_it_lasts_or_left_the_embedder_down() {
        let p = |since, past| Seen { pending: Some(since), ..with(past) };
        assert!(!unresolved(&with(vec![down("d", T0 - 60)])), "it has ended since");
        assert!(!unresolved(&p(T0 - 60, vec![])));
        assert!(unresolved(&p(T0 - 60, vec![down("d", T0 - 60)])), "at once");
        assert!(!unresolved(&p(T0 - 60, vec![down("d", T0 - 60), running("r", T0 - 30)])), "it is being moved");
        assert!(unresolved(&p(T0 - UNRESOLVED_AFTER_SECS, vec![running("r", T0 - 700)])), "for too long");
        let stale = Seen { helper_at: T0 - 61, ..p(T0 - 70, vec![down("d", T0 - 60)]) };
        assert!(!unresolved(&stale), "the heartbeat is from before the result");
    }

    #[test]
    fn a_move_the_helper_dropped_ends_only_with_a_word_about_the_embedder() {
        let began = |ago| Memory { move_since: Some(T0 - ago), ..mem() };
        let state = |past: Vec<Past>, m: &Memory, answers| move_state(&with(past), m, true, answers);
        let old = DAY_SECS + 60;
        assert_eq!(state(vec![down("d", T0 - 60)], &began(90), Some(false)), Move::Dropped);
        assert_eq!(state(vec![down("d", T0 - 60)], &began(90), Some(true)), Move::Ended);
        assert_eq!(state(vec![fell_back("f", T0 - 60)], &began(90), Some(false)), Move::Ended, "it runs on CPU");
        assert_eq!(state(vec![fell_back("f", T0 - 200)], &began(90), Some(false)), Move::Dropped, "of an earlier move");
        assert_eq!(state(vec![fell_back("f", T0 - 60)], &mem(), Some(false)), Move::Dropped, "of which move is not known");
        // No endpoint to ask: the helper lets go within a day only of what ended.
        assert_eq!(state(vec![], &began(700), None), Move::Ended);
        assert_eq!(state(vec![], &began(old), None), Move::Dropped);
        assert_eq!(state(vec![running("r", T0 - 5)], &began(90), Some(true)), Move::Quiet, "it is being moved");
        assert_eq!(move_state(&with(vec![]), &began(old), false, Some(false)), Move::Quiet, "never announced");
    }

    #[test]
    fn a_time_in_the_future_does_not_make_every_result_an_old_one() {
        let answered = || vec![done("x", T0 - 10, "still_lost", vec![])];
        let wait = Next::Wait(Why::Until(T0 - 10 + 900));
        let line_ahead = Seen { lines: vec![line(EMBEDDER, T0 + 5000)], ..with(answered()) };
        assert_eq!(decide(&line_ahead, &Memory::default(), &set()), wait);
        let loss_ahead = Memory { lost_at: T0 + 5000, ..mem() };
        assert_eq!(decide(&with(answered()), &loss_ahead, &set()), wait);
        assert_eq!(decide(&Seen { boot: T0 + 5000, ..with(answered()) }, &mem(), &set()), wait);
    }

    #[test]
    fn an_unreadable_spool_keeps_what_was_known_of_the_setting() {
        let s = Seen { past_known: false, ..seen() };
        let next = Next::Wait(Why::SpoolUnreadable);
        let same_line = Memory { chosen: Some(T0 - 3600), ..mem() };
        assert!(!degraded(&plan(&s, &same_line, next, Health::NotWatched)));
        let older_line = Memory { chosen: Some(T0 - 9000), ..mem() };
        assert!(degraded(&plan(&s, &older_line, next, Health::NotWatched)), "recorded anew since");
        assert!(degraded(&plan(&s, &mem(), next, Health::NotWatched)));
    }

    // ── what is said ──

    fn degraded(said: &[Say]) -> bool {
        said.iter().any(|x| matches!(x, Say::Degraded { .. }))
    }

    #[test]
    fn a_recorded_service_is_degraded_whether_or_not_it_can_be_moved() {
        let s = Seen { lines: vec![line("vllm", T0)], ..seen() };
        assert_eq!(plan(&s, &mem(), Next::Nothing, Health::NotWatched)[0], Say::Degraded { lines: s.lines.clone(), why: None });
    }

    #[test]
    fn a_full_recovery_closes_the_alert_with_what_moved_and_for_how_long() {
        let s = Seen { lines: vec![], ..with(vec![ok(T0 - 60)]) };
        assert_eq!(
            plan(&s, &mem(), Next::Nothing, Health::Answers),
            [
                Say::NotSilent(EMBEDS_AGAIN),
                Say::NotDegraded("GPU is back: moved nvidia-exporter, ollama-embed (the embedder was down 42 s).".into()),
                Say::NothingLeft,
            ]
        );
        assert!(is_settled(&s, Health::Answers));
    }

    #[test]
    fn nothing_is_closed_before_it_is_known_to_be_over() {
        let said = |s: &Seen, h| plan(s, &mem(), Next::Nothing, h);
        let closes = |said: &[Say]| said.iter().any(|x| matches!(x, Say::NotDegraded(_)));
        let none = Seen { lines: vec![], ..with(vec![ok(T0 - 60)]) };
        for h in [Health::Loading, Health::Silent] {
            assert!(!closes(&said(&none, h)), "the embedder does not embed: {h:?}");
            assert!(!is_settled(&none, h));
        }
        let stale = Seen { helper_at: T0 - 61, ..none.clone() };
        let goes_on = Seen { past: vec![running("r", T0)], ..none.clone() };
        let unended = Seen { pending: Some(T0 - 60), ..none };
        for (s, what) in [(stale, "an old heartbeat"), (goes_on, "a running recovery"), (unended, "an unended move")] {
            assert!(said(&s, Health::NotWatched).is_empty(), "{what}");
            assert!(!is_settled(&s, Health::NotWatched), "{what}");
        }
    }

    #[test]
    fn an_old_move_is_not_the_reason_given_for_a_new_end() {
        let s = Seen { lines: vec![], ..with(vec![ok(T0 - 3000)]) };
        let recorded_after = Memory { newest_line: T0 - 1000, ..mem() };
        assert_eq!(plan(&s, &recorded_after, Next::Nothing, Health::NotWatched)[0], Say::NotDegraded(ON_GPU_AGAIN.into()));
        let long_ago = Seen { lines: vec![], ..with(vec![ok(T0 - RECENT_SECS - 1)]) };
        assert_eq!(plan(&long_ago, &Memory::default(), Next::Nothing, Health::NotWatched)[0], Say::NotDegraded(ON_GPU_AGAIN.into()));
    }

    #[test]
    fn a_partial_recovery_is_told_once_beside_the_open_alert() {
        let s = Seen { lines: vec![line("vllm", T0 - 3600)], ..with(vec![ok(T0 - 60)]) };
        let tells = |m: &Memory, h| plan(&s, m, Next::Nothing, h).iter().any(|x| matches!(x, Say::Moved { result, .. } if result == "ok"));
        assert!(tells(&mem(), Health::Answers));
        assert!(degraded(&plan(&s, &mem(), Next::Nothing, Health::Answers)));
        assert!(!tells(&mem(), Health::Silent), "not while the embedder is silent");
        assert!(!tells(&Memory { told_moved: Some("ok".into()), ..mem() }, Health::Answers));
    }

    #[test]
    fn off_by_setting_is_told_once_and_is_not_degraded() {
        let s = with(vec![off(T0 - 3000)]);
        let said = plan(&s, &mem(), Next::Off, Health::NotWatched);
        assert!(said.contains(&Say::Off { result: "off".into() }), "{said:?}");
        assert!(said.contains(&Say::NotDegraded(OFF_BY_SETTING.into())), "{said:?}");
        assert!(!degraded(&said));
        let told = Memory { told_off: Some("off".into()), ..mem() };
        assert!(!plan(&s, &told, Next::Off, Health::NotWatched).iter().any(|x| matches!(x, Say::Off { .. })));
    }

    #[test]
    fn giving_up_shows_the_try_that_failed_and_stays_said_while_the_card_is_lost_again() {
        let s = with(vec![fell_back("a", T0 - 2000), done("b", T0 - 1000, "busy", vec![])]);
        let said = plan(&s, &mem(), GAVE_UP, Health::NotWatched);
        assert!(said.iter().any(|x| matches!(x, Say::GaveUp { tries: 3, last, .. } if last.outcome == "fell_back")), "{said:?}");
        let waiting = plan(&s, &mem(), Next::Wait(Why::CardLost), Health::NotWatched);
        assert!(!waiting.iter().any(|x| matches!(x, Say::GaveUp { .. } | Say::NothingLeft)), "{waiting:?}");
    }

    #[test]
    fn a_long_wait_with_the_card_back_is_told_once() {
        let mut m = mem();
        note_wait(&mut m, Next::Wait(Why::ChatOpen), T0 - WAIT_TOLD_SECS);
        for between in [Why::Running, Why::CardTaken, Why::NoReport, Why::Counting, Why::SpoolUnreadable] {
            note_wait(&mut m, Next::Wait(between), T0 - 100);
        }
        note_wait(&mut m, Next::Wait(Why::Until(T0 + 9)), T0 - 50);
        assert_eq!(m.waiting_since, Some(T0 - WAIT_TOLD_SECS), "asking in between does not end the wait");
        let said = |m: &Memory, now| {
            let s = Seen { now, ..seen() };
            plan(&s, m, Next::Wait(Why::ChatOpen), Health::NotWatched).iter().any(|x| matches!(x, Say::Waiting { why: Why::ChatOpen, .. }))
        };
        assert!(said(&m, T0));
        assert!(!said(&m, T0 - 1));
        m.told_waiting = m.waiting_since;
        assert!(!said(&m, T0));
        note_wait(&mut m, Next::Wait(Why::CardLost), T0);
        assert_eq!(m.waiting_since, None);
    }

    /// The real funnel's schedule: a standing alert repeats on every look and
    /// leaves once. The text names services and no evidence, neither the
    /// recovery's own nor what the launcher said about one service.
    #[test]
    fn the_standing_alerts_leave_once_and_keep_the_evidence_in_the_log() {
        const LAUNCHER: &str = "the launcher exited 1: \u{1b}[31mno device\u{7} in /srv/example/stack";
        let last = Outcome {
            outcome: "failed".into(),
            reason: "raw stderr".into(),
            services: vec![moved(EMBEDDER, "failed", LAUNCHER, 0)],
        };
        let l = [line(EMBEDDER, T0)];
        for a in [
            degraded_alert(&l, None),
            degraded_alert(&l, Some(Why::EmbedsInUse)),
            not_moved_alert(3, false, &last),
            not_moved_alert(6, true, &last),
            unresolved_alert(),
            dropped_alert(),
            silent_alert(),
        ] {
            assert!(a.persisting && a.target == "cluster", "{a:?}");
            let (first, st) = persisting_step(None, &a, T0, false);
            assert_eq!(first, Step::Deliver(None));
            assert_eq!(persisting_step(Some(st), &a, T0 + 30, false).0, Step::Quiet);
            let text = crate::egress::system(&a, "ref-1").into_string();
            assert!(!text.contains("raw stderr") && !text.contains("[internal]"), "{text}");
            for raw in ["the launcher exited", "\u{1b}", "\u{7}", "/srv/example"] {
                assert!(!a.summary.contains(raw) && !text.contains(raw), "{raw:?} in {:?}", a.summary);
            }
        }
        let logged = not_moved_alert(3, false, &last).detail;
        assert!(logged.contains("raw stderr") && logged.contains(LAUNCHER), "{logged:?}");
        assert_ne!(not_moved_alert(6, true, &last).summary, not_moved_alert(6, false, &last).summary);
        let fell = Outcome { outcome: "fell_back".into(), ..last };
        assert!(not_moved_alert(3, false, &fell).summary.contains("runs on CPU again"));
        assert!(unresolved_alert().summary.contains("may not be running"));
        assert!(dropped_alert().summary.contains("no longer tries"));
        assert_eq!(dropped_alert().kind, unresolved_alert().kind, "one condition");
        let of = |service: &str| Outcome { outcome: "failed".into(), reason: String::new(), services: vec![moved(service, "failed", "x", 0)] };
        assert!(not_moved_alert(3, false, &of(EMBEDDER)).summary.contains("check that the embedder is running"));
        assert!(!not_moved_alert(3, false, &of("nvidia-exporter")).summary.contains("embedder"));
        assert!(degraded_alert(&l, Some(Why::EmbedsInUse)).summary.contains("The card answers again; the gateway waits"));
        assert!(!degraded_alert(&l, Some(Why::CardLost)).summary.contains("answers again"));
        assert!(degraded_alert(&l, Some(Why::SpoolUnreadable)).summary.contains("cannot read"));
        assert!(waiting_text(5, Why::ChatOpen).contains("5 hours ago"));
    }

    // ── status and spool ──

    #[test]
    fn the_status_names_the_state_and_what_it_waits_for() {
        let st = |s: &Seen, n| status_of(s, &Memory { waiting_since: Some(T0 - 9), ..mem() }, n, None, &set());
        let v = st(&with(vec![fell_back("a", T0 - 10)]), Next::Wait(Why::Until(T0 + 50)));
        assert_eq!((v["state"].as_str(), v["why"].as_str()), (Some("waiting"), Some("waiting_to_retry")));
        assert_eq!((v["retry_at"].as_i64(), v["failed_tries"].as_i64()), (Some(T0 + 50), Some(1)));
        assert_eq!((v["failed_tries_24h"].as_i64(), v["max_tries_24h"].as_i64()), (Some(1), Some(6)));
        assert_eq!(v["waiting_since"].as_i64(), Some(T0 - 9));
        assert_eq!(v["services"][0], json!({"service": EMBEDDER, "reason": "lost", "since": T0 - 3600, "recoverable": true}));
        assert_eq!(v["last"]["result"]["outcome"], "fell_back");
        assert_eq!(st(&seen(), GAVE_UP)["state"], "gave_up");
        assert_eq!(st(&seen(), Next::Off)["state"], "off");
        assert_eq!(st(&seen(), Next::Wait(Why::Running))["state"], "running");
        assert_eq!(st(&Seen { lines: vec![], ..seen() }, Next::Nothing)["state"], "none");
        let other = Seen { lines: vec![line("vllm", T0)], ..seen() };
        assert_eq!(st(&other, Next::Nothing)["state"], "not_recoverable");
        assert_eq!(st(&Seen { pending: Some(7), ..seen() }, Next::Wait(Why::Unfinished))["move_unresolved_since"], 7);
    }

    #[test]
    fn a_status_without_the_results_does_not_say_zero() {
        let m = Memory { last: json!({"at": 5}), ..mem() };
        let v = status_of(&Seen { past_known: false, ..seen() }, &m, Next::Nothing, None, &set());
        assert!(v["failed_tries"].is_null() && v["failed_tries_24h"].is_null(), "{v}");
        assert_eq!(v["last"]["at"], 5, "the last one known");
        let read = status_of(&seen(), &m, Next::Nothing, None, &set());
        assert_eq!((read["failed_tries"].as_i64(), read["last"].is_null()), (Some(0), true), "{read}");
    }

    use crate::spool_read::TestSpool as Spool;

    impl Spool {
        async fn read(&self, now: i64, cache: &mut SpoolCache) -> Result<Vec<Past>, String> {
            let mut past = self.found(now, cache).await?.past;
            past.sort_by(|a, b| a.name.cmp(&b.name));
            Ok(past)
        }
        async fn found(&self, now: i64, cache: &mut SpoolCache) -> Result<Found, String> {
            read_past(&self.0, 0, now, cache).await
        }
    }

    const RECOVERED: &str = r#"{"op":"gpu-recover","status":"done","gpu_recover":{"outcome":"recovered","card":"ok","services":[{"service":"ollama-embed","outcome":"recovered","down_s":42}]}}"#;

    #[tokio::test]
    async fn the_spool_is_read_for_this_operation_only() {
        let s = Spool::new();
        s.put("1.result.json", r#"{"op":"gpu-recover","status":"running","ok":true}"#);
        s.put("2.cmd.json", r#"{"op":"gpu-recover","service":"stack","requested_by":"gpu_recover"}"#);
        s.put("3.result.json", RECOVERED);
        s.put("4.result.json", r#"{"op":"gpu-recover","status":"failed","rc":1,"stderr":"invalid service"}"#);
        s.put("5.result.json", r#"{"op":"backup","status":"done"}"#);
        s.put("6.cmd.json", r#"{"op":"backup"}"#);
        s.put("7.cmd.json", r#"{"op":"gpu-recover","requested_by":"someone"}"#);
        s.put("8.cmd.json.processing", r#"{"op":"gpu-recover","requested_by":"gpu_recover"}"#);
        // Claimed, and its result is there.
        s.put("3.cmd.json.processing", r#"{"op":"gpu-recover"}"#);
        s.put("hostd.heartbeat.json", "{");
        std::fs::create_dir(s.0.join("9.cmd.json")).unwrap();
        let mut cache = SpoolCache::new();
        let past = s.read(unix_now(), &mut cache).await.expect("readable");
        assert_eq!(past.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["1", "2", "3", "4", "7", "8"]);
        assert_eq!(past.iter().map(|p| p.done.is_none()).collect::<Vec<_>>(), [true, true, false, false, true, true]);
        assert_eq!(past.iter().map(|p| p.ours_queued).collect::<Vec<_>>(), [false, true, false, false, false, false]);
        assert_eq!(past[2].done.as_ref().unwrap().services, [moved(EMBEDDER, "recovered", "", 42)]);
        let refused = past[3].done.as_ref().unwrap();
        assert_eq!((refused.outcome.as_str(), refused.reason.as_str()), ("failed", "invalid service"));
        // A claim nobody answered is of a helper that is gone.
        let later = s.read(unix_now() + CLAIM_LIFE_SECS + 1, &mut cache).await.expect("readable");
        assert!(!later.iter().any(|p| p.name == "8"));
        assert_eq!(read_past(&s.0, unix_now() + 3600, unix_now(), &mut cache).await, Ok(Found::default()), "older files are not read");
    }

    #[tokio::test]
    async fn what_is_not_the_helpers_result_is_said_and_not_counted() {
        let s = Spool::new();
        s.put("1.result.json", RECOVERED);
        s.link("2.result.json", RECOVERED);
        std::fs::create_dir(s.0.join("3.result.json")).unwrap();
        s.put("4.result.json", r#"{"op":"gpu-recover","status":"done","request":"5"}"#);
        s.put("5.result.json", "{");
        s.put("6.result.json", r#"{"op":"gpu-recover","status":7}"#);
        let mut found = s.found(unix_now(), &mut SpoolCache::new()).await.expect("the others are read");
        assert_eq!(found.past.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["1"]);
        found.refused.sort();
        let said = ["is a link", "is not a regular file", "is the result of another request", "is not JSON", "invalid type"];
        assert_eq!(found.refused.len(), said.len(), "{:?}", found.refused);
        for (i, ((name, why), want)) in found.refused.iter().zip(said).enumerate() {
            assert_eq!(*name, (i + 2).to_string());
            assert!(why.contains(&format!("{name}.result.json")) && why.contains(want), "the log names the file: {why}");
        }
    }

    #[tokio::test]
    async fn a_spool_that_cannot_be_read_is_not_an_empty_history() {
        let (real, outer) = (Spool::new(), Spool::new());
        assert!(read_past(&outer.0.join("absent"), 0, unix_now(), &mut SpoolCache::new()).await.is_err());
        std::os::unix::fs::symlink(&real.0, outer.0.join("spool")).unwrap();
        assert!(read_past(&outer.0.join("spool"), 0, unix_now(), &mut SpoolCache::new()).await.is_err());
    }

    #[tokio::test]
    async fn a_final_result_is_read_once_and_a_running_one_each_time() {
        let s = Spool::new();
        s.put("1.result.json", RECOVERED);
        s.put("2.result.json", r#"{"op":"gpu-recover","status":"running"}"#);
        s.put("3.result.json", r#"{"op":"backup","status":"done"}"#);
        let mut cache = SpoolCache::new();
        assert_eq!(s.read(unix_now(), &mut cache).await.unwrap().len(), 2);
        let mut names: Vec<_> = cache.keys().cloned().collect();
        names.sort();
        assert_eq!(names, ["1.result.json", "3.result.json"]);
        // Served from the cache: the entry, not the file, is what comes back.
        cache.get_mut("1.result.json").unwrap().1.as_mut().unwrap().name = "from-cache".into();
        assert_eq!(s.read(unix_now(), &mut cache).await.unwrap()[1].name, "from-cache");
    }

    #[test]
    fn a_long_reason_is_cut_when_it_is_read() {
        let long = "x".repeat(5000);
        let raw = json!({"op": OP, "status": "failed", "gpu_recover": {"outcome": "failed", "reason": long,
            "services": [{"service": EMBEDDER, "outcome": "failed", "reason": long}]}});
        let o = past_from("1.result.json", raw, 1).unwrap().unwrap().done.unwrap();
        assert_eq!((o.reason.len(), o.services[0].reason.len()), (REASON_BYTES, REASON_BYTES));
    }

    // ── looks, over several heartbeats ──

    /// A world that a test moves by hand.
    #[derive(Default)]
    struct Fake {
        now: i64,
        boot: i64,
        card: CardSeen,
        facts: Option<GpuFacts>,
        past: Mutex<Vec<Past>>,
        /// The files that are not read: the command's name, and why.
        refused: Mutex<Vec<(String, String)>>,
        unreadable: bool,
        /// The spool cannot be written.
        denied: bool,
        saved: Mutex<i64>,
        /// Redis is not connected yet.
        no_redis: bool,
        usage: Usage,
        other_embeds: bool,
        embedder: Option<bool>,
        silent_open: bool,
        /// The helper picked the command up before it could be withdrawn.
        claimed: bool,
        told: Mutex<Vec<Say>>,
    }

    impl World for Fake {
        fn now(&self) -> i64 {
            self.now
        }
        fn boot(&self) -> i64 {
            self.boot
        }
        fn card(&self) -> CardSeen {
            self.card
        }
        async fn facts(&self) -> Option<GpuFacts> {
            self.facts.clone()
        }
        async fn past(&self, from: i64, _cache: &mut SpoolCache) -> Result<Found, String> {
            if self.unreadable {
                return Err("the spool: unreadable".into());
            }
            let past = self.past.lock().unwrap().iter().filter(|p| p.at >= from).cloned().collect();
            Ok(Found { past, refused: self.refused.lock().unwrap().clone() })
        }
        async fn saved_loss(&self) -> Result<i64, String> {
            if self.no_redis {
                return Err("not connected".into());
            }
            Ok(*self.saved.lock().unwrap())
        }
        async fn save_loss(&self, at: i64) -> bool {
            if !self.no_redis {
                *self.saved.lock().unwrap() = at;
            }
            !self.no_redis
        }
        fn usage(&self) -> Usage {
            self.usage
        }
        async fn other_target_embeds(&self) -> bool {
            self.other_embeds
        }
        async fn embedder_embeds(&self) -> Option<bool> {
            self.embedder
        }
        async fn is_open(&self, kind: &str) -> bool {
            if kind == KIND_SILENT {
                return self.silent_open;
            }
            assert_eq!(kind, KIND_UNRESOLVED);
            let told = self.told.lock().unwrap();
            told.iter().rev().find(|s| matches!(s, Say::Unresolved | Say::Dropped | Say::Resolved)).is_some_and(|s| *s != Say::Resolved)
        }
        async fn ask(&self) -> Result<String, String> {
            if self.denied {
                return Err("Permission denied".into());
            }
            let name = format!("asked-{}", self.now);
            self.past.lock().unwrap().push(Past { name: name.clone(), at: self.now, ours_queued: true, done: None });
            Ok(name)
        }
        async fn withdraw(&self, name: &str) -> bool {
            if !self.claimed {
                self.past.lock().unwrap().retain(|p| p.name != name);
            }
            !self.claimed
        }
        async fn tell(&self, what: Say) {
            self.told.lock().unwrap().push(what);
        }
    }

    impl Fake {
        /// The embedder recorded an hour ago; nobody uses it; another target embeds.
        fn new() -> Self {
            Fake { now: T0, facts: Some(GpuFacts { at: T0, degraded: vec![line(EMBEDDER, T0 - 3600)], pending: None }), other_embeds: true, ..Fake::default() }
        }
        /// A heartbeat of the node, half a minute after the last, and the look
        /// it wakes. Returns `state` or `why`.
        async fn beat(&mut self, mem: &mut Memory, card: Card) -> String {
            self.now += 30;
            self.card.read(card, self.now);
            if let Some(f) = self.facts.as_mut() {
                f.at = self.now;
            }
            let v = look_on(&*self, mem, &set()).await;
            v["why"].as_str().or(v["state"].as_str()).unwrap().to_string()
        }
        fn queued(&self) -> usize {
            self.past.lock().unwrap().iter().filter(|p| p.done.is_none()).count()
        }
        /// The helper answers what is queued.
        fn answer(&self, outcome: Past) {
            let mut past = self.past.lock().unwrap();
            past.retain(|p| p.done.is_some());
            past.push(Past { at: self.now, ..outcome });
        }
        fn told(&self, what: impl Fn(&Say) -> bool) -> bool {
            self.told.lock().unwrap().iter().any(what)
        }
    }

    #[tokio::test]
    async fn it_asks_once_when_the_card_answered_often_enough() {
        let (mut w, mut m) = (Fake::new(), Memory::default());
        assert_eq!(w.beat(&mut m, Card::Lost).await, "card_lost");
        for _ in 0..3 {
            assert_eq!(w.beat(&mut m, Card::Good).await, "counting_readings");
        }
        assert_eq!(w.queued(), 0);
        assert_eq!(w.beat(&mut m, Card::Good).await, "running");
        assert_eq!(w.beat(&mut m, Card::Good).await, "running");
        assert_eq!(w.queued(), 1, "never a second one");
        // Moved: the line is gone, and the embedder embeds.
        w.answer(ok(0));
        w.facts = Some(GpuFacts { at: 0, degraded: vec![], pending: None });
        w.embedder = Some(true);
        assert_eq!(w.beat(&mut m, Card::Good).await, "none");
        assert!(w.told(|s| matches!(s, Say::NotDegraded(t) if t.starts_with("GPU is back: moved"))));
        assert!(m.settled);
    }

    #[tokio::test]
    async fn a_request_that_cannot_be_written_names_the_cause_until_it_can() {
        let (mut w, mut m) = (Fake { card: good(T0), denied: true, ..Fake::new() }, Memory::default());
        let v = look_on(&w, &mut m, &set()).await;
        assert_eq!((&v["why"], &v["why_detail"]), (&json!("not_queued"), &json!("Permission denied")));
        w.denied = false;
        let v = look_on(&w, &mut m, &set()).await;
        assert_eq!((&v["state"], &v["why_detail"]), (&json!("running"), &Value::Null));
    }

    #[tokio::test]
    async fn an_open_chat_or_the_only_embedder_in_use_holds_the_move_back() {
        let (mut w, mut m) = (Fake { card: good(T0), ..Fake::new() }, Memory::default());
        w.usage.chats = 1;
        assert_eq!(w.beat(&mut m, Card::Good).await, "chat_open");
        w.usage = Usage { open: 1, ..Usage::default() };
        w.other_embeds = false;
        assert_eq!(w.beat(&mut m, Card::Good).await, "embeds_in_use");
        w.usage = Usage { last: w.now, ..Usage::default() };
        assert_eq!(w.beat(&mut m, Card::Good).await, "no_other_embed_target");
        assert_eq!(w.queued(), 0);
        assert_eq!(m.waiting_since, Some(T0 + 30));
        assert!(w.told(|s| matches!(s, Say::Degraded { why: Some(Why::NoOtherTarget), .. })));
        assert_eq!(w.beat(&mut m, Card::Good).await, "running", "idle for the whole window");
        assert_eq!(w.queued(), 1);
    }

    #[tokio::test]
    async fn the_exporter_alone_waits_for_nobody() {
        let (mut w, mut m) = (Fake { card: good(T0), ..Fake::new() }, Memory::default());
        w.facts = Some(GpuFacts { at: 0, degraded: vec![line("nvidia-exporter", T0 - 3600)], pending: None });
        w.usage.chats = 1;
        assert_eq!(w.beat(&mut m, Card::Good).await, "running");
    }

    #[tokio::test]
    async fn a_queued_request_is_taken_back_when_it_no_longer_holds() {
        let (mut w, mut m) = (Fake { card: good(T0), ..Fake::new() }, Memory::default());
        assert_eq!(w.beat(&mut m, Card::Good).await, "running");
        w.usage.chats = 1;
        w.claimed = true;
        assert_eq!(w.beat(&mut m, Card::Good).await, "running", "the helper was first");
        w.claimed = false;
        assert_eq!(w.beat(&mut m, Card::Good).await, "chat_open");
        assert_eq!(w.queued(), 0);
        // Someone else's request is not the gateway's to take back.
        w.past.lock().unwrap().push(running("theirs", T0));
        assert_eq!(w.beat(&mut m, Card::Good).await, "running");
        assert_eq!(w.queued(), 1);
    }

    #[tokio::test]
    async fn a_card_that_is_lost_on_every_move_is_given_up() {
        let (mut w, mut m) = (Fake::new(), Memory::default());
        let mut asked = 0;
        for _ in 0..500 {
            for _ in 0..4 {
                w.beat(&mut m, Card::Good).await;
            }
            if w.queued() == 1 {
                asked += 1;
                w.answer(fell_back("f", 0));
            }
            w.beat(&mut m, Card::Lost).await;
        }
        assert_eq!(asked, 6, "twice the limit, in about 20 hours");
        assert!(w.told(|s| matches!(s, Say::GaveUp { tries: 6, day: true, .. })));
    }

    /// A file that is not read and that no request of the gateway is named
    /// after holds nothing back.
    #[tokio::test]
    async fn a_file_of_someone_else_that_is_not_read_does_not_stop_the_move() {
        let (w, mut m) = (Fake { card: good(T0), ..Fake::new() }, Memory::default());
        w.refused.lock().unwrap().push(("theirs".into(), "theirs.result.json is a link".into()));
        let v = look_on(&w, &mut m, &set()).await;
        assert_eq!((&v["state"], w.queued()), (&json!("running"), 1), "{v}");
        assert_eq!(v["failed_tries"], 0);
        assert_eq!(m.refused, ["theirs.result.json is a link"], "said");
    }

    /// The helper answers each request and no answer is read: the limit holds.
    #[tokio::test]
    async fn a_request_whose_result_is_not_read_counts_as_a_try() {
        for (each_lost, most) in [(false, 3), (true, 6)] {
            let (mut w, mut m) = (Fake::new(), Memory::default());
            let mut asked = 0;
            // Less than a day.
            for _ in 0..500 {
                for _ in 0..4 {
                    w.beat(&mut m, Card::Good).await;
                }
                if w.queued() == 1 {
                    asked += 1;
                    let ours = w.past.lock().unwrap().remove(0);
                    w.refused.lock().unwrap().push((ours.name, format!("it says {UNCHANGED}")));
                }
                w.beat(&mut m, if each_lost { Card::Lost } else { Card::Good }).await;
            }
            assert_eq!(asked, most, "the card lost each time: {each_lost}");
            let day = each_lost;
            assert!(w.told(|s| matches!(s, Say::GaveUp { day: d, last, .. } if *d == day && last.reason == NOT_READ)));
        }
        let last = Outcome { outcome: "failed".into(), reason: NOT_READ.into(), services: vec![] };
        assert!(not_moved_alert(3, false, &last).summary.contains("is not read, so what the last one did is not known"));
    }

    #[tokio::test]
    async fn an_embedder_that_is_down_is_told_with_and_without_its_line() {
        for lines in [vec![line(EMBEDDER, T0 - 3600)], vec![]] {
            let (mut w, mut m) = (Fake { card: good(T0), ..Fake::new() }, Memory::default());
            w.answer(down("d", 0));
            w.facts = Some(GpuFacts { at: 0, degraded: lines.clone(), pending: Some(T0 - 20) });
            assert_eq!(w.beat(&mut m, Card::Good).await, "unfinished_move", "{lines:?}");
            assert!(w.told(|s| *s == Say::Unresolved), "{lines:?}");
            assert!(!w.told(|s| matches!(s, Say::NotDegraded(_) | Say::NothingLeft | Say::Resolved)), "{lines:?}");
            assert!(!m.settled);
            // The helper does not name the move any more, and nothing embeds.
            w.facts = Some(GpuFacts { at: 0, degraded: vec![], pending: None });
            w.embedder = Some(false);
            w.beat(&mut m, Card::Good).await;
            assert!(w.told(|s| *s == Say::Dropped), "{lines:?}");
            assert!(!w.told(|s| matches!(s, Say::NotDegraded(_) | Say::NothingLeft | Say::Resolved | Say::Silent)), "{lines:?}");
            assert!(!m.settled, "it is asked again");
            w.embedder = Some(true);
            w.beat(&mut m, Card::Good).await;
            assert!(w.told(|s| *s == Say::Resolved), "{lines:?}");
            assert!(w.told(|s| matches!(s, Say::NotDegraded(_))) && m.settled, "{lines:?}");
        }
    }

    /// The helper runs a long operation: it does not report, and picks up what
    /// is queued when that ends.
    #[tokio::test]
    async fn a_queued_request_is_taken_back_when_the_helper_stops_reporting() {
        for unreadable in [false, true] {
            let (mut w, mut m) = (Fake { card: good(T0), ..Fake::new() }, Memory::default());
            assert_eq!(w.beat(&mut m, Card::Good).await, "running");
            w.past.lock().unwrap().push(running("theirs", T0));
            assert_eq!(w.queued(), 2);
            let facts = w.facts.take();
            w.unreadable = unreadable;
            assert_eq!(w.beat(&mut m, Card::Good).await, "helper_not_reporting");
            assert_eq!(w.queued(), 1, "only its own, unreadable: {unreadable}");
            assert!(w.past.lock().unwrap().iter().all(|p| !p.ours_queued));
            // Back: asked again.
            w.past.lock().unwrap().clear();
            w.unreadable = false;
            w.facts = facts;
            assert_eq!(w.beat(&mut m, Card::Good).await, "running");
            assert_eq!(w.queued(), 1);
        }
    }

    #[tokio::test]
    async fn a_queued_request_is_taken_back_when_the_spool_cannot_be_read() {
        let (mut w, mut m) = (Fake { card: good(T0), ..Fake::new() }, Memory::default());
        assert_eq!(w.beat(&mut m, Card::Good).await, "running");
        w.unreadable = true;
        assert_eq!(w.beat(&mut m, Card::Good).await, "spool_unreadable");
        assert_eq!(w.queued(), 0);
    }

    #[tokio::test]
    async fn a_loss_seen_before_redis_connected_is_saved_when_it_does() {
        let (mut w, mut m) = (Fake { no_redis: true, saved: Mutex::new(T0 - 500), ..Fake::new() }, Memory::default());
        w.beat(&mut m, Card::Good).await;
        assert!(!m.lost_read, "not read is not \"no loss\"");
        w.no_redis = false;
        w.beat(&mut m, Card::Good).await;
        assert_eq!(m.lost_at, T0 - 500, "read late");
        w.no_redis = true;
        w.beat(&mut m, Card::Lost).await;
        let lost = w.now;
        assert_eq!(*w.saved.lock().unwrap(), T0 - 500);
        w.no_redis = false;
        w.beat(&mut m, Card::Good).await;
        assert_eq!(*w.saved.lock().unwrap(), lost, "saved late");
    }

    #[tokio::test]
    async fn a_saved_loss_in_the_future_is_not_used_and_is_replaced() {
        let (mut w, mut m) = (Fake { saved: Mutex::new(T0 + 1_000_000), ..Fake::new() }, Memory::default());
        w.beat(&mut m, Card::Good).await;
        assert_eq!(m.lost_at, 0);
        w.beat(&mut m, Card::Lost).await;
        assert_eq!(*w.saved.lock().unwrap(), w.now);
    }

    #[tokio::test]
    async fn one_unreadable_look_does_not_announce_an_embedder_kept_on_cpu() {
        let (mut w, mut m) = (Fake { card: good(T0), ..Fake::new() }, Memory::default());
        w.answer(off(0));
        assert_eq!(w.beat(&mut m, Card::Good).await, "off");
        w.unreadable = true;
        assert_eq!(w.beat(&mut m, Card::Good).await, "spool_unreadable");
        assert!(!w.told(|s| matches!(s, Say::Degraded { .. })));
    }

    #[tokio::test]
    async fn a_loss_is_remembered_by_the_next_gateway() {
        let (mut w, mut m) = (Fake::new(), Memory::default());
        for name in ["a", "b", "c"] {
            w.past.lock().unwrap().push(fell_back(name, T0 - 2000));
        }
        w.card = good(T0);
        assert_eq!(w.beat(&mut m, Card::Good).await, "gave_up");
        w.beat(&mut m, Card::Lost).await;
        // Another process: no memory, and no loss in the heartbeats it has seen.
        w.card = good(w.now);
        assert_eq!(w.beat(&mut Memory::default(), Card::Good).await, "running");
    }

    #[tokio::test]
    async fn an_announced_silence_is_asked_about_until_it_ends() {
        let (mut w, mut m) = (Fake { silent_open: true, embedder: Some(false), ..Fake::new() }, Memory::default());
        w.facts = Some(GpuFacts { at: 0, degraded: vec![], pending: None });
        w.beat(&mut m, Card::Good).await;
        assert!(w.told(|s| *s == Say::Silent) && !m.settled, "nothing in the spool names the move any more");
        w.embedder = Some(true);
        w.beat(&mut m, Card::Good).await;
        assert!(w.told(|s| *s == Say::NotSilent(EMBEDS_AGAIN)) && m.settled);
    }

    #[tokio::test]
    async fn an_unreadable_spool_or_a_silent_helper_asks_for_nothing() {
        let (mut w, mut m) = (Fake { card: good(T0), unreadable: true, ..Fake::new() }, Memory::default());
        assert_eq!(w.beat(&mut m, Card::Good).await, "spool_unreadable");
        w.facts = None;
        assert_eq!(w.beat(&mut m, Card::Good).await, "helper_not_reporting");
        assert_eq!(w.queued(), 0);
        assert!(!w.told(|s| matches!(s, Say::NotDegraded(_))));
    }

    // ── wiring ──

    /// Another node's card says nothing about the controller's: its beat is
    /// not counted and starts no look. On this one-threaded runtime nothing
    /// else runs before the test ends, and a look would hold the state.
    #[tokio::test]
    async fn a_beat_from_another_node_neither_counts_nor_starts_a_look() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let db = crate::ops::tests::dead_pool();
        let state = Arc::new(AppState::for_router_harness(&crate::config::AppConfig::default(), db).await.expect("state"));
        let card = || *CARD.lock().unwrap_or_else(|e| e.into_inner());
        let lost = json!({"gpu_contention": {"state": "free", "method": "not-measured", "unmeasured": "driver-lost"}});
        assert_eq!(card_reading(&lost), Card::Lost, "a beat that would count");
        assert_ne!(own_node().as_deref(), Some("node_b"));

        let (seen, holders) = (card(), Arc::strong_count(&state));
        on_beat(&state, "node_b", &lost);
        assert_eq!(card(), seen, "another node's card was counted");
        assert_eq!(Arc::strong_count(&state), holders, "a look was started");
    }

    #[test]
    fn the_nodes_heartbeat_wakes_the_look_and_the_loop_has_the_set_period() {
        let cluster = crate::test_src::own_code(include_str!("routes/cluster.rs"));
        let beat = crate::test_src::fn_body(&cluster, "async fn node_heartbeat(");
        assert!(beat.contains("crate::gpu_recover::on_beat(&state, &node_id, &body);"), "the heartbeat as sent");
        let code = crate::test_src::own_code(include_str!("gpu_recover.rs"));
        let on_beat = crate::test_src::fn_body(&code, "pub fn on_beat(");
        assert!(on_beat.contains(".read(card_reading(beat), unix_now())"), "{on_beat}");
        let spawn = crate::test_src::fn_body(&code, "pub fn spawn(");
        assert!(spawn.contains("ManagedLoop::new(\"gpu_recover\", state.config.gpu_recovery.interval_secs())"), "{spawn}");
        let look = crate::test_src::fn_body(&code, "pub async fn look(");
        assert!(look.contains("timeout(LOOK_LIMIT, look_on("), "{look}");
        assert!(include_str!("main.rs").contains("gpu_recover::spawn(state.clone());"));
        let admin = crate::test_src::own_code(include_str!("routes/admin.rs"));
        assert!(crate::test_src::fn_body(&admin, "async fn mesh_operations(").contains("all[\"gpu_recovery\"] = crate::gpu_recover::status();"));
    }

    /// Every way the gateway sends a chat to a node or to the embedder's door
    /// is counted while it is open.
    #[test]
    fn every_chat_call_is_counted_while_it_is_open() {
        for (file, src, calls) in [
            ("coordinator/agent_loop.rs", include_str!("coordinator/agent_loop.rs"), 4),
            ("coordinator/summary.rs", include_str!("coordinator/summary.rs"), 1),
            ("llm_rerank.rs", include_str!("llm_rerank.rs"), 1),
            ("routes/external.rs", include_str!("routes/external.rs"), 1),
            ("routes/inference.rs", include_str!("routes/inference.rs"), 2),
        ] {
            let code = crate::test_src::own_code(src);
            assert_eq!(code.matches("OpenCall::open(").count(), calls, "{file}");
        }
        let inference = crate::test_src::own_code(include_str!("routes/inference.rs"));
        assert!(inference.contains("Body::from_stream(call.hold("), "a stream holds its call");
        let raw = crate::test_src::own_code(include_str!("routes/raw_chat.rs"));
        assert!(raw.contains("classes::InFlight::open(&cand.url, &cand.backend)"));
    }
}
