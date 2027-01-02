// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Stack services without the GPU: what the launcher says of them, and
//! `noo stack gpu-recover`, which puts them back on it.
//!
//! The launcher tells it in two places. Its record, `.noo-gpu-degraded` in
//! the install root, lists each service with `lost` (the driver cannot read
//! its card: the embedder started on CPU, the exporter was left out) or
//! `held` (the GPU did not answer when the container started: it is down).
//! Its `NOO_STUCK_REPORT` file names what one start left out, and only there
//! can a GPU hold be told from a container docker cannot stop.
//!
//! The command asks noo-hostd for its `gpu-recover` operation through the
//! host spool, as `noo stack rebuild --background` asks for a rebuild, and
//! follows the answer to its end.

use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use super::mesh::{hostd_up, spool_dir, write_spool_command};
use crate::output::{fail, next_cmd, ExitCode};
use crate::{ui, Globals, Unhandled};

/// The launcher's record, in the install root (scripts/lib-compose.sh,
/// GPU_DEGRADED_FILE).
const RECORD_FILE: &str = ".noo-gpu-degraded";
pub(crate) const EMBEDDER: &str = "ollama-embed";
/// The services the operation moves; it leaves every other one alone.
const RECOVERABLE: [&str; 2] = ["nvidia-exporter", EMBEDDER];
/// The operation's name in noo-hostd.
const OP: &str = "gpu-recover";
/// The operation bounds itself at about 50 min, and at 35 min more when it
/// first ends an earlier move.
const WAIT_SECS: u64 = 90 * 60;
/// noo-hostd writes its first result as soon as it takes the command: one
/// that is not there after this long will not come from that run of it.
const BEGIN_SECS: u64 = 180;
/// How often the wait looks whether noo-hostd still runs.
const HOSTD_LOOK_SECS: u64 = 30;

/// When a start, and not `noo stack gpu-recover`, puts the services back.
pub(crate) const REBOOTED: &str = "after a reboot of this host, which a driver that lost its card needs \
                                   (if this box has no NVIDIA card, remove the NVIDIA driver instead)";

// ── What the launcher left without the GPU ──────────────────────────────

/// Why a service runs without the GPU, in the record's word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Cause {
    Lost,
    Held,
}

/// One service the launcher left without the GPU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NoGpu {
    pub service: String,
    pub cause: Cause,
}

impl NoGpu {
    pub(crate) fn json(&self) -> Value {
        let reason = match self.cause {
            Cause::Lost => "lost",
            Cause::Held => "held",
        };
        json!({"service": self.service, "reason": reason})
    }

    /// What became of it.
    fn state(&self) -> String {
        match self.cause {
            Cause::Lost if self.service == EMBEDDER => format!("{} runs on CPU", self.service),
            Cause::Lost => format!("{} is left out", self.service),
            Cause::Held => format!("{} is not running", self.service),
        }
    }
}

/// Each service with what became of it, and why, in one line.
pub(crate) fn words(v: &[NoGpu]) -> String {
    let because = |cause: Cause, why: &str| {
        let who: Vec<String> = v.iter().filter(|s| s.cause == cause).map(NoGpu::state).collect();
        (!who.is_empty()).then(|| format!("{} because {why}", who.join(" and ")))
    };
    [
        because(Cause::Lost, crate::host_exec::GPU_LOST),
        because(Cause::Held, super::cluster_verify::restart_loops::HELD_BY_GPU),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join("; ")
}

/// The record's lines, `<service> <lost|held> <unix seconds>`. Any other line
/// is not one: the launcher drops it at its next start.
fn parse_record(text: &str) -> Vec<NoGpu> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let [service, cause, since] = f[..] else { return None };
            since.parse::<u64>().ok()?;
            let cause = match cause {
                "lost" => Cause::Lost,
                "held" => Cause::Held,
                _ => return None,
            };
            Some(NoGpu { service: service.to_string(), cause })
        })
        .collect()
}

/// The launcher's record under `root`. No file: nothing is recorded.
pub(crate) fn read_record(root: &Path) -> Result<Vec<NoGpu>, String> {
    let path = root.join(RECORD_FILE);
    match std::fs::read_to_string(&path) {
        Ok(t) => Ok(parse_record(&t)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// One container a start left out because the GPU did not answer for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Hold {
    pub service: String,
    pub id: String,
}

/// The services a launcher's `NOO_STUCK_REPORT` file names, when the GPU is
/// the reason for every one of them. `None` for anything else: an empty or
/// torn report, a line that is not one of its two shapes, or a container
/// docker cannot stop among them.
fn gpu_only_holds(report: &str) -> Option<Vec<Hold>> {
    let lines: Vec<Vec<&str>> = report.lines().map(|l| l.split_whitespace().collect()).collect();
    if lines.is_empty() || !lines.len().is_multiple_of(2) {
        return None;
    }
    let mut holds: Vec<Hold> = Vec::new();
    for pair in lines.chunks(2) {
        let ([service], [id, "gpu"]) = (&pair[0][..], &pair[1][..]) else { return None };
        let hold = Hold { service: service.to_string(), id: id.to_string() };
        if !holds.contains(&hold) {
            holds.push(hold);
        }
    }
    Some(holds)
}

/// Did this launcher run leave a stack that is up? `Some` with the services
/// the GPU holds (none after a clean exit); `None` when it did not, or when
/// something other than the GPU keeps a service down.
pub(crate) fn launcher_settled(code: Option<i32>, report: &str) -> Option<Vec<Hold>> {
    match code {
        Some(0) => Some(Vec::new()),
        Some(super::upgrade::LAUNCHER_EXIT_STACK_PARTIAL) => gpu_only_holds(report),
        _ => None,
    }
}

/// Every service without the GPU after a start: the record, and what this
/// start held that the record does not name.
pub(crate) fn degraded_after(mut record: Vec<NoGpu>, held: &[Hold]) -> Vec<NoGpu> {
    for h in held {
        if !record.iter().any(|r| r.service == h.service) {
            record.push(NoGpu { service: h.service.clone(), cause: Cause::Held });
        }
    }
    record
}

/// Does `noo stack gpu-recover` do anything for these?
pub(crate) fn any_recoverable(v: &[NoGpu]) -> bool {
    v.iter().any(|s| RECOVERABLE.contains(&s.service.as_str()))
}

// ── `noo stack gpu-recover` ─────────────────────────────────────────────

/// What the operation did with one service.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ServiceEnd {
    service: String,
    outcome: String,
    reason: String,
    /// How long the embedder was away, in seconds, at most.
    down_s: Option<u64>,
}

/// The operation's answer (`gpu_recover` in its result).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Recovery {
    outcome: String,
    card: String,
    reason: String,
    services: Vec<ServiceEnd>,
}

/// The answer in a result file, `None` while the operation runs. `Err`: it
/// ended without saying what it did, in noo-hostd's own words.
fn ended(result: &Value) -> Option<Result<Recovery, String>> {
    if result["status"] == "running" {
        return None;
    }
    let text = |v: &Value| v.as_str().unwrap_or_default().trim().to_string();
    let r = &result["gpu_recover"];
    let (Some(outcome), Some(services)) = (r["outcome"].as_str(), r["services"].as_array()) else {
        let said = text(&result["stderr"]);
        return Some(Err(if said.is_empty() { "noo-hostd did not say what it did".to_string() } else { said }));
    };
    Some(Ok(Recovery {
        outcome: outcome.to_string(),
        card: text(&r["card"]),
        reason: text(&r["reason"]),
        services: services
            .iter()
            .map(|s| ServiceEnd {
                service: text(&s["service"]),
                outcome: text(&s["outcome"]),
                reason: text(&s["reason"]),
                down_s: s["down_s"].as_u64(),
            })
            .collect(),
    }))
}

impl Recovery {
    /// Is nothing left without the GPU? Only then does the command exit 0.
    /// noo-hostd's own `ok` is not that: it is true for a card that still
    /// does not answer.
    fn complete(&self) -> bool {
        matches!(self.outcome.as_str(), "recovered" | "nothing_to_recover") && self.services.iter().all(|s| s.outcome == "recovered")
    }

    fn exit_code(&self) -> i32 {
        if self.complete() { 0 } else { 1 }
    }

    /// The closing line.
    fn summary(&self) -> String {
        let base = match self.outcome.as_str() {
            _ if self.complete() && self.services.is_empty() => "nothing to recover: no service is recorded without the GPU",
            _ if self.complete() => "every recorded service is back on the GPU",
            "recovered" | "skipped" => "not every recorded service is on the GPU",
            "still_lost" => "the GPU does not answer yet, so nothing was changed",
            "busy" if self.reason.is_empty() => "another compose run is going on",
            "busy" => "nothing was changed",
            "fell_back" => "the embedder did not start with the GPU and runs on CPU again",
            "failed" => "the GPU recovery failed",
            _ => "noo-hostd gave an answer this noo does not know",
        };
        if self.reason.is_empty() { base.to_string() } else { format!("{base}: {}", self.reason) }
    }

    /// Does a person's choice keep the embedder on CPU?
    fn by_choice(&self) -> bool {
        self.services.iter().any(|s| s.outcome == "skipped" && s.reason.contains("NOO_COMPOSE_GPU=0"))
    }

    fn warnings(&self) -> Vec<String> {
        if self.by_choice() { vec![BY_CHOICE.to_string()] } else { Vec::new() }
    }

    /// What to run next, and why.
    fn next_steps(&self) -> Vec<(&'static str, &'static str)> {
        let ask = "noo stack gpu-recover";
        let rebooted = ("noo stack start", REBOOTED);
        match self.outcome.as_str() {
            _ if self.complete() && self.services.is_empty() => Vec::new(),
            _ if self.complete() => vec![("noo cluster verify --controller", "checks the stack")],
            "recovered" | "skipped" if self.by_choice() => {
                vec![("noo stack start", "after NOO_COMPOSE_GPU is taken out of compose_env in noomesh.yaml; asking again changes nothing")]
            }
            "recovered" | "skipped" if self.services.iter().any(|s| s.outcome == "skipped") => {
                vec![("noo stack start", "starts the whole stack; asking again changes nothing for a service that was left alone")]
            }
            "busy" if self.reason.contains("GPU recovery is running") => vec![(ask, "follows the recovery that is going on")],
            "busy" => vec![(ask, "asks again, once the other run has ended")],
            "still_lost" if self.card == "none" => vec![(ask, "asks again, once nvidia-smi is on this host")],
            "still_lost" if self.card == "busy" => vec![(ask, "asks again"), rebooted],
            "still_lost" => vec![rebooted],
            "fell_back" => vec![(ask, "asks again"), rebooted],
            _ => vec![("noo stack status", "shows which of these services run"), (ask, "asks again")],
        }
    }
}

const BY_CHOICE: &str = "NOO_COMPOSE_GPU=0 turns the recovery of ollama-embed off; to use the GPU again, take it out of compose_env in \
                         noomesh.yaml (or out of the environment), then run noo stack start";

/// One service's line, in plain words.
fn service_line(s: &ServiceEnd) -> String {
    let svc = &s.service;
    let base = match s.outcome.as_str() {
        "recovered" => format!("{svc} is on the GPU"),
        "still_lost" => format!("{svc} is still without the GPU"),
        "skipped" => format!("{svc} was not touched"),
        "busy" => format!("{svc} was not touched"),
        "fell_back" => format!("{svc} did not start with the GPU and runs on CPU again"),
        "failed" => format!("{svc} failed and may not be running"),
        other => format!("{svc} ended as '{other}', which this noo does not know"),
    };
    let why = if s.reason.is_empty() { String::new() } else { format!(": {}", s.reason) };
    let away = s.down_s.map(|n| format!(" (away for at most {})", ui::fmt_span(n))).unwrap_or_default();
    format!("{base}{why}{away}")
}

/// Does the running noo-hostd list the operation in its heartbeat? `None`
/// when the heartbeat does not say: it is then simply asked.
fn helper_has_op(heartbeat: Option<&str>) -> Option<bool> {
    let v: Value = serde_json::from_str(heartbeat?).ok()?;
    Some(v["ops"].as_array()?.iter().any(|o| o == OP))
}

/// The text of the heartbeat in `spool`, if there is one, and the sentence that
/// says so when it is not read: the helper is then simply asked.
fn heartbeat_in(spool: &Path) -> (Option<String>, Option<String>) {
    match crate::spool_read::heartbeat(spool) {
        Ok(h) => (h.map(|h| h.text), None),
        Err(why) => (None, Some(why)),
    }
}

/// The end of a wait, with the reason when the last result there was not one
/// this CLI reads.
fn with_reason(text: String, not_read: Option<&str>) -> String {
    match not_read {
        Some(why) => format!("{text}; the result is not read: {why}"),
        None => text,
    }
}

/// A recovery that is going on, by its result in the spool: noo-hostd ends the
/// results of a run that is gone when it starts.
fn running_recovery(spool: &Path) -> Option<String> {
    let mut names: Vec<String> = std::fs::read_dir(spool)
        .ok()?
        .flatten()
        .filter_map(|f| {
            let name = f.file_name().into_string().ok()?.strip_suffix(".result.json")?.to_string();
            let v = crate::spool_read::result(spool, &name).ok()?;
            (v["op"] == OP && v["status"] == "running").then_some(name)
        })
        .collect();
    names.sort();
    names.pop()
}

/// How far a command in the spool is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// Its file is still there: noo-hostd has not taken it.
    Queued,
    /// Taken, with no result yet.
    Taken,
    Running,
}

/// Why the wait stopped without an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stopped {
    HostdGone,
    NeverBegan,
    TimedOut,
}

/// Stop waiting? `taken_for`: how long the command has been taken without a
/// result; `gone`: noo-hostd was not running at the last two looks. Pure.
fn give_up(stage: Stage, elapsed: u64, taken_for: u64, gone: bool) -> Option<Stopped> {
    if gone {
        Some(Stopped::HostdGone)
    } else if stage == Stage::Taken && taken_for >= BEGIN_SECS {
        Some(Stopped::NeverBegan)
    } else if elapsed >= WAIT_SECS {
        Some(Stopped::TimedOut)
    } else {
        None
    }
}

/// What the end of a wait without an answer means. `taken_back`: the command
/// was still in the spool and was removed. Pure.
fn stopped_text(why: Stopped, taken_back: bool, name: &str) -> String {
    let what = match why {
        Stopped::HostdGone => "noo-hostd stopped before it answered".to_string(),
        Stopped::NeverBegan => format!("noo-hostd took the command and did not begin within {}", ui::fmt_span(BEGIN_SECS)),
        Stopped::TimedOut => format!("no answer within {}", ui::fmt_span(WAIT_SECS)),
    };
    let result = format!(".noo-host-spool/{name}.result.json");
    if taken_back {
        return format!("{what}; it had not taken the command, which is removed again, so nothing was changed");
    }
    match why {
        Stopped::HostdGone => format!("{what}; it ends the recovery when it runs again, and the answer is then in {result}"),
        Stopped::NeverBegan => format!("{what} (it may have been restarted), so it is not known whether anything was changed; an answer would be in {result}"),
        Stopped::TimedOut => format!("{what}; the recovery goes on, and its answer will be in {result}"),
    }
}

/// Follow `<name>.result.json` to its end. A command that noo-hostd has not
/// taken when the wait stops is removed, and that is said.
fn wait_for_answer(name: &str) -> Result<Result<Recovery, String>, String> {
    let command = spool_dir().join(format!("{name}.cmd.json"));
    let mut poll = ui::Poll::start("putting the recorded services back on the GPU");
    poll.set_limit(WAIT_SECS);
    let began = Instant::now();
    let (mut looked, mut misses, mut taken_at) = (0, 0, None);
    let end = loop {
        let (read, not_read) = match crate::spool_read::result(&spool_dir(), name) {
            Ok(v) => (Some(v), None),
            Err(crate::spool_read::Unread::Absent) => (None, None),
            Err(crate::spool_read::Unread::Refused(why)) => (None, Some(why)),
        };
        if let Some(end) = read.as_ref().and_then(ended) {
            break Ok(end);
        }
        let elapsed = began.elapsed().as_secs();
        let stage = match read {
            Some(_) => Stage::Running,
            None if command.exists() => Stage::Queued,
            None => Stage::Taken,
        };
        let taken_for = if stage == Stage::Taken { elapsed - *taken_at.get_or_insert(elapsed) } else { 0 };
        // Two looks in a row: a restart of the daemon is not its end.
        if elapsed >= looked + HOSTD_LOOK_SECS {
            looked = elapsed;
            misses = if hostd_up() { 0 } else { misses + 1 };
        }
        if let Some(why) = give_up(stage, elapsed, taken_for, misses >= 2) {
            // The rename that takes a command and this removal cannot both win.
            break Err(with_reason(stopped_text(why, std::fs::remove_file(&command).is_ok(), name), not_read.as_deref()));
        }
        poll.set_reason(if stage == Stage::Running { "noo-hostd is at it" } else { "queued" });
        poll.tick(elapsed);
        std::thread::sleep(Duration::from_secs(1));
    };
    poll.clear();
    end
}

/// `noo stack gpu-recover`: ask noo-hostd to put the recorded embedder and
/// GPU exporter back on the GPU, and follow it to its end.
pub fn stack_gpu_recover(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    if !args.is_empty() {
        return Err(Unhandled);
    }
    if crate::role::detect().controller.is_none() {
        fail(g.json, ExitCode::Usage, "wrong_host_role",
            "`noo stack gpu-recover` runs on the controller, and this box has no controller install", Some("noo whoami"));
    }
    if !hostd_up() {
        fail(g.json, ExitCode::Generic, "hostd_not_running",
            "noo-hostd is not running, so nothing would carry the recovery out; it is installed or restarted by noo onboard --only services",
            Some("noo stack start   # does the same in the foreground, for the whole stack"));
    }
    let (heartbeat, not_read) = heartbeat_in(&spool_dir());
    if let Some(why) = not_read {
        ui::warned(&why);
    }
    if helper_has_op(heartbeat.as_deref()) == Some(false) {
        fail(g.json, ExitCode::Generic, "hostd_too_old",
            "the noo-hostd that runs here has no gpu-recover operation; noo upgrade --all brings it to this release",
            Some("noo stack start   # does the same in the foreground, for the whole stack"));
    }
    let name = match running_recovery(&spool_dir()) {
        Some(name) => {
            ui::say(&ui::note("a GPU recovery is going on already: this follows it"));
            name
        }
        None => write_spool_command(OP, &[], "cli:stack_gpu_recover").unwrap_or_else(|e| {
            fail(g.json, ExitCode::Generic, "spool_not_written", &format!("could not write the command for noo-hostd: {e}"), None)
        }),
    };
    ui::say(&ui::note("Ctrl-C stops the wait, not the recovery"));
    let answer = match wait_for_answer(&name) {
        Ok(Ok(r)) => r,
        Ok(Err(said)) => fail(g.json, ExitCode::Generic, "gpu_recover_refused",
            &format!("noo-hostd did not carry the recovery out: {said}"), Some("noo stack status")),
        Err(why) => fail(g.json, ExitCode::Generic, "no_answer", &why, Some("noo stack status")),
    };
    report(g, &answer);
    Ok(answer.exit_code())
}

fn report(g: &Globals, r: &Recovery) {
    if g.json {
        println!("{}", as_json(r));
        return;
    }
    if ui::quiet() {
        // One line on stderr, and only for an end that exits 1.
        if r.exit_code() != 0 {
            ui::say_err(&ui::status_line(ui::Glyph::Err, &r.summary()));
        }
        return;
    }
    for s in &r.services {
        match s.outcome.as_str() {
            "recovered" => ui::done(&service_line(s)),
            "failed" => ui::failed(&service_line(s), None),
            _ => ui::warned(&service_line(s)),
        }
    }
    for w in r.warnings() {
        ui::warned(&w);
    }
    match r.outcome.as_str() {
        _ if r.complete() => ui::close_done(&r.summary()),
        "failed" | "busy" => ui::close_failed(&r.summary(), None),
        _ => ui::close_warned(&r.summary()),
    }
    ui::guide(&r.next_steps());
}

fn as_json(r: &Recovery) -> Value {
    let services: Vec<Value> = r
        .services
        .iter()
        .map(|s| json!({"service": s.service, "outcome": s.outcome, "reason": s.reason, "down_s": s.down_s}))
        .collect();
    json!({
        "outcome": r.outcome,
        "complete": r.complete(),
        "card": r.card,
        "reason": r.reason,
        "services": services,
        "summary": r.summary(),
        "warnings": r.warnings(),
        "next": r.next_steps().iter().map(|(cmd, _)| next_cmd(cmd, &[])).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lost(s: &str) -> NoGpu {
        NoGpu { service: s.into(), cause: Cause::Lost }
    }

    fn held(s: &str) -> NoGpu {
        NoGpu { service: s.into(), cause: Cause::Held }
    }

    fn hold(s: &str, id: &str) -> Hold {
        Hold { service: s.into(), id: id.into() }
    }

    // ── the launcher's record and report ──

    #[test]
    fn the_record_is_read_line_by_line() {
        assert_eq!(parse_record("ollama-embed lost 1766400000\nnvidia-exporter held 1766400001\n"), [lost("ollama-embed"), held("nvidia-exporter")]);
    }

    #[test]
    fn a_line_that_is_not_the_records_shape_is_not_a_service() {
        for bad in ["", "ollama-embed lost", "ollama-embed gone 1766400000", "ollama-embed lost soon", "ollama-embed lost 1 2"] {
            assert!(parse_record(bad).is_empty(), "{bad:?}");
        }
    }

    #[test]
    fn no_record_is_nothing_recorded_and_one_that_cannot_be_read_is_an_error() {
        let dir = crate::private_tmp::Dir::new("noo-gpu-record-test").unwrap();
        assert_eq!(read_record(dir.path()), Ok(Vec::new()));
        std::fs::create_dir(dir.path().join(RECORD_FILE)).unwrap();
        assert!(read_record(dir.path()).is_err(), "a directory in its place is not an empty record");
    }

    #[test]
    fn the_launcher_writes_the_record_this_reads() {
        let sh = include_str!("../../../scripts/lib-compose.sh");
        assert!(sh.contains(&format!("GPU_DEGRADED_FILE=\"{RECORD_FILE}\"")));
    }

    #[test]
    fn a_clean_exit_settles_with_nothing_held() {
        assert_eq!(launcher_settled(Some(0), ""), Some(vec![]));
    }

    #[test]
    fn a_start_held_only_by_the_gpu_settles_and_names_each_container() {
        let report = "nvidia-exporter\naaa gpu\nollama-embed\nbbb gpu\n";
        assert_eq!(launcher_settled(Some(75), report), Some(vec![hold("nvidia-exporter", "aaa"), hold("ollama-embed", "bbb")]));
    }

    #[test]
    fn a_hold_said_twice_is_one() {
        assert_eq!(launcher_settled(Some(75), "ollama-embed\nbbb gpu\nollama-embed\nbbb gpu\n"), Some(vec![hold("ollama-embed", "bbb")]));
    }

    #[test]
    fn a_container_docker_cannot_stop_stops_the_roll() {
        assert_eq!(launcher_settled(Some(75), "redis\naaa\n"), None);
    }

    #[test]
    fn a_stuck_container_beside_a_gpu_hold_stops_the_roll() {
        assert_eq!(launcher_settled(Some(75), "ollama-embed\nbbb gpu\nredis\naaa\n"), None);
    }

    #[test]
    fn a_partial_exit_that_names_nobody_stops_the_roll() {
        for torn in ["", "ollama-embed\n", "ollama-embed\n gpu\n", "\nbbb gpu\n"] {
            assert_eq!(launcher_settled(Some(75), torn), None, "{torn:?}");
        }
    }

    #[test]
    fn a_report_with_text_this_does_not_expect_stops_the_roll() {
        for odd in [
            "ollama-embed\nbbb gpu\nsomething else\n",
            "ollama-embed\nbbb gpu\ntwo words\nccc gpu\n",
            "ollama-embed\nbbb was held gpu\n",
            "ollama-embed\nbbb gpu held\n",
            "ollama-embed\nbbb gpu\n\n\n",
        ] {
            assert_eq!(launcher_settled(Some(75), odd), None, "{odd:?}");
        }
    }

    #[test]
    fn any_other_exit_stops_the_roll_whatever_the_report_says() {
        for code in [Some(1), Some(77), None] {
            assert_eq!(launcher_settled(code, "ollama-embed\nbbb gpu\n"), None, "{code:?}");
        }
    }

    #[test]
    fn a_held_service_the_record_lacks_is_added_once() {
        let holds = [hold("ollama-embed", "bbb"), hold("nvidia-exporter", "aaa")];
        assert_eq!(degraded_after(vec![lost("nvidia-exporter")], &holds), [lost("nvidia-exporter"), held("ollama-embed")]);
    }

    #[test]
    fn the_words_say_what_became_of_each_service_and_why() {
        assert_eq!(
            words(&[lost("ollama-embed"), lost("nvidia-exporter")]),
            "ollama-embed runs on CPU and nvidia-exporter is left out because the NVIDIA driver lost the GPU (nvidia-smi cannot read it)"
        );
        assert_eq!(words(&[held("ollama-embed")]), "ollama-embed is not running because the GPU did not answer when it started");
    }

    // ── the operation's answer ──

    fn answer(outcome: &str, services: &[(&str, &str, &str)]) -> Recovery {
        let services: Vec<Value> = services.iter().map(|(s, o, r)| json!({"service": s, "outcome": o, "reason": r})).collect();
        let v = json!({"status": "done", "ok": true, "gpu_recover": {"outcome": outcome, "card": "ok", "services": services}});
        ended(&v).expect("it ended").expect("it says what it did")
    }

    #[test]
    fn a_running_operation_has_no_answer_yet() {
        assert_eq!(ended(&json!({"status": "running", "ok": true})), None);
    }

    #[test]
    fn a_result_without_the_answer_is_an_error_in_the_helpers_words() {
        let v = json!({"status": "done", "ok": false, "stderr": "unsupported op"});
        assert_eq!(ended(&v), Some(Err("unsupported op".to_string())));
        assert!(matches!(ended(&json!({"status": "done"})), Some(Err(_))), "never a pass");
    }

    #[test]
    fn everything_back_on_the_gpu_exits_0() {
        let r = answer("recovered", &[("nvidia-exporter", "recovered", ""), ("ollama-embed", "recovered", "")]);
        assert_eq!(r.exit_code(), 0);
    }

    #[test]
    fn nothing_to_recover_exits_0_and_says_so() {
        let r = answer("nothing_to_recover", &[]);
        assert_eq!(r.exit_code(), 0);
        assert!(r.summary().starts_with("nothing to recover"), "{}", r.summary());
    }

    /// noo-hostd answers `ok: true` for the first two.
    #[test]
    fn anything_left_without_the_gpu_exits_1() {
        for o in ["still_lost", "skipped", "busy", "fell_back", "failed", "something_new"] {
            assert_eq!(answer(o, &[("ollama-embed", o, "why")]).exit_code(), 1, "{o}");
        }
    }

    #[test]
    fn a_skipped_service_beside_a_recovered_one_exits_1() {
        let r = answer("recovered", &[("nvidia-exporter", "recovered", ""), ("ollama-embed", "skipped", "it is not running")]);
        assert_eq!(r.exit_code(), 1);
        assert_eq!(r.summary(), "not every recorded service is on the GPU");
    }

    #[test]
    fn a_failure_before_any_service_exits_1() {
        assert_eq!(answer("failed", &[]).exit_code(), 1);
        assert_eq!(answer("busy", &[]).exit_code(), 1);
    }

    #[test]
    fn each_outcome_has_its_own_plain_words() {
        let line = |o: &str| service_line(&ServiceEnd { service: "ollama-embed".into(), outcome: o.into(), reason: "why".into(), down_s: None });
        assert_eq!(line("recovered"), "ollama-embed is on the GPU: why");
        assert_eq!(line("still_lost"), "ollama-embed is still without the GPU: why");
        assert_eq!(line("skipped"), "ollama-embed was not touched: why");
        assert_eq!(line("busy"), "ollama-embed was not touched: why");
        assert_eq!(line("fell_back"), "ollama-embed did not start with the GPU and runs on CPU again: why");
        assert_eq!(line("failed"), "ollama-embed failed and may not be running: why");
        assert!(line("something_new").contains("does not know"));
    }

    #[test]
    fn the_time_the_embedder_was_away_is_said_when_known() {
        let s = ServiceEnd { service: "ollama-embed".into(), outcome: "recovered".into(), reason: String::new(), down_s: Some(42) };
        assert_eq!(service_line(&s), "ollama-embed is on the GPU (away for at most 42 s)");
    }

    #[test]
    fn a_choice_of_cpu_warns_that_recovery_is_off() {
        let r = answer("skipped", &[("ollama-embed", "skipped", "NOO_COMPOSE_GPU=0 keeps it on CPU, so it is not recovered")]);
        assert_eq!(r.warnings().len(), 1);
        assert!(r.warnings()[0].contains("compose_env"));
        assert!(r.next_steps().iter().all(|(cmd, why)| *cmd == "noo stack start" && why.contains("NOO_COMPOSE_GPU")), "not \"ask again\"");
        let stopped = answer("skipped", &[("ollama-embed", "skipped", "it is not running")]);
        assert!(stopped.warnings().is_empty());
        assert_eq!(stopped.next_steps().iter().map(|(cmd, _)| *cmd).collect::<Vec<_>>(), ["noo stack start"]);
    }

    #[test]
    fn a_busy_answer_says_it_once_and_offers_to_follow_a_running_recovery() {
        let busy = |reason: &str| Recovery { outcome: "busy".into(), card: String::new(), reason: reason.into(), services: Vec::new() };
        let r = busy("another GPU recovery is running");
        assert_eq!(r.summary(), "nothing was changed: another GPU recovery is running");
        assert_eq!(r.next_steps(), [("noo stack gpu-recover", "follows the recovery that is going on")]);
        assert!(busy("the compose lock is held").next_steps()[0].1.contains("once the other run has ended"));
        let go = include_str!("../../../node-agent-go/internal/hostd/gpu_recover.go");
        assert!(go.contains("errors.New(\"another GPU recovery is running\")"), "next_steps() reads this reason");
    }

    #[test]
    fn a_running_recovery_is_found_and_nothing_else_is() {
        let dir = crate::private_tmp::Dir::new("noo-gpu-spool-test").unwrap();
        assert_eq!(running_recovery(&dir.path().join("none")), None);
        let put = |name: &str, body: &str| crate::spool_read::put(&dir.path().join(name), body);
        put("1-a.result.json", r#"{"op": "gpu-recover", "status": "done"}"#);
        put("2-b.result.json", r#"{"op": "stack-rebuild", "status": "running"}"#);
        put("3-c.result.json", "not json");
        put("4-d.cmd.json", r#"{"op": "gpu-recover", "status": "running"}"#);
        assert_eq!(running_recovery(dir.path()), None);
        put("5-e.result.json", r#"{"op": "gpu-recover", "status": "running"}"#);
        assert_eq!(running_recovery(dir.path()).as_deref(), Some("5-e"));
        // A link is no result of noo-hostd's.
        std::os::unix::fs::symlink(dir.path().join("5-e.result.json"), dir.path().join("6-f.result.json")).unwrap();
        assert_eq!(running_recovery(dir.path()).as_deref(), Some("5-e"));
        // Nor is a result that names another command.
        put("7-g.result.json", r#"{"request": "5-e", "op": "gpu-recover", "status": "running"}"#);
        assert_eq!(running_recovery(dir.path()).as_deref(), Some("5-e"));
        put("8-h.result.json", r#"{"request": "8-h", "op": "gpu-recover", "status": "running"}"#);
        assert_eq!(running_recovery(dir.path()).as_deref(), Some("8-h"));
    }

    #[test]
    fn a_heartbeat_that_is_not_read_is_said_and_the_helper_is_asked() {
        let dir = crate::private_tmp::Dir::new("noo-gpu-heartbeat-test").unwrap();
        assert_eq!(heartbeat_in(dir.path()), (None, None));
        let (beat, target) = (dir.path().join(crate::spool_read::HEARTBEAT_FILE), dir.path().join("target"));
        crate::spool_read::put(&beat, r#"{"ops": ["backup"]}"#);
        assert_eq!(heartbeat_in(dir.path()), (Some(r#"{"ops": ["backup"]}"#.to_string()), None));
        std::fs::rename(&beat, &target).unwrap();
        std::os::unix::fs::symlink(&target, &beat).unwrap();
        let (text, said) = heartbeat_in(dir.path());
        assert_eq!(helper_has_op(text.as_deref()), None, "it is asked");
        assert!(said.is_some_and(|why| why.starts_with("noo-hostd's heartbeat is not read: ") && why.ends_with("is a link, which is not followed")));
    }

    #[test]
    fn a_wait_that_stops_beside_a_refused_result_says_why_it_is_not_read() {
        assert_eq!(with_reason("no answer".into(), None), "no answer");
        assert_eq!(with_reason("no answer".into(), Some("x is a link")), "no answer; the result is not read: x is a link");
    }

    // ── the wait ──

    #[test]
    fn a_taken_command_without_a_result_is_not_waited_for_to_the_end() {
        assert_eq!(give_up(Stage::Taken, 500, BEGIN_SECS - 1, false), None);
        assert_eq!(give_up(Stage::Taken, 500, BEGIN_SECS, false), Some(Stopped::NeverBegan));
    }

    #[test]
    fn a_queued_or_running_recovery_is_waited_for_until_the_limit() {
        for stage in [Stage::Queued, Stage::Running] {
            assert_eq!(give_up(stage, WAIT_SECS - 1, 0, false), None, "{stage:?}");
            assert_eq!(give_up(stage, WAIT_SECS, 0, false), Some(Stopped::TimedOut), "{stage:?}");
        }
    }

    #[test]
    fn a_daemon_that_is_gone_ends_the_wait() {
        assert_eq!(give_up(Stage::Running, 60, 0, true), Some(Stopped::HostdGone));
    }

    #[test]
    fn a_wait_that_stops_says_whether_anything_goes_on_and_where_the_answer_will_be() {
        for why in [Stopped::HostdGone, Stopped::NeverBegan, Stopped::TimedOut] {
            let back = stopped_text(why, true, "1-a");
            assert!(back.contains("nothing was changed") && !back.contains("result.json"), "{back}");
            let taken = stopped_text(why, false, "1-a");
            assert!(taken.contains(".noo-host-spool/1-a.result.json") && !taken.contains("nothing was changed"), "{taken}");
        }
    }

    #[test]
    fn the_helper_and_this_command_agree_on_the_services_and_the_choice_of_cpu() {
        let go = include_str!("../../../node-agent-go/internal/hostd/gpu_recover.go");
        assert!(go.contains("var gpuRecoverServices = []string{gpuExporter, gpuEmbedder}"), "RECOVERABLE lists the same");
        for (name, service) in [("gpuExporter", RECOVERABLE[0]), ("gpuEmbedder", RECOVERABLE[1])] {
            assert!(go.contains(&format!("{name} = \"{service}\"")), "{name}");
        }
        assert!(go.contains("gpuByChoice     = \"NOO_COMPOSE_GPU=0 "), "by_choice() reads this reason");
    }

    #[test]
    fn the_json_answer_carries_the_outcome_and_the_next_commands() {
        let v = as_json(&answer("still_lost", &[("ollama-embed", "still_lost", "the NVIDIA driver cannot read its card")]));
        assert_eq!(v["complete"], false);
        assert_eq!(v["services"][0]["outcome"], "still_lost");
        assert_eq!(v["next"][0]["command"], "noo stack start");
    }

    #[test]
    fn a_helper_without_the_operation_is_told_from_one_that_does_not_say() {
        assert_eq!(helper_has_op(Some(r#"{"ops": ["backup", "gpu-recover"]}"#)), Some(true));
        assert_eq!(helper_has_op(Some(r#"{"ops": ["backup"]}"#)), Some(false));
        for silent in [None, Some("{}"), Some("not json")] {
            assert_eq!(helper_has_op(silent), None, "{silent:?}");
        }
    }
}
