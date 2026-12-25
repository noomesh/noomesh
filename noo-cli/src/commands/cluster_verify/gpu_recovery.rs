// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! The "GPU recovery" controller row: whether the services the launcher
//! recorded without the GPU are back on it, from `gpu_recovery` in the
//! gateway's `GET /api/mesh/operations`.
//!
//! The answer can be missing: a gateway without the field, one that has not
//! looked yet (null), one whose host helper does not report (`unknown`), one
//! that has not looked lately, or no answer at all. That is "cannot tell",
//! never OK. It matters only where the launcher recorded something, so the row
//! then asks the record in the install root: a service in it makes a warning,
//! and an empty record leaves the row out (a box without a GPU has nothing to
//! recover).

use serde_json::Value;

use super::{fail, ok, warn, Check, Verdict};
use crate::commands::gpu_recover::{self, NoGpu};

pub(crate) const NAME: &str = "GPU recovery";

/// A move of the embedder that lasts this long has no known end: the
/// gateway's own bound.
const MOVE_SECS: i64 = 600;
/// The gateway looks at least every 300 s, and one look takes at most 120 s:
/// an older answer is of a gateway that has stopped looking.
const FRESH_SECS: i64 = 420;

const ASK_NOW: &str = "noo stack gpu-recover";
/// [`ASK_NOW`] where nothing says that the embedder is idle.
const ASK_WITH_CARE: &str = "`noo stack gpu-recover` when no chat is being answered: it does not wait for chats or embeds";
const START: &str = "noo stack start";
const REBOOT: &str = "reboot this host, then `noo stack start` (if this box has no NVIDIA card, remove the NVIDIA driver instead)";

/// What the gateway waits for, in plain words.
fn waits_for(why: &str) -> &str {
    match why {
        "left_alone" => "the last recovery left the service alone",
        "spool_unreadable" => "the gateway cannot read the host helper's results",
        "no_card_report" => "the node agent has not reported the card",
        "card_lost" => "the NVIDIA driver cannot read its card",
        "card_not_measured" => "the card did not answer when it was measured",
        "card_lent_or_yielded" => "the card is lent or in use by its owner",
        "counting_readings" => "the card answers again and is watched a little longer",
        "waiting_to_retry" => "the last try did not work and the next one is due later",
        "chat_open" => "a chat is being answered",
        "embeds_in_use" => "embeddings are in use and nothing else embeds",
        "no_other_embed_target" => "the embedder was just used and nothing else embeds",
        "not_queued" => "the command could not be written for the host helper; the host spool row says why",
        "" => "no reason given",
        other => other,
    }
}

/// `ollama-embed, nvidia-exporter`, or what to call them when none is named.
fn services(r: &Value) -> String {
    let names: Vec<&str> = r["services"].as_array().into_iter().flatten().filter_map(|s| s["service"].as_str()).collect();
    if names.is_empty() { "a service".to_string() } else { names.join(", ") }
}

/// What to run while the gateway waits. `None`: it goes on by itself, and a
/// command sent now would cut the work it waits for, or take a lent card.
fn remedy_for(why: &str) -> Option<&'static str> {
    match why {
        "card_lost" => Some(REBOOT),
        // The helper looked and left it alone: it would again.
        "left_alone" => Some(START),
        "counting_readings" | "waiting_to_retry" | "chat_open" | "embeds_in_use" | "no_other_embed_target" | "card_lent_or_yielded" => None,
        _ => Some(ASK_WITH_CARE),
    }
}

/// What to run for the services in the launcher's record.
fn remedy_of(record: &[NoGpu]) -> String {
    let run = if gpu_recover::any_recoverable(record) { ASK_WITH_CARE } else { START };
    run.to_string()
}

/// Has the move of the embedder no known end? The gateway's own rule: it has
/// lasted too long, or nothing is running and the last result says that the
/// embedder itself failed. When this look did not read the results
/// (`failed_tries` is null), the last one may be of an earlier move.
fn move_unresolved(r: &Value) -> bool {
    let Some(since) = r["move_unresolved_since"].as_i64() else { return false };
    let left_down = || {
        r["last"]["result"]["services"].as_array().into_iter().flatten().any(|s| s["service"] == gpu_recover::EMBEDDER && s["outcome"] == "failed")
    };
    r["checked_at"].as_i64().is_some_and(|now| now - since >= MOVE_SECS) || (r["state"] != "running" && !r["failed_tries"].is_null() && left_down())
}

/// The row for what the gateway reports; `None` when it does not say.
fn judge_reported(r: &Value) -> Option<Check> {
    if move_unresolved(r) {
        return Some(fail(
            NAME,
            "a move of ollama-embed to the GPU has no known end, so it may not be running",
            format!("`noo stack status` shows whether it runs; `{ASK_NOW}` ends the move"),
        ));
    }
    let who = services(r);
    Some(match r["state"].as_str()? {
        "none" => ok(NAME, "no service is recorded without the GPU"),
        "running" => warn(NAME, format!("{who}: being put back on the GPU now"), None),
        "waiting" => {
            let why = r["why"].as_str().unwrap_or_default();
            // The helper names a move for some seconds after its result.
            if why == "unfinished_move" {
                return Some(warn(NAME, "a move of ollama-embed to the GPU is being finished", None));
            }
            let cause = r["why_detail"].as_str().map(|d| format!(": {d}")).unwrap_or_default();
            warn(NAME, format!("{who}: without the GPU, waiting ({}{cause})", waits_for(why)), remedy_for(why).map(str::to_string))
        }
        "off" => warn(
            NAME,
            format!("{who}: recovery is off, NOO_COMPOSE_GPU=0 keeps the embedder on CPU"),
            Some("to use the GPU again, take NOO_COMPOSE_GPU out of compose_env in noomesh.yaml, then `noo stack start`".to_string()),
        ),
        "not_recoverable" => warn(NAME, format!("{who}: without the GPU, and only a start of the stack puts it back"), Some(START.to_string())),
        "gave_up" => fail(
            NAME,
            format!("{who}: still without the GPU after every try the gateway makes"),
            format!("`{ASK_NOW}` tries once more and says why it fails; or {REBOOT}"),
        ),
        _ => return None,
    })
}

/// The row: what the gateway reports, else what the launcher recorded here.
/// An OK needs both: a record that names a service, or cannot be read, is said
/// beside a gateway that knows of none.
fn judge(reported: Option<&Value>, record: Result<Vec<NoGpu>, String>, now: i64) -> Option<Check> {
    let fresh = reported.filter(|r| r["checked_at"].as_i64().is_some_and(|at| (now - at).abs() <= FRESH_SECS));
    if let Some(row) = fresh.and_then(judge_reported) {
        let none = "the gateway knows of no service without the GPU";
        return Some(match record {
            Ok(v) if row.verdict == Verdict::Ok && !v.is_empty() => {
                warn(NAME, format!("{none}, but the launcher recorded: {}", gpu_recover::words(&v)), Some(remedy_of(&v)))
            }
            Err(e) if row.verdict == Verdict::Ok => warn(NAME, format!("{none}, but the launcher's record could not be read ({e})"), None),
            _ => row,
        });
    }
    let cannot = if reported.is_some_and(|r| r["state"].is_string()) && fresh.is_none() {
        "cannot tell: the gateway has not looked lately"
    } else {
        "cannot tell: the gateway does not say how the recovery stands"
    };
    match record {
        Ok(v) if v.is_empty() => None,
        Ok(v) => Some(warn(NAME, format!("{cannot}; the launcher recorded: {}", gpu_recover::words(&v)), Some(remedy_of(&v)))),
        Err(e) => Some(warn(NAME, format!("{cannot}, and the launcher's record could not be read ({e})"), None)),
    }
}

/// `noo cluster verify --controller`'s row; none when nothing is recorded
/// and the gateway does not say.
pub(crate) fn gpu_recovery_row(g: &crate::Globals) -> Option<Check> {
    let body = super::get_json_opt(g, "/api/mesh/operations", true, 10);
    judge(
        body.as_ref().and_then(|b| b.get("gpu_recovery")),
        gpu_recover::read_record(&crate::envfile::repo_root()),
        crate::host_exec::now_unix(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::gpu_recover::Cause;
    use serde_json::json;

    fn recorded() -> Result<Vec<NoGpu>, String> {
        Ok(vec![NoGpu { service: "ollama-embed".into(), cause: Cause::Lost }])
    }

    const NOW: i64 = 10_000;

    /// The row for a state with one recorded service.
    fn state(state: &str, why: Value) -> Check {
        let r = json!({"state": state, "why": why, "services": [{"service": "ollama-embed", "reason": "lost"}],
                       "move_unresolved_since": null, "checked_at": NOW});
        judge(Some(&r), recorded(), NOW).expect("a row")
    }

    /// `none`, checked at `at`, against this record.
    fn none_at(at: i64, record: Result<Vec<NoGpu>, String>) -> Option<Check> {
        judge(Some(&json!({"state": "none", "move_unresolved_since": null, "checked_at": at})), record, NOW)
    }

    #[test]
    fn none_with_an_empty_record_is_ok() {
        assert_eq!(none_at(NOW, Ok(Vec::new())).expect("a row").verdict, Verdict::Ok);
    }

    #[test]
    fn none_beside_a_record_that_names_a_service_warns_with_both() {
        let c = none_at(NOW, recorded()).expect("a row");
        assert_eq!(c.verdict, Verdict::Warn);
        assert!(c.detail.contains("the gateway knows of no service") && c.detail.contains("ollama-embed runs on CPU"), "{}", c.detail);
    }

    #[test]
    fn none_beside_a_record_that_cannot_be_read_is_not_ok() {
        assert_eq!(none_at(NOW, Err("permission denied".into())).expect("a row").verdict, Verdict::Warn);
    }

    #[test]
    fn an_old_answer_is_cannot_tell() {
        assert_eq!(none_at(NOW - FRESH_SECS, Ok(Vec::new())).expect("a row").verdict, Verdict::Ok, "as old as one may be");
        assert_eq!(none_at(NOW - FRESH_SECS - 1, Ok(Vec::new())), None, "no OK from it");
        let c = none_at(NOW - FRESH_SECS - 1, recorded()).expect("a row");
        assert!(c.verdict == Verdict::Warn && c.detail.starts_with("cannot tell: the gateway has not looked lately"), "{}", c.detail);
    }

    #[test]
    fn waiting_warns_with_the_reason() {
        let c = state("waiting", json!("chat_open"));
        assert_eq!(c.verdict, Verdict::Warn);
        assert_eq!(c.detail, "ollama-embed: without the GPU, waiting (a chat is being answered)");
        assert_eq!(c.remedy, None, "a command now would cut that chat");
        assert_eq!(state("waiting", json!("left_alone")).remedy.as_deref(), Some("noo stack start"), "asking again changes nothing");
        for why in ["not_queued", "card_not_measured", "no_card_report"] {
            let r = state("waiting", json!(why)).remedy.unwrap_or_default();
            assert!(r.starts_with("`noo stack gpu-recover`") && r.contains("does not wait for chats or embeds"), "{why}: {r}");
        }
    }

    #[test]
    fn a_request_that_could_not_be_written_names_the_cause() {
        let r = json!({"state": "waiting", "why": "not_queued", "why_detail": "Permission denied (os error 13)", "checked_at": NOW});
        let c = judge(Some(&r), recorded(), NOW).expect("a row");
        assert!(c.detail.contains("the host spool row says why: Permission denied (os error 13)"), "{}", c.detail);
    }

    #[test]
    fn a_recorded_service_the_command_does_not_move_asks_for_a_start() {
        let of = |service: &str| {
            let record = Ok(vec![NoGpu { service: service.into(), cause: Cause::Held }]);
            judge(None, record, NOW).and_then(|c| c.remedy).expect("a remedy")
        };
        assert_eq!(of("vllm"), "noo stack start");
        assert!(of("ollama-embed").contains("does not wait for chats or embeds"));
    }

    /// Each reason and the two limits, as the gateway has them.
    #[test]
    fn the_gateways_reasons_and_limits_are_the_ones_read_here() {
        let gw = include_str!("../../../../gateway-rust/src/gpu_recover.rs");
        let from = gw.find("pub fn as_str(self)").expect("the reasons");
        let list = &gw[from..from + gw[from..].find("\n    }\n").expect("their end")];
        let whys: Vec<&str> = list.lines().filter_map(|l| l.split_once("=> \"")?.1.strip_suffix("\",")).collect();
        assert!(whys.len() > 10, "{whys:?}");
        for why in whys.into_iter().filter(|w| !matches!(*w, "running" | "unfinished_move")) {
            assert_ne!(waits_for(why), why, "{why} has no plain words");
        }
        assert!(gw.contains(&format!("const UNRESOLVED_AFTER_SECS: i64 = {MOVE_SECS};")));
        assert!(gw.contains("const LOOK_LIMIT: Duration = Duration::from_secs(120);"), "FRESH_SECS counts on it");
    }

    #[test]
    fn waiting_for_a_lost_card_asks_for_the_reboot() {
        assert!(state("waiting", json!("card_lost")).remedy.is_some_and(|r| r.starts_with("reboot this host")));
    }

    #[test]
    fn a_reason_this_noo_does_not_know_is_shown_as_it_is() {
        assert!(state("waiting", json!("some_new_reason")).detail.contains("some_new_reason"));
    }

    #[test]
    fn running_warns() {
        assert_eq!(state("running", Value::Null).verdict, Verdict::Warn);
    }

    #[test]
    fn off_warns_and_names_the_setting() {
        let c = state("off", Value::Null);
        assert_eq!(c.verdict, Verdict::Warn);
        assert!(c.detail.contains("NOO_COMPOSE_GPU=0"), "{}", c.detail);
    }

    #[test]
    fn not_recoverable_warns() {
        assert_eq!(state("not_recoverable", Value::Null).verdict, Verdict::Warn);
    }

    #[test]
    fn gave_up_fails() {
        assert_eq!(state("gave_up", Value::Null).verdict, Verdict::Fail);
    }

    /// A move that began at `since`, after a last result with this outcome for
    /// the embedder.
    fn moving(state: &str, since: i64, last: &str) -> Check {
        let r = json!({"state": state, "why": "unfinished_move", "move_unresolved_since": since, "checked_at": NOW, "failed_tries": 0,
                       "last": {"at": since, "result": {"outcome": last, "services": [{"service": "ollama-embed", "outcome": last}]}}});
        judge(Some(&r), Ok(Vec::new()), NOW).expect("a row")
    }

    #[test]
    fn a_move_named_right_after_a_recovery_is_being_finished() {
        let c = moving("waiting", NOW - 15, "recovered");
        assert_eq!(c.verdict, Verdict::Warn);
        assert!(c.detail.contains("is being finished"), "{}", c.detail);
    }

    #[test]
    fn a_move_that_lasts_too_long_fails_in_every_state() {
        for s in ["none", "waiting", "running", "off", "not_recoverable", "gave_up"] {
            assert_eq!(moving(s, NOW - MOVE_SECS, "recovered").verdict, Verdict::Fail, "{s}");
        }
        assert_eq!(moving("running", NOW - MOVE_SECS + 1, "recovered").verdict, Verdict::Warn);
        assert_eq!(moving("none", 0, "recovered").verdict, Verdict::Fail, "0: when it began is not known");
    }

    #[test]
    fn a_move_that_left_the_embedder_down_fails_at_once_unless_it_is_tried_again() {
        assert_eq!(moving("waiting", NOW - 15, "failed").verdict, Verdict::Fail);
        assert_eq!(moving("running", NOW - 15, "failed").verdict, Verdict::Warn);
        let unread = json!({"state": "waiting", "why": "unfinished_move", "move_unresolved_since": NOW - 15, "checked_at": NOW, "failed_tries": null,
                            "last": {"at": 5, "result": {"outcome": "failed", "services": [{"service": "ollama-embed", "outcome": "failed"}]}}});
        assert_eq!(judge(Some(&unread), Ok(Vec::new()), NOW).expect("a row").verdict, Verdict::Warn, "of an earlier move, perhaps");
    }

    /// Everything that is not an answer: no body, null, `unknown`, a state
    /// this noo does not know, a shape without a state.
    fn not_an_answer() -> [Option<Value>; 5] {
        [
            None,
            Some(Value::Null),
            Some(json!({"state": "unknown", "why": "helper_not_reporting", "checked_at": NOW})),
            Some(json!({"state": "something_new", "checked_at": NOW})),
            Some(json!({})),
        ]
    }

    #[test]
    fn no_answer_with_a_recorded_service_warns_that_it_cannot_tell() {
        for r in not_an_answer() {
            let c = judge(r.as_ref(), recorded(), NOW).expect("a row");
            assert_eq!(c.verdict, Verdict::Warn, "{r:?}");
            assert!(c.detail.starts_with("cannot tell") && c.detail.contains("ollama-embed runs on CPU"), "{r:?}: {}", c.detail);
        }
    }

    /// A fresh install without a GPU, and an older gateway: no new warning,
    /// and no OK for something nobody looked at.
    #[test]
    fn no_answer_and_nothing_recorded_is_no_row() {
        for r in not_an_answer() {
            assert_eq!(judge(r.as_ref(), Ok(Vec::new()), NOW), None, "{r:?}");
        }
    }

    #[test]
    fn a_record_that_cannot_be_read_is_cannot_tell_too() {
        let c = judge(None, Err("permission denied".into()), NOW).expect("a row");
        assert_eq!(c.verdict, Verdict::Warn);
        assert!(c.detail.starts_with("cannot tell") && c.detail.contains("permission denied"), "{}", c.detail);
    }

    #[test]
    fn the_controller_half_shows_the_row() {
        let own = crate::test_src::own_code(include_str!("../cluster_verify.rs"));
        let run = crate::test_src::fn_body(&own, "pub fn cluster_verify(");
        assert!(run.contains("checks.extend(gpu_recovery::gpu_recovery_row(g));"));
    }
}
