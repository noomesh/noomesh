// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Tests for batch chat inference: the body renderer, the gate's arithmetic,
//! the retry rules, the content rule (a source guard) and, against a REAL
//! migrated schema (CI sets `NOO_BROKER_TEST_DSN`; without it the DB tests
//! print SKIPPED and pass), the runner with a scripted stand-in for the
//! single-chat path: every outcome, the cancel, the deadline, the idempotent
//! replay, the limits, the visibility rule and the restart reconcile.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use super::*;
use crate::auth::Role;
use crate::ops::tests::{account, scratch, DB_LOCK};

// ───────────────────────────── the renderer ─────────────────────────────

fn msg(text: &str) -> Value {
    json!({"role": "user", "content": text})
}

fn rendered(body: Value) -> SubmitSpec {
    render(&body, MAX_ITEMS, Profile::Full).expect("renders")
}

fn refused(body: Value) -> Refusal {
    render(&body, MAX_ITEMS, Profile::Full).expect_err("refused")
}

#[test]
fn items_inherit_the_defaults_and_system_is_prepended() {
    let spec = rendered(json!({
        "defaults": {"model": "m1", "max_tokens": 64, "temperature": 0.2, "system": "be brief", "messages": [msg("shared")]},
        "items": [
            {"id": "a"},
            {"id": "b", "prompt": "just this", "max_tokens": 5, "system": "item system"},
            {"id": "c", "messages": [msg("own")], "model": "m2", "node": "node_a", "node_strict": true}
        ]
    }));
    assert_eq!(spec.items.len(), 3);
    let body = |i: usize| assemble(&spec.defaults, spec.items[i].own.as_object().expect("an object"));
    let a = &body(0);
    assert_eq!(a["model"], "m1");
    assert_eq!(a["max_tokens"], 64);
    assert_eq!(a["messages"][0], json!({"role": "system", "content": "be brief"}));
    assert_eq!(a["messages"][1], msg("shared"));
    assert!(a.get("stream").is_none(), "an item is never a stream");
    let b = &body(1);
    assert_eq!(b["messages"][0]["content"], "item system", "the item's system wins");
    assert_eq!(b["messages"][1], msg("just this"), "a prompt is one user message");
    assert_eq!(b["max_tokens"], 5);
    assert_eq!(b["model"], "m1");
    let c = &body(2);
    assert_eq!(c["model"], "m2");
    assert_eq!(c["node"], "node_a");
    assert_eq!(c["node_strict"], true);
    assert_eq!(spec.items[2].key.node.as_deref(), Some("node_a"));
    assert!(spec.items[2].key.strict);
    assert_eq!((spec.concurrency, spec.deadline_secs, spec.wait_secs), (8, 1800, 20));
}

#[test]
fn shared_defaults_are_held_once_and_not_copied_into_items() {
    let big = "SHARED-CONTENT ".repeat(2000);
    let spec = rendered(json!({
        "defaults": {"model": "m1", "system": big, "messages": [msg("shared")]},
        "items": [{"id": "a"}, {"id": "b"}, {"id": "c"}, {"id": "d", "prompt": "own"}]
    }));
    for it in &spec.items {
        assert!(!it.own.to_string().contains("SHARED-CONTENT"), "an item stores only its own fields: {}", it.own);
    }
    assert!(spec.defaults.get("system").is_some_and(|v| v.as_str().is_some_and(|s| s.contains("SHARED-CONTENT"))));
    // Resident bytes count the defaults once, not once per item.
    let once = Value::Object(spec.defaults.clone()).to_string().len();
    assert!(spec.resident_bytes < once * 2, "{} vs {once}", spec.resident_bytes);
    // The body an item runs with has the shared content at that moment.
    let body = assemble(&spec.defaults, spec.items[0].own.as_object().expect("object"));
    assert!(body.to_string().contains("SHARED-CONTENT"));
}

#[test]
fn a_batch_renders_to_at_most_eight_mib_and_names_at_most_eight_models() {
    // 40 items of 250 KiB each (the shared system counted for every item) is over 8 MiB.
    let sys = "x".repeat(250 * 1024);
    let items: Vec<Value> = (0..40).map(|i| json!({"id": format!("i{i}"), "prompt": "p"})).collect();
    let r = refused(json!({"defaults": {"system": sys}, "items": items}));
    assert_eq!((r.status, r.code), (413, "batch_too_large"));
    let ok: Vec<Value> = (0..8).map(|i| json!({"id": format!("i{i}"), "prompt": "p", "model": format!("m{i}")})).collect();
    assert!(render(&json!({"items": ok}), MAX_ITEMS, Profile::Full).is_ok());
    let nine: Vec<Value> = (0..9).map(|i| json!({"id": format!("i{i}"), "prompt": "p", "model": format!("m{i}")})).collect();
    let r = refused(json!({"items": nine}));
    assert_eq!((r.status, r.code), (400, "too_many_models"));
}

#[test]
fn a_nul_character_is_refused_naming_the_item_and_field_never_the_content() {
    let r = refused(json!({"items": [{"id": "a", "prompt": "fine"}, {"id": "b", "prompt": "bad\u{0}SECRET"}]}));
    assert_eq!((r.status, r.code), (400, "nul_character"));
    assert!(r.message.contains("item 'b'") && r.message.contains("'prompt'"), "{}", r.message);
    assert!(!r.message.contains("SECRET"), "no content is echoed: {}", r.message);
    let r = refused(json!({"defaults": {"system": "x\u{0}y"}, "items": [{"id": "a", "prompt": "p"}]}));
    assert_eq!(r.code, "nul_character");
    assert!(r.message.contains("defaults.system"), "{}", r.message);
    // Deep inside a message, and in an id.
    let r = refused(json!({"items": [{"id": "a", "messages": [{"role": "user", "content": "a\u{0}b"}]}]}));
    assert!(r.code == "nul_character" && r.message.contains("'messages'"), "{}", r.message);
    let r = refused(json!({"items": [{"id": "a\u{0}", "prompt": "p"}]}));
    assert!(r.code == "nul_character" && r.message.contains("items[0]"), "{}", r.message);
}

#[test]
fn a_user_tier_body_takes_only_the_single_routes_fields() {
    let basic = |body: Value| render(&body, MAX_ITEMS, Profile::Basic);
    let ok = basic(json!({
        "defaults": {"model": "m1", "max_tokens": 5, "temperature": 0.1, "system": "s"},
        "items": [
            {"id": "a", "prompt": "p"},
            {"id": "b", "messages": [{"role": "user", "content": "q"}, {"role": "assistant", "content": "r"}], "system": "t", "model": "m2"}
        ]
    }));
    assert!(ok.is_ok(), "{:?}", ok.err());
    for (name, item) in [
        ("tools", json!({"id": "a", "prompt": "p", "tools": []})),
        ("response_format", json!({"id": "a", "prompt": "p", "response_format": {"type": "json_object"}})),
        ("reasoning", json!({"id": "a", "prompt": "p", "reasoning": {"effort": "high"}})),
        ("node", json!({"id": "a", "prompt": "p", "node": "node_a"})),
        ("node_strict", json!({"id": "a", "prompt": "p", "node_strict": true})),
        ("user", json!({"id": "a", "prompt": "p", "user": "agent-1"})),
    ] {
        let r = basic(json!({"items": [item]})).expect_err(name);
        assert_eq!((r.status, r.code), (403, "not_allowed_for_tier"), "{name}");
        assert!(r.message.contains(name), "{name}: {}", r.message);
    }
    let r = basic(json!({"defaults": {"tools": []}, "items": [{"id": "a", "prompt": "p"}]})).expect_err("defaults tools");
    assert_eq!(r.code, "not_allowed_for_tier");
    let r = basic(json!({"defaults": {"user": "agent-1"}, "items": [{"id": "a", "prompt": "p"}]})).expect_err("defaults user");
    assert_eq!((r.status, r.code), (403, "not_allowed_for_tier"), "a signed-in account's batch derives no affinity key");
    // Parts that are not plain text, and roles other than user and assistant.
    let parts = json!([{"role": "user", "content": [{"type": "text", "text": "hi"}]}]);
    assert_eq!(basic(json!({"items": [{"id": "a", "messages": parts}]})).expect_err("parts").code, "not_allowed_for_tier");
    let sys = json!([{"role": "system", "content": "s"}]);
    assert_eq!(basic(json!({"items": [{"id": "a", "messages": sys}]})).expect_err("role").code, "not_allowed_for_tier");
    let tool = json!([{"role": "user", "content": "x", "tool_calls": []}]);
    assert_eq!(basic(json!({"items": [{"id": "a", "messages": tool}]})).expect_err("keys").code, "not_allowed_for_tier");
    // An Operator or above keeps the full body.
    let full = render(
        &json!({"items": [{"id": "a", "prompt": "p", "tools": [], "node": "node_a", "reasoning": {"effort": "low"}, "response_format": {"type": "text"}}]}),
        MAX_ITEMS_OPERATOR,
        Profile::Full,
    );
    assert!(full.is_ok(), "{:?}", full.err());
}

#[test]
fn unknown_fields_are_refused_by_name() {
    let r = refused(json!({"items": [{"id": "a", "prompt": "x"}], "stream": true}));
    assert_eq!((r.status, r.code), (400, "unknown_field"));
    assert!(r.message.contains("'stream'"), "{}", r.message);
    let r = refused(json!({"defaults": {"top_p": 1}, "items": [{"id": "a", "prompt": "x"}]}));
    assert_eq!(r.code, "unknown_field");
    assert!(r.message.contains("defaults.top_p"), "{}", r.message);
    let r = refused(json!({"items": [{"id": "a", "prompt": "x", "stream": true}]}));
    assert_eq!(r.code, "unknown_field");
    assert!(r.message.contains("items[0].stream"), "{}", r.message);
}

#[test]
fn item_ids_are_required_and_unique() {
    let r = refused(json!({"items": [{"prompt": "x"}]}));
    assert_eq!((r.status, r.code), (400, "missing_item_id"));
    let r = refused(json!({"items": [{"id": "a", "prompt": "x"}, {"id": "a", "prompt": "y"}]}));
    assert_eq!((r.status, r.code), (400, "duplicate_item_id"));
    assert!(r.message.contains("'a'"));
    let r = refused(json!({"items": [{"id": 7, "prompt": "x"}]}));
    assert_eq!(r.code, "bad_item_id");
}

#[test]
fn every_limit_has_its_own_code() {
    assert_eq!(refused(json!({"items": []})).code, "no_items");
    assert_eq!(refused(json!({})).code, "missing_items");
    assert_eq!(refused(json!([1])).code, "body_not_object");
    assert_eq!(refused(json!({"items": [{"id": "a"}]})).code, "missing_messages");
    assert_eq!(refused(json!({"items": [{"id": "a", "prompt": "x", "messages": [msg("y")]}]})).code, "ambiguous_input");
    let many: Vec<Value> = (0..=MAX_ITEMS).map(|i| json!({"id": format!("i{i}"), "prompt": "x"})).collect();
    let r = refused(json!({"items": many}));
    assert_eq!(r.code, "too_many_items");
    assert!(r.message.contains("64"));
    // An Operator or above gets 256.
    let many: Vec<Value> = (0..256).map(|i| json!({"id": format!("i{i}"), "prompt": "x"})).collect();
    assert!(render(&json!({"items": many}), MAX_ITEMS_OPERATOR, Profile::Full).is_ok());
    let too_many: Vec<Value> = (0..257).map(|i| json!({"id": format!("i{i}"), "prompt": "x"})).collect();
    assert_eq!(render(&json!({"items": too_many}), MAX_ITEMS_OPERATOR, Profile::Full).expect_err("refused").code, "too_many_items");
    let big = "x".repeat(MAX_ITEM_REQUEST_BYTES + 1);
    let r = refused(json!({"items": [{"id": "a", "prompt": big}]}));
    assert_eq!((r.status, r.code), (413, "item_too_large"));
    let one = json!([{"id": "a", "prompt": "x"}]);
    assert_eq!(refused(json!({"items": one, "concurrency": 0})).code, "bad_concurrency");
    assert_eq!(refused(json!({"items": one, "concurrency": 17})).code, "bad_concurrency");
    assert_eq!(refused(json!({"items": one, "deadline_s": 7201})).code, "bad_deadline");
    assert_eq!(refused(json!({"items": one, "wait": 26})).code, "bad_wait");
    assert!(render(&json!({"items": one, "concurrency": 16, "deadline_s": 7200, "wait": 0}), MAX_ITEMS, Profile::Full).is_ok());
    assert_eq!(refused(json!({"items": [{"id": "a", "prompt": "x", "max_tokens": 0}]})).code, "bad_value");
    assert_eq!(refused(json!({"items": [{"id": "a", "prompt": "x", "temperature": 3}]})).code, "bad_value");
}

#[test]
fn a_refusal_body_is_machine_readable() {
    let r = Refusal::new(429, "too_many_batches", "four at once");
    let b = r.body();
    assert_eq!(b["error"]["code"], "too_many_batches");
    assert_eq!(b["error"]["type"], "rate_limited");
    assert_eq!(not_found().status, 404);
}

// ───────────────────────────── the gate ─────────────────────────────

fn lane(backend: &str, total: Option<u32>, agent: u32) -> Lane {
    node_lane(backend, backend, total, agent)
}

fn node_lane(node: &str, backend: &str, total: Option<u32>, agent: u32) -> Lane {
    Lane { node: node.to_string(), url: format!("https://{node}.example"), backend: backend.to_string(), slots_total: total, agent_in_flight: agent, down: false }
}

#[test]
fn lane_caps_by_slots_and_kind() {
    // Reported slots: all but one, and one when there is only one.
    assert_eq!(lane_cap("vllm", Some(8)), 7);
    assert_eq!(lane_cap("ollama", Some(8)), 7);
    assert_eq!(lane_cap("llamacpp", Some(2)), 1);
    assert_eq!(lane_cap("vllm", Some(1)), 1);
    assert_eq!(lane_cap("ollama", Some(1)), 1);
    // Unknown (absent or zero): eight for a vLLM, one for the rest.
    assert_eq!(lane_cap("vllm", None), VLLM_UNKNOWN_LANE_CAP);
    assert_eq!(lane_cap("vllm", Some(0)), 8);
    assert_eq!(lane_cap("ollama", None), OTHER_UNKNOWN_LANE_CAP);
    assert_eq!(lane_cap("llamacpp", Some(0)), 1);
}

#[test]
fn room_is_the_cap_less_the_busiest_count() {
    // A single-slot lane that is busy, an 8-slot lane at its cap of 7.
    assert_eq!(room(&lane("ollama", Some(1), 1), 0, 0), 0);
    assert_eq!(room(&lane("vllm", Some(8), 7), 0, 0), 0);
    // Free room counts; the gateway's live count and the gate's own count count when higher.
    assert_eq!(room(&lane("vllm", Some(8), 2), 0, 0), 5);
    assert_eq!(room(&lane("vllm", Some(8), 2), 6, 0), 1);
    assert_eq!(room(&lane("vllm", Some(8), 2), 0, 7), 0);
    assert_eq!(room(&lane("ollama", Some(1), 3), 0, 0), 0, "never below zero");
}

#[test]
fn the_gate_picks_one_lane_with_room_never_the_sum() {
    let none = |_: &Lane| (0usize, 0usize);
    assert_eq!(choose_lane(&[], &none), None);
    // Two lanes with one slot each, both busy: no single lane has room.
    let two = [node_lane("node_a", "ollama", Some(1), 1), node_lane("node_b", "ollama", Some(1), 1)];
    assert_eq!(choose_lane(&two, &none), None);
    // Room on the second only: that lane, though the sum of room is one.
    let two = [node_lane("node_a", "ollama", Some(1), 1), node_lane("node_b", "ollama", Some(1), 0)];
    assert_eq!(choose_lane(&two, &none), Some(1));
    // Most room wins; the chat path's order breaks a tie.
    let three = [node_lane("node_a", "vllm", Some(4), 1), node_lane("node_b", "vllm", Some(8), 1), node_lane("node_c", "vllm", Some(8), 1)];
    assert_eq!(choose_lane(&three, &none), Some(1), "node_b has 6 free, node_a 2, node_c ties node_b but is later");
    // The gate's own assignments count: node_b is full of this gate's items.
    let busy = |l: &Lane| (0usize, if l.node == "node_b" { 7 } else { 0 });
    assert_eq!(choose_lane(&three, &busy), Some(2));
    // A lane in the chat path's first place with equal room is chosen first.
    let even = [node_lane("node_a", "vllm", Some(4), 0), node_lane("node_b", "vllm", Some(4), 0)];
    assert_eq!(choose_lane(&even, &none), Some(0));
}

#[test]
fn the_fallback_tier_is_never_a_lane() {
    let cand = |node: &str, rank: &str| {
        let mut c = classes::Candidate::synthetic(node.into(), "vllm".into(), "m1".into(), format!("https://{node}.example"));
        c.rank = rank.into();
        c.slots = Some(classes::Slots { in_flight: 1, total: 4, queued: 0 });
        c
    };
    let cands = [cand("node_a", "rank=gpu"), cand("node_b", "rank=gpu"), cand("node_c", "fallback,rank=gpu"), cand("node_a", "rank=gpu")];
    let lanes = lanes_of(&cands);
    assert_eq!(lanes.iter().map(|l| l.node.as_str()).collect::<Vec<_>>(), ["node_a", "node_b"], "own candidates in order, once each, no fallback");
    assert_eq!((lanes[0].slots_total, lanes[0].agent_in_flight), (Some(4), 1));
    assert!(lanes_of(&[cand("node_c", "fallback,x")]).is_empty());
}

#[test]
fn owners_alternate_by_weighted_round_robin() {
    let owners = ["alice".to_string(), "bob".to_string()];
    let mut pass: HashMap<String, u64> = HashMap::new();
    let mut order = Vec::new();
    for _ in 0..6 {
        let i = pick_owner(&owners, &pass).expect("an owner");
        charge(&mut pass, &owners[i], 1);
        order.push(owners[i].clone());
    }
    assert_eq!(order, ["alice", "bob", "alice", "bob", "alice", "bob"]);
    // A weight of two is served twice as often.
    let mut pass: HashMap<String, u64> = HashMap::new();
    let mut count = (0, 0);
    for _ in 0..9 {
        let i = pick_owner(&owners, &pass).expect("an owner");
        charge(&mut pass, &owners[i], if i == 0 { 2 } else { 1 });
        if i == 0 {
            count.0 += 1;
        } else {
            count.1 += 1;
        }
    }
    assert_eq!(count, (6, 3));
    assert_eq!(pick_owner(&[], &HashMap::new()), None);
}

// ───────────────────────────── retries and results ─────────────────────────────

fn err(kind: &str, status: u16, retry_after: Option<u64>) -> ExecErr {
    ExecErr { kind: kind.into(), status, message: "general message".into(), retry_after, reference: "ref-1".into() }
}

#[test]
fn a_busy_answer_requeues_up_to_three_attempts() {
    let busy = err("backend_busy", 503, Some(5));
    assert_eq!(requeue_delay(&busy, 1), Some(Duration::from_secs(5)));
    assert_eq!(requeue_delay(&busy, 2), Some(Duration::from_secs(5)));
    assert_eq!(requeue_delay(&busy, 3), None);
    // Retry-After is honoured, up to 30 s, and at least a second.
    assert_eq!(requeue_delay(&err("backend_busy", 503, Some(120)), 1), Some(Duration::from_secs(30)));
    assert_eq!(requeue_delay(&err("backend_busy", 503, Some(0)), 1), Some(Duration::from_secs(1)));
    assert_eq!(requeue_delay(&err("backend_busy", 503, None), 1), Some(Duration::from_secs(5)));
    // A node restart and any 503 with Retry-After are the same answer.
    assert!(requeue_delay(&err(crate::node_restart::CODE, 503, None), 1).is_some());
    assert!(requeue_delay(&err("overloaded", 503, Some(2)), 1).is_some());
    // A refusal of the request itself is not retried.
    assert_eq!(requeue_delay(&err("invalid_request", 400, None), 1), None);
    assert_eq!(requeue_delay(&err("backend_error", 502, None), 1), None);
}

#[test]
fn exhausted_busy_answers_fail_with_a_clear_code() {
    let end = failed_end(&err("backend_busy", 503, Some(5)), 3, 40);
    assert_eq!(end.status, "failed");
    let e = end.error.expect("an error");
    assert_eq!(e["code"], "retries_exhausted");
    assert_eq!(e["retry_safe"], true);
    assert!(e["message"].as_str().unwrap_or_default().contains("3 attempts"));
    // Any other failure keeps the chat path's kind and general message.
    let e = failed_end(&err("invalid_request", 400, None), 1, 1).error.expect("an error");
    assert_eq!((e["code"].as_str(), e["retry_safe"].as_bool()), (Some("invalid_request"), Some(false)));
    assert_eq!(e["ref"], "ref-1");
    let e = failed_end(&err("backend_error", 502, None), 1, 1).error.expect("an error");
    assert_eq!(e["retry_safe"], true);
}

#[test]
fn an_items_audit_status_is_the_status_it_really_had() {
    assert_eq!(done_end(ExecOk { data: ok_data("x"), served: served() }, 1).http_status, 200);
    assert_eq!(failed_end(&err("invalid_request", 400, None), 1, 1).http_status, 400);
    assert_eq!(failed_end(&err("backend_error", 502, None), 1, 1).http_status, 502);
    assert_eq!(failed_end(&err("backend_busy", 503, Some(5)), 3, 1).http_status, 503);
    let huge = "x".repeat(MAX_RESULT_BYTES + 1);
    assert_eq!(done_end(ExecOk { data: ok_data(&huge), served: served() }, 1).http_status, 502);
}

/// A failed item keeps the reference the chat path made, and the chat path's
/// refusal is logged under that reference (surface, status, kind and the
/// length of the detail, never its text), as the single route logs it.
#[test]
fn a_failed_items_reference_resolves_in_the_operators_log() {
    let e = failed_end(&err("backend_error", 502, None), 1, 1).error.expect("an error");
    assert_eq!(e["ref"], "ref-1");
    let code = crate::test_src::own_code(include_str!("../inference_batch.rs"));
    let body = crate::test_src::fn_body(&code, "fn from_raw(");
    assert!(body.contains("reference = %e.reference") && body.contains("raw_chat_refused") && body.contains("detail_chars"));
    assert!(!body.contains("%e.detail") && !body.contains("e.detail,"), "the detail's text is never logged");
}

fn ok_data(text: &str) -> Value {
    json!({
        "choices": [{"message": {"role": "assistant", "content": text}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 3, "completion_tokens": 4}
    })
}

fn served() -> ServedInfo {
    ServedInfo { node: "node_a".into(), backend: "vllm".into(), model: "m1".into(), class: "chat-default".into(), fallback: false }
}

#[test]
fn a_done_item_keeps_text_tools_usage_and_who_served() {
    let end = done_end(ExecOk { data: ok_data("hello"), served: served() }, 12);
    assert_eq!(end.status, "done");
    assert_eq!(end.result.as_ref().map(|r| r["text"].clone()), Some(json!("hello")));
    assert_eq!(end.finish_reason.as_deref(), Some("stop"));
    assert_eq!((end.prompt_tokens, end.completion_tokens), (Some(3), Some(4)));
    assert_eq!(end.served.as_ref().map(|s| s.node.as_str()), Some("node_a"));
    let tools = json!({"choices": [{"message": {"content": null, "tool_calls": [{"id": "t1"}]}, "finish_reason": "tool_calls"}]});
    let end = done_end(ExecOk { data: tools, served: served() }, 1);
    assert_eq!(end.result.as_ref().map(|r| r["tool_calls"][0]["id"].clone()), Some(json!("t1")));
    assert_eq!(end.result.as_ref().map(|r| r["text"].clone()), Some(Value::Null));
}

#[test]
fn an_oversize_result_fails_the_item_not_the_batch() {
    let huge = "x".repeat(MAX_RESULT_BYTES + 1);
    let end = done_end(ExecOk { data: ok_data(&huge), served: served() }, 1);
    assert_eq!(end.status, "failed");
    assert!(end.result.is_none());
    assert_eq!(end.error.as_ref().map(|e| e["code"].clone()), Some(json!("result_too_large")));
}

#[test]
fn batch_is_a_non_interactive_source() {
    assert!(!crate::coordinator::expected_wait::interactive("batch"));
    // The control: the callers a batch must not crowd out are interactive.
    for s in ["external", "v1", "api"] {
        assert!(crate::coordinator::expected_wait::interactive(s), "{s}");
    }
}

#[test]
fn the_default_slot_count_and_the_off_switch() {
    let mut c = crate::config::InferenceConfig::default();
    assert_eq!(c.batch_slots(), DEFAULT_BATCH_SLOTS);
    assert_eq!(DEFAULT_BATCH_SLOTS, 8);
    c.batch_slots = Some(0);
    assert_eq!(c.batch_slots(), 0);
    c.batch_slots = Some(3);
    assert_eq!(c.batch_slots(), 3);
}

// ───────────────────────────── the content rule ─────────────────────────────

/// The text of every `tracing::<level>!( ... )` call in `code`, with string
/// literals blanked (the event names and static words are fine): what is left
/// is the field names and the values formatted.
fn log_calls(code: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(i) = code[at..].find("tracing::") {
        let start = at + i;
        let Some(open) = code[start..].find("!(").map(|p| start + p + 2) else { break };
        let mut depth = 1;
        let mut in_str = false;
        let mut kept = String::new();
        let mut chars = code[open..].char_indices();
        let mut end = code.len();
        while let Some((j, c)) = chars.next() {
            if in_str {
                if c == '\\' {
                    chars.next();
                } else if c == '"' {
                    in_str = false;
                }
                continue;
            }
            match c {
                '"' => in_str = true,
                '(' => {
                    depth += 1;
                    kept.push(c);
                }
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = open + j;
                        break;
                    }
                    kept.push(c);
                }
                _ => kept.push(c),
            }
        }
        out.push(kept);
        at = end.max(start + 1);
    }
    out
}

fn words(s: &str) -> Vec<&str> {
    s.split(|c: char| !(c.is_alphanumeric() || c == '_')).filter(|w| !w.is_empty()).collect()
}

/// A log line in the batch code never formats a request, a message, a prompt,
/// an answer's text or a result: only ids, counts, lengths and codes. A
/// logged value would put a person's content in the log.
#[test]
fn no_log_call_formats_content() {
    let banned = ["request", "messages", "prompt", "text", "result", "body", "content", "defaults"];
    let mut seen = 0;
    for (name, src) in [
        ("inference_batch.rs", include_str!("../inference_batch.rs")),
        ("routes/inference_batch.rs", include_str!("../routes/inference_batch.rs")),
        ("repo/inference_batches.rs", include_str!("../repo/inference_batches.rs")),
    ] {
        let code = crate::test_src::own_code(src);
        for call in log_calls(&code) {
            seen += 1;
            for w in words(&call) {
                assert!(!banned.contains(&w), "{name}: a log call formats `{w}`: tracing::..!({call})");
            }
        }
    }
    assert!(seen >= 10, "the guard found only {seen} log calls: it is stale");
}

/// The guard's own parser: it sees the fields and drops the literals.
#[test]
fn the_log_scanner_reads_fields_not_literals() {
    let calls = log_calls(r#"fn f() { tracing::warn!(batch = %id, "the prompt (text) is fine"); tracing::info!(request = %r, "x"); }"#);
    assert_eq!(calls.len(), 2);
    assert!(!words(&calls[0]).contains(&"prompt"));
    assert!(words(&calls[1]).contains(&"request"));
}

/// An item's request is cleared when it ends, in every terminal write.
#[test]
fn every_terminal_write_clears_the_request() {
    let code = crate::test_src::own_code(include_str!("../repo/inference_batches.rs"));
    let finish = crate::test_src::fn_body(&code, "pub async fn finish_item(");
    assert!(finish.contains("request = NULL"));
    let end_live = crate::test_src::fn_body(&code, "pub async fn end_live_items(");
    assert!(end_live.contains("request = NULL"));
    // And each is conditional on the item still being live.
    assert!(finish.contains("status IN ('queued','running')"));
    assert!(end_live.contains("status IN ('queued','running')"));
}

// ───────────────────────────── the runner, against a real schema ─────────────────────────────

type Script = Arc<dyn Fn(&str, usize) -> Result<Value, ExecErr> + Send + Sync>;

/// The last user message of a rendered item: how the scripts tell items apart.
fn last_text(body: &Value) -> String {
    body["messages"].as_array().and_then(|m| m.last()).and_then(|m| m["content"].as_str()).unwrap_or_default().to_string()
}

/// A stand-in for the single-chat path: `script(prompt, call_number)`.
fn scripted(script: Script, calls: Arc<std::sync::Mutex<HashMap<String, usize>>>) -> ExecFn {
    Arc::new(move |job: ExecJob| {
        let script = script.clone();
        let calls = calls.clone();
        Box::pin(async move {
            let prompt = last_text(&job.body);
            let n = {
                let mut m = calls.lock().unwrap_or_else(|p| p.into_inner());
                let n = m.entry(prompt.clone()).or_insert(0);
                *n += 1;
                *n
            };
            script(&prompt, n).map(|data| ExecOk { data, served: served() })
        }) as ExecFuture
    })
}

fn test_seams(exec: ExecFn) -> Seams {
    Seams {
        exec,
        pass: Arc::new(|| Box::pin(async { Arc::new(|_: &GateKey| None) as LaneLookup }) as PassFuture),
        in_flight: Arc::new(|_| 0),
        admit: Arc::new(|_| Box::pin(async { Admit::Go }) as AdmitFuture),
        allowed: Arc::new(|_| Box::pin(async { Some(true) }) as AllowedFuture),
        clock: Arc::new(Instant::now),
    }
}

fn new_engine(db: &PgPool, slots: usize, exec: ExecFn) -> Arc<Engine> {
    Engine::new(db.clone(), "test-instance".into(), slots, test_seams(exec))
}

/// A clock the test moves by hand.
struct TestClock {
    base: Instant,
    offset_ms: std::sync::atomic::AtomicU64,
}

impl TestClock {
    fn new() -> Arc<TestClock> {
        Arc::new(TestClock { base: Instant::now(), offset_ms: Default::default() })
    }

    fn now_ms(&self) -> u64 {
        self.offset_ms.load(Ordering::SeqCst)
    }

    fn advance(&self, d: Duration) {
        self.offset_ms.fetch_add(d.as_millis() as u64, Ordering::SeqCst);
    }

    fn as_fn(self: &Arc<Self>) -> ClockFn {
        let c = self.clone();
        Arc::new(move || c.base + Duration::from_millis(c.offset_ms.load(Ordering::SeqCst)))
    }
}

fn echo() -> Script {
    Arc::new(|p, _| Ok(ok_data(&format!("echo:{p}"))))
}

fn caller_for(owner: Option<Uuid>, consumer: Option<&str>, name: &str) -> Caller {
    Caller {
        owner_uuid: owner,
        consumer: consumer.map(str::to_string),
        key_id: None,
        owner_key: owner.map(|u| u.to_string()).unwrap_or_else(|| format!("consumer:{name}")),
        actor: UsageActor { username: owner.map(|_| name.to_string()), consumer: Some("batch".into()), keyed: false },
        audit_consumer: None,
        rpm_limit: None,
        cred: Cred::default(),
        profile: Profile::Full,
        max_items: MAX_ITEMS,
        weight: 1,
        sees_all: false,
    }
}

async fn uuid_of(db: &PgPool, name: &str) -> Uuid {
    crate::repo::users::uuid_by_username(db, name).await.expect("query").expect("account exists")
}

fn spec_of(prompts: &[&str], extra: Value) -> SubmitSpec {
    let items: Vec<Value> = prompts.iter().enumerate().map(|(i, p)| json!({"id": format!("i{i}"), "prompt": p})).collect();
    let mut body = json!({"items": items});
    for (k, v) in extra.as_object().cloned().unwrap_or_default() {
        body[k] = v;
    }
    render(&body, MAX_ITEMS_OPERATOR, Profile::Full).expect("renders")
}

/// Until the batch has ended, at most `secs`.
async fn ended(eng: &Arc<Engine>, id: Uuid, secs: u64) -> store::BatchRow {
    let who = Who { all: true, ..Who::default() };
    let until = Instant::now() + Duration::from_secs(secs);
    loop {
        let row = store::load_visible(eng.db(), &who, id).await.expect("read").expect("the batch exists");
        if is_ended(&row.status) {
            return row;
        }
        assert!(Instant::now() < until, "the batch did not end in {secs}s: {} ({}/{}/{})", row.status, row.done, row.failed, row.cancelled);
        wait_progress(eng.db(), id, 1, None).await.expect("wait");
    }
}

/// Like [`ended`], lifting the retry holds each round: the retries run back
/// to back, so the test does not wait out a Retry-After on the wall clock.
async fn ended_without_holds(eng: &Arc<Engine>, id: Uuid, secs: u64) -> store::BatchRow {
    let who = Who { all: true, ..Who::default() };
    let until = Instant::now() + Duration::from_secs(secs);
    loop {
        eng.release_holds();
        let row = store::load_visible(eng.db(), &who, id).await.expect("read").expect("the batch exists");
        if is_ended(&row.status) {
            return row;
        }
        assert!(Instant::now() < until, "the batch did not end in {secs}s: {}", row.status);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn items_of(db: &PgPool, id: Uuid) -> Vec<store::ItemRow> {
    store::load_items(db, id, 500, 0).await.expect("items")
}

#[tokio::test]
async fn every_item_runs_and_the_batch_completes() {
    let _g = DB_LOCK.lock().await;
    let Some(db) = scratch("ib_all_done").await else { return };
    let alice = account(&db, "alice", Role::User).await;
    let eng = new_engine(&db, 8, scripted(echo(), Default::default()));
    eng.start_loop();
    let who = caller_for(Some(uuid_of(&db, &alice.sub).await), None, "alice");
    let spec = spec_of(&["one", "two", "three"], json!({}));
    let sub = submit(&eng, &who, &spec, None).await.expect("submits");
    assert!(!sub.replay);
    let row = ended(&eng, sub.batch_id, 20).await;
    assert_eq!((row.status.as_str(), row.done, row.failed, row.cancelled), ("completed", 3, 0, 0));
    assert!(row.finished_at.is_some());
    let items = items_of(&db, sub.batch_id).await;
    assert_eq!(items.iter().map(|i| i.status.as_str()).collect::<Vec<_>>(), ["done", "done", "done"]);
    assert_eq!(items[0].result.as_ref().map(|r| r["text"].clone()), Some(json!("echo:one")));
    assert_eq!(items[1].node_id.as_deref(), Some("node_a"));
    assert_eq!(items[2].prompt_tokens, Some(3));
    // The rendered request is gone once the item ended.
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM noo_inference_batch_items WHERE batch_id = $1 AND request IS NOT NULL")
        .bind(sub.batch_id)
        .fetch_one(&db)
        .await
        .expect("count");
    assert_eq!(kept, 0);
    // The answer view: ids, states, text, usage and who served.
    let v = view(&db, &row, "/api/inference/batches", Page::new(None, None)).await.expect("view");
    assert_eq!(v["items"][0]["id"], "i0");
    assert_eq!(v["items"][0]["state"], "done");
    assert_eq!(v["items"][0]["text"], "echo:one");
    assert_eq!(v["items"][0]["usage"]["prompt_tokens"], 3);
    assert_eq!(v["items"][0]["served"]["node"], "node_a");
    assert_eq!(v["counts"]["done"], 3);
    assert_eq!(v["truncated"], false);
    assert_eq!(v["path"], format!("/api/inference/batches/{}", sub.batch_id));
}

#[tokio::test]
async fn one_failing_item_leaves_the_batch_partial() {
    let _g = DB_LOCK.lock().await;
    let Some(db) = scratch("ib_partial").await else { return };
    let alice = account(&db, "alice", Role::User).await;
    let script: Script = Arc::new(|p, _| if p == "boom" { Err(err("invalid_request", 400, None)) } else { Ok(ok_data(p)) });
    let eng = new_engine(&db, 8, scripted(script, Default::default()));
    eng.start_loop();
    let who = caller_for(Some(uuid_of(&db, &alice.sub).await), None, "alice");
    let sub = submit(&eng, &who, &spec_of(&["fine", "boom", "also fine"], json!({})), None).await.expect("submits");
    let row = ended(&eng, sub.batch_id, 20).await;
    assert_eq!((row.status.as_str(), row.done, row.failed), ("partial", 2, 1));
    let items = items_of(&db, sub.batch_id).await;
    assert_eq!(items[1].status, "failed");
    assert_eq!(items[1].error.as_ref().map(|e| e["code"].clone()), Some(json!("invalid_request")));
    assert_eq!(items[0].status, "done");
    assert_eq!(items[2].status, "done");
}

#[tokio::test]
async fn a_busy_answer_is_retried_and_then_succeeds() {
    let _g = DB_LOCK.lock().await;
    let Some(db) = scratch("ib_busy_then_ok").await else { return };
    let alice = account(&db, "alice", Role::User).await;
    let script: Script = Arc::new(|p, n| if n == 1 { Err(err("backend_busy", 503, Some(1))) } else { Ok(ok_data(p)) });
    let eng = new_engine(&db, 8, scripted(script, Default::default()));
    eng.start_loop();
    let who = caller_for(Some(uuid_of(&db, &alice.sub).await), None, "alice");
    let sub = submit(&eng, &who, &spec_of(&["x"], json!({})), None).await.expect("submits");
    let row = ended_without_holds(&eng, sub.batch_id, 60).await;
    assert_eq!((row.status.as_str(), row.done), ("completed", 1));
    let items = items_of(&db, sub.batch_id).await;
    assert_eq!(items[0].attempts, 2);
}

#[tokio::test]
async fn three_busy_answers_fail_with_retries_exhausted() {
    let _g = DB_LOCK.lock().await;
    let Some(db) = scratch("ib_busy_exhausted").await else { return };
    let alice = account(&db, "alice", Role::User).await;
    let script: Script = Arc::new(|_, _| Err(err("backend_busy", 503, Some(1))));
    let eng = new_engine(&db, 8, scripted(script, Default::default()));
    eng.start_loop();
    let who = caller_for(Some(uuid_of(&db, &alice.sub).await), None, "alice");
    let sub = submit(&eng, &who, &spec_of(&["x"], json!({})), None).await.expect("submits");
    let row = ended_without_holds(&eng, sub.batch_id, 60).await;
    assert_eq!((row.status.as_str(), row.failed), ("partial", 1));
    let items = items_of(&db, sub.batch_id).await;
    assert_eq!(items[0].attempts, 3);
    assert_eq!(items[0].error.as_ref().map(|e| e["code"].clone()), Some(json!("retries_exhausted")));
}

#[tokio::test]
async fn a_cancel_stops_running_items_and_a_late_write_loses() {
    let _g = DB_LOCK.lock().await;
    let Some(db) = scratch("ib_cancel").await else { return };
    let alice = account(&db, "alice", Role::User).await;
    let started = Arc::new(AtomicUsize::new(0));
    let s = started.clone();
    let exec: ExecFn = Arc::new(move |job: ExecJob| {
        let s = s.clone();
        Box::pin(async move {
            if last_text(&job.body) == "fast" {
                return Ok(ExecOk { data: ok_data("fast"), served: served() });
            }
            s.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_secs(600)).await;
            Err(err("backend_error", 502, None))
        }) as ExecFuture
    });
    let eng = new_engine(&db, 2, exec);
    eng.start_loop();
    let who = caller_for(Some(uuid_of(&db, &alice.sub).await), None, "alice");
    let sub = submit(&eng, &who, &spec_of(&["fast", "slow", "slow2", "queued"], json!({"concurrency": 2})), None).await.expect("submits");
    let until = Instant::now() + Duration::from_secs(20);
    while started.load(Ordering::SeqCst) < 1 {
        assert!(Instant::now() < until, "no item started");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let me = who.who();
    assert_eq!(cancel(&eng, &me, sub.batch_id).await.expect("cancels"), Some(Cancelled::Requested));
    let row = ended(&eng, sub.batch_id, 20).await;
    assert_eq!(row.status, "cancelled");
    assert!(row.cancel_requested);
    assert_eq!(row.done + row.failed + row.cancelled, 4);
    let items = items_of(&db, sub.batch_id).await;
    assert!(items.iter().any(|i| i.status == "cancelled"));
    assert!(items.iter().all(|i| i.status == "done" || i.status == "cancelled"), "{:?}", items.iter().map(|i| &i.status).collect::<Vec<_>>());
    // The conditional terminal write: a late runner cannot overwrite a cancel.
    let late = done_end(ExecOk { data: ok_data("late"), served: served() }, 1);
    let cancelled_seq = items.iter().position(|i| i.status == "cancelled").expect("a cancelled item") as i32;
    assert!(!store::finish_item(&db, sub.batch_id, cancelled_seq, &late).await.expect("write"));
    let after = items_of(&db, sub.batch_id).await;
    assert_eq!(after[cancelled_seq as usize].status, "cancelled");
    // A second cancel finds it ended.
    assert_eq!(cancel(&eng, &me, sub.batch_id).await.expect("cancels"), Some(Cancelled::AlreadyEnded));
    // And a batch that is not the caller's is "not found".
    let stranger = Who { owner: Some(Uuid::new_v4()), ..Who::default() };
    assert_eq!(cancel(&eng, &stranger, sub.batch_id).await.expect("cancels"), None);
}

#[tokio::test]
async fn items_not_started_by_the_deadline_fail_with_deadline() {
    let _g = DB_LOCK.lock().await;
    let Some(db) = scratch("ib_deadline").await else { return };
    let alice = account(&db, "alice", Role::User).await;
    let exec: ExecFn = Arc::new(|job: ExecJob| {
        Box::pin(async move {
            if last_text(&job.body) == "slow" {
                tokio::time::sleep(Duration::from_secs(600)).await;
            }
            Ok(ExecOk { data: ok_data("ok"), served: served() })
        }) as ExecFuture
    });
    // One slot: the slow item holds it, so the second never starts.
    let eng = new_engine(&db, 1, exec);
    eng.start_loop();
    let who = caller_for(Some(uuid_of(&db, &alice.sub).await), None, "alice");
    let sub = submit(&eng, &who, &spec_of(&["slow", "waiting"], json!({"deadline_s": 1})), None).await.expect("submits");
    let until = Instant::now() + Duration::from_secs(20);
    loop {
        let items = items_of(&db, sub.batch_id).await;
        if items[1].status == "failed" {
            assert_eq!(items[1].error.as_ref().map(|e| e["code"].clone()), Some(json!("deadline")));
            assert_eq!(items[1].error.as_ref().map(|e| e["retry_safe"].clone()), Some(json!(true)));
            break;
        }
        assert!(Instant::now() < until, "the deadline never failed the waiting item");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    cancel(&eng, &who.who(), sub.batch_id).await.expect("cancels");
    let row = ended(&eng, sub.batch_id, 20).await;
    assert_eq!(row.status, "cancelled");
}

#[tokio::test]
async fn the_same_idempotency_key_returns_the_same_batch() {
    let _g = DB_LOCK.lock().await;
    let Some(db) = scratch("ib_idem").await else { return };
    let alice = account(&db, "alice", Role::User).await;
    let bob = account(&db, "bob", Role::User).await;
    let eng = new_engine(&db, 8, scripted(echo(), Default::default()));
    let a = caller_for(Some(uuid_of(&db, &alice.sub).await), None, "alice");
    let b = caller_for(Some(uuid_of(&db, &bob.sub).await), None, "bob");
    let spec = spec_of(&["x"], json!({}));
    let first = submit(&eng, &a, &spec, Some("key-1")).await.expect("submits");
    let again = submit(&eng, &a, &spec, Some("key-1")).await.expect("submits");
    assert!(!first.replay);
    assert!(again.replay);
    assert_eq!(first.batch_id, again.batch_id);
    // Another owner's same key is its own batch; a different key is too.
    let other = submit(&eng, &b, &spec, Some("key-1")).await.expect("submits");
    assert!(!other.replay);
    assert_ne!(other.batch_id, first.batch_id);
    let third = submit(&eng, &a, &spec, Some("key-2")).await.expect("submits");
    assert_ne!(third.batch_id, first.batch_id);
    // Past 24 hours the key is free again.
    sqlx::query("UPDATE noo_inference_batches SET created_at = now() - interval '25 hours' WHERE batch_id = $1")
        .bind(first.batch_id)
        .execute(&db)
        .await
        .expect("age");
    let fresh = submit(&eng, &a, &spec, Some("key-1")).await.expect("submits");
    assert!(!fresh.replay);
    assert_ne!(fresh.batch_id, first.batch_id);
}

#[tokio::test]
async fn the_per_owner_limits_refuse_with_a_code() {
    let _g = DB_LOCK.lock().await;
    let Some(db) = scratch("ib_limits").await else { return };
    let alice = account(&db, "alice", Role::User).await;
    let bob = account(&db, "bob", Role::User).await;
    // No loop: batches stay live.
    let eng = new_engine(&db, 8, scripted(echo(), Default::default()));
    let a = caller_for(Some(uuid_of(&db, &alice.sub).await), None, "alice");
    let spec = spec_of(&["x"], json!({}));
    for _ in 0..MAX_LIVE_BATCHES_PER_OWNER {
        submit(&eng, &a, &spec, None).await.expect("submits");
    }
    let refused = match submit(&eng, &a, &spec, None).await {
        Err(SubmitError::Refused(r)) => r,
        other => panic!("expected a refusal, got {other:?}"),
    };
    assert_eq!((refused.status, refused.code), (429, "too_many_batches"));
    assert!(refused.retry_after.is_some());
    // Another owner is not affected.
    let b = caller_for(Some(uuid_of(&db, &bob.sub).await), None, "bob");
    submit(&eng, &b, &spec, None).await.expect("bob submits");
    // Items not yet ended count too: three batches of 64 are 192, and 65 more is over 256.
    let carol = account(&db, "carol", Role::User).await;
    let c = caller_for(Some(uuid_of(&db, &carol.sub).await), None, "carol");
    let prompts: Vec<String> = (0..64).map(|i| format!("p{i}")).collect();
    let refs: Vec<&str> = prompts.iter().map(String::as_str).collect();
    for _ in 0..3 {
        submit(&eng, &c, &spec_of(&refs, json!({})), None).await.expect("fits");
    }
    let more: Vec<String> = (0..65).map(|i| format!("q{i}")).collect();
    let refs: Vec<&str> = more.iter().map(String::as_str).collect();
    let refused = match submit(&eng, &c, &spec_of(&refs, json!({})), None).await {
        Err(SubmitError::Refused(r)) => r,
        other => panic!("expected a refusal, got {other:?}"),
    };
    assert_eq!((refused.status, refused.code), (429, "too_many_queued_items"));
}

#[tokio::test]
async fn visibility_is_the_owner_and_never_a_403() {
    let _g = DB_LOCK.lock().await;
    let Some(db) = scratch("ib_visibility").await else { return };
    let alice = account(&db, "alice", Role::User).await;
    let bob = account(&db, "bob", Role::User).await;
    let eng = new_engine(&db, 8, scripted(echo(), Default::default()));
    let spec = spec_of(&["x"], json!({}));
    let alice_id = uuid_of(&db, &alice.sub).await;
    let bob_id = uuid_of(&db, &bob.sub).await;
    // A key bound to alice (consumer name k-bound), an unbound key k1, another unbound key k2.
    let bound = caller_for(Some(alice_id), Some("k-bound"), "alice");
    let mut k1 = caller_for(None, Some("k1"), "k1");
    k1.key_id = Some(Uuid::new_v4());
    let mut k2 = caller_for(None, Some("k2"), "k2");
    k2.key_id = Some(Uuid::new_v4());
    let mine = submit(&eng, &bound, &spec, None).await.expect("submits").batch_id;
    let theirs = submit(&eng, &k1, &spec, None).await.expect("submits").batch_id;
    let see = |w: Who, id: Uuid| {
        let db = db.clone();
        async move { store::load_visible(&db, &w, id).await.expect("read").is_some() }
    };
    // The bound owner's batch: the owner's account sees it by uuid, from any lane or key.
    assert!(see(Who { owner: Some(alice_id), ..Who::default() }, mine).await, "the account (JWT lane)");
    assert!(see(bound.who(), mine).await, "the bound key");
    assert!(see(Who { owner: Some(alice_id), consumer: Some("another-key".into()), ..Who::default() }, mine).await, "a second key bound to the same account");
    assert!(!see(Who { owner: Some(bob_id), ..Who::default() }, mine).await, "another account");
    assert!(!see(k1.who(), mine).await, "an unbound key never sees an owned batch");
    // An unbound key's batch: its own consumer only.
    assert!(see(k1.who(), theirs).await);
    assert!(!see(k2.who(), theirs).await, "another unbound key");
    // A key re-created under the same name has another id and sees nothing of the old one's.
    let mut k1_again = caller_for(None, Some("k1"), "k1");
    k1_again.key_id = Some(Uuid::new_v4());
    assert!(!see(k1_again.who(), theirs).await, "the same name, another key");
    assert!(!see(Who { owner: Some(alice_id), ..Who::default() }, theirs).await, "an account is not the consumer");
    // An Operator or above on the JWT lane reads any batch.
    assert!(see(Who { all: true, owner: Some(bob_id), ..Who::default() }, mine).await);
    assert!(see(Who { all: true, owner: Some(bob_id), ..Who::default() }, theirs).await);
    // A batch that never existed answers as one that is not yours.
    assert!(!see(Who { owner: Some(alice_id), ..Who::default() }, Uuid::new_v4()).await);
    assert!(read(&db, &k2.who(), theirs, "/x", Some(Page::new(None, None))).await.expect("read").is_none());
}

#[tokio::test]
async fn a_batch_never_has_more_items_running_than_its_concurrency() {
    let _g = DB_LOCK.lock().await;
    let Some(db) = scratch("ib_concurrency").await else { return };
    let alice = account(&db, "alice", Role::User).await;
    let running = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let (r, p) = (running.clone(), peak.clone());
    let exec: ExecFn = Arc::new(move |_job: ExecJob| {
        let (r, p) = (r.clone(), p.clone());
        Box::pin(async move {
            let now = r.fetch_add(1, Ordering::SeqCst) + 1;
            p.fetch_max(now, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(300)).await;
            r.fetch_sub(1, Ordering::SeqCst);
            Ok(ExecOk { data: ok_data("ok"), served: served() })
        }) as ExecFuture
    });
    // Eight global slots, a batch bound of two.
    let eng = new_engine(&db, 8, exec);
    eng.start_loop();
    let who = caller_for(Some(uuid_of(&db, &alice.sub).await), None, "alice");
    let sub = submit(&eng, &who, &spec_of(&["a", "b", "c", "d", "e", "f"], json!({"concurrency": 2})), None).await.expect("submits");
    let row = ended(&eng, sub.batch_id, 30).await;
    assert_eq!(row.status, "completed");
    assert_eq!(peak.load(Ordering::SeqCst), 2);
}

fn lookup_of(lanes: Vec<Lane>) -> PassFn {
    Arc::new(move || {
        let l = lanes.clone();
        Box::pin(async move { Arc::new(move |_: &GateKey| Some(l.clone())) as LaneLookup }) as PassFuture
    })
}

#[tokio::test]
async fn nothing_is_released_while_no_single_lane_has_room() {
    let _g = DB_LOCK.lock().await;
    let Some(db) = scratch("ib_headroom").await else { return };
    let alice = account(&db, "alice", Role::User).await;
    let busy = Arc::new(AtomicBool::new(true));
    let b = busy.clone();
    // One single-slot lane; the gateway's own count says it is taken.
    let mut seams = test_seams(scripted(echo(), Default::default()));
    seams.pass = lookup_of(vec![lane("ollama", Some(1), 0)]);
    seams.in_flight = Arc::new(move |_| usize::from(b.load(Ordering::SeqCst)));
    let eng = Engine::new(db.clone(), "test-instance".into(), 8, seams);
    let who = caller_for(Some(uuid_of(&db, &alice.sub).await), None, "alice");
    let sub = submit(&eng, &who, &spec_of(&["x"], json!({})), None).await.expect("submits");
    // The gate is driven tick by tick: no clock decides whether it released.
    for _ in 0..3 {
        eng.tick().await;
    }
    let items = items_of(&db, sub.batch_id).await;
    assert_eq!(items[0].status, "queued", "released with no headroom");
    assert_eq!(items[0].attempts, 0);
    // Room appears: the next tick releases it.
    busy.store(false, Ordering::SeqCst);
    eng.tick().await;
    let row = ended(&eng, sub.batch_id, 20).await;
    assert_eq!(row.status, "completed");
}

/// Counts the items running on each node (the node the gate pinned the item
/// to) and the peak of each.
#[derive(Default)]
struct PerNode {
    running: std::sync::Mutex<HashMap<String, usize>>,
    peak: std::sync::Mutex<HashMap<String, usize>>,
}

impl PerNode {
    fn peaks(&self) -> HashMap<String, usize> {
        self.peak.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    fn live(&self, node: &str) -> usize {
        self.running.lock().unwrap_or_else(|p| p.into_inner()).get(node).copied().unwrap_or(0)
    }
}

fn per_node_exec(counts: Arc<PerNode>, hold: Duration, seen_bodies: Arc<std::sync::Mutex<Vec<Value>>>) -> ExecFn {
    Arc::new(move |job: ExecJob| {
        let c = counts.clone();
        let seen = seen_bodies.clone();
        Box::pin(async move {
            let node = job.body["node"].as_str().unwrap_or("none").to_string();
            seen.lock().unwrap_or_else(|p| p.into_inner()).push(job.body.clone());
            let now = {
                let mut r = c.running.lock().unwrap_or_else(|p| p.into_inner());
                let n = r.entry(node.clone()).or_insert(0);
                *n += 1;
                *n
            };
            {
                let mut p = c.peak.lock().unwrap_or_else(|p| p.into_inner());
                let e = p.entry(node.clone()).or_insert(0);
                *e = (*e).max(now);
            }
            tokio::time::sleep(hold).await;
            {
                let mut r = c.running.lock().unwrap_or_else(|p| p.into_inner());
                if let Some(n) = r.get_mut(&node) {
                    *n -= 1;
                }
            }
            Ok(ExecOk { data: ok_data("ok"), served: served() })
        }) as ExecFuture
    })
}

/// Run `n` items naming a model through a gate whose class has `lanes`.
async fn run_lane_batch(db: &PgPool, owner: &str, lanes: Vec<Lane>, n: usize, lookup: Option<PassFn>) -> (Arc<PerNode>, Arc<std::sync::Mutex<Vec<Value>>>) {
    let counts = Arc::new(PerNode::default());
    let bodies = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut seams = test_seams(per_node_exec(counts.clone(), Duration::from_millis(150), bodies.clone()));
    seams.pass = lookup.unwrap_or_else(|| lookup_of(lanes));
    let c = counts.clone();
    seams.in_flight = Arc::new(move |l: &Lane| c.live(&l.node));
    let eng = Engine::new(db.clone(), "test-instance".into(), 16, seams);
    eng.start_loop();
    let who = caller_for(Some(uuid_of(db, owner).await), None, owner);
    let prompts: Vec<String> = (0..n).map(|i| format!("p{i}")).collect();
    let refs: Vec<&str> = prompts.iter().map(String::as_str).collect();
    let spec = spec_of(&refs, json!({"defaults": {"model": "m1"}, "concurrency": 16}));
    let sub = submit(&eng, &who, &spec, None).await.expect("submits");
    let row = ended(&eng, sub.batch_id, 60).await;
    assert_eq!((row.status.as_str(), row.done), ("completed", n as i32));
    (counts, bodies)
}

#[tokio::test]
async fn a_declared_order_class_never_runs_more_than_its_cap_on_either_lane() {
    let _g = DB_LOCK.lock().await;
    let Some(db) = scratch("ib_lane_declared").await else { return };
    let alice = account(&db, "alice", Role::User).await;
    // [A, B], four slots each: a cap of three batch items on each.
    let lanes = vec![node_lane("node_a", "vllm", Some(4), 0), node_lane("node_b", "vllm", Some(4), 0)];
    let (counts, bodies) = run_lane_batch(&db, &alice.sub, lanes, 12, None).await;
    let peak = counts.peaks();
    assert!(peak.get("node_a").copied().unwrap_or(0) <= 3 && peak.get("node_b").copied().unwrap_or(0) <= 3, "{peak:?}");
    assert!(peak.contains_key("node_a") && peak.contains_key("node_b"), "both lanes carry work: {peak:?}");
    assert!(!peak.contains_key("none"), "every item ran pinned to a lane's node: {peak:?}");
    // The pin is a preference: failover stays possible.
    for b in bodies.lock().unwrap_or_else(|p| p.into_inner()).iter() {
        assert_eq!(b["node_strict"], false, "{b}");
    }
}

/// Like [`per_node_exec`], counting by the exact lane the gate steered the
/// item to (`job.lane`, its backend key), which is what a node with two
/// lanes needs.
fn per_lane_exec(counts: Arc<PerNode>, hold: Duration, steered: Arc<std::sync::Mutex<Vec<Option<(String, String)>>>>) -> ExecFn {
    Arc::new(move |job: ExecJob| {
        let c = counts.clone();
        let seen = steered.clone();
        Box::pin(async move {
            seen.lock().unwrap_or_else(|p| p.into_inner()).push(job.lane.clone());
            let key = job.lane.as_ref().map(|(_, b)| b.clone()).unwrap_or_else(|| "none".into());
            let now = {
                let mut r = c.running.lock().unwrap_or_else(|p| p.into_inner());
                let n = r.entry(key.clone()).or_insert(0);
                *n += 1;
                *n
            };
            {
                let mut p = c.peak.lock().unwrap_or_else(|p| p.into_inner());
                let e = p.entry(key.clone()).or_insert(0);
                *e = (*e).max(now);
            }
            tokio::time::sleep(hold).await;
            {
                let mut r = c.running.lock().unwrap_or_else(|p| p.into_inner());
                if let Some(n) = r.get_mut(&key) {
                    *n -= 1;
                }
            }
            Ok(ExecOk { data: ok_data("ok"), served: served() })
        }) as ExecFuture
    })
}

#[test]
fn a_node_with_two_lanes_steers_to_the_exact_lane_and_one_lane_to_the_node() {
    let (a, b) = (node_lane("node_a", "vllm", Some(4), 0), node_lane("node_a", "vllm:b", Some(4), 0));
    let other = node_lane("node_b", "vllm", Some(4), 0);
    assert!(node_has_other_lanes(&[a.clone(), b.clone()], &a) && node_has_other_lanes(&[a.clone(), b.clone()], &b));
    assert!(!node_has_other_lanes(&[a.clone(), other.clone()], &a), "one lane per node: the node pin is enough");
    assert!(!node_has_other_lanes(std::slice::from_ref(&a), &a));
    // The lanes of one node are distinct in the gate's own books.
    assert_ne!(a.id(), b.id());
    let cands = |backend: &str| {
        let mut c = classes::Candidate::synthetic("node_a".into(), backend.into(), "m".into(), "https://node_a.example".into());
        c.slots = Some(classes::Slots { in_flight: 0, total: 4, queued: 0 });
        c
    };
    let lanes = lanes_of(&[cands("vllm"), cands("vllm:b")]);
    assert_eq!(lanes.iter().map(|l| l.backend.as_str()).collect::<Vec<_>>(), ["vllm", "vllm:b"]);
    assert_eq!(lane_cap("vllm:b", None), VLLM_UNKNOWN_LANE_CAP);
    assert_eq!(lane_cap("vllm:b", Some(4)), 3);
}

#[test]
fn a_node_with_two_engines_is_steered_by_node_as_one_lane_per_engine_always_was() {
    let (v, o) = (node_lane("node_a", "vllm", Some(4), 0), node_lane("node_a", "ollama", Some(4), 0));
    assert!(!node_has_other_lanes(&[v.clone(), o.clone()], &v), "vllm and ollama are two engines, not two lanes");
    assert!(!node_has_other_lanes(&[v.clone(), o.clone()], &o));
    // Two vLLM lanes beside an ollama: each vLLM lane has its sibling, the ollama still has none.
    let b = node_lane("node_a", "vllm:b", Some(4), 0);
    let all = [v.clone(), b.clone(), o.clone()];
    assert!(node_has_other_lanes(&all, &v) && node_has_other_lanes(&all, &b) && !node_has_other_lanes(&all, &o));
}

#[test]
fn only_an_item_the_node_preference_reaches_is_steered_at_all() {
    let key = |hint: Option<&str>, strict: bool| GateKey { hint: hint.map(str::to_string), node: None, strict };
    assert!(steers(&key(Some("m"), false)));
    assert!(!steers(&key(None, false)), "no model hint: counted, never steered");
    assert!(!steers(&key(Some("m"), true)), "a strict pin is the caller's own");
}

#[test]
fn a_lane_the_chat_path_would_demote_or_skip_is_never_chosen() {
    let up = |backend: &str, room_slots: u32| node_lane("node_a", backend, Some(room_slots), 0);
    let down = |l: Lane| Lane { down: true, ..l };
    let idle = |_: &Lane| (0usize, 0usize);
    // The lane with the most room is stalled or held: the one with less is chosen.
    let lanes = vec![up("vllm", 3), down(up("vllm:b", 9))];
    assert_eq!(choose_lane(&lanes, &idle), Some(0));
    // The healthy lane is full: the item waits, it does not go to the down lane.
    let full = |l: &Lane| if l.backend == "vllm" { (2usize, 0usize) } else { (0, 0) };
    assert_eq!(choose_lane(&lanes, &full), None);
    // Every lane down: the chat path decides, so the lane with room is chosen as before.
    let all_down = vec![down(up("vllm", 3)), down(up("vllm:b", 9))];
    assert_eq!(choose_lane(&all_down, &idle), Some(1));
}

#[test]
fn lanes_of_marks_a_stalled_held_or_unhealthy_candidate_down() {
    let mk = |node: &str, backend: &str| classes::Candidate::synthetic(node.into(), backend.into(), "m".into(), format!("https://{node}.lanes-down.example"));
    let (a, b, c, d) = (mk("down_a", "vllm"), mk("down_a", "vllm:b"), mk("down_a", "vllm:c"), mk("down_d", "vllm"));
    classes::note_stall(&b.url, "vllm:b");
    classes::set_lanes_paused("down_a", &["vllm:c".to_string()]);
    let mut sick = d.clone();
    sick.healthy = false;
    let lanes = lanes_of(&[a, b, c, sick]);
    let down: Vec<bool> = lanes.iter().map(|l| l.down).collect();
    classes::set_lanes_paused("down_a", &[]);
    assert_eq!(down, [false, true, true, true]);
}

#[tokio::test]
async fn two_lanes_of_one_node_never_carry_more_than_their_cap_each() {
    let _g = DB_LOCK.lock().await;
    let Some(db) = scratch("ib_lane_one_node").await else { return };
    let alice = account(&db, "alice", Role::User).await;
    // One node, two vLLM lanes, four slots each: a cap of three batch items on each.
    let lanes = vec![node_lane("node_a", "vllm", Some(4), 0), node_lane("node_a", "vllm:b", Some(4), 0)];
    let counts = Arc::new(PerNode::default());
    let steered = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut seams = test_seams(per_lane_exec(counts.clone(), Duration::from_millis(150), steered.clone()));
    seams.pass = lookup_of(lanes);
    let c = counts.clone();
    seams.in_flight = Arc::new(move |l: &Lane| c.live(&l.backend));
    let eng = Engine::new(db.clone(), "test-instance".into(), 16, seams);
    eng.start_loop();
    let who = caller_for(Some(uuid_of(&db, &alice.sub).await), None, "alice");
    let prompts: Vec<String> = (0..12).map(|i| format!("p{i}")).collect();
    let refs: Vec<&str> = prompts.iter().map(String::as_str).collect();
    let spec = spec_of(&refs, json!({"defaults": {"model": "m1"}, "concurrency": 16}));
    let sub = submit(&eng, &who, &spec, None).await.expect("submits");
    let row = ended(&eng, sub.batch_id, 60).await;
    assert_eq!((row.status.as_str(), row.done), ("completed", 12));
    let peak = counts.peaks();
    assert!(peak.get("vllm").copied().unwrap_or(0) <= 3 && peak.get("vllm:b").copied().unwrap_or(0) <= 3, "{peak:?}");
    assert!(peak.contains_key("vllm") && peak.contains_key("vllm:b"), "both lanes carry work: {peak:?}");
    assert!(!peak.contains_key("none"), "every item was steered to a lane: {peak:?}");
    for lane in steered.lock().unwrap_or_else(|p| p.into_inner()).iter() {
        assert_eq!(lane.as_ref().map(|(n, _)| n.as_str()), Some("node_a"));
    }
}

#[tokio::test]
async fn a_dynamic_class_with_three_lanes_stays_within_each_lanes_cap() {
    let _g = DB_LOCK.lock().await;
    let Some(db) = scratch("ib_lane_dynamic").await else { return };
    let alice = account(&db, "alice", Role::User).await;
    // Caps: node_c one (two slots), node_a three, node_b seven.
    let lanes = vec![node_lane("node_c", "ollama", Some(2), 0), node_lane("node_a", "vllm", Some(4), 0), node_lane("node_b", "vllm", Some(8), 0)];
    let (counts, _) = run_lane_batch(&db, &alice.sub, lanes, 16, None).await;
    let peak = counts.peaks();
    assert!(peak.get("node_c").copied().unwrap_or(0) <= 1, "{peak:?}");
    assert!(peak.get("node_a").copied().unwrap_or(0) <= 3, "{peak:?}");
    assert!(peak.get("node_b").copied().unwrap_or(0) <= 7, "{peak:?}");
    assert!(peak.len() >= 2, "the work spread over lanes: {peak:?}");
}

#[tokio::test]
async fn an_item_with_a_strict_pin_considers_only_that_lane() {
    let _g = DB_LOCK.lock().await;
    let Some(db) = scratch("ib_lane_strict").await else { return };
    let alice = account(&db, "alice", Role::User).await;
    let (a, b) = (node_lane("node_a", "vllm", Some(4), 0), node_lane("node_b", "vllm", Some(4), 0));
    // The class selection for a strict pin is that node alone, as `select` answers.
    let only_b = b.clone();
    let both = vec![a, b];
    let lookup: PassFn = Arc::new(move || {
        let (both, only_b) = (both.clone(), only_b.clone());
        Box::pin(async move {
            Arc::new(move |k: &GateKey| if k.strict { Some(vec![only_b.clone()]) } else { Some(both.clone()) }) as LaneLookup
        }) as PassFuture
    });
    let counts = Arc::new(PerNode::default());
    let bodies = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut seams = test_seams(per_node_exec(counts.clone(), Duration::from_millis(100), bodies.clone()));
    seams.pass = lookup;
    let c = counts.clone();
    seams.in_flight = Arc::new(move |l: &Lane| c.live(&l.node));
    let eng = Engine::new(db.clone(), "test-instance".into(), 16, seams);
    eng.start_loop();
    let who = caller_for(Some(uuid_of(&db, &alice.sub).await), None, "alice");
    let items: Vec<Value> = (0..8).map(|i| json!({"id": format!("i{i}"), "prompt": format!("p{i}"), "node": "node_b", "node_strict": true})).collect();
    let spec = render(&json!({"defaults": {"model": "m1"}, "items": items, "concurrency": 16}), MAX_ITEMS, Profile::Full).expect("renders");
    let sub = submit(&eng, &who, &spec, None).await.expect("submits");
    let row = ended(&eng, sub.batch_id, 60).await;
    assert_eq!(row.status, "completed");
    let peak = counts.peaks();
    assert_eq!(peak.keys().cloned().collect::<Vec<_>>(), ["node_b"], "{peak:?}");
    assert!(peak["node_b"] <= 3, "{peak:?}");
    // The item's own strict pin is left as it sent it.
    for body in bodies.lock().unwrap_or_else(|p| p.into_inner()).iter() {
        assert_eq!((body["node"].as_str(), body["node_strict"].as_bool()), (Some("node_b"), Some(true)), "{body}");
    }
}

#[tokio::test]
async fn each_item_counts_against_the_keys_request_limit() {
    let _g = DB_LOCK.lock().await;
    let Some(db) = scratch("ib_rpm").await else { return };
    let clock = TestClock::new();
    let started = Arc::new(AtomicUsize::new(0));
    let s = started.clone();
    let exec: ExecFn = Arc::new(move |_job: ExecJob| {
        let s = s.clone();
        Box::pin(async move {
            s.fetch_add(1, Ordering::SeqCst);
            Ok(ExecOk { data: ok_data("ok"), served: served() })
        }) as ExecFuture
    });
    // A fixed one-minute window of five on the injected clock, as the key's limiter keeps.
    let window = Arc::new(std::sync::Mutex::new((0u64, 0u32)));
    let mut seams = test_seams(exec);
    seams.clock = clock.as_fn();
    let c2 = clock.clone();
    seams.admit = Arc::new(move |who: AdmitAs| {
        let (c, w) = (c2.clone(), window.clone());
        Box::pin(async move {
            let limit = who.rpm_limit.map(|l| l as u32).unwrap_or(u32::MAX);
            let now = c.now_ms();
            let mut w = w.lock().unwrap_or_else(|p| p.into_inner());
            if now - w.0 >= 60_000 {
                *w = (now, 0);
            }
            if w.1 < limit {
                w.1 += 1;
                Admit::Go
            } else {
                Admit::Wait(Duration::from_millis(60_000 - (now - w.0)))
            }
        }) as AdmitFuture
    });
    let eng = Engine::new(db.clone(), "test-instance".into(), 16, seams);
    let mut key = caller_for(None, Some("k-limited"), "k-limited");
    key.rpm_limit = Some(5);
    let prompts: Vec<String> = (0..8).map(|i| format!("p{i}")).collect();
    let refs: Vec<&str> = prompts.iter().map(String::as_str).collect();
    let sub = submit(&eng, &key, &spec_of(&refs, json!({"concurrency": 16})), None).await.expect("submits");
    eng.tick().await;
    let until = Instant::now() + Duration::from_secs(20);
    while started.load(Ordering::SeqCst) < 5 {
        assert!(Instant::now() < until, "five items should start");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // The owner is at its limit: more ticks release nothing, and nothing fails.
    for _ in 0..3 {
        eng.tick().await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(started.load(Ordering::SeqCst), 5, "at most five items in the minute");
    let items = items_of(&db, sub.batch_id).await;
    assert_eq!(items.iter().filter(|i| i.status == "queued").count(), 3, "the rest wait, they do not fail");
    assert!(items.iter().all(|i| i.status != "failed"));
    // A minute on, the window allows the rest.
    clock.advance(Duration::from_secs(61));
    eng.tick().await;
    let row = ended(&eng, sub.batch_id, 20).await;
    assert_eq!((row.status.as_str(), row.done), ("completed", 8));
    assert_eq!(started.load(Ordering::SeqCst), 8);
}

#[tokio::test]
async fn a_retry_after_hold_is_kept_until_its_time_on_the_clock() {
    let _g = DB_LOCK.lock().await;
    let Some(db) = scratch("ib_hold").await else { return };
    let clock = TestClock::new();
    let calls: Arc<std::sync::Mutex<HashMap<String, usize>>> = Default::default();
    let script: Script = Arc::new(|p, n| if n == 1 { Err(err("backend_busy", 503, Some(30))) } else { Ok(ok_data(p)) });
    let mut seams = test_seams(scripted(script, calls.clone()));
    seams.clock = clock.as_fn();
    let eng = Engine::new(db.clone(), "test-instance".into(), 8, seams);
    let alice = account(&db, "alice", Role::User).await;
    let who = caller_for(Some(uuid_of(&db, &alice.sub).await), None, "alice");
    let sub = submit(&eng, &who, &spec_of(&["x"], json!({})), None).await.expect("submits");
    let count = || calls.lock().unwrap_or_else(|p| p.into_inner()).get("x").copied().unwrap_or(0);
    eng.tick().await;
    // The first attempt answered busy and the item went back to the queue.
    let until = Instant::now() + Duration::from_secs(20);
    loop {
        let items = items_of(&db, sub.batch_id).await;
        if count() == 1 && items[0].status == "queued" {
            break;
        }
        assert!(Instant::now() < until, "the item was not requeued");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // The hold stands: ticks before its time release nothing (the clock is the only judge).
    for _ in 0..3 {
        eng.tick().await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(count(), 1, "released before the Retry-After");
    clock.advance(Duration::from_secs(29));
    eng.tick().await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(count(), 1, "released one second early");
    clock.advance(Duration::from_secs(2));
    eng.tick().await;
    let row = ended(&eng, sub.batch_id, 20).await;
    assert_eq!((row.status.as_str(), row.done), ("completed", 1));
    assert_eq!(count(), 2);
}

/// Ends a flag when dropped: how the test sees an item's call stopped.
struct DropFlag(Arc<AtomicBool>);

impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[tokio::test]
async fn a_batch_stops_when_its_credential_stops() {
    let _g = DB_LOCK.lock().await;
    let Some(db) = scratch("ib_cred").await else { return };
    let clock = TestClock::new();
    let allowed = Arc::new(AtomicBool::new(true));
    let dropped = Arc::new(AtomicBool::new(false));
    let started = Arc::new(AtomicUsize::new(0));
    let (d, s) = (dropped.clone(), started.clone());
    let exec: ExecFn = Arc::new(move |_job: ExecJob| {
        let (d, s) = (d.clone(), s.clone());
        Box::pin(async move {
            let _flag = DropFlag(d);
            s.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_secs(600)).await;
            Err(err("backend_error", 502, None))
        }) as ExecFuture
    });
    let mut seams = test_seams(exec);
    seams.clock = clock.as_fn();
    // One lane of one slot: the first item takes it and the rest wait.
    seams.pass = lookup_of(vec![lane("ollama", Some(1), 0)]);
    let a = allowed.clone();
    seams.allowed = Arc::new(move |_| {
        let a = a.clone();
        Box::pin(async move { Some(a.load(Ordering::SeqCst)) }) as AllowedFuture
    });
    let eng = Engine::new(db.clone(), "test-instance".into(), 8, seams);
    let alice = account(&db, "alice", Role::User).await;
    let who = caller_for(Some(uuid_of(&db, &alice.sub).await), None, "alice");
    let sub = submit(&eng, &who, &spec_of(&["a", "b", "c"], json!({})), None).await.expect("submits");
    eng.tick().await;
    let until = Instant::now() + Duration::from_secs(20);
    while started.load(Ordering::SeqCst) < 1 {
        assert!(Instant::now() < until, "the first item should start");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // The answer is trusted for thirty seconds: a credential that stopped a moment ago still runs.
    allowed.store(false, Ordering::SeqCst);
    eng.tick().await;
    let who_all = Who { all: true, ..Who::default() };
    let row = store::load_visible(&db, &who_all, sub.batch_id).await.expect("read").expect("exists");
    assert!(!is_ended(&row.status), "{}", row.status);
    // Past thirty seconds the gate asks again and stops the batch.
    clock.advance(Duration::from_secs(31));
    eng.tick().await;
    let row = ended(&eng, sub.batch_id, 20).await;
    assert_eq!(row.status, "cancelled");
    let items = items_of(&db, sub.batch_id).await;
    for i in &items {
        assert_eq!(i.status, "cancelled", "{:?}", i.item_id);
        assert_eq!(i.error.as_ref().map(|e| e["code"].clone()), Some(json!(CALLER_STOPPED)));
    }
    let until = Instant::now() + Duration::from_secs(20);
    while !dropped.load(Ordering::SeqCst) {
        assert!(Instant::now() < until, "the running item's call was not aborted");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(eng.live_ids().is_empty());
}

#[tokio::test]
async fn an_erase_that_lands_between_the_task_and_its_handle_still_stops_the_item() {
    let _g = DB_LOCK.lock().await;
    let Some(db) = scratch("ib_forget_race").await else { return };
    let ran = Arc::new(AtomicBool::new(false));
    let r = ran.clone();
    let exec: ExecFn = Arc::new(move |_job: ExecJob| {
        let r = r.clone();
        Box::pin(async move {
            r.store(true, Ordering::SeqCst);
            Ok(ExecOk { data: ok_data("ok"), served: served() })
        }) as ExecFuture
    });
    let eng = new_engine(&db, 8, exec);
    let hook = Arc::new(AttachHook { reached: Notify::new(), go: Notify::new() });
    eng.set_attach_hook(Some(hook.clone()));
    let alice = account(&db, "alice", Role::User).await;
    let who = caller_for(Some(uuid_of(&db, &alice.sub).await), None, "alice");
    let sub = submit(&eng, &who, &spec_of(&["x"], json!({})), None).await.expect("submits");
    let e2 = eng.clone();
    let tick = tokio::spawn(async move { e2.tick().await });
    // The item is claimed and its task made, and its abort handle is not stored yet.
    hook.reached.notified().await;
    eng.forget(&[sub.batch_id]);
    hook.go.notify_one();
    tick.await.expect("the tick");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!ran.load(Ordering::SeqCst), "an item the erase forgot must never run");
    // Forgetting again is harmless.
    eng.forget(&[sub.batch_id]);
    assert!(eng.live_ids().is_empty());
}

#[tokio::test]
async fn a_submit_waits_for_an_erase_of_the_same_account() {
    let _g = DB_LOCK.lock().await;
    let Some(db) = scratch("ib_erase_lock").await else { return };
    let alice = account(&db, "alice", Role::User).await;
    let owner = uuid_of(&db, &alice.sub).await;
    let eng = new_engine(&db, 8, scripted(echo(), Default::default()));
    let who = caller_for(Some(owner), None, "alice");
    // An erase holds the account's lock for its whole transaction.
    let mut held = db.begin().await.expect("tx");
    crate::ops::lock_owner(&mut held, owner).await.expect("lock");
    let h = tokio::spawn(submit_detached(eng.clone(), who, Arc::new(spec_of(&["x"], json!({}))), None));
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(!h.is_finished(), "the submit went past the erase's lock");
    held.commit().await.expect("commit");
    let sub = h.await.expect("joins").expect("submits");
    assert!(eng.live_ids().contains(&sub.batch_id));
}

#[tokio::test]
async fn a_rolled_back_erase_leaves_the_batches_running_and_forget_is_idempotent() {
    let _g = DB_LOCK.lock().await;
    let Some(db) = scratch("ib_erase_rollback").await else { return };
    let alice = account(&db, "alice", Role::User).await;
    let eng = new_engine(&db, 8, scripted(echo(), Default::default()));
    let who = caller_for(Some(uuid_of(&db, &alice.sub).await), None, "alice");
    let sub = submit(&eng, &who, &spec_of(&["x"], json!({})), None).await.expect("submits");
    // Listing the account's live batches (what an erase does inside its transaction) stops nothing.
    let ids = live_batches_of_account(&db, &alice.sub).await.expect("lists");
    assert_eq!(ids, vec![sub.batch_id]);
    assert!(eng.live_ids().contains(&sub.batch_id), "an erase that rolls back must leave the batch running");
    // After a commit: forget stops it, and twice is the same.
    eng.forget(&ids);
    eng.forget(&ids);
    assert!(eng.live_ids().is_empty());
    // The erase calls it only after its commit.
    let code = crate::test_src::own_code(include_str!("../routes/users.rs"));
    let body = crate::test_src::fn_body(&code, "pub(crate) async fn erase_account(");
    let forget = body.find("forget_batches(").expect("forgets");
    assert!(forget > body.rfind("tx.commit().await?;").expect("commits"), "forget runs after the commit");
    assert!(body.find("live_batches_of_account(").expect("lists") < body.rfind("tx.commit().await?;").expect("commits"));
}

#[tokio::test]
async fn a_dropped_submit_call_still_admits_its_batch() {
    let _g = DB_LOCK.lock().await;
    let Some(db) = scratch("ib_detached").await else { return };
    let alice = account(&db, "alice", Role::User).await;
    let eng = new_engine(&db, 8, scripted(echo(), Default::default()));
    let who = caller_for(Some(uuid_of(&db, &alice.sub).await), None, "alice");
    let h = tokio::spawn(submit_detached(eng.clone(), who, Arc::new(spec_of(&["x"], json!({}))), None));
    // The handler future is dropped after it started the submit.
    tokio::task::yield_now().await;
    h.abort();
    let until = Instant::now() + Duration::from_secs(20);
    while eng.live_ids().is_empty() {
        assert!(Instant::now() < until, "the batch was never admitted");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM noo_inference_batches").fetch_one(&db).await.expect("count");
    assert_eq!(stored, 1, "stored once, and the runner knows it");
}

#[tokio::test]
async fn the_submit_answer_and_the_get_page_over_one_ordered_list() {
    let _g = DB_LOCK.lock().await;
    let Some(db) = scratch("ib_paging").await else { return };
    let alice = account(&db, "alice", Role::User).await;
    // Items p55..p59 never finish: 55 are done at answer time.
    let exec: ExecFn = Arc::new(|job: ExecJob| {
        Box::pin(async move {
            let n: usize = last_text(&job.body).trim_start_matches('p').parse().unwrap_or(0);
            if n >= 55 {
                tokio::time::sleep(Duration::from_secs(600)).await;
            }
            Ok(ExecOk { data: ok_data("ok"), served: served() })
        }) as ExecFuture
    });
    let eng = new_engine(&db, 16, exec);
    eng.start_loop();
    let who = caller_for(Some(uuid_of(&db, &alice.sub).await), None, "alice");
    let prompts: Vec<String> = (0..60).map(|i| format!("p{i}")).collect();
    let refs: Vec<&str> = prompts.iter().map(String::as_str).collect();
    let sub = submit(&eng, &who, &spec_of(&refs, json!({"concurrency": 16})), None).await.expect("submits");
    let until = Instant::now() + Duration::from_secs(60);
    loop {
        let (_, v) = read(&db, &who.who(), sub.batch_id, "/b", None).await.expect("read").expect("exists");
        if v["counts"]["done"] == 55 {
            break;
        }
        assert!(Instant::now() < until, "55 items should finish: {}", v["counts"]);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // The submit's answer: the first page of the one list, by position, with the whole total.
    let (ended_now, first) = read(&db, &who.who(), sub.batch_id, "/b", None).await.expect("read").expect("exists");
    assert!(!ended_now);
    assert_eq!((first["returned"].as_i64(), first["total"].as_i64(), first["truncated"].as_bool()), (Some(50), Some(60), Some(true)));
    let mut ids: Vec<String> = first["items"].as_array().expect("items").iter().map(|i| i["id"].as_str().unwrap_or_default().to_string()).collect();
    assert_eq!(ids[0], "i0");
    // Following `next` as a GET does reaches every item, once.
    let mut next = first["next"]["offset"].as_i64();
    while let Some(offset) = next {
        let (_, page) = read(&db, &who.who(), sub.batch_id, "/b", Some(Page::new(None, Some(offset)))).await.expect("read").expect("exists");
        assert_eq!(page["total"].as_i64(), Some(60), "total means the same on every page");
        ids.extend(page["items"].as_array().expect("items").iter().map(|i| i["id"].as_str().unwrap_or_default().to_string()));
        next = page["next"]["offset"].as_i64();
    }
    let want: Vec<String> = (0..60).map(|i| format!("i{i}")).collect();
    assert_eq!(ids, want);
    cancel(&eng, &who.who(), sub.batch_id).await.expect("cancels");
    ended(&eng, sub.batch_id, 30).await;
}

#[tokio::test]
async fn the_batch_defaults_are_stored_once_until_it_ends() {
    let _g = DB_LOCK.lock().await;
    let Some(db) = scratch("ib_defaults").await else { return };
    let alice = account(&db, "alice", Role::User).await;
    let who = caller_for(Some(uuid_of(&db, &alice.sub).await), None, "alice");
    let spec = spec_of(&["a", "b"], json!({"defaults": {"system": "SHARED-SYSTEM"}}));
    // No loop: the batch stays live.
    let eng = new_engine(&db, 8, scripted(echo(), Default::default()));
    let sub = submit(&eng, &who, &spec, None).await.expect("submits");
    let defaults: Value = sqlx::query_scalar("SELECT defaults FROM noo_inference_batches WHERE batch_id = $1").bind(sub.batch_id).fetch_one(&db).await.expect("read");
    assert_eq!(defaults["system"], "SHARED-SYSTEM", "the shared content is held once for the batch");
    let copies: i64 = sqlx::query_scalar("SELECT count(*) FROM noo_inference_batch_items WHERE batch_id = $1 AND request::text LIKE '%SHARED-SYSTEM%'")
        .bind(sub.batch_id)
        .fetch_one(&db)
        .await
        .expect("count");
    assert_eq!(copies, 0, "no item carries a copy");
    // It runs, and when the batch ends the content is gone.
    eng.start_loop();
    ended(&eng, sub.batch_id, 20).await;
    let defaults: Value = sqlx::query_scalar("SELECT defaults FROM noo_inference_batches WHERE batch_id = $1").bind(sub.batch_id).fetch_one(&db).await.expect("read");
    assert_eq!(defaults, json!({}));
}

#[tokio::test]
async fn the_process_wide_resident_cap_answers_503_with_retry_after() {
    let _g = DB_LOCK.lock().await;
    let Some(db) = scratch("ib_resident").await else { return };
    let alice = account(&db, "alice", Role::User).await;
    let who = caller_for(Some(uuid_of(&db, &alice.sub).await), None, "alice");
    let eng = new_engine(&db, 8, scripted(echo(), Default::default()));
    let mut big = spec_of(&["x"], json!({}));
    big.resident_bytes = MAX_RESIDENT_BYTES + 1;
    let r = match submit(&eng, &who, &big, None).await {
        Err(SubmitError::Refused(r)) => r,
        other => panic!("expected a refusal, got {other:?}"),
    };
    assert_eq!((r.status, r.code), (503, "batch_memory_full"));
    assert!(r.retry_after.is_some());
    assert_eq!(eng.resident_bytes(), 0, "a refused submit holds nothing");
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM noo_inference_batches").fetch_one(&db).await.expect("count");
    assert_eq!(stored, 0, "nothing was stored");
    // A live batch holds its bytes until it ends.
    let small = spec_of(&["x"], json!({}));
    let held = small.resident_bytes;
    submit(&eng, &who, &small, None).await.expect("submits");
    assert_eq!(eng.resident_bytes(), held);
    eng.start_loop();
    let until = Instant::now() + Duration::from_secs(20);
    while eng.resident_bytes() != 0 {
        assert!(Instant::now() < until, "the bytes were not given back when the batch ended");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn a_cancel_flag_read_after_every_item_finished_leaves_the_batch_completed() {
    let _g = DB_LOCK.lock().await;
    let Some(db) = scratch("ib_cancel_late").await else { return };
    let alice = account(&db, "alice", Role::User).await;
    let who = caller_for(Some(uuid_of(&db, &alice.sub).await), None, "alice");
    let id = match store::insert_batch(&db, &who, &spec_of(&["x"], json!({})), None, "i").await.expect("inserts") {
        store::Inserted::New(id) => id,
        _ => panic!("expected a new batch"),
    };
    assert!(store::start_item(&db, id, 0, 1).await.expect("start"));
    store::request_cancel(&db, id).await.expect("flag");
    assert!(store::finish_item(&db, id, 0, &done_end(ExecOk { data: ok_data("kept"), served: served() }, 1)).await.expect("finish"));
    let all = Who { all: true, ..Who::default() };
    let row = store::load_visible(&db, &all, id).await.expect("read").expect("exists");
    assert_eq!((row.status.as_str(), row.done, row.cancelled), ("completed", 1, 0), "no item was cancelled");
    assert!(row.cancel_requested);
}

#[tokio::test]
async fn owners_with_queued_items_take_turns() {
    let _g = DB_LOCK.lock().await;
    let Some(db) = scratch("ib_round_robin").await else { return };
    let alice = account(&db, "alice", Role::User).await;
    let bob = account(&db, "bob", Role::User).await;
    let order = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let o = order.clone();
    let exec: ExecFn = Arc::new(move |job: ExecJob| {
        let o = o.clone();
        Box::pin(async move {
            o.lock().unwrap_or_else(|p| p.into_inner()).push(last_text(&job.body));
            tokio::time::sleep(Duration::from_millis(100)).await;
            Ok(ExecOk { data: ok_data("ok"), served: served() })
        }) as ExecFuture
    });
    // One slot, so the order of release is the order of execution. Both
    // batches are admitted before the gate starts.
    let eng = new_engine(&db, 1, exec);
    let a = caller_for(Some(uuid_of(&db, &alice.sub).await), None, "alice");
    let b = caller_for(Some(uuid_of(&db, &bob.sub).await), None, "bob");
    let sa = submit(&eng, &a, &spec_of(&["a1", "a2", "a3"], json!({})), None).await.expect("submits");
    let sb = submit(&eng, &b, &spec_of(&["b1", "b2", "b3"], json!({})), None).await.expect("submits");
    eng.start_loop();
    ended(&eng, sa.batch_id, 30).await;
    ended(&eng, sb.batch_id, 30).await;
    let got = order.lock().unwrap_or_else(|p| p.into_inner()).clone();
    let owners: Vec<char> = got.iter().filter_map(|p| p.chars().next()).collect();
    assert_eq!(owners.len(), 6);
    for pair in owners.windows(2) {
        assert_ne!(pair[0], pair[1], "one owner ran twice in a row while the other waited: {got:?}");
    }
}

#[tokio::test]
async fn boot_reconcile_fails_what_a_dead_runner_left_and_keeps_done_items() {
    let _g = DB_LOCK.lock().await;
    let Some(db) = scratch("ib_reconcile").await else { return };
    let alice = account(&db, "alice", Role::User).await;
    let who = caller_for(Some(uuid_of(&db, &alice.sub).await), None, "alice");
    let spec = spec_of(&["done", "running", "queued"], json!({}));
    let id = match store::insert_batch(&db, &who, &spec, None, "dead-instance").await.expect("inserts") {
        store::Inserted::New(id) => id,
        _ => panic!("expected a new batch"),
    };
    assert!(store::start_item(&db, id, 0, 5).await.expect("start"));
    assert!(store::finish_item(&db, id, 0, &done_end(ExecOk { data: ok_data("kept"), served: served() }, 9)).await.expect("finish"));
    assert!(store::start_item(&db, id, 1, 5).await.expect("start"));
    // A batch of another, living instance is left alone.
    let other = match store::insert_batch(&db, &who, &spec_of(&["y"], json!({})), None, "live-instance").await.expect("inserts") {
        store::Inserted::New(id) => id,
        _ => panic!("expected a new batch"),
    };
    // Only batches created before the boot are this instance's orphans.
    let n = reconcile_boot(&db, "dead-instance", chrono::Utc::now() + chrono::Duration::seconds(5)).await.expect("reconciles");
    assert_eq!(n, 2);
    let items = items_of(&db, id).await;
    assert_eq!(items[0].status, "done");
    assert_eq!(items[0].result.as_ref().map(|r| r["text"].clone()), Some(json!("kept")));
    for i in &items[1..] {
        assert_eq!(i.status, "failed");
        assert_eq!(i.error.as_ref().map(|e| e["code"].clone()), Some(json!("gateway_restarted")));
        assert_eq!(i.error.as_ref().map(|e| e["retry_safe"].clone()), Some(json!(true)));
    }
    let who_all = Who { all: true, ..Who::default() };
    let row = store::load_visible(&db, &who_all, id).await.expect("read").expect("exists");
    assert_eq!((row.status.as_str(), row.done, row.failed), ("partial", 1, 2));
    let other_row = store::load_visible(&db, &who_all, other).await.expect("read").expect("exists");
    assert_eq!(other_row.status, "queued");
    // A batch created after the boot is not touched even under this instance's id.
    let n = reconcile_boot(&db, "live-instance", chrono::Utc::now() - chrono::Duration::seconds(60)).await.expect("reconciles");
    assert_eq!(n, 0);
}

#[tokio::test]
async fn the_sweep_fails_a_silent_runner_and_expires_old_results() {
    let _g = DB_LOCK.lock().await;
    let Some(db) = scratch("ib_sweep").await else { return };
    let alice = account(&db, "alice", Role::User).await;
    let who = caller_for(Some(uuid_of(&db, &alice.sub).await), None, "alice");
    let spec = spec_of(&["x"], json!({}));
    let silent = match store::insert_batch(&db, &who, &spec, Some("k"), "gone").await.expect("inserts") {
        store::Inserted::New(id) => id,
        _ => panic!("expected a new batch"),
    };
    // A heartbeat inside the window is alive.
    let r = sweep(&db, &[]).await.expect("sweeps");
    assert_eq!(r, SweepReport::default());
    sqlx::query("UPDATE noo_inference_batches SET heartbeat_at = now() - interval '10 minutes' WHERE batch_id = $1").bind(silent).execute(&db).await.expect("age");
    // A runner that reports keeps its batch.
    let r = sweep(&db, &[silent]).await.expect("sweeps");
    assert_eq!(r.lost, 0);
    sqlx::query("UPDATE noo_inference_batches SET heartbeat_at = now() - interval '10 minutes' WHERE batch_id = $1").bind(silent).execute(&db).await.expect("age");
    let r = sweep(&db, &[]).await.expect("sweeps");
    assert_eq!(r.lost, 1);
    let all = Who { all: true, ..Who::default() };
    let row = store::load_visible(&db, &all, silent).await.expect("read").expect("exists");
    assert_eq!(row.status, "partial");
    // Past the TTL the payloads go and the batch is `expired`; a day later the row goes.
    sqlx::query("UPDATE noo_inference_batches SET expires_at = now() - interval '1 minute' WHERE batch_id = $1").bind(silent).execute(&db).await.expect("age");
    let r = sweep(&db, &[]).await.expect("sweeps");
    assert_eq!(r.expired, 1);
    let row = store::load_visible(&db, &all, silent).await.expect("read").expect("exists");
    assert_eq!(row.status, "expired");
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM noo_inference_batch_items WHERE batch_id = $1 AND (error IS NOT NULL OR result IS NOT NULL OR request IS NOT NULL)")
        .bind(silent)
        .fetch_one(&db)
        .await
        .expect("count");
    assert_eq!(kept, 0);
    sqlx::query("UPDATE noo_inference_batches SET expires_at = now() - interval '2 days' WHERE batch_id = $1").bind(silent).execute(&db).await.expect("age");
    assert_eq!(sweep(&db, &[]).await.expect("sweeps").purged, 1);
    assert!(store::load_visible(&db, &all, silent).await.expect("read").is_none());
}

#[tokio::test]
async fn both_tables_follow_the_account_and_the_batch() {
    let _g = DB_LOCK.lock().await;
    let Some(db) = scratch("ib_cascade").await else { return };
    // The catalogue says it: the owner column and the item's batch column cascade.
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT conrelid::regclass::text, confdeltype::text FROM pg_constraint \
         WHERE contype = 'f' AND conrelid IN ('noo_inference_batches'::regclass, 'noo_inference_batch_items'::regclass)",
    )
    .fetch_all(&db)
    .await
    .expect("constraints");
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(rows.iter().all(|(_, d)| d == "c"), "{rows:?}");
    // Deleting the account takes its batches and their items (no trigger sits on the
    // `noo_users` delete: the only trigger in the schema is on conversation inserts).
    let doomed = account(&db, "doomed", Role::User).await;
    let doomed_id = uuid_of(&db, &doomed.sub).await;
    let spec = spec_of(&["x", "y"], json!({}));
    let gone = match store::insert_batch(&db, &caller_for(Some(doomed_id), None, "doomed"), &spec, None, "i").await.expect("inserts") {
        store::Inserted::New(id) => id,
        _ => panic!("expected a new batch"),
    };
    sqlx::query("DELETE FROM noo_users WHERE user_uuid = $1").bind(doomed_id).execute(&db).await.expect("delete the account");
    let batches: i64 = sqlx::query_scalar("SELECT count(*) FROM noo_inference_batches WHERE batch_id = $1").bind(gone).fetch_one(&db).await.expect("count");
    let items: i64 = sqlx::query_scalar("SELECT count(*) FROM noo_inference_batch_items WHERE batch_id = $1").bind(gone).fetch_one(&db).await.expect("count");
    assert_eq!((batches, items), (0, 0), "the account's batches and items go with it");
    // Deleting a batch takes its items.
    let alice = account(&db, "alice", Role::User).await;
    let who = caller_for(Some(uuid_of(&db, &alice.sub).await), None, "alice");
    let id = match store::insert_batch(&db, &who, &spec_of(&["x"], json!({})), None, "i").await.expect("inserts") {
        store::Inserted::New(id) => id,
        _ => panic!("expected a new batch"),
    };
    sqlx::query("DELETE FROM noo_inference_batches WHERE batch_id = $1").bind(id).execute(&db).await.expect("delete");
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM noo_inference_batch_items WHERE batch_id = $1").bind(id).fetch_one(&db).await.expect("count");
    assert_eq!(left, 0);
}

#[tokio::test]
async fn a_long_poll_wakes_on_the_batch_and_pages_report_truncation() {
    let _g = DB_LOCK.lock().await;
    let Some(db) = scratch("ib_poll").await else { return };
    let alice = account(&db, "alice", Role::User).await;
    let eng = new_engine(&db, 8, scripted(echo(), Default::default()));
    eng.start_loop();
    let who = caller_for(Some(uuid_of(&db, &alice.sub).await), None, "alice");
    let prompts: Vec<String> = (0..5).map(|i| format!("p{i}")).collect();
    let refs: Vec<&str> = prompts.iter().map(String::as_str).collect();
    let sub = submit(&eng, &who, &spec_of(&refs, json!({})), None).await.expect("submits");
    let started = Instant::now();
    wait_progress(&db, sub.batch_id, 20, None).await.expect("waits");
    assert!(started.elapsed() < Duration::from_secs(19), "the poll did not wake");
    let row = ended(&eng, sub.batch_id, 20).await;
    let v = view(&db, &row, "/b", Page::new(Some(2), Some(0))).await.expect("view");
    assert_eq!((v["returned"].as_i64(), v["total"].as_i64(), v["truncated"].as_bool()), (Some(2), Some(5), Some(true)));
    assert_eq!(v["next"]["offset"], 2);
    let v = view(&db, &row, "/b", Page::new(Some(2), Some(4))).await.expect("view");
    assert_eq!((v["returned"].as_i64(), v["truncated"].as_bool()), (Some(1), Some(false)));
    assert!(v.get("next").is_none());
    // Past `after_done` the call returns at once.
    let started = Instant::now();
    wait_progress(&db, sub.batch_id, 20, Some(2)).await.expect("waits");
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[test]
fn the_service_key_lane_passes_an_items_user_and_the_gate_does_not_read_it() {
    let spec = render(
        &json!({
            "defaults": {"user": "team-1"},
            "items": [{"id": "a", "prompt": "p"}, {"id": "b", "prompt": "q", "user": "agent-2"}, {"id": "c", "prompt": "r", "model": "m1"}]
        }),
        MAX_ITEMS,
        Profile::Full,
    )
    .expect("the service-key lane takes user");
    let own = |i: usize| spec.items[i].own.as_object().unwrap().clone();
    assert_eq!(assemble(&spec.defaults, &own(0))["user"], "team-1", "inherited from the defaults");
    assert_eq!(assemble(&spec.defaults, &own(1))["user"], "agent-2", "the item's own value wins");
    let bare = render(&json!({"items": [{"id": "a", "prompt": "p"}]}), MAX_ITEMS, Profile::Full).unwrap();
    assert!(assemble(&bare.defaults, bare.items[0].own.as_object().unwrap()).get("user").is_none(), "no user, none sent");
    assert_eq!(spec.items[0].key, bare.items[0].key, "the gate's key is unchanged by user");
}
