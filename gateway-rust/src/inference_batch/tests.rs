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
    render(&body, MAX_ITEMS).expect("renders")
}

fn refused(body: Value) -> Refusal {
    render(&body, MAX_ITEMS).expect_err("refused")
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
    let a = &spec.items[0].body;
    assert_eq!(a["model"], "m1");
    assert_eq!(a["max_tokens"], 64);
    assert_eq!(a["messages"][0], json!({"role": "system", "content": "be brief"}));
    assert_eq!(a["messages"][1], msg("shared"));
    assert!(a.get("stream").is_none(), "an item is never a stream");
    let b = &spec.items[1].body;
    assert_eq!(b["messages"][0]["content"], "item system", "the item's system wins");
    assert_eq!(b["messages"][1], msg("just this"), "a prompt is one user message");
    assert_eq!(b["max_tokens"], 5);
    assert_eq!(b["model"], "m1");
    let c = &spec.items[2].body;
    assert_eq!(c["model"], "m2");
    assert_eq!(c["node"], "node_a");
    assert_eq!(c["node_strict"], true);
    assert_eq!(spec.items[2].key.node.as_deref(), Some("node_a"));
    assert!(spec.items[2].key.strict);
    assert_eq!((spec.concurrency, spec.deadline_secs, spec.wait_secs), (8, 1800, 20));
}

#[test]
fn the_stored_defaults_are_settings_only() {
    let spec = rendered(json!({
        "defaults": {"model": "m1", "system": "SECRET-SYSTEM", "messages": [msg("SECRET-MESSAGE")], "tools": [{"type": "function"}]},
        "items": [{"id": "a"}]
    }));
    let stored = spec.settings.to_string();
    assert!(!stored.contains("SECRET"), "{stored}");
    assert_eq!(spec.settings["model"], "m1");
    assert_eq!(spec.settings["has_system"], true);
    assert_eq!(spec.settings["has_messages"], true);
    assert_eq!(spec.settings["has_tools"], true);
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
    assert!(render(&json!({"items": many}), MAX_ITEMS_OPERATOR).is_ok());
    let too_many: Vec<Value> = (0..257).map(|i| json!({"id": format!("i{i}"), "prompt": "x"})).collect();
    assert_eq!(render(&json!({"items": too_many}), MAX_ITEMS_OPERATOR).expect_err("refused").code, "too_many_items");
    let big = "x".repeat(MAX_ITEM_REQUEST_BYTES + 1);
    let r = refused(json!({"items": [{"id": "a", "prompt": big}]}));
    assert_eq!((r.status, r.code), (413, "item_too_large"));
    let one = json!([{"id": "a", "prompt": "x"}]);
    assert_eq!(refused(json!({"items": one, "concurrency": 0})).code, "bad_concurrency");
    assert_eq!(refused(json!({"items": one, "concurrency": 17})).code, "bad_concurrency");
    assert_eq!(refused(json!({"items": one, "deadline_s": 7201})).code, "bad_deadline");
    assert_eq!(refused(json!({"items": one, "wait": 26})).code, "bad_wait");
    assert!(render(&json!({"items": one, "concurrency": 16, "deadline_s": 7200, "wait": 0}), MAX_ITEMS).is_ok());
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
    Lane { url: format!("https://{backend}.example"), backend: backend.to_string(), slots_total: total, agent_in_flight: agent }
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
fn nothing_is_released_at_zero_headroom() {
    let none = |_: &Lane| 0usize;
    // A single-slot lane that is busy, an 8-slot lane at its cap of 7.
    assert_eq!(headroom(&[lane("ollama", Some(1), 1)], &none), 0);
    assert_eq!(headroom(&[lane("vllm", Some(8), 7)], &none), 0);
    assert_eq!(headroom(&[], &none), 0);
    // Free room counts; the gateway's own count counts when it is higher.
    assert_eq!(headroom(&[lane("vllm", Some(8), 2)], &none), 5);
    assert_eq!(headroom(&[lane("vllm", Some(8), 2)], &|_| 6), 1);
    // One overfull lane does not cancel another's room.
    assert_eq!(headroom(&[lane("ollama", Some(1), 3), lane("vllm", Some(4), 1)], &none), 2);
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

fn no_probe() -> ProbeFn {
    Arc::new(|_| Box::pin(async { None }) as ProbeFuture)
}

fn no_load() -> InFlightFn {
    Arc::new(|_| 0)
}

fn new_engine(db: &PgPool, slots: usize, exec: ExecFn) -> Arc<Engine> {
    Engine::new(db.clone(), "test-instance".into(), slots, exec, no_probe(), no_load())
}

fn echo() -> Script {
    Arc::new(|p, _| Ok(ok_data(&format!("echo:{p}"))))
}

fn caller_for(owner: Option<Uuid>, consumer: Option<&str>, name: &str) -> Caller {
    Caller {
        owner_uuid: owner,
        consumer: consumer.map(str::to_string),
        owner_key: owner.map(|u| u.to_string()).unwrap_or_else(|| format!("consumer:{name}")),
        actor: UsageActor { username: owner.map(|_| name.to_string()), consumer: Some("batch".into()), keyed: false },
        audit_consumer: None,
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
    render(&body, MAX_ITEMS_OPERATOR).expect("renders")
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
    store::load_items(db, id, false, 500, 0).await.expect("items").0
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
    let v = view(&db, &row, "/api/inference/batches", Page::new(None, None), false).await.expect("view");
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
    let stranger = Who { all: false, owner: Some(Uuid::new_v4()), consumer: None };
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
    let k1 = caller_for(None, Some("k1"), "k1");
    let k2 = caller_for(None, Some("k2"), "k2");
    let mine = submit(&eng, &bound, &spec, None).await.expect("submits").batch_id;
    let theirs = submit(&eng, &k1, &spec, None).await.expect("submits").batch_id;
    let see = |w: Who, id: Uuid| {
        let db = db.clone();
        async move { store::load_visible(&db, &w, id).await.expect("read").is_some() }
    };
    // The bound owner's batch: the owner's account sees it by uuid, from any lane or key.
    assert!(see(Who { all: false, owner: Some(alice_id), consumer: None }, mine).await, "the account (JWT lane)");
    assert!(see(bound.who(), mine).await, "the bound key");
    assert!(see(Who { all: false, owner: Some(alice_id), consumer: Some("another-key".into()) }, mine).await, "a second key bound to the same account");
    assert!(!see(Who { all: false, owner: Some(bob_id), consumer: None }, mine).await, "another account");
    assert!(!see(k1.who(), mine).await, "an unbound key never sees an owned batch");
    // An unbound key's batch: its own consumer only.
    assert!(see(k1.who(), theirs).await);
    assert!(!see(k2.who(), theirs).await, "another unbound key");
    assert!(!see(Who { all: false, owner: Some(alice_id), consumer: None }, theirs).await, "an account is not the consumer");
    // An Operator or above on the JWT lane reads any batch.
    assert!(see(Who { all: true, owner: Some(bob_id), consumer: None }, mine).await);
    assert!(see(Who { all: true, owner: Some(bob_id), consumer: None }, theirs).await);
    // A batch that never existed answers as one that is not yours.
    assert!(!see(Who { all: false, owner: Some(alice_id), consumer: None }, Uuid::new_v4()).await);
    assert!(read(&db, &k2.who(), theirs, "/x", Page::new(None, None), false).await.expect("read").is_none());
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

#[tokio::test]
async fn nothing_is_released_while_the_lanes_have_no_headroom() {
    let _g = DB_LOCK.lock().await;
    let Some(db) = scratch("ib_headroom").await else { return };
    let alice = account(&db, "alice", Role::User).await;
    let busy = Arc::new(AtomicBool::new(true));
    let b = busy.clone();
    // One single-slot lane; the gateway's own count says it is taken.
    let probe: ProbeFn = Arc::new(|_| Box::pin(async { Some(vec![lane("ollama", Some(1), 0)]) }) as ProbeFuture);
    let in_flight: InFlightFn = Arc::new(move |_| usize::from(b.load(Ordering::SeqCst)));
    let eng = Engine::new(db.clone(), "test-instance".into(), 8, scripted(echo(), Default::default()), probe, in_flight);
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
    let v = view(&db, &row, "/b", Page::new(Some(2), Some(0)), false).await.expect("view");
    assert_eq!((v["returned"].as_i64(), v["total"].as_i64(), v["truncated"].as_bool()), (Some(2), Some(5), Some(true)));
    assert_eq!(v["next"]["offset"], 2);
    let v = view(&db, &row, "/b", Page::new(Some(2), Some(4)), false).await.expect("view");
    assert_eq!((v["returned"].as_i64(), v["truncated"].as_bool()), (Some(1), Some(false)));
    assert!(v.get("next").is_none());
    // Past `after_done` the call returns at once.
    let started = Instant::now();
    wait_progress(&db, sub.batch_id, 20, Some(2)).await.expect("waits");
    assert!(started.elapsed() < Duration::from_secs(5));
}
