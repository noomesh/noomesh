// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! The decision routes: which models are asked, what an item's failure does,
//! who may call, and that no content is written down. The models are small
//! HTTP servers in this process, so the real chat path runs against them.

use std::sync::atomic::{AtomicU32, AtomicUsize};
use std::sync::Mutex;

use super::*;
use crate::auth::Role;
use crate::ops::tests::{account, dead_pool, scratch, DB_LOCK};

/// The same values the router harness sets, so whichever test sets them
/// first, every token here verifies.
const JWT_SECRET: &str = "router-harness-signing-key-not-a-secret-0001";
const FLEET_SECRET: &str = "router-harness-fleet-secret-not-a-secret-0001";

/// Placed in every text a caller sends.
const MARKER: &str = "zq-marker-7731";

// ───────────────────────────── stand-in models ─────────────────────────────

/// What a model answers: after how long, the status and the body.
struct Says {
    after: Duration,
    status: u16,
    body: String,
}

/// A streamed chat answer whose whole text is `text`.
fn replies(text: &str) -> Says {
    replies_having_read(text, 10)
}

/// The same, reporting `prompt_tokens` as what the engine read of the prompt.
fn replies_having_read(text: &str, prompt_tokens: u64) -> Says {
    let frames = [
        json!({"id": "c", "model": "m", "choices": [{"index": 0, "delta": {"content": text}}]}),
        json!({"id": "c", "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}),
        json!({"id": "c", "choices": [], "usage": {"prompt_tokens": prompt_tokens, "completion_tokens": 3, "total_tokens": prompt_tokens + 3}}),
    ];
    let mut body: String = frames.iter().map(|f| format!("data: {f}\n\n")).collect();
    body.push_str("data: [DONE]\n\n");
    Says { after: Duration::ZERO, status: 200, body }
}

fn chooses(key: &str) -> Says {
    replies(&json!({"choice": key}).to_string())
}

fn fails(status: u16, body: String) -> Says {
    Says { after: Duration::ZERO, status, body }
}

/// The item text a model was sent.
fn text_of(body: &Value) -> String {
    body["messages"][1]["content"].as_str().unwrap_or_default().to_string()
}

#[derive(Default)]
struct Seen {
    bodies: Mutex<Vec<Value>>,
    now: AtomicUsize,
    most: AtomicUsize,
}

impl Seen {
    fn asked(&self) -> usize {
        self.bodies.lock().unwrap().len()
    }
}

async fn model(says: impl Fn(&Value) -> Says + Send + Sync + 'static) -> (String, Arc<Seen>) {
    let seen = Arc::new(Seen::default());
    let kept = seen.clone();
    let says = Arc::new(says);
    let app = Router::new().fallback(post(move |Json(body): Json<Value>| {
        let (seen, says) = (kept.clone(), says.clone());
        async move {
            let answer = says(&body);
            seen.bodies.lock().unwrap().push(body);
            let now = seen.now.fetch_add(1, Ordering::SeqCst) + 1;
            seen.most.fetch_max(now, Ordering::SeqCst);
            tokio::time::sleep(answer.after).await;
            seen.now.fetch_sub(1, Ordering::SeqCst);
            let status = StatusCode::from_u16(answer.status).expect("a status");
            (status, [("content-type", "text/event-stream")], answer.body)
        }
    }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("addr"));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (url, seen)
}

fn candidate(backend: &str, name: &str, url: &str) -> Candidate {
    Candidate::synthetic(format!("node-{name}"), backend.to_string(), name.to_string(), url.to_string())
}

fn stand_in(mut c: Candidate) -> Candidate {
    c.rank = "fallback,stand-in".to_string();
    c
}

/// A resolver that finds `class` with these candidates, whatever is asked.
fn finds(class: &'static str, candidates: Vec<Candidate>) -> Box<Resolve> {
    Box::new(move |_: Arc<AppState>, _: String| {
        let candidates = candidates.clone();
        Box::pin(async move { Ok((class.to_string(), candidates)) }) as Found
    })
}

// ───────────────────────────── calls ─────────────────────────────

/// Gateway state on `db`, assembled as the router harness does.
async fn state_on(db: sqlx::PgPool) -> Arc<AppState> {
    unsafe { std::env::set_var("NOO_JWT_SECRET", JWT_SECRET) };
    unsafe { std::env::set_var("NOO_CLUSTER_SECRET", FLEET_SECRET) };
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let state = AppState::for_router_harness(&crate::config::AppConfig::default(), db).await.expect("assemble state");
    let state = Arc::new(state);
    let _ = state.self_handle.set(Arc::downgrade(&state));
    state
}

/// Run a test whose calls write audit rows with no database to take them: the
/// rows go to the process-wide audit queue, so its test lock is held throughout
/// and the queue is emptied once nothing here can still write. The test itself
/// is not async, so the lock is not held over an await.
fn holding_the_audit_queue(test: impl std::future::Future<Output = ()>) {
    let _g = crate::audit_spool::TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime");
    rt.block_on(test);
    drop(rt);
    crate::audit_spool::reset_for_test();
}

/// Two options, `first` (key A) and `second` (key B), and these texts.
fn request(texts: &[&str]) -> Value {
    let items: Vec<Value> = texts.iter().enumerate().map(|(i, t)| json!({"id": format!("i{i}"), "text": t})).collect();
    json!({
        "items": items,
        "spec": {"id": "triage@1", "rule": "Pick one.", "options": [{"id": "first"}, {"id": "second", "description": "the other"}]},
        "timeout_s": 60
    })
}

async fn call_with(gate: Option<&Gate>, body: &Value, resolve: &Resolve) -> Result<(Value, Decided), Refused> {
    let state = state_on(dead_pool()).await;
    let decided = decide(&state, body, UsageActor::consumer("tester"), gate, resolve).await?;
    Ok((serde_json::to_value(&decided.response).expect("json"), decided))
}

async fn call(body: &Value, resolve: &Resolve) -> (Value, Decided) {
    match call_with(Some(&Gate::new(4)), body, resolve).await {
        Ok(answered) => answered,
        Err(r) => panic!("refused: {} {}", r.code, r.message),
    }
}

async fn refused(gate: Option<&Gate>, body: &Value, resolve: &Resolve) -> Refused {
    match call_with(gate, body, resolve).await {
        Err(r) => r,
        Ok((v, _)) => panic!("answered: {v}"),
    }
}

#[tokio::test]
async fn each_item_is_answered_in_order_with_one_of_the_options() {
    let (url, seen) = model(|b| chooses(if text_of(b).starts_with('b') { "B" } else { "A" })).await;
    let (v, d) = call(&request(&["a one", "b two", "a three"]), &*finds("small", vec![candidate("vllm", "m1", &url)])).await;
    let got: Vec<(&str, &str)> = v["results"].as_array().unwrap().iter().map(|r| (r["id"].as_str().unwrap(), r["choice"].as_str().unwrap())).collect();
    assert_eq!(got, [("i0", "first"), ("i1", "second"), ("i2", "first")]);
    assert_eq!(v["results"][0]["served"], json!({"model": "m1", "class": "small", "fallback": false}));
    assert_eq!(v["usage"], json!({"prompt_tokens": 30, "completion_tokens": 9}), "summed over the items");
    assert_eq!(d.by, Some(("m1".to_string(), "vllm".to_string())));
    assert_eq!(
        d.units,
        json!({
            "items": 3, "done": 3, "failed": 0, "options": 2, "prompt_tokens": 30, "completion_tokens": 9,
            "codes": {"invalid_choice": 0, "deadline": 0, "context_too_small": 0, "backend_error": 0}
        })
    );
    // What the model was sent: its own name, the schema, no reasoning.
    let sent = seen.bodies.lock().unwrap()[0].clone();
    assert_eq!(sent["model"], "m1");
    assert_eq!(sent["response_format"]["type"], "json_schema");
    assert_eq!(sent["chat_template_kwargs"]["enable_thinking"], false);
}

/// Each engine's own switch turns reasoning off, on a named lane as well.
#[test]
fn reasoning_is_off_on_the_candidates_engine() {
    let r = decision::parse(&request(&["x"])).unwrap();
    let sent = |backend: &str| body_for(&r.prompt(), &r.items[0], &candidate(backend, "m1", "http://x"));
    for backend in ["ollama", "ollama:b"] {
        assert_eq!(sent(backend)["think"], false, "{backend}");
    }
    for backend in ["vllm", "vllm:b", "llamacpp"] {
        assert!(sent(backend).get("think").is_none(), "{backend}");
        assert_eq!(sent(backend)["chat_template_kwargs"]["enable_thinking"], false, "{backend}");
    }
}

#[tokio::test]
async fn no_constrained_engine_is_503() {
    let hosted = || vec![candidate("cloud-openai", "m1", "http://x"), candidate("ollama", "m2:20b-cloud", "http://x"), candidate("ollama", "m3:cloud", "http://x")];
    let r = refused(Some(&Gate::new(4)), &request(&["x"]), &*finds("small", hosted())).await;
    assert_eq!((r.status, r.code), (StatusCode::SERVICE_UNAVAILABLE, "no_constrained_engine"));
    assert!(r.message.contains("constrained_choice") && r.message.contains("place a chat model on"), "{}", r.message);
    // One model that can do it is enough, and only it is asked.
    let mut mixed = hosted();
    mixed.push(candidate("llamacpp", "local-model:20b", "http://x"));
    let lane = Lane::of("small", "small".to_string(), mixed).expect("a lane");
    let left: Vec<&str> = lane.candidates.iter().map(|c| c.model.as_str()).collect();
    assert_eq!(left, ["local-model:20b"]);
}

/// `fallback` is true for a stand-in of the class, and where the unnamed
/// `decision` is only the default chat class; not for the class's own models.
#[test]
fn fallback_says_when_another_model_answered_than_was_asked_for() {
    let own = candidate("vllm", "m1", "http://x");
    let flag = |asked: &str, class: &str, c: Candidate| Lane::of(asked, class.to_string(), vec![c.clone()]).expect("a lane").served("m1", Some(&c)).fallback;
    assert!(flag("decision", classes::CHAT_DEFAULT, own.clone()), "no model is set for decisions");
    assert!(!flag("decision", "small", own.clone()), "the operator pointed decision at a class");
    assert!(!flag("small", "small", own.clone()));
    assert!(!flag("default", classes::CHAT_DEFAULT, own.clone()), "the default class is what was asked for");
    assert!(flag("small", "small", stand_in(own)), "the class has nothing live");
}

#[tokio::test]
async fn an_answer_outside_the_list_is_asked_of_the_next_model_once() {
    let (bad, bad_seen) = model(|_| chooses("Z")).await;
    let (worse, worse_seen) = model(|_| replies("first")).await;
    let (good, good_seen) = model(|_| chooses("B")).await;
    let body = request(&["x"]);
    // The next one answers.
    let (v, _) = call(&body, &*finds("small", vec![candidate("vllm", "bad", &bad), stand_in(candidate("vllm", "good", &good))])).await;
    assert_eq!((&v["results"][0]["state"], &v["results"][0]["choice"]), (&json!("done"), &json!("second")));
    assert_eq!(v["results"][0]["served"], json!({"model": "good", "class": "small", "fallback": true}));
    assert_eq!(v["usage"]["prompt_tokens"], 20, "both replies are counted");
    assert_eq!((bad_seen.asked(), good_seen.asked()), (1, 1));
    // Two are asked, never a third.
    let three = vec![candidate("vllm", "bad", &bad), candidate("vllm", "worse", &worse), candidate("vllm", "good", &good)];
    let (v, d) = call(&body, &*finds("small", three)).await;
    assert_eq!(v["results"][0]["error"]["code"], "invalid_choice");
    assert_eq!(v["results"][0]["choice"], Value::Null);
    assert_eq!(v["results"][0]["served"]["model"], "worse");
    assert_eq!(d.units["codes"]["invalid_choice"], 1);
    assert_eq!((bad_seen.asked(), worse_seen.asked(), good_seen.asked()), (2, 1, 1));
    // A lone model is not asked again.
    let (v, _) = call(&body, &*finds("small", vec![candidate("vllm", "bad", &bad)])).await;
    assert_eq!(v["results"][0]["error"]["code"], "invalid_choice");
    assert_eq!(bad_seen.asked(), 3);
}

#[tokio::test]
async fn one_item_failing_does_not_fail_the_call() {
    let (url, _) = model(|b| if text_of(b) == "bad" { fails(500, "no".to_string()) } else { chooses("A") }).await;
    let (v, d) = call(&request(&["ok", "bad", "ok"]), &*finds("small", vec![candidate("vllm", "m1", &url)])).await;
    assert_eq!(v["counts"], json!({"total": 3, "done": 2, "failed": 1}));
    assert_eq!(v["results"][1]["error"]["code"], "backend_error");
    assert_eq!(v["results"][1]["served"], Value::Null);
    assert_eq!(v["results"][2]["choice"], "first");
    assert_eq!(d.units["codes"], json!({"invalid_choice": 0, "deadline": 0, "context_too_small": 0, "backend_error": 1}));
}

/// `backend_error` says whether to send the item again: not when the model's
/// server turned the request down.
#[tokio::test]
async fn a_backend_error_says_whether_to_send_again() {
    for (status, said, again) in [(400, "no", false), (404, "no", false), (429, "later", true), (500, "no", true), (503, "backend_unreachable", true)] {
        let (url, _) = model(move |_| fails(status, said.to_string())).await;
        let (v, d) = call(&request(&["x"]), &*finds("small", vec![candidate("vllm", "m1", &url)])).await;
        let error = &v["results"][0]["error"];
        assert_eq!((&error["code"], &error["retry_safe"]), (&json!("backend_error"), &json!(again)), "{status}: {v}");
        assert_eq!(d.units["codes"]["backend_error"], 1, "{status}");
    }
    let refused = RawChatError::new(StatusCode::PAYLOAD_TOO_LARGE, "context_too_small", "too long");
    assert_eq!(failure_of(&refused), Failure::ContextTooSmall, "a key set to refuse an over-long prompt");
}

/// The item's code is that of the last model asked.
#[tokio::test]
async fn a_second_ask_that_fails_is_a_backend_error() {
    let (bad, bad_seen) = model(|_| chooses("Z")).await;
    let (down, down_seen) = model(|_| fails(500, "no".to_string())).await;
    let (v, d) = call(&request(&["x"]), &*finds("small", vec![candidate("vllm", "bad", &bad), candidate("vllm", "down", &down)])).await;
    assert_eq!(v["results"][0]["error"]["code"], "backend_error", "{v}");
    assert_eq!(v["results"][0]["served"]["model"], "bad", "the one that replied");
    assert_eq!(d.units["codes"], json!({"invalid_choice": 0, "deadline": 0, "context_too_small": 0, "backend_error": 1}));
    assert_eq!((bad_seen.asked(), down_seen.asked()), (1, 1));
}

/// An engine that cut the prompt answered another question: its reply is not
/// used, even a listed key, and the next model is asked.
#[tokio::test]
async fn a_reply_to_a_cut_prompt_is_not_an_answer() {
    const CTX: u64 = 4096;
    let (cuts, cuts_seen) = model(|_| replies_having_read(&json!({"choice": "A"}).to_string(), crate::chat_context::cut_length(CTX))).await;
    let (whole, whole_seen) = model(|_| chooses("B")).await;
    crate::chat_context::hold_for_test("node-cuts", "cuts", CTX);
    let long = "x".repeat(decision::MAX_ITEM_TEXT_BYTES);
    let body = request(&[long.as_str()]);
    let small = || candidate("ollama", "cuts", &cuts);
    let (v, _) = call(&body, &*finds("small", vec![small(), candidate("vllm", "whole", &whole)])).await;
    assert_eq!((&v["results"][0]["state"], &v["results"][0]["choice"]), (&json!("done"), &json!("second")), "{v}");
    assert_eq!(v["results"][0]["served"]["model"], "whole");
    assert_eq!((cuts_seen.asked(), whole_seen.asked()), (1, 1));
    assert_eq!(cuts_seen.bodies.lock().unwrap()[0]["options"]["num_ctx"], CTX, "run at the context it was judged by");
    // With no other model the item fails with its own code.
    let (v, d) = call(&body, &*finds("small", vec![small()])).await;
    let item = &v["results"][0];
    assert_eq!((&item["state"], &item["choice"]), (&json!("failed"), &Value::Null), "{v}");
    assert_eq!((&item["error"]["code"], &item["error"]["retry_safe"]), (&json!("context_too_small"), &json!(false)));
    assert_eq!(d.units["codes"], json!({"invalid_choice": 0, "deadline": 0, "context_too_small": 1, "backend_error": 0}));
    // The control: the same model read a short item whole.
    let (v, _) = call(&request(&["short"]), &*finds("small", vec![small()])).await;
    assert_eq!(v["results"][0]["choice"], "first", "{v}");
}

#[test]
fn the_first_token_window_is_a_third_of_the_time_left() {
    for (left, window) in [(60, 10), (30, 10), (9, 3), (2, 1), (0, 1)] {
        assert_eq!(first_token_window(Duration::from_secs(left)), Duration::from_secs(window), "{left} s left");
    }
}

/// A first model that says nothing leaves time for the second. It is noted, so
/// later requests try it last, only when it was given 5 s or more.
#[tokio::test]
async fn a_silent_model_is_failed_over_within_the_calls_time() {
    let noted_after = |timeout_s: u64| async move {
        let (silent, silent_seen) = model(|_| Says { after: Duration::from_secs(120), ..chooses("A") }).await;
        let (good, _) = model(|_| chooses("B")).await;
        let mut body = request(&["x"]);
        body["timeout_s"] = json!(timeout_s);
        let (v, _) = call(&body, &*finds("small", vec![candidate("vllm", "silent", &silent), candidate("vllm", "good", &good)])).await;
        assert_eq!((&v["results"][0]["choice"], &v["results"][0]["served"]["model"]), (&json!("second"), &json!("good")), "{v}");
        assert_eq!(silent_seen.asked(), 1);
        assert!(!classes::recently_stalled(&good, "vllm"));
        classes::recently_stalled(&silent, "vllm")
    };
    // About 2 s and 7 s of silence.
    let (short, long) = tokio::join!(noted_after(6), noted_after(21));
    assert!(!short, "too short a silence to demote the model for others");
    assert!(long, "the stall is noted");
}

/// A model that is down is failed over by the chat path, and is no failure.
#[tokio::test]
async fn a_model_that_is_down_is_failed_over() {
    let (down, _) = model(|_| fails(503, "backend_unreachable".to_string())).await;
    let (up, _) = model(|_| chooses("A")).await;
    let (v, _) = call(&request(&["x"]), &*finds("small", vec![candidate("vllm", "down", &down), candidate("vllm", "up", &up)])).await;
    assert_eq!(v["results"][0]["served"], json!({"model": "up", "class": "small", "fallback": false}), "the class's own second model");
}

#[tokio::test]
async fn the_calls_time_ends_the_unfinished_items_only() {
    let (url, _) = model(|b| Says { after: if text_of(b) == "slow" { Duration::from_secs(50) } else { Duration::ZERO }, ..chooses("A") }).await;
    let mut body = request(&["ok", "slow"]);
    body["timeout_s"] = json!(5);
    let started = Instant::now();
    let (v, d) = call(&body, &*finds("small", vec![candidate("vllm", "m1", &url)])).await;
    assert!(started.elapsed() < Duration::from_secs(40), "the slow item was waited for");
    assert_eq!(v["results"][0]["state"], "done");
    assert_eq!((&v["results"][1]["error"]["code"], &v["results"][1]["error"]["retry_safe"]), (&json!("deadline"), &json!(true)));
    assert_eq!(d.units["codes"]["deadline"], 1);
}

/// An item whose turn comes after the deadline is not sent to a model.
#[tokio::test]
async fn an_item_past_the_deadline_asks_no_model() {
    let (url, seen) = model(|_| Says { after: Duration::from_secs(50), ..chooses("A") }).await;
    let mut body = request(&["a", "b", "c"]);
    body["timeout_s"] = json!(3);
    let gate = Gate::new(1);
    let (v, d) = match call_with(Some(&gate), &body, &*finds("small", vec![candidate("vllm", "m1", &url)])).await {
        Ok(answered) => answered,
        Err(r) => panic!("refused: {}", r.code),
    };
    assert_eq!(d.units["codes"]["deadline"], 3, "{v}");
    // Long enough for a request that was started to arrive.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(seen.asked(), 1, "only the first item reached the model");
    assert_eq!(gate.open.available_permits(), 1);
}

/// A caller that goes away frees the slot its item held.
#[tokio::test]
async fn a_cancelled_call_gives_its_slot_back() {
    let (url, seen) = model(|_| Says { after: Duration::from_secs(50), ..chooses("A") }).await;
    let gate = Gate::new(1);
    let found = finds("small", vec![candidate("vllm", "m1", &url)]);
    let state = state_on(dead_pool()).await;
    let body = request(&["x"]);
    let with_the_model = async {
        while seen.asked() == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(gate.open.available_permits(), 0, "the item holds the slot");
    };
    tokio::select! {
        _ = decide(&state, &body, UsageActor::consumer("tester"), Some(&gate), &*found) => panic!("the call ended by itself"),
        () = with_the_model => {}
    }
    assert_eq!(gate.open.available_permits(), 1);
}

#[tokio::test]
async fn no_more_items_than_slots_are_with_a_model_at_once() {
    let (url, seen) = model(|_| Says { after: Duration::from_millis(40), ..chooses("A") }).await;
    let gate = Gate::new(2);
    let found = finds("small", vec![candidate("vllm", "m1", &url)]);
    let state = state_on(dead_pool()).await;
    let body = request(&["a", "b", "c", "d", "e"]);
    // Two calls share the slots.
    let one = || decide(&state, &body, UsageActor::consumer("tester"), Some(&gate), &*found);
    let (x, y) = tokio::join!(one(), one());
    for d in [x, y] {
        assert_eq!(d.unwrap_or_else(|r| panic!("{}", r.code)).response.counts.done, 5);
    }
    assert_eq!(seen.asked(), 10);
    assert_eq!(seen.most.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn zero_slots_turn_decisions_off() {
    assert!(gate(0).is_none());
    let r = refused(None, &request(&["x"]), &*finds("small", vec![candidate("vllm", "m1", "http://x")])).await;
    assert_eq!((r.status, r.code), (StatusCode::SERVICE_UNAVAILABLE, "decision_disabled"));
    let mut c = crate::config::InferenceConfig::default();
    assert_eq!((c.decision_slots(), DEFAULT_SLOTS), (4, 4));
    for n in [0, 3] {
        c.decision_slots = Some(n);
        assert_eq!(c.decision_slots(), usize::from(n));
    }
}

#[tokio::test]
async fn a_class_nothing_serves_is_refused_as_the_chat_routes_refuse_it() {
    let unknown: Box<Resolve> = Box::new(|_: Arc<AppState>, asked: String| {
        Box::pin(async move { Err(RawChatError::new(StatusCode::NOT_FOUND, raw_chat::MODEL_NOT_FOUND, "at http://100.64.0.7").naming_model(Some(&asked))) }) as Found
    });
    let mut body = request(&["x"]);
    body["model"] = json!("no-such");
    let r = refused(Some(&Gate::new(1)), &body, &*unknown).await;
    assert_eq!((r.status, r.code), (StatusCode::NOT_FOUND, "model_not_found"));
    let v = r.body();
    assert!(v["error"]["message"].as_str().unwrap().contains("'no-such'"), "{v}");
    assert!(v["error"]["ref"].as_str().unwrap().starts_with("ref-"), "{v}");
    assert!(!v.to_string().contains("100.64.0.7"), "{v}");
}

/// A 503 that knows how long to wait says so in `Retry-After`; one that a wait
/// does not help has no such header.
#[tokio::test]
async fn a_503_carries_the_wait_the_chat_path_gave() {
    let busy: Box<Resolve> = Box::new(|_: Arc<AppState>, _: String| {
        Box::pin(async {
            let mut e = RawChatError::new(StatusCode::SERVICE_UNAVAILABLE, "backend_busy", "at http://100.64.0.7");
            e.retry_after = Some(7);
            Err(e)
        }) as Found
    });
    let one = Gate::new(1);
    let off = finds("small", vec![candidate("vllm", "m1", "http://x")]);
    let none = finds("small", Vec::new());
    let cases: [(&str, Option<&Gate>, &Resolve, Option<&str>); 3] = [
        ("backend_busy", Some(&one), &*busy, Some("7")),
        ("decision_disabled", None, &*off, None),
        ("no_constrained_engine", Some(&one), &*none, None),
    ];
    for (code, gate, resolve, wait) in cases {
        let r = refused(gate, &request(&["x"]), resolve).await;
        assert_eq!(r.code, code);
        let resp = r.into_response();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE, "{code}");
        assert_eq!(resp.headers().get(RETRY_AFTER).map(|v| v.to_str().expect("text")), wait, "{code}");
    }
}

#[test]
fn the_body_is_judged_by_size_then_as_json() {
    let blank = |n: usize| Ok(Bytes::from(vec![b' '; n]));
    let r = read(blank(decision::MAX_BODY_BYTES + 1)).expect_err("too large");
    assert_eq!((r.status, r.code), (StatusCode::PAYLOAD_TOO_LARGE, "body_too_large"));
    let r = read(blank(decision::MAX_BODY_BYTES)).expect_err("not json");
    assert_eq!((r.status, r.code), (StatusCode::BAD_REQUEST, "invalid_json"));
    let r = read(Ok(Bytes::from(format!("{{\"{MARKER}\" 1}}")))).expect_err("not json");
    assert!(!r.body().to_string().contains(MARKER), "{}", r.message);
    assert_eq!(read(Ok(Bytes::from_static(b"{}"))).ok(), Some(json!({})));
}

/// What the contract refuses keeps its status, code and words.
#[tokio::test]
async fn a_part_not_served_yet_is_refused_by_name() {
    for (field, v) in [("escalate", json!({})), ("questions", json!([])), ("probabilities", json!(true))] {
        let mut body = request(&["x"]);
        body[field] = v;
        let r = refused(Some(&Gate::new(1)), &body, &*finds("small", Vec::new())).await;
        assert_eq!((r.status, r.code), (StatusCode::BAD_REQUEST, "not_available"), "{field}");
        assert!(r.message.starts_with(&format!("'{field}' ")), "{}", r.message);
    }
}

#[test]
fn the_capability_block_says_what_is_served() {
    let lane = |asked: &str, class: &str| Lane::of(asked, class.to_string(), vec![candidate("vllm", "m1", "http://x")]).expect("a lane");
    let v = capability_of(8, Some(&lane("decision", classes::CHAT_DEFAULT)));
    assert_eq!((&v["available"], &v["state"], &v["fallback"]), (&json!(true), &json!("ready"), &json!(true)));
    assert_eq!(v["models"], json!(["decision", "m1"]));
    assert_eq!(capability_of(8, Some(&lane("decision", "small")))["fallback"], false);
    for (slots, state) in [(8, "none"), (0, "off")] {
        let some = lane("decision", "small");
        let v = capability_of(slots, (slots == 0).then_some(&some));
        assert_eq!((&v["available"], &v["state"], &v["fallback"]), (&json!(false), &json!(state), &Value::Null));
        assert_eq!(v["models"], json!([]));
    }
    for part in ["escalate", "image", "questions", "probabilities"] {
        assert_eq!(v[part], false, "{part}");
    }
}

// ───────────────────────────── the content rule ─────────────────────────────

#[derive(Clone, Default)]
struct Lines(Arc<Mutex<Vec<u8>>>);

impl Lines {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

impl std::io::Write for Lines {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Lines {
    type Writer = Lines;
    fn make_writer(&'a self) -> Lines {
        self.clone()
    }
}

/// Everything logged on this thread until the guard goes. The tests that use
/// it run on one thread, so that is every line of the call.
fn capture() -> (Lines, tracing::subscriber::DefaultGuard) {
    let lines = Lines::default();
    let sub = tracing_subscriber::fmt().with_max_level(tracing::Level::DEBUG).with_writer(lines.clone()).with_ansi(false).finish();
    let guard = tracing::subscriber::set_default(sub);
    (lines, guard)
}

/// A request with the marker in every text of the caller's.
fn marked() -> Value {
    json!({
        "items": [{"id": MARKER, "text": format!("{MARKER} an item")}],
        "spec": {"id": MARKER, "rule": format!("{MARKER} a rule"), "options": [{"id": MARKER, "description": format!("{MARKER} an option")}, {"id": "other"}]},
        "reason": true,
        "timeout_s": 60
    })
}

/// The marked request against models that repeat what they were sent, in each
/// way a backend can, as `(name, the lane, the item's code or "done")`.
async fn marked_lanes() -> Vec<(&'static str, Box<Resolve>, &'static str)> {
    let (unreachable, _) = model(|b| fails(503, format!("backend_unreachable {}", text_of(b)))).await;
    let (busy, _) = model(|b| fails(503, json!({"error": {"code": "backend_busy", "message": text_of(b)}}).to_string())).await;
    let (refuses, _) = model(|b| fails(400, text_of(b))).await;
    let (breaks, _) = model(|b| Says { after: Duration::ZERO, status: 200, body: format!("data: {}\n\n", json!({"error": {"message": text_of(b)}})) }).await;
    let (repeats, _) = model(|b| replies(&text_of(b))).await;
    let (answers, _) = model(|b| replies(&json!({"choice": "A", "reason": text_of(b)}).to_string())).await;
    let c = |url: &str| candidate("vllm", "m1", url);
    vec![
        ("unreachable, then an answer", finds("small", vec![c(&unreachable), c(&answers)]), "done"),
        ("busy, then an answer", finds("small", vec![c(&busy), c(&answers)]), "done"),
        ("breaks mid-answer, then an answer", finds("small", vec![c(&breaks), c(&answers)]), "done"),
        ("repeats the text, then an answer", finds("small", vec![c(&repeats), c(&answers)]), "done"),
        ("refuses", finds("small", vec![c(&refuses)]), "backend_error"),
        ("unreachable alone", finds("small", vec![c(&unreachable)]), "backend_error"),
        ("busy alone", finds("small", vec![c(&busy)]), "backend_error"),
        ("repeats the text alone", finds("small", vec![c(&repeats)]), "invalid_choice"),
    ]
}

fn no_marker_in(lines: &Lines) {
    let log = lines.text();
    // The guard reads the right lines: the failures and the answers are there.
    for line in ["raw_chat_candidate_failed", "raw_chat_candidate_busy", "raw_chat_served", "decision_item_not_answered", "decision_answered", "(text withheld)"] {
        assert!(log.contains(line), "{line} was not captured:\n{log}");
    }
    if let Some(found) = log.lines().find(|l| l.contains(MARKER)) {
        panic!("a log line repeats the caller's text: {found}");
    }
}

/// The content rule for the log and the recorded counts, with no database.
#[tokio::test]
async fn no_item_text_reaches_a_log_line() {
    let lanes = marked_lanes().await;
    let (lines, _guard) = capture();
    for (name, resolve, end) in &lanes {
        let (v, d) = call(&marked(), &**resolve).await;
        let item = &v["results"][0];
        assert_eq!(item["error"]["code"].as_str().or(item["state"].as_str()), Some(*end), "{name}: {v}");
        assert!(!format!("{} {:?}", d.units, d.by).contains(MARKER), "{name}: {}", d.units);
    }
    // What is written after the answer (usage rows) is written by now.
    tokio::time::sleep(Duration::from_millis(500)).await;
    no_marker_in(&lines);
}

/// The content rule through the service-key lane to the audit table: one row
/// per call, and the caller's text in no column and no log line.
#[tokio::test]
async fn no_item_text_reaches_audit_or_logs() {
    let _g = DB_LOCK.lock().await;
    let Some(db) = scratch("decision_marker").await else { return };
    let state = state_on(db.clone()).await;
    let key = Consumer::all("marker-bot");
    let lanes = marked_lanes().await;
    let (lines, _guard) = capture();
    for (name, resolve, end) in &lanes {
        let resp = for_key(&state, &key, EXTERNAL, Ok(marked()), Instant::now(), &**resolve).await;
        assert_eq!(resp.status(), StatusCode::OK, "{name}");
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.expect("body");
        let v: Value = serde_json::from_slice(&bytes).expect("json");
        let item = &v["results"][0];
        assert_eq!(item["error"]["code"].as_str().or(item["state"].as_str()), Some(*end), "{name}: {v}");
    }
    // And a call the contract refuses.
    let mut wrong = marked();
    wrong[MARKER] = json!(MARKER);
    let resp = for_key(&state, &key, EXTERNAL, Ok(wrong), Instant::now(), &*lanes[0].1).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let calls = lanes.len() + 1;
    let mut rows: Vec<String> = Vec::new();
    for _ in 0..100 {
        rows = crate::repo::inference_batches::external_request_rows(&db, "marker-bot").await.expect("rows");
        if rows.len() >= calls {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(rows.len(), calls, "one row per call");
    for row in &rows {
        assert!(!row.contains(MARKER), "{row}");
        let v: Value = serde_json::from_str(row).expect("json");
        assert_eq!((&v["kind"], &v["endpoint"]), (&json!("decision"), &json!(EXTERNAL)), "{row}");
        if v["status_code"] == 200 {
            assert_eq!((&v["units"]["items"], &v["units"]["options"]), (&json!(1), &json!(2)), "{row}");
        } else {
            assert_eq!((&v["status_code"], &v["error"]), (&json!(400), &json!("unknown_field")), "{row}");
        }
    }
    no_marker_in(&lines);
}

// ───────────────────────────── who may call ─────────────────────────────

/// Both service-key handlers ask for the scope before they read the input.
#[test]
fn the_scope_is_asked_for_before_the_body_is_read() {
    let own = crate::test_src::own_code(include_str!("../decisions.rs"));
    let handler = crate::test_src::fn_body(&own, "async fn decisions_external(");
    let asked = handler.find("if !consumer.has_scope(SCOPE)").expect("the decision route does not ask for the scope");
    assert!(asked < handler.find("read(body)").expect("reads the body"));
    assert_eq!(SCOPE, "decision");
    let external = crate::test_src::own_code(include_str!("../external.rs"));
    let typed = crate::test_src::fn_body(&external, "async fn typed_inference(");
    let arm = &typed[typed.find("\"decision\" => {").expect("the typed arm")..];
    let asked = arm.find("if !consumer.has_scope(\"decision\")").expect("the typed arm does not ask for the scope");
    assert!(asked < arm.find("super::decisions::typed(").expect("serves it"));
}

/// Both service-key routes with a key of these scopes already accepted: the
/// real handlers and their body limits, with no key lookup and no database.
async fn accepted(scopes: &[&str]) -> (String, reqwest::Client) {
    let mut key = Consumer::all("tester");
    key.scopes = scopes.iter().map(|s| s.to_string()).collect();
    let app = Router::new()
        .merge(router())
        .merge(crate::routes::external::router())
        .layer(Extension(key))
        .with_state(state_on(dead_pool()).await);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let base = format!("http://{}", listener.local_addr().expect("addr"));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let http = reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(20)).build().expect("client");
    (base, http)
}

async fn posted(at: &(String, reqwest::Client), path: &str, body: Vec<u8>) -> (u16, Value) {
    let resp = at.1.post(format!("{}{path}", at.0)).header("content-type", "application/json").body(body).send().await.expect("an answer");
    let status = resp.status().as_u16();
    (status, serde_json::from_str(&resp.text().await.unwrap_or_default()).unwrap_or(Value::Null))
}

#[test]
fn the_handlers_refuse_a_key_without_the_scope() {
    holding_the_audit_queue(async {
        let without = accepted(&["chat", "embeddings", "rerank", "classify", "mcp"]).await;
        let with = accepted(&["decision"]).await;
        for (path, body) in [(EXTERNAL, b"{}".to_vec()), ("/api/external/inference", typed_body("decision"))] {
            assert_eq!(posted(&without, path, body.clone()).await, (403, lacks("decision")), "{path}");
            // The control: with the scope the same body reaches the contract.
            let (status, v) = posted(&with, path, body).await;
            assert_eq!((status, &v["error"]["code"]), (400, &json!("missing_field")), "{path}: {v}");
        }
    });
}

/// Between the decision limit and the JSON reader's own 2 MiB the typed route
/// answers as the decision route does.
#[test]
fn an_input_over_the_limit_is_413_on_both_service_key_routes() {
    holding_the_audit_queue(async {
        let with = accepted(&["decision"]).await;
        let input = json!({"items": "x".repeat(decision::MAX_BODY_BYTES)});
        let typed = json!({"kind": "decision", "input": input}).to_string().into_bytes();
        assert!(typed.len() < 2 * 1024 * 1024);
        let (status, v) = posted(&with, "/api/external/inference", typed).await;
        assert_eq!((status, &v["error"]["code"]), (413, &json!("body_too_large")), "{v}");
        let over = vec![b' '; decision::MAX_BODY_BYTES + 1];
        let (status, v) = posted(&with, EXTERNAL, over).await;
        assert_eq!((status, &v["error"]["code"]), (413, &json!("body_too_large")), "{v}");
    });
}

#[tokio::test]
async fn the_account_route_needs_an_account() {
    let resp = decisions_user(State(state_on(dead_pool()).await), None, Ok(Bytes::from_static(b"{}"))).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 16).await.expect("body");
    let v: Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!((&v["error"]["code"], &v["error"]["type"]), (&json!("account_required"), &json!("forbidden")), "{v}");
}

struct Up {
    base: String,
    http: reqwest::Client,
    server: tokio::task::JoinHandle<()>,
    seq: AtomicU32,
}

impl Up {
    /// The gateway's real router on a port of its own.
    async fn start(db: &sqlx::PgPool) -> Up {
        let app = crate::routes::build_router(state_on(db.clone()).await);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app.into_make_service_with_connect_info::<std::net::SocketAddr>()).await;
        });
        let http = reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(20)).build().expect("client");
        Up { base: format!("http://{addr}"), http, server, seq: AtomicU32::new(0) }
    }

    async fn post(&self, path: &str, bearer: &str, body: Vec<u8>) -> (u16, Value) {
        let n = self.seq.fetch_add(1, Ordering::Relaxed);
        let resp = self
            .http
            .post(format!("{}{path}", self.base))
            // Each call has its own client address, so the per-address limiter never throttles the test.
            .header("x-forwarded-for", format!("100.64.0.{}", n % 250 + 1))
            .header("content-type", "application/json")
            .bearer_auth(bearer)
            .body(body)
            .send()
            .await
            .unwrap_or_else(|e| panic!("POST {path}: {e}"));
        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();
        (status, serde_json::from_str(&text).unwrap_or(Value::Null))
    }
}

async fn key(db: &sqlx::PgPool, token: &str, scopes: &[&str]) {
    crate::repo::inference_batches::insert_test_key(db, uuid::Uuid::new_v4(), token, &crate::service_keys::sha256_hex(token), scopes).await.expect("key");
    crate::service_keys::invalidate_cache();
}

/// The answer of a caller without the scope, on every lane.
fn lacks(scope: &str) -> Value {
    json!({"error": {"message": format!("service key lacks '{scope}' scope"), "type": "forbidden"}})
}

fn typed_body(kind: &str) -> Vec<u8> {
    json!({"kind": kind, "input": {}}).to_string().into_bytes()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_without_decision_is_403_on_both_service_key_routes() {
    let _g = DB_LOCK.lock().await;
    let Some(db) = scratch("decision_scope").await else { return };
    let up = Up::start(&db).await;
    let (other, holds) = ("nk-decision-test-other", "nk-decision-test-holds");
    key(&db, other, &["chat", "embeddings", "rerank", "classify"]).await;
    key(&db, holds, &["decision"]).await;
    for (path, body) in [(EXTERNAL, b"{}".to_vec()), ("/api/external/inference", typed_body("decision"))] {
        let (status, v) = up.post(path, other, body.clone()).await;
        assert_eq!((status, v), (403, lacks("decision")), "{path}");
        // The control: with the scope the same body reaches the contract.
        let (status, v) = up.post(path, holds, body).await;
        assert_eq!((status, &v["error"]["code"]), (400, &json!("missing_field")), "{path}: {v}");
    }
    let huge = vec![b' '; decision::MAX_BODY_BYTES + 2];
    let (status, v) = up.post(EXTERNAL, holds, huge).await;
    assert_eq!((status, &v["error"]["code"]), (413, &json!("body_too_large")), "{v}");
    up.server.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_with_only_decision_cannot_chat() {
    let _g = DB_LOCK.lock().await;
    let Some(db) = scratch("decision_only").await else { return };
    let up = Up::start(&db).await;
    let holds = "nk-decision-test-only";
    key(&db, holds, &["decision"]).await;
    let chat = json!({"messages": [{"role": "user", "content": "hi"}]}).to_string().into_bytes();
    for path in ["/api/external/chat/completions", "/v1/chat/completions"] {
        let (status, v) = up.post(path, holds, chat.clone()).await;
        assert_eq!((status, v), (403, lacks("chat")), "{path}");
    }
    for (kind, scope) in [("chat", "chat"), ("embedding", "embeddings"), ("rerank", "rerank"), ("classify", "classify")] {
        let (status, v) = up.post("/api/external/inference", holds, typed_body(kind)).await;
        assert_eq!((status, v), (403, lacks(scope)), "{kind}");
    }
    up.server.abort();
}

/// The account route: a person needs no scope, an exchanged add-on token
/// needs `decision`, and `decision` alone opens no chat there.
#[tokio::test(flavor = "multi_thread")]
async fn the_account_route_asks_an_addon_token_for_decision() {
    let _g = DB_LOCK.lock().await;
    let Some(db) = scratch("decision_account").await else { return };
    let up = Up::start(&db).await;
    let who = account(&db, "alice", Role::User).await;
    let claims = crate::auth::scoped_claims(&who.sub, Role::User.as_str(), Role::User.legacy_scopes(), 600, JWT_SECRET).expect("claims");
    let person = crate::auth::sign_hs256(&claims, JWT_SECRET).expect("sign");
    let addon = |scope: &str| crate::auth::mint_addon_jwt("svc:rhaddon", &[scope.to_string()], 600, JWT_SECRET, None).expect("mint");
    let path = "/api/inference/decisions";
    let (status, v) = up.post(path, &addon("chat"), b"{}".to_vec()).await;
    assert_eq!((status, v), (403, lacks("decision")));
    for token in [&person, &addon("decision")] {
        let (status, v) = up.post(path, token, b"{}".to_vec()).await;
        assert_eq!((status, &v["error"]["code"]), (400, &json!("missing_field")), "{v}");
    }
    let (status, v) = up.post("/api/inference", &addon("decision"), b"{}".to_vec()).await;
    assert_eq!((status, v), (403, lacks("chat")));
    up.server.abort();
}
