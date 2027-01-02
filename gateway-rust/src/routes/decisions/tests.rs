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
    paths: Mutex<Vec<String>>,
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
    let app = Router::new().fallback(post(move |uri: axum::http::Uri, Json(body): Json<Value>| {
        let (seen, says) = (kept.clone(), says.clone());
        async move {
            let answer = says(&body);
            seen.paths.lock().unwrap().push(uri.path().to_string());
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

/// A serving decision placement, as the class table hands it over.
fn placed_on(name: &str, url: &str) -> Candidate {
    let mut c = candidate("vllm", name, url);
    c.class_label = classes::DECISION_PLACED.to_string();
    c
}

/// A resolver over these placements and what the chat class `class` holds,
/// through the routing order the live one uses.
fn ordered(placed: Vec<Candidate>, class: &'static str, chat: Vec<Candidate>) -> Box<Resolve> {
    Box::new(move |_: Arc<AppState>, asked: String| {
        let placed = placed.clone();
        let chat: Ordered = Ok((class.to_string(), chat.clone()));
        Box::pin(async move { behind(&asked, placed, async move { chat }).await }) as Found
    })
}

fn names(found: Ordered) -> Vec<String> {
    found.expect("an order").1.into_iter().map(|c| c.model).collect()
}

fn no_chat() -> Ordered {
    Err(RawChatError::new(StatusCode::SERVICE_UNAVAILABLE, "backend_unavailable", "nothing"))
}

/// With a decision placement serving, it answers a call that names no model,
/// and is no fallback; the chat model is asked only when it cannot answer.
#[tokio::test]
async fn a_decision_placement_answers_before_chat() {
    let (small, small_seen) = model(|_| chooses("A")).await;
    let (chat, chat_seen) = model(|_| chooses("B")).await;
    let behind = || vec![candidate("vllm", "chat", &chat)];
    let (v, _) = call(&request(&["x"]), &*ordered(vec![placed_on("small-decider", &small)], classes::CHAT_DEFAULT, behind())).await;
    assert_eq!(v["results"][0]["choice"], "first");
    assert_eq!(v["results"][0]["served"], json!({"model": "small-decider", "class": "decision", "fallback": false}));
    assert_eq!((small_seen.asked(), chat_seen.asked()), (1, 0));
    // It gives an answer outside the list: the chat model is asked, labelled.
    let (wrong, _) = model(|_| chooses("Z")).await;
    let (v, _) = call(&request(&["x"]), &*ordered(vec![placed_on("small-decider", &wrong)], classes::CHAT_DEFAULT, behind())).await;
    assert_eq!(v["results"][0]["served"], json!({"model": "chat", "class": "chat-default", "fallback": true}));
    // It is down: the same.
    let (down, _) = model(|_| fails(503, "backend_unreachable".to_string())).await;
    let (v, _) = call(&request(&["x"]), &*ordered(vec![placed_on("small-decider", &down)], classes::CHAT_DEFAULT, behind())).await;
    assert_eq!(v["results"][0]["served"], json!({"model": "chat", "class": "chat-default", "fallback": true}));
}

/// An answer the chat path does not fail over on (500, 404, 400) leaves the
/// item to the chat model, labelled.
#[tokio::test]
async fn a_placement_that_refuses_leaves_the_item_to_chat() {
    for status in [500, 404, 400] {
        let (small, small_seen) = model(move |_| fails(status, "no".to_string())).await;
        let (chat, chat_seen) = model(|_| chooses("B")).await;
        let resolve = ordered(vec![placed_on("small-decider", &small)], classes::CHAT_DEFAULT, vec![candidate("vllm", "chat", &chat)]);
        let (v, _) = call(&request(&["x"]), &*resolve).await;
        assert_eq!(v["results"][0]["choice"], "second", "{status}: {v}");
        assert_eq!(v["results"][0]["served"], json!({"model": "chat", "class": "chat-default", "fallback": true}), "{status}");
        assert_eq!((small_seen.asked(), chat_seen.asked()), (1, 1), "{status}");
    }
}

/// One engine may hold both models: the chat model is asked there although the
/// decision model on it failed.
#[tokio::test]
async fn a_chat_model_on_the_engine_of_a_failed_placement_is_asked() {
    let (both, seen) = model(|b| if b["model"] == "small-decider" { fails(503, "backend_unreachable".to_string()) } else { chooses("B") }).await;
    let resolve = ordered(vec![placed_on("small-decider", &both)], classes::CHAT_DEFAULT, vec![candidate("vllm", "chat", &both)]);
    let (v, _) = call(&request(&["x"]), &*resolve).await;
    assert_eq!(v["results"][0]["served"], json!({"model": "chat", "class": "chat-default", "fallback": true}), "{v}");
    let asked: Vec<String> = seen.bodies.lock().unwrap().iter().map(|b| b["model"].as_str().unwrap().to_string()).collect();
    assert_eq!(asked, ["small-decider", "chat"]);
}

/// The chat path's end is the item's where no chat model is left behind a
/// placement, or where the prompt was judged against every candidate.
#[tokio::test]
async fn only_the_chat_models_behind_a_placement_are_asked_after_a_failure() {
    let placed = || placed_on("small-decider", "http://a");
    let chat = || candidate("vllm", "chat", "http://b");
    let left = |of: &[Candidate], failure: Failure| -> Vec<String> { behind_the_placed(of, failure).iter().map(|c| c.model.clone()).collect() };
    assert_eq!(left(&[placed(), placed(), chat(), placed()], Failure::BackendRefused), ["chat", "small-decider"]);
    assert_eq!(left(&[placed(), chat()], Failure::Backend), ["chat"]);
    for (of, failure) in [
        (vec![placed(), chat()], Failure::ContextTooSmall),
        (vec![placed(), placed()], Failure::Backend),
        (vec![chat(), placed()], Failure::BackendRefused),
        (vec![], Failure::Backend),
    ] {
        assert!(left(&of, failure).is_empty(), "{failure:?} {of:?}");
    }
    // Both turn the request down: the caller's to change, not to send again.
    let (no, seen) = model(|_| fails(400, "no".to_string())).await;
    let (v, _) = call(&request(&["x"]), &*ordered(vec![placed_on("small-decider", &no)], classes::CHAT_DEFAULT, vec![candidate("vllm", "chat", &no)])).await;
    assert_eq!((&v["results"][0]["error"]["code"], &v["results"][0]["error"]["retry_safe"]), (&json!("backend_error"), &json!(false)), "{v}");
    assert_eq!(seen.asked(), 2, "each once");
}

// ───────────────────────────── a decider ─────────────────────────────

/// A serving decider, as the class table hands it over.
fn decider_on(url: &str) -> Candidate {
    let mut c = candidate("decider", "rh-decider-model", url);
    c.class_label = classes::DECISION_PLACED.to_string();
    c
}

/// What the node agent answers for a decider: its choice, and how probable it
/// finds `first` and `second`.
fn picks(choice: &str, first: f64, second: f64) -> Says {
    let reply = json!({
        "choice": choice,
        "probabilities": [{"id": "first", "p": first}, {"id": "second", "p": second}],
        "usage": {"prompt_tokens": 20, "completion_tokens": 1}
    });
    fails(200, reply.to_string())
}

/// The request of two options, asking for a probability per option.
fn with_probabilities() -> Value {
    let mut body = request(&["x"]);
    body["probabilities"] = json!(true);
    body
}

/// A placed decider answers a call that names no model, on its own route and
/// with its confidence; the chat model behind it is not asked.
#[tokio::test]
async fn a_placed_decider_answers_first_and_natively() {
    let (url, seen) = model(|_| picks("second", 0.2, 0.6)).await;
    let (chat, chat_seen) = model(|_| chooses("A")).await;
    let resolve = ordered(vec![decider_on(&url)], classes::CHAT_DEFAULT, vec![candidate("vllm", "chat", &chat)]);
    let (v, d) = call(&with_probabilities(), &*resolve).await;
    let item = &v["results"][0];
    assert_eq!((&item["state"], &item["choice"], &item["confidence_source"]), (&json!("done"), &json!("second"), &json!("native")), "{v}");
    let near = |v: &Value, want: f64| (v.as_f64().expect("a number") - want).abs() < 1e-9;
    assert!(near(&item["confidence"], 0.75), "a share of the listed options: {v}");
    assert_eq!((&item["probabilities"][0]["id"], &item["probabilities"][1]["id"]), (&json!("first"), &json!("second")));
    assert!(near(&item["probabilities"][0]["p"], 0.25) && near(&item["probabilities"][1]["p"], 0.75), "{v}");
    assert_eq!(item["served"], json!({"model": "rh-decider-model", "class": "decision", "fallback": false}));
    assert_eq!(v["usage"], json!({"prompt_tokens": 20, "completion_tokens": 1}));
    assert_eq!(d.by, Some(("rh-decider-model".to_string(), "decider".to_string())));
    assert_eq!(*seen.paths.lock().unwrap(), ["/decide"]);
    assert_eq!(
        *seen.bodies.lock().unwrap(),
        [json!({"model": "rh-decider-model", "text": "x", "rule": "Pick one.", "options": [{"id": "first"}, {"id": "second", "description": "the other"}]})]
    );
    assert_eq!(chat_seen.asked(), 0);
    // Not asked for: the confidence is there and the list is not.
    let (v, _) = call(&request(&["x"]), &*resolve).await;
    assert!(near(&v["results"][0]["confidence"], 0.75) && v["results"][0].get("probabilities").is_none(), "{v}");
}

/// Whatever way a decider fails, the chat model answers, labelled, with no
/// confidence and no probabilities, and each was asked once on its own route.
#[tokio::test]
async fn a_decider_that_fails_leaves_the_item_to_chat() {
    let mut cases: Vec<(String, Says)> = [400, 404, 413, 429, 500, 502, 503, 504].into_iter().map(|s| (s.to_string(), fails(s, "no".to_string()))).collect();
    cases.push(("not JSON".to_string(), fails(200, "no".to_string())));
    cases.push(("an unlisted option".to_string(), picks("other", 0.5, 0.5)));
    cases.push(("no probabilities".to_string(), fails(200, json!({"choice": "first"}).to_string())));
    // Usable but for its size.
    let rows = json!([{"id": "first", "p": 1.0}, {"id": "second", "p": 0.0}]);
    cases.push(("over the size read".to_string(), fails(200, json!({"choice": "first", "probabilities": rows, "x": "x".repeat(MAX_NATIVE_REPLY)}).to_string())));
    for (case, says) in cases {
        let (status, said) = (says.status, says.body);
        let (url, seen) = model(move |_| fails(status, said.clone())).await;
        let (chat, chat_seen) = model(|_| chooses("B")).await;
        let resolve = ordered(vec![decider_on(&url)], classes::CHAT_DEFAULT, vec![candidate("vllm", "chat", &chat)]);
        let (v, _) = call(&with_probabilities(), &*resolve).await;
        let item = &v["results"][0];
        assert_eq!(item["choice"], "second", "{case}: {v}");
        assert_eq!((&item["confidence"], &item["confidence_source"]), (&Value::Null, &json!("none")), "{case}");
        assert!(item.get("probabilities").is_none(), "{case}: {v}");
        assert_eq!(item["served"], json!({"model": "chat", "class": "chat-default", "fallback": true}), "{case}");
        assert_eq!(*seen.paths.lock().unwrap(), ["/decide"], "{case}");
        assert_eq!(*chat_seen.paths.lock().unwrap(), ["/v1/chat/completions"], "{case}");
    }
}

/// With no model behind it, a decider's failure is the item's, by its code;
/// never an option.
#[tokio::test]
async fn a_lone_deciders_failure_is_the_items() {
    for (case, says, code, again) in [
        ("an unlisted option", picks("other", 0.5, 0.5), "invalid_choice", false),
        ("a listed option with no probability", fails(200, json!({"choice": "first", "probabilities": [{"id": "first", "p": 1.0}]}).to_string()), "invalid_choice", false),
        ("not JSON", fails(200, "first".to_string()), "backend_error", true),
        ("turned down", fails(400, "no".to_string()), "backend_error", false),
        ("no such route", fails(404, "no".to_string()), "backend_error", true),
        ("too long", fails(413, "no".to_string()), "context_too_small", false),
        ("busy", fails(429, "no".to_string()), "backend_error", true),
        ("loading", fails(503, "no".to_string()), "backend_error", true),
    ] {
        let (status, said) = (says.status, says.body);
        let (url, seen) = model(move |_| fails(status, said.clone())).await;
        let (v, _) = call(&request(&["x"]), &*ordered(vec![decider_on(&url)], classes::CHAT_DEFAULT, Vec::new())).await;
        let item = &v["results"][0];
        assert_eq!((&item["state"], &item["choice"], &item["confidence"]), (&json!("failed"), &Value::Null, &Value::Null), "{case}: {v}");
        assert_eq!((&item["error"]["code"], &item["error"]["retry_safe"]), (&json!(code), &json!(again)), "{case}: {v}");
        assert_eq!(seen.asked(), 1, "{case}");
    }
    // One that says nothing is ended by the call's time.
    let (url, _) = model(|_| Says { after: Duration::from_secs(50), ..picks("first", 1.0, 0.0) }).await;
    let mut body = request(&["x"]);
    body["timeout_s"] = json!(1);
    let (v, _) = call(&body, &*ordered(vec![decider_on(&url)], classes::CHAT_DEFAULT, Vec::new())).await;
    assert_eq!((&v["results"][0]["error"]["code"], &v["results"][0]["choice"]), (&json!("deadline"), &Value::Null), "{v}");
}

/// A silent decider leaves time for the chat model, and is noted so the next
/// calls ask it last, when its silence was long enough to say so.
#[tokio::test]
async fn a_silent_decider_is_passed_over_within_the_calls_time() {
    let noted_after = |timeout_s: u64| async move {
        let (silent, _) = model(|_| Says { after: Duration::from_secs(120), ..picks("first", 1.0, 0.0) }).await;
        let (chat, _) = model(|_| chooses("B")).await;
        let mut body = request(&["x"]);
        body["timeout_s"] = json!(timeout_s);
        let (v, _) = call(&body, &*ordered(vec![decider_on(&silent)], classes::CHAT_DEFAULT, vec![candidate("vllm", "chat", &chat)])).await;
        assert_eq!((&v["results"][0]["choice"], &v["results"][0]["served"]["fallback"]), (&json!("second"), &json!(true)), "{v}");
        classes::recently_stalled(&silent, "decider")
    };
    // About 2 s and 7 s of silence.
    let (short, long) = tokio::join!(noted_after(6), noted_after(21));
    assert!(!short && long, "{short} {long}");
}

/// A decider goes before the other placements, whatever their ranking; one
/// that stalled goes last with them.
#[test]
fn a_decider_is_asked_before_the_other_placements() {
    let placed = || vec![placed_on("small-decider", "http://a"), decider_on("http://b")];
    let chat = || -> Ordered { Ok((classes::CHAT_DEFAULT.to_string(), vec![candidate("vllm", "own", "http://c")])) };
    assert_eq!(names(in_order("decision", placed(), chat(), &|_| false)), ["rh-decider-model", "small-decider", "own"]);
    assert_eq!(names(in_order("decision", placed(), chat(), &|c| c.url == "http://b")), ["small-decider", "own", "rh-decider-model"]);
}

/// The chat path is given the models around a decider and never the decider,
/// wherever it stands in the order.
#[tokio::test]
async fn a_decider_behind_a_chat_model_is_still_asked_natively() {
    for status in [500, 503] {
        let (down, down_seen) = model(move |_| fails(status, "backend_unreachable".to_string())).await;
        let (url, seen) = model(|_| picks("first", 0.5, 0.5)).await;
        let (v, _) = call(&request(&["x"]), &*finds("decision", vec![candidate("vllm", "down", &down), decider_on(&url)])).await;
        assert_eq!((&v["results"][0]["choice"], &v["results"][0]["confidence"]), (&json!("first"), &json!(0.5)), "{status}: {v}");
        assert_eq!(*seen.paths.lock().unwrap(), ["/decide"], "{status}");
        assert!(down_seen.paths.lock().unwrap().iter().all(|p| p == "/v1/chat/completions"), "{status}");
    }
}

/// Asking for probabilities is refused where no decider serves what the call
/// asks for, and no model is asked.
#[tokio::test]
async fn probabilities_need_a_decider() {
    let (chat, seen) = model(|_| chooses("A")).await;
    let (url, decider_seen) = model(|_| picks("first", 0.5, 0.5)).await;
    let chat_model = || vec![candidate("vllm", "chat", &chat)];
    let gate = Gate::new(1);
    let mut named = with_probabilities();
    named["model"] = json!("small");
    for (case, gate, body, resolve) in [
        ("chat alone", Some(&gate), with_probabilities(), ordered(Vec::new(), classes::CHAT_DEFAULT, chat_model())),
        ("a placement that is no decider", Some(&gate), with_probabilities(), ordered(vec![placed_on("small-decider", &chat)], classes::CHAT_DEFAULT, chat_model())),
        ("a chat class by name", Some(&gate), named, ordered(vec![decider_on(&url)], "small", chat_model())),
        ("decisions off", None, with_probabilities(), ordered(Vec::new(), classes::CHAT_DEFAULT, chat_model())),
    ] {
        let r = refused(gate, &body, &*resolve).await;
        assert_eq!((r.status, r.code), (StatusCode::BAD_REQUEST, "not_available"), "{case}");
        assert!(r.message.starts_with("'probabilities' "), "{case}: {}", r.message);
    }
    assert_eq!((seen.asked(), decider_seen.asked()), (0, 0));
    // The decider by its own name gives them.
    let mut own = with_probabilities();
    own["model"] = json!("rh-decider-model");
    let (v, _) = call(&own, &*ordered(vec![decider_on(&url)], classes::CHAT_DEFAULT, chat_model())).await;
    assert_eq!(v["results"][0]["probabilities"], json!([{"id": "first", "p": 0.5}, {"id": "second", "p": 0.5}]), "{v}");
}

#[test]
fn the_capability_block_says_when_a_decider_answers() {
    let lane = |c: Vec<Candidate>| Lane::of("decision", classes::CHAT_DEFAULT.to_string(), c).expect("a lane");
    let chat = || candidate("vllm", "m1", "http://x");
    for (case, c, method, probabilities) in [
        ("first", vec![decider_on("http://a"), chat()], "native", true),
        ("behind a chat model", vec![chat(), decider_on("http://a")], "chat-structured", true),
        ("none", vec![placed_on("small-decider", "http://a"), chat()], "chat-structured", false),
    ] {
        let v = capability_of(4, Some(&lane(c)), false);
        assert_eq!((&v["method"], &v["probabilities"]), (&json!(method), &json!(probabilities)), "{case}");
        assert_eq!(v["models"], json!(["decision", "m1"]), "{case}");
    }
    let v = capability_of(0, Some(&lane(vec![decider_on("http://a")])), true);
    assert_eq!((&v["method"], &v["probabilities"]), (&json!("chat-structured"), &json!(false)), "decisions are off");
}

/// The content rule on the decider's route: what its node agent says is in no
/// log line and no error.
#[tokio::test]
async fn a_deciders_words_reach_no_log_line() {
    let said = |b: &Value| b["text"].as_str().unwrap_or_default().to_string();
    let (refuses, _) = model(move |b| fails(503, said(b))).await;
    let (garbles, _) = model(move |b| fails(200, said(b))).await;
    let (strays, _) = model(move |b| fails(200, json!({"choice": said(b), "probabilities": [{"id": said(b), "p": 1.0}]}).to_string())).await;
    let (lines, _guard) = capture();
    for url in [&refuses, &garbles, &strays] {
        let (v, _) = call(&marked(), &*ordered(vec![decider_on(url)], classes::CHAT_DEFAULT, Vec::new())).await;
        assert_eq!(v["results"][0]["state"], "failed", "{v}");
        assert!(!v["results"][0]["error"].to_string().contains(MARKER), "{v}");
    }
    let log = lines.text();
    assert_eq!(log.matches("decision_decider_not_answered").count(), 2, "{log}");
    assert!(!log.contains(MARKER), "{log}");
}

/// With none serving, the chat class answers as it did and says so; with no
/// chat model either, its refusal stands.
#[tokio::test]
async fn no_decision_placement_falls_back_and_says_so() {
    let (chat, _) = model(|_| chooses("B")).await;
    let (v, _) = call(&request(&["x"]), &*ordered(Vec::new(), classes::CHAT_DEFAULT, vec![candidate("vllm", "chat", &chat)])).await;
    assert_eq!(v["results"][0]["choice"], "second");
    assert_eq!(v["results"][0]["served"], json!({"model": "chat", "class": "chat-default", "fallback": true}));
    assert!(in_order("decision", Vec::new(), no_chat(), &|_| false).is_err());
}

/// A placement on a draining card is passed over: the other placement comes
/// first, then the class's own chat model, then the mesh. With no other
/// placement the chat model answers, labelled.
#[test]
fn a_draining_placement_is_passed_over_in_the_order() {
    const CARD: &str = "decision-order-drain";
    let node = |id: &str, ip: &str, model: &str| {
        let record = json!({
            "id": id, "ip_address": ip, "last_heartbeat": 1000.0, "vram_gb": 12.0,
            "lanes": [{"backend": "vllm", "model": model, "role": "decision", "state": "serving", "reason": ""}]
        });
        classes::node_facts_from_kv(id, &record, &[], 1001.0)
    };
    let nodes = [node(CARD, "100.64.0.1", "on-the-card"), node("node-other", "100.64.0.2", "elsewhere")];
    let row = |id: &str, model: &str| (id.to_string(), "vllm".to_string(), Some(model.to_string()), classes::DECISION_ROLE.to_string());
    let both = [row(CARD, "on-the-card"), row("node-other", "elsewhere")];
    let order = |rows: &[classes::PlacementRow]| {
        let pool = classes::decision_pool(&nodes, rows, &|_| 0, &|_| false);
        let chat = vec![candidate("vllm", "own", "http://c"), stand_in(candidate("vllm", "mesh", "http://d"))];
        in_order("decision", pool.serving, Ok((classes::CHAT_DEFAULT.to_string(), chat)), &|_| false)
    };
    let before = names(order(&both));
    classes::set_node_draining(CARD, true);
    let (during, alone) = (names(order(&both)), order(&both[..1]));
    classes::set_node_draining(CARD, false);
    assert_eq!(before.len(), 4, "both placements serve: {before:?}");
    assert_eq!(during, ["elsewhere", "own", "mesh"]);
    let (class, left) = alone.expect("an order");
    let lane = Lane::of("decision", class, left).expect("a lane");
    assert_eq!(lane.candidates.iter().map(|c| c.model.as_str()).collect::<Vec<_>>(), ["own", "mesh"]);
    assert!(lane.served("own", Some(&lane.candidates[0])).fallback);
}

/// A decision placement that stalled is not asked first again: the chat model
/// answers the next call, and the placement is asked when no other can answer.
#[tokio::test]
async fn a_decision_placement_that_stalled_goes_behind_the_chat_models() {
    let (small, small_seen) = model(|_| chooses("A")).await;
    let (chat, chat_seen) = model(|_| chooses("B")).await;
    classes::note_stall(&small, "vllm");
    let placed = || vec![placed_on("small-decider", &small)];
    let (v, _) = call(&request(&["x"]), &*ordered(placed(), classes::CHAT_DEFAULT, vec![candidate("vllm", "chat", &chat)])).await;
    assert_eq!(v["results"][0]["served"], json!({"model": "chat", "class": "chat-default", "fallback": true}));
    assert_eq!((small_seen.asked(), chat_seen.asked()), (0, 1));
    let (v, _) = call(&request(&["x"]), &*ordered(placed(), classes::CHAT_DEFAULT, Vec::new())).await;
    assert_eq!(v["results"][0]["served"], json!({"model": "small-decider", "class": "decision", "fallback": false}));
}

/// The stalled one goes behind the whole chat class, stand-ins too; the other
/// placements keep their place.
#[test]
fn only_the_stalled_placement_moves() {
    let placed = || vec![placed_on("stuck", "http://a"), placed_on("ready", "http://b")];
    let chat = |own: Candidate| -> Ordered { Ok((classes::CHAT_DEFAULT.to_string(), vec![own, stand_in(candidate("vllm", "mesh", "http://d"))])) };
    let stuck = |c: &Candidate| c.url == "http://a";
    let own = || candidate("vllm", "own", "http://c");
    assert_eq!(names(in_order("decision", placed(), chat(own()), &stuck)), ["ready", "own", "mesh", "stuck"]);
    assert_eq!(names(in_order("stuck", placed(), chat(own()), &stuck)), ["own", "ready", "mesh", "stuck"], "by its name as well");
    assert_eq!(names(in_order("decision", placed(), no_chat(), &stuck)), ["ready", "stuck"]);
    // Placed for chat too, it keeps the place chat gave it and is no fallback.
    let (class, order) = in_order("decision", placed(), chat(candidate("vllm", "stuck", "http://a")), &stuck).expect("an order");
    let lane = Lane::of("decision", class, order).expect("a lane");
    assert_eq!(lane.candidates.iter().map(|c| c.model.as_str()).collect::<Vec<_>>(), ["ready", "stuck", "mesh"]);
    assert!(!lane.served("stuck", Some(&lane.candidates[1])).fallback);
}

/// A call a placement can answer waits [`BEHIND_WAIT`] for the chat class and
/// no longer; one that names a class waits for that class.
#[tokio::test(start_paused = true)]
async fn a_slow_chat_class_holds_only_the_calls_that_need_it() {
    let slow = |after: Duration| async move {
        tokio::time::sleep(after).await;
        let found: Ordered = Ok(("small".to_string(), vec![candidate("vllm", "own", "http://c")]));
        found
    };
    let placed = || vec![placed_on("small-decider", "http://a")];
    let long = Duration::from_secs(20);
    for (asked, after, waited, order) in [
        ("decision", long, BEHIND_WAIT, &["small-decider"][..]),
        ("small-decider", long, BEHIND_WAIT, &["small-decider"][..]),
        ("decision", BEHIND_WAIT / 2, BEHIND_WAIT / 2, &["small-decider", "own"][..]),
        ("small", long, long, &["own", "small-decider"][..]),
    ] {
        let from = tokio::time::Instant::now();
        assert_eq!(names(behind(asked, placed(), slow(after)).await), order, "{asked} {after:?}");
        let took = from.elapsed();
        assert!(took >= waited && took < waited + Duration::from_millis(100), "{asked} {after:?}: {took:?}");
    }
    assert_eq!(names(behind("decision", Vec::new(), slow(long)).await), ["own"], "with none placed the chat class is waited for");
    // A placement that stalled is no reason to go without the chat models; one
    // more that did not stall is.
    classes::note_stall("http://stalled-before-behind", "vllm");
    let stuck = || placed_on("stuck", "http://stalled-before-behind");
    let from = tokio::time::Instant::now();
    assert_eq!(names(behind("decision", vec![stuck()], slow(long)).await), ["own", "stuck"]);
    assert!(from.elapsed() >= long);
    let (lines, _guard) = capture();
    let from = tokio::time::Instant::now();
    assert_eq!(names(behind("decision", vec![stuck(), placed_on("small-decider", "http://a")], slow(long)).await), ["small-decider", "stuck"]);
    assert!(from.elapsed() < long);
    assert_eq!(lines.text().matches("decision_chat_models_left_out").count(), 1, "{}", lines.text());
}

/// The capabilities keep what the placements say while the chat class is slow
/// to answer.
#[tokio::test(start_paused = true)]
async fn a_slow_chat_class_does_not_hide_the_placements() {
    async fn never() -> Ordered {
        std::future::pending().await
    }
    let from = tokio::time::Instant::now();
    let waiting = DecisionPool { serving: Vec::new(), waiting: vec![("node-a".to_string(), "small-decider".to_string(), "lane loading".to_string())] };
    let lane = answering_now(waiting.serving.clone(), never()).await;
    assert!(lane.is_none());
    assert_eq!(placement_of(Some(&waiting), lane.as_ref(), true)["state"], "not_serving");
    assert!(from.elapsed() < CAPABILITY_WAIT + Duration::from_millis(100));
    // One that stalled waits for the chat class in a call, and serves still.
    classes::note_stall("http://stalled-before-capability", "vllm");
    let pool = DecisionPool { serving: vec![placed_on("small-decider", "http://stalled-before-capability")], waiting: Vec::new() };
    let lane = answering_now(pool.serving.clone(), never()).await;
    assert_eq!(placement_of(Some(&pool), lane.as_ref(), true), json!({"state": "ready"}));
}

/// The order, by what the call names. A trailing `~` marks an answer that is
/// labelled a fallback.
#[test]
fn a_named_class_goes_first_and_the_decision_placements_follow_it() {
    let order = |asked: &str, chat: Ordered| -> Vec<String> {
        let placed = vec![placed_on("small-decider:4b", "http://a"), placed_on("other-decider", "http://b")];
        let (class, candidates) = in_order(asked, placed, chat, &|_| false).expect("an order");
        let lane = Lane::of(asked, class, candidates).expect("a lane");
        lane.candidates.iter().map(|c| format!("{}{}", c.model, if lane.served(&c.model, Some(c)).fallback { "~" } else { "" })).collect()
    };
    let chat = |class: &str| -> Ordered { Ok((class.to_string(), vec![candidate("vllm", "own", "http://c"), stand_in(candidate("vllm", "mesh", "http://d"))])) };
    // The purpose: every placement, then the default class, which stands in.
    assert_eq!(order("decision", chat(classes::CHAT_DEFAULT)), ["small-decider:4b", "other-decider", "own~", "mesh~"]);
    // The operator pointed the purpose at a class: its own models are no fallback.
    assert_eq!(order("decision", chat("small")), ["small-decider:4b", "other-decider", "own", "mesh~"]);
    // A named class wins; the placements come before the rest of the mesh.
    assert_eq!(order("small", chat("small")), ["own", "small-decider:4b~", "other-decider~", "mesh~"]);
    // A placement's own model by name is that placement.
    assert_eq!(order("Small-Decider:4b", chat("small")), ["small-decider:4b", "own", "other-decider~", "mesh~"]);
    // No chat model anywhere: the placements answer alone.
    assert_eq!(order("decision", no_chat()), ["small-decider:4b", "other-decider"]);
    // One model placed for both roles is asked once.
    let both = Ok((classes::CHAT_DEFAULT.to_string(), vec![candidate("vllm", "other-decider", "http://b")]));
    assert_eq!(order("decision", both), ["small-decider:4b", "other-decider"]);
}

/// The live resolver reads the placements and orders them with the chat class.
#[test]
fn the_live_resolver_and_the_capabilities_read_the_placements() {
    let own = crate::test_src::own_code(include_str!("../decisions.rs"));
    let live = crate::test_src::fn_body(&own, "fn live(");
    assert!(live.contains("placed(&state).await") && live.contains("find(&state, &asked,"), "{live}");
    assert!(crate::test_src::fn_body(&own, "async fn placed(").contains("classes::load_decision_pool(state)"));
    assert!(crate::test_src::fn_body(&own, "async fn find(").contains("behind(asked, placed, chat_class(state, asked))"));
    let block = crate::test_src::fn_body(&own, "async fn capability(");
    assert!(block.contains("timeout(CAPABILITY_WAIT, placed(state))") && block.contains("answering_now(serving, chat_class(state, decision::DEFAULT_CLASS))"), "{block}");
    assert!(block.contains("block[\"placement\"] = placement_of("), "{block}");
    let external = crate::test_src::own_code(include_str!("../external.rs"));
    let handler = crate::test_src::fn_body(&external, "async fn capabilities(");
    assert!(handler.contains("sees_placements(consumer.as_deref(), requester.as_deref())") && handler.contains("capability(&state, named)"), "{handler}");
}

/// Who reads the names of the nodes and models placed for decisions, and what
/// everyone else reads in their place.
#[test]
fn only_a_decision_caller_or_an_operator_reads_the_placements_names() {
    let key = |scope: &str, bound: Option<Role>| {
        let mut k = Consumer::all("tester");
        k.scopes = vec![scope.to_string()];
        k.user_role = bound;
        k
    };
    for (scope, bound, sees) in [
        ("chat", None, false),
        ("chat", Some(Role::User), false),
        ("chat", Some(Role::Operator), true),
        ("chat", Some(Role::Admin), true),
        ("decision", None, true),
    ] {
        assert_eq!(sees_placements(Some(&key(scope, bound)), None), sees, "{scope} {bound:?}");
    }
    let login = |role: Role| RequesterCtx { sub: "alice".to_string(), scopes: Vec::new(), role, harness: None, act: None };
    // An add-on's exchanged token: the key's scopes and a User context.
    assert!(!sees_placements(Some(&key("chat", None)), Some(&login(Role::User))));
    assert!(sees_placements(Some(&key("chat", None)), Some(&login(Role::Operator))));
    assert!(!sees_placements(None, None));

    let waiting = |node: &str| (node.to_string(), "small-decider".to_string(), "lane loading".to_string());
    let chat = candidate("vllm", "m1", "http://x");
    let lane = |c: Vec<Candidate>| Lane::of("decision", classes::CHAT_DEFAULT.to_string(), c).expect("a lane");
    let pool = DecisionPool { serving: Vec::new(), waiting: vec![waiting("node-b"), waiting("node-a")] };
    let v = placement_of(Some(&pool), Some(&lane(vec![chat.clone()])), false);
    let reason = v["reason"].as_str().unwrap();
    assert!(v["state"] == "not_serving" && reason.starts_with("placed on 2 nodes, not serving") && !reason.contains("node-"), "{reason}");
    let one = DecisionPool { serving: Vec::new(), waiting: vec![waiting("node-a")] };
    assert!(placement_of(Some(&one), None, false)["reason"].as_str().unwrap().starts_with("placed on 1 node, not serving"));
    let both = lane(vec![placed_on("small-decider", "http://a"), chat]);
    assert_eq!(capability_of(8, Some(&both), true)["models"], json!(["decision", "small-decider", "m1"]));
    let v = capability_of(8, Some(&both), false);
    assert_eq!((&v["models"], &v["available"], &v["fallback"]), (&json!(["decision", "m1"]), &json!(true), &json!(false)));
}

/// The capabilities say whether a placed model serves, and name nodes only.
#[test]
fn the_capability_block_says_whether_a_placement_serves() {
    let waiting = |node: &str| (node.to_string(), "small-decider".to_string(), "heartbeat 901s old".to_string());
    let chat = Lane::of("decision", classes::CHAT_DEFAULT.to_string(), vec![candidate("vllm", "m1", "http://x")]).expect("a lane");
    let serving = placed_on("small-decider", "http://a");
    let both = Lane::of("decision", classes::CHAT_DEFAULT.to_string(), vec![serving.clone(), candidate("vllm", "m1", "http://x")]).expect("a lane");
    assert_eq!(capability_of(8, Some(&both), true)["fallback"], false, "the placement would answer");

    let pool = DecisionPool { serving: vec![serving], waiting: vec![waiting("node-b")] };
    assert_eq!(placement_of(Some(&pool), Some(&both), true), json!({"state": "ready"}));
    let pool = DecisionPool { serving: Vec::new(), waiting: vec![waiting("node-b"), waiting("node-a"), waiting("node-b")] };
    for (lane, now) in [(Some(&chat), "a call now is answered by a chat model"), (None, "no model answers a call now")] {
        let v = placement_of(Some(&pool), lane, true);
        assert_eq!(v["state"], "not_serving");
        let reason = v["reason"].as_str().unwrap();
        assert!(reason.starts_with("placed on node-a, node-b, not serving") && reason.ends_with(now), "{reason}");
    }
    assert_eq!(placement_of(Some(&DecisionPool::default()), Some(&chat), true)["state"], "none");
    assert_eq!(placement_of(None, Some(&chat), true)["state"], "unknown");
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
    let v = capability_of(8, Some(&lane("decision", classes::CHAT_DEFAULT)), true);
    assert_eq!((&v["available"], &v["state"], &v["fallback"]), (&json!(true), &json!("ready"), &json!(true)));
    assert_eq!(v["models"], json!(["decision", "m1"]));
    assert_eq!(capability_of(8, Some(&lane("decision", "small")), true)["fallback"], false);
    for (slots, state) in [(8, "none"), (0, "off")] {
        let some = lane("decision", "small");
        let v = capability_of(slots, (slots == 0).then_some(&some), true);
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

/// vLLM turning a prompt down as longer than its context, in its own words,
/// with the item's text after them.
fn too_long_for_vllm(b: &Value) -> Says {
    let message = format!("This model's maximum context length is 4096 tokens. However, you requested 11621 tokens: {}", text_of(b));
    fails(400, json!({"object": "error", "message": message, "type": "BadRequestError", "param": null, "code": 400}).to_string())
}

/// An item too long for the placement and for the chat model behind it: each
/// is asked once, the item fails with its own code and is not to be sent again
/// as it is, the other items are answered, and no log line holds its text.
#[tokio::test]
async fn an_item_too_long_for_every_model_fails_alone() {
    let long = |b: &Value| text_of(b).contains(MARKER);
    let (small, small_seen) = model(move |b| if long(b) { too_long_for_vllm(b) } else { chooses("A") }).await;
    let (chat, chat_seen) = model(move |b| if long(b) { too_long_for_vllm(b) } else { chooses("B") }).await;
    let text = format!("{MARKER} {}", "x".repeat(4000));
    let body = request(&["one", text.as_str(), "three"]);
    let resolve = ordered(vec![placed_on("small-decider", &small)], classes::CHAT_DEFAULT, vec![candidate("vllm", "chat", &chat)]);
    let (lines, _guard) = capture();
    let (v, d) = call(&body, &*resolve).await;
    assert_eq!(v["counts"], json!({"total": 3, "done": 2, "failed": 1}), "{v}");
    let item = &v["results"][1];
    assert_eq!((&item["error"]["code"], &item["error"]["retry_safe"]), (&json!("context_too_small"), &json!(false)), "{v}");
    for i in [0, 2] {
        assert_eq!(v["results"][i]["served"], json!({"model": "small-decider", "class": "decision", "fallback": false}), "{v}");
    }
    assert_eq!(d.units["codes"], json!({"invalid_choice": 0, "deadline": 0, "context_too_small": 1, "backend_error": 0}));
    assert_eq!((small_seen.asked(), chat_seen.asked()), (3, 1), "the chat model is asked for the long item, once");
    // What is written after the answer is written by now.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let log = lines.text();
    for line in ["raw_chat_candidate_failed", "decision_item_not_answered", "(text withheld)"] {
        assert!(log.contains(line), "{line} was not captured:\n{log}");
    }
    assert!(!log.contains(MARKER), "a log line repeats the item's text:\n{log}");
}

/// Too long for the placement only: a chat model with the room answers it, and
/// one that is down leaves the item to be sent again, since it may have the
/// room.
#[tokio::test]
async fn an_item_too_long_for_the_placement_is_the_chat_models() {
    let (small, _) = model(too_long_for_vllm).await;
    let asked = |chat: String| {
        let resolve = ordered(vec![placed_on("small-decider", &small)], classes::CHAT_DEFAULT, vec![candidate("vllm", "chat", &chat)]);
        async move { call(&request(&["x"]), &*resolve).await.0 }
    };
    let (roomy, _) = model(|_| chooses("B")).await;
    let v = asked(roomy).await;
    assert_eq!(v["results"][0]["served"], json!({"model": "chat", "class": "chat-default", "fallback": true}), "{v}");
    let (down, _) = model(|_| fails(503, "backend_unreachable".to_string())).await;
    let v = asked(down).await;
    assert_eq!((&v["results"][0]["error"]["code"], &v["results"][0]["error"]["retry_safe"]), (&json!("backend_error"), &json!(true)), "{v}");
    // More models than one send tries: the one with the room is still reached.
    let (tight, _) = model(too_long_for_vllm).await;
    let (tighter, _) = model(too_long_for_vllm).await;
    let (roomy, _) = model(|_| chooses("B")).await;
    let chat = vec![candidate("vllm", "tight", &tight), candidate("vllm", "tighter", &tighter), candidate("vllm", "roomy", &roomy)];
    let (v, _) = call(&request(&["x"]), &*ordered(vec![placed_on("small-decider", &small)], classes::CHAT_DEFAULT, chat)).await;
    assert_eq!(v["results"][0]["served"]["model"], "roomy", "{v}");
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

// ───────────────────────────── the MCP doors ─────────────────────────────

/// The claims the user door signs for a `noo_decide` call of a key with these
/// scopes, bound to `account`.
fn door_claims_for(account: &str, key_scopes: &[&str], now: u64) -> Value {
    let held: Vec<String> = key_scopes.iter().map(|s| s.to_string()).collect();
    let scopes = crate::mcp_tool_access::token_scopes(&held, &["read".to_string()], "noo_decide");
    crate::mcp_external::caller_claims(account, Role::User, &scopes, "mcp-bot", None, now)
}

/// [`door_claims_for`] `alice`, for a call that no token check comes before.
fn door_claims(key_scopes: &[&str]) -> Value {
    door_claims_for("alice", key_scopes, 0)
}

/// The requester the auth layer makes of these claims.
fn requester_of(claims: &Value) -> RequesterCtx {
    RequesterCtx {
        sub: claims["sub"].as_str().expect("a subject").to_string(),
        scopes: serde_json::from_value(claims["scopes"].clone()).expect("scopes"),
        role: claims["role"].as_str().expect("a role").parse().expect("a known role"),
        harness: claims["harness"].as_str().map(str::to_string),
        act: serde_json::from_value(claims["act"].clone()).expect("an actor or none"),
    }
}

/// What the user door sends the route for a `noo_decide` call with these
/// arguments, and the requester its token stands for: the door's own argument
/// check, request building and claims. The key holds the scope.
fn from_the_door(args: &Value) -> (Result<Bytes, BytesRejection>, RequesterCtx) {
    let spec = crate::mcp_external::tool("noo_decide").expect("on the user door");
    let args = args.as_object().expect("arguments");
    assert_eq!(crate::mcp_external::unknown_args(spec, args), None);
    let (path, consumed) = crate::mcp_external::build_path(spec, args).expect("a path");
    assert_eq!((spec.method.as_str(), path.as_str()), ("POST", "/api/inference/decisions"));
    let body = Value::Object(crate::mcp_external::remaining_args(spec, args, &consumed)).to_string();
    (Ok(Bytes::from(body)), requester_of(&door_claims(&["mcp", "decision"])))
}

async fn answered(resp: Response) -> (u16, String) {
    let status = resp.status().as_u16();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.expect("body");
    (status, String::from_utf8(bytes.to_vec()).expect("text"))
}

/// Both doors carry the tool with the fields the contract reads, wait longer
/// than the route may take, and say what a caller has to know.
#[test]
fn noo_decide_is_on_both_doors_with_the_routes_fields() {
    for (door, raw) in [("user", include_str!("../../../mcp-tools.json")), ("operator", include_str!("../../../mcp-tools-local.json"))] {
        let manifest: Value = serde_json::from_str(raw).expect("a manifest");
        let tool = manifest["tools"].as_array().unwrap().iter().find(|t| t["name"] == "noo_decide").unwrap_or_else(|| panic!("not on the {door} door"));
        assert_eq!((&tool["method"], &tool["path"]), (&json!("POST"), &json!("/api/inference/decisions")), "{door}");
        assert!(tool["timeout_secs"].as_u64().unwrap() > decision::MAX_TIMEOUT_SECS, "{door}: the door gives up before the route");
        let schema = &tool["input_schema"];
        let mut fields: Vec<&str> = schema["properties"].as_object().unwrap().keys().map(String::as_str).collect();
        fields.sort_unstable();
        assert_eq!(fields, ["items", "model", "reason", "spec", "timeout_s"], "{door}");
        assert_eq!(schema["required"], json!(["items", "spec"]), "{door}");
        let time = &schema["properties"]["timeout_s"]["anyOf"][0];
        assert_eq!((&time["minimum"], &time["maximum"]), (&json!(1), &json!(decision::MAX_TIMEOUT_SECS)), "{door}");
        let said = tool["description"].as_str().unwrap();
        for part in [format!("1-{} items", decision::MAX_ITEMS), format!("{} to {}", decision::MIN_OPTIONS, decision::MAX_OPTIONS), "served.fallback".to_string(), "256 KiB".to_string()] {
            assert!(said.contains(&part), "{door}: {part}");
        }
    }
    let mut every = request(&["x"]);
    every["model"] = json!("small");
    every["reason"] = json!(true);
    assert!(decision::parse(&every).is_ok(), "the contract reads every field of the tool");
}

/// The door's call meets the route's own limits, and its caller is told which.
#[tokio::test]
async fn a_door_call_over_a_limit_is_refused_by_the_route() {
    let state = state_on(dead_pool()).await;
    let (body, who) = from_the_door(&request(&["x"; decision::MAX_ITEMS + 1]));
    let (status, text) = answered(decisions_user(State(state), Some(Extension(who)), body).await).await;
    let v: Value = serde_json::from_str(&text).expect("json");
    assert_eq!((status, &v["error"]["code"]), (400, &json!("bad_count")), "{v}");
    let told = crate::mcp_external::self_call_error(status, "POST", "/api/inference/decisions", &text);
    assert!(told.contains("'items' must have 1 to 64 entries; it has 65"), "{told}");
}

/// The content rule through the door: a call's text is in no log line, no
/// metric and no refusal, and the door's audit row takes nothing from the
/// arguments. The answer does go back to the caller.
#[tokio::test]
async fn no_item_text_of_a_door_call_reaches_a_log_line() {
    let lanes = marked_lanes().await;
    let state = state_on(dead_pool()).await;
    let (lines, _guard) = capture();
    for (name, resolve, end) in &lanes {
        let (body, who) = from_the_door(&marked());
        let (status, text) = answered(for_account(&state, &who, read(body), Instant::now(), &**resolve).await).await;
        assert_eq!(status, 200, "{name}");
        let v: Value = serde_json::from_str(&text).expect("json");
        let shown = crate::door_limits::content(&v, None);
        let item: Value = serde_json::from_str(shown["content"][0]["text"].as_str().expect("text")).expect("json");
        let item = &item["results"][0];
        assert_eq!(item["error"]["code"].as_str().or(item["state"].as_str()), Some(*end), "{name}: {v}");
    }
    let mut twice = marked();
    twice["items"] = json!([marked()["items"][0], marked()["items"][0]]);
    let (body, who) = from_the_door(&twice);
    let (status, text) = answered(for_account(&state, &who, read(body), Instant::now(), &*lanes[0].1).await).await;
    assert_eq!(status, 400);
    assert!(text.contains("duplicate_id") && !text.contains(MARKER), "{text}");
    // What is written after the answer (usage rows) is written by now.
    tokio::time::sleep(Duration::from_millis(500)).await;
    no_marker_in(&lines);
    assert!(!state.metrics.render().await.contains(MARKER));
    let door = crate::test_src::own_code(include_str!("../../mcp_external.rs"));
    let row = r#".details(json!({ "door": "user", "consumer": caller.consumer, "user": caller.user, "tool": name, "era": env.era.as_str(), "mailbox": mailbox }))"#;
    assert!(crate::test_src::fn_body(&door, "async fn handle_rpc(").contains(row), "the door's audit row holds something else");
}

// ───────────────────────────── the metrics ─────────────────────────────

/// The value of one series of a scrape.
fn series(scrape: &str, name: &str) -> f64 {
    let value = scrape.lines().find_map(|l| l.strip_prefix(name)?.strip_prefix(' ')?.parse::<f64>().ok());
    value.unwrap_or_else(|| panic!("no {name} in\n{scrape}"))
}

#[tokio::test]
async fn each_decision_metric_moves_for_its_case() {
    const CTX: u64 = 4096;
    let state = state_on(dead_pool()).await;
    let (_, who) = from_the_door(&request(&["x"]));
    let (url, _) = model(|b| match text_of(b).as_str() {
        "wrong" => chooses("Z"),
        "down" => fails(500, "no".to_string()),
        _ => chooses("A"),
    })
    .await;
    let (cuts, _) = model(|_| replies_having_read(&json!({"choice": "A"}).to_string(), crate::chat_context::cut_length(CTX))).await;
    crate::chat_context::hold_for_test("node-meter-cuts", "meter-cuts", CTX);
    let long = "x".repeat(decision::MAX_ITEM_TEXT_BYTES);
    let placed = ordered(vec![placed_on("small-decider", &url)], classes::CHAT_DEFAULT, Vec::new());
    let chat = ordered(Vec::new(), classes::CHAT_DEFAULT, vec![candidate("vllm", "chat", &url)]);
    let cut = finds("small", vec![candidate("ollama", "meter-cuts", &cuts)]);
    let nothing = finds("small", Vec::new());
    let mut unknown = request(&["x"]);
    unknown["other"] = json!(1);
    let calls: [(Result<Value, Refused>, &Resolve, u16); 6] = [
        (Ok(request(&["one", "two", "wrong", "down"])), &*placed, 200),
        (Ok(request(&["one"])), &*chat, 200),
        (Ok(request(&[long.as_str()])), &*cut, 200),
        (Ok(unknown), &*placed, 400),
        (Err(body_too_large()), &*placed, 413),
        (Ok(request(&["one"])), &*nothing, 503),
    ];
    for (input, resolve, status) in calls {
        assert_eq!(for_account(&state, &who, input, Instant::now(), resolve).await.status().as_u16(), status);
    }
    // Every slot is taken until the call's time ends: the wait is counted too.
    let full = Gate::new(1);
    let held = full.open.acquire().await.expect("the slot");
    let mut late = request(&["one"]);
    late["timeout_s"] = json!(1);
    let decided = decide(&state, &late, UsageActor::consumer("tester"), Some(&full), &*placed).await;
    assert_eq!(decided.ok().expect("accepted").units["codes"]["deadline"], 1);
    drop(held);

    let scrape = state.metrics.render().await;
    for (name, value) in [
        ("noo_decision_calls_total{outcome=\"answered\"}", 3.0),
        ("noo_decision_calls_total{outcome=\"refused\"}", 2.0),
        ("noo_decision_calls_total{outcome=\"unavailable\"}", 1.0),
        ("noo_decision_items_total{code=\"done\"}", 3.0),
        ("noo_decision_items_total{code=\"invalid_choice\"}", 1.0),
        ("noo_decision_items_total{code=\"backend_error\"}", 1.0),
        ("noo_decision_items_total{code=\"context_too_small\"}", 1.0),
        ("noo_decision_items_total{code=\"deadline\"}", 1.0),
        ("noo_decision_items_served_total{lane=\"decision\"}", 2.0),
        ("noo_decision_items_served_total{lane=\"fallback\"}", 1.0),
        ("noo_decision_items_confidence_total{source=\"none\"}", 3.0),
        ("noo_decision_items_confidence_total{source=\"native\"}", 0.0),
        ("noo_decision_call_seconds_count", 6.0),
        ("noo_decision_slot_wait_seconds_count", 7.0),
    ] {
        assert_eq!(series(&scrape, name), value, "{name}");
    }
    assert!(series(&scrape, "noo_decision_slot_wait_seconds_sum") > 0.5, "the wait for the held slot");
    assert!(series(&scrape, "noo_decision_call_seconds_sum") > 0.0);
    // A decider's answer is counted by where its confidence comes from.
    let (native, _) = model(|_| picks("first", 0.5, 0.5)).await;
    let by_decider = ordered(vec![decider_on(&native)], classes::CHAT_DEFAULT, Vec::new());
    assert!(decide(&state, &request(&["one"]), UsageActor::consumer("tester"), Some(&full), &*by_decider).await.is_ok());
    let scrape = state.metrics.render().await;
    assert_eq!(series(&scrape, "noo_decision_items_confidence_total{source=\"native\"}"), 1.0);
    assert_eq!(series(&scrape, "noo_decision_items_confidence_total{source=\"none\"}"), 3.0);
    // The service-key lane counts its calls as the account lane does.
    let own = crate::test_src::own_code(include_str!("../decisions.rs"));
    for lane in ["async fn for_key(", "async fn for_account("] {
        assert!(crate::test_src::fn_body(&own, lane).contains("count(state, &outcome, started);"), "{lane}");
    }
}

/// The series are these and no others, whatever a caller sends and whichever
/// model answers.
#[tokio::test]
async fn decision_metrics_carry_only_fixed_labels() {
    let (url, _) = model(|_| chooses("A")).await;
    let state = state_on(dead_pool()).await;
    let mut body = marked();
    body["model"] = json!(MARKER);
    let (sent, who) = from_the_door(&body);
    let resolve = finds("small", vec![candidate("vllm", MARKER, &url)]);
    assert_eq!(for_account(&state, &who, read(sent), Instant::now(), &*resolve).await.status(), StatusCode::OK);
    let scrape = state.metrics.render().await;
    assert_eq!(series(&scrape, "noo_decision_items_total{code=\"done\"}"), 1.0);
    let mut got: Vec<&str> = scrape.lines().filter(|l| l.starts_with("noo_decision_")).filter_map(|l| Some(l.rsplit_once(' ')?.0)).collect();
    let mut want: Vec<String> = Vec::new();
    for (name, label, values) in [
        ("noo_decision_calls_total", "outcome", &["answered", "refused", "unavailable", "forbidden"][..]),
        ("noo_decision_items_total", "code", &["done", "invalid_choice", "deadline", "backend_error", "context_too_small"][..]),
        ("noo_decision_items_served_total", "lane", &["decision", "fallback"][..]),
        ("noo_decision_items_confidence_total", "source", &["none", "logprob", "native"][..]),
    ] {
        want.extend(values.iter().map(|v| format!("{name}{{{label}=\"{v}\"}}")));
    }
    for name in ["noo_decision_slot_wait_seconds", "noo_decision_call_seconds"] {
        let bounds = ["0.01", "0.05", "0.1", "0.25", "0.5", "1", "2.5", "5", "10", "30", "60", "+Inf"];
        want.extend(bounds.iter().map(|b| format!("{name}_bucket{{le=\"{b}\"}}")));
        want.extend([format!("{name}_sum"), format!("{name}_count")]);
    }
    got.sort_unstable();
    want.sort_unstable();
    assert_eq!(got, want);
}

// ───────────────────────────── who may call ─────────────────────────────

/// One call of the account route by `who`, and how the call was counted:
/// status, body, `forbidden`, and every other outcome together.
async fn account_call(who: &RequesterCtx) -> (u16, Value, f64, f64) {
    let (url, _) = model(|_| chooses("A")).await;
    let resolve = finds("small", vec![candidate("vllm", "small", &url)]);
    let state = state_on(dead_pool()).await;
    let (status, text) = answered(for_account(&state, who, Ok(request(&["one"])), Instant::now(), &*resolve).await).await;
    let scrape = state.metrics.render().await;
    let count = |outcome: &str| series(&scrape, &format!("noo_decision_calls_total{{outcome=\"{outcome}\"}}"));
    let others = count("answered") + count("refused") + count("unavailable");
    (status, serde_json::from_str(&text).expect("json"), count("forbidden"), others)
}

/// The door's request put to the route directly, with no door to ask first:
/// the route reads the key's scope from the token, and counts a refusal once.
#[tokio::test]
async fn the_account_route_judges_a_door_call_by_its_keys_scope() {
    for held in [&["mcp"][..], &["mcp", "chat"][..]] {
        let got = account_call(&requester_of(&door_claims(held))).await;
        assert_eq!(got, (403, lacks("decision"), 1.0, 0.0), "{held:?}");
    }
    let (status, v, forbidden, others) = account_call(&requester_of(&door_claims(&["mcp", "decision"]))).await;
    assert_eq!((status, &v["results"][0]["choice"]), (200, &json!("first")), "{v}");
    assert_eq!((forbidden, others), (0.0, 1.0));
}

#[tokio::test]
async fn the_account_route_refuses_an_agent_runs_token() {
    let alice = crate::bus_principal::Principal::user("alice", Role::User, vec!["read".to_string(), "decision".to_string()]);
    let claims = crate::worker_delegation::claims(&alice, "run-1", 150, JWT_SECRET).expect("claims");
    assert_eq!(account_call(&requester_of(&claims)).await, (403, lacks("decision"), 1.0, 0.0));
}

/// A person's own call and the operator door's need no scope.
#[tokio::test]
async fn an_account_and_the_operator_door_decide_without_the_scope() {
    let person = RequesterCtx { sub: "alice".to_string(), scopes: vec!["read".to_string()], role: Role::User, harness: None, act: None };
    let operator = requester_of(&crate::mcp_external::caller_claims("root", Role::Admin, &[], "operator:laptop", None, 0));
    for who in [person, operator] {
        let (status, v, forbidden, others) = account_call(&who).await;
        assert_eq!((status, &v["results"][0]["choice"]), (200, &json!("first")), "{}: {v}", who.sub);
        assert_eq!((forbidden, others), (0.0, 1.0), "{}", who.sub);
    }
}

/// Both service-key handlers ask for the scope before they read the input.
#[test]
fn the_scope_is_asked_for_before_the_body_is_read() {
    let own = crate::test_src::own_code(include_str!("../decisions.rs"));
    let handler = crate::test_src::fn_body(&own, "async fn decisions_external(");
    let asked = handler.find("if !may_decide(Some(&consumer), who.as_deref())").expect("the decision route does not ask for the scope");
    assert!(asked < handler.find("read(body)").expect("reads the body"));
    assert_eq!(SCOPE, "decision");
    let external = crate::test_src::own_code(include_str!("../external.rs"));
    let typed = crate::test_src::fn_body(&external, "async fn typed_inference(");
    let arm = &typed[typed.find("\"decision\" => {").expect("the typed arm")..];
    let asked = arm.find("if !crate::mcp_tool_access::may_decide(Some(&consumer), requester.as_deref())").expect("the typed arm does not ask for the scope");
    assert!(asked < arm.find("super::decisions::typed(").expect("serves it"));
}

/// Both service-key routes with a key of these scopes already accepted: the
/// real handlers and their body limits, with no key lookup and no database.
async fn accepted(scopes: &[&str]) -> (String, reqwest::Client) {
    accepted_on(state_on(dead_pool()).await, scopes).await
}

/// [`accepted`] on a state of the test's own, for its metrics.
async fn accepted_on(state: Arc<AppState>, scopes: &[&str]) -> (String, reqwest::Client) {
    let mut key = Consumer::all("tester");
    key.scopes = scopes.iter().map(|s| s.to_string()).collect();
    let app = Router::new()
        .merge(router())
        .merge(crate::routes::external::router())
        .layer(Extension(key))
        .with_state(state);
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
        let state = state_on(dead_pool()).await;
        let without = accepted_on(state.clone(), &["chat", "embeddings", "rerank", "classify", "mcp"]).await;
        let with = accepted(&["decision"]).await;
        for (path, body) in [(EXTERNAL, b"{}".to_vec()), ("/api/external/inference", typed_body("decision"))] {
            assert_eq!(posted(&without, path, body.clone()).await, (403, lacks("decision")), "{path}");
            // The control: with the scope the same body reaches the contract.
            let (status, v) = posted(&with, path, body).await;
            assert_eq!((status, &v["error"]["code"]), (400, &json!("missing_field")), "{path}: {v}");
        }
        // Both refusals are counted as such, and as nothing else.
        let scrape = state.metrics.render().await;
        assert_eq!(series(&scrape, "noo_decision_calls_total{outcome=\"forbidden\"}"), 2.0);
        assert_eq!(series(&scrape, "noo_decision_calls_total{outcome=\"refused\"}"), 0.0);
        assert_eq!(series(&scrape, "noo_decision_call_seconds_count"), 0.0);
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

/// The account route: a person needs no scope, an exchanged add-on token and
/// a user-door call need `decision`, and `decision` alone opens no chat there.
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
    // The door's own signed token, sent without the door. The auth layer looks
    // its account up through a cache every test shares, so the account has a
    // name no other test uses.
    let bound = account(&db, "decision-door-owner", Role::User).await;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock").as_secs();
    let door = |held: &[&str]| crate::auth::sign_hs256(&door_claims_for(&bound.sub, held, now), JWT_SECRET).expect("sign");
    let (status, v) = up.post(path, &door(&["mcp"]), b"{}".to_vec()).await;
    assert_eq!((status, v), (403, lacks("decision")));
    let (status, v) = up.post(path, &door(&["mcp", "decision"]), b"{}".to_vec()).await;
    assert_eq!((status, &v["error"]["code"]), (400, &json!("missing_field")), "{v}");
    let (status, v) = up.post("/api/inference", &addon("decision"), b"{}".to_vec()).await;
    assert_eq!((status, v), (403, lacks("chat")));
    up.server.abort();
}
