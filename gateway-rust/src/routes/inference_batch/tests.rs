// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Tests for the batch routes: the credentials each lane admits, the literal
//! route paths, the scope check on the service-key lane, the Idempotency-Key
//! rule and the refusal shape. The behaviour behind them (store, runner,
//! visibility) is `inference_batch/tests.rs`.

use std::time::Duration;

use axum::http::Method;

use super::*;

fn requester(role: Role, scopes: &[&str]) -> RequesterCtx {
    RequesterCtx { sub: "alice".into(), scopes: scopes.iter().map(|s| s.to_string()).collect(), role, harness: None, act: None }
}

const ID: &str = "0b9c3a52-6a53-4a35-9c3e-6c1d2f6f8a11";

/// A User-tier JWT submits, reads and cancels its own batch on
/// `/api/inference/batches` (the front door admits the tier; the handlers
/// decide whose batch it is).
#[test]
fn a_user_tier_jwt_reaches_all_three_calls_on_the_account_path() {
    let user = requester(Role::User, &["read"]);
    let one = format!("/api/inference/batches/{ID}");
    assert!(crate::auth::requester_allows(&user, &Method::POST, "/api/inference/batches"));
    assert!(crate::auth::requester_allows(&user, &Method::GET, &one));
    assert!(crate::auth::requester_allows(&user, &Method::DELETE, &one));
    // The control: the tier is still a User's (no control-plane write).
    assert!(!crate::auth::requester_allows(&user, &Method::POST, "/api/cluster/backends/start"));
}

#[test]
fn the_four_paths_are_literal_routes() {
    let code = crate::test_src::own_code(include_str!("../inference_batch.rs"));
    let router = crate::test_src::fn_body(&code, "pub fn router()");
    for p in [
        r#".route("/api/external/inference/batches","#,
        r#".route("/api/external/inference/batches/{batch_id}","#,
        r#".route("/api/inference/batches","#,
        r#".route("/api/inference/batches/{batch_id}","#,
    ] {
        assert!(router.contains(p), "missing {p}");
    }
    // Every POST carries the explicit body limit.
    assert_eq!(router.matches("DefaultBodyLimit::max(ib::MAX_BODY_BYTES + 1)").count(), 2);
    // The two verbs on each id path.
    assert!(router.contains("get(batch_get_external).delete(batch_cancel_external)"));
    assert!(router.contains("get(batch_get_user).delete(batch_cancel_user)"));
}

/// A service key without scope `chat` is refused before anything else on
/// every one of the three external calls, and the refusal is audited.
#[test]
fn the_service_key_lane_requires_scope_chat_on_every_call() {
    let code = crate::test_src::own_code(include_str!("../inference_batch.rs"));
    for f in ["async fn batch_submit_external(", "async fn batch_get_external(", "async fn batch_cancel_external("] {
        let body = crate::test_src::fn_body(&code, f);
        let scope = body.find(r#"has_scope("chat")"#).unwrap_or_else(|| panic!("{f} does not check the scope"));
        let work = body.find("external_caller(").unwrap_or_else(|| panic!("{f} never builds the caller"));
        assert!(scope < work, "{f} checks the scope after it starts work");
        assert!(body.contains("missing_scope("), "{f} does not refuse");
    }
    let refusal = crate::test_src::fn_body(&code, "fn missing_scope(");
    assert!(refusal.contains("StatusCode::FORBIDDEN") && refusal.contains("audit("));
}

/// The JWT lane takes the account from the verified credential; the body has
/// no field that names an owner, and a call with no account is refused.
#[test]
fn the_jwt_lane_derives_the_owner_from_the_credential() {
    let code = crate::test_src::own_code(include_str!("../inference_batch.rs"));
    let caller = crate::test_src::fn_body(&code, "async fn user_caller(");
    assert!(caller.contains("account_required"));
    assert!(caller.contains("uuid_by_username"));
    assert!(caller.contains("is_delegated(r)"), "a delegated agent token is not an operator here");
    assert!(caller.contains("Profile::Basic") && caller.contains("Profile::Full"), "a User gets the single route's fields");
    assert!(caller.contains(r#"bind_identity(Some(&r.sub), None, None, None, "batch")"#));
    let ext = crate::test_src::fn_body(&code, "async fn external_caller(");
    assert!(ext.contains(r#"bind_identity(None, None, Some(consumer), None, "batch")"#));
    assert!(ext.contains("consumer.user"), "a bound key's batches belong to its account");
    // The body cannot name an owner: the renderer accepts no such field.
    // (`user` is the chat field that keys caller affinity on the service-key
    // lane; it names no owner: the owner is the credential, and the JWT lane
    // refuses it for a User, see the renderer's tests.)
    for k in ["owner", "user_id", "consumer", "actor", "source"] {
        assert!(ib::render(&json!({"items": [{"id": "a", "prompt": "x"}], k: "x"}), 64, Profile::Full).is_err(), "{k}");
        assert!(ib::render(&json!({"items": [{"id": "a", "prompt": "x", k: "x"}]}), 64, Profile::Full).is_err(), "{k}");
    }
}

#[test]
fn a_delegated_agent_token_is_not_privileged() {
    let mut r = requester(Role::Operator, &["read", "write"]);
    assert!(!is_delegated(&r));
    r.harness = Some("worker:run-1".into());
    assert!(is_delegated(&r));
}

#[test]
fn the_idempotency_key_is_one_to_two_hundred_visible_characters() {
    let with = |v: &str| {
        let mut h = HeaderMap::new();
        h.insert("idempotency-key", HeaderValue::from_str(v).expect("header"));
        h
    };
    assert_eq!(idempotency_key(&HeaderMap::new()), Ok(None));
    assert_eq!(idempotency_key(&with("k-1")), Ok(Some("k-1".to_string())));
    assert_eq!(idempotency_key(&with("   ")).expect_err("blank").code, "bad_idempotency_key");
    assert_eq!(idempotency_key(&with(&"x".repeat(201))).expect_err("long").code, "bad_idempotency_key");
    assert!(idempotency_key(&with(&"x".repeat(200))).is_ok());
    assert_eq!(idempotency_key(&with("a b")).expect_err("space").code, "bad_idempotency_key");
}

#[test]
fn a_malformed_id_is_a_404_like_an_unknown_one() {
    assert_eq!(parse_id("nope").expect_err("bad").status, 404);
    assert_eq!(parse_id("../../x").expect_err("bad").code, "not_found");
    assert!(parse_id(ID).is_ok());
}

#[test]
fn a_refusal_carries_retry_after_and_a_coded_body() {
    let r = refusal_response(&Refusal::new(429, "too_many_batches", "four at once").with_retry_after(30));
    assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(r.headers().get(RETRY_AFTER).and_then(|v| v.to_str().ok()), Some("30"));
    let r = refusal_response(&Refusal::new(404, "not_found", "no such batch"));
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    assert!(r.headers().get(RETRY_AFTER).is_none());
}

/// The submit is limited per account, after the body is validated, and
/// fails closed when the limiter is absent.
#[test]
fn the_submit_is_rate_limited_after_validation_and_fails_closed() {
    let code = crate::test_src::own_code(include_str!("../inference_batch.rs"));
    let core = crate::test_src::fn_body(&code, "async fn submit_core(");
    let render = core.find("ib::render(").expect("renders");
    let limit = core.find(r#"check_named_limit("batch-submit""#).expect("rate limited");
    let store = core.find("ib::submit_detached(").expect("stores");
    assert!(render < limit && limit < store, "validate, then charge the quota, then store");
    assert!(core.contains("limiter_unavailable"));
    assert!(core.contains("ib::MAX_BODY_BYTES"));
}

// ───────────────────────────── the real router ─────────────────────────────

use std::sync::atomic::AtomicU32;

use crate::ops::tests::{account, scratch, DB_LOCK};

/// The same values the router harness sets, so whichever test sets them
/// first, every token here verifies.
const JWT_SECRET: &str = "router-harness-signing-key-not-a-secret-0001";
const FLEET_SECRET: &str = "router-harness-fleet-secret-not-a-secret-0001";

fn token_for(sub: &str, role: Role) -> String {
    let claims = crate::auth::scoped_claims(sub, role.as_str(), role.legacy_scopes(), 600, JWT_SECRET).expect("claims");
    crate::auth::sign_hs256(&claims, JWT_SECRET).expect("sign")
}

struct Up {
    base: String,
    http: reqwest::Client,
    server: tokio::task::JoinHandle<()>,
    seq: AtomicU32,
}

impl Up {
    /// `(status, Retry-After, body)` of one call through the real router.
    async fn call(&self, method: &str, path: &str, bearer: Option<&str>, body: Option<Vec<u8>>) -> (u16, Option<String>, Value) {
        let n = self.seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut req = self
            .http
            .request(reqwest::Method::from_bytes(method.as_bytes()).expect("method"), format!("{}{}", self.base, path))
            // Each call has its own client address, so the per-address limiter never throttles the test.
            .header("x-forwarded-for", format!("198.52.{}.{}", (n / 250) % 250, n % 250 + 1));
        if let Some(b) = bearer {
            req = req.bearer_auth(b);
        }
        if let Some(b) = body {
            req = req.header("content-type", "application/json").body(b);
        }
        let resp = req.send().await.unwrap_or_else(|e| panic!("{method} {path}: {e}"));
        let status = resp.status().as_u16();
        let retry = resp.headers().get("retry-after").and_then(|v| v.to_str().ok()).map(str::to_string);
        let text = resp.text().await.unwrap_or_default();
        (status, retry, serde_json::from_str(&text).unwrap_or(Value::Null))
    }
}

async fn up(db: &sqlx::PgPool) -> Up {
    unsafe { std::env::set_var("NOO_JWT_SECRET", JWT_SECRET) };
    unsafe { std::env::set_var("NOO_CLUSTER_SECRET", FLEET_SECRET) };
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let state = Arc::new(AppState::for_router_harness(&crate::config::AppConfig::default(), db.clone()).await.expect("assemble state"));
    let _ = state.self_handle.set(Arc::downgrade(&state));
    let app = crate::routes::build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app.into_make_service_with_connect_info::<std::net::SocketAddr>()).await;
    });
    let http = reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(20)).build().expect("client");
    Up { base: format!("http://{addr}"), http, server, seq: AtomicU32::new(0) }
}

fn test_engine(db: &sqlx::PgPool) -> Arc<ib::Engine> {
    let exec: ib::ExecFn = Arc::new(|_| {
        Box::pin(async { Err::<ib::ExecOk, ib::ExecErr>(ib::ExecErr { kind: "backend_error".into(), status: 502, message: "unused".into(), retry_after: None, reference: String::new() }) })
            as ib::ExecFuture
    });
    let seams = ib::Seams {
        exec,
        pass: Arc::new(|| Box::pin(async { Arc::new(|_: &ib::GateKey| None) as ib::LaneLookup }) as ib::PassFuture),
        in_flight: Arc::new(|_| 0),
        admit: Arc::new(|_| Box::pin(async { ib::Admit::Go }) as ib::AdmitFuture),
        allowed: Arc::new(|_| Box::pin(async { Some(true) }) as ib::AllowedFuture),
        clock: Arc::new(Instant::now),
    };
    // No loop: a stored batch stays queued.
    ib::Engine::new(db.clone(), "route-test".into(), 8, seams)
}

fn core_caller(owner: Option<Uuid>, consumer: Option<&str>, key_id: Option<Uuid>) -> Caller {
    Caller {
        owner_uuid: owner,
        consumer: consumer.map(str::to_string),
        key_id,
        owner_key: owner.map(|u| u.to_string()).unwrap_or_else(|| format!("consumer:{}", consumer.unwrap_or_default())),
        actor: crate::usage::UsageActor { username: None, consumer: Some("batch".into()), keyed: false },
        audit_consumer: None,
        rpm_limit: None,
        cred: Cred::default(),
        profile: Profile::Full,
        max_items: ib::MAX_ITEMS,
        weight: 1,
        sees_all: false,
    }
}

fn one_item() -> ib::SubmitSpec {
    ib::render(&json!({"items": [{"id": "a", "prompt": "hello"}]}), 64, Profile::Full).expect("renders")
}

/// The JWT lane, through `build_router`: another account's batch id is a 404
/// on GET and DELETE (the batch is untouched), an oversized body is refused,
/// a User's body is limited to the single route's fields, and a valid submit
/// with no limiter fails closed.
#[tokio::test(flavor = "multi_thread")]
async fn the_jwt_lane_through_the_router_hides_other_accounts_and_refuses_bad_bodies() {
    let _g = DB_LOCK.lock().await;
    let Some(db) = scratch("ibr_jwt").await else { return };
    let alice = account(&db, "alice", Role::User).await;
    let bob = account(&db, "bob", Role::User).await;
    let eng = test_engine(&db);
    ib::install_engine_for_test(eng.clone());
    let up = up(&db).await;
    let owner = crate::repo::users::uuid_by_username(&db, &alice.sub).await.expect("query").expect("alice");
    let sub = ib::submit(&eng, &core_caller(Some(owner), None, None), &one_item(), None).await.expect("submits");
    let (a, b) = (token_for(&alice.sub, Role::User), token_for(&bob.sub, Role::User));
    let path = format!("/api/inference/batches/{}", sub.batch_id);

    let (status, _, body) = up.call("GET", &path, Some(a.as_str()), None).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["batch_id"], sub.batch_id.to_string());
    let (status, _, body) = up.call("GET", &path, Some(b.as_str()), None).await;
    assert_eq!((status, body["error"]["code"].as_str()), (404, Some("not_found")), "{body}");
    let (status, _, body) = up.call("DELETE", &path, Some(b.as_str()), None).await;
    assert_eq!((status, body["error"]["code"].as_str()), (404, Some("not_found")), "{body}");
    let flagged: bool = sqlx::query_scalar("SELECT cancel_requested FROM noo_inference_batches WHERE batch_id = $1").bind(sub.batch_id).fetch_one(&db).await.expect("read");
    assert!(!flagged, "another account's DELETE must not touch the batch");
    let (status, _, _) = up.call("GET", &path, None, None).await;
    assert_eq!(status, 401);

    // An oversized body is refused before it is read.
    let huge = vec![b' '; ib::MAX_BODY_BYTES + 4096];
    let (status, _, body) = up.call("POST", "/api/inference/batches", Some(a.as_str()), Some(huge)).await;
    assert_eq!((status, body["error"]["code"].as_str()), (413, Some("body_too_large")), "{body}");
    let (status, _, body) = up.call("POST", "/api/inference/batches", Some(a.as_str()), Some(b"{not json".to_vec())).await;
    assert_eq!((status, body["error"]["code"].as_str()), (400, Some("invalid_json")), "{body}");
    let unknown = json!({"items": [{"id": "a", "prompt": "p", "stream": true}]}).to_string().into_bytes();
    let (status, _, body) = up.call("POST", "/api/inference/batches", Some(a.as_str()), Some(unknown)).await;
    assert_eq!((status, body["error"]["code"].as_str()), (400, Some("unknown_field")), "{body}");
    let nul = json!({"items": [{"id": "a", "prompt": "x\u{0}y"}]}).to_string().into_bytes();
    let (status, _, body) = up.call("POST", "/api/inference/batches", Some(a.as_str()), Some(nul)).await;
    assert_eq!((status, body["error"]["code"].as_str()), (400, Some("nul_character")), "{body}");

    // A User's items take the single route's fields only; an Operator's take the full body.
    let tools = json!({"items": [{"id": "a", "prompt": "p", "tools": []}]}).to_string().into_bytes();
    let (status, _, body) = up.call("POST", "/api/inference/batches", Some(a.as_str()), Some(tools.clone())).await;
    assert_eq!((status, body["error"]["code"].as_str()), (403, Some("not_allowed_for_tier")), "{body}");
    let op = account(&db, "oscar", Role::Operator).await;
    let op_token = token_for(&op.sub, Role::Operator);
    let (status, _, body) = up.call("POST", "/api/inference/batches", Some(op_token.as_str()), Some(tools)).await;
    assert_eq!(status, 503, "an Operator's body passes validation and reaches the limiter: {body}");
    assert_eq!(body["error"]["code"], "limiter_unavailable");
    // With no limiter a valid submit fails closed, after validation.
    let ok = json!({"items": [{"id": "a", "prompt": "p"}]}).to_string().into_bytes();
    let (status, retry, body) = up.call("POST", "/api/inference/batches", Some(a.as_str()), Some(ok)).await;
    assert_eq!((status, body["error"]["code"].as_str()), (503, Some("limiter_unavailable")), "{body}");
    assert!(retry.is_some());
    up.server.abort();
}

/// The service-key lane, through `build_router`: a key without scope `chat`
/// is refused on all three calls, another key's batch id is a 404 on GET and
/// DELETE, and an oversized body is refused.
#[tokio::test(flavor = "multi_thread")]
async fn the_service_key_lane_through_the_router_checks_scope_and_hides_other_keys() {
    let _g = DB_LOCK.lock().await;
    let Some(db) = scratch("ibr_key").await else { return };
    let eng = test_engine(&db);
    ib::install_engine_for_test(eng.clone());
    let up = up(&db).await;
    let (id1, id2, id3) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let (t1, t2, t3) = ("nk-batch-test-one", "nk-batch-test-two", "nk-batch-test-embed-only");
    for (id, name, t, scopes) in [(id1, "k1", t1, ["chat"]), (id2, "k2", t2, ["chat"]), (id3, "k3", t3, ["embeddings"])] {
        crate::repo::inference_batches::insert_test_key(&db, id, name, &crate::service_keys::sha256_hex(t), &scopes).await.expect("key");
    }
    crate::service_keys::invalidate_cache();
    let sub = ib::submit(&eng, &core_caller(None, Some("k1"), Some(id1)), &one_item(), None).await.expect("submits");
    let path = format!("/api/external/inference/batches/{}", sub.batch_id);

    let (status, _, body) = up.call("GET", &path, Some(t1), None).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["batch_id"], sub.batch_id.to_string());
    // Another key: not found, never forbidden, and the batch is untouched.
    let (status, _, body) = up.call("GET", &path, Some(t2), None).await;
    assert_eq!((status, body["error"]["code"].as_str()), (404, Some("not_found")), "{body}");
    let (status, _, body) = up.call("DELETE", &path, Some(t2), None).await;
    assert_eq!((status, body["error"]["code"].as_str()), (404, Some("not_found")), "{body}");
    let flagged: bool = sqlx::query_scalar("SELECT cancel_requested FROM noo_inference_batches WHERE batch_id = $1").bind(sub.batch_id).fetch_one(&db).await.expect("read");
    assert!(!flagged);
    // A key without the scope is refused on every call.
    for (method, p, body) in [
        ("POST", "/api/external/inference/batches".to_string(), Some(b"{}".to_vec())),
        ("GET", path.clone(), None),
        ("DELETE", path.clone(), None),
    ] {
        let (status, _, reply) = up.call(method, &p, Some(t3), body).await;
        assert_eq!((status, reply["error"]["code"].as_str()), (403, Some("missing_scope")), "{method}: {reply}");
    }
    // An oversized body.
    let huge = vec![b' '; ib::MAX_BODY_BYTES + 4096];
    let (status, _, body) = up.call("POST", "/api/external/inference/batches", Some(t1), Some(huge)).await;
    assert_eq!((status, body["error"]["code"].as_str()), (413, Some("body_too_large")), "{body}");
    // The full body is open on this lane: tools validate, then the absent limiter refuses.
    let tools = json!({"items": [{"id": "a", "prompt": "p", "tools": []}]}).to_string().into_bytes();
    let (status, _, body) = up.call("POST", "/api/external/inference/batches", Some(t1), Some(tools)).await;
    assert_eq!((status, body["error"]["code"].as_str()), (503, Some("limiter_unavailable")), "{body}");
    up.server.abort();
}

// ───────────────────── whose batches a caller owns and sees ─────────────────────

/// The state the lane builders read (the database handle), assembled as the router harness does.
async fn lane_state(db: &sqlx::PgPool) -> Arc<AppState> {
    unsafe { std::env::set_var("NOO_JWT_SECRET", JWT_SECRET) };
    unsafe { std::env::set_var("NOO_CLUSTER_SECRET", FLEET_SECRET) };
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let state = Arc::new(AppState::for_router_harness(&crate::config::AppConfig::default(), db.clone()).await.expect("assemble state"));
    let _ = state.self_handle.set(Arc::downgrade(&state));
    state
}

async fn jwt_caller(state: &Arc<AppState>, r: &RequesterCtx) -> Caller {
    user_caller(state, &Some(axum::Extension(r.clone()))).await.expect("the account's caller")
}

/// A delegated agent token gets the ordinary caller's batch view whatever
/// its role: it owns its own batches, reads no other account's, and has the
/// ordinary item limit. The same role without the delegation is the
/// operator's view (the control), and a delegation marked by either the
/// harness or the actor is enough.
#[tokio::test(flavor = "multi_thread")]
async fn a_delegated_operator_or_admin_token_gets_the_ordinary_callers_view() {
    let _g = DB_LOCK.lock().await;
    let Some(db) = scratch("ibr_deleg").await else { return };
    let state = lane_state(&db).await;
    let eng = test_engine(&db);
    let member = account(&db, "member-one", Role::User).await;
    let operator = account(&db, "operator-one", Role::Operator).await;
    let admin = account(&db, "admin-one", Role::Admin).await;
    let member_uuid = crate::repo::users::uuid_by_username(&db, &member.sub).await.expect("query").expect("member");
    let sub = ib::submit(&eng, &core_caller(Some(member_uuid), None, None), &one_item(), None).await.expect("submits");

    // The control: an undelegated Operator or Admin sees every batch and has the larger limit.
    for r in [&operator, &admin] {
        let c = jwt_caller(&state, r).await;
        assert!(c.sees_all, "{} undelegated", r.sub);
        assert_eq!(c.max_items, ib::MAX_ITEMS_OPERATOR);
        assert!(ib::visible(&db, &c.who(), sub.batch_id).await.expect("visible"), "{} reads another account's batch", r.sub);
    }

    let by_harness = |r: &RequesterCtx| RequesterCtx { harness: Some(format!("{}run-1", crate::worker_delegation::HARNESS_PREFIX)), ..r.clone() };
    let by_actor = |r: &RequesterCtx| RequesterCtx {
        act: Some(crate::auth::Actor { sub: crate::worker_delegation::WORKER_ACTOR.into(), iss_user: None, task: None, feature: None }),
        ..r.clone()
    };
    for (label, r) in [
        ("operator, harness", by_harness(&operator)),
        ("operator, actor", by_actor(&operator)),
        ("admin, harness", by_harness(&admin)),
        ("admin, actor", by_actor(&admin)),
    ] {
        let c = jwt_caller(&state, &r).await;
        assert!(!c.sees_all, "{label}: a delegated token is not an operator's view");
        assert_eq!(c.max_items, ib::MAX_ITEMS, "{label}: the ordinary item limit");
        assert_eq!(c.owner_key, c.owner_uuid.expect("owner").to_string(), "{label}: owns its own batches");
        assert!(!ib::visible(&db, &c.who(), sub.batch_id).await.expect("visible"), "{label}: another account's batch is not visible");
        let cancelled = ib::cancel(&eng, &c.who(), sub.batch_id).await.expect("cancel");
        assert!(cancelled.is_none(), "{label}: another account's batch cannot be cancelled");
    }
    let flagged: bool = sqlx::query_scalar("SELECT cancel_requested FROM noo_inference_batches WHERE batch_id = $1").bind(sub.batch_id).fetch_one(&db).await.expect("read");
    assert!(!flagged);
    // The account's own caller still reads its own batch.
    let own = jwt_caller(&state, &member).await;
    assert!(ib::visible(&db, &own.who(), sub.batch_id).await.expect("visible"));
}

/// A service key bound to an account owns its batches as that account:
/// every key bound to the same account reads and cancels them, a key bound
/// to another account does not, and a key bound to no account owns its
/// batches under its own name and id only.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_bound_to_an_account_owns_its_batches_as_that_account() {
    let _g = DB_LOCK.lock().await;
    let Some(db) = scratch("ibr_bound").await else { return };
    let state = lane_state(&db).await;
    let eng = test_engine(&db);
    let first = account(&db, "holder-one", Role::User).await;
    let second = account(&db, "holder-two", Role::User).await;
    let first_uuid = crate::repo::users::uuid_by_username(&db, &first.sub).await.expect("query").expect("first");
    let second_uuid = crate::repo::users::uuid_by_username(&db, &second.sub).await.expect("query").expect("second");

    let consumer = |name: &str, bound: Option<&str>| Consumer {
        name: name.to_string(),
        scopes: vec!["chat".to_string()],
        rpm_limit: None,
        user: bound.map(str::to_string),
        user_scopes: Vec::new(),
        user_role: None,
        key_id: Some(Uuid::new_v4()),
    };
    let bound_a = consumer("bound-a", Some(first.sub.as_str()));
    let bound_b = consumer("bound-b", Some(first.sub.as_str()));
    let bound_other = consumer("bound-c", Some(second.sub.as_str()));
    let unbound = consumer("unbound-d", None);
    let unbound_twin = consumer("unbound-d", None);
    // The twin is a key re-created under the same name: it has no row of its own here, only its own id.
    for c in [&bound_a, &bound_b, &bound_other, &unbound] {
        crate::repo::inference_batches::insert_test_key(&db, c.key_id.expect("id"), &c.name, &crate::service_keys::sha256_hex(&c.name), &["chat"]).await.expect("key");
    }

    let caller_of = |c: &Consumer| {
        let (state, c) = (state.clone(), c.clone());
        async move { external_caller(&state, &c).await.expect("the key's caller") }
    };
    let (ca, cb, cc, cu, ct) = (caller_of(&bound_a).await, caller_of(&bound_b).await, caller_of(&bound_other).await, caller_of(&unbound).await, caller_of(&unbound_twin).await);

    // A bound key acts as its account; an unbound key as itself.
    assert_eq!(ca.owner_uuid, Some(first_uuid));
    assert_eq!(ca.owner_key, first_uuid.to_string());
    assert_eq!(ca.cred.account, Some(first_uuid));
    assert_eq!(cb.owner_uuid, Some(first_uuid));
    assert_eq!(cc.owner_uuid, Some(second_uuid));
    assert_eq!(cu.owner_uuid, None);
    assert_eq!(cu.owner_key, "consumer:unbound-d");
    assert_eq!(cu.cred.account, None);

    // The visibility follows the owner: two keys of one account share the batch.
    let sub = ib::submit(&eng, &ca, &one_item(), None).await.expect("submits");
    let bid = sub.batch_id;
    let seen = |c: &Caller| {
        let who = c.who();
        let db = db.clone();
        async move { ib::visible(&db, &who, bid).await.expect("visible") }
    };
    assert!(seen(&ca).await);
    assert!(seen(&cb).await, "another key bound to the same account reads the batch");
    assert!(!seen(&cc).await, "a key bound to another account does not");
    assert!(!seen(&cu).await, "a key bound to no account does not");
    let cancelled = ib::cancel(&eng, &cc.who(), bid).await.expect("cancel");
    assert!(cancelled.is_none(), "another account's key cannot cancel it");

    // An unbound key's batch belongs to that key (its name and its id) alone.
    let own = ib::submit(&eng, &cu, &one_item(), None).await.expect("submits");
    let own_id = own.batch_id;
    let seen_own = |c: &Caller| {
        let who = c.who();
        let db = db.clone();
        async move { ib::visible(&db, &who, own_id).await.expect("visible") }
    };
    assert!(seen_own(&cu).await);
    assert!(!seen_own(&ca).await, "a key bound to an account does not read an unbound key's batch");
    assert!(!seen_own(&ct).await, "a key re-created under the same name does not read it");
}
