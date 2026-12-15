// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Tests for the batch routes: the credentials each lane admits, the literal
//! route paths, the scope check on the service-key lane, the Idempotency-Key
//! rule and the refusal shape. The behaviour behind them (store, runner,
//! visibility) is `inference_batch/tests.rs`.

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
    assert!(caller.contains(r#"bind_identity(Some(&r.sub), None, None, None, "batch")"#));
    let ext = crate::test_src::fn_body(&code, "async fn external_caller(");
    assert!(ext.contains(r#"bind_identity(None, None, Some(consumer), None, "batch")"#));
    assert!(ext.contains("consumer.user"), "a bound key's batches belong to its account");
    // The body cannot name an owner: the renderer accepts no such field.
    for k in ["owner", "user", "user_id", "consumer", "actor", "source"] {
        assert!(ib::render(&json!({"items": [{"id": "a", "prompt": "x"}], k: "x"}), 64).is_err(), "{k}");
        assert!(ib::render(&json!({"items": [{"id": "a", "prompt": "x", k: "x"}]}), 64).is_err(), "{k}");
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
    let store = core.find("ib::submit(").expect("stores");
    assert!(render < limit && limit < store, "validate, then charge the quota, then store");
    assert!(core.contains("limiter_unavailable"));
    assert!(core.contains("ib::MAX_BODY_BYTES"));
}
