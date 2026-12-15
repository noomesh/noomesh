// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Batch chat inference: the two HTTP adapters over one core.
//!
//! | lane | routes | who |
//! |---|---|---|
//! | service key (scope `chat`) | `POST /api/external/inference/batches`, `GET` / `DELETE .../{batch_id}` | the key's bound account, else the key's own consumer name |
//! | JWT (User tier and up) | `POST /api/inference/batches`, `GET` / `DELETE .../{batch_id}` | the account; an Operator or above may read and cancel any batch |
//!
//! Both lanes build a [`Caller`] from the credential alone (nothing in the
//! body can change it), then run the same core: render the body, check the
//! limits, store the batch, hand it to the runner (`crate::inference_batch`),
//! and wait up to `wait` seconds for it. A batch that is not the caller's is
//! answered exactly as one that never existed (404, never 403).

use std::sync::Arc;
use std::time::Instant;

use axum::{
    body::Bytes,
    extract::{rejection::BytesRejection, DefaultBodyLimit, Extension, Path, Query, State},
    http::{header::RETRY_AFTER, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::auth::{account_of, RequesterCtx, Role};
use crate::inference_batch::{self as ib, Cancelled, Caller, Cred, Page, Profile, Refusal, SubmitError, Who};
use crate::service_keys::{record_external_request, Consumer};
use crate::state::AppState;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/external/inference/batches", post(batch_submit_external).layer(DefaultBodyLimit::max(ib::MAX_BODY_BYTES + 1)))
        .route("/api/external/inference/batches/{batch_id}", get(batch_get_external).delete(batch_cancel_external))
        .route("/api/inference/batches", post(batch_submit_user).layer(DefaultBodyLimit::max(ib::MAX_BODY_BYTES + 1)))
        .route("/api/inference/batches/{batch_id}", get(batch_get_user).delete(batch_cancel_user))
}

const EXTERNAL_BASE: &str = "/api/external/inference/batches";
const USER_BASE: &str = "/api/inference/batches";
const WAIT_INSTEAD: &str = "end one, or read the batch without wait";
/// How long a cancel waits for the runner to end the batch before it answers.
const CANCEL_WAIT_SECS: u64 = 3;

// ───────────────────────────── shared pieces ─────────────────────────────

fn refusal_response(r: &Refusal) -> Response {
    let status = StatusCode::from_u16(r.status).unwrap_or(StatusCode::BAD_REQUEST);
    let mut resp = (status, Json(r.body())).into_response();
    if let Some(secs) = r.retry_after {
        if let Ok(v) = HeaderValue::from_str(&secs.to_string()) {
            resp.headers_mut().insert(RETRY_AFTER, v);
        }
    }
    resp
}

/// A store failure: the detail goes to the log, the caller gets the general line.
fn store_error(e: &sqlx::Error) -> Refusal {
    tracing::error!(error = %e, "inference_batch_store_error");
    Refusal::new(500, "internal_error", "the batch store failed; try again").with_retry_after(5)
}

fn parse_id(raw: &str) -> Result<Uuid, Refusal> {
    Uuid::parse_str(raw).map_err(|_| ib::not_found())
}

/// An `Idempotency-Key`: 1 to 200 visible ASCII characters.
fn idempotency_key(headers: &HeaderMap) -> Result<Option<String>, Refusal> {
    let Some(v) = headers.get("idempotency-key") else { return Ok(None) };
    let k = v.to_str().map(str::trim).unwrap_or("");
    if k.is_empty() || k.len() > 200 || !k.chars().all(|c| c.is_ascii_graphic()) {
        return Err(Refusal::new(400, "bad_idempotency_key", "Idempotency-Key must be 1-200 visible ASCII characters"));
    }
    Ok(Some(k.to_string()))
}

/// Whether `r` is a worker-delegated agent token (it gets the run-scoped
/// view whatever the account's role, as for operations).
fn is_delegated(r: &RequesterCtx) -> bool {
    r.act.as_ref().is_some_and(|a| a.sub == crate::worker_delegation::WORKER_ACTOR)
        || r.harness.as_deref().is_some_and(|h| h.starts_with(crate::worker_delegation::HARNESS_PREFIX))
}

#[derive(Deserialize, Default)]
struct GetQuery {
    wait: Option<u64>,
    after_done: Option<i64>,
    limit: Option<i64>,
    offset: Option<i64>,
}

/// The submit, from the raw body to the answer: `200` with every item when
/// the batch ended inside `wait`, else `202` with the handle and the items
/// that ended so far.
async fn submit_core(
    state: &Arc<AppState>,
    base: &str,
    caller: &Caller,
    headers: &HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<(StatusCode, Value), Refusal> {
    let too_large = || Refusal::new(413, "body_too_large", format!("the body is over {} bytes", ib::MAX_BODY_BYTES));
    let bytes = body.map_err(|e| if e.status() == StatusCode::PAYLOAD_TOO_LARGE { too_large() } else { Refusal::new(400, "bad_body", "the body could not be read") })?;
    if bytes.len() > ib::MAX_BODY_BYTES {
        return Err(too_large());
    }
    let parsed: Value = serde_json::from_slice(&bytes).map_err(|_| Refusal::new(400, "invalid_json", "the body is not valid JSON"))?;
    let idem = idempotency_key(headers)?;
    let spec = ib::render(&parsed, caller.max_items, caller.profile)?;
    let eng = ib::engine().ok_or_else(|| Refusal::new(503, "batch_unavailable", "batch inference has not started on this gateway").with_retry_after(5))?;
    // After validation: a refused body is not charged to the quota. Fail
    // closed, as the job submit does: the quota is what makes this door safe.
    let redis = state.redis.as_ref().ok_or_else(|| Refusal::new(503, "limiter_unavailable", "the submit limiter is unavailable; try again").with_retry_after(5))?;
    match redis.check_named_limit("batch-submit", &caller.owner_key, ib::SUBMITS_PER_WINDOW, ib::SUBMIT_WINDOW_SECS).await {
        Ok(crate::cache::RateResult::Allowed { .. }) => {}
        Ok(crate::cache::RateResult::Limited { retry_after }) => {
            return Err(Refusal::new(
                429,
                "submit_rate_limited",
                format!("batch submit limit reached: {} per hour per account", ib::SUBMITS_PER_WINDOW),
            )
            .with_retry_after(retry_after.max(1) as u64));
        }
        Err(e) => {
            tracing::error!(error = %e, "inference_batch_rate_limit_unavailable");
            return Err(Refusal::new(503, "limiter_unavailable", "the submit limiter is unavailable; try again").with_retry_after(5));
        }
    }
    let wait_secs = spec.wait_secs;
    // Stored and admitted on a task of its own: a client that drops the call
    // mid-commit still leaves a batch the runner runs.
    let submitted = ib::submit_detached(eng.clone(), caller.clone(), Arc::new(spec), idem).await.map_err(|e| match e {
        SubmitError::Refused(r) => r,
        SubmitError::Db(e) => store_error(&e),
    })?;
    let db = eng.db();
    let who = caller.who();
    // The batch is already running, so a caller at its bound on open waits
    // gets the handle at once instead of a refusal.
    let slot = if wait_secs > 0 { crate::wait::SLOTS.acquire(&caller.owner_key, WAIT_INSTEAD).ok() } else { None };
    if slot.is_some() {
        ib::wait_progress(db, submitted.batch_id, wait_secs, None).await.map_err(|e| store_error(&e))?;
    }
    drop(slot);
    // One ordered list of every item: all of them when the batch ended, else
    // the first page (its `next` is what a GET follows).
    let (ended, mut view) = ib::read(db, &who, submitted.batch_id, base, None).await.map_err(|e| store_error(&e))?.ok_or_else(ib::not_found)?;
    let status = if ended { StatusCode::OK } else { StatusCode::ACCEPTED };
    if submitted.replay {
        view["idempotent_replay"] = json!(true);
    }
    Ok((status, view))
}

/// The read, with the optional bounded long poll.
async fn get_core(base: &str, owner_key: &str, who: &Who, id: &str, q: &GetQuery) -> Result<Value, Refusal> {
    let batch_id = parse_id(id)?;
    let eng = ib::engine().ok_or_else(|| Refusal::new(503, "batch_unavailable", "batch inference has not started on this gateway").with_retry_after(5))?;
    let db = eng.db();
    let secs = q.wait.unwrap_or(0).min(ib::MAX_WAIT_SECS);
    if secs > 0 {
        // Visibility is decided before anything waits.
        if !ib::visible(db, who, batch_id).await.map_err(|e| store_error(&e))? {
            return Err(ib::not_found());
        }
        let _slot = crate::wait::SLOTS
            .acquire(owner_key, WAIT_INSTEAD)
            .map_err(|msg| Refusal::new(429, "too_many_waits", msg).with_retry_after(1))?;
        ib::wait_progress(db, batch_id, secs, q.after_done).await.map_err(|e| store_error(&e))?;
    }
    let read = ib::read(db, who, batch_id, base, Some(Page::new(q.limit, q.offset))).await.map_err(|e| store_error(&e))?;
    read.map(|(_, v)| v).ok_or_else(ib::not_found)
}

/// The cancel: set the flag, give the runner a moment, answer with the batch.
async fn cancel_core(base: &str, who: &Who, id: &str) -> Result<Value, Refusal> {
    let batch_id = parse_id(id)?;
    let eng = ib::engine().ok_or_else(|| Refusal::new(503, "batch_unavailable", "batch inference has not started on this gateway").with_retry_after(5))?;
    let outcome = ib::cancel(&eng, who, batch_id).await.map_err(|e| store_error(&e))?.ok_or_else(ib::not_found)?;
    if outcome == Cancelled::Requested {
        if let Err(e) = ib::wait_progress(eng.db(), batch_id, CANCEL_WAIT_SECS, None).await {
            tracing::warn!(error = %e, "inference_batch_cancel_wait_failed");
        }
    }
    let read = ib::read(eng.db(), who, batch_id, base, Some(Page::new(None, None))).await.map_err(|e| store_error(&e))?;
    let (_, mut view) = read.ok_or_else(ib::not_found)?;
    view["cancel"] = json!(if outcome == Cancelled::Requested { "requested" } else { "already_ended" });
    Ok(view)
}

// ───────────────────────────── the service-key lane ─────────────────────────────

fn audit(
    state: &Arc<AppState>,
    consumer: &str,
    kind: &str,
    units: Option<Value>,
    status: u16,
    started: Instant,
    code: Option<&str>,
) {
    tokio::spawn(record_external_request(
        state.db.clone(),
        consumer.to_string(),
        EXTERNAL_BASE,
        Some(kind.to_string()),
        None,
        None,
        units,
        status,
        started.elapsed().as_millis() as i64,
        None,
        code.map(str::to_string),
    ));
}

/// The key's caller: its bound account, else the key's own name.
async fn external_caller(state: &Arc<AppState>, consumer: &Consumer) -> Result<Caller, Refusal> {
    let owner_uuid = match consumer.user.as_deref() {
        Some(u) => Some(
            crate::repo::users::uuid_by_username(&state.db, account_of(u))
                .await
                .map_err(|e| store_error(&e))?
                .ok_or_else(|| Refusal::new(400, "account_not_found", "the account this key acts for does not exist"))?,
        ),
        None => None,
    };
    let (_, actor) = super::inference::bind_identity(None, None, Some(consumer), None, "batch");
    Ok(Caller {
        owner_uuid,
        consumer: Some(consumer.name.clone()),
        key_id: consumer.key_id,
        owner_key: owner_uuid.map(|u| u.to_string()).unwrap_or_else(|| format!("consumer:{}", consumer.name)),
        actor,
        audit_consumer: Some(consumer.name.clone()),
        rpm_limit: consumer.rpm_limit,
        cred: Cred { key_id: consumer.key_id, account: owner_uuid, jwt: false },
        profile: Profile::Full,
        max_items: ib::MAX_ITEMS,
        weight: ib::DEFAULT_OWNER_WEIGHT,
        sees_all: false,
    })
}

/// The service-key lane's answer for a missing scope.
fn missing_scope(state: &Arc<AppState>, consumer: &Consumer, started: Instant) -> Response {
    audit(state, &consumer.name, "batch", None, 403, started, Some("missing scope: chat"));
    (
        StatusCode::FORBIDDEN,
        Json(json!({"error": {"message": "service key lacks 'chat' scope", "type": "forbidden", "code": "missing_scope"}})),
    )
        .into_response()
}

/// Submit a batch of chat items (service key, scope `chat`): one call takes
/// an array of items, runs each through the single-chat path under a bound
/// and answers 200 with every item when the batch ends inside `wait`
/// seconds, else 202 with the handle and the first page of the batch's item list.
async fn batch_submit_external(
    State(state): State<Arc<AppState>>,
    Extension(consumer): Extension<Consumer>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let started = Instant::now();
    if !consumer.has_scope("chat") {
        return missing_scope(&state, &consumer, started);
    }
    let result = match external_caller(&state, &consumer).await {
        Ok(caller) => submit_core(&state, EXTERNAL_BASE, &caller, &headers, body).await,
        Err(r) => Err(r),
    };
    match result {
        Ok((status, view)) => {
            audit(&state, &consumer.name, "batch", view.pointer("/counts").cloned(), status.as_u16(), started, None);
            (status, Json(view)).into_response()
        }
        Err(r) => {
            audit(&state, &consumer.name, "batch", None, r.status, started, Some(r.code));
            refusal_response(&r)
        }
    }
}

/// A batch of chat items as its submitter sees it (service key, scope
/// `chat`): status, counts and the items; `wait` (at most 25 s) holds the
/// call until the batch ends, or with `after_done` until more items than that
/// have ended. A batch another caller submitted is a 404.
async fn batch_get_external(
    State(state): State<Arc<AppState>>,
    Extension(consumer): Extension<Consumer>,
    Path(batch_id): Path<String>,
    Query(q): Query<GetQuery>,
) -> Response {
    let started = Instant::now();
    if !consumer.has_scope("chat") {
        return missing_scope(&state, &consumer, started);
    }
    let result = match external_caller(&state, &consumer).await {
        Ok(caller) => get_core(EXTERNAL_BASE, &caller.owner_key, &caller.who(), &batch_id, &q).await,
        Err(r) => Err(r),
    };
    match result {
        Ok(view) => (StatusCode::OK, Json(view)).into_response(),
        Err(r) => refusal_response(&r),
    }
}

/// Cancel a batch of chat items (service key, scope `chat`): the runner
/// stops the running items, ends the rest as cancelled and keeps the results
/// already finished. A batch another caller submitted is a 404.
async fn batch_cancel_external(
    State(state): State<Arc<AppState>>,
    Extension(consumer): Extension<Consumer>,
    Path(batch_id): Path<String>,
) -> Response {
    let started = Instant::now();
    if !consumer.has_scope("chat") {
        return missing_scope(&state, &consumer, started);
    }
    let result = match external_caller(&state, &consumer).await {
        Ok(caller) => cancel_core(EXTERNAL_BASE, &caller.who(), &batch_id).await,
        Err(r) => Err(r),
    };
    match result {
        Ok(view) => (StatusCode::OK, Json(view)).into_response(),
        Err(r) => refusal_response(&r),
    }
}

// ───────────────────────────── the JWT lane ─────────────────────────────

/// The account behind a JWT. An Operator or above (not a delegated agent
/// token) may submit up to 256 items and read or cancel any batch.
async fn user_caller(state: &Arc<AppState>, ctx: &Option<Extension<RequesterCtx>>) -> Result<Caller, Refusal> {
    let Some(Extension(r)) = ctx else {
        return Err(Refusal::new(403, "account_required", "batch inference on this path is for an account: sign in with a user credential"));
    };
    let owner = crate::repo::users::uuid_by_username(&state.db, account_of(&r.sub))
        .await
        .map_err(|e| store_error(&e))?
        .ok_or_else(|| Refusal::new(400, "account_not_found", "this credential's account does not exist"))?;
    let privileged = r.role >= Role::Operator && !is_delegated(r);
    let (_, actor) = super::inference::bind_identity(Some(&r.sub), None, None, None, "batch");
    Ok(Caller {
        owner_uuid: Some(owner),
        consumer: None,
        key_id: None,
        owner_key: owner.to_string(),
        actor,
        audit_consumer: None,
        rpm_limit: None,
        cred: Cred { key_id: None, account: Some(owner), jwt: true },
        // A User gets the fields the single route's raw branch takes, with
        // thinking off; an Operator or above the full body.
        profile: if r.role >= Role::Operator { Profile::Full } else { Profile::Basic },
        max_items: if privileged { ib::MAX_ITEMS_OPERATOR } else { ib::MAX_ITEMS },
        weight: ib::DEFAULT_OWNER_WEIGHT,
        sees_all: privileged,
    })
}

/// Submit a batch of chat items (User tier and up): one call takes an array
/// of items, runs each through the single-chat path under a bound and
/// answers 200 with every item when the batch ends inside `wait` seconds,
/// else 202 with the handle and the first page of the batch's item list.
async fn batch_submit_user(
    State(state): State<Arc<AppState>>,
    ctx: Option<Extension<RequesterCtx>>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let result = match user_caller(&state, &ctx).await {
        Ok(caller) => submit_core(&state, USER_BASE, &caller, &headers, body).await,
        Err(r) => Err(r),
    };
    match result {
        Ok((status, view)) => (status, Json(view)).into_response(),
        Err(r) => refusal_response(&r),
    }
}

/// A batch of chat items as its owner sees it (User tier and up; an Operator
/// or above sees any): status, counts and the items; `wait` (at most 25 s)
/// holds the call until the batch ends, or with `after_done` until more items
/// than that have ended. A batch another account submitted is a 404.
async fn batch_get_user(
    State(state): State<Arc<AppState>>,
    ctx: Option<Extension<RequesterCtx>>,
    Path(batch_id): Path<String>,
    Query(q): Query<GetQuery>,
) -> Response {
    let result = match user_caller(&state, &ctx).await {
        Ok(caller) => get_core(USER_BASE, &caller.owner_key, &caller.who(), &batch_id, &q).await,
        Err(r) => Err(r),
    };
    match result {
        Ok(view) => (StatusCode::OK, Json(view)).into_response(),
        Err(r) => refusal_response(&r),
    }
}

/// Cancel a batch of chat items (User tier and up; an Operator or above may
/// cancel any): the runner stops the running items, ends the rest as
/// cancelled and keeps the results already finished. A batch another account
/// submitted is a 404.
async fn batch_cancel_user(
    State(state): State<Arc<AppState>>,
    ctx: Option<Extension<RequesterCtx>>,
    Path(batch_id): Path<String>,
) -> Response {
    let result = match user_caller(&state, &ctx).await {
        Ok(caller) => cancel_core(USER_BASE, &caller.who(), &batch_id).await,
        Err(r) => Err(r),
    };
    match result {
        Ok(view) => (StatusCode::OK, Json(view)).into_response(),
        Err(r) => refusal_response(&r),
    }
}

#[cfg(test)]
mod tests;
