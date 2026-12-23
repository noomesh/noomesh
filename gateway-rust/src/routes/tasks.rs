// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Tasks.
//!
//!   POST /api/tasks              {objective, model?, loop_budget?, token_budget?}  → the task, started
//!                                (Idempotency-Key: a retry within 24 h returns the same task, "idempotent_replay": true)
//!   GET  /api/tasks?state=&limit=                                 → own tasks (operators: all)
//!   GET  /api/tasks/{id}                                          → with its budget and the owner's allowance
//!   POST /api/tasks/{id}/stop                                     → stopped (on a node's harness the loop in flight is cut now; in process it ends at its checkpoint)
//!   POST /api/tasks/stop         {via, user?}                     → stop the caller's own tasks created via `addon:<name>`, and cut their loops in flight
//!   POST /api/tasks/{id}/resubmit {token_budget?}                 → more tokens; a parked task resumes
//!   POST /api/tasks/{id}/ask      {question}                      → a question to the owner; parks at the boundary
//!   POST /api/tasks/{id}/answer   {text}                          → the owner's answer; a new loop starts
//!   POST /api/tasks/{id}/context  {text, revision}                → context an add-on pushes; applied at the next loop
//!   GET  /api/tasks/{id}/events?after=&limit=                     → the task's events after a sequence number
//!
//! An add-on acting through a delegated token (`addon_delegation`) reaches
//! these routes except resubmit, and sees ONLY the tasks it created for that
//! person (`created_via = addon:<name>`): its list is never the operator's
//! all-tasks view, and any other task answers 404, even to an operator's token.
//!
//! Resubmit, ask and answer are the token-budget switch's ways out (i83 G,
//! `task_budget`): only the task's OWNER may use them — an operator reads
//! and stops anyone's task, but does not spend or answer for them.
//!
//! A task is created FOR the caller — the person — and runs as them: on
//! the harness of the node holding its model, or in this process. Only
//! the owner or an operator may read or stop it.

use crate::audit::{AuditEvent, AuditKind};
use std::sync::Arc;

use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::addon_delegation::AddonDelegation;
use crate::auth::{RequesterCtx, Role};
use crate::routes::{AppError, AppResult};
use crate::state::AppState;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/tasks", get(tasks_list).post(tasks_create))
        .route("/api/tasks/{id}", get(tasks_get))
        .route("/api/tasks/stop", post(tasks_stop_via))
        .route("/api/tasks/{id}/stop", post(tasks_stop))
        .route("/api/tasks/{id}/resubmit", post(tasks_resubmit))
        .route("/api/tasks/{id}/ask", post(tasks_ask))
        .route("/api/tasks/{id}/answer", post(tasks_answer))
        .route("/api/tasks/{id}/context", post(tasks_context))
        .route("/api/tasks/{id}/events", get(tasks_events))
}

#[derive(Deserialize)]
struct CreateReq {
    objective: String,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    loop_budget: Option<u32>,
    /// Tokens its loops may spend; omit for no cap of its own.
    #[serde(default)]
    token_budget: Option<i64>,
    /// Context to start from (at most 32 KiB), saved as revision 1; never part of `objective`.
    #[serde(default)]
    context: Option<String>,
}

/// Whose task this is, and whether they may see everyone's.
///
/// The owner is the ACCOUNT, not the calling identity. A connection —
/// `owner/window-a1b2`, what an MCP window or a minted persona presents —
/// is not a row in `noo_users`, and the task insert resolves its owner to
/// a user UUID. So a task created from any connection landed with a NULL
/// owner, and an ownerless task never dispatches: "a harness acts as a
/// person" and there was no person. Every MCP window and every persona
/// token silently got controller-only turns.
///
/// `account_of` is the same rule permissions, history and usage already
/// use; provenance stays on the connection, ownership resolves to the
/// account.
fn person(ctx: &Option<Extension<RequesterCtx>>) -> Result<(String, bool), AppError> {
    match ctx {
        Some(Extension(r)) => Ok((crate::auth::account_of(&r.sub).to_string(), r.role >= Role::Operator)),
        None => Err(AppError::Forbidden("tasks belong to a person: a user token is required".into())),
    }
}

/// Create a task for the caller and start it on the node holding its model, or here.
async fn tasks_create(State(state): State<Arc<AppState>>, ctx: Option<Extension<RequesterCtx>>, adt: Option<Extension<AddonDelegation>>, headers: HeaderMap, Json(req): Json<CreateReq>) -> AppResult {
    let (user, _) = person(&ctx)?;
    let via = adt.as_ref().map(|Extension(a)| a.via());
    // A retried create returns the task the first one made (24 h, per owner
    // and per origin: a key never crosses from a direct create to an add-on's).
    let key = idempotency_key(&headers)?;
    let scope = via.clone().unwrap_or_default();
    if let Some(k) = key.as_deref() {
        if let Some(id) = crate::tasks::idempotent_task(&state.db, &user, &scope, k).await.map_err(|e| AppError::Internal(e.to_string()))? {
            return replay(&state, &id).await;
        }
    }
    let objective = req.objective.trim();
    if objective.is_empty() || objective.len() > 8000 {
        return Err(AppError::BadRequest("objective must be 1–8000 characters".into()));
    }
    if req.token_budget.is_some_and(|b| b <= 0) {
        return Err(AppError::BadRequest("token_budget must be a positive number of tokens".into()));
    }
    let task = crate::tasks::create(&state.db, &user, objective, req.model.as_deref(), req.loop_budget, req.token_budget, via.as_deref())
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    // Starting context is revision 1 of the task's context, saved before it runs.
    if let Some(text) = req.context.as_deref().filter(|t| !t.is_empty()) {
        use crate::task_context::ContextOutcome;
        let outcome = crate::task_context::submit(&state.db, &task.id, 1, text).await;
        if !matches!(outcome, Ok(ContextOutcome::Accepted)) {
            let _ = crate::tasks::discard_unstarted(&state.db, &task.id).await;
            return Err(match outcome {
                Ok(ContextOutcome::TooLarge) => AppError::BadRequest("context must be at most 32 KiB".into()),
                Ok(_) => AppError::Internal("the task's starting context was not accepted".into()),
                Err(e) => AppError::Internal(e.to_string()),
            });
        }
    }
    // Claim the key BEFORE starting: of two racing creates one wins; the loser
    // discards its never-started task and answers with the winner's.
    if let Some(k) = key.as_deref() {
        let winner = crate::tasks::claim_idempotency(&state.db, &user, &scope, k, &task.id).await.map_err(|e| AppError::Internal(e.to_string()))?;
        if winner != task.id {
            let _ = crate::tasks::discard_unstarted(&state.db, &task.id).await;
            return replay(&state, &winner).await;
        }
    }
    let started = crate::tasks::start(&state, &task).await.map_err(|e| AppError::Internal(e.to_string()))?;
    crate::audit::record(
        &state.db,
        AuditEvent::new(AuditKind::TaskCreated, &user, &task.id)
            .outcome(crate::audit::Outcome::custom("started"))
            .details(json!({"node": started.node, "dispatched": started.dispatched, "loop_budget": task.loop_budget, "token_budget": task.token_budget})),
    ).await;
    let task = crate::tasks::get(&state.db, &task.id).await.map_err(|e| AppError::Internal(e.to_string()))?.unwrap_or(task);
    // `dispatched` and `why` say whether a NODE took the turn and, when
    // none did, what stopped it. Without them the answer is a container
    // id the caller cannot interpret — see `harness_node_explained`.
    Ok(Json(json!({
        "task": task,
        "node": started.node,
        "dispatched": started.dispatched,
        "queued": started.queued,
        "why": started.why,
    })))
}

/// The `Idempotency-Key` header: 1-200 visible characters, or absent.
fn idempotency_key(headers: &HeaderMap) -> Result<Option<String>, AppError> {
    let Some(v) = headers.get("idempotency-key") else { return Ok(None) };
    let k = v.to_str().map(str::trim).unwrap_or("");
    if k.is_empty() || k.len() > 200 || !k.chars().all(|c| c.is_ascii_graphic()) {
        return Err(AppError::BadRequest("Idempotency-Key must be 1-200 visible ASCII characters".into()));
    }
    Ok(Some(k.to_string()))
}

/// The answer to a create whose key was seen before: the same shape as a
/// fresh create, from the task as it is now.
async fn replay(state: &AppState, id: &str) -> AppResult {
    let task = crate::tasks::get(&state.db, id).await.map_err(|e| AppError::Internal(e.to_string()))?.ok_or_else(|| AppError::NotFound("task not found".into()))?;
    Ok(Json(json!({
        "task": task,
        "node": task.node,
        "dispatched": task.state != "open",
        "why": null,
        "idempotent_replay": true,
    })))
}

#[derive(Deserialize, Default)]
struct ListQuery {
    state: Option<String>,
    limit: Option<i64>,
    user: Option<String>,
}

/// List the caller's tasks (an operator may list everyone's, or one person's with `user=`).
async fn tasks_list(State(state): State<Arc<AppState>>, ctx: Option<Extension<RequesterCtx>>, adt: Option<Extension<AddonDelegation>>, Query(q): Query<ListQuery>) -> AppResult {
    let (user, privileged) = person(&ctx)?;
    // An add-on sees the caller's tasks it created and nothing else, even when
    // the person is an operator: this path never takes the all-tasks branch.
    if let Some(Extension(a)) = adt {
        let tasks = crate::tasks::list_via(&state.db, &user, &a.via(), q.state.as_deref(), q.limit.unwrap_or(50))
            .await
            .map_err(|e| AppError::Internal(e.to_string()))?;
        return Ok(Json(json!({"tasks": tasks})));
    }
    let owner = if privileged { q.user } else { Some(user) };
    let tasks = crate::tasks::list(&state.db, owner.as_deref(), q.state.as_deref(), q.limit.unwrap_or(50))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    Ok(Json(json!({"tasks": tasks})))
}

async fn owned(state: &AppState, ctx: &Option<Extension<RequesterCtx>>, adt: &Option<Extension<AddonDelegation>>, id: &str) -> Result<crate::tasks::Task, AppError> {
    let (user, privileged) = person(ctx)?;
    let task = crate::tasks::get(&state.db, id).await.map_err(|e| AppError::Internal(e.to_string()))?;
    let Some(task) = task else { return Err(AppError::NotFound("task not found".into())) };
    if !visible(&task, &user, privileged, adt.as_ref().map(|Extension(a)| a)) {
        return Err(AppError::NotFound("task not found".into()));
    }
    Ok(task)
}

/// May this caller see `task` at all? A person sees their own (an operator,
/// anyone's); an add-on's delegated token sees only what that add-on created
/// for that person, whoever the person is: a task id confers nothing.
fn visible(task: &crate::tasks::Task, user: &str, privileged: bool, adt: Option<&AddonDelegation>) -> bool {
    match adt {
        Some(a) => task.owner.as_deref() == Some(user) && task.created_via.as_deref() == Some(a.via().as_str()),
        None => privileged || task.owner.as_deref() == Some(user),
    }
}

/// One task, with its loops, state, result — and its children, if it delegated or fanned out.
async fn tasks_get(State(state): State<Arc<AppState>>, ctx: Option<Extension<RequesterCtx>>, adt: Option<Extension<AddonDelegation>>, Path(id): Path<String>) -> AppResult {
    let task = owned(&state, &ctx, &adt, &id).await?;
    let children = crate::tasks::children(&state.db, &task.id).await.map_err(|e| AppError::Internal(e.to_string()))?;
    // Additive: what the task actually called. Omitted when unreadable, so
    // a reader never mistakes "could not tell" for "called nothing".
    let mut out = json!({"task": task, "children": children});
    if let Some(t) = crate::tasks::tools_called(&state.db, &task.conversation_id).await {
        out["tools"] = json!({"count": t.count, "names": t.names});
    }
    // The owner's allowance beside the task's own budget: the switch reads
    // both. Null when the owner has none (or it could not be read).
    if let Some(owner) = task.owner.as_deref() {
        if let Ok(Some(a)) = crate::task_budget::allowance_use(&state.db, owner).await {
            out["allowance"] = json!({"period": a.period, "limit": a.limit, "spent": a.spent, "remaining": a.remaining()});
        }
    }
    Ok(Json(out))
}

/// The task, if the caller OWNS it — not merely may read it. The budget's
/// ways out spend the owner's tokens and speak for the owner.
async fn owner_only(state: &AppState, ctx: &Option<Extension<RequesterCtx>>, adt: &Option<Extension<AddonDelegation>>, id: &str) -> Result<crate::tasks::Task, AppError> {
    let (user, _) = person(ctx)?;
    let task = owned(state, ctx, adt, id).await?;
    if task.owner.as_deref() != Some(user.as_str()) {
        return Err(AppError::Forbidden("only the task's owner may do this".into()));
    }
    Ok(task)
}

#[derive(Deserialize, Default)]
struct ResubmitReq {
    #[serde(default)]
    token_budget: Option<i64>,
}

/// Give a task more tokens: a task parked because its budget ran out resumes from its checkpoint; on a running task only its cap changes.
async fn tasks_resubmit(State(state): State<Arc<AppState>>, ctx: Option<Extension<RequesterCtx>>, adt: Option<Extension<AddonDelegation>>, Path(id): Path<String>, body: Option<Json<ResubmitReq>>) -> AppResult {
    // Raising a budget spends the owner's tokens: it needs the person directly.
    if adt.is_some() {
        return Err(AppError::Forbidden("resubmit needs the person directly, not an add-on".into()));
    }
    let task = owner_only(&state, &ctx, &adt, &id).await?;
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let (after, started) = crate::task_budget::resubmit(&state, &task, req.token_budget).await?;
    let (user, _) = person(&ctx)?;
    crate::audit::record(
        &state.db,
        AuditEvent::new(AuditKind::TaskResubmitted, &user, &task.id)
            .outcome(if started.is_some() { crate::audit::Outcome::custom("resumed") } else { crate::audit::Outcome::custom("adjusted") })
            .details(json!({"token_budget": after.token_budget, "tokens_spent": after.tokens_spent})),
    ).await;
    Ok(Json(json!({
        "task": after,
        "resumed": started.is_some(),
        "node": started.as_ref().map(|s| s.node.clone()),
        "dispatched": started.as_ref().map(|s| s.dispatched),
    })))
}

#[derive(Deserialize)]
struct AskReq {
    question: String,
}

/// Ask the task's owner a question the loop cannot go on without: posted to its thread; the task waits for the answer from the next loop boundary.
async fn tasks_ask(State(state): State<Arc<AppState>>, ctx: Option<Extension<RequesterCtx>>, adt: Option<Extension<AddonDelegation>>, Path(id): Path<String>, Json(req): Json<AskReq>) -> AppResult {
    let task = owner_only(&state, &ctx, &adt, &id).await?;
    crate::task_budget::ask(&state, &task, &req.question).await?;
    Ok(Json(json!({"asked": true, "task_id": task.id})))
}

#[derive(Deserialize)]
struct AnswerReq {
    text: String,
}

/// Answer the question a task asked: a new loop starts with the question and the answer.
async fn tasks_answer(State(state): State<Arc<AppState>>, ctx: Option<Extension<RequesterCtx>>, adt: Option<Extension<AddonDelegation>>, Path(id): Path<String>, Json(req): Json<AnswerReq>) -> AppResult {
    let task = owner_only(&state, &ctx, &adt, &id).await?;
    let (after, started) = crate::task_budget::answer(&state, &task, &req.text).await?;
    let (user, _) = person(&ctx)?;
    crate::audit::record(
        &state.db,
        AuditEvent::new(AuditKind::TaskAnswered, &user, &task.id)
            .outcome(crate::audit::Outcome::custom("resumed"))
            .details(json!({"node": started.node})),
    ).await;
    Ok(Json(json!({"task": after, "node": started.node, "dispatched": started.dispatched, "queued": started.queued, "why": started.why})))
}

/// Add what became of a stopped task's loop to an answer or an audit row:
/// the state it `was` in, `cut` (true only when the harness confirmed it) and
/// `cut_state`. The one place these are written.
fn with_cut(mut into: Value, was: &str, cut: crate::tasks::Cut) -> Value {
    into["was"] = json!(was);
    into["cut"] = json!(cut.confirmed());
    into["cut_state"] = json!(cut.as_str());
    into
}

/// Stop a task: it is `stopped` now. On a node's harness the loop in flight
/// is cut there at once (`cut` true: the harness confirmed it, frees its slot
/// and the node's queue moves up); a task running in process ends its loop at
/// the next checkpoint, and its loops' tool calls stand. `was`, `cut` and
/// `cut_state` let the caller say which (i227).
async fn tasks_stop(State(state): State<Arc<AppState>>, ctx: Option<Extension<RequesterCtx>>, adt: Option<Extension<AddonDelegation>>, Path(id): Path<String>) -> AppResult {
    let task = owned(&state, &ctx, &adt, &id).await?;
    let stopped = crate::tasks::stop(&state.db, &task.id).await.map_err(|e| AppError::Internal(e.to_string()))?;
    let outcome = if stopped {
        crate::tasks::send_cut(&state, task.node.as_deref(), &task.state, &task.id).await
    } else {
        crate::tasks::Cut::NotRunning
    };
    let (user, _) = person(&ctx)?;
    crate::audit::record(
        &state.db,
        AuditEvent::new(AuditKind::TaskStopped, &user, &task.id)
            .outcome(if stopped { crate::audit::Outcome::custom("stopped") } else { crate::audit::Outcome::custom("not_running") })
            .details(with_cut(json!({}), &task.state, outcome)),
    ).await;
    Ok(Json(with_cut(json!({"stopped": stopped, "task_id": task.id}), &task.state, outcome)))
}

#[derive(Deserialize)]
struct StopViaReq {
    via: String,
    #[serde(default)]
    user: Option<String>,
}

/// Revoke background work: stop every unfinished task the caller owns that was
/// created `via` an add-on, and cut each loop in flight on a node's harness.
/// All are stopped before any is cut. `sweep` says what the cuts did: `state`
/// (`done`, `pending` when they outlast the wait, `failed`) and, when `done`,
/// `loops_cut` (confirmed) and `cuts_unconfirmed`. The owner, or that add-on's own delegated token,
/// stops the caller's; an operator may name another person with `user`.
async fn tasks_stop_via(State(state): State<Arc<AppState>>, ctx: Option<Extension<RequesterCtx>>, adt: Option<Extension<AddonDelegation>>, Json(req): Json<StopViaReq>) -> AppResult {
    let (user, privileged) = person(&ctx)?;
    let via = req.via.trim();
    if via.strip_prefix(crate::addon_delegation::ACTOR_PREFIX).is_none_or(str::is_empty) {
        return Err(AppError::BadRequest("via must be addon:<name>".into()));
    }
    let owner = match (adt.as_ref(), req.user) {
        // An add-on revokes its own work for the person it holds a token for, nothing else.
        (Some(_), Some(_)) => return Err(AppError::Forbidden("an add-on's token cannot name another user".into())),
        (Some(Extension(a)), None) if a.via() != via => return Err(AppError::Forbidden("an add-on's token may revoke only its own work".into())),
        (Some(_), None) => user.clone(),
        (None, Some(u)) if privileged => u,
        (None, Some(_)) => return Err(AppError::Forbidden("naming another user needs the operator role".into())),
        (None, None) => user.clone(),
    };
    // The request's origin, read here: the task below is outside it.
    let details = crate::audit_context::with_origin(json!({"via": via, "owner": owner}));
    let (tell, stopped) = tokio::sync::oneshot::channel();
    let sweep = tokio::spawn(revoke_via(state, user, owner.clone(), via.to_string(), details, tell));
    let ids = stopped
        .await
        .map_err(|_| AppError::Internal("the revoke did not finish; the task list shows what it stopped".into()))?
        .map_err(AppError::Internal)?;
    let sweep = super::users::sweep_answer(tokio::time::timeout(super::users::SWEEP_WAIT, sweep).await);
    Ok(Json(json!({"stopped": ids, "count": ids.len(), "via": via, "owner": owner, "sweep": sweep})))
}

/// The whole of a revoke, run in a task of its own: once begun it goes on when
/// the caller hangs up or stops waiting. It stops the rows, writes one audit
/// row naming them (`tasks_revoked`; none when nothing was stopped), and only
/// then tells the route the ids (`tell`) and sends the cuts: the row does not
/// wait for them, so a gateway that restarts while cuts are unanswered has
/// already written it (best effort, like every audit row). Each task's own
/// row, with what became of its loop, follows the cuts; a restart before then
/// leaves it unwritten. Returns the counts for the answer.
async fn revoke_via(state: Arc<AppState>, by: String, owner: String, via: String, details: Value, tell: tokio::sync::oneshot::Sender<Result<Vec<String>, String>>) -> Value {
    let tasks = match crate::tasks::stop_via(&state.db, &owner, &via).await {
        Ok(tasks) => tasks,
        Err(e) => {
            // The route answers with the error.
            let _ = tell.send(Err(e.to_string()));
            return Value::Null;
        }
    };
    let ids: Vec<String> = tasks.iter().map(|(id, _, _)| id.to_string()).collect();
    if !ids.is_empty() {
        let mut row = details.clone();
        row["tasks"] = json!(ids);
        row["count"] = json!(ids.len());
        crate::audit::record(&state.db, AuditEvent::new(AuditKind::TasksRevoked, &by, &via).details(row)).await;
    }
    let _ = tell.send(Ok(ids));
    let cuts = crate::tasks::cut_stopped(&state, &tasks, "background_revoked").await;
    for ((id, _, was), cut) in tasks.iter().zip(&cuts) {
        crate::audit::record(
            &state.db,
            AuditEvent::new(AuditKind::TaskStopped, &by, &id.to_string())
                .outcome(crate::audit::Outcome::custom("background_revoked"))
                .details(with_cut(details.clone(), was, *cut)),
        ).await;
    }
    let done = crate::tasks::AccountStop::of(&cuts);
    json!({"loops_cut": done.cut, "cuts_unconfirmed": done.unconfirmed})
}

#[derive(Deserialize)]
struct ContextReq {
    text: String,
    revision: i32,
}

/// Context an add-on pushes into a running task: revisions are monotonic per
/// task and a retry of the same revision is a no-op, picked up at the next
/// loop boundary. Distinct from `answer`, which needs a pending question.
async fn tasks_context(State(state): State<Arc<AppState>>, ctx: Option<Extension<RequesterCtx>>, adt: Option<Extension<AddonDelegation>>, Path(id): Path<String>, Json(req): Json<ContextReq>) -> Result<Response, AppError> {
    use crate::task_context::ContextOutcome;
    // Context speaks for the owner, like an answer: an operator reads and
    // stops anyone's task but does not tell it what its owner meant.
    let task = owner_only(&state, &ctx, &adt, &id).await?;
    if req.revision < 1 {
        return Err(AppError::BadRequest("revision must be an integer >= 1".into()));
    }
    if req.text.is_empty() {
        return Err(AppError::BadRequest("text must not be empty".into()));
    }
    let outcome = crate::task_context::submit(&state.db, &task.id, req.revision, &req.text).await.map_err(|e| AppError::Internal(e.to_string()))?;
    Ok(match outcome {
        ContextOutcome::Accepted => Json(json!({"task_id": task.id, "revision": req.revision, "accepted": true, "applies": "next_loop"})).into_response(),
        ContextOutcome::Duplicate { current } => Json(json!({"task_id": task.id, "revision": req.revision, "accepted": false, "current_revision": current})).into_response(),
        ContextOutcome::Conflict { current } => (StatusCode::CONFLICT, Json(json!({"error": "revision conflict: a lower revision, or the same revision with different text", "current_revision": current}))).into_response(),
        ContextOutcome::Terminal { state } => (StatusCode::CONFLICT, Json(json!({"error": "the task has finished", "state": state}))).into_response(),
        ContextOutcome::TooLarge => (StatusCode::PAYLOAD_TOO_LARGE, Json(json!({"error": "context text is larger than 32 KiB"}))).into_response(),
    })
}

#[derive(Deserialize, Default)]
struct EventsQuery {
    after: Option<i64>,
    limit: Option<i64>,
}

/// The task's events after `after` (default: from the start), oldest first.
async fn tasks_events(State(state): State<Arc<AppState>>, ctx: Option<Extension<RequesterCtx>>, adt: Option<Extension<AddonDelegation>>, Path(id): Path<String>, Query(q): Query<EventsQuery>) -> AppResult {
    let task = owned(&state, &ctx, &adt, &id).await?;
    let page = crate::task_events::list_after(&state.db, &task.id, q.after.unwrap_or(0).max(0), q.limit.unwrap_or(100).clamp(1, 500))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    Ok(Json(json!(page)))
}

#[cfg(test)]
mod owner_tests {
    use super::person;
    use crate::auth::{RequesterCtx, Role};
    use axum::Extension;

    fn ctx(sub: &str) -> Option<Extension<RequesterCtx>> {
        Some(Extension(RequesterCtx {
            sub: sub.into(),
            scopes: vec!["read".into(), "write".into()],
            role: Role::Admin,
            harness: None,
            act: None,
        }))
    }

    /// A task's owner is the ACCOUNT, never the connection.
    ///
    /// `noo_tasks.owner_uuid` resolves through `noo_users`, and a
    /// connection (`owner/window-a1b2` — an MCP window, a minted persona)
    /// has no row there. Owning a task by the raw subject wrote NULL, and
    /// `tasks::start` refuses to dispatch an ownerless task because "a
    /// harness acts as a person". Every window and every persona silently
    /// got controller-only turns.
    ///
    /// This exercises `person` itself: an earlier version of this test
    /// asserted on `account_of`, which was already correct, so restoring
    /// the bug did not trip it.
    #[test]
    fn a_connection_owns_its_task_as_its_account() {
        let (owner, _) = person(&ctx("owner/window-a1b2")).expect("a person");
        assert_eq!(owner, "owner", "a connection must own its task as its ACCOUNT, or the task is ownerless and never dispatches");
        let (owner, _) = person(&ctx("personifai-prov/persona-alice")).expect("a person");
        assert_eq!(owner, "personifai-prov");
    }

    /// The common case must be untouched.
    #[test]
    fn an_account_owns_its_task_as_itself() {
        let (owner, _) = person(&ctx("owner")).expect("a person");
        assert_eq!(owner, "owner");
    }

    /// PINNED (i83 G): resubmit, ask and answer go through `owner_only` —
    /// an operator who may READ a task may not spend or answer for it.
    #[test]
    fn the_budget_ways_out_are_owner_only() {
        let src = include_str!("tasks.rs");
        let own = crate::test_src::own_code(src);
        for f in ["async fn tasks_resubmit(", "async fn tasks_ask(", "async fn tasks_answer(", "async fn tasks_context("] {
            let body = crate::test_src::fn_body(&own, f);
            assert!(body.contains("owner_only(&state, &ctx, &adt, &id)"), "{f} must check the owner");
        }
        let guard = &src[src.find("async fn owner_only(").unwrap()..];
        assert!(guard[..600].contains("task.owner.as_deref() != Some(user.as_str())"));
    }

    /// No identity at all is still a refusal, not an ownerless task.
    #[test]
    fn no_requester_is_refused() {
        assert!(person(&None).is_err());
    }
}

#[cfg(test)]
mod stop_tests {
    //! What the stop routes send to a node, and what they say about it. The
    //! handlers run on a bus that records what it is sent (`test_bus`) and a
    //! real schema (skipped without `NOO_BROKER_TEST_DSN`).
    use super::*;
    use crate::ops::tests::{scratch, DB_LOCK};
    use crate::repo::perspectives::fixtures::{add_user, audit_column};
    use crate::tasks::{task_subject, Cut, Marked};
    use crate::test_bus::TestBus;

    const VIA: &str = "addon:rhaddon";

    fn caller(sub: &str) -> Option<Extension<RequesterCtx>> {
        Some(Extension(RequesterCtx { sub: sub.into(), scopes: vec!["read".into()], role: Role::User, harness: None, act: None }))
    }

    async fn state_on(db: &sqlx::PgPool, bus: &TestBus) -> Arc<AppState> {
        let mut state = AppState::for_router_harness(&crate::config::AppConfig::default(), db.clone()).await.expect("state");
        state.nats = bus.client.clone();
        Arc::new(state)
    }

    async fn queued(db: &sqlx::PgPool, owner: &str, via: Option<&str>) -> String {
        crate::tasks::create(db, owner, "check the stop", None, None, None, via).await.expect("create").id
    }

    async fn running(db: &sqlx::PgPool, owner: &str, via: Option<&str>, node: &str) -> String {
        let id = queued(db, owner, via).await;
        assert_eq!(crate::tasks::mark_running(db, &id, Some(node)).await.expect("mark"), Marked::Yes);
        id
    }

    async fn state_of(db: &sqlx::PgPool, id: &str) -> String {
        crate::tasks::get(db, id).await.expect("read").expect("a row").state
    }

    fn revoke() -> Json<StopViaReq> {
        Json(StopViaReq { via: VIA.into(), user: None })
    }

    #[test]
    fn an_answer_says_cut_only_for_a_confirmed_cut() {
        for (cut, said, name) in [
            (Cut::Confirmed, true, "cut"),
            (Cut::NotHeld, false, "not_held"),
            (Cut::Unconfirmed, false, "unconfirmed"),
            (Cut::NotSent, false, "not_sent"),
            (Cut::NotRunning, false, "not_running"),
        ] {
            let got = with_cut(json!({"task_id": "t-1"}), "running", cut);
            assert_eq!(got, json!({"task_id": "t-1", "was": "running", "cut": said, "cut_state": name}));
        }
    }

    /// The stop is sent to the task's node, and the answer and the audit row
    /// say what its harness said; with no answer in time, not `cut`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stop_is_sent_to_the_node_and_answers_what_the_harness_said() {
        let _serial = DB_LOCK.lock().await;
        let Some(db) = scratch("task_stop_route").await else { return };
        for (user, reply, cut, cut_state) in [
            ("sr-held", Some(r#"{"cut": true}"#), true, "cut"),
            ("sr-not-held", Some(r#"{"cut": false}"#), false, "not_held"),
            ("sr-silent", None, false, "unconfirmed"),
        ] {
            let mut bus = TestBus::start(reply).await;
            let state = state_on(&db, &bus).await;
            add_user(&db, user, "user").await;
            let id = running(&db, user, None, "node_a").await;
            let Json(got) = tasks_stop(State(state), caller(user), None, Path(id.clone())).await.expect("an answer");
            assert_eq!(got, json!({"stopped": true, "task_id": id, "was": "running", "cut": cut, "cut_state": cut_state}));
            assert_eq!(bus.request().await, (task_subject("node_a"), json!({"stop": id})));
            assert!(bus.is_quiet(), "one stop is sent");
            assert_eq!(state_of(&db, &id).await, "stopped");
            let rows = audit_column(&db, "details", "task_stopped", user).await;
            assert_eq!(rows.len(), 1, "{rows:?}");
            let row: Value = serde_json::from_str(&rows[0]).expect("details");
            assert_eq!((&row["was"], &row["cut"], &row["cut_state"]), (&json!("running"), &json!(cut), &json!(cut_state)));
        }
    }

    /// No harness answers here, so the first stop is seen while the route
    /// still waits: by then every task is stopped. Both cuts share one wait
    /// (one after the other they outlast it, and the answer is `pending`).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_revoke_stops_every_task_before_it_cuts_any() {
        let _serial = DB_LOCK.lock().await;
        let Some(db) = scratch("task_revoke_order").await else { return };
        for u in ["rv-alice", "rv-bob"] {
            add_user(&db, u, "user").await;
        }
        let mut bus = TestBus::start(None).await;
        let state = state_on(&db, &bus).await;
        let (a, b) = (running(&db, "rv-alice", Some(VIA), "node_a").await, running(&db, "rv-alice", Some(VIA), "node_b").await);
        let direct = running(&db, "rv-alice", None, "node_a").await;
        let others = running(&db, "rv-bob", Some(VIA), "node_a").await;
        let call = tokio::spawn(tasks_stop_via(State(state), caller("rv-alice"), None, revoke()));
        let first = bus.request().await;
        for id in [&a, &b] {
            assert_eq!(state_of(&db, id).await, "stopped", "before the first cut");
        }
        assert!(!call.is_finished(), "the route waits for the harness");
        let mut sent = vec![first, bus.request().await];
        sent.sort_by(|x, y| x.0.cmp(&y.0));
        assert_eq!(sent, vec![(task_subject("node_a"), json!({"stop": a})), (task_subject("node_b"), json!({"stop": b}))]);
        let Json(got) = call.await.expect("join").expect("an answer");
        assert_eq!(got["count"], json!(2));
        assert_eq!(got["sweep"], json!({"state": "done", "loops_cut": 0, "cuts_unconfirmed": 2}), "nothing is called cut unconfirmed");
        assert!(bus.is_quiet(), "no other task is sent a stop");
        for id in [&direct, &others] {
            assert_eq!(state_of(&db, id).await, "running", "not this add-on's work for this person");
        }
    }

    /// The revoke's own row is there while its cut is unanswered, and a caller
    /// that hangs up then ends neither the cut nor the task's row.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_revoke_is_audited_before_its_cuts_answer_and_outlives_its_caller() {
        let _serial = DB_LOCK.lock().await;
        let Some(db) = scratch("task_revoke_audit").await else { return };
        add_user(&db, "rv-dave", "user").await;
        let mut bus = TestBus::start(None).await;
        let state = state_on(&db, &bus).await;
        let id = running(&db, "rv-dave", Some(VIA), "node_a").await;
        let call = tokio::spawn(tasks_stop_via(State(state), caller("rv-dave"), None, revoke()));
        assert_eq!(bus.request().await, (task_subject("node_a"), json!({"stop": id})));
        let rows = audit_column(&db, "details", "tasks_revoked", "rv-dave").await;
        assert_eq!(rows.len(), 1, "{rows:?}");
        let row: Value = serde_json::from_str(&rows[0]).expect("details");
        assert_eq!((&row["via"], &row["owner"]), (&json!(VIA), &json!("rv-dave")));
        assert_eq!((&row["tasks"], &row["count"]), (&json!([id]), &json!(1)));
        assert!(audit_column(&db, "details", "task_stopped", "rv-dave").await.is_empty(), "the cut is unanswered");
        assert!(!call.is_finished());
        call.abort();
        let mut said = Vec::new();
        for _ in 0..200 {
            said = audit_column(&db, "details", "task_stopped", "rv-dave").await;
            if !said.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert_eq!(said.len(), 1, "{said:?}");
        let row: Value = serde_json::from_str(&said[0]).expect("details");
        assert_eq!((&row["cut"], &row["cut_state"]), (&json!(false), &json!("unconfirmed")));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_revoke_answers_and_audits_the_cuts_a_harness_confirmed() {
        let _serial = DB_LOCK.lock().await;
        let Some(db) = scratch("task_revoke_cut").await else { return };
        add_user(&db, "rv-carol", "user").await;
        let mut bus = TestBus::start(Some(r#"{"cut": true}"#)).await;
        let state = state_on(&db, &bus).await;
        let (held, waiting) = (running(&db, "rv-carol", Some(VIA), "node_a").await, queued(&db, "rv-carol", Some(VIA)).await);
        let Json(got) = tasks_stop_via(State(state.clone()), caller("rv-carol"), None, revoke()).await.expect("an answer");
        let mut ids: Vec<&str> = got["stopped"].as_array().expect("ids").iter().filter_map(Value::as_str).collect();
        ids.sort_unstable();
        let mut want = vec![held.as_str(), waiting.as_str()];
        want.sort_unstable();
        assert_eq!(ids, want);
        assert_eq!(got["sweep"], json!({"state": "done", "loops_cut": 1, "cuts_unconfirmed": 0}));
        assert_eq!(bus.request().await, (task_subject("node_a"), json!({"stop": held})));
        assert!(bus.is_quiet(), "a queued task has no loop to cut");
        assert_eq!(audit_column(&db, "outcome", "task_stopped", "rv-carol").await, vec!["background_revoked"; 2]);
        let mut said: Vec<(String, bool)> = audit_column(&db, "details", "task_stopped", "rv-carol")
            .await
            .iter()
            .map(|d| serde_json::from_str::<Value>(d).expect("details"))
            .map(|d| (d["cut_state"].as_str().unwrap_or_default().to_string(), d["cut"] == true))
            .collect();
        said.sort();
        assert_eq!(said, vec![("cut".to_string(), true), ("not_running".to_string(), false)]);
        // Nothing is left to stop: the same call again sends nothing.
        let Json(again) = tasks_stop_via(State(state), caller("rv-carol"), None, revoke()).await.expect("an answer");
        assert_eq!((&again["count"], &again["sweep"]["state"]), (&json!(0), &json!("done")));
        assert_eq!(audit_column(&db, "outcome", "tasks_revoked", "rv-carol").await, vec!["ok"], "one row for the call that stopped tasks");
        assert!(bus.is_quiet());
    }
}
