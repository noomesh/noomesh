// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Decisions: a choice from the caller's short list, one per item.
//!
//! | lane | route | who |
//! |---|---|---|
//! | service key (scope `decision`) | `POST /api/external/decisions`, and `POST /api/external/inference` with `kind: "decision"` | the key |
//! | JWT (User tier and up) | `POST /api/inference/decisions` | the account; an exchanged add-on token needs `decision` (`auth::account_inference_scope`) |
//!
//! The contract (`crate::decision`) reads the request, builds the prompt and
//! checks every reply. This module finds the models, asks them and records the
//! call. Every answer comes from a chat class: a node has no decision role.
//!
//! WHICH MODEL. The request's `model` (a class, an alias or a model), else the
//! purpose `decision`, which is `chat-default` until an operator points it
//! somewhere. Only a model of this mesh on an engine that can hold an answer to
//! a list of choices is asked. `served.fallback` is true when another model
//! answered than was asked for: a stand-in for a class with nothing live, or
//! the default chat class where `decision` names no model of its own.
//!
//! CONTENT RULE. Item text, the rule, option text and a model's reply are in no
//! log line, no audit row and no error. This module records counts and codes,
//! and the chat path keeps a failing backend's words out of its own lines for
//! [`SOURCE`] (`raw_chat::BackendText`), since they can repeat the request.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use axum::{
    body::Bytes,
    extract::{rejection::BytesRejection, DefaultBodyLimit, Extension, State},
    http::{header::RETRY_AFTER, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use futures::future::BoxFuture;
use futures::StreamExt as _;
use serde_json::{json, Value};
use tokio::sync::Semaphore;

use super::raw_chat::{self, Outcome, RawChatError};
use crate::auth::RequesterCtx;
use crate::coordinator::classes::{self, Candidate};
use crate::coordinator::{self, thinking};
use crate::decision::{self, Confidence, Failure, Item, ItemResult, Prompt, Refusal, Request, Served, Usage};
use crate::service_keys::{record_external_request, Consumer};
use crate::state::AppState;
use crate::usage::UsageActor;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/external/decisions", post(decisions_external).layer(DefaultBodyLimit::max(decision::MAX_BODY_BYTES + 1)))
        .route("/api/inference/decisions", post(decisions_user).layer(DefaultBodyLimit::max(decision::MAX_BODY_BYTES + 1)))
}

const EXTERNAL: &str = "/api/external/decisions";
const SCOPE: &str = "decision";
/// The `source` of a decision's usage rows and log lines. It is not an
/// interactive source: an item takes no chat slot and is not reordered.
pub(crate) const SOURCE: &str = "decision";
/// `inference.decision_slots` when it is not set. Small on purpose: an item
/// goes to the chat candidates without chat admission and counts toward their
/// load, so this bound is what leaves an engine room for a person's chat.
pub(crate) const DEFAULT_SLOTS: usize = 4;
/// How many models may give one item an answer outside the list.
const ASKS_PER_ITEM: usize = 2;
/// The bounds of [`first_token_window`].
const FIRST_TOKEN_LEAST: Duration = Duration::from_secs(1);
const FIRST_TOKEN_MOST: Duration = Duration::from_secs(10);
/// How long the capabilities answer waits to learn which models there are.
const CAPABILITY_WAIT: Duration = Duration::from_secs(3);

// ───────────────────────────── refusing a call ─────────────────────────────

/// Why a whole call is refused. The message holds none of the call's content.
struct Refused {
    status: StatusCode,
    code: &'static str,
    message: String,
    /// The id the chat path logged the detail under.
    reference: Option<String>,
    retry_after: Option<u64>,
}

impl Refused {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Refused {
        Refused { status, code, message: message.into(), reference: None, retry_after: None }
    }

    fn body(&self) -> Value {
        let kind = match self.status.as_u16() {
            400 => "bad_request",
            403 => "forbidden",
            413 => "request_too_large",
            s if s >= 500 => "server_error",
            _ => "error",
        };
        let mut body = json!({"error": {"message": self.message, "type": kind, "code": self.code}});
        if let Some(r) = &self.reference {
            body["error"]["ref"] = json!(r);
        }
        body
    }
}

impl From<Refusal> for Refused {
    fn from(r: Refusal) -> Refused {
        Refused::new(StatusCode::from_u16(r.status()).unwrap_or(StatusCode::BAD_REQUEST), r.code(), r.to_string())
    }
}

impl IntoResponse for Refused {
    fn into_response(self) -> Response {
        let mut resp = (self.status, Json(self.body())).into_response();
        if let Some(secs) = self.retry_after {
            resp.headers_mut().insert(RETRY_AFTER, HeaderValue::from(secs));
        }
        resp
    }
}

fn body_too_large() -> Refused {
    Refused::new(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large", format!("the body is over {} bytes", decision::MAX_BODY_BYTES))
}

/// The body as JSON, judged by its size before it is parsed.
fn read(body: Result<Bytes, BytesRejection>) -> Result<Value, Refused> {
    let bytes = body.map_err(|e| {
        if e.status() == StatusCode::PAYLOAD_TOO_LARGE {
            body_too_large()
        } else {
            Refused::new(StatusCode::BAD_REQUEST, "bad_body", "the body could not be read")
        }
    })?;
    if bytes.len() > decision::MAX_BODY_BYTES {
        return Err(body_too_large());
    }
    // The parser's own error is not passed on: it describes the caller's text.
    serde_json::from_slice(&bytes).map_err(|_| Refused::new(StatusCode::BAD_REQUEST, "invalid_json", "the body is not valid JSON"))
}

// ───────────────────────────── which models ─────────────────────────────

type Found = BoxFuture<'static, Result<(String, Vec<Candidate>), RawChatError>>;
/// Finds the class a name means and its candidates in routing order.
type Resolve = dyn Fn(Arc<AppState>, String) -> Found + Send + Sync;

fn is_default_class(asked: &str) -> bool {
    asked.eq_ignore_ascii_case(decision::DEFAULT_CLASS)
}

/// [`Resolve`] over the live class table.
fn live(state: Arc<AppState>, asked: String) -> Found {
    Box::pin(async move {
        let hint = coordinator::model_hint(Some(&asked));
        match raw_chat::resolve_candidates(&state, hint, None, false).await {
            // With no class table there are no purposes either; the default
            // class is then what an unnamed model means.
            Err(e) if e.kind == raw_chat::MODEL_NOT_FOUND && is_default_class(&asked) => {
                raw_chat::resolve_candidates(&state, None, None, false).await
            }
            found => found.map_err(|e| e.naming_model(hint)),
        }
    })
}

/// A model an engine of this mesh forwards to a hosted service: such an engine
/// marks it in the tag, `cloud` or `<size>-cloud`.
fn is_hosted_elsewhere(model: &str) -> bool {
    model.rsplit_once(':').is_some_and(|(_, tag)| tag == "cloud" || tag.ends_with("-cloud"))
}

/// The models one call may ask, in order.
struct Lane {
    class: String,
    candidates: Vec<Candidate>,
    /// The call asked for `decision` and the default chat class stands in.
    stand_in: bool,
}

impl Lane {
    /// The candidates of this mesh whose engine can hold an answer to a list
    /// of choices; `None` when there is none.
    fn of(asked: &str, class: String, candidates: Vec<Candidate>) -> Option<Lane> {
        let mut candidates = crate::engine::with_constrained_choice(candidates, |c| c.backend.as_str());
        candidates.retain(|c| !is_hosted_elsewhere(&c.model));
        if candidates.is_empty() {
            return None;
        }
        let stand_in = is_default_class(asked) && class == classes::CHAT_DEFAULT;
        Some(Lane { class, candidates, stand_in })
    }

    fn served(&self, model: &str, by: Option<&Candidate>) -> Served {
        Served {
            model: model.to_string(),
            class: self.class.clone(),
            fallback: self.stand_in || by.is_some_and(|c| c.rank.starts_with("fallback,")),
        }
    }
}

fn no_constrained_engine() -> Refused {
    let mut engines = crate::engine::known_engines();
    engines.retain(|e| crate::engine::has_constrained_choice(e));
    Refused::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "no_constrained_engine",
        format!(
            "no live model of this class runs on an engine that can hold an answer to a list of choices (constrained_choice); place a chat model on {}",
            crate::engine::or_list(&engines)
        ),
    )
}

// ───────────────────────────── the slots ─────────────────────────────

/// How many items may be with a model at once, over every call.
struct Gate {
    slots: usize,
    open: Semaphore,
}

impl Gate {
    fn new(slots: usize) -> Gate {
        Gate { slots, open: Semaphore::new(slots) }
    }
}

/// This process's gate; `None` when the setting turns decisions off.
fn gate(slots: usize) -> Option<&'static Gate> {
    static GATE: OnceLock<Gate> = OnceLock::new();
    (slots > 0).then(|| GATE.get_or_init(|| Gate::new(slots)))
}

// ───────────────────────────── asking ─────────────────────────────

/// What every item of one call shares.
struct Call<'a> {
    state: &'a AppState,
    request: &'a Request,
    prompt: Prompt,
    lane: Lane,
    gate: &'a Gate,
    actor: UsageActor,
    deadline: tokio::time::Instant,
    prompt_tokens: AtomicU64,
    completion_tokens: AtomicU64,
}

impl Call<'_> {
    /// The call's time still left; zero once its deadline has passed.
    fn left(&self) -> Duration {
        self.deadline.saturating_duration_since(tokio::time::Instant::now())
    }
}

/// How long a model may be silent before the next one is asked: a third of the
/// time left, so a stalled first model leaves time for another.
fn first_token_window(left: Duration) -> Duration {
    (left / 3).clamp(FIRST_TOKEN_LEAST, FIRST_TOKEN_MOST)
}

/// What an item's failure is when the chat path gave no reply.
fn failure_of(e: &RawChatError) -> Failure {
    // A key set to refuse an over-long prompt gets this before anything is sent.
    if e.kind == Failure::ContextTooSmall.code() {
        return Failure::ContextTooSmall;
    }
    match e.status {
        // These two say "later", not "no".
        StatusCode::REQUEST_TIMEOUT | StatusCode::TOO_MANY_REQUESTS => Failure::Backend,
        s if s.is_client_error() => Failure::BackendRefused,
        _ => Failure::Backend,
    }
}

/// One item's end, with what the audit row counts.
struct Judged {
    result: ItemResult,
    failure: Option<Failure>,
    /// The model and engine that replied last.
    by: Option<(String, String)>,
}

impl Judged {
    fn failed(item: &Item, failure: Failure, last: Option<(Served, String)>) -> Judged {
        let by = last.as_ref().map(|(s, backend)| (s.model.clone(), backend.clone()));
        Judged { result: ItemResult::failed(item, failure, last.map(|(s, _)| s)), failure: Some(failure), by }
    }
}

fn body_for(prompt: &Prompt, item: &Item, c: &Candidate) -> Value {
    let mut body = prompt.chat_body(&c.model, item);
    thinking::disable_on_wire(&mut body, "openai", crate::backend_key::kind_of(&c.backend), false);
    body
}

/// One item, ended by the call's deadline wherever it is. An item whose turn
/// comes after the deadline is not started: a timeout polls its work first.
async fn judge(call: &Call<'_>, item: &Item) -> Judged {
    if call.left().is_zero() {
        return Judged::failed(item, Failure::Deadline, None);
    }
    match tokio::time::timeout_at(call.deadline, ask(call, item)).await {
        Ok(judged) => judged,
        Err(_) => Judged::failed(item, Failure::Deadline, None),
    }
}

/// Ask the lane's models. A reply that is not a listed option is asked of the
/// next candidate once; the model that gave it is not asked again, since the
/// same prompt at temperature 0 gives the same reply. A reply to a prompt the
/// engine cut is no reply: every later candidate may be tried, since one of
/// them may have the context for it. The item's failure is that of the last
/// model asked.
async fn ask(call: &Call<'_>, item: &Item) -> Judged {
    let Ok(_slot) = call.gate.open.acquire().await else {
        return Judged::failed(item, Failure::Backend, None);
    };
    // The slot may have come free as the deadline passed.
    if call.left().is_zero() {
        return Judged::failed(item, Failure::Deadline, None);
    }
    let mut candidates = &call.lane.candidates[..];
    let mut last: Option<(Served, String)> = None;
    let mut failure = Failure::Backend;
    let mut outside = 0;
    while !candidates.is_empty() && outside < ASKS_PER_ITEM {
        let window = first_token_window(call.left());
        let sent = raw_chat::send_with_failover_within(call.state, &call.lane.class, candidates, SOURCE, call.actor.clone(), window, |c: &Candidate| {
            ("/v1/chat/completions".to_string(), body_for(&call.prompt, item, c))
        })
        .await;
        let (data, served) = match sent {
            Ok(Outcome::Json { data, served }) => (data, served),
            Ok(Outcome::Stream { .. }) => {
                failure = Failure::Backend;
                break;
            }
            Err(e) => {
                // Without the detail: it can hold what a backend said.
                tracing::warn!(status = e.status.as_u16(), kind = e.kind, reference = %e.reference, "decision_item_not_answered");
                failure = failure_of(&e);
                break;
            }
        };
        if let Some((p, c)) = crate::usage::usage_from_frame(&data) {
            call.prompt_tokens.fetch_add(u64::from(p), Ordering::Relaxed);
            call.completion_tokens.fetch_add(u64::from(c), Ordering::Relaxed);
        }
        let at = candidates.iter().position(|c| c.url == served.url && c.backend == served.backend_type && c.model == served.model);
        let who = call.lane.served(&served.model, at.map(|i| &candidates[i]));
        let reply = data.pointer("/choices/0/message/content").and_then(Value::as_str).unwrap_or_default();
        let checked = if served.truncated.is_some() { Err(Failure::ContextTooSmall) } else { call.request.check_answer(reply) };
        match checked {
            Ok(answer) => {
                return Judged {
                    by: Some((who.model.clone(), served.backend_type)),
                    result: ItemResult::done(item, answer, Confidence::NONE, who),
                    failure: None,
                };
            }
            Err(why) => {
                failure = why;
                outside += usize::from(why == Failure::InvalidChoice);
                last = Some((who, served.backend_type));
                candidates = match at {
                    Some(i) => &candidates[i + 1..],
                    None => &[],
                };
            }
        }
    }
    Judged::failed(item, failure, last)
}

/// An accepted call: the answer, and what is recorded about it.
struct Decided {
    response: decision::Response,
    /// Counts and codes only.
    units: Value,
    /// The first model and engine that replied.
    by: Option<(String, String)>,
}

/// The call, whichever lane it came by. Once accepted it is answered: an item
/// without an answer carries its own failure.
async fn decide(state: &Arc<AppState>, input: &Value, actor: UsageActor, gate: Option<&Gate>, resolve: &Resolve) -> Result<Decided, Refused> {
    let started = Instant::now();
    let request = decision::parse(input)?;
    let gate = gate.ok_or_else(|| {
        Refused::new(StatusCode::SERVICE_UNAVAILABLE, "decision_disabled", "decisions are off on this gateway (inference.decision_slots is 0)")
    })?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(request.timeout_secs);
    let found = tokio::time::timeout_at(deadline, resolve(state.clone(), request.model.clone()))
        .await
        .map_err(|_| Refused::new(StatusCode::SERVICE_UNAVAILABLE, "backend_unavailable", "no model was ready within the call's time"))?;
    let (class, candidates) = found.map_err(|e| {
        e.log(SOURCE);
        Refused { reference: Some(e.reference.clone()), retry_after: e.retry_after, ..Refused::new(e.status, e.kind, e.public_message()) }
    })?;
    let lane = Lane::of(&request.model, class, candidates).ok_or_else(no_constrained_engine)?;
    let call = Call {
        state: state.as_ref(),
        prompt: request.prompt(),
        request: &request,
        lane,
        gate,
        actor,
        deadline,
        prompt_tokens: AtomicU64::new(0),
        completion_tokens: AtomicU64::new(0),
    };
    // Built before they run, so each is one concrete boxed future. `buffered`
    // keeps the order the items were sent in, and one call never waits with
    // more items than there are slots, so calls take turns.
    let asks: Vec<BoxFuture<'_, Judged>> = request.items.iter().map(|item| Box::pin(judge(&call, item)) as BoxFuture<'_, Judged>).collect();
    let judged: Vec<Judged> = futures::stream::iter(asks).buffered(gate.slots).collect().await;

    // By code: two kinds of failure share `backend_error`.
    let coded = |f: Failure| judged.iter().filter(|j| j.failure.is_some_and(|got| got.code() == f.code())).count();
    let (invalid, late, small, unanswered) =
        (coded(Failure::InvalidChoice), coded(Failure::Deadline), coded(Failure::ContextTooSmall), coded(Failure::Backend));
    let usage = Usage { prompt_tokens: call.prompt_tokens.load(Ordering::Relaxed), completion_tokens: call.completion_tokens.load(Ordering::Relaxed) };
    let by = judged.iter().find_map(|j| j.by.clone());
    let results: Vec<ItemResult> = judged.into_iter().map(|j| j.result).collect();
    let elapsed_ms = started.elapsed().as_millis() as u64;
    let response = decision::Response::new(&request.spec, results, usage, elapsed_ms);
    let units = json!({
        "items": response.counts.total,
        "done": response.counts.done,
        "failed": response.counts.failed,
        "options": request.spec.option_count(),
        "prompt_tokens": usage.prompt_tokens,
        "completion_tokens": usage.completion_tokens,
        "codes": {
            (Failure::InvalidChoice.code()): invalid,
            (Failure::Deadline.code()): late,
            (Failure::ContextTooSmall.code()): small,
            (Failure::Backend.code()): unanswered
        }
    });
    tracing::info!(
        items = response.counts.total, done = response.counts.done, failed = response.counts.failed,
        options = request.spec.option_count(), elapsed_ms, "decision_answered"
    );
    Ok(Decided { response, units, by })
}

// ───────────────────────────── the service-key lane ─────────────────────────────

/// The one audit row of a service-key call.
fn audit(state: &Arc<AppState>, consumer: &Consumer, endpoint: &'static str, outcome: &Result<Decided, Refused>, started: Instant) {
    let (status, units, by, reference, code) = match outcome {
        Ok(d) => (StatusCode::OK, Some(d.units.clone()), d.by.clone(), None, None),
        Err(r) => (r.status, None, None, r.reference.clone(), Some(r.code.to_string())),
    };
    let (model, backend) = by.unzip();
    tokio::spawn(record_external_request(
        state.db.clone(),
        consumer.name.clone(),
        endpoint,
        Some("decision".to_string()),
        model,
        backend,
        units,
        status.as_u16(),
        started.elapsed().as_millis() as i64,
        reference,
        code,
    ));
}

fn answer(outcome: Result<Decided, Refused>) -> Response {
    match outcome {
        Ok(d) => (StatusCode::OK, Json(d.response)).into_response(),
        Err(r) => r.into_response(),
    }
}

/// A service-key call whose scope was checked: decide, record, answer.
async fn for_key(
    state: &Arc<AppState>,
    consumer: &Consumer,
    endpoint: &'static str,
    input: Result<Value, Refused>,
    started: Instant,
    resolve: &Resolve,
) -> Response {
    let outcome = match input {
        Ok(input) => {
            let (_, actor) = super::inference::bind_identity(None, None, Some(consumer), None, "external");
            decide(state, &input, actor, gate(state.config.inference.decision_slots()), resolve).await
        }
        Err(r) => Err(r),
    };
    audit(state, consumer, endpoint, &outcome, started);
    answer(outcome)
}

/// Choose one of the caller's listed options for each item (service key,
/// scope `decision`): 1 to 64 items, one rule, 2 to 20 options. Every answer
/// is a listed option; an item without one carries its own error
/// (`invalid_choice`, `context_too_small`, `deadline` or `backend_error`) and
/// the call still answers 200.
async fn decisions_external(
    State(state): State<Arc<AppState>>,
    Extension(consumer): Extension<Consumer>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let started = Instant::now();
    if !consumer.has_scope(SCOPE) {
        return super::external::forbidden(&state, &consumer, EXTERNAL, SCOPE, started);
    }
    for_key(&state, &consumer, EXTERNAL, read(body), started, &live).await
}

/// The `kind: "decision"` arm of the typed route, which has checked the
/// scope. The envelope is parsed by then, so the size judged is the input's; a
/// body over the JSON reader's own 2 MiB is refused there, before any kind is
/// known, and gets that route's general 413.
pub(super) async fn typed(state: &Arc<AppState>, consumer: &Consumer, endpoint: &'static str, input: Value, started: Instant) -> Response {
    let input = if input.to_string().len() > decision::MAX_BODY_BYTES { Err(body_too_large()) } else { Ok(input) };
    for_key(state, consumer, endpoint, input, started, &live).await
}

// ───────────────────────────── the account lane ─────────────────────────────

/// Choose one of the caller's listed options for each item (User tier and up):
/// 1 to 64 items, one rule, 2 to 20 options. Every answer is a listed option;
/// an item without one carries its own error (`invalid_choice`,
/// `context_too_small`, `deadline` or `backend_error`) and the call still
/// answers 200.
async fn decisions_user(State(state): State<Arc<AppState>>, ctx: Option<Extension<RequesterCtx>>, body: Result<Bytes, BytesRejection>) -> Response {
    let Some(Extension(who)) = ctx else {
        return Refused::new(StatusCode::FORBIDDEN, "account_required", "decisions on this path are for an account: sign in with a user credential")
            .into_response();
    };
    let outcome = match read(body) {
        Ok(input) => {
            let (_, actor) = super::inference::bind_identity(Some(&who.sub), None, None, None, SOURCE);
            decide(&state, &input, actor, gate(state.config.inference.decision_slots()), &live).await
        }
        Err(r) => Err(r),
    };
    answer(outcome)
}

// ───────────────────────────── capabilities ─────────────────────────────

/// The `decision` block of `GET /api/external/capabilities`: whether a call
/// that names no model would be answered now, and by a stand-in or not.
pub(super) async fn capability(state: &Arc<AppState>) -> Value {
    let slots = state.config.inference.decision_slots();
    let asked = decision::DEFAULT_CLASS;
    let lane = match tokio::time::timeout(CAPABILITY_WAIT, live(state.clone(), asked.to_string())).await {
        Ok(Ok((class, candidates))) => Lane::of(asked, class, candidates),
        _ => None,
    };
    capability_of(slots, lane.as_ref())
}

fn capability_of(slots: usize, lane: Option<&Lane>) -> Value {
    let lane = lane.filter(|_| slots > 0);
    let mut models = vec![decision::DEFAULT_CLASS];
    for c in lane.iter().flat_map(|l| &l.candidates) {
        if !models.contains(&c.model.as_str()) {
            models.push(&c.model);
        }
    }
    let state = match lane {
        Some(_) => "ready",
        None if slots == 0 => "off",
        None => "none",
    };
    let first = lane.and_then(|l| l.candidates.first().map(|c| l.served(&c.model, Some(c))));
    json!({
        "available": lane.is_some(),
        "state": state,
        "models": if lane.is_some() { models } else { Vec::new() },
        "fallback": first.map(|s| s.fallback),
        "method": "chat-structured",
        "max_items": decision::MAX_ITEMS,
        "max_options": decision::MAX_OPTIONS,
        "escalate": false,
        "image": false,
        "questions": false,
        "probabilities": false
    })
}

#[cfg(test)]
mod tests;
