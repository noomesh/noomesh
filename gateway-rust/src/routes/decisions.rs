// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Decisions: a choice from the caller's short list, one per item.
//!
//! | lane | route | who |
//! |---|---|---|
//! | service key (scope `decision`) | `POST /api/external/decisions`, and `POST /api/external/inference` with `kind: "decision"` | the key |
//! | JWT (User tier and up) | `POST /api/inference/decisions` | the account; an exchanged add-on token and a user-door call need `decision` |
//!
//! Every lane asks `mcp_tool_access::may_decide` before it judges the input,
//! also where the door or the auth layer has asked already.
//!
//! The contract (`crate::decision`) reads the request, builds the prompt and
//! checks every reply. This module finds the models, asks them and records the
//! call.
//!
//! WHICH MODEL. The request's `model` (a class, an alias or a model), else the
//! purpose `decision`: first the models placed with role `decision` that are
//! serving (`noo cluster place <node> <engine> <model> --role decision`), then
//! what the purpose means as a chat class, which is `chat-default` until an
//! operator points it somewhere. A named class or model goes first, then the
//! decision placements, then the rest of the mesh; a decision placement that
//! stalled a moment ago goes last ([`in_order`]). Only a model
//! of this mesh on an engine that can hold an answer to a list of choices is
//! asked. `served.fallback` is true when another model answered than was asked
//! for: a stand-in for a class with nothing live, or a chat model where no
//! decision placement answered and `decision` names no model of its own.
//!
//! A DECIDER. A placement on an engine whose `constrained_choice` is `native`
//! is asked before the other placements, on the node agent's `/decide`
//! ([`ask_native`]), and never on a chat path. Its answer has a confidence and,
//! when the caller asks for them, a probability per option. When it gives no
//! usable answer the next candidate is asked, and an answer from a chat model
//! has neither. A call that asks for probabilities is refused while no decider
//! serves what it asks for.
//!
//! CONTENT RULE. Item text, the rule, option text and a model's reply are in no
//! log line, no audit row and no error. This module records counts and codes,
//! and the chat path keeps a failing backend's words out of its own lines for
//! [`SOURCE`] (`raw_chat::BackendText`), since they can repeat the request.
//!
//! METRICS. `crate::decision_metrics`, by fixed labels only: every call a lane
//! took in, every call refused for a missing scope, every item of an accepted
//! call, and the waits for a slot.
//!
//! The MCP doors' `noo_decide` is a call of the account route, made by the
//! door for the account its key is bound to. An agent run's tool calls do not
//! reach that route (`worker_delegation::route_allowed`).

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
use crate::coordinator::classes::{self, Candidate, DecisionPool};
use crate::coordinator::{self, thinking};
use crate::decision::{self, Answer, Confidence, ConfidenceSource, Failure, Item, ItemResult, Prompt, Refusal, Request, Served, Usage};
use crate::mcp_tool_access::may_decide;
use crate::service_keys::{record_external_request, Consumer};
use crate::state::AppState;
use crate::usage::UsageActor;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/external/decisions", post(decisions_external).layer(DefaultBodyLimit::max(decision::MAX_BODY_BYTES + 1)))
        .route("/api/inference/decisions", post(decisions_user).layer(DefaultBodyLimit::max(decision::MAX_BODY_BYTES + 1)))
}

const EXTERNAL: &str = "/api/external/decisions";
const SCOPE: &str = crate::mcp_tool_access::DECISION;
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
/// A decider's silence counts as a stall from here up, as a chat model's does
/// (`raw_chat::Timeouts::stall_counts_from`).
const STALL_COUNTS_FROM: Duration = Duration::from_secs(5);
/// The most of a decider's reply that is read: an id and a number per option.
const MAX_NATIVE_REPLY: usize = 64 * 1024;
/// How long the capabilities answer waits to learn which models there are.
const CAPABILITY_WAIT: Duration = Duration::from_secs(3);
/// How long a call that a decision placement can answer waits to learn which
/// chat models stand behind it.
const BEHIND_WAIT: Duration = Duration::from_secs(1);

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

/// A class and its candidates in routing order.
type Ordered = Result<(String, Vec<Candidate>), RawChatError>;
type Found = BoxFuture<'static, Ordered>;
/// Finds the class a name means and its candidates in routing order.
type Resolve = dyn Fn(Arc<AppState>, String) -> Found + Send + Sync;

fn is_default_class(asked: &str) -> bool {
    asked.eq_ignore_ascii_case(decision::DEFAULT_CLASS)
}

/// Whether a decision placement is what `asked` means: the purpose itself, or
/// the placement's own model by name.
fn means_placed(asked: &str, c: &Candidate) -> bool {
    is_default_class(asked) || classes::same_model(&c.model, asked)
}

fn is_placed(c: &Candidate) -> bool {
    c.class_label == classes::DECISION_PLACED
}

/// A decider: asked with [`ask_native`], never by the chat path.
fn is_native(c: &Candidate) -> bool {
    crate::engine::is_native_choice(&c.backend)
}

fn stands_in(c: &Candidate) -> bool {
    c.rank.starts_with("fallback,")
}

/// [`Resolve`] over the live class table and the decision placements.
fn live(state: Arc<AppState>, asked: String) -> Found {
    Box::pin(async move {
        let pool = placed(&state).await;
        find(&state, &asked, pool.map(|p| p.serving).unwrap_or_default()).await
    })
}

/// The decision placements; `None` when they could not be read.
async fn placed(state: &AppState) -> Option<DecisionPool> {
    match classes::load_decision_pool(state).await {
        Ok(pool) => Some(pool),
        Err(e) => {
            tracing::warn!(error = %e, "decision_placements_unread");
            None
        }
    }
}

/// What `asked` means as a chat class, with the decision placements in their
/// place among its candidates.
async fn find(state: &AppState, asked: &str, placed: Vec<Candidate>) -> Ordered {
    behind(asked, placed, chat_class(state, asked)).await
}

/// [`in_order`] once `chat` has said what it holds. A chat class that is
/// waiting for a node to come back does not hold a call that a placement can
/// answer: past [`BEHIND_WAIT`] the placements answer alone. A placement that
/// stalled a moment ago is no reason to go without the chat models.
async fn behind(asked: &str, placed: Vec<Candidate>, chat: impl std::future::Future<Output = Ordered>) -> Ordered {
    let chat = if placed.iter().any(|c| means_placed(asked, c) && !stalled(c)) {
        tokio::time::timeout(BEHIND_WAIT, chat).await.unwrap_or_else(|_| {
            tracing::warn!(waited_ms = BEHIND_WAIT.as_millis() as u64, placements = placed.len(), "decision_chat_models_left_out");
            Err(no_chat_in_time())
        })
    } else {
        chat.await
    };
    in_order(asked, placed, chat, &stalled)
}

fn stalled(c: &Candidate) -> bool {
    classes::recently_stalled(&c.url, &c.backend)
}

fn no_chat_in_time() -> RawChatError {
    RawChatError::new(StatusCode::SERVICE_UNAVAILABLE, "backend_unavailable", "no chat class within the wait")
}

async fn chat_class(state: &AppState, asked: &str) -> Ordered {
    let hint = coordinator::model_hint(Some(asked));
    match raw_chat::resolve_candidates(state, hint, None, false).await {
        // With no class table there are no purposes either; the default
        // class is then what an unnamed model means.
        Err(e) if e.kind == raw_chat::MODEL_NOT_FOUND && is_default_class(asked) => raw_chat::resolve_candidates(state, None, None, false).await,
        found => found.map_err(|e| e.naming_model(hint)),
    }
}

/// THE routing order of a decision call:
///   1. the decision placements `asked` means: every one for the purpose
///      `decision`, or the ones serving the model it names;
///   2. the chat class's own candidates;
///   3. the other decision placements;
///   4. the rest of the mesh, which stands in for the class;
///   5. the decision placements that `stalled` a moment ago, so a call spends
///      its time on a chat model that answers and not on the silence again.
///
/// `placed` is in its own ranking and holds serving placements only, so with
/// none the chat order stands as it was. Within 1 and within 3 the deciders go
/// first and the ranking stands otherwise. A chat class with no candidate does
/// not refuse a call that a decision placement can answer.
fn in_order(asked: &str, placed: Vec<Candidate>, chat: Ordered, stalled: &dyn Fn(&Candidate) -> bool) -> Ordered {
    if placed.is_empty() {
        return chat;
    }
    let (class, chat) = chat.unwrap_or_else(|_| (classes::DECISION_ROLE.to_string(), Vec::new()));
    let (late, mut ready): (Vec<Candidate>, Vec<Candidate>) = placed.into_iter().partition(stalled);
    ready.sort_by_key(|c| !is_native(c));
    let (mut order, others): (Vec<Candidate>, Vec<Candidate>) = ready.into_iter().partition(|c| means_placed(asked, c));
    let (mesh, own): (Vec<Candidate>, Vec<Candidate>) = chat.into_iter().partition(stands_in);
    // One model placed for both roles is asked once.
    let same = |a: &Candidate, b: &Candidate| a.url == b.url && a.backend == b.backend && a.model == b.model;
    for c in own.into_iter().chain(others).chain(mesh) {
        if !order.iter().any(|o| same(o, &c)) {
            order.push(c);
        }
    }
    for c in late {
        match order.iter().position(|o| same(o, &c)) {
            // The chat class ranked it already: it stays there, and answers
            // as the decision placement it is.
            Some(i) if means_placed(asked, &c) => order[i] = c,
            Some(_) => {}
            None => order.push(c),
        }
    }
    Ok((class, order))
}

/// A model an engine of this mesh forwards to a hosted service: such an engine
/// marks it in the tag, `cloud` or `<size>-cloud`.
fn is_hosted_elsewhere(model: &str) -> bool {
    model.rsplit_once(':').is_some_and(|(_, tag)| tag == "cloud" || tag.ends_with("-cloud"))
}

/// The models one call may ask, in order.
struct Lane {
    /// What the call asked for.
    asked: String,
    /// The chat class it means; a decision placement answers as its own.
    class: String,
    candidates: Vec<Candidate>,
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
        Some(Lane { asked: asked.to_string(), class, candidates })
    }

    fn served(&self, model: &str, by: Option<&Candidate>) -> Served {
        let (class, fallback) = match by.filter(|c| is_placed(c)) {
            Some(c) => (classes::DECISION_ROLE, !means_placed(&self.asked, c)),
            // A chat model: `decision` that names none of its own is answered
            // by the default chat class as a stand-in.
            None => (self.class.as_str(), (is_default_class(&self.asked) && self.class == classes::CHAT_DEFAULT) || by.is_some_and(stands_in)),
        };
        Served { model: model.to_string(), class: class.to_string(), fallback }
    }

    /// Whether a decider serves what the call asked for: only its answer has a
    /// probability per option.
    fn gives_probabilities(&self) -> bool {
        self.candidates.iter().any(|c| is_native(c) && means_placed(&self.asked, c))
    }
}

fn no_constrained_engine() -> Refused {
    Refused::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "no_constrained_engine",
        format!(
            "no live model of this class runs on an engine that can hold an answer to a list of choices (constrained_choice); place a chat model on {}",
            crate::engine::or_list(&crate::engine::constrained_choice_engines())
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
    // A key set to refuse an over-long prompt gets the code before anything is
    // sent; otherwise every engine asked said it.
    if e.too_long_for_all || e.kind == Failure::ContextTooSmall.code() {
        return Failure::ContextTooSmall;
    }
    match e.status {
        // These two say "later", not "no".
        StatusCode::REQUEST_TIMEOUT | StatusCode::TOO_MANY_REQUESTS => Failure::Backend,
        s if s.is_client_error() => Failure::BackendRefused,
        _ => Failure::Backend,
    }
}

/// One item's end, with what the audit row and the metrics count.
struct Judged {
    result: ItemResult,
    failure: Option<Failure>,
    /// The answer's `served.fallback` and `confidence_source`; `None` without
    /// an answer.
    answered: Option<(bool, ConfidenceSource)>,
    /// The model and engine that replied last.
    by: Option<(String, String)>,
}

impl Judged {
    fn done(item: &Item, answer: Answer, confidence: Confidence, who: Served, backend: String) -> Judged {
        Judged {
            by: Some((who.model.clone(), backend)),
            answered: Some((who.fallback, confidence.source())),
            result: ItemResult::done(item, answer, confidence, who),
            failure: None,
        }
    }

    fn failed(item: &Item, failure: Failure, last: Option<(Served, String)>) -> Judged {
        let by = last.as_ref().map(|(s, backend)| (s.model.clone(), backend.clone()));
        Judged { result: ItemResult::failed(item, failure, last.map(|(s, _)| s)), failure: Some(failure), answered: None, by }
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

/// The candidates still to ask when a send over `candidates` ended in
/// `failure`. The chat path ends at an answer such as 404 or 500 without
/// asking further, and passes over a model on an engine that failed in the same
/// send; so when decision placements were first, the chat models behind them
/// get a send of their own. Otherwise none: the chat path's end is the item's.
/// A prompt that is too long was judged by, or for, every candidate already.
fn behind_the_placed(candidates: &[Candidate], failure: Failure) -> &[Candidate] {
    match candidates.iter().position(|c| !is_placed(c)) {
        Some(chat) if chat > 0 && failure != Failure::ContextTooSmall => &candidates[chat..],
        _ => &[],
    }
}

/// What an item's failure is when a node agent answered `/decide` with this
/// status. 404 is an agent without the route.
fn native_failure(status: u16) -> Failure {
    match status {
        413 => Failure::ContextTooSmall,
        400 | 422 => Failure::BackendRefused,
        _ => Failure::Backend,
    }
}

/// Put one item to the decider `c` through its node agent, and count what it
/// read. The reply is not checked here ([`Request::check_native`]). A failure
/// is logged by its kind and status: the agent's words are not read.
async fn ask_native(call: &Call<'_>, c: &Candidate, item: &Item, window: Duration) -> Result<Value, Failure> {
    let _open = classes::InFlight::open(&c.url, &c.backend);
    let url = format!("{}/decide", c.url.trim_end_matches('/'));
    let client = crate::tls::failover_client();
    let request = crate::node_link::backend_request_on(&client, reqwest::Method::POST, &url, &c.backend).json(&call.request.native_body(&c.model, item));
    let exchange = async {
        let resp = request.send().await.map_err(|_| (Failure::Backend, "unreachable", 0_u16))?;
        let (ok, status) = (resp.status().is_success(), resp.status().as_u16());
        if !ok {
            return Err((native_failure(status), "refused", status));
        }
        // The reader's own error can hold a part of the reply.
        crate::upstream_body::json_2xx_capped(resp, "the decider", MAX_NATIVE_REPLY).await.map_err(|_| (Failure::Backend, "unreadable reply", status))
    };
    let reply = match tokio::time::timeout(window, exchange).await {
        Ok(Ok(reply)) => reply,
        Ok(Err((failure, why, status))) => {
            tracing::warn!(node = %c.node_id, backend = %c.backend, model = %c.model, why, status, "decision_decider_not_answered");
            return Err(failure);
        }
        Err(_) => {
            tracing::warn!(node = %c.node_id, backend = %c.backend, model = %c.model, why = "silent", waited_ms = window.as_millis() as u64, "decision_decider_not_answered");
            if window >= STALL_COUNTS_FROM {
                classes::note_stall(&c.url, &c.backend);
            }
            return Err(Failure::Backend);
        }
    };
    crate::request_trace::note_served(Some(&c.node_id), &c.backend, &c.model);
    if let Some((p, out)) = crate::usage::usage_from_frame(&reply) {
        call.prompt_tokens.fetch_add(u64::from(p), Ordering::Relaxed);
        call.completion_tokens.fetch_add(u64::from(out), Ordering::Relaxed);
        crate::usage::record(call.state.db.clone(), Some(c.node_id.clone()), c.backend.clone(), c.model.clone(), SOURCE, call.actor.clone(), p, out);
    }
    Ok(reply)
}

/// Ask the lane's models. A reply that is not a listed option is asked of the
/// next candidate once; the model that gave it is not asked again, since the
/// same prompt at temperature 0 gives the same reply. A reply to a prompt the
/// engine cut is no reply: every later candidate may be tried, since one of
/// them may have the context for it. A decision placement that fails leaves the
/// item to the chat models ([`behind_the_placed`]); a decider does so whatever
/// its failure. The item's failure is that of the last model asked.
async fn ask(call: &Call<'_>, item: &Item) -> Judged {
    let waiting = call.state.metrics.decisions.slot_wait();
    let Ok(_slot) = call.gate.open.acquire().await else {
        return Judged::failed(item, Failure::Backend, None);
    };
    drop(waiting);
    // The slot may have come free as the deadline passed.
    if call.left().is_zero() {
        return Judged::failed(item, Failure::Deadline, None);
    }
    let mut candidates = &call.lane.candidates[..];
    let mut last: Option<(Served, String)> = None;
    let mut failure = Failure::Backend;
    let mut outside = 0;
    while !candidates.is_empty() && outside < ASKS_PER_ITEM {
        if let Some((c, rest)) = candidates.split_first().filter(|(c, _)| is_native(c)) {
            candidates = rest;
            // With none to move on to, only the call's own deadline ends the wait.
            let window = if rest.is_empty() { Duration::MAX } else { first_token_window(call.left()) };
            let reply = match ask_native(call, c, item, window).await {
                Ok(reply) => reply,
                Err(why) => {
                    failure = why;
                    continue;
                }
            };
            let who = call.lane.served(&c.model, Some(c));
            match call.request.check_native(&reply) {
                Ok((answer, confidence)) => return Judged::done(item, answer, confidence, who, c.backend.clone()),
                Err(why) => {
                    failure = why;
                    outside += 1;
                    last = Some((who, c.backend.clone()));
                }
            }
            continue;
        }
        // The chat path gets the candidates up to the next decider, so it never
        // sends one a chat request.
        let chat = &candidates[..candidates.iter().position(is_native).unwrap_or(candidates.len())];
        let window = first_token_window(call.left());
        let sent = raw_chat::send_with_failover_within(call.state, &call.lane.class, chat, SOURCE, call.actor.clone(), window, |c: &Candidate| {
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
                candidates = &candidates[chat.len() - behind_the_placed(chat, failure).len()..];
                continue;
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
            // A chat model's answer comes with no probability.
            Ok(answer) => return Judged::done(item, answer, Confidence::NONE, who, served.backend_type),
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

/// The gate and the models of a call, or why there are none.
async fn admit<'g>(
    state: &Arc<AppState>,
    request: &Request,
    gate: Option<&'g Gate>,
    deadline: tokio::time::Instant,
    resolve: &Resolve,
) -> Result<(&'g Gate, Lane), Refused> {
    let gate = gate.ok_or_else(|| {
        Refused::new(StatusCode::SERVICE_UNAVAILABLE, "decision_disabled", "decisions are off on this gateway (inference.decision_slots is 0)")
    })?;
    let found = tokio::time::timeout_at(deadline, resolve(state.clone(), request.model.clone()))
        .await
        .map_err(|_| Refused::new(StatusCode::SERVICE_UNAVAILABLE, "backend_unavailable", "no model was ready within the call's time"))?;
    let (class, candidates) = found.map_err(|e| {
        e.log(SOURCE);
        Refused { reference: Some(e.reference.clone()), retry_after: e.retry_after, ..Refused::new(e.status, e.kind, e.public_message()) }
    })?;
    let lane = Lane::of(&request.model, class, candidates).ok_or_else(no_constrained_engine)?;
    Ok((gate, lane))
}

/// The call, whichever lane it came by. Once accepted it is answered: an item
/// without an answer carries its own failure.
async fn decide(state: &Arc<AppState>, input: &Value, actor: UsageActor, gate: Option<&Gate>, resolve: &Resolve) -> Result<Decided, Refused> {
    let started = Instant::now();
    let request = decision::parse(input)?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(request.timeout_secs);
    let admitted = admit(state, &request, gate, deadline, resolve).await;
    // Whatever else stands in the way: with no decider serving, a request for
    // probabilities is one this gateway cannot answer.
    if request.probabilities && !admitted.as_ref().is_ok_and(|(_, lane)| lane.gives_probabilities()) {
        return Err(Refusal::NO_PROBABILITIES.into());
    }
    let (gate, lane) = admitted?;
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
    for j in &judged {
        state.metrics.decisions.item(j.failure, j.answered);
    }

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

/// Count one call in the metrics, however it ended.
fn count(state: &AppState, outcome: &Result<Decided, Refused>, started: Instant) {
    let status = outcome.as_ref().map_or_else(|r| r.status, |_| StatusCode::OK);
    state.metrics.decisions.call(status.as_u16(), started.elapsed());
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
    count(state, &outcome, started);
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
    who: Option<Extension<RequesterCtx>>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let started = Instant::now();
    if !may_decide(Some(&consumer), who.as_deref()) {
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
    let started = Instant::now();
    let Some(Extension(who)) = ctx else {
        return Refused::new(StatusCode::FORBIDDEN, "account_required", "decisions on this path are for an account: sign in with a user credential")
            .into_response();
    };
    for_account(&state, &who, read(body), started, &live).await
}

/// An account's call, its own or one an MCP door makes for it: check that its
/// token may make one, decide, answer. A call the door or the auth layer
/// refused does not come here, so a refusal is counted once.
async fn for_account(state: &Arc<AppState>, who: &RequesterCtx, input: Result<Value, Refused>, started: Instant, resolve: &Resolve) -> Response {
    if !may_decide(None, Some(who)) {
        tracing::warn!(sub = %who.sub, scope = SCOPE, "decision call refused: its token lacks the scope");
        state.metrics.decisions.lacked(SCOPE);
        return crate::auth::direct_key_forbidden(SCOPE);
    }
    let outcome = match input {
        Ok(input) => {
            let (_, actor) = super::inference::bind_identity(Some(&who.sub), None, None, None, SOURCE);
            decide(state, &input, actor, gate(state.config.inference.decision_slots()), resolve).await
        }
        Err(r) => Err(r),
    };
    count(state, &outcome, started);
    answer(outcome)
}

// ───────────────────────────── capabilities ─────────────────────────────

/// The `decision` block of `GET /api/external/capabilities`: whether a call
/// that names no model would be answered now, and by a stand-in or not; and,
/// under `placement`, whether the models placed for it are serving. `named`:
/// the caller may read which nodes and models those are ([`sees_placements`]).
pub(super) async fn capability(state: &Arc<AppState>, named: bool) -> Value {
    let slots = state.config.inference.decision_slots();
    // Each read has its own time: a slow chat class does not make the
    // placements unreadable.
    let pool = tokio::time::timeout(CAPABILITY_WAIT, placed(state)).await.unwrap_or_default();
    let serving = pool.as_ref().map(|p| p.serving.clone()).unwrap_or_default();
    let lane = answering_now(serving, chat_class(state, decision::DEFAULT_CLASS)).await;
    let mut block = capability_of(slots, lane.as_ref(), named);
    block["placement"] = placement_of(pool.as_ref(), lane.as_ref(), named);
    block
}

/// The models a call that names none would be put to now. When `chat` takes
/// longer than [`CAPABILITY_WAIT`], the serving placements alone.
async fn answering_now(serving: Vec<Candidate>, chat: impl std::future::Future<Output = Ordered>) -> Option<Lane> {
    let asked = decision::DEFAULT_CLASS;
    let found = tokio::time::timeout(CAPABILITY_WAIT, behind(asked, serving.clone(), chat)).await;
    let found = found.unwrap_or_else(|_| in_order(asked, serving, Err(no_chat_in_time()), &stalled));
    found.ok().and_then(|(class, candidates)| Lane::of(asked, class, candidates))
}

/// Whether the capabilities name the nodes and models placed for decisions to
/// this caller: an operator or above (by login, or the account its key is
/// bound to), or a caller that may make decision calls.
pub(super) fn sees_placements(consumer: Option<&Consumer>, requester: Option<&RequesterCtx>) -> bool {
    crate::authz::operator_ok(requester)
        || consumer.is_some_and(|c| c.has_scope(SCOPE) || c.user_role.is_some_and(|r| r >= crate::auth::Role::Operator))
}

/// Whether a model placed with role `decision` answers now: `ready`,
/// `not_serving` (placed, and none can be asked), `none` or `unknown` (the
/// placements could not be read). `reason` names nodes only, or how many when
/// the caller may not read their names.
fn placement_of(pool: Option<&DecisionPool>, lane: Option<&Lane>, named: bool) -> Value {
    let Some(pool) = pool else {
        return json!({"state": "unknown", "reason": "the placements could not be read"});
    };
    if lane.is_some_and(|l| l.candidates.iter().any(is_placed)) {
        return json!({"state": "ready"});
    }
    let mut nodes: Vec<&str> = pool.serving.iter().map(|c| c.node_id.as_str()).chain(pool.waiting.iter().map(|(node, _, _)| node.as_str())).collect();
    nodes.sort_unstable();
    nodes.dedup();
    let now = if lane.is_some() { "a call now is answered by a chat model" } else { "no model answers a call now" };
    if nodes.is_empty() {
        return json!({"state": "none", "reason": format!("no model placed with role decision; {now}")});
    }
    for (node, model, why) in &pool.waiting {
        tracing::debug!(node = %node, model = %model, why = %why, "decision_placement_not_serving");
    }
    let on = match (named, nodes.len()) {
        (true, _) => nodes.join(", "),
        (false, 1) => "1 node".to_string(),
        (false, n) => format!("{n} nodes"),
    };
    json!({
        "state": "not_serving",
        "reason": format!("placed on {on}, not serving (its model is loading, its GPU is in use or its agent is not reachable); {now}")
    })
}

/// `models` leaves out the models of the decision placements unless `named`.
fn capability_of(slots: usize, lane: Option<&Lane>, named: bool) -> Value {
    let lane = lane.filter(|_| slots > 0);
    let mut models = vec![decision::DEFAULT_CLASS];
    for c in lane.iter().flat_map(|l| &l.candidates).filter(|c| named || !is_placed(c)) {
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
        "method": if lane.and_then(|l| l.candidates.first()).is_some_and(is_native) { "native" } else { "chat-structured" },
        "max_items": decision::MAX_ITEMS,
        "max_options": decision::MAX_OPTIONS,
        "escalate": false,
        "image": false,
        "questions": false,
        "probabilities": lane.is_some_and(Lane::gives_probabilities)
    })
}

#[cfg(test)]
mod tests;
