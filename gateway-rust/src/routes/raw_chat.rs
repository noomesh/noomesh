// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! The raw chat path every external surface shares (phases 0–1):
//! `/v1/chat/completions`, `/v1/responses` and `/api/external/chat/completions`
//! (and its `kind: chat` multiplexer arm) resolve a model CLASS to an ordered
//! candidate list, send with failover across those candidates, and answer
//! with the class and the concrete model that served — never with a node
//! id, an address or a URL.
//!
//! ## Failover (what `send_llm_with_fallback` does for the agentic path)
//!
//! A candidate fails over when it cannot be connected to, does not return
//! response headers in time, or answers with a status+body that
//! `is_retryable_llm_http_error` classifies as the BACKEND being down
//! (502/503/504 dial failures, a context overflow), or when it STALLS: it
//! connected and then produced nothing (see below). When every candidate
//! stalled the answer is a 504, not a hang to the deadline. Up to
//! `MAX_LLM_BACKEND_ATTEMPTS` candidates are tried; a failed URL is never
//! retried within one request; each failover fires the same
//! `inference.backend_failover` operator alert (general summary, evidence in
//! the detail, 15 min cooldown per failed backend). A non-streaming request
//! is retried whole. A streaming request is retried only until its first
//! byte reaches the client: once the body is being relayed there is no
//! second attempt — the guard flips when the first chunk is forwarded.
//!
//! ## Stalls (non-streaming requests)
//!
//! A non-streaming completion's headers arrive only with the whole answer,
//! so a wedged engine (connection accepted, `/health` fine, nothing ever
//! generated) is indistinguishable from a slow one. So a non-streaming chat
//! request is sent to the backend AS A STREAM (`stream: true`,
//! `include_usage`), the first chunk is required within
//! [`FIRST_TOKEN_TIMEOUT`] and each later chunk within [`STREAM_IDLE_TIMEOUT`],
//! and `chat_aggregate` folds the frames back into one `chat.completion`
//! body. Those windows only decide when to MOVE ON: the last candidate a
//! request can still try is given the rest of [`OVERALL_DEADLINE`] to start
//! answering, since cutting it off would turn a slow answer into none; the caller still sees a non-streaming response and a long answer that
//! keeps producing tokens is never cut. A stall is a failover like any other
//! and its failure text says so plainly and names the restart command.
//! `n > 1` and non-chat paths (`/v1/responses` native) keep the old
//! single-shot call.
//!
//! ## Busy is not wedged
//!
//! A full engine (every slot taken) used to look exactly like a wedged one:
//! the request sat in the engine's queue, no headers came, the window fired
//! and the alert said "engine may be wedged". The node agent now counts
//! requests against the backend's slots (noomesh-internal i159). A request
//! to a candidate that is NOT the last carries `X-Noo-Busy: reject`, so a
//! full backend answers `503 backend_busy` at once and the loop moves on
//! to a candidate with room: no stall verdict, no restart hint, no
//! failover alert (busy is load, not an incident). The last candidate is
//! not asked to reject: the agent queues the request and keeps the stream
//! alive with SSE comments, so a busy node is waited on, within the
//! deadline. When every candidate was busy the answer is a
//! `503 backend_busy`, not a 502.
//!
//! ## Errors on the external surface (phase 0)
//!
//! Every error this module returns carries two texts: `detail`, which may
//! name the node, the address and the upstream body and goes to the log and
//! the audit row under a reference id; and the PUBLIC message, which is
//! general and carries that reference so the operator can find the detail.
//! `response_guard_tests` pins that the public body never contains a node
//! id, an address, a port or a URL.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::{
    body::{Body, Bytes},
    http::{HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde_json::{json, Value};

use crate::chat_affinity;
use crate::coordinator::classes::{self, Candidate};
use crate::routes::chat_aggregate::{self, ReadFailure};
use crate::coordinator::{self, MAX_LLM_BACKEND_ATTEMPTS, BACKEND_FAILOVER_ALERT_COOLDOWN_SECS};
use crate::state::AppState;
use crate::usage::{StreamUsageCtx, UsageActor};

/// The whole request, all attempts included (as `send_raw_chat` always had).
pub const OVERALL_DEADLINE: Duration = Duration::from_secs(300);
/// A STREAMING attempt must produce response headers (the first token is
/// right behind them) within this, or the next candidate is tried. A
/// non-streaming call is not held to this — its headers would arrive with the
/// whole completion — it is sent as a stream and held to
/// [`FIRST_TOKEN_TIMEOUT`] / [`STREAM_IDLE_TIMEOUT`] instead.
pub const STREAM_HEADER_TIMEOUT: Duration = Duration::from_secs(30);
/// A NON-streaming attempt is sent to the backend as a stream (and folded
/// back into one body, see `chat_aggregate`); the first chunk — connect,
/// headers and first token together — must arrive within this, or the
/// candidate is declared stalled and the next one is tried. A wedged engine
/// accepts the connection and says nothing; before this, such a call hung to
/// the caller's own timeout and no failover ever happened.
pub const FIRST_TOKEN_TIMEOUT: Duration = Duration::from_secs(30);
/// Between chunks of that stream, after the first. A long answer that keeps
/// producing tokens is never cut by this; only silence is.
pub const STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

pub const HEADER_CLASS: &str = "x-noo-served-class";
pub const HEADER_MODEL: &str = "x-noo-served-model";

// ── errors ───────────────────────────────────────────────────────────────

/// A failure on the raw path, in two voices.
#[derive(Debug, Clone)]
pub struct RawChatError {
    pub status: StatusCode,
    /// OpenAI-style `type`: `model_not_found`, `backend_unavailable`,
    /// `backend_error`, `server_error`, `bad_request`.
    pub kind: &'static str,
    /// For the operator: may name nodes, addresses, upstream text. Logged and
    /// written to the audit row; never returned to a consumer.
    pub detail: String,
    /// For the consumer, when the general wording for `status` is not right
    /// (a validation message about the caller's own input).
    public: Option<String>,
    /// `ref-…`, the same id on the log line, the audit row and the body.
    pub reference: String,
    /// Seconds a well-behaved client should wait before retrying; rendered
    /// as a `Retry-After` header. Set by load-shedding refusals only.
    pub retry_after: Option<u64>,
    /// What the caller does instead (`next` steps); with it the body also
    /// carries `code`. Set by the inline-media refusals.
    pub next: Option<Value>,
    /// Every candidate was asked, and each turned the prompt down as longer
    /// than its context. Status and `kind` stay those of a failed class; a
    /// caller that tells the two apart reads this.
    pub too_long_for_all: bool,
}

impl RawChatError {
    pub fn new(status: StatusCode, kind: &'static str, detail: impl Into<String>) -> Self {
        Self {
            status,
            kind,
            detail: detail.into(),
            public: None,
            reference: crate::egress::new_ref(),
            retry_after: None,
            next: None,
            too_long_for_all: false,
        }
    }

    /// A content part named a remote media URL, or inline media that is not
    /// allowed (`inline_media`): 400 (413 over a size cap) with the code as
    /// `type` and `code`, the public message, and `next`. The detail names
    /// the code and the part type, never the URL or the data.
    pub fn media_refused(r: &crate::inline_media::MediaRefusal) -> Self {
        let status = StatusCode::from_u16(r.status()).unwrap_or(StatusCode::BAD_REQUEST);
        let detail = format!("{} on a '{}' content part", r.code, r.part_type);
        Self { public: Some(r.message.clone()), next: Some(r.next()), ..Self::new(status, r.code, detail) }
    }

    /// A refusal about the caller's own request (400): the message IS the
    /// public one — it names fields, not topology.
    pub fn bad_request(msg: impl Into<String>) -> Self {
        let msg = msg.into();
        Self { public: Some(msg.clone()), ..Self::new(StatusCode::BAD_REQUEST, "bad_request", msg) }
    }

    /// A refusal about the state of a record (409): the message IS the
    /// public one.
    pub fn conflict(msg: impl Into<String>) -> Self {
        let msg = msg.into();
        Self { public: Some(msg.clone()), ..Self::new(StatusCode::CONFLICT, "conflict", msg) }
    }

    /// A refusal about the caller's own request that is not a 400 or 409
    /// (413 over a cap, 404 for a record that is not theirs): the message IS
    /// the public one.
    pub fn request_refused(status: StatusCode, kind: &'static str, msg: impl Into<String>) -> Self {
        let msg = msg.into();
        Self { public: Some(msg.clone()), ..Self::new(status, kind, msg) }
    }

    /// From a legacy resolver error: 404 for a pin nothing serves, else 503.
    pub fn from_resolve(e: &anyhow::Error) -> Self {
        let status = coordinator::resolve_failure_status(e, 503);
        let (status, kind) = if status == 404 {
            (StatusCode::NOT_FOUND, "model_not_found")
        } else {
            (StatusCode::SERVICE_UNAVAILABLE, "backend_unavailable")
        };
        Self::new(status, kind, format!("resolve failed: {e}"))
    }

    /// A backend answered non-2xx and the loop will not try elsewhere.
    pub fn upstream(status: StatusCode, body: &str, model: &str, url: &str) -> Self {
        if let Some(refusal) = coordinator::backend_model_not_found(status.as_u16(), body, model, url) {
            return Self::new(StatusCode::NOT_FOUND, "model_not_found", refusal.to_string());
        }
        Self::new(status, "backend_error", format!("backend at {url} answered {status}: {}", crate::text::clip(body, 500)))
    }

    /// A `model_not_found` 404 about the model the caller asked for: the
    /// public message names it (the caller's own input, through
    /// [`public_model_name`]) and says where to list what is served. Any
    /// other error, an error that already set its own public message, and a
    /// request with no model keep the general wording.
    pub fn naming_model(mut self, requested: Option<&str>) -> Self {
        if self.status != StatusCode::NOT_FOUND || self.kind != MODEL_NOT_FOUND || self.public.is_some() {
            return self;
        }
        if let Some(name) = requested.map(public_model_name).filter(|n| !n.is_empty()) {
            self.public = Some(format!(
                "model '{name}' is not served: no model, class or alias by that name. \
                 GET /v1/models lists what is served (an operator: {SERVED_MODELS_CMD})"
            ));
        }
        self
    }

    /// What the consumer reads. General by status unless the error set its own.
    pub fn public_message(&self) -> String {
        if let Some(p) = &self.public {
            return p.clone();
        }
        public_message_for(self.status)
    }

    /// The OpenAI-shaped body: `{"error": {"message", "type", "ref"}}`,
    /// plus `code` and `param` on a `model_not_found` (OpenAI's own shape for
    /// an unknown model: `code: "model_not_found"`, `param: "model"`).
    pub fn body(&self) -> Value {
        let mut b = json!({"error": {
            "message": self.public_message(),
            "type": self.kind,
            "ref": self.reference,
        }});
        if self.kind == MODEL_NOT_FOUND {
            b["error"]["code"] = json!(MODEL_NOT_FOUND);
            b["error"]["param"] = json!("model");
        }
        if let Some(next) = &self.next {
            b["error"]["code"] = json!(self.kind);
            b["error"]["next"] = next.clone();
        }
        b
    }

    /// Log the detail under the reference. Called once, by whoever renders.
    pub fn log(&self, surface: &str) {
        tracing::error!(
            reference = %self.reference,
            surface,
            status = self.status.as_u16(),
            kind = self.kind,
            detail = %self.detail,
            "raw_chat_refused"
        );
    }

    /// Log, then the external response.
    pub fn into_response(self, surface: &str) -> Response {
        self.log(surface);
        let retry_after = self.retry_after;
        let mut resp = (self.status, Json(self.body())).into_response();
        if let Some(secs) = retry_after {
            if let Ok(v) = axum::http::HeaderValue::from_str(&secs.to_string()) {
                resp.headers_mut().insert(axum::http::header::RETRY_AFTER, v);
            }
        }
        resp
    }
}

/// The `type` (and OpenAI `code`) of a request for a model nothing serves.
pub const MODEL_NOT_FOUND: &str = "model_not_found";

/// The operator command that lists what the mesh serves, named in the
/// `model_not_found` message beside `GET /v1/models`.
pub const SERVED_MODELS_CMD: &str = "noo cluster class list";

/// The longest model name echoed back in a `model_not_found` message, in
/// characters; a longer one is cut with `…`.
pub const MAX_ECHOED_MODEL_CHARS: usize = 128;

/// The requested model name as it may appear in a public message: the
/// caller's own input, trimmed, control characters dropped, and cut to
/// [`MAX_ECHOED_MODEL_CHARS`] so a hostile name cannot forge lines or bloat
/// the body.
pub fn public_model_name(raw: &str) -> String {
    let clean: String = raw.trim().chars().filter(|c| !c.is_control()).collect();
    if clean.chars().count() <= MAX_ECHOED_MODEL_CHARS {
        return clean;
    }
    let mut cut: String = clean.chars().take(MAX_ECHOED_MODEL_CHARS).collect();
    cut.push('…');
    cut
}

/// The general wording for a status. No node, address, URL or upstream text
/// can get in here: the only input is the status code.
pub fn public_message_for(status: StatusCode) -> String {
    match status.as_u16() {
        404 => "no model, class or alias by that name is served".to_string(),
        503 => "no inference backend is available right now".to_string(),
        502 | 504 => "the inference backend did not answer".to_string(),
        s if (400..500).contains(&s) => format!("the inference backend rejected the request (HTTP {s})"),
        s => format!("the inference backend failed (HTTP {s})"),
    }
}

// ── outcome ──────────────────────────────────────────────────────────────

/// Which candidate answered — the operator half (`node_id`, `url`) goes to
/// usage and logs, the consumer half (`class`, `model`, `fallback`) to the
/// response envelope.
#[derive(Debug, Clone)]
pub struct Served {
    pub class: String,
    pub model: String,
    pub backend_type: String,
    pub node_id: String,
    pub url: String,
    /// The answering candidate was not the class's first choice.
    pub fallback: bool,
    pub attempts: usize,
    /// `<evaluated>/<sent_estimate>/<context>` when the backend cut the
    /// prompt (non-streaming only: [`crate::context_cut`]).
    pub truncated: Option<String>,
}

impl Served {
    /// The `noo` object on a non-streaming body / the metadata frame.
    pub fn envelope(&self) -> Value {
        json!({"class": self.class, "served_model": self.model, "fallback": self.fallback})
    }
}

pub enum Outcome {
    Stream { resp: Box<reqwest::Response>, served: Served, usage: StreamUsageCtx, guard: RetryGuard },
    Json { data: Value, served: Served },
}

/// Bounds the retry loop and refuses a retry once the client has been sent
/// a byte: the body stream flips `streamed`, and `may_retry` reads it.
///
/// It also carries the winning candidate's in-flight ticket
/// (`classes::InFlight`): the guard lives as long as the answer — the
/// stream holds a clone until the client has read the last byte — so a
/// pool counts the request as open for exactly that long.
#[derive(Clone, Debug)]
pub struct RetryGuard {
    // Held across failover by the caller, then by the winning stream.
    _admission: Option<Arc<super::chat_admission::Permit>>,
    streamed: Arc<AtomicBool>,
    max_attempts: usize,
    ticket: Arc<std::sync::Mutex<Option<classes::InFlight>>>,
}

impl RetryGuard {
    pub fn new(max_attempts: usize) -> Self {
        Self { _admission: None, streamed: Arc::new(AtomicBool::new(false)), max_attempts, ticket: Arc::default() }
    }
    /// Keep `ticket` open for as long as this guard (or a clone) lives.
    pub fn hold(&self, ticket: classes::InFlight) {
        if let Ok(mut t) = self.ticket.lock() {
            *t = Some(ticket);
        }
    }
    /// `tried` attempts have been made; may a next one happen?
    pub fn may_retry(&self, tried: usize) -> bool {
        !self.streamed.load(Ordering::SeqCst) && tried < self.max_attempts
    }
    pub fn mark_streamed(&self) {
        self.streamed.store(true, Ordering::SeqCst);
    }
    pub fn has_streamed(&self) -> bool {
        self.streamed.load(Ordering::SeqCst)
    }
}

// ── resolution ───────────────────────────────────────────────────────────

/// The class a hint names and its routable candidates in order: the pinned
/// `node`'s first when the caller named one (`node` body field /
/// `X-Noo-Node`), then the mesh — or that node alone when `strict`
/// (`node_strict` / `X-Noo-Node-Strict`), see `classes::select_with`.
///
/// With no class table at all (a fleet whose nodes report nothing — the
/// one-box standalone whose only backend is the `ollama-embed` container,
/// or a gateway whose KV is empty), the legacy resolver's static
/// `OLLAMA_URL` last resort is wrapped as the single candidate of
/// `chat-default`, so a standalone install keeps answering.
pub async fn resolve_candidates(state: &AppState, hint: Option<&str>, node: Option<&str>, strict: bool) -> Result<(String, Vec<Candidate>), RawChatError> {
    let r = resolve_affine(state, hint, node, strict, None).await?;
    Ok((r.class, r.candidates))
}

/// What [`resolve_affine`] resolved: the class, its candidates in routing
/// order, and, when the request asked for caller affinity, its key and what
/// affinity did to the order.
pub struct Resolved {
    pub class: String,
    pub candidates: Vec<Candidate>,
    pub affinity: Option<chat_affinity::Applied>,
}

/// [`resolve_candidates`], with caller affinity applied to the ranked order
/// (see [`prefer_affine`]) before it is logged. `aff: None` is the order the
/// ranking gave, untouched.
async fn resolve_affine(
    state: &AppState,
    hint: Option<&str>,
    node: Option<&str>,
    strict: bool,
    aff: Option<&chat_affinity::Input<'_>>,
) -> Result<Resolved, RawChatError> {
    let table = classes::load_table(state)
        .await
        .map_err(|e| RawChatError::new(StatusCode::SERVICE_UNAVAILABLE, "server_error", format!("class table unavailable: {e}")))?;
    let node = node.map(str::trim).filter(|n| !n.is_empty());
    if table.classes.is_empty() && node.is_none() {
        // The raw proxy forwards to cluster backends only; a cloud model
        // runs through the agent loop (`/api/inference`), which holds the
        // provider auth. Same 404 a cloud name got before cloud backends
        // existed in the resolver.
        if let Some(h) = coordinator::model_hint(hint).filter(|h| coordinator::is_cloud_model(h)) {
            return Err(RawChatError::new(
                StatusCode::NOT_FOUND,
                "model_not_found",
                format!("model '{h}' is a cloud model; this route serves cluster models only (cloud models run through /api/inference)"),
            ));
        }
        let backend = coordinator::resolve_backend_for_model(state, hint).await.map_err(|e| RawChatError::from_resolve(&e))?;
        // The controller's own door (a one-box's embed Ollama) is the
        // controller's own node, so its decided context is stamped (i802);
        // any other URL keeps the host it names.
        let cand = classes::Candidate::synthetic(
            crate::chat_context::own_node_id_for_url(&backend.url)
                .or_else(|| coordinator::node_from_backend_url(&backend.url))
                .unwrap_or_else(|| "controller".into()),
            backend.backend_type,
            backend.model,
            backend.url,
        );
        return Ok(Resolved { class: classes::CHAT_DEFAULT.to_string(), candidates: vec![cand], affinity: None });
    }
    let mut sel = match classes::select(&table, hint, node, strict, &|_| false) {
        Ok(sel) => sel,
        Err(r @ classes::Refusal::NoCandidates(_)) => hold_for_first_beat(state, &table, hint, node, strict, r).await?,
        Err(r) => return Err(refusal_error(r)),
    };
    let affinity = finish_selection(&mut sel, node.is_some(), aff, &live_standing, &|c| classes::in_flight(&c.url, &c.backend));
    log_selection(&sel, node, strict, affinity.as_ref().map_or(chat_affinity::Note::NONE, |a| a.note));
    Ok(Resolved { class: sel.class, candidates: sel.candidates, affinity })
}

/// How often a request held for a just-registered node re-reads the table.
const FIRST_BEAT_POLL: Duration = Duration::from_millis(500);

/// A `NoCandidates` refusal whose every candidate is on a node that
/// registered moments ago and has not beaten since (an agent restart: its
/// record has no lanes until the beat, see `classes::first_beat_wait`):
/// hold the request until the beat lands, re-selecting, for at most the
/// time left to the expected beat plus a margin (never past
/// `node_restart::MAX_WAIT`). Still nothing, or too many already waiting:
/// the 503 with a `Retry-After`. Any other refusal, or a node that
/// registered long ago, is answered at once as before.
async fn hold_for_first_beat(
    state: &AppState,
    table: &classes::ClassTable,
    hint: Option<&str>,
    node: Option<&str>,
    strict: bool,
    refusal: classes::Refusal,
) -> Result<classes::Selection, RawChatError> {
    let Some(wait) = classes::first_beat_wait(table, hint, node) else {
        return Err(refusal_error(refusal));
    };
    let secs = |d: Duration| d.as_secs_f64().ceil().max(1.0) as u64;
    let key = format!("first_beat:{}", hint.unwrap_or(classes::CHAT_DEFAULT));
    let Some(_waiter) = crate::node_restart::try_wait(&key) else {
        return Err(first_beat_refusal(refusal, secs(wait)));
    };
    tracing::info!(hint = ?hint, node_pin = ?node, wait_ms = wait.as_millis() as u64, "raw_chat_first_beat_hold");
    let deadline = Instant::now() + wait;
    let mut last = refusal;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        tokio::time::sleep(left.min(FIRST_BEAT_POLL)).await;
        let Ok(t) = classes::load_table(state).await else { continue };
        match classes::select(&t, hint, node, strict, &|_| false) {
            Ok(sel) => {
                tracing::info!(hint = ?hint, waited_ms = (wait - deadline.saturating_duration_since(Instant::now())).as_millis() as u64, "raw_chat_first_beat_hold_served");
                return Ok(sel);
            }
            Err(r @ classes::Refusal::NoCandidates(_)) => last = r,
            Err(r) => return Err(refusal_error(r)),
        }
    }
    Err(first_beat_refusal(last, secs(classes::FIRST_BEAT_MARGIN)))
}

/// The `NoCandidates` 503 for a node awaiting its first beat: as before,
/// plus a `Retry-After` of `secs` (when the beat is expected).
fn first_beat_refusal(r: classes::Refusal, secs: u64) -> RawChatError {
    let mut e = refusal_error(r);
    e.retry_after = Some(secs);
    e
}

/// A selection refusal on the raw surfaces. A node pin is the caller's own
/// input, so its refusal says what was wrong with it (the node name the
/// caller sent, nothing about addresses).
pub fn refusal_error(r: classes::Refusal) -> RawChatError {
    use classes::Refusal::*;
    match r {
        UnknownModel(m) => RawChatError::new(StatusCode::NOT_FOUND, "model_not_found", m),
        NoCandidates(m) => RawChatError::new(StatusCode::SERVICE_UNAVAILABLE, "backend_unavailable", m),
        UnknownNode(m) => RawChatError { public: Some(m.clone()), ..RawChatError::new(StatusCode::UNPROCESSABLE_ENTITY, "node_not_found", m) },
        NodeServesNoChat(m) => RawChatError { public: Some(m.clone()), ..RawChatError::new(StatusCode::UNPROCESSABLE_ENTITY, "node_serves_no_chat", m) },
        // The public text names only what the caller sent; what the node
        // DOES serve stays in the detail (operator-side, under the ref).
        NodeCannotServe(m) => {
            let public = m.split("; it serves").next().unwrap_or(&m).to_string();
            RawChatError { public: Some(public), ..RawChatError::new(StatusCode::CONFLICT, "node_cannot_serve", m) }
        }
    }
}

/// One line per request saying where it can go and why, and which nodes
/// were left out or demoted (offline, thermal, stalled, quarantined).
fn log_selection(sel: &classes::Selection, node: Option<&str>, strict: bool, affinity: chat_affinity::Note) {
    let order: Vec<String> = sel.candidates.iter().map(|c| format!("{}/{}={} [{}]", c.node_id, c.backend, c.model, c.rank)).collect();
    if sel.last_resort {
        tracing::warn!(class = %sel.label, order = ?order, "raw_chat_only_excluded_candidates_left");
    }
    tracing::info!(class = %sel.label, node_pin = ?node, node_strict = strict, order = ?order, skipped = ?sel.skipped, affinity = affinity.outcome.as_str(), affinity_key = affinity.via.as_str(), "raw_chat_candidates");
}

// ── the loop ─────────────────────────────────────────────────────────────

/// How long a candidate may stay silent before it counts as stalled.
#[derive(Debug, Clone, Copy)]
pub struct Timeouts {
    /// A streaming request's response headers.
    pub header: Duration,
    /// A non-streaming request, sent on the wire as a stream: connect, headers
    /// AND the first chunk, all inside this one window.
    pub first_token: Duration,
    /// Between chunks of a non-streaming request after the first.
    pub idle: Duration,
    /// The shortest `first_token` window whose silence says something about
    /// the engine. A caller in a hurry asks with a shorter one: its call moves
    /// on, but other requests' order is unchanged and no alert is sent.
    pub stall_counts_from: Duration,
}

impl Timeouts {
    pub const PRODUCTION: Timeouts = Timeouts {
        header: STREAM_HEADER_TIMEOUT,
        first_token: FIRST_TOKEN_TIMEOUT,
        idle: STREAM_IDLE_TIMEOUT,
        stall_counts_from: Duration::from_secs(5),
    };
}

const CHAT_PATH: &str = "/v1/chat/completions";

/// A non-streaming chat request can be sent to the backend as a stream and
/// folded back (see `chat_aggregate`). Not for another path (the native
/// `/v1/responses` stream has a different frame shape) and not for `n > 1`
/// (the aggregator folds one choice).
fn can_aggregate(path: &str, body: &Value) -> bool {
    path == CHAT_PATH && body.get("n").and_then(Value::as_u64).unwrap_or(1) <= 1
}

/// Did the caller get something other than what it asked for? The first
/// candidate is a fallback too when `select` put it there as a stand-in
/// (rank `fallback,…`: a model nothing serves, a class with nothing live).
fn is_fallback(index: usize, cand: &Candidate) -> bool {
    index != 0 || cand.rank.starts_with("fallback,")
}

/// The operator-surface wording for a candidate that connected and then said
/// nothing. Names what happened and the one command that usually clears it.
fn stall_text(what: &str, secs: u64, cand: &Candidate) -> String {
    format!(
        "stalled: connected but {what} within {secs}s (engine may be wedged; restart: `noo cluster restart-backends {} noo-{}`)",
        cand.node_id, cand.backend
    )
}

/// The request header that asks a node agent to answer `503 backend_busy`
/// at once when every slot on the backend is taken, instead of queueing.
pub const BUSY_HEADER: &str = "X-Noo-Busy";
pub const BUSY_REJECT: &str = "reject";
/// `Retry-After` on an every-candidate-busy answer: a slot frees in seconds,
/// not minutes.
pub const BUSY_RETRY_AFTER_SECS: u64 = 5;

/// A node agent's "every slot is taken" answer (admission.go): a 503 whose
/// body names `backend_busy`. Not a stall, not a dead backend: load. A
/// backend closed for a GPU hold's drain (`backend_draining`) is the same
/// to this loop: move on, no alert.
pub(crate) fn is_busy_reply(status: u16, body: &str) -> bool {
    status == 503 && (body.contains("backend_busy") || body.contains("backend_draining"))
}

/// The failure text for a busy candidate: what the agent said (it names
/// the counts), no restart hint, since nothing is wrong with the engine.
fn busy_text(body: &str, cand: &Candidate) -> String {
    let said = serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| v.pointer("/error/message").and_then(Value::as_str).map(str::to_string))
        .unwrap_or_else(|| crate::text::clip(body, 200).to_string());
    format!("busy: {}/{} has every slot taken ({said})", cand.node_id, cand.backend)
}

/// The failure text for a candidate whose node agent is restarting.
fn restarting_text(wait: Duration) -> String {
    format!("the node agent is restarting (retry after {}s)", wait.as_secs())
}

/// Whether what a failing backend said may go into the log line, the alert
/// and the error's detail. A backend's error can repeat the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BackendText {
    Quote,
    /// The status and the kind of failure only.
    Withhold,
}

/// Stands where the backend's own words would.
const WITHHELD: &str = "(text withheld)";

impl BackendText {
    /// Decision calls promise that no item text is logged
    /// (`routes::decisions`); every other source quotes the backend.
    fn for_source(source: &str) -> BackendText {
        if source == super::decisions::SOURCE {
            BackendText::Withhold
        } else {
            BackendText::Quote
        }
    }

    fn shown(self, said: &str) -> &str {
        match self {
            BackendText::Quote => said,
            BackendText::Withhold => WITHHELD,
        }
    }
}

/// What a successful attempt hands back.
pub(crate) enum CoreBody {
    Stream(Box<reqwest::Response>),
    Json(Value),
}

pub(crate) struct CoreSuccess {
    pub index: usize,
    pub attempts: usize,
    pub body: CoreBody,
    pub guard: RetryGuard,
}

/// The failover loop without the gateway's state: the client, the timeouts
/// and the alert are passed in, so it runs against fake backends in a test.
/// `on_failover(failed_url, detail)` is called when a candidate failed and
/// another will be tried. `said` decides whether a failure quotes the backend.
pub(crate) async fn failover_core<'a, F, A>(
    client: &reqwest::Client,
    class: &str,
    candidates: &[Candidate],
    stream: bool,
    timeouts: Timeouts,
    deadline: Instant,
    retry_first: Option<Duration>,
    mut build: F,
    mut on_failover: A,
    said: BackendText,
) -> Result<CoreSuccess, RawChatError>
where
    F: FnMut(&Candidate) -> (String, Value),
    A: FnMut(String, String) -> futures::future::BoxFuture<'a, ()>,
{
    let guard = RetryGuard::new(MAX_LLM_BACKEND_ATTEMPTS);
    let mut failed: Vec<(String, String)> = Vec::new();
    let mut last_failure = String::from("no candidate tried");
    let mut tried = 0usize;
    // Every failure so far was a stall: if so, the answer is a 504.
    let mut all_stalled = true;
    // Every failure so far was a full backend: if so, the answer is a 503.
    let mut all_busy = true;
    // Every failure so far was the prompt's length ([`RawChatError::too_long_for_all`]).
    let mut all_too_long = true;
    // Every failure so far was a node agent restarting: if so, the answer is
    // its 503 with the Retry-After it gave (the bounded wait ran out or had
    // no place). `restart_waited` is what this call already waited in all.
    let mut all_restarting = true;
    let mut last_restart: Option<Duration> = None;
    let mut restart_waited = Duration::ZERO;
    // The candidate that sent a response head for an aggregated call and then
    // failed it, neither busy nor stalled. A node agent that predates the
    // in-stream `node_restarting` cuts such a call at its stop without saying
    // so: when the very next attempt there cannot connect, that is its
    // restart, waited out once. A connect that fails without this is a node
    // that is down, and is not waited for.
    let mut cut_after_head: Option<usize> = None;

    // The order of attempts: each candidate once, and (interactive, the
    // expected-wait rule) the first choice once more after `retry_first`
    // when its failure was not a busy answer.
    let mut order: Vec<usize> = (0..candidates.len()).collect();
    let mut retried_first = retry_first.is_none();
    let mut k = 0;
    while k < order.len() {
        let i = order[k];
        let cand = &candidates[i];
        k += 1;
        if tried > 0 && !guard.may_retry(tried) {
            break;
        }
        if failed.iter().any(|(u, b)| u == &cand.url && b == &cand.backend) {
            continue;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            last_failure = "overall deadline reached".into();
            all_stalled = false;
            all_busy = false;
            break;
        }
        tried += 1;
        // Open while this attempt runs; handed to the guard if it answers.
        let ticket = classes::InFlight::open(&cand.url, &cand.backend);
        let (path, mut body) = build(cand);
        // A non-streaming call goes out as a stream so a stall is visible.
        let aggregate = !stream && can_aggregate(&path, &body);
        if aggregate {
            body["stream"] = json!(true);
            body["stream_options"] = json!({"include_usage": true});
        }
        let url = format!("{}{}", cand.url.trim_end_matches('/'), path);
        // `aggregate` reads the backend's SSE too: both are incremental reads.
        let req = if stream || aggregate {
            crate::node_link::backend_stream_on(client, reqwest::Method::POST, &url, &cand.backend)
        } else {
            crate::node_link::backend_request_on(client, reqwest::Method::POST, &url, &cand.backend)
        }
        .json(&body)
        .timeout(remaining);
        let window_start = Instant::now();
        // The stall windows exist to move on to a better candidate. With
        // nothing left to move on to, cutting this one off only turns a slow
        // answer into none: the last candidate gets the rest of the
        // deadline to start answering (a 12B on ollama prefilling a long
        // prompt, or queued behind another request, takes longer than 30 s).
        let last = !guard.may_retry(tried)
            || !candidates[i + 1..].iter().any(|c| {
                !(c.url == cand.url && c.backend == cand.backend) && !failed.iter().any(|(u, b)| u == &c.url && b == &c.backend)
            });
        let first_token = if last { remaining } else { timeouts.first_token };
        let header = if last { remaining } else { timeouts.header };
        let header_limit = if aggregate { first_token } else { header };
        // With another candidate to go to, a full backend should say so at
        // once rather than queue us; the last one is waited on.
        let req = if last { req } else { req.header(BUSY_HEADER, BUSY_REJECT) };
        // An aggregated answer reaches the caller only once complete: this
        // gateway re-sends it whole if the node cuts it, so a restarting
        // node may cut it at once instead of draining it (node_restart).
        let req = if aggregate { req.header(crate::node_restart::RESEND_HEADER, crate::node_restart::RESEND_WHOLE) } else { req };
        let sent = if stream || aggregate {
            tokio::time::timeout(header_limit, req.send()).await
        } else {
            Ok(req.send().await)
        };
        let mut stalled = false;
        // The window was too short to call its silence a stall of the engine.
        let mut too_soon = aggregate && !last && timeouts.first_token < timeouts.stall_counts_from;
        let mut busy = false;
        let mut too_long = false;
        let mut restarting: Option<Duration> = None;
        let was_cut = cut_after_head.take() == Some(i);
        let mut got_head = false;
        let failure = match sent {
            Err(_) if aggregate => {
                stalled = true;
                stall_text("no response", first_token.as_secs(), cand)
            }
            Err(_) => {
                stalled = true;
                stall_text("no response headers", header.as_secs(), cand)
            }
            // The request's own timeout (the deadline) can fire before the
            // window does when the window IS the deadline: still a stall.
            Ok(Err(e)) if e.is_timeout() => {
                stalled = true;
                stall_text("no response", header_limit.as_secs(), cand)
            }
            Ok(Err(e)) => {
                if was_cut && e.is_connect() {
                    restarting = Some(crate::node_restart::DEFAULT_WAIT);
                }
                format!("unreachable: {e}")
            }
            Ok(Ok(resp)) if resp.status().is_success() => {
                if stream {
                    guard.hold(ticket);
                    return Ok(CoreSuccess { index: i, attempts: tried, body: CoreBody::Stream(Box::new(resp)), guard });
                }
                if aggregate {
                    got_head = true;
                    let first_wait = first_token.saturating_sub(window_start.elapsed());
                    match chat_aggregate::read_aggregated(resp, first_wait, timeouts.idle, deadline).await {
                        Ok(data) => return Ok(CoreSuccess { index: i, attempts: tried, body: CoreBody::Json(data), guard }),
                        Err(ReadFailure::NoFirstChunk) => {
                            stalled = true;
                            stall_text("no token", first_token.as_secs(), cand)
                        }
                        Err(ReadFailure::Idle) => {
                            stalled = true;
                            // Judged by the idle window, not the first-token one.
                            too_soon = false;
                            stall_text("the answer stopped", timeouts.idle.as_secs(), cand)
                        }
                        Err(ReadFailure::Deadline) => "overall deadline reached while the answer was streaming".into(),
                        Err(ReadFailure::Transport(e)) => format!("the stream broke: {e}"),
                        Err(ReadFailure::Truncated) => "the stream ended before the answer was complete".into(),
                        // Cut by the node agent's stop after its head went out.
                        Err(ReadFailure::NodeRestarting(w)) => {
                            restarting = Some(w);
                            restarting_text(w)
                        }
                        Err(ReadFailure::Backend(m)) => format!("the backend reported an error mid-answer: {}", crate::text::clip(said.shown(&m), 200)),
                    }
                } else {
                    // Read whole, then parsed: reqwest's json() reports a body
                    // cut part-way as a decode error, which would hide the cut.
                    match resp.bytes().await {
                        // The body broke before it was read whole (the node cut
                        // it): nothing reached the caller, so it is sent again.
                        Err(e) => format!("the answer broke before it was complete: {e}"),
                        Ok(bytes) => match serde_json::from_slice::<Value>(&bytes) {
                            Ok(data) => return Ok(CoreSuccess { index: i, attempts: tried, body: CoreBody::Json(data), guard }),
                            Err(e) => {
                                return Err(RawChatError::new(
                                    StatusCode::BAD_GATEWAY,
                                    "backend_error",
                                    format!("backend at {} returned an unparseable body: {e}", cand.url),
                                ))
                            }
                        },
                    }
                }
            }
            Ok(Ok(resp)) => {
                let status = resp.status();
                coordinator::warn_if_node_agent_outdated(status, &url);
                // The tunnel door's pre-head loss: nothing reached the
                // caller, so it is retried like a backend that is down.
                let door_lost = crate::tunnel_door::lost_before_head(status.as_u16(), resp.headers());
                let headers = resp.headers().clone();
                // An answer the tunnel door made itself is not the node's.
                got_head = aggregate && !headers.contains_key(crate::tunnel_door::ERROR_HEADER);
                let text = resp.text().await.unwrap_or_default();
                restarting = crate::node_restart::restart_wait(status.as_u16(), &headers, &text);
                // Right after a cut, the door finding the tunnel dropped, or
                // already gone, is that node's restart.
                if was_cut && (door_lost || crate::tunnel_door::no_live_tunnel(status.as_u16(), &headers)) {
                    restarting = Some(crate::node_restart::DEFAULT_WAIT);
                }
                if let Some(w) = restarting {
                    restarting_text(w)
                } else if is_busy_reply(status.as_u16(), &text) {
                    busy = true;
                    busy_text(said.shown(&text), cand)
                } else {
                    if !door_lost && !coordinator::is_retryable_llm_http_error(status.as_u16(), &text) {
                        let st = StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
                        return Err(RawChatError::upstream(st, said.shown(&text), &cand.model, &cand.url));
                    }
                    too_long = status.as_u16() == 400 && coordinator::is_context_overflow_body(&text);
                    format!("HTTP {status}: {}", crate::text::clip(said.shown(&text), 200))
                }
            }
        };
        all_stalled &= stalled;
        all_busy &= busy;
        all_too_long &= too_long;
        all_restarting &= restarting.is_some();
        if got_head && !busy && !stalled {
            cut_after_head = Some(i);
        }
        // Only a stall is excused: a backend that is down is reported as ever.
        let too_soon = stalled && too_soon;
        if stalled && !too_soon {
            // Demote it for the next requests too, not only this one.
            classes::note_stall(&cand.url, &cand.backend);
        }

        if busy {
            // Load, not an incident: an info line, no alert.
            tracing::info!(class, node = %cand.node_id, url = %cand.url, attempt = tried, detail = %failure, "raw_chat_candidate_busy");
        } else {
            tracing::error!(class, node = %cand.node_id, url = %cand.url, attempt = tried, failure = %failure, "raw_chat_candidate_failed");
        }
        failed.push((cand.url.clone(), cand.backend.clone()));
        last_failure = failure.clone();
        if let Some(wait) = restarting {
            last_restart = Some(wait);
            let other = candidates
                .iter()
                .any(|c| !(c.url == cand.url && c.backend == cand.backend) && !failed.iter().any(|(u, b)| u == &c.url && b == &c.backend));
            // With another candidate it fails over as any failure does; an
            // interactive call with none waits the node out, bounded.
            if !other && retry_first.is_some() && guard.may_retry(tried) {
                let left = crate::node_restart::MAX_WAIT.saturating_sub(restart_waited).min(deadline.saturating_duration_since(Instant::now()));
                let w = wait.min(left);
                if !w.is_zero() {
                    match crate::node_restart::try_wait(&cand.url) {
                        Some(_place) => {
                            // Waiting holds no in-flight ticket: routing sees no phantom load.
                            drop(ticket);
                            tracing::info!(class, node = %cand.node_id, wait_ms = w.as_millis() as u64, "raw_chat_wait_node_restart");
                            tokio::time::sleep(w).await;
                            restart_waited += w;
                            retried_first = true;
                            failed.pop();
                            order.insert(k, i);
                            continue;
                        }
                        None => tracing::warn!(class, node = %cand.node_id, "raw_chat_node_restart_waiters_full"),
                    }
                }
            }
        }
        // A restarting node is never retried by the fixed wait: it was
        // waited out above, or it has another candidate to fail over to.
        if !retried_first && i == 0 && !busy && restarting.is_none() && guard.may_retry(tried) {
            retried_first = true;
            // The wait holds no in-flight ticket either.
            drop(ticket);
            let wait = retry_first.unwrap_or_default().min(deadline.saturating_duration_since(Instant::now()));
            tracing::info!(class, node = %cand.node_id, wait_ms = wait.as_millis() as u64, "raw_chat_retry_first_choice");
            tokio::time::sleep(wait).await;
            failed.pop();
            order.insert(k, i);
            continue;
        }

        let next = candidates[i + 1..].iter().find(|c| !failed.iter().any(|(u, b)| u == &c.url && b == &c.backend));
        if let Some(next) = next {
            if guard.may_retry(tried) && busy {
                tracing::info!(class, busy_node = %cand.node_id, next_node = %next.node_id, next_model = %next.model, "raw_chat_busy_moved_on");
            } else if guard.may_retry(tried) {
                tracing::info!(class, failed_node = %cand.node_id, next_node = %next.node_id, next_model = %next.model, "raw_chat_failover");
                if !too_soon {
                    on_failover(
                        cand.url.clone(),
                        format!(
                            "class {class}: failed {}/{} at {}; reason: {failure}; next {}/{} ({}) at {}",
                            cand.node_id, cand.backend, cand.url, next.node_id, next.backend, next.model, next.url
                        ),
                    )
                    .await;
                }
            }
        }
    }

    if tried > 0 && all_restarting {
        let detail = format!("every candidate of class '{class}' is restarting its node agent ({tried} tried of {}; last: {last_failure})", candidates.len());
        let mut e = RawChatError::request_refused(
            StatusCode::SERVICE_UNAVAILABLE,
            crate::node_restart::CODE,
            "the model's node is restarting; send the request again after the time in Retry-After",
        );
        e.detail = detail;
        e.retry_after = last_restart.map(|d| d.as_secs().max(1));
        return Err(e);
    }
    if tried > 0 && all_busy {
        let detail = format!("every candidate of class '{class}' is busy ({tried} tried of {}; last: {last_failure})", candidates.len());
        return Err(RawChatError { retry_after: Some(BUSY_RETRY_AFTER_SECS), ..RawChatError::new(StatusCode::SERVICE_UNAVAILABLE, "backend_busy", detail) });
    }
    let detail = format!("every candidate of class '{class}' failed ({tried} tried of {}; last: {last_failure})", candidates.len());
    if tried > 0 && all_stalled {
        return Err(RawChatError::new(StatusCode::GATEWAY_TIMEOUT, "backend_timeout", detail));
    }
    // One that was not asked (the attempt limit, the deadline) may have the room.
    let too_long_for_all = all_too_long && tried > 0 && tried == candidates.len();
    Err(RawChatError { too_long_for_all, ..RawChatError::new(StatusCode::BAD_GATEWAY, "backend_unavailable", detail) })
}

/// Stamp a candidate's decided context on its chat-completions body (i802).
/// `num_ctx` is `Some` only for an Ollama candidate; the Responses
/// passthrough (native vLLM only) is never touched.
pub(crate) fn with_num_ctx(path: &str, body: &mut Value, num_ctx: Option<u64>) {
    if path.ends_with("/chat/completions") {
        crate::chat_context::stamp_opt(body, num_ctx);
    }
}

/// Send to the candidates in order with failover. `build` renders the
/// request for a candidate as `(path, body)` — the body names the
/// candidate's concrete model, since a backend 404s on a name it does not
/// hold. `stream` is what the caller asked for; it decides the header
/// timeout and the outcome shape.
pub async fn send_with_failover<F>(
    state: &AppState,
    class: &str,
    candidates: &[Candidate],
    stream: bool,
    source: &'static str,
    actor: UsageActor,
    build: F,
) -> Result<Outcome, RawChatError>
where
    F: FnMut(&Candidate) -> (String, Value),
{
    send_with_failover_pinned(state, class, candidates, stream, source, actor, false, chat_affinity::Note::NONE, FIRST_TOKEN_TIMEOUT, build).await
}

/// [`send_with_failover`] for a non-streaming caller with less time than
/// [`FIRST_TOKEN_TIMEOUT`] allows for: a candidate silent for `first_token`
/// is left and the next one is asked. It counts as stalled for other requests
/// too from [`Timeouts::stall_counts_from`] up. The last candidate is still
/// waited on; the caller ends the call at its own deadline.
pub(crate) async fn send_with_failover_within<F>(
    state: &AppState,
    class: &str,
    candidates: &[Candidate],
    source: &'static str,
    actor: UsageActor,
    first_token: Duration,
    build: F,
) -> Result<Outcome, RawChatError>
where
    F: FnMut(&Candidate) -> (String, Value),
{
    send_with_failover_pinned(state, class, candidates, false, source, actor, false, chat_affinity::Note::NONE, first_token, build).await
}

/// Whether this call's key is set to refuse an over-long prompt: a service
/// key's consumer (or the add-on's whose key bought the token), by name.
async fn refuses_overflow(state: &AppState, actor: &UsageActor) -> bool {
    match (actor.keyed, actor.consumer.as_deref()) {
        (true, Some(name)) => {
            crate::service_keys::context_overflow_for(&state.db, name).await == crate::service_keys::ContextOverflow::Refuse
        }
        _ => false,
    }
}

/// Refuse mode: the indexes of the candidates that can take this prompt
/// whole. An Ollama with a decided context (the caller's own
/// `options.num_ctx` where it set one) that the prompt overflows
/// ([`crate::context_cut::overflows`]) is dropped; every other candidate
/// stays (vLLM refuses an over-long prompt itself). All dropped: 413
/// `context_too_small`, naming the first one's model and context.
async fn fitting<F>(state: &AppState, candidates: &[Candidate], build: &mut F) -> Result<Vec<usize>, RawChatError>
where
    F: FnMut(&Candidate) -> (String, Value),
{
    let mut keep = Vec::new();
    let mut first_over: Option<(&Candidate, u64, u64)> = None;
    for (i, c) in candidates.iter().enumerate() {
        let decided = if crate::chat_context::takes_num_ctx(&c.backend) {
            crate::chat_context::num_ctx_for_node(state, &c.node_id, &c.backend, &c.model).await
        } else {
            None
        };
        let Some(decided) = decided else {
            keep.push(i);
            continue;
        };
        let (_, body) = build(c);
        let ctx = body.pointer("/options/num_ctx").and_then(Value::as_u64).unwrap_or(decided);
        let msgs = body.get("messages").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
        let est = coordinator::estimate_tokens(msgs) as u64;
        if crate::context_cut::overflows(est, ctx, crate::chat_context::calibration(&c.url, &c.model)) {
            first_over.get_or_insert((c, ctx, est));
        } else {
            keep.push(i);
        }
    }
    match (keep.is_empty(), first_over) {
        (true, Some((c, ctx, est))) => {
            tracing::info!(node = %c.node_id, model = %c.model, ctx, sent_estimate = est, candidates = candidates.len(), "raw_chat_refused_context_overflow");
            Err(RawChatError::request_refused(
                StatusCode::PAYLOAD_TOO_LARGE,
                "context_too_small",
                crate::context_cut::refusal_line(&c.model, ctx),
            ))
        }
        _ => Ok(keep),
    }
}

/// [`send_with_failover`], told whether the caller's node pin is STRICT.
/// An interactive request (the route decides: `expected_wait::interactive`)
/// that is not strictly pinned goes through the expected-wait rule first:
/// the candidates it may already use are dropped or reordered, never added
/// to, and nothing that can answer within a minute is a 503 with
/// Retry-After and a reason the caller can read. `first_token` is the silence
/// after which a non-streaming request moves on ([`Timeouts::first_token`]).
#[allow(clippy::too_many_arguments)]
pub async fn send_with_failover_pinned<F>(
    state: &AppState,
    class: &str,
    candidates: &[Candidate],
    stream: bool,
    source: &'static str,
    actor: UsageActor,
    strict: bool,
    affinity: chat_affinity::Note,
    first_token: Duration,
    build: F,
) -> Result<Outcome, RawChatError>
where
    F: FnMut(&Candidate) -> (String, Value),
{
    use coordinator::expected_wait::{self, Plan};
    let mut build = build;
    // The engine affinity put first, to tell at the served line whether it
    // decided the answer.
    let affine_first = matches!(affinity.outcome, chat_affinity::Outcome::Hit | chat_affinity::Outcome::Moved)
        .then(|| candidates.first().map(|c| (c.url.clone(), c.backend.clone())))
        .flatten();
    // Before anything is planned or sent: a content part that names a
    // remote media URL (the model server would fetch it, from its own
    // network) or inline media that is not allowed is refused here, where
    // every caller-shaped chat body passes (`inline_media`). The renderer
    // logs it once (`raw_chat_refused`: the surface, the code as `kind`, the
    // part type in the detail).
    if let Some(first) = candidates.first() {
        let (_, probe) = build(first);
        if let Err(r) = crate::inline_media::check_body(&probe) {
            return Err(RawChatError::media_refused(&r));
        }
    }
    // A key set to refuse (i802, operator 2026-11-15): an Ollama whose
    // context this prompt overflows is not tried; nothing left is a 413.
    let fitted: Vec<Candidate>;
    let mut base: Vec<usize> = (0..candidates.len()).collect();
    let candidates = if refuses_overflow(state, &actor).await {
        base = fitting(state, candidates, &mut build).await?;
        fitted = base.iter().map(|&i| candidates[i].clone()).collect();
        &fitted[..]
    } else {
        candidates
    };
    // Admit once per chat, including strict pins. Re-evaluate expected
    // wait after a slot opens, before trying any backend.
    let admission = if expected_wait::interactive(source) {
        super::chat_admission::acquire().await.map_err(|_| {
            let mut e = RawChatError::new(StatusCode::TOO_MANY_REQUESTS, "backend_busy", "interactive chat admission full or timed out");
            e.public = Some("Chat capacity is busy. Retry shortly.".into());
            e.retry_after = Some(1);
            e
        })?
    } else {
        None
    };
    let planned: Vec<Candidate>;
    let mut original: Vec<usize> = base.clone();
    let (candidates, retry_first) = if !strict && expected_wait::interactive(source) {
        let in_flight = |c: &Candidate| classes::in_flight(&c.url, &c.backend);
        let p50 = |c: &Candidate| expected_wait::p50_ms(&c.node_id, &c.backend);
        match expected_wait::plan(candidates, &in_flight, &p50) {
            Plan::Try(order) => {
                planned = order.iter().map(|&i| candidates[i].clone()).collect();
                original = order.iter().map(|&i| base[i]).collect();
                (&planned[..], Some(expected_wait::RETRY_FIRST_AFTER))
            }
            Plan::Refuse { retry_after_secs, reason } => {
                tracing::info!(class, source, retry_after_secs, candidates = candidates.len(), "raw_chat_refused_expected_wait");
                let mut e = RawChatError::new(StatusCode::SERVICE_UNAVAILABLE, "backend_busy", format!("{reason} (class {class})"));
                e.public = Some(reason);
                e.retry_after = Some(retry_after_secs);
                return Err(e);
            }
        }
    } else {
        (candidates, None)
    };
    // Each Ollama candidate's decided context (i802), read before the loop
    // because the builder is sync: one read per (node, model) per ten
    // minutes at most, nothing for any other engine. Stamped only where the
    // caller's body did not set `options.num_ctx` itself.
    let mut ctxs: Vec<(String, String, u64)> = Vec::new();
    for c in candidates.iter().filter(|c| crate::chat_context::takes_num_ctx(&c.backend)) {
        if let Some(n) = crate::chat_context::num_ctx_for_node(state, &c.node_id, &c.backend, &c.model).await {
            ctxs.push((c.url.clone(), c.model.clone(), n));
        }
    }
    // What each attempt sent, for the cut watch (i802 step 1): the estimate
    // of its messages, by the candidate it went to.
    let sent: Arc<std::sync::Mutex<Vec<(String, String, u64, u64)>>> = Arc::default();
    let sent_in = sent.clone();
    let mut inner = build;
    let build = move |c: &Candidate| {
        let (path, mut body) = inner(c);
        let n = ctxs.iter().find(|(u, m, _)| u == &c.url && m == &c.model).map(|(_, _, n)| *n);
        with_num_ctx(&path, &mut body, n);
        if let Some(n) = n {
            let msgs = body.get("messages").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
            let est = coordinator::estimate_tokens(msgs) as u64;
            sent_in.lock().unwrap_or_else(|e| e.into_inner()).push((c.url.clone(), c.model.clone(), n, est));
        }
        (path, body)
    };
    let deadline = Instant::now() + OVERALL_DEADLINE;
    let client = crate::tls::failover_client();
    let timeouts = Timeouts { first_token, ..Timeouts::PRODUCTION };
    let mut ok = failover_core(&client, class, candidates, stream, timeouts, deadline, retry_first, build, move |url, detail| {
        Box::pin(async move {
            crate::operator_alert::send_operator_alert_detached_with(
                state,
                coordinator::backend_failover_alert(&url, detail),
                BACKEND_FAILOVER_ALERT_COOLDOWN_SECS,
            )
            .await;
        })
    }, BackendText::for_source(source))
    .await?;

    ok.guard._admission = admission;
    let cand = &candidates[ok.index];
    // An Ollama with a decided context is watched for a cut; vLLM refuses an
    // over-long prompt itself and is never watched.
    let watch = sent
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .rev()
        .find(|(u, m, _, _)| u == &cand.url && m == &cand.model)
        .map(|(u, m, n, est)| crate::context_cut::CutWatch {
            ctx: *n,
            sent_estimate: *est,
            backend_url: u.clone(),
            model: m.clone(),
            consumer: actor.consumer.clone().unwrap_or_else(|| "unknown".into()),
            metrics: state.metrics.clone(),
        });
    let mut served = Served {
        class: class.to_string(),
        model: cand.model.clone(),
        backend_type: cand.backend.clone(),
        node_id: cand.node_id.clone(),
        url: cand.url.clone(),
        // Not the class's first choice, or a stand-in for what was named
        // (a class or model with nothing live, answered by the mesh).
        fallback: is_fallback(original[ok.index], cand),
        attempts: ok.attempts,
        truncated: None,
    };
    // A move that did not decide the engine (a failover, the expected-wait
    // plan, the overflow filter) is not claimed; counted once served.
    let affinity = affinity.judged(match &affine_first {
        Some((u, b)) => u == &cand.url && b == &cand.backend,
        None => true,
    });
    if affinity.active {
        let labels = std::collections::HashMap::from([
            ("result".to_string(), affinity.outcome.as_str().to_string()),
            ("key".to_string(), affinity.via.as_str().to_string()),
        ]);
        state.metrics.inc_counter(chat_affinity::METRIC, Some(&labels), 1).await;
    }
    let label = if cand.class_label.is_empty() { class } else { cand.class_label.as_str() };
    tracing::info!(
        class = %label, node = %cand.node_id, backend = %cand.backend, model = %cand.model,
        rank = %cand.rank, affinity = affinity.outcome.as_str(), affinity_key = affinity.via.as_str(),
        attempt = ok.attempts, fallback = served.fallback, stream, source, "raw_chat_served"
    );
    // On the request's trace NOW, not only when a usage frame arrives: a
    // stream the caller drops first still names what served it.
    crate::request_trace::note_served(Some(&cand.node_id), &cand.backend, &cand.model);
    // Rebuilt per attempt: usage is charged to the candidate that answered.
    let usage = StreamUsageCtx {
        db: state.db.clone(),
        node_id: Some(cand.node_id.clone()),
        backend: cand.backend.clone(),
        model: cand.model.clone(),
        source,
        actor,
        cut: watch.clone().map(Box::new),
        chat_counters: Some(crate::usage::ChatCounters { metrics: state.metrics.clone(), affinity: affinity.outcome.as_str() }),
    };
    match ok.body {
        CoreBody::Stream(resp) => Ok(Outcome::Stream { resp, served, usage, guard: ok.guard }),
        CoreBody::Json(mut data) => {
            if let Some((p, c)) = crate::usage::usage_from_frame(&data) {
                if let Some(cut) = watch.as_ref().and_then(|w| w.judge(p as u64)) {
                    crate::context_cut::mark_body(&mut data, &cut);
                    served.truncated = Some(cut.header_value());
                    if let Some(w) = &watch {
                        w.note(&cut).await;
                    }
                }
                let cached = crate::usage::cached_tokens_from_frame(&data);
                if let Some(counters) = &usage.chat_counters {
                    counters.count(usage.node_id.as_deref(), &usage.backend, p, cached).await;
                }
                crate::usage::record_cached(usage.db, usage.node_id, usage.backend, usage.model, usage.source, usage.actor, p, c, cached);
            }
            Ok(Outcome::Json { data, served })
        }
    }
}

/// Resolve and send a chat-completions body: the one call the three
/// surfaces make. `body["model"]` is rewritten per attempt to the
/// candidate's concrete model; `stream_options.include_usage` is set on a
/// streaming request so vLLM emits the usage frame.
///
/// `pin` holds the `X-Noo-Node` / `X-Noo-Node-Strict` headers; `node` and
/// `node_strict` fields in the body do the same (a header wins). A node is
/// a preference: it is tried first, then the mesh, and the answer's
/// `fallback` says when another node answered. Strict keeps the request on
/// that node: 422 when it serves no chat, 409 when it serves chat but not
/// the named model, and never another node. A name that is no node of this
/// mesh is a 422 either way. Both fields are removed before the body is
/// forwarded.
pub async fn chat_completions(
    state: &AppState,
    body: &mut Value,
    source: &'static str,
    actor: UsageActor,
    pin: &PinHeaders,
) -> Result<Outcome, RawChatError> {
    chat_completions_with(state, body, source, actor, pin, None, |_, _| {}).await
}

/// [`chat_completions`], with `adjust` applied to each candidate's body
/// after its model is set: for a caller whose fields depend on the engine
/// that will answer (`/api/inference`'s raw path turns thinking off on
/// every engine's own switch, `thinking::disable_on_wire`).
///
/// `lane` is an in-process preference no request can set (it is not read
/// from the body or a header): the `(node, backend key)` a caller of this
/// crate wants tried first among the class's own candidates (the batch gate,
/// which accounts per lane). See [`prefer_lane`].
pub async fn chat_completions_with(
    state: &AppState,
    body: &mut Value,
    source: &'static str,
    actor: UsageActor,
    pin: &PinHeaders,
    lane: Option<(&str, &str)>,
    adjust: impl Fn(&mut Value, &Candidate),
) -> Result<Outcome, RawChatError> {
    if !body.is_object() {
        return Err(RawChatError::bad_request("the request body must be a JSON object with 'messages'"));
    }
    budget_fits_thinking(body)?;
    let pin = node_pin(body, pin)?;
    let hint = coordinator::model_hint(body.get("model").and_then(Value::as_str)).map(str::to_string);
    // Caller affinity (see `chat_affinity`): asked when the feature is on,
    // and never when the batch gate steers the item to an exact lane (that
    // choice is the gate's). A node pin is honoured by keeping the move on
    // the pinned node's own candidates (`prefer_affine`); a model pin
    // selects the class, and affinity moves only within the class's own
    // candidates.
    let ask = affinity_ask(lane, body, &actor, hint.as_deref(), &state.config.inference);
    let resolved = resolve_affine(state, hint.as_deref(), pin.node.as_deref(), pin.strict, ask.as_ref())
        .await
        .map_err(|e| e.naming_model(hint.as_deref()))?;
    let Resolved { class, candidates: mut cands, affinity: asked } = resolved;
    let asked = asked.filter(chat_affinity::Applied::active);
    let affinity = asked.as_ref().map_or(chat_affinity::Note::NONE, |a| a.note);
    if let Some((node, backend)) = lane {
        prefer_lane(&mut cands, node, backend);
    }
    let stream = body.get("stream").and_then(Value::as_bool).unwrap_or(false);
    if stream {
        body["stream_options"] = json!({"include_usage": true});
    }
    let template = body.clone();
    let outcome = send_with_failover_pinned(state, &class, &cands, stream, source, actor, pin.strict, affinity, FIRST_TOKEN_TIMEOUT, |cand| {
        let mut b = template.clone();
        b["model"] = json!(cand.model);
        adjust(&mut b, cand);
        ("/v1/chat/completions".to_string(), b)
    })
    .await
    .map_err(|e| e.naming_model(hint.as_deref()))?;
    // Served: the next request of this caller is steered to where this one
    // was actually answered, a failover's engine included.
    if let Some(applied) = &asked {
        let served = match &outcome {
            Outcome::Json { served, .. } | Outcome::Stream { served, .. } => served,
        };
        chat_affinity::remember_served(applied, &served.url, &served.backend_type);
    }
    Ok(outcome)
}

/// How well a candidate stands to start a request now, lowest best: the
/// leading part of the ranking keys themselves ([`classes::standing_key`]:
/// not degraded, healthy, availability (not stalled, not thermally hot, a
/// free slot), lane state, GPU not shared), so a move judged by it never
/// lifts a candidate the ranking puts behind for any reason but its
/// in-flight count, load or speed.
type Standing = classes::StandingKey;

fn standing(c: &Candidate, busy: usize, stalled: bool) -> Standing {
    classes::standing_key(c, busy, stalled)
}

/// Move the candidate on `(node, backend)` (the full backend key: `vllm:b`)
/// ahead of the class's own candidates that stand no better than it does
/// (its equals and those behind it); one that stands better keeps its place,
/// so a lane that is stalled, full, held or not serving is never lifted above
/// a healthy one. The rest keep their order. A candidate of the fallback
/// tier, or one that is not there, changes nothing. The batch gate uses it to
/// put an item on the exact lane it counted it against when its node runs
/// more than one lane of an engine.
pub fn prefer_lane(cands: &mut [Candidate], node: &str, backend: &str) {
    prefer_lane_by(cands, node, backend, &|c| {
        standing(c, classes::in_flight(&c.url, &c.backend), classes::recently_stalled(&c.url, &c.backend))
    });
}

/// [`prefer_lane`] with the live standing supplied, so the order is tested
/// without the process-wide registries.
pub fn prefer_lane_by(cands: &mut [Candidate], node: &str, backend: &str, stand: &dyn Fn(&Candidate) -> Standing) {
    let own = |c: &Candidate| !c.rank.starts_with("fallback,");
    let Some(i) = cands.iter().position(|c| own(c) && c.node_id == node && c.backend == backend) else { return };
    let mine = stand(&cands[i]);
    if let Some(j) = cands[..i].iter().position(|c| own(c) && stand(c) >= mine) {
        cands[j..=i].rotate_right(1);
    }
}

/// Caller affinity on a selection: take the request's keys, find what is
/// remembered (a prompt-prefix match wins over the `user` entry), and move
/// that engine ahead as [`prefer_affine`] allows. `None` when the request
/// asked for nothing (the feature is off); then the selection is untouched.
pub fn finish_selection(
    sel: &mut classes::Selection,
    node_pinned: bool,
    aff: Option<&chat_affinity::Input<'_>>,
    stand: &dyn Fn(&Candidate) -> Standing,
    busy: &dyn Fn(&Candidate) -> usize,
) -> Option<chat_affinity::Applied> {
    use chat_affinity::Via;
    let a = aff?;
    let user = a.user_key(&sel.class);
    // Hashing the prompt is worth it only where there is a choice.
    let chain = if wants_chain(&sel.candidates) { a.chain(&sel.class) } else { Vec::new() };
    let (at, via) = match chat_affinity::recall_prefix(&chain, a.ttl, a.min_prefix) {
        Some(at) => (Some(at), Via::Prefix),
        None => match user.and_then(|k| chat_affinity::recall(&k, a.ttl)) {
            Some(at) => (Some(at), Via::User),
            None => (None, Via::None),
        },
    };
    let outcome = affine_outcome(&mut sel.candidates, at.as_ref(), sel.pool, node_pinned, a.slack, stand, busy);
    let via = if outcome == chat_affinity::Outcome::None { Via::None } else { via };
    let active = user.is_some() || !chain.is_empty();
    Some(chat_affinity::Applied { user, chain, note: chat_affinity::Note { outcome, via, active } })
}

/// The affinity input of a request, or `None` when the feature is off
/// (`inference.affinity_ttl_secs: 0`) or the batch gate steers the item to an
/// exact lane (that choice is the gate's).
pub fn affinity_ask<'a>(
    lane: Option<(&str, &str)>,
    body: &'a Value,
    actor: &'a UsageActor,
    hint: Option<&'a str>,
    cfg: &crate::config::InferenceConfig,
) -> Option<chat_affinity::Input<'a>> {
    if lane.is_some() {
        return None;
    }
    chat_affinity::Input::of(body, actor, hint, cfg.affinity_ttl_secs(), cfg.affinity_slack(), cfg.affinity_min_prefix_bytes())
}

/// Whether the prompt is worth hashing: the class has a choice, that is,
/// two or more candidates of its own tier.
pub fn wants_chain(cands: &[Candidate]) -> bool {
    cands.iter().filter(|c| !c.rank.starts_with("fallback,")).take(2).count() >= 2
}

/// [`standing`] on the live in-flight and stall registries.
fn live_standing(c: &Candidate) -> Standing {
    standing(c, classes::in_flight(&c.url, &c.backend), classes::recently_stalled(&c.url, &c.backend))
}

/// Caller affinity: move the remembered engine `at` (url, backend key) to
/// the front of the ranked candidates, and only when all of these hold; any
/// other case leaves the order exactly as ranked, and the answer says why.
///
/// - It is a candidate of the class's own tier (a fallback stand-in never
///   is) and stands no worse than the current first by [`standing`], the
///   notion [`prefer_lane_by`] uses: not degraded, healthy, serving, not
///   stalled, not thermally hot, a free slot. So a stalled, held, degraded,
///   unhealthy or agent-reported-full engine is never lifted above a better
///   one.
/// - A declared order of different candidates stays: unless the class is a
///   pool, it moves only ahead of a candidate of its own node and position
///   (lanes of one declared candidate). Under a node pin it moves only
///   within the first candidate's node, so the pin still decides the node.
/// - Its in-flight count is at most the first's plus `slack`, where the
///   slack applies only to an engine that takes concurrent requests (vLLM, or
///   one reporting a free slot); any other engine must be no busier.
///
/// Where the ranking's quicker-replica order and the affinity engine
/// differ, affinity wins only within that slack. The candidates behind the
/// moved one keep their order, so failover is unchanged.
pub fn prefer_affine(
    cands: &mut [Candidate],
    at: &(String, String),
    pool: bool,
    node_pinned: bool,
    slack: usize,
    stand: &dyn Fn(&Candidate) -> Standing,
    busy: &dyn Fn(&Candidate) -> usize,
) -> chat_affinity::Outcome {
    use chat_affinity::Outcome;
    let own = |c: &Candidate| !c.rank.starts_with("fallback,");
    let Some(i) = cands.iter().position(|c| c.url == at.0 && c.backend == at.1) else { return Outcome::None };
    if i == 0 {
        return Outcome::Hit;
    }
    let (first, mine) = (&cands[0], &cands[i]);
    if !own(mine) || !own(first) || stand(mine) > stand(first) {
        return Outcome::SkippedStanding;
    }
    let declared_order_holds = (!pool || node_pinned) && (mine.node_id != first.node_id || (!pool && mine.position != first.position));
    if declared_order_holds {
        return Outcome::SkippedStanding;
    }
    // More requests in flight than the first candidate are allowed (within
    // the slack) only on an engine known to take concurrent requests: one
    // that reports a free slot, or vLLM (continuous batching). Any other
    // engine moves only when it is no busier than the first.
    let (mine_busy, first_busy) = (busy(mine), busy(first));
    let concurrent = crate::backend_key::is_vllm(&mine.backend) || mine.slots.is_some_and(|s| s.total as usize > (s.in_flight as usize).max(mine_busy));
    if mine_busy > first_busy.saturating_add(if concurrent { slack } else { 0 }) {
        return Outcome::SkippedLoad;
    }
    cands[..=i].rotate_right(1);
    Outcome::Moved
}

/// [`prefer_affine`] when something is remembered for the caller; with
/// nothing remembered the order is not touched.
pub fn affine_outcome(
    cands: &mut [Candidate],
    remembered: Option<&(String, String)>,
    pool: bool,
    node_pinned: bool,
    slack: usize,
    stand: &dyn Fn(&Candidate) -> Standing,
    busy: &dyn Fn(&Candidate) -> usize,
) -> chat_affinity::Outcome {
    match remembered {
        None => chat_affinity::Outcome::None,
        Some(at) => prefer_affine(cands, at, pool, node_pinned, slack, stand, busy),
    }
}

/// The smallest `max_tokens` a structured-output request may carry while
/// thinking stays on. Below it the answer is deterministic on a reasoning
/// model: the whole budget goes to reasoning and the client gets
/// `finish_reason: length` with empty `content` (gemma4 spends 60–100
/// tokens thinking about a yes/no; noomesh-internal i183, 2026-10-22).
pub const MIN_BUDGET_WITH_THINKING: u64 = 256;

/// The OpenAI error `type` of that refusal.
pub const BUDGET_TOO_SMALL: &str = "budget_too_small_for_thinking";

/// Refuse up front what would come back empty: `response_format` set,
/// thinking not turned off, `max_tokens` under [`MIN_BUDGET_WITH_THINKING`].
/// A request with no `response_format` is not touched (a short plain answer
/// with thinking on is the caller's call), nor one that disables reasoning
/// in any spelling the gateway understands (`reasoning.effort` /
/// `reasoning_effort` none or minimal, Ollama's `think: false`), nor one
/// with no `max_tokens` at all. Judged on the request alone, before a
/// backend is picked: the same body goes to every candidate, and the
/// remedy names the fields, not the topology.
pub fn budget_fits_thinking(body: &Value) -> Result<(), RawChatError> {
    let structured = body.get("response_format").is_some_and(|f| !f.is_null());
    let Some(max_tokens) = body.get("max_tokens").and_then(Value::as_u64) else {
        return Ok(());
    };
    let thinking_off = coordinator::thinking::asks_no_reasoning(body)
        || body.get("think").and_then(Value::as_bool) == Some(false);
    if !structured || thinking_off || max_tokens >= MIN_BUDGET_WITH_THINKING {
        return Ok(());
    }
    Err(RawChatError::request_refused(
        StatusCode::BAD_REQUEST,
        BUDGET_TOO_SMALL,
        format!(
            "max_tokens {max_tokens} is too small for a structured answer with thinking on: a reasoning model \
             spends the budget thinking and returns finish_reason 'length' with empty content. Either set \
             \"reasoning\": {{\"effort\": \"none\"}} (or \"reasoning_effort\": \"none\") so the budget goes to \
             the answer, or raise max_tokens to at least {MIN_BUDGET_WITH_THINKING}."
        ),
    ))
}

/// The header naming the node a chat request prefers.
pub const HEADER_NODE: &str = "x-noo-node";
/// The header that makes that node the ONLY one (`1`/`true`/`yes`/`on`).
pub const HEADER_NODE_STRICT: &str = "x-noo-node-strict";

/// The two pin headers as sent.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PinHeaders {
    pub node: Option<String>,
    /// `Some` when `X-Noo-Node-Strict` was sent.
    pub strict: Option<bool>,
}

/// What a request pins once headers and body are read.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct NodePin {
    pub node: Option<String>,
    pub strict: bool,
}

/// The `X-Noo-Node` header's value, if sent and non-blank.
pub fn node_header(headers: &axum::http::HeaderMap) -> Option<String> {
    headers.get(HEADER_NODE).and_then(|v| v.to_str().ok()).map(str::trim).filter(|v| !v.is_empty()).map(str::to_string)
}

/// Both pin headers. An `X-Noo-Node-Strict` value that is not a yes/no
/// word reads as yes: a caller who sent the header meant something by it,
/// and the safe reading of a locality request is the strict one.
pub fn pin_headers(headers: &axum::http::HeaderMap) -> PinHeaders {
    let strict = headers.get(HEADER_NODE_STRICT).and_then(|v| v.to_str().ok()).map(|v| {
        !matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no" | "off")
    });
    PinHeaders { node: node_header(headers), strict }
}

/// The node a request prefers (the header, else the body's `node`) and
/// whether it is strict (the header, else the body's `node_strict`). Both
/// fields are taken out of the body either way — a backend must not see
/// them.
pub fn node_pin(body: &mut Value, headers: &PinHeaders) -> Result<NodePin, RawChatError> {
    let obj = body.as_object_mut();
    let (field, strict_field) = match obj {
        Some(o) => (o.remove("node"), o.remove("node_strict")),
        None => (None, None),
    };
    let from_body = match field {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.trim().to_string()).filter(|s| !s.is_empty()),
        Some(_) => return Err(RawChatError::bad_request("'node' must be a string naming a node")),
    };
    let strict_body = match strict_field {
        None | Some(Value::Null) => None,
        Some(Value::Bool(b)) => Some(b),
        Some(_) => return Err(RawChatError::bad_request("'node_strict' must be true or false")),
    };
    Ok(NodePin {
        node: headers.node.as_deref().map(str::trim).filter(|h| !h.is_empty()).map(str::to_string).or(from_body),
        strict: headers.strict.or(strict_body).unwrap_or(false),
    })
}

// ── rendering ────────────────────────────────────────────────────────────

fn with_served_headers(mut resp: Response, served: &Served) -> Response {
    if let Ok(v) = HeaderValue::from_str(&served.class) {
        resp.headers_mut().insert(HEADER_CLASS, v);
    }
    if let Ok(v) = HeaderValue::from_str(&served.model) {
        resp.headers_mut().insert(HEADER_MODEL, v);
    }
    if let Some(v) = served.truncated.as_deref().and_then(|t| HeaderValue::from_str(t).ok()) {
        resp.headers_mut().insert(crate::context_cut::HEADER, v);
    }
    resp
}

/// Non-streaming: the backend's body plus `noo: {class, served_model,
/// fallback}` and the two headers.
pub fn json_response(mut data: Value, served: &Served) -> Response {
    if data.is_object() {
        data["noo"] = served.envelope();
    }
    with_served_headers((StatusCode::OK, Json(data)).into_response(), served)
}

/// The first SSE frame of a streamed chat answer: an ordinary
/// `chat.completion.chunk` with no choices and the `noo` envelope — the
/// same shape as vLLM's trailing usage frame, which every OpenAI client
/// already tolerates. (A named `event:` frame was tried first; openai-python
/// 2.x constructs a chunk from ANY non-`thread.*` event and a consumer
/// reading `chunk.choices[0]` crashed on it.)
pub fn metadata_frame(served: &Served) -> Bytes {
    let created = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    Bytes::from(format!(
        "data: {}\n\n",
        json!({
            "id": "noo-metadata",
            "object": "chat.completion.chunk",
            "created": created,
            "model": served.model,
            "choices": [],
            "noo": served.envelope(),
        })
    ))
}

/// Streaming: the metadata frame, then the upstream bytes untouched, with
/// usage tapped and the retry guard flipped on the first forwarded chunk.
pub fn stream_response(resp: reqwest::Response, served: &Served, usage: StreamUsageCtx, guard: RetryGuard) -> Response {
    use futures::StreamExt as _;
    let first = metadata_frame(served);
    let tapped = crate::usage::tap_stream(resp.bytes_stream(), usage).map(move |item| {
        guard.mark_streamed();
        item
    });
    let body = futures::stream::once(async move { Ok::<Bytes, reqwest::Error>(first) }).chain(tapped);
    let r = Response::builder()
        .header("content-type", "text/event-stream")
        .header("cache-control", "no-cache")
        .header("x-accel-buffering", "no")
        .body(Body::from_stream(body))
        .unwrap_or_else(|_| (StatusCode::INTERNAL_SERVER_ERROR, "stream build error").into_response());
    with_served_headers(r, served)
}

#[cfg(test)]
mod node_pin_tests {
    use super::*;

    #[test]
    fn the_node_pin_comes_from_the_header_or_the_body_and_never_reaches_the_backend() {
        let none = PinHeaders::default();
        let header = |n: &str| PinHeaders { node: Some(n.into()), strict: None };
        let mut body = json!({"model": "default", "node": "node-mac", "messages": []});
        assert_eq!(node_pin(&mut body, &none).unwrap(), NodePin { node: Some("node-mac".into()), strict: false }, "a preference by default");
        assert!(body.get("node").is_none(), "stripped before forwarding");
        let mut body = json!({"node": "node-mac"});
        assert_eq!(node_pin(&mut body, &header("ctrl")).unwrap().node.as_deref(), Some("ctrl"), "the header wins");
        let mut body = json!({"node": "  "});
        assert_eq!(node_pin(&mut body, &none).unwrap().node, None);
        let mut body = json!({"node": 7});
        assert_eq!(node_pin(&mut body, &none).unwrap_err().status, StatusCode::BAD_REQUEST);
        // Strict: the body field, the header (which wins), both stripped.
        let mut body = json!({"node": "node-mac", "node_strict": true});
        assert_eq!(node_pin(&mut body, &none).unwrap(), NodePin { node: Some("node-mac".into()), strict: true });
        assert!(body.get("node_strict").is_none());
        let mut body = json!({"node": "node-mac", "node_strict": true});
        assert!(!node_pin(&mut body, &PinHeaders { node: None, strict: Some(false) }).unwrap().strict);
        let mut body = json!({"node_strict": "yes"});
        assert_eq!(node_pin(&mut body, &none).unwrap_err().status, StatusCode::BAD_REQUEST);
        let mut h = axum::http::HeaderMap::new();
        h.insert(HEADER_NODE, HeaderValue::from_static(" node-mac "));
        assert_eq!(pin_headers(&h), PinHeaders { node: Some("node-mac".into()), strict: None });
        for (v, strict) in [("1", true), ("true", true), ("YES", true), ("on", true), ("anything", true), ("0", false), ("false", false), ("no", false), ("off", false)] {
            h.insert(HEADER_NODE_STRICT, HeaderValue::from_str(v).unwrap());
            assert_eq!(pin_headers(&h).strict, Some(strict), "{v}");
        }
    }

    #[test]
    fn node_refusals_are_422_and_409_and_do_not_list_what_the_node_serves() {
        use classes::Refusal;
        assert_eq!(refusal_error(Refusal::UnknownNode("node 'x' is not a node".into())).status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(refusal_error(Refusal::NodeServesNoChat("node 'x' serves no chat".into())).status, StatusCode::UNPROCESSABLE_ENTITY);
        let e = refusal_error(Refusal::NodeCannotServe("node 'ctrl' does not serve 'gemma4:12b'; it serves ollama=gemma4:e2b-it-qat".into()));
        assert_eq!(e.status, StatusCode::CONFLICT);
        assert_eq!(e.public_message(), "node 'ctrl' does not serve 'gemma4:12b'");
        assert!(e.detail.contains("e2b"), "the detail keeps it for the operator");
        assert_eq!(refusal_error(Refusal::UnknownModel("m".into())).status, StatusCode::NOT_FOUND);
        assert_eq!(refusal_error(Refusal::NoCandidates("m".into())).status, StatusCode::SERVICE_UNAVAILABLE);
        // A refusal for a node awaiting its first beat says when to retry;
        // the plain one (a node that registered long ago) does not.
        assert_eq!(refusal_error(Refusal::NoCandidates("m".into())).retry_after, None);
        let e = first_beat_refusal(Refusal::NoCandidates("m".into()), 27);
        assert_eq!((e.status, e.kind, e.retry_after), (StatusCode::SERVICE_UNAVAILABLE, "backend_unavailable", Some(27)));
    }
}

#[cfg(test)]
mod budget_guard_tests {
    use super::*;

    fn body(extra: Value) -> Value {
        let mut b = json!({"model": "gemma4:12b", "messages": [{"role": "user", "content": "yes or no?"}]});
        for (k, v) in extra.as_object().unwrap() {
            b[k] = v.clone();
        }
        b
    }

    /// The i183 probe: strict JSON, thinking on, 64 tokens → empty `length`
    /// answer. Refused up front, naming both remedies and no topology.
    #[test]
    fn a_tiny_structured_budget_with_thinking_on_is_refused_with_the_remedy() {
        let e = budget_fits_thinking(&body(json!({"response_format": {"type": "json_object"}, "max_tokens": 64}))).unwrap_err();
        assert_eq!(e.status, StatusCode::BAD_REQUEST);
        assert_eq!(e.kind, BUDGET_TOO_SMALL);
        let public = e.public_message();
        assert_eq!(e.body()["error"]["type"], BUDGET_TOO_SMALL);
        for must in ["max_tokens 64", "\"effort\": \"none\"", "reasoning_effort", "at least 256"] {
            assert!(public.contains(must), "{public}");
        }
        let schema = body(json!({"response_format": {"type": "json_schema", "json_schema": {"name": "ok", "schema": {}}}, "max_tokens": 255}));
        assert_eq!(budget_fits_thinking(&schema).unwrap_err().kind, BUDGET_TOO_SMALL);
    }

    #[test]
    fn every_spelling_of_thinking_off_lets_a_tiny_budget_through() {
        for off in [
            json!({"reasoning": {"effort": "none"}}),
            json!({"reasoning": {"effort": "minimal"}}),
            json!({"reasoning_effort": "none"}),
            json!({"reasoning_effort": "MINIMAL"}),
            json!({"think": false}),
        ] {
            let mut b = body(json!({"response_format": {"type": "json_object"}, "max_tokens": 64}));
            for (k, v) in off.as_object().unwrap() {
                b[k] = v.clone();
            }
            assert!(budget_fits_thinking(&b).is_ok(), "{off}");
        }
    }

    /// Not the guard's business: no structured output asked, no budget set,
    /// a budget that fits, a null `response_format`, or `think: true`
    /// (explicit on, but the budget is large enough).
    #[test]
    fn plain_unbounded_and_large_requests_are_untouched() {
        for ok in [
            json!({"max_tokens": 64}),
            json!({"response_format": {"type": "json_object"}}),
            json!({"response_format": {"type": "json_object"}, "max_tokens": 256}),
            json!({"response_format": null, "max_tokens": 64}),
            json!({"response_format": {"type": "json_object"}, "max_tokens": 4096, "think": true}),
            json!({"response_format": {"type": "json_object"}, "max_tokens": "64"}),
        ] {
            assert!(budget_fits_thinking(&body(ok.clone())).is_ok(), "{ok}");
        }
        // reasoning on by any explicit effort is still "on"
        let on = body(json!({"response_format": {"type": "json_object"}, "max_tokens": 64, "reasoning_effort": "low"}));
        assert!(budget_fits_thinking(&on).is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Everything a public error body must not carry. The detail of each
    /// constructed error DOES carry them, which is the point of the test.
    const FORBIDDEN: [&str; 7] = [":8081", "100.", "172.", "https://", "host3", "host6", "connection refused"];

    fn assert_clean(body: &Value) {
        let text = serde_json::to_string(body).unwrap();
        for f in FORBIDDEN {
            assert!(!text.contains(f), "public body leaks {f:?}: {text}");
        }
        assert!(body["error"]["ref"].as_str().is_some_and(|r| r.starts_with("ref-")), "{text}");
        assert!(body["error"]["message"].as_str().is_some_and(|m| !m.is_empty()));
    }

    #[test]
    fn external_error_bodies_carry_no_node_address_or_url() {
        let cases = vec![
            RawChatError::new(StatusCode::BAD_GATEWAY, "backend_unavailable",
                "every candidate of class 'chat-default' failed (2 tried; last: unreachable: error sending request for url (https://100.64.0.10:8081/v1/chat/completions): connection refused)"),
            RawChatError::upstream(StatusCode::BAD_GATEWAY,
                r#"{"error":{"code":"backend_unreachable","message":"dial tcp 172.19.0.5:8000: connect: connection refused"}}"#,
                "gemma4:12b", "https://100.64.0.11:8081"),
            RawChatError::upstream(StatusCode::NOT_FOUND, r#"{"error":"model 'x' not found"}"#, "x", "https://host3:8081"),
            RawChatError::upstream(StatusCode::INTERNAL_SERVER_ERROR, "CUDA out of memory on host3", "m", "https://100.64.0.10:8081"),
            RawChatError::upstream(StatusCode::BAD_REQUEST, "messages[0].content: host3 is not valid", "m", "https://host6:8081"),
            RawChatError::from_resolve(&anyhow::Error::new(coordinator::ModelNotServed(
                "model 'x' is not served by any node; nodes serve: host3=vllm:HF host6=ollama:gemma4:26b".into()))),
            RawChatError::from_resolve(&anyhow::anyhow!("No mesh backend and the static ollama at https://172.19.0.3:11434 has no model")),
            RawChatError::new(StatusCode::SERVICE_UNAVAILABLE, "backend_unavailable",
                "class 'fast' has 1 declared candidate(s) and none is placed or available: host6/ollama=gemma4:12b (heartbeat 400s old)"),
        ];
        assert!(cases.len() >= 8);
        let mut statuses = std::collections::HashSet::new();
        for e in cases {
            // The detail is the operator's and does carry evidence.
            assert!(!e.detail.is_empty());
            statuses.insert(e.status.as_u16());
            assert_clean(&e.body());
        }
        // Each status family rendered at least once.
        for s in [404u16, 502, 503, 500, 400] {
            assert!(statuses.contains(&s), "status {s} not exercised: {statuses:?}");
        }
        // Model-not-found keeps the OpenAI type and status.
        let e = RawChatError::upstream(StatusCode::NOT_FOUND, r#"{"error":"model 'x' not found"}"#, "x", "https://host3:8081");
        assert_eq!(e.status, StatusCode::NOT_FOUND);
        assert_eq!(e.kind, "model_not_found");
        assert_eq!(e.body()["error"]["type"], "model_not_found");
    }

    #[test]
    fn a_bad_request_keeps_its_own_message() {
        let e = RawChatError::bad_request("missing input.query");
        assert_eq!(e.public_message(), "missing input.query");
        assert_eq!(e.status, StatusCode::BAD_REQUEST);
        assert_clean(&e.body());
    }

    #[test]
    fn public_wording_is_a_pure_function_of_the_status() {
        for s in [400u16, 401, 404, 409, 422, 429, 500, 502, 503, 504] {
            let m = public_message_for(StatusCode::from_u16(s).unwrap());
            assert!(!m.is_empty());
            for f in FORBIDDEN {
                assert!(!m.contains(f));
            }
        }
        assert_eq!(public_message_for(StatusCode::NOT_FOUND), "no model, class or alias by that name is served");
    }

    /// A `/v1` request for a model nothing serves names the model the caller
    /// sent (cleaned and capped), says where to list what is served, and
    /// carries OpenAI's `code` and `param` beside the unchanged `type`.
    #[test]
    fn a_model_not_found_names_the_requested_model_and_carries_code_and_param() {
        let e = RawChatError::from_resolve(&anyhow::Error::new(coordinator::ModelNotServed(
            "model 'gemma9:1b' is not served by any node; nodes serve: host3=vllm:HF".into())))
            .naming_model(Some("gemma9:1b"));
        let b = e.body();
        let msg = b["error"]["message"].as_str().unwrap();
        assert!(msg.contains("'gemma9:1b'"), "the requested model is named: {msg}");
        assert!(msg.contains("GET /v1/models") && msg.contains(SERVED_MODELS_CMD), "{msg}");
        assert!(!msg.contains("host3"), "the operator detail stays out: {msg}");
        assert_eq!(b["error"]["type"], "model_not_found");
        assert_eq!(b["error"]["code"], "model_not_found");
        assert_eq!(b["error"]["param"], "model");
        assert_clean(&b);

        // The caller's own input, but cleaned: no control characters (no
        // forged lines), and cut at the cap with an ellipsis.
        let hostile = format!("evil\n\r\u{1b}[31m{}", "x".repeat(500));
        let e = RawChatError::from_resolve(&anyhow::Error::new(coordinator::ModelNotServed("m".into())))
            .naming_model(Some(&hostile));
        let msg = e.public_message();
        assert!(!msg.chars().any(char::is_control), "{msg:?}");
        let echoed = public_model_name(&hostile);
        assert!(msg.contains(&format!("'{echoed}'")), "{msg}");
        assert_eq!(echoed.chars().count(), MAX_ECHOED_MODEL_CHARS + 1, "cut to the cap plus the ellipsis");
        assert!(echoed.starts_with("evil[31m") && echoed.ends_with('…'), "{echoed}");
        assert_eq!(public_model_name("  gemma4:12b  "), "gemma4:12b");

        // No model named (or a blank one after cleaning): the general wording.
        for none in [None, Some(""), Some("\u{7}")] {
            let e = RawChatError::from_resolve(&anyhow::Error::new(coordinator::ModelNotServed("m".into()))).naming_model(none);
            assert_eq!(e.public_message(), public_message_for(StatusCode::NOT_FOUND));
            assert_eq!(e.body()["error"]["code"], "model_not_found", "code and param ride on every model_not_found");
        }
        // Any other error stays general and gains no code/param, and an
        // error with its own public message keeps it.
        let e = RawChatError::new(StatusCode::SERVICE_UNAVAILABLE, "backend_unavailable", "d").naming_model(Some("gemma9:1b"));
        assert_eq!(e.public_message(), public_message_for(StatusCode::SERVICE_UNAVAILABLE));
        assert!(e.body()["error"].get("code").is_none() && e.body()["error"].get("param").is_none());
        let e = RawChatError::request_refused(StatusCode::NOT_FOUND, "not_found", "no such record").naming_model(Some("gemma9:1b"));
        assert_eq!(e.public_message(), "no such record");
    }

    /// The `/v1` paths that can answer `model_not_found` pass the caller's
    /// model through `naming_model`: both exits of `chat_completions_with`
    /// (resolve, failover) and the `/v1/responses` resolve.
    #[test]
    fn the_v1_paths_name_the_requested_model() {
        let code = crate::test_src::own_code(include_str!("raw_chat.rs"));
        let with = crate::test_src::fn_body(&code, "pub async fn chat_completions_with");
        assert_eq!(with.matches(".map_err(|e| e.naming_model(hint.as_deref()))").count(), 2, "{with}");
        let inf = crate::test_src::own_code(include_str!("inference.rs"));
        let responses = crate::test_src::fn_body(&inf, "async fn v1_responses(");
        assert!(responses.contains("e.naming_model(requested_model_hint(&body)).into_response(\"v1\")"), "{responses}");
    }

    #[test]
    fn no_retry_once_a_byte_has_been_streamed() {
        let g = RetryGuard::new(3);
        assert!(g.may_retry(1), "a second attempt is allowed before any byte went out");
        assert!(g.may_retry(2));
        assert!(!g.may_retry(3), "the attempt cap holds");
        g.mark_streamed();
        assert!(g.has_streamed());
        assert!(!g.may_retry(1), "once streamed, no attempt is allowed at all");
        // The clone the body stream holds flips the loop's copy.
        let g = RetryGuard::new(3);
        let tap = g.clone();
        tap.mark_streamed();
        assert!(!g.may_retry(1));
    }

    #[test]
    fn a_stand_in_first_candidate_is_reported_as_a_fallback() {
        let mut c = cand("node-mac", "ollama", "gemma4:12b", "https://100.64.0.2:8081");
        assert!(!is_fallback(0, &c));
        assert!(is_fallback(1, &c));
        c.rank = "fallback,rank=gpu,params=12,load=0.20".into();
        assert!(is_fallback(0, &c), "a model nothing serves, answered by the mesh, says so");
    }

    #[tokio::test]
    async fn served_envelope_and_headers_say_class_and_model_and_fallback_only() {
        let served = Served {
            class: "chat-default".into(),
            model: "gemma4:12b".into(),
            backend_type: "ollama".into(),
            node_id: "host6".into(),
            url: "https://100.64.0.11:8081".into(),
            fallback: true,
            attempts: 2,
            truncated: None,
        };
        // A cut prompt (i802 step 1) carries its numbers as a header.
        let cut_served = Served { truncated: Some("2053/9000/4096".into()), ..served.clone() };
        let cut = json_response(json!({"id": "x", "choices": []}), &cut_served);
        assert_eq!(cut.headers().get(crate::context_cut::HEADER).unwrap(), "2053/9000/4096");
        let r = json_response(json!({"id": "x", "choices": []}), &served);
        assert!(r.headers().get(crate::context_cut::HEADER).is_none(), "no cut, no header");
        assert_eq!(r.headers().get(HEADER_CLASS).unwrap(), "chat-default");
        assert_eq!(r.headers().get(HEADER_MODEL).unwrap(), "gemma4:12b");
        let bytes = axum::body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["noo"]["class"], "chat-default");
        assert_eq!(v["noo"]["served_model"], "gemma4:12b");
        assert_eq!(v["noo"]["fallback"], true);
        assert_eq!(v["id"], "x", "the backend's body is kept");
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(!text.contains("host6") && !text.contains("100.64"), "{text}");
        // The streaming metadata frame is a chunk a client already parses:
        // a `data:` line, `chat.completion.chunk`, an (empty) `choices`.
        let frame = String::from_utf8(metadata_frame(&served).to_vec()).unwrap();
        assert!(frame.starts_with("data: "), "{frame}");
        assert!(!frame.contains("event:"), "no named event — openai-python turns any into a chunk without choices: {frame}");
        assert!(frame.ends_with("\n\n"));
        let data: Value = serde_json::from_str(frame.trim_start_matches("data: ").trim()).unwrap();
        assert_eq!(data["object"], "chat.completion.chunk");
        assert!(data["choices"].is_array(), "{data}");
        assert_eq!(data["model"], "gemma4:12b");
        assert_eq!(data["noo"]["fallback"], true);
        assert!(!frame.contains("host6") && !frame.contains("8081"));
        // Every `data:` frame of a streamed answer — ours first, then what
        // vLLM sends — parses as a chunk a client can read `choices` from.
        let upstream = "data: {\"id\":\"c1\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"}}]}\n\ndata: {\"id\":\"c1\",\"object\":\"chat.completion.chunk\",\"choices\":[],\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":1}}\n\ndata: [DONE]\n\n";
        let whole = format!("{frame}{upstream}");
        let mut frames = 0;
        for line in whole.lines().filter(|l| l.starts_with("data: ")) {
            let payload = &line["data: ".len()..];
            if payload == "[DONE]" {
                continue;
            }
            let v: Value = serde_json::from_str(payload).expect(payload);
            assert_eq!(v["object"], "chat.completion.chunk", "{payload}");
            assert!(v["choices"].is_array(), "{payload}");
            frames += 1;
        }
        assert_eq!(frames, 3);
        assert!(!whole.contains("event:"));
        // First choice served: no fallback.
        let first = Served { fallback: false, ..served };
        assert_eq!(first.envelope()["fallback"], false);
    }

    // ── stalled backends (non-streaming failover) ────────────────────────

    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// What a fake backend does with the request it accepted.
    #[derive(Clone, Copy)]
    enum Fake {
        /// Accept, read the request, answer nothing at all.
        Silent,
        /// The live wedge: 200 + SSE headers at once, then no chunk, ever.
        HeadersOnly,
        /// Answer promptly with a complete streamed completion.
        Answer(&'static str),
        /// Stream `frames` content frames, `gap` apart, then finish: total time
        /// is far over the first-token window, each gap is well inside it.
        Steady { frames: usize, gap: Duration },
        /// Two content frames, then silence.
        DiesMidAnswer,
        /// Say nothing for `wait` (a long prefill, a queue), then answer.
        LateStart { wait: Duration, text: &'static str },
        /// The node agent's busy answer: every slot taken, 503 at once.
        Busy,
        /// The live `backend_unreachable` 502 on its first request (vLLM
        /// resetting the connection), then a prompt answer.
        FailsFirst(&'static str),
        /// The tunnel door's own pre-head 502 on the first request (the
        /// 0.6.26 roll, 17:01:09Z: node-a's agent restarting), with its
        /// `x-noo-tunnel-error: tunnel_lost` header, then a prompt answer.
        DoorLostFirst(&'static str),
        /// The same body WITHOUT the door's header, then an answer: a
        /// backend that merely says the words is not the door.
        DoorBodyOnlyFirst(&'static str),
        /// The door's mid-stream drop: a 200 head and two content frames,
        /// then the connection closes without the terminating chunk.
        DoorLostMidStream,
        /// A node agent restarting (node_restart): its 503 `node_restarting`
        /// with `Retry-After: 1` on the first request, then an answer.
        RestartsFirst(&'static str),
        /// The node agent's stop cutting a call after its head went out: the
        /// stream's `node_restarting` event with `retry_after: 1` on the
        /// first request, then an answer.
        CutInStreamFirst(&'static str),
        /// The tunnel door's pre-head loss on every request.
        DoorLostAlways,
        /// A node agent that predates that event: a `backend_error` event on
        /// the first request, the door's pre-head loss on the second, then an
        /// answer.
        CutThenDoorLost(&'static str),
        /// The same, but the door already knows the tunnel is gone on the
        /// second request: its `tunnel_unavailable`.
        CutThenNoTunnel(&'static str),
        /// That agent's `backend_error` event on every request.
        CutAlways,
        /// A plain JSON answer (no SSE: `n > 1`) cut part-way on the first
        /// request, then a whole one.
        JsonCutFirst,
    }

    /// The door's answer to a tunnel lost before the node's head, byte for
    /// byte as the gateway logged it live (ref-0fe0d2de82).
    const DOOR_LOST_BODY: &str =
        r#"{"detail":"tunnel_lost: the tunnel to node node_a dropped (the connection failed)","error":"tunnel_lost"}"#;

    struct FakeBackend {
        url: String,
        /// The request bodies it received.
        seen: Arc<Mutex<Vec<Value>>>,
        /// The request heads it received (lower-cased), one per request.
        heads: Arc<Mutex<Vec<String>>>,
    }

    impl FakeBackend {
        /// Did every request carry the busy-reject header?
        fn asked_to_reject(&self) -> Vec<bool> {
            self.heads.lock().unwrap().iter().map(|h| h.contains("x-noo-busy: reject")).collect()
        }
    }

    fn chunk(s: &str) -> Vec<u8> {
        format!("{:x}\r\n{s}\r\n", s.len()).into_bytes()
    }

    fn sse(v: Value) -> String {
        format!("data: {v}\n\n")
    }

    const SSE_HEAD: &str = "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n";

    /// The node agent's event for a call its stop cut (admission.go).
    const RESTARTING_EVENT: &str = r#"{"error":{"code":"node_restarting","message":"this node's agent is restarting; send the request again after Retry-After","retry_after":1,"status":503,"type":"node_agent_proxy_error"}}"#;
    /// What an agent that predates it sends for the same cut.
    const OLD_CUT_EVENT: &str = r#"{"error":{"code":"backend_error","message":"the caller went away while waiting for a slot on ollama","status":503,"type":"node_agent_proxy_error"}}"#;

    /// A queued call's reply, cut: the head, the queue comment, the event.
    fn cut_in_stream(event: &str) -> String {
        let mut out = String::from(SSE_HEAD);
        for part in [": queued ahead=0\n\n".to_string(), format!("data: {event}\n\n"), "data: [DONE]\n\n".to_string()] {
            out.push_str(&String::from_utf8(chunk(&part)).unwrap());
        }
        out + "0\r\n\r\n"
    }

    /// A complete streamed reply saying `text`.
    fn whole_answer(text: &str) -> String {
        let mut out = String::from(SSE_HEAD);
        for part in [
            sse(json!({"id":"c","model":"m","choices":[{"index":0,"delta":{"content":text},"finish_reason":"stop"}]})),
            "data: [DONE]\n\n".to_string(),
        ] {
            out.push_str(&String::from_utf8(chunk(&part)).unwrap());
        }
        out + "0\r\n\r\n"
    }

    // The node that stops listening and comes back on its port needs sockets
    // that share a bound port the way Linux allows (SO_REUSEADDR while none of
    // them listens): these helpers and their tests are Linux-only.

    /// Read one request whole; its lower-cased head.
    #[cfg(target_os = "linux")]
    async fn read_request(sock: &mut tokio::net::TcpStream) -> String {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        loop {
            let n = sock.read(&mut tmp).await.unwrap_or(0);
            buf.extend_from_slice(&tmp[..n]);
            let head_end = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4);
            let head = String::from_utf8_lossy(&buf[..head_end.unwrap_or(0)]).to_ascii_lowercase();
            let len: usize = head.lines().find_map(|l| l.strip_prefix("content-length:")).and_then(|v| v.trim().parse().ok()).unwrap_or(0);
            if n == 0 || head_end.is_some_and(|h| buf.len() >= h + len) {
                return head;
            }
        }
    }

    /// A socket bound to `addr` that shares the port with the others here.
    #[cfg(target_os = "linux")]
    fn bound(addr: std::net::SocketAddr) -> tokio::net::TcpSocket {
        let s = tokio::net::TcpSocket::new_v4().unwrap();
        s.set_reuseaddr(true).unwrap();
        s.bind(addr).unwrap();
        s
    }

    /// A node whose agent stops during its first call: it stops listening,
    /// sends `cut` and closes. After `back` (never, for `None`) it listens
    /// again and answers "back". One more socket keeps the port bound without
    /// listening, so a connect in between is refused and no other test can
    /// take the port. `heads` has the requests it received; a refused connect
    /// leaves none.
    #[cfg(target_os = "linux")]
    async fn stopping_node(cut: String, back: Option<Duration>) -> FakeBackend {
        let held = bound("127.0.0.1:0".parse().unwrap());
        let addr = held.local_addr().unwrap();
        let listener = bound(addr).listen(16).unwrap();
        let heads = Arc::new(Mutex::new(Vec::new()));
        let heads2 = heads.clone();
        tokio::spawn(async move {
            let _held = held;
            let (mut sock, _) = listener.accept().await.unwrap();
            let head = read_request(&mut sock).await;
            heads2.lock().unwrap().push(head);
            drop(listener);
            let _ = sock.write_all(cut.as_bytes()).await;
            drop(sock);
            let Some(back) = back else { return std::future::pending::<()>().await };
            tokio::time::sleep(back).await;
            let listener = bound(addr).listen(16).unwrap();
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { return };
                let head = read_request(&mut sock).await;
                heads2.lock().unwrap().push(head);
                let _ = sock.write_all(whole_answer("back").as_bytes()).await;
            }
        });
        FakeBackend { url: format!("http://{addr}"), seen: Arc::new(Mutex::new(Vec::new())), heads }
    }

    /// What an agent that predates the event sends for a cut call: queued
    /// (an event in the stream), admitted and silent (a 502), and mid-answer
    /// (the stream stops).
    #[cfg(target_os = "linux")]
    fn old_cuts() -> [String; 3] {
        let body = r#"{"error":{"code":"backend_unreachable","message":"context canceled","type":"node_agent_proxy_error"}}"#;
        let token = String::from_utf8(chunk(&sse(json!({"id":"c","choices":[{"index":0,"delta":{"content":"half "}}]})))).unwrap();
        [
            cut_in_stream(OLD_CUT_EVENT),
            format!("HTTP/1.1 502 Bad Gateway\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}", body.len()),
            format!("{SSE_HEAD}{token}"),
        ]
    }

    async fn fake_backend(mode: Fake) -> FakeBackend {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        let heads = Arc::new(Mutex::new(Vec::new()));
        let heads2 = heads.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { return };
                let seen = seen2.clone();
                let heads = heads2.clone();
                tokio::spawn(async move {
                    // Read the head, then the body by Content-Length.
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let head_end = loop {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break i + 4;
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..head_end]).to_ascii_lowercase();
                    heads.lock().unwrap().push(head.clone());
                    let len: usize = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse().ok())
                        .unwrap_or(0);
                    while buf.len() < head_end + len {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    if let Ok(v) = serde_json::from_slice::<Value>(&buf[head_end..head_end + len]) {
                        seen.lock().unwrap().push(v);
                    }
                    let head = "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n";
                    let delta = |t: &str| sse(json!({"id":"c","model":"m","choices":[{"index":0,"delta":{"content":t}}]}));
                    let fin = sse(json!({"id":"c","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}));
                    let usage = sse(json!({"id":"c","choices":[],"usage":{"prompt_tokens":4,"completion_tokens":2,"total_tokens":6}}));
                    let nth = seen.lock().unwrap().len();
                    let first_request = nth == 1;
                    let door_lost = format!(
                        "HTTP/1.1 502 Bad Gateway\r\ncontent-type: application/json\r\nx-noo-tunnel-error: tunnel_lost\r\ncontent-length: {}\r\n\r\n{DOOR_LOST_BODY}",
                        DOOR_LOST_BODY.len()
                    );
                    match mode {
                        Fake::CutInStreamFirst(_) if first_request => {
                            let _ = sock.write_all(cut_in_stream(RESTARTING_EVENT).as_bytes()).await;
                        }
                        Fake::CutAlways => {
                            let _ = sock.write_all(cut_in_stream(OLD_CUT_EVENT).as_bytes()).await;
                        }
                        Fake::CutThenNoTunnel(_) if nth == 2 => {
                            let body = r#"{"detail":"node node_a has no live tunnel","error":"tunnel_unavailable"}"#;
                            let reply = format!(
                                "HTTP/1.1 502 Bad Gateway\r\ncontent-type: application/json\r\nx-noo-tunnel-error: tunnel_unavailable\r\ncontent-length: {}\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = sock.write_all(reply.as_bytes()).await;
                        }
                        Fake::CutThenDoorLost(_) | Fake::CutThenNoTunnel(_) if first_request => {
                            let _ = sock.write_all(cut_in_stream(OLD_CUT_EVENT).as_bytes()).await;
                        }
                        Fake::CutThenDoorLost(_) if nth == 2 => {
                            let _ = sock.write_all(door_lost.as_bytes()).await;
                        }
                        Fake::DoorLostAlways => {
                            let _ = sock.write_all(door_lost.as_bytes()).await;
                        }
                        Fake::CutInStreamFirst(text) | Fake::CutThenDoorLost(text) | Fake::CutThenNoTunnel(text) => {
                            let _ = sock.write_all(whole_answer(text).as_bytes()).await;
                        }
                        Fake::FailsFirst(_) if first_request => {
                            let body = r#"{"error":{"code":"backend_unreachable","message":"read tcp 172.18.0.1:45704->172.18.0.2:8000: read: connection reset by peer","type":"node_agent_proxy_error"}}"#;
                            let reply = format!("HTTP/1.1 502 Bad Gateway\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}", body.len());
                            let _ = sock.write_all(reply.as_bytes()).await;
                        }
                        Fake::DoorLostFirst(_) | Fake::DoorBodyOnlyFirst(_) if first_request => {
                            let marker = if matches!(mode, Fake::DoorLostFirst(_)) { "x-noo-tunnel-error: tunnel_lost\r\n" } else { "" };
                            let reply = format!(
                                "HTTP/1.1 502 Bad Gateway\r\ncontent-type: application/json\r\n{marker}content-length: {}\r\n\r\n{DOOR_LOST_BODY}",
                                DOOR_LOST_BODY.len()
                            );
                            let _ = sock.write_all(reply.as_bytes()).await;
                        }
                        Fake::DoorLostFirst(text) | Fake::DoorBodyOnlyFirst(text) => {
                            let _ = sock.write_all(head.as_bytes()).await;
                            for f in [delta(text), fin, usage, "data: [DONE]\n\n".to_string()] {
                                let _ = sock.write_all(&chunk(&f)).await;
                            }
                            let _ = sock.write_all(b"0\r\n\r\n").await;
                        }
                        Fake::RestartsFirst(_) if first_request => {
                            let body = r#"{"error":{"code":"node_restarting","message":"the node agent is restarting"}}"#;
                            let reply = format!(
                                "HTTP/1.1 503 Service Unavailable\r\ncontent-type: application/json\r\nretry-after: 1\r\ncontent-length: {}\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = sock.write_all(reply.as_bytes()).await;
                        }
                        Fake::RestartsFirst(text) => {
                            let _ = sock.write_all(head.as_bytes()).await;
                            for f in [delta(text), fin, usage, "data: [DONE]\n\n".to_string()] {
                                let _ = sock.write_all(&chunk(&f)).await;
                            }
                            let _ = sock.write_all(b"0\r\n\r\n").await;
                        }
                        Fake::JsonCutFirst if first_request => {
                            // Promises 400 bytes, sends a few, closes.
                            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 400\r\n\r\n{\"id\":\"c\",").await;
                        }
                        Fake::JsonCutFirst => {
                            let body = r#"{"id":"c","choices":[{"index":0,"message":{"role":"assistant","content":"whole"}},{"index":1,"message":{"role":"assistant","content":"whole"}}]}"#;
                            let reply = format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}", body.len());
                            let _ = sock.write_all(reply.as_bytes()).await;
                        }
                        Fake::DoorLostMidStream => {
                            let _ = sock.write_all(head.as_bytes()).await;
                            for t in ["half ", "an answer "] {
                                let _ = sock.write_all(&chunk(&delta(t))).await;
                            }
                            // Closed here: no terminating chunk.
                        }
                        Fake::FailsFirst(text) => {
                            let _ = sock.write_all(head.as_bytes()).await;
                            for f in [delta(text), fin, usage, "data: [DONE]\n\n".to_string()] {
                                let _ = sock.write_all(&chunk(&f)).await;
                            }
                            let _ = sock.write_all(b"0\r\n\r\n").await;
                        }
                        Fake::Silent => {
                            tokio::time::sleep(Duration::from_secs(60)).await;
                        }
                        Fake::HeadersOnly => {
                            let _ = sock.write_all(head.as_bytes()).await;
                            tokio::time::sleep(Duration::from_secs(60)).await;
                        }
                        Fake::Answer(text) => {
                            let _ = sock.write_all(head.as_bytes()).await;
                            for f in [delta(text), fin, usage, "data: [DONE]\n\n".to_string()] {
                                let _ = sock.write_all(&chunk(&f)).await;
                            }
                            let _ = sock.write_all(b"0\r\n\r\n").await;
                        }
                        Fake::Steady { frames, gap } => {
                            let _ = sock.write_all(head.as_bytes()).await;
                            for i in 0..frames {
                                let _ = sock.write_all(&chunk(&delta(&format!("w{i} ")))).await;
                                tokio::time::sleep(gap).await;
                            }
                            for f in [fin, usage, "data: [DONE]\n\n".to_string()] {
                                let _ = sock.write_all(&chunk(&f)).await;
                            }
                            let _ = sock.write_all(b"0\r\n\r\n").await;
                        }
                        Fake::LateStart { wait, text } => {
                            tokio::time::sleep(wait).await;
                            let _ = sock.write_all(head.as_bytes()).await;
                            for f in [delta(text), fin, usage, "data: [DONE]\n\n".to_string()] {
                                let _ = sock.write_all(&chunk(&f)).await;
                            }
                            let _ = sock.write_all(b"0\r\n\r\n").await;
                        }
                        Fake::DiesMidAnswer => {
                            let _ = sock.write_all(head.as_bytes()).await;
                            let _ = sock.write_all(&chunk(&delta("one "))).await;
                            let _ = sock.write_all(&chunk(&delta("two "))).await;
                            tokio::time::sleep(Duration::from_secs(60)).await;
                        }
                        Fake::Busy => {
                            let body = r#"{"error":{"code":"backend_busy","message":"every slot on ollama is taken (2 in flight of 2, 0 queued); retry or try another node","type":"node_agent_proxy_error"}}"#;
                            let reply = format!(
                                "HTTP/1.1 503 Service Unavailable\r\ncontent-type: application/json\r\nretry-after: 5\r\nx-noo-queue: 0\r\ncontent-length: {}\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = sock.write_all(reply.as_bytes()).await;
                        }
                    }
                });
            }
        });
        FakeBackend { url, seen, heads }
    }

    fn cand(node: &str, backend: &str, model: &str, url: &str) -> Candidate {
        Candidate::synthetic(node.into(), backend.into(), model.into(), url.into())
    }

    /// Short windows so the tests run in a fraction of a second.
    /// Every stall counts, however short the window.
    const FAST: Timeouts = Timeouts {
        header: Duration::from_millis(250),
        first_token: Duration::from_millis(250),
        idle: Duration::from_millis(250),
        stall_counts_from: Duration::ZERO,
    };

    /// For a test that asserts something happens well BEFORE a window: long
    /// enough that "waited the window" and "a loaded box" cannot overlap.
    const BUSY_WINDOW: Timeouts = Timeouts {
        header: Duration::from_secs(5),
        first_token: Duration::from_secs(5),
        idle: Duration::from_secs(5),
        stall_counts_from: Duration::ZERO,
    };

    type Alerts = Arc<Mutex<Vec<(String, String)>>>;

    async fn run(cands: &[Candidate], stream: bool, t: Timeouts) -> (Result<CoreSuccess, RawChatError>, Alerts) {
        run_until(cands, stream, t, Duration::from_secs(20)).await
    }

    async fn run_until(cands: &[Candidate], stream: bool, t: Timeouts, within: Duration) -> (Result<CoreSuccess, RawChatError>, Alerts) {
        run_until_with_retry(cands, stream, t, within, None).await
    }

    async fn run_until_with_retry(
        cands: &[Candidate],
        stream: bool,
        t: Timeouts,
        within: Duration,
        retry_first: Option<Duration>,
    ) -> (Result<CoreSuccess, RawChatError>, Alerts) {
        let alerts: Alerts = Arc::new(Mutex::new(Vec::new()));
        let sink = alerts.clone();
        let client = reqwest::Client::new();
        let r = failover_core(
            &client,
            "chat-default",
            cands,
            stream,
            t,
            Instant::now() + within,
            retry_first,
            |c| (CHAT_PATH.to_string(), json!({"model": c.model, "messages": [{"role":"user","content":"hi"}]})),
            move |url, detail| {
                sink.lock().unwrap().push((url, detail));
                Box::pin(async {})
            },
            BackendText::Quote,
        )
        .await;
        (r, alerts)
    }

    fn json_of(r: Result<CoreSuccess, RawChatError>) -> (usize, Value) {
        let ok = r.unwrap_or_else(|e| panic!("expected an answer, got {} {}", e.status, e.detail));
        match ok.body {
            CoreBody::Json(v) => (ok.index, v),
            CoreBody::Stream(_) => panic!("a non-streaming call must come back as Json"),
        }
    }

    /// noomesh-internal i159: a full backend answers busy (the agent's
    /// admission) when asked to, and the loop moves on without a stall
    /// verdict, a restart hint or an alert.
    #[tokio::test]
    async fn a_busy_candidate_is_moved_on_from_without_an_alert() {
        for stream in [false, true] {
            let full = fake_backend(Fake::Busy).await;
            let spare = fake_backend(Fake::Answer("from the spare")).await;
            let cands = [cand("node-mac", "ollama", "m", &full.url), cand("ctrl", "ollama", "m", &spare.url)];
            let started = Instant::now();
            // Its own long window: a busy candidate that was waited out would
            // take all of it, so half of it separates "at once" from "at the
            // window" with seconds to spare. The old bound (200 ms under a
            // 250 ms window) failed under a loaded batch build, 2026-11-05.
            let (r, alerts) = run(&cands, stream, BUSY_WINDOW).await;
            let ok = r.unwrap_or_else(|e| panic!("stream={stream}: {} {}", e.status, e.detail));
            assert_eq!(ok.index, 1, "the spare answered");
            assert!(started.elapsed() < BUSY_WINDOW.header / 2, "busy is answered at once, not at the window");
            assert!(alerts.lock().unwrap().is_empty(), "busy is load, not an incident: {:?}", alerts.lock().unwrap());
            assert_eq!(full.asked_to_reject(), vec![true], "not the last candidate: asked to reject when full");
            assert_eq!(spare.asked_to_reject(), vec![false], "the last candidate is waited on, never asked to reject");
            assert!(!classes::recently_stalled(&full.url, "ollama"), "busy is not a stall");
        }
    }

    #[tokio::test]
    async fn a_lone_candidate_is_never_asked_to_reject() {
        let only = fake_backend(Fake::Answer("ok")).await;
        let (r, _) = run(&[cand("node-mac", "ollama", "m", &only.url)], false, FAST).await;
        assert_eq!(json_of(r).0, 0);
        assert_eq!(only.asked_to_reject(), vec![false]);
    }

    #[tokio::test]
    async fn every_candidate_busy_is_a_503_backend_busy_not_a_502() {
        let a = fake_backend(Fake::Busy).await;
        let b = fake_backend(Fake::Busy).await;
        let (r, alerts) = run(&[cand("a", "ollama", "m", &a.url), cand("b", "ollama", "m", &b.url)], false, FAST).await;
        let e = r.err().expect("no candidate answered");
        assert_eq!(e.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(e.kind, "backend_busy");
        assert_eq!(e.retry_after, Some(BUSY_RETRY_AFTER_SECS));
        assert!(e.detail.contains("is busy") && e.detail.contains("every slot taken"), "{}", e.detail);
        assert!(!e.detail.contains("wedged") && !e.detail.contains("restart-backends"), "no restart hint for load: {}", e.detail);
        assert!(alerts.lock().unwrap().is_empty());
        // A mixed run (one busy, one dead) is still the ordinary 502.
        let dead = "http://127.0.0.1:1";
        let (r, _) = run(&[cand("a", "ollama", "m", &a.url), cand("c", "ollama", "m", dead)], false, FAST).await;
        assert_eq!(r.err().unwrap().status, StatusCode::BAD_GATEWAY);
    }

    /// A decision call never quotes what a backend said; the callers that
    /// always did still do.
    #[test]
    fn only_a_decision_call_withholds_the_backends_text() {
        assert_eq!(BackendText::for_source(crate::routes::decisions::SOURCE).shown("words"), WITHHELD);
        for s in ["external", "v1", "api", "batch"] {
            assert_eq!(BackendText::for_source(s).shown("words"), "words", "{s}");
        }
    }

    #[test]
    fn a_busy_reply_is_a_503_that_names_backend_busy() {
        assert!(is_busy_reply(503, r#"{"error":{"code":"backend_busy","message":"m"}}"#));
        assert!(!is_busy_reply(502, r#"{"error":{"code":"backend_busy"}}"#));
        assert!(!is_busy_reply(503, r#"{"error":{"code":"backend_unreachable"}}"#));
        assert!(is_busy_reply(503, r#"{"error":{"code":"backend_draining","message":"ollama is draining for a GPU hold"}}"#), "draining is moved on from like busy");
        let c = cand("node-mac", "ollama", "m", "http://x");
        let t = busy_text(r#"{"error":{"code":"backend_busy","message":"every slot on ollama is taken (2 in flight of 2, 1 queued)"}}"#, &c);
        assert_eq!(t, "busy: node-mac/ollama has every slot taken (every slot on ollama is taken (2 in flight of 2, 1 queued))");
    }

    #[tokio::test]
    async fn an_engine_that_connects_and_never_sends_a_token_fails_over_and_the_alert_says_stalled() {
        for first in [Fake::HeadersOnly, Fake::Silent] {
            let wedged = fake_backend(first).await;
            let healthy = fake_backend(Fake::Answer("from the second")).await;
            let cands = [cand("node-a", "vllm", "m1", &wedged.url), cand("node-b", "ollama", "m2", &healthy.url)];
            let started = Instant::now();
            let (r, alerts) = run(&cands, false, FAST).await;
            let (index, data) = json_of(r);
            assert!(started.elapsed() < Duration::from_secs(5), "failover must happen at the window, not the deadline");
            assert_eq!(index, 1, "the second candidate answered");
            assert_eq!(data.pointer("/choices/0/message/content").and_then(Value::as_str), Some("from the second"));
            assert_eq!(crate::usage::usage_from_frame(&data), Some((4, 2)));
            let alerts = alerts.lock().unwrap();
            assert_eq!(alerts.len(), 1, "one failover, one alert");
            let (target, detail) = &alerts[0];
            assert_eq!(target, &wedged.url);
            assert!(detail.contains("stalled"), "{detail}");
            assert!(detail.contains("no token") || detail.contains("no response"), "{detail}");
            assert!(detail.contains("noo cluster restart-backends node-a noo-vllm"), "names the node and container: {detail}");
        }
    }

    /// Silence in a first-token window shorter than `stall_counts_from` moves
    /// this call on and nothing more: no demotion, no alert. A window of just
    /// that length counts, as does any other failure in a short one.
    #[tokio::test]
    async fn a_short_windows_silence_moves_only_this_call_on() {
        let short = Timeouts { stall_counts_from: FAST.first_token + Duration::from_millis(1), ..FAST };
        let enough = Timeouts { stall_counts_from: FAST.first_token, ..FAST };
        for (name, first, window, counts) in [
            ("silent, short", Fake::Silent, short, false),
            ("headers only, short", Fake::HeadersOnly, short, false),
            ("silent, long enough", Fake::Silent, enough, true),
            ("headers only, long enough", Fake::HeadersOnly, enough, true),
            ("stopped mid-answer, short", Fake::DiesMidAnswer, short, true),
        ] {
            let quiet = fake_backend(first).await;
            let healthy = fake_backend(Fake::Answer("from the second")).await;
            let cands = [cand("node-a", "vllm", "m1", &quiet.url), cand("node-b", "ollama", "m2", &healthy.url)];
            let (r, alerts) = run(&cands, false, window).await;
            assert_eq!(json_of(r).0, 1, "{name}: the second candidate answered");
            assert_eq!(quiet.seen.lock().unwrap().len(), 1, "{name}: asked once in this call");
            assert_eq!(classes::recently_stalled(&quiet.url, "vllm"), counts, "{name}: demoted");
            assert_eq!(alerts.lock().unwrap().len(), usize::from(counts), "{name}: alerts");
        }
        // A backend that failed outright is reported whatever the window.
        let down = fake_backend(Fake::FailsFirst("never")).await;
        let healthy = fake_backend(Fake::Answer("from the second")).await;
        let (r, alerts) = run(&[cand("node-a", "vllm", "m1", &down.url), cand("node-b", "ollama", "m2", &healthy.url)], false, short).await;
        assert_eq!(json_of(r).0, 1);
        assert_eq!(alerts.lock().unwrap().len(), 1);
        // The chat routes' own window is well past the limit.
        assert_eq!(Timeouts::PRODUCTION.stall_counts_from, Duration::from_secs(5));
        assert!(Timeouts::PRODUCTION.first_token >= Timeouts::PRODUCTION.stall_counts_from);
    }

    /// 2026-10-19: every external chat to node-mac (the only live chat-default
    /// candidate, a 12B on ollama) was cut at 30 s and answered 504, for
    /// hours, although the node answered when given time. With nothing left
    /// to fail over to, the window is the deadline.
    #[tokio::test]
    async fn the_last_candidate_is_given_the_deadline_not_the_stall_window() {
        let slow = fake_backend(Fake::LateStart { wait: Duration::from_millis(700), text: "late but whole" }).await;
        for stream in [false, true] {
            let (r, alerts) = run(&[cand("node-mac", "ollama", "gemma4:12b", &slow.url)], stream, FAST).await;
            let ok = r.unwrap_or_else(|e| panic!("stream={stream}: {}", e.detail));
            if !stream {
                let (_, data) = json_of(Ok(ok));
                assert_eq!(data.pointer("/choices/0/message/content").and_then(Value::as_str), Some("late but whole"));
            }
            assert!(alerts.lock().unwrap().is_empty());
        }
        // Not the last: the same slow start still fails over at the window.
        let spare = fake_backend(Fake::Answer("spare")).await;
        let started = Instant::now();
        let (r, _) = run(&[cand("a", "ollama", "m", &slow.url), cand("b", "ollama", "m", &spare.url)], false, FAST).await;
        assert_eq!(json_of(r).0, 1);
        assert!(started.elapsed() < Duration::from_millis(650), "moved on at the window");
    }

    #[tokio::test]
    async fn a_non_streaming_call_goes_to_the_backend_as_a_stream_with_usage() {
        let b = fake_backend(Fake::Answer("ok")).await;
        let (r, _) = run(&[cand("n", "vllm", "m", &b.url)], false, FAST).await;
        json_of(r);
        let seen = b.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0]["stream"], true, "{}", seen[0]);
        assert_eq!(seen[0]["stream_options"]["include_usage"], true);
    }

    #[tokio::test]
    async fn a_slow_but_steady_stream_longer_than_the_first_token_window_is_not_failed_over() {
        // 12 frames 60 ms apart = ~720 ms, nearly three times the 250 ms windows;
        // no gap comes close to a window.
        let slow = fake_backend(Fake::Steady { frames: 12, gap: Duration::from_millis(60) }).await;
        let spare = fake_backend(Fake::Answer("must not be used")).await;
        let cands = [cand("a", "vllm", "m", &slow.url), cand("b", "ollama", "m", &spare.url)];
        let started = Instant::now();
        let (r, alerts) = run(&cands, false, FAST).await;
        let (index, data) = json_of(r);
        assert!(started.elapsed() > FAST.first_token, "the test must outlast the window to mean anything");
        assert_eq!(index, 0, "a long answer that keeps producing tokens is never cut");
        assert!(alerts.lock().unwrap().is_empty());
        let text = data.pointer("/choices/0/message/content").and_then(Value::as_str).unwrap();
        assert!(text.starts_with("w0 w1 ") && text.ends_with("w11 "), "{text}");
        assert!(spare.seen.lock().unwrap().is_empty(), "the spare was never asked");
    }

    #[tokio::test]
    async fn an_engine_that_stops_mid_answer_is_a_stall_and_the_request_is_retried_whole() {
        let dies = fake_backend(Fake::DiesMidAnswer).await;
        let healthy = fake_backend(Fake::Answer("whole answer")).await;
        let cands = [cand("a", "vllm", "m", &dies.url), cand("b", "ollama", "m", &healthy.url)];
        let (r, alerts) = run(&cands, false, FAST).await;
        let (index, data) = json_of(r);
        assert_eq!(index, 1);
        assert_eq!(data.pointer("/choices/0/message/content").and_then(Value::as_str), Some("whole answer"), "no half answer is stitched in");
        let alerts = alerts.lock().unwrap();
        assert!(alerts[0].1.contains("stalled") && alerts[0].1.contains("the answer stopped"), "{}", alerts[0].1);
    }

    #[tokio::test]
    async fn every_candidate_stalling_answers_504_naming_the_stall_for_the_operator_only() {
        let a = fake_backend(Fake::HeadersOnly).await;
        let b = fake_backend(Fake::Silent).await;
        let cands = [cand("node-one", "vllm", "m", &a.url), cand("node-two", "ollama", "m", &b.url)];
        let started = Instant::now();
        let (r, alerts) = run_until(&cands, false, FAST, Duration::from_secs(1)).await;
        let e = match r {
            Err(e) => e,
            Ok(_) => panic!("both candidates are wedged"),
        };
        // The last candidate is waited on to the deadline, never past it.
        assert!(started.elapsed() >= Duration::from_millis(900), "the last candidate gets the rest of the deadline");
        assert!(started.elapsed() < Duration::from_secs(5), "must not hang past the deadline");
        assert_eq!(e.status, StatusCode::GATEWAY_TIMEOUT);
        assert_eq!(e.kind, "backend_timeout");
        assert!(e.detail.contains("stalled"), "{}", e.detail);
        assert!(e.detail.contains("restart-backends node-two noo-ollama"), "{}", e.detail);
        assert_eq!(alerts.lock().unwrap().len(), 1, "an alert for the first failover; none when nothing is left to try");
        // The consumer's body stays general: no node, address or URL.
        assert_clean(&e.body());
        assert!(!e.body().to_string().contains("stalled"));
    }

    #[tokio::test]
    async fn a_mix_of_a_stall_and_a_dead_port_is_a_502_not_a_504() {
        let wedged = fake_backend(Fake::HeadersOnly).await;
        // A port nothing listens on: bound for the whole test but never
        // listening, so a connect is refused and no other test can take it.
        // A listener dropped at once freed the port, and a parallel test's
        // fake backend could bind it and answer (batch 2026-11-05, "neither
        // candidate can answer").
        let held = tokio::net::TcpSocket::new_v4().unwrap();
        held.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let dead = format!("http://{}", held.local_addr().unwrap());
        let cands = [cand("a", "vllm", "m", &wedged.url), cand("b", "ollama", "m", &dead)];
        let (r, _) = run(&cands, false, FAST).await;
        let e = match r {
            Err(e) => e,
            Ok(_) => panic!("neither candidate can answer"),
        };
        assert_eq!(e.status, StatusCode::BAD_GATEWAY, "{}", e.detail);
    }

    /// The expected-wait rule's retry (speed review 2026-11-11): node-a's
    /// vLLM resetting the connection once is retried after the wait, and
    /// answers; the slow fallback behind it is never touched.
    #[tokio::test]
    async fn the_first_choice_failing_once_is_retried_after_the_wait_and_answers() {
        let node_a = fake_backend(Fake::FailsFirst("hi")).await;
        let node_mac = fake_backend(Fake::Answer("slow")).await;
        let wait = Duration::from_millis(300);
        let t0 = Instant::now();
        let (r, _) = run_until_with_retry(
            &[cand("node-a", "vllm", "m", &node_a.url), cand("node-mac", "ollama", "m", &node_mac.url)],
            false, FAST, Duration::from_secs(20), Some(wait),
        )
        .await;
        let (index, _) = json_of(r);
        assert_eq!(index, 0, "node-a answered the retry");
        assert!(t0.elapsed() >= wait, "the retry waited {:?}", t0.elapsed());
        assert_eq!(node_a.seen.lock().unwrap().len(), 2, "one retry, not more");
        assert!(node_mac.seen.lock().unwrap().is_empty(), "the fallback was never touched");
        assert_eq!(crate::coordinator::expected_wait::RETRY_FIRST_AFTER, Duration::from_secs(2));
    }

    /// The 0.6.26 roll's chat 502 (17:01:09Z): the class's ONLY candidate
    /// answered with the tunnel door's pre-head `tunnel_lost` while its node
    /// agent restarted. That is the backend being down for a moment, so the
    /// expected-wait rule retries it after the wait, and it answers.
    #[tokio::test]
    async fn the_doors_pre_head_loss_on_the_only_node_is_retried_after_the_wait() {
        let node_a = fake_backend(Fake::DoorLostFirst("hi")).await;
        let wait = Duration::from_millis(300);
        let t0 = Instant::now();
        let (r, alerts) = run_until_with_retry(&[cand("node-a", "vllm", "m", &node_a.url)], false, FAST, Duration::from_secs(20), Some(wait)).await;
        let (index, data) = json_of(r);
        assert_eq!(index, 0);
        assert_eq!(data.pointer("/choices/0/message/content").and_then(Value::as_str), Some("hi"));
        assert!(t0.elapsed() >= wait, "the retry waited {:?}", t0.elapsed());
        assert_eq!(node_a.seen.lock().unwrap().len(), 2, "sent once more, not more");
        drop(alerts);
    }

    /// A node agent restarting (node_restart), the class's ONLY candidate:
    /// an interactive call waits the node's Retry-After and is answered, not
    /// refused. The call was marked as re-sent whole (it is aggregated).
    #[tokio::test]
    async fn the_only_node_restarting_is_waited_out_and_answers() {
        let node_a = fake_backend(Fake::RestartsFirst("hi")).await;
        let t0 = Instant::now();
        let (r, _) = run_until_with_retry(&[cand("node-a", "vllm", "m", &node_a.url)], false, FAST, Duration::from_secs(20), Some(Duration::from_millis(300))).await;
        let (index, data) = json_of(r);
        assert_eq!(index, 0);
        assert_eq!(data.pointer("/choices/0/message/content").and_then(Value::as_str), Some("hi"));
        assert!(t0.elapsed() >= Duration::from_secs(1), "the node's Retry-After was waited, not the fixed 300 ms: {:?}", t0.elapsed());
        assert_eq!(node_a.seen.lock().unwrap().len(), 2);
        assert!(node_a.heads.lock().unwrap().iter().all(|h| h.contains("x-noo-resend: whole")), "an aggregated call says it is re-sent whole");
    }

    /// With another candidate the restart is a failure like any other: the
    /// call moves on at once, it does not wait.
    #[tokio::test]
    async fn a_restarting_node_with_another_candidate_fails_over_at_once() {
        let node_a = fake_backend(Fake::RestartsFirst("never")).await;
        let node_mac = fake_backend(Fake::Answer("other")).await;
        let t0 = Instant::now();
        let (r, _) = run_until_with_retry(
            &[cand("node-a", "vllm", "m", &node_a.url), cand("node-mac", "ollama", "m", &node_mac.url)],
            false, FAST, Duration::from_secs(20), Some(Duration::from_millis(300)),
        )
        .await;
        assert_eq!(json_of(r).0, 1);
        assert!(t0.elapsed() < Duration::from_secs(1), "no wait with somewhere else to go: {:?}", t0.elapsed());
    }

    /// The only node cuts the call after its head went out and says it is
    /// restarting: its `retry_after` is waited, not the retry rule's 100 ms,
    /// and the call is answered.
    #[tokio::test]
    async fn a_call_cut_in_its_stream_by_a_restart_is_waited_out_and_answers() {
        let node_a = fake_backend(Fake::CutInStreamFirst("hi")).await;
        let t0 = Instant::now();
        let (r, _) = run_until_with_retry(&[cand("node-a", "ollama", "m", &node_a.url)], false, BUSY_WINDOW, Duration::from_secs(20), Some(Duration::from_millis(100))).await;
        let (index, data) = json_of(r);
        assert_eq!(index, 0);
        assert_eq!(data.pointer("/choices/0/message/content").and_then(Value::as_str), Some("hi"));
        assert!(t0.elapsed() >= Duration::from_secs(1), "the event's retry_after was waited, not the rule's 100 ms: {:?}", t0.elapsed());
        assert_eq!(node_a.seen.lock().unwrap().len(), 2, "sent once more, not more");
    }

    #[tokio::test]
    async fn a_call_cut_in_its_stream_with_another_candidate_fails_over_at_once() {
        let node_a = fake_backend(Fake::CutInStreamFirst("never")).await;
        let node_b = fake_backend(Fake::Answer("other")).await;
        let t0 = Instant::now();
        let (r, _) = run_until_with_retry(
            &[cand("node-a", "ollama", "m", &node_a.url), cand("node-b", "ollama", "m", &node_b.url)],
            false, BUSY_WINDOW, Duration::from_secs(20), Some(Duration::from_millis(100)),
        )
        .await;
        assert_eq!(json_of(r).0, 1);
        assert!(t0.elapsed() < Duration::from_secs(1), "no wait with somewhere else to go: {:?}", t0.elapsed());
        assert_eq!(node_a.seen.lock().unwrap().len(), 1, "not sent to the restarting node again");
    }

    /// Not interactive: no wait, and the caller gets the 503 with the time
    /// the event gave, as for a refusal.
    #[tokio::test]
    async fn without_the_rule_a_call_cut_in_its_stream_is_a_503_naming_the_wait() {
        let node_a = fake_backend(Fake::CutInStreamFirst("never")).await;
        let (r, _) = run_until_with_retry(&[cand("node-a", "ollama", "m", &node_a.url)], false, BUSY_WINDOW, Duration::from_secs(20), None).await;
        let e = r.err().expect("no wait without the rule");
        assert_eq!((e.status, e.kind, e.retry_after), (StatusCode::SERVICE_UNAVAILABLE, crate::node_restart::CODE, Some(1)));
        assert_eq!(node_a.seen.lock().unwrap().len(), 1);
    }

    /// An agent that predates the event says nothing of a restart. The marked
    /// call it cut, and a connect refused right after, say it: one wait, and
    /// the call is answered.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_cut_call_whose_node_then_refuses_connects_is_waited_out_once() {
        let calls = old_cuts().map(|cut| async move {
            let node_a = stopping_node(cut.clone(), Some(Duration::from_secs(3))).await;
            let t0 = Instant::now();
            let (r, _) = run_until_with_retry(&[cand("node-a", "ollama", "m", &node_a.url)], false, BUSY_WINDOW, Duration::from_secs(25), Some(Duration::from_millis(100))).await;
            let took = t0.elapsed();
            let data = r.map(|ok| json_of(Ok(ok)).1).unwrap_or_else(|e| panic!("{cut}: {} {}", e.status, e.detail));
            assert_eq!(data.pointer("/choices/0/message/content").and_then(Value::as_str), Some("back"), "{cut}");
            assert!(took >= crate::node_restart::DEFAULT_WAIT && took < crate::node_restart::DEFAULT_WAIT * 2, "one wait: {took:?} for {cut}");
            let heads = node_a.heads.lock().unwrap();
            assert_eq!(heads.len(), 2, "the cut call and the answered one: {cut}");
            assert!(heads.iter().all(|h| h.contains("x-noo-resend: whole")), "{cut}");
        });
        futures::future::join_all(calls).await;
    }

    /// The same through the tunnel door: the attempt after the cut finds the
    /// tunnel lost before a head, or already gone.
    #[tokio::test]
    async fn a_cut_call_whose_tunnel_is_then_lost_is_waited_out_once() {
        let calls = [Fake::CutThenDoorLost("hi"), Fake::CutThenNoTunnel("hi")].map(|mode| async move {
            let node_a = fake_backend(mode).await;
            let t0 = Instant::now();
            let (r, _) = run_until_with_retry(&[cand("node-a", "ollama", "m", &node_a.url)], false, BUSY_WINDOW, Duration::from_secs(25), Some(Duration::from_millis(100))).await;
            let (_, data) = json_of(r);
            assert_eq!(data.pointer("/choices/0/message/content").and_then(Value::as_str), Some("hi"));
            assert!(t0.elapsed() >= crate::node_restart::DEFAULT_WAIT, "{:?}", t0.elapsed());
            assert_eq!(node_a.seen.lock().unwrap().len(), 3);
        });
        futures::future::join_all(calls).await;
    }

    /// The cut is remembered for the node that made it only: the next
    /// candidate refusing connects is a node that is down.
    #[tokio::test]
    async fn a_cut_by_one_node_says_nothing_of_another() {
        let node_a = fake_backend(Fake::CutAlways).await;
        // Bound, never listening: a connect is refused.
        let held = tokio::net::TcpSocket::new_v4().unwrap();
        held.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let down = format!("http://{}", held.local_addr().unwrap());
        let t0 = Instant::now();
        let (r, _) = run_until_with_retry(
            &[cand("node-a", "ollama", "m", &node_a.url), cand("node-b", "ollama", "m", &down)],
            false, BUSY_WINDOW, Duration::from_secs(20), Some(Duration::from_millis(100)),
        )
        .await;
        assert_eq!(r.err().expect("neither answers").status, StatusCode::BAD_GATEWAY);
        assert_eq!(node_a.seen.lock().unwrap().len(), 2, "cut on its last attempt, right before node-b's");
        assert!(t0.elapsed() < Duration::from_secs(3), "no wait: {:?}", t0.elapsed());
    }

    /// An answer that stopped with its connection open is a stall, not a cut:
    /// the refused connect after it is not read as a restart.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_stalled_answer_and_then_a_refused_connect_is_not_waited() {
        let held = bound("127.0.0.1:0".parse().unwrap());
        let addr = held.local_addr().unwrap();
        let listener = bound(addr).listen(16).unwrap();
        tokio::spawn(async move {
            let _held = held;
            let (mut sock, _) = listener.accept().await.unwrap();
            read_request(&mut sock).await;
            drop(listener);
            let token = chunk(&sse(json!({"id":"c","choices":[{"index":0,"delta":{"content":"half "}}]})));
            let _ = sock.write_all(SSE_HEAD.as_bytes()).await;
            let _ = sock.write_all(&token).await;
            std::future::pending::<()>().await;
        });
        let url = format!("http://{addr}");
        let t0 = Instant::now();
        let (r, _) = run_until_with_retry(&[cand("node-a", "ollama", "m", &url)], false, FAST, Duration::from_secs(20), Some(Duration::from_millis(100))).await;
        let e = r.err().expect("the node is gone");
        assert!(e.detail.contains("unreachable"), "the last attempt was the refused connect: {}", e.detail);
        assert!(t0.elapsed() < Duration::from_secs(3), "no wait: {:?}", t0.elapsed());
    }

    /// A node that said how long and is not back by then: its refused connect
    /// is still that restart, waited out once more.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_restart_longer_than_its_retry_after_is_waited_once_more() {
        let node_a = stopping_node(cut_in_stream(RESTARTING_EVENT), Some(Duration::from_secs(3))).await;
        let t0 = Instant::now();
        let (r, _) = run_until_with_retry(&[cand("node-a", "ollama", "m", &node_a.url)], false, BUSY_WINDOW, Duration::from_secs(25), Some(Duration::from_millis(100))).await;
        let (_, data) = json_of(r);
        assert_eq!(data.pointer("/choices/0/message/content").and_then(Value::as_str), Some("back"));
        assert!(t0.elapsed() >= Duration::from_secs(1) + crate::node_restart::DEFAULT_WAIT, "{:?}", t0.elapsed());
    }

    /// With somewhere else to go the refused connect fails over at once.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_cut_call_whose_node_then_refuses_connects_fails_over_at_once() {
        let [cut, ..] = old_cuts();
        let node_a = stopping_node(cut, None).await;
        let node_b = fake_backend(Fake::Answer("other")).await;
        let t0 = Instant::now();
        let (r, _) = run_until_with_retry(
            &[cand("node-a", "ollama", "m", &node_a.url), cand("node-b", "ollama", "m", &node_b.url)],
            false, BUSY_WINDOW, Duration::from_secs(20), Some(Duration::from_millis(100)),
        )
        .await;
        assert_eq!(json_of(r).0, 1);
        assert!(t0.elapsed() < Duration::from_secs(3), "no wait: {:?}", t0.elapsed());
    }

    /// The node never comes back: the call fails after the one wait, well
    /// inside the bound, and its place among the node's waiters is free.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_cut_call_whose_node_never_returns_fails_within_the_bound_and_frees_its_place() {
        let [cut, ..] = old_cuts();
        let node_a = stopping_node(cut, None).await;
        let t0 = Instant::now();
        let (r, _) = run_until_with_retry(&[cand("node-a", "ollama", "m", &node_a.url)], false, BUSY_WINDOW, Duration::from_secs(120), Some(Duration::from_millis(100))).await;
        let took = t0.elapsed();
        let e = r.err().expect("the node is gone");
        assert_eq!((e.status, e.kind), (StatusCode::BAD_GATEWAY, "backend_unavailable"), "{}", e.detail);
        assert!(took >= crate::node_restart::DEFAULT_WAIT && took < crate::node_restart::DEFAULT_WAIT * 2, "one wait, not more: {took:?}");
        let places: Vec<_> = (0..crate::node_restart::MAX_WAITERS_PER_NODE).filter_map(|_| crate::node_restart::try_wait(&node_a.url)).collect();
        assert_eq!(places.len(), crate::node_restart::MAX_WAITERS_PER_NODE, "every place is free again");
    }

    /// The bound on a node's waiters holds for this wait too: with no place
    /// left the call fails at once.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_cut_call_with_no_place_to_wait_fails_at_once() {
        let [cut, ..] = old_cuts();
        let node_a = stopping_node(cut, None).await;
        let _places: Vec<_> = (0..crate::node_restart::MAX_WAITERS_PER_NODE).filter_map(|_| crate::node_restart::try_wait(&node_a.url)).collect();
        let t0 = Instant::now();
        let (r, _) = run_until_with_retry(&[cand("node-a", "ollama", "m", &node_a.url)], false, BUSY_WINDOW, Duration::from_secs(20), Some(Duration::from_millis(100))).await;
        assert_eq!(r.err().expect("the node is gone").status, StatusCode::BAD_GATEWAY);
        assert!(t0.elapsed() < Duration::from_secs(3), "no wait: {:?}", t0.elapsed());
    }

    /// A node nothing was ever read from is down, not restarting: a refused
    /// connect and the door's pre-head loss get the rule's one retry only.
    #[tokio::test]
    async fn a_call_that_never_got_a_head_is_not_waited() {
        let held = tokio::net::TcpSocket::new_v4().unwrap();
        held.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let refused = format!("http://{}", held.local_addr().unwrap());
        let door = fake_backend(Fake::DoorLostAlways).await;
        for url in [&refused, &door.url] {
            let t0 = Instant::now();
            let (r, _) = run_until_with_retry(&[cand("node-a", "ollama", "m", url)], false, BUSY_WINDOW, Duration::from_secs(20), Some(Duration::from_millis(100))).await;
            assert_eq!(r.err().expect("the node is down").status, StatusCode::BAD_GATEWAY);
            assert!(t0.elapsed() < Duration::from_secs(3), "no wait for {url}: {:?}", t0.elapsed());
        }
        assert_eq!(door.seen.lock().unwrap().len(), 2, "the one retry, no more");
    }

    /// A call that is not marked (`n > 1`: a plain JSON answer) is not one an
    /// agent's stop cuts at once: its short body and a refused connect are not
    /// read as a restart.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn an_unmarked_call_cut_part_way_is_not_waited() {
        let node_a = stopping_node("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 400\r\n\r\n{\"id\":".into(), None).await;
        let client = reqwest::Client::new();
        let t0 = Instant::now();
        let r = failover_core(
            &client, "chat-default", &[cand("node-a", "vllm", "m", &node_a.url)], false, BUSY_WINDOW,
            Instant::now() + Duration::from_secs(20), Some(Duration::from_millis(100)),
            |c| (CHAT_PATH.to_string(), json!({"model": c.model, "n": 2, "messages": [{"role":"user","content":"hi"}]})),
            |_, _| Box::pin(async {}),
            BackendText::Quote,
        )
        .await;
        assert_eq!(r.err().expect("the node is gone").status, StatusCode::BAD_GATEWAY);
        assert!(t0.elapsed() < Duration::from_secs(3), "no wait: {:?}", t0.elapsed());
        assert!(node_a.heads.lock().unwrap().iter().all(|h| !h.contains("x-noo-resend")));
    }

    /// Not interactive (no retry rule: a batch source, a strict pin): no
    /// wait. The caller gets the node's 503 with the Retry-After it gave.
    #[tokio::test]
    async fn without_the_rule_a_restart_is_a_503_naming_the_wait() {
        let node_a = fake_backend(Fake::RestartsFirst("never")).await;
        let (r, _) = run_until_with_retry(&[cand("node-a", "vllm", "m", &node_a.url)], false, FAST, Duration::from_secs(20), None).await;
        let e = match r {
            Err(e) => e,
            Ok(_) => panic!("no wait without the rule"),
        };
        assert_eq!(e.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(e.kind, crate::node_restart::CODE);
        assert_eq!(e.retry_after, Some(1));
        assert_eq!(node_a.seen.lock().unwrap().len(), 1);
    }

    /// A streaming caller's call is never marked: its bytes reach the
    /// caller as they come, so a restarting node must let it finish.
    #[tokio::test]
    async fn a_streamed_call_is_never_marked_resend_whole() {
        let b = fake_backend(Fake::Answer("hi")).await;
        let (r, _) = run(&[cand("n", "vllm", "m", &b.url)], true, FAST).await;
        assert!(r.is_ok());
        assert!(b.heads.lock().unwrap().iter().all(|h| !h.contains("x-noo-resend")), "{:?}", b.heads.lock().unwrap());
    }

    /// A plain JSON answer (no SSE: `n > 1`) cut part-way reached nobody: it
    /// is sent again and the whole one answers. A whole body that does not
    /// parse stays final.
    #[tokio::test]
    async fn a_plain_json_answer_cut_part_way_is_sent_again() {
        let b = fake_backend(Fake::JsonCutFirst).await;
        let client = reqwest::Client::new();
        let r = failover_core(
            &client, "chat-default", &[cand("node-a", "vllm", "m", &b.url)], false, FAST,
            Instant::now() + Duration::from_secs(20), Some(Duration::from_millis(100)),
            |c| (CHAT_PATH.to_string(), json!({"model": c.model, "n": 2, "messages": [{"role":"user","content":"hi"}]})),
            |_, _| Box::pin(async {}),
            BackendText::Quote,
        )
        .await;
        let (_, data) = json_of(r);
        assert_eq!(data.pointer("/choices/1/message/content").and_then(Value::as_str), Some("whole"));
        assert_eq!(b.seen.lock().unwrap().len(), 2, "sent once more");
    }

    /// The rule is the door's header, not the words: the same body from a
    /// backend without the header stays the final 502 it was.
    #[tokio::test]
    async fn the_doors_words_without_its_header_are_not_retried() {
        let b = fake_backend(Fake::DoorBodyOnlyFirst("hi")).await;
        let (r, _) = run_until_with_retry(&[cand("node-a", "vllm", "m", &b.url)], false, FAST, Duration::from_secs(20), Some(Duration::from_millis(300))).await;
        let e = match r {
            Err(e) => e,
            Ok(_) => panic!("a 502 without the door's header must stay final"),
        };
        assert_eq!(e.status, StatusCode::BAD_GATEWAY);
        assert_eq!(b.seen.lock().unwrap().len(), 1, "never sent again");
    }

    /// A tunnel that drops MID-stream is never re-sent to a streaming caller:
    /// its 200 head and the first bytes went out, and the body ends short.
    #[tokio::test]
    async fn a_door_drop_mid_stream_reaches_a_streaming_caller_and_is_never_resent() {
        let b = fake_backend(Fake::DoorLostMidStream).await;
        let (r, _) = run_until_with_retry(&[cand("node-a", "vllm", "m", &b.url)], true, FAST, Duration::from_secs(20), Some(Duration::from_millis(300))).await;
        let ok = r.unwrap_or_else(|e| panic!("the stream is the caller's: {}", e.detail));
        assert!(matches!(ok.body, CoreBody::Stream(_)));
        assert_eq!(ok.index, 0);
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(b.seen.lock().unwrap().len(), 1, "never sent again");
    }

    /// Without the rule (a strict pin, a batch source), failover is as it was.
    #[tokio::test]
    async fn without_the_rule_a_failure_moves_on_with_no_retry() {
        let node_a = fake_backend(Fake::FailsFirst("hi")).await;
        let node_mac = fake_backend(Fake::Answer("ok")).await;
        let (r, _) = run(&[cand("node-a", "vllm", "m", &node_a.url), cand("node-mac", "ollama", "m", &node_mac.url)], false, FAST).await;
        assert_eq!(json_of(r).0, 1);
        assert_eq!(node_a.seen.lock().unwrap().len(), 1);
    }

    /// A busy answer is load, not a transient failure: never retried.
    #[tokio::test]
    async fn a_busy_first_choice_is_not_retried() {
        let busy = fake_backend(Fake::Busy).await;
        let free = fake_backend(Fake::Answer("ok")).await;
        let (r, _) = run_until_with_retry(
            &[cand("a", "ollama", "m", &busy.url), cand("b", "vllm", "m", &free.url)],
            false, FAST, Duration::from_secs(20), Some(Duration::from_millis(300)),
        )
        .await;
        assert_eq!(json_of(r).0, 1);
        assert_eq!(busy.seen.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_streaming_caller_still_gets_the_live_stream_and_its_header_timeout() {
        let b = fake_backend(Fake::Answer("hi")).await;
        let (r, _) = run(&[cand("n", "vllm", "m", &b.url)], true, FAST).await;
        let ok = r.unwrap_or_else(|e| panic!("{}", e.detail));
        assert!(matches!(ok.body, CoreBody::Stream(_)));
        assert_eq!(b.seen.lock().unwrap()[0].get("stream"), None, "the caller's body is passed through untouched");
        // A wedged engine that never sends headers still fails over a stream.
        let wedged = fake_backend(Fake::Silent).await;
        let healthy = fake_backend(Fake::Answer("hi")).await;
        let (r, alerts) = run(&[cand("a", "vllm", "m", &wedged.url), cand("b", "ollama", "m", &healthy.url)], true, FAST).await;
        assert_eq!(r.unwrap_or_else(|e| panic!("{}", e.detail)).index, 1);
        assert!(alerts.lock().unwrap()[0].1.contains("stalled"));
    }

    #[test]
    fn only_a_single_choice_chat_request_is_sent_as_a_stream() {
        assert!(can_aggregate(CHAT_PATH, &json!({"messages": []})));
        assert!(can_aggregate(CHAT_PATH, &json!({"n": 1})));
        assert!(!can_aggregate(CHAT_PATH, &json!({"n": 2})), "the aggregator folds one choice");
        assert!(!can_aggregate("/v1/responses", &json!({})), "the native Responses stream has its own frames");
    }
}

#[cfg(test)]
mod served_trace_tests {
    /// The candidate that answers is noted on the request's trace at commit,
    /// right where `raw_chat_served` is logged, for streams and bodies alike.
    #[test]
    fn the_served_candidate_is_noted_on_the_trace_at_commit() {
        let code = crate::test_src::own_code(include_str!("raw_chat.rs"));
        let at_log = code.find("\"raw_chat_served\"").expect("the served log line");
        let note = code.find("crate::request_trace::note_served(Some(&cand.node_id), &cand.backend, &cand.model)").expect("note_served at commit");
        let branch = code.find("CoreBody::Stream(resp) => Ok(Outcome::Stream").expect("the stream arm");
        assert!(at_log < note && note < branch, "noted after the candidate is chosen and before the stream/body split");
    }
}

#[cfg(test)]
mod expected_wait_wiring_tests {
    /// The rule runs only for an interactive source that is not strictly
    /// pinned, and only on the candidates resolved for the caller (class,
    /// audience and pin were judged before it). A strict pin is passed
    /// through from the request; the route, never a header, says interactive.
    #[test]
    fn the_rule_is_applied_where_and_only_where_it_should_be() {
        let code = crate::test_src::own_code(include_str!("raw_chat.rs"));
        let pinned = crate::test_src::fn_body(&code, "pub async fn send_with_failover_pinned");
        assert!(pinned.contains("if !strict && expected_wait::interactive(source)"), "{pinned}");
        assert!(pinned.contains("expected_wait::plan(candidates,"), "planned over the resolved candidates only");
        assert!(pinned.contains("e.retry_after = Some(retry_after_secs)") && pinned.contains("e.public = Some(reason)"));
        let with = crate::test_src::fn_body(&code, "pub async fn chat_completions_with");
        assert!(with.contains("send_with_failover_pinned(state, &class, &cands, stream, source, actor, pin.strict,"), "{with}");
        assert!(!pinned.contains("headers"), "no caller header decides it");
        // The served `fallback` flag (traces, the answer's `noo` envelope,
        // the failover alert) is judged against the class's OWN order: the
        // planned order puts a demoted first choice later, and judging by
        // the planned index would call the class's first choice a fallback
        // or a fallback the first choice.
        assert!(pinned.contains("fallback: is_fallback(original[ok.index], cand)"), "the fallback flag must use the original index");
        assert!(pinned.contains("original = order.iter().map(|&i| base[i]).collect();"), "the original index follows the plan, through the refuse filter");
        // The first choice's one retry after the wait is the rule's (point
        // 2): an interactive plan must hand failover_core the retry.
        assert!(pinned.contains("(&planned[..], Some(expected_wait::RETRY_FIRST_AFTER))"), "the interactive plan must carry the first-choice retry");
        assert!(pinned.contains("(candidates, None)"), "no retry without the rule");
    }
}

#[cfg(test)]
mod num_ctx_tests {
    use super::with_num_ctx;
    use serde_json::json;

    /// i802: an Ollama candidate's chat body gets the decided context; a
    /// caller's own `options.num_ctx` stands; the Responses passthrough is
    /// never touched; `None` (every other engine) adds nothing.
    #[test]
    fn a_candidate_body_is_stamped_only_where_it_should_be() {
        let mut b = json!({"model": "gemma4:e2b", "messages": []});
        with_num_ctx("/v1/chat/completions", &mut b, Some(16384));
        assert_eq!(b["options"]["num_ctx"], json!(16384));
        let mut caller = json!({"model": "m", "options": {"num_ctx": 2048}});
        with_num_ctx("/v1/chat/completions", &mut caller, Some(16384));
        assert_eq!(caller["options"]["num_ctx"], json!(2048), "the caller's own value stands");
        let mut vllm = json!({"model": "m"});
        with_num_ctx("/v1/chat/completions", &mut vllm, None);
        assert!(vllm.get("options").is_none());
        let mut responses = json!({"model": "m"});
        with_num_ctx("/v1/responses", &mut responses, Some(16384));
        assert!(responses.get("options").is_none());
    }

    /// Every surface (`/v1/chat/completions`, `/api/external/chat/completions`,
    /// `/v1/responses`, `/api/inference` raw) funnels here: each candidate's
    /// context is resolved before the loop and stamped on the body built for
    /// it, inside the builder handed to the failover loop.
    /// i802 (A): with no class table, the one candidate is the legacy
    /// resolver's static door. On a one-box that is the controller's own
    /// embed Ollama: it is named as the controller's own node, so its
    /// decided context is stamped, not the container's name (no record).
    #[test]
    fn the_static_candidate_names_the_controllers_own_node() {
        let own = crate::test_src::own_code(include_str!("raw_chat.rs"));
        let f = crate::test_src::fn_body(&own, "async fn resolve_affine(");
        let mapped = f.find("crate::chat_context::own_node_id_for_url(&backend.url)").expect("the door is mapped first");
        let named = f.find(".or_else(|| coordinator::node_from_backend_url(&backend.url))").expect("then the host it names");
        assert!(mapped < named, "{f}");
    }

    #[test]
    fn the_failover_path_resolves_per_candidate_and_stamps_inside_the_builder() {
        let code = crate::test_src::own_code(include_str!("raw_chat.rs"));
        let f = crate::test_src::fn_body(&code, "pub async fn send_with_failover_pinned");
        let ask = f.find("crate::chat_context::num_ctx_for_node(state, &c.node_id, &c.backend, &c.model).await").expect("resolves per candidate");
        let stamp = f.find("with_num_ctx(&path, &mut body, n);").expect("stamps the built body");
        let core = f.find("failover_core(&client, class, candidates, stream, timeouts, deadline, retry_first, build,").expect("hands the wrapped builder over");
        assert!(ask < stamp && stamp < core, "{f}");
    }
}

#[cfg(test)]
mod lane_preference_tests {
    use super::*;

    fn cand(node: &str, backend: &str, rank: &str) -> Candidate {
        let mut c = Candidate::synthetic(node.into(), backend.into(), "m".into(), format!("https://{node}.example"));
        c.rank = rank.into();
        c
    }

    fn order(c: &[Candidate]) -> Vec<String> {
        c.iter().map(|c| format!("{}/{}", c.node_id, c.backend)).collect()
    }

    #[test]
    fn the_preferred_lane_goes_first_and_the_rest_keep_their_order() {
        let mut c = vec![cand("a", "vllm", "rank=vllm"), cand("a", "vllm:b", "rank=vllm"), cand("b", "vllm", "rank=vllm")];
        prefer_lane(&mut c, "a", "vllm:b");
        assert_eq!(order(&c), ["a/vllm:b", "a/vllm", "b/vllm"]);
        prefer_lane(&mut c, "a", "vllm:b");
        assert_eq!(order(&c), ["a/vllm:b", "a/vllm", "b/vllm"], "already first: unchanged");
        prefer_lane(&mut c, "b", "vllm");
        assert_eq!(order(&c), ["b/vllm", "a/vllm:b", "a/vllm"]);
    }

    #[test]
    fn a_lane_that_is_absent_or_in_the_fallback_tier_changes_nothing() {
        let mut c = vec![cand("a", "vllm", "rank=vllm"), cand("a", "vllm:b", "fallback,rank=vllm")];
        prefer_lane(&mut c, "a", "vllm:b");
        prefer_lane(&mut c, "a", "vllm:c");
        prefer_lane(&mut c, "z", "vllm");
        assert_eq!(order(&c), ["a/vllm", "a/vllm:b"]);
    }

    fn live(stalled: &'static [&'static str]) -> impl Fn(&Candidate) -> Standing {
        move |c: &Candidate| standing(c, 0, stalled.contains(&c.backend.as_str()))
    }

    #[test]
    fn a_stalled_lane_is_never_lifted_above_a_lane_that_is_not() {
        let mut c = vec![cand("a", "vllm", "rank=vllm"), cand("a", "vllm:b", "rank=vllm")];
        prefer_lane_by(&mut c, "a", "vllm:b", &live(&["vllm:b"]));
        assert_eq!(order(&c), ["a/vllm", "a/vllm:b"], "stalled preferred lane stays behind its healthy sibling");
        // Two stalled lanes are equals: the preferred one goes first of them.
        let mut c = vec![cand("a", "vllm", "rank=vllm"), cand("a", "vllm:b", "rank=vllm")];
        prefer_lane_by(&mut c, "a", "vllm:b", &live(&["vllm", "vllm:b"]));
        assert_eq!(order(&c), ["a/vllm:b", "a/vllm"]);
        // A stalled lane ahead of a healthy preferred one is passed: the healthy lane stands better.
        let mut c = vec![cand("a", "vllm", "rank=vllm"), cand("a", "vllm:b", "rank=vllm")];
        prefer_lane_by(&mut c, "a", "vllm:b", &live(&["vllm"]));
        assert_eq!(order(&c), ["a/vllm:b", "a/vllm"]);
    }

    #[test]
    fn a_full_unhealthy_or_degraded_lane_keeps_its_place_behind_a_better_one() {
        let slots = |total, in_flight| Some(classes::Slots { in_flight, total, queued: 0 });
        let mut full = cand("a", "vllm:b", "rank=vllm");
        full.slots = slots(2, 2);
        let mut c = vec![cand("a", "vllm", "rank=vllm"), full];
        prefer_lane_by(&mut c, "a", "vllm:b", &live(&[]));
        assert_eq!(order(&c), ["a/vllm", "a/vllm:b"], "full");
        let mut sick = cand("a", "vllm:b", "rank=vllm");
        sick.healthy = false;
        let mut c = vec![cand("a", "vllm", "rank=vllm"), sick];
        prefer_lane_by(&mut c, "a", "vllm:b", &live(&[]));
        assert_eq!(order(&c), ["a/vllm", "a/vllm:b"], "unhealthy");
        let mut slow = cand("a", "vllm:b", "rank=vllm");
        slow.degraded = true;
        let mut c = vec![cand("a", "vllm", "rank=vllm"), slow];
        prefer_lane_by(&mut c, "a", "vllm:b", &live(&[]));
        assert_eq!(order(&c), ["a/vllm", "a/vllm:b"], "degraded");
        // It does pass a candidate that stands worse than it.
        let mut worse = cand("a", "vllm", "rank=vllm");
        worse.slots = slots(2, 2);
        let mut c = vec![worse, cand("a", "vllm:b", "rank=vllm")];
        prefer_lane_by(&mut c, "a", "vllm:b", &live(&[]));
        assert_eq!(order(&c), ["a/vllm:b", "a/vllm"]);
    }

    /// The preference is a parameter of the in-process call: the pin readers
    /// take a node and strictness from the body and headers, and no field
    /// or header names a backend.
    #[test]
    fn no_request_field_or_header_names_a_lane() {
        let code = crate::test_src::own_code(include_str!("raw_chat.rs"));
        let pin = crate::test_src::fn_body(&code, "pub fn node_pin(");
        assert!(!pin.contains("backend") && !pin.contains("lane"), "{pin}");
        let headers = crate::test_src::fn_body(&code, "pub fn pin_headers(");
        assert!(!headers.contains("backend") && !headers.contains("lane"), "{headers}");
        let with = crate::test_src::fn_body(&code, "pub async fn chat_completions_with(");
        assert!(with.contains("prefer_lane(&mut cands, node, backend)"));
    }
}

#[cfg(test)]
mod affinity_tests {
    use super::*;
    use crate::chat_affinity::Outcome;

    fn cand(node: &str, backend: &str, position: usize) -> Candidate {
        let mut c = Candidate::synthetic(node.into(), backend.into(), "m".into(), format!("https://{node}.example"));
        c.rank = "rank=vllm".into();
        c.position = position;
        c
    }

    fn names(c: &[Candidate]) -> Vec<String> {
        c.iter().map(|c| format!("{}/{}", c.node_id, c.backend)).collect()
    }

    fn at(node: &str, backend: &str) -> Option<(String, String)> {
        Some((format!("https://{node}.example"), backend.to_string()))
    }

    /// In-flight by `node/backend` name; absent is 0.
    fn load(map: &'static [(&'static str, usize)]) -> impl Fn(&Candidate) -> usize {
        move |c: &Candidate| map.iter().find(|(n, _)| *n == format!("{}/{}", c.node_id, c.backend)).map_or(0, |(_, v)| *v)
    }

    fn calm(c: &Candidate) -> Standing {
        standing(c, 0, false)
    }

    fn run(c: &mut [Candidate], remembered: Option<&(String, String)>, pool: bool, pinned: bool, slack: usize, busy: &dyn Fn(&Candidate) -> usize) -> Outcome {
        affine_outcome(c, remembered, pool, pinned, slack, &calm, busy)
    }

    #[test]
    fn nothing_remembered_leaves_every_class_shape_exactly_as_ranked() {
        use crate::coordinator::classes::{ordered_by, Class};
        let busy = |c: &Candidate| usize::from(c.node_id == "a");
        let mk = |pool: bool, cands: Vec<Candidate>| Class { name: "k".into(), declared: true, candidates: cands, pool, dynamic: false };
        let shapes = [
            mk(true, vec![cand("a", "vllm", 0), cand("b", "vllm", 1), cand("c", "vllm", 2)]),
            mk(false, vec![cand("a", "vllm", 0), cand("b", "vllm", 1)]),
            mk(false, vec![cand("a", "vllm", 0), cand("a", "vllm:b", 0), cand("b", "vllm", 1)]),
        ];
        for class in &shapes {
            let ranked: Vec<Candidate> = ordered_by(class, &[], &busy).into_iter().cloned().collect();
            let mut after = ranked.clone();
            assert_eq!(affine_outcome(&mut after, None, class.pool, false, 1, &calm, &busy), Outcome::None);
            assert_eq!(after, ranked, "pool={}", class.pool);
            // A remembered engine that is not a candidate changes nothing either.
            assert_eq!(affine_outcome(&mut after, at("z", "vllm").as_ref(), class.pool, false, 1, &calm, &busy), Outcome::None);
            assert_eq!(after, ranked);
        }
    }

    #[test]
    fn the_remembered_engine_is_a_hit_when_first_and_moved_to_the_front_within_the_slack() {
        let mk = || vec![cand("a", "vllm", 0), cand("b", "vllm", 1), cand("c", "vllm", 2)];
        let mut c = mk();
        assert_eq!(run(&mut c, at("a", "vllm").as_ref(), true, false, 1, &load(&[])), Outcome::Hit);
        assert_eq!(names(&c), ["a/vllm", "b/vllm", "c/vllm"]);
        let mut c = mk();
        let busy = load(&[("c/vllm", 1)]);
        assert_eq!(run(&mut c, at("c", "vllm").as_ref(), true, false, 1, &busy), Outcome::Moved, "one more than the first is within the slack");
        assert_eq!(names(&c), ["c/vllm", "a/vllm", "b/vllm"], "the rest keep their order: failover is unchanged");
    }

    #[test]
    fn not_moved_beyond_the_slack_and_the_slack_is_the_configured_one() {
        let busy = load(&[("c/vllm", 2), ("a/vllm", 0)]);
        let mut c = vec![cand("a", "vllm", 0), cand("c", "vllm", 1)];
        assert_eq!(run(&mut c, at("c", "vllm").as_ref(), true, false, 1, &busy), Outcome::SkippedLoad);
        assert_eq!(names(&c), ["a/vllm", "c/vllm"]);
        assert_eq!(run(&mut c, at("c", "vllm").as_ref(), true, false, 2, &busy), Outcome::Moved, "slack 2 admits it");
        let mut c = vec![cand("a", "vllm", 0), cand("c", "vllm", 1)];
        let busy = load(&[("c/vllm", 1)]);
        assert_eq!(run(&mut c, at("c", "vllm").as_ref(), true, false, 0, &busy), Outcome::SkippedLoad, "slack 0 moves only to an equally loaded engine");
        assert_eq!(names(&c), ["a/vllm", "c/vllm"]);
    }

    #[test]
    fn an_engine_that_stands_worse_or_is_a_stand_in_is_never_lifted() {
        let slots = |total, in_flight| Some(classes::Slots { in_flight, total, queued: 0 });
        let keep = |mut mine: Candidate, tweak: &dyn Fn(&mut Candidate)| {
            tweak(&mut mine);
            let mut c = vec![cand("a", "vllm", 0), mine];
            let out = run(&mut c, at("b", "vllm").as_ref(), true, false, 8, &load(&[]));
            assert_eq!(names(&c), ["a/vllm", "b/vllm"]);
            out
        };
        assert_eq!(keep(cand("b", "vllm", 1), &|c| c.degraded = true), Outcome::SkippedStanding, "degraded");
        assert_eq!(keep(cand("b", "vllm", 1), &|c| c.healthy = false), Outcome::SkippedStanding, "unhealthy");
        assert_eq!(keep(cand("b", "vllm", 1), &|c| c.slots = slots(2, 2)), Outcome::SkippedStanding, "reported full");
        assert_eq!(keep(cand("b", "vllm", 1), &|c| c.rank = "fallback,rank=vllm".into()), Outcome::SkippedStanding, "fallback tier");
        // Stalled and held: the standing is the live one, supplied.
        let mut c = vec![cand("a", "vllm", 0), cand("b", "vllm", 1)];
        let stalled = |c: &Candidate| standing(c, 0, c.node_id == "b");
        assert_eq!(affine_outcome(&mut c, at("b", "vllm").as_ref(), true, false, 8, &stalled, &load(&[])), Outcome::SkippedStanding, "stalled");
        let held = |c: &Candidate| {
            let (d, h, av, _, g) = standing(c, 0, false);
            (d, h, av, u8::from(c.node_id == "b"), g)
        };
        assert_eq!(affine_outcome(&mut c, at("b", "vllm").as_ref(), true, false, 8, &held, &load(&[])), Outcome::SkippedStanding, "held / not serving");
        assert_eq!(names(&c), ["a/vllm", "b/vllm"]);
        // An engine that stands better than the first is moved (the first was
        // ranked ahead on load, not standing).
        let mut c = vec![cand("a", "vllm", 0), cand("b", "vllm", 1)];
        let a_stalled = |c: &Candidate| standing(c, 0, c.node_id == "a");
        assert_eq!(affine_outcome(&mut c, at("b", "vllm").as_ref(), true, false, 1, &a_stalled, &load(&[])), Outcome::Moved);
    }

    #[test]
    fn a_declared_order_of_different_candidates_is_never_overridden() {
        // Non-pool: other node, or another position of the same node.
        let mut c = vec![cand("a", "vllm", 0), cand("b", "vllm", 1)];
        assert_eq!(run(&mut c, at("b", "vllm").as_ref(), false, false, 8, &load(&[])), Outcome::SkippedStanding);
        assert_eq!(names(&c), ["a/vllm", "b/vllm"]);
        let mut c = vec![cand("a", "vllm", 0), cand("a", "ollama", 1)];
        assert_eq!(run(&mut c, at("a", "ollama").as_ref(), false, false, 8, &load(&[])), Outcome::SkippedStanding);
        assert_eq!(names(&c), ["a/vllm", "a/ollama"]);
        // Lanes of one declared candidate share its position: honoured.
        let mut c = vec![cand("a", "vllm", 0), cand("a", "vllm:b", 0), cand("b", "vllm", 1)];
        assert_eq!(run(&mut c, at("a", "vllm:b").as_ref(), false, false, 1, &load(&[("a/vllm", 1)])), Outcome::Moved);
        assert_eq!(names(&c), ["a/vllm:b", "a/vllm", "b/vllm"]);
        // The same lanes in a pool.
        let mut c = vec![cand("a", "vllm", 0), cand("a", "vllm:b", 1)];
        assert_eq!(run(&mut c, at("a", "vllm:b").as_ref(), true, false, 1, &load(&[])), Outcome::Moved);
    }

    #[test]
    fn a_node_pin_keeps_the_move_on_the_pinned_node() {
        let mut c = vec![cand("a", "vllm", 0), cand("b", "vllm", 1), cand("a", "vllm:b", 2)];
        assert_eq!(run(&mut c, at("b", "vllm").as_ref(), true, true, 8, &load(&[])), Outcome::SkippedStanding, "another node never passes the pinned one");
        assert_eq!(names(&c), ["a/vllm", "b/vllm", "a/vllm:b"]);
        assert_eq!(run(&mut c, at("a", "vllm:b").as_ref(), true, true, 8, &load(&[])), Outcome::Moved, "a lane of the pinned node may");
        assert_eq!(names(&c), ["a/vllm:b", "a/vllm", "b/vllm"]);
    }

    #[test]
    fn the_prompt_is_hashed_only_where_the_class_has_a_choice() {
        let mut c = vec![cand("a", "vllm", 0)];
        assert!(!wants_chain(&c), "one candidate");
        c.push(cand("b", "vllm", 1));
        assert!(wants_chain(&c));
        c[1].rank = "fallback,rank=vllm".into();
        assert!(!wants_chain(&c), "a stand-in is not a choice");
        let code = crate::test_src::own_code(include_str!("raw_chat.rs"));
        let resolve = crate::test_src::fn_body(&code, "pub fn finish_selection(");
        assert!(resolve.contains("if wants_chain(&sel.candidates) { a.chain(&sel.class) } else { Vec::new() }"), "{resolve}");
        let prefix = resolve.find("recall_prefix(").expect("the prefix match");
        let user = resolve.find("chat_affinity::recall(").expect("the user entry");
        assert!(prefix < user, "a prefix match wins over the user entry");
    }

    #[test]
    fn the_wiring_is_where_and_only_where_it_should_be() {
        let code = crate::test_src::own_code(include_str!("raw_chat.rs"));
        let with = crate::test_src::fn_body(&code, "pub async fn chat_completions_with(");
        // The batch gate's exact lane is never asked about affinity.
        assert!(with.contains("affinity_ask(lane, body, &actor, hint.as_deref(), &state.config.inference)"), "{with}");
        let ask = crate::test_src::fn_body(&code, "pub fn affinity_ask<");
        assert!(ask.contains("if lane.is_some() {\n        return None;\n    }"), "{ask}");
        assert!(ask.contains("chat_affinity::Input::of(body, actor, hint, cfg.affinity_ttl_secs(), cfg.affinity_slack(), cfg.affinity_min_prefix_bytes())"));
        // Remembered once the request is served, from where it was answered.
        let sent = with.find("send_with_failover_pinned(").expect("the send");
        let remember = with.find("chat_affinity::remember_served(applied, &served.url, &served.backend_type)").expect("remembered from the served candidate");
        assert!(sent < remember, "{with}");
        // Counted once served, with the verdict the served line gives.
        let pinned_fn = crate::test_src::fn_body(&code, "pub async fn send_with_failover_pinned<F>(");
        let judged = pinned_fn.find("affinity.judged(").expect("judged against the engine that answered");
        let counted = pinned_fn.find("chat_affinity::METRIC").expect("counted");
        let logged = pinned_fn.find("\"raw_chat_served\"").expect("logged");
        assert!(judged < counted && counted < logged, "{pinned_fn}");
        // Ranked first, moved after, logged last; nothing without an ask.
        let resolve = crate::test_src::fn_body(&code, "async fn resolve_affine(");
        let select = resolve.find("classes::select(").expect("selected");
        let apply = resolve.find("finish_selection(&mut sel, node.is_some(), aff,").expect("applied with the node pin and the ask");
        let log = resolve.find("log_selection(").expect("logged");
        assert!(select < apply && apply < log, "{resolve}");
        // Both log lines carry the result, and neither carries the user.
        assert!(crate::test_src::fn_body(&code, "fn log_selection(").contains("affinity = affinity.outcome.as_str(), affinity_key = affinity.via.as_str(),"));
        let pinned = crate::test_src::fn_body(&code, "pub async fn send_with_failover_pinned<F>(");
        assert!(pinned.contains("rank = %cand.rank, affinity = affinity.outcome.as_str(), affinity_key = affinity.via.as_str(),"), "{pinned}");
        assert!(crate::test_src::fn_body(&code, "pub async fn send_with_failover<F>(").contains("chat_affinity::Note::NONE"));
    }

    /// A failover answer is what is remembered: the entry follows the
    /// engine that served, whatever the entry said before.
    #[test]
    fn a_serve_elsewhere_replaces_the_remembered_engine() {
        let key = (0xfa11_0e12_u64, 7);
        chat_affinity::remember(key, "https://a.example", "vllm");
        chat_affinity::remember(key, "https://b.example", "vllm:b");
        let ttl = Duration::from_secs(600);
        assert_eq!(chat_affinity::recall(&key, ttl), Some(("https://b.example".into(), "vllm:b".into())));
    }
}

#[cfg(test)]
mod affinity_behaviour_tests {
    use super::*;
    use crate::chat_affinity::{Applied, Input, Outcome, Via};
    use crate::usage::UsageActor;
    use serde_json::json;

    fn cand(node: &str, backend: &str, position: usize) -> Candidate {
        let mut c = Candidate::synthetic(node.into(), backend.into(), "m".into(), format!("https://{node}.example"));
        c.rank = "rank=x".into();
        c.position = position;
        c
    }

    fn names(c: &[Candidate]) -> Vec<String> {
        c.iter().map(|c| format!("{}/{}", c.node_id, c.backend)).collect()
    }

    fn at(node: &str, backend: &str) -> Option<(String, String)> {
        Some((format!("https://{node}.example"), backend.to_string()))
    }

    fn sel(pool: bool, cands: Vec<Candidate>) -> classes::Selection {
        classes::Selection { class: "c".into(), label: "c".into(), candidates: cands, skipped: vec![], last_resort: false, pool }
    }

    fn idle(_: &Candidate) -> usize {
        0
    }

    fn calm(c: &Candidate) -> Standing {
        standing(c, 0, false)
    }

    /// Each test its own caller: the memory is process-wide.
    fn who(name: &str) -> UsageActor {
        UsageActor::consumer(format!("affinity-test-{name}"))
    }

    fn prompt(extra: &[Value]) -> Value {
        let mut m = vec![json!({"role": "system", "content": "s".repeat(3000)}), json!({"role": "user", "content": "task"})];
        m.extend(extra.iter().cloned());
        json!({"messages": m})
    }

    fn served_by(applied: &Applied, c: &Candidate) {
        chat_affinity::remember_served(applied, &c.url, &c.backend);
    }

    #[test]
    fn a_serving_engine_that_stalled_is_not_lifted_above_a_free_on_demand_one() {
        // Dev ranks availability before lane state: the first candidate is an
        // on-demand lane that is free; the remembered one serves but stalled.
        let mut first = cand("a", "vllm", 0);
        first.set_lane_rank(1);
        let mut c = vec![first.clone(), cand("b", "vllm", 1)];
        let stalled_b = |c: &Candidate| standing(c, 0, c.node_id == "b");
        assert_eq!(affine_outcome(&mut c, at("b", "vllm").as_ref(), true, false, 8, &stalled_b, &idle), Outcome::SkippedStanding);
        assert_eq!(names(&c), ["a/vllm", "b/vllm"]);
        // Equally available, the serving lane does stand better and is moved.
        assert_eq!(affine_outcome(&mut c, at("b", "vllm").as_ref(), true, false, 8, &calm, &idle), Outcome::Moved);
        assert_eq!(names(&c), ["b/vllm", "a/vllm"]);
    }

    #[test]
    fn a_gpu_shared_engine_is_not_lifted_above_an_unshared_one() {
        let mut shared = cand("b", "vllm", 1);
        shared.gpu_shared = true;
        let mut c = vec![cand("a", "vllm", 0), shared];
        assert_eq!(affine_outcome(&mut c, at("b", "vllm").as_ref(), true, false, 8, &calm, &idle), Outcome::SkippedStanding);
        assert_eq!(names(&c), ["a/vllm", "b/vllm"]);
    }

    #[test]
    fn the_slack_applies_only_to_an_engine_that_takes_concurrent_requests() {
        let busy = |c: &Candidate| usize::from(c.node_id == "b");
        let slots = |total, in_flight| Some(classes::Slots { in_flight, total, queued: 0 });
        let run = |backend: &str, sl: Option<classes::Slots>, slack: usize| {
            let mut mine = cand("b", backend, 1);
            mine.slots = sl;
            let mut c = vec![cand("a", "ollama", 0), mine];
            affine_outcome(&mut c, at("b", backend).as_ref(), true, false, slack, &calm, &busy)
        };
        assert_eq!(run("ollama", None, 1), Outcome::SkippedLoad, "slots unknown, one in flight: it would queue behind it");
        assert_eq!(run("ollama", slots(4, 1), 1), Outcome::Moved, "a free slot is reported");
        assert_eq!(run("ollama", slots(1, 1), 1), Outcome::SkippedStanding, "no free slot (and it stands behind)");
        assert_eq!(run("vllm", None, 1), Outcome::Moved, "continuous batching");
        assert_eq!(run("vllm:b", None, 1), Outcome::Moved, "a vLLM lane");
        assert_eq!(run("vllm", None, 0), Outcome::SkippedLoad, "slack 0: equal in flight only");
        // Equal in flight needs no slack on any engine.
        let mut c = vec![cand("a", "ollama", 0), cand("b", "ollama", 1)];
        assert_eq!(affine_outcome(&mut c, at("b", "ollama").as_ref(), true, false, 0, &calm, &idle), Outcome::Moved);
    }

    fn user_body(user: &str) -> Value {
        json!({"user": user, "messages": [{"role": "user", "content": "hi"}]})
    }

    #[test]
    fn the_class_pool_flag_reaches_the_move() {
        let actor = who("pool");
        let body = user_body("u");
        let ask = Input::of(&body, &actor, None, 600, 1, 2048).unwrap();
        for (pool, want) in [(true, Outcome::Moved), (false, Outcome::SkippedStanding)] {
            let mut first = sel(pool, vec![cand("a", "vllm", 0), cand("b", "vllm", 1)]);
            let applied = finish_selection(&mut first, false, Some(&ask), &calm, &idle).unwrap();
            served_by(&applied, &cand("b", "vllm", 1));
            let mut again = sel(pool, vec![cand("a", "vllm", 0), cand("b", "vllm", 1)]);
            let note = finish_selection(&mut again, false, Some(&ask), &calm, &idle).unwrap().note;
            assert_eq!((note.outcome, note.via), (want, Via::User), "pool={pool}");
            assert_eq!(names(&again.candidates)[0] == "b/vllm", pool);
        }
    }

    #[test]
    fn the_node_pin_flag_reaches_the_move() {
        let actor = who("pin");
        let body = user_body("u");
        let ask = Input::of(&body, &actor, None, 600, 1, 2048).unwrap();
        let mut first = sel(true, vec![cand("a", "vllm", 0), cand("b", "vllm", 1)]);
        let applied = finish_selection(&mut first, false, Some(&ask), &calm, &idle).unwrap();
        served_by(&applied, &cand("b", "vllm", 1));
        for (pinned, want) in [(false, Outcome::Moved), (true, Outcome::SkippedStanding)] {
            let mut again = sel(true, vec![cand("a", "vllm", 0), cand("b", "vllm", 1)]);
            let note = finish_selection(&mut again, pinned, Some(&ask), &calm, &idle).unwrap().note;
            assert_eq!(note.outcome, want, "pinned={pinned}");
        }
    }

    #[test]
    fn the_slack_reaches_the_move() {
        let actor = who("slack");
        let busy = |c: &Candidate| usize::from(c.node_id == "b");
        for (slack, want) in [(0, Outcome::SkippedLoad), (1, Outcome::Moved)] {
            let body = user_body("u");
            let ask = Input::of(&body, &actor, None, 600, slack, 2048).unwrap();
            let mut first = sel(true, vec![cand("a", "vllm", 0), cand("b", "vllm", 1)]);
            let applied = finish_selection(&mut first, false, Some(&ask), &calm, &idle).unwrap();
            served_by(&applied, &cand("b", "vllm", 1));
            let mut again = sel(true, vec![cand("a", "vllm", 0), cand("b", "vllm", 1)]);
            let note = finish_selection(&mut again, false, Some(&ask), &calm, &busy).unwrap().note;
            assert_eq!(note.outcome, want, "slack={slack}");
        }
    }

    #[test]
    fn the_minimum_prefix_reaches_the_match_and_request_two_follows_request_one() {
        let actor = who("prefix");
        let one = prompt(&[]);
        let two = prompt(&[json!({"role": "assistant", "content": null, "tool_calls": [{"id": "c1"}]}), json!({"role": "tool", "tool_call_id": "c1", "content": "ok"})]);
        // Request one: no user, two candidates; the second answers.
        let ask1 = Input::of(&one, &actor, None, 600, 1, 2048).unwrap();
        let mut s1 = sel(true, vec![cand("a", "vllm", 0), cand("b", "vllm", 1)]);
        let applied = finish_selection(&mut s1, false, Some(&ask1), &calm, &idle).unwrap();
        assert_eq!((applied.note.outcome, applied.note.via, applied.note.active), (Outcome::None, Via::None, true));
        served_by(&applied, &cand("b", "vllm", 1));
        // Request two reaches request one's boundary and goes to b first.
        let ask2 = Input::of(&two, &actor, None, 600, 1, 2048).unwrap();
        let mut s2 = sel(true, vec![cand("a", "vllm", 0), cand("b", "vllm", 1)]);
        let note = finish_selection(&mut s2, false, Some(&ask2), &calm, &idle).unwrap().note;
        assert_eq!((note.outcome, note.via), (Outcome::Moved, Via::Prefix));
        assert_eq!(names(&s2.candidates), ["b/vllm", "a/vllm"]);
        // The match must cover the minimum: a larger one finds nothing.
        let ask3 = Input::of(&two, &actor, None, 600, 1, 1_000_000).unwrap();
        let mut s3 = sel(true, vec![cand("a", "vllm", 0), cand("b", "vllm", 1)]);
        let note = finish_selection(&mut s3, false, Some(&ask3), &calm, &idle).unwrap().note;
        assert_eq!((note.outcome, note.via), (Outcome::None, Via::None));
        assert_eq!(names(&s3.candidates), ["a/vllm", "b/vllm"]);
        // Another caller with the same prompt does not follow.
        let other = who("prefix-other");
        let ask4 = Input::of(&two, &other, None, 600, 1, 2048).unwrap();
        let mut s4 = sel(true, vec![cand("a", "vllm", 0), cand("b", "vllm", 1)]);
        assert_eq!(finish_selection(&mut s4, false, Some(&ask4), &calm, &idle).unwrap().note.outcome, Outcome::None);
        // One candidate of its own tier: nothing is hashed, nothing is chained.
        let mut s5 = sel(true, vec![cand("a", "vllm", 0)]);
        assert!(finish_selection(&mut s5, false, Some(&ask2), &calm, &idle).unwrap().chain.is_empty());
    }

    #[test]
    fn a_ttl_of_zero_through_the_route_gives_the_rankings_order() {
        let actor = who("off");
        let body = user_body("u");
        let mut cfg = crate::config::InferenceConfig::default();
        let before = vec![cand("a", "vllm", 0), cand("b", "vllm", 1)];
        // On: remember b, so a later request would be moved.
        let on = affinity_ask(None, &body, &actor, None, &cfg).expect("on by default");
        let mut s = sel(true, before.clone());
        let applied = finish_selection(&mut s, false, Some(&on), &calm, &idle).unwrap();
        served_by(&applied, &cand("b", "vllm", 1));
        let mut moved = sel(true, before.clone());
        assert_eq!(finish_selection(&mut moved, false, Some(&on), &calm, &idle).unwrap().note.outcome, Outcome::Moved);
        // Off: no ask, no change, whatever is remembered.
        cfg.affinity_ttl_secs = Some(0);
        assert!(affinity_ask(None, &body, &actor, None, &cfg).is_none());
        let mut off = sel(true, before.clone());
        assert!(finish_selection(&mut off, false, None, &calm, &idle).is_none());
        assert_eq!(off.candidates, before);
        // An item the batch gate steers to an exact lane is never asked.
        cfg.affinity_ttl_secs = None;
        assert!(affinity_ask(Some(("a", "vllm")), &body, &actor, None, &cfg).is_none());
    }

    #[test]
    fn a_move_that_did_not_decide_the_engine_is_not_claimed() {
        let note = |outcome| chat_affinity::Note { outcome, via: Via::User, active: true };
        for o in [Outcome::Hit, Outcome::Moved] {
            assert_eq!(note(o).judged(true).outcome, o);
            assert_eq!(note(o).judged(false).outcome, Outcome::Overridden);
        }
        for o in [Outcome::None, Outcome::SkippedLoad, Outcome::SkippedStanding] {
            assert_eq!(note(o).judged(false).outcome, o, "only a claimed move can be overridden");
        }
        assert_eq!(Outcome::Overridden.as_str(), "overridden");
    }
}
