// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Token-usage accounting.
//!
//! One row per inference completion into `noo_token_usage` — node, backend,
//! model, source plane, WHO (username and/or consumer), prompt/completion
//! tokens. Two properties are non-negotiable:
//!
//!   * **Fire-and-forget.** Accounting must never affect serving: the write
//!     runs in a spawned task, and every failure ends in a `tracing::warn!`,
//!     never an error surfaced to the caller.
//!   * **Lazy partition healing.** The table is partitioned by month
//!     (048_token_usage) and there is no monthly cron: when an INSERT lands
//!     in a month with no partition, the writer calls
//!     `noo_ensure_usage_partition` for the current and next month and
//!     retries once. The migration seeds the first two months so the heal
//!     path is the exception, not the first insert's tax.
//!
//! Callers are the RESULT-CONSUMPTION sites (where a `CoordinatorResult`
//! becomes a user-visible reply) — never `cloud.rs` or the agent loop
//! itself, which would double-count a completion that both produces and
//! consumes usage.
//!
//! **Attribution** (062_usage_actor, 063_usage_user_uuid). Until 062 every
//! writer passed `user_id: None`, so "usage by user" was unanswerable by
//! construction. A row now carries an [`UsageActor`]: the canonical account
//! when a person is behind the call (JWT subject, WS session, linked channel
//! account, a bound service key, an MCP key), and/or a `consumer` label for
//! the software or credential that made it (a service key's consumer name,
//! a cluster actor such as `mcp-local`, the heartbeat). Both may be set; a
//! heartbeat run has neither person nor key and records only its consumer.
//!
//! Callers know the account by NAME (that is what a JWT subject or a
//! channel link gives them); the row stores `user_uuid`, the account's
//! stable identity (`noo_users.user_uuid`), resolved by a
//! subselect in the INSERT. A name that matches no account records NULL —
//! what a row must never do is invent a person.

use std::collections::HashMap;
use std::sync::{OnceLock, RwLock};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use serde_json::Value;

/// Who a completion is charged to. See the module docs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UsageActor {
    /// Canonical `noo_users.username`, when a person is behind the call.
    /// Resolved to `user_uuid` at insert; never stored as text.
    pub username: Option<String>,
    /// The credential or subsystem that made the call: a service key's
    /// consumer name, a cluster actor label, `heartbeat`, a channel name.
    pub consumer: Option<String>,
    /// `consumer` is a service key's name (or the add-on's whose key bought
    /// the token): its per-key settings apply, today the raw proxy's
    /// context-overflow mode (`service_keys::context_overflow_for`). Never
    /// set for a path label or a cluster actor.
    pub keyed: bool,
}

impl UsageActor {
    /// A person acting through a named path (`telegram`, `chat`, `api`…).
    pub fn user(username: impl Into<String>, via: impl Into<String>) -> Self {
        Self { username: Some(username.into()), consumer: Some(via.into()), keyed: false }
    }
    /// Software or a credential with nobody behind it.
    pub fn consumer(label: impl Into<String>) -> Self {
        Self { username: None, consumer: Some(label.into()), keyed: false }
    }
    /// Nothing known — recorded as such, never guessed.
    pub fn unknown() -> Self {
        Self::default()
    }
    fn normalised(mut self) -> Self {
        let clean = |s: Option<String>| s.map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        self.username = clean(self.username);
        self.consumer = clean(self.consumer);
        self
    }
}

/// Record one completion's token usage. Skips entirely when both counts are
/// zero (backends that report no usage frame; nothing to account).
///
/// `node_id` arrives as whatever `node_from_backend_url` extracted — for
/// LAN-IP backends that is the raw IP, so it is resolved against the
/// `cluster_nodes` registry (see [`resolve_node_id`]) before the insert.
#[allow(clippy::too_many_arguments)]
pub fn record(
    db: sqlx::PgPool,
    node_id: Option<String>,
    backend: String,
    model: String,
    source: &'static str,
    actor: UsageActor,
    prompt_tokens: u32,
    completion_tokens: u32,
) {
    spawn_record(db, node_id, backend, model, source, actor, None, prompt_tokens, completion_tokens, None);
}

/// [`record`] for an answer that may carry the prompt tokens the engine
/// served from its prefix cache: the count goes on the request's trace row.
/// `None` is "the engine did not say" and leaves the trace's column NULL.
#[allow(clippy::too_many_arguments)]
pub fn record_cached(
    db: sqlx::PgPool,
    node_id: Option<String>,
    backend: String,
    model: String,
    source: &'static str,
    actor: UsageActor,
    prompt_tokens: u32,
    completion_tokens: u32,
    cached_prompt_tokens: Option<u32>,
) {
    spawn_record(db, node_id, backend, model, source, actor, None, prompt_tokens, completion_tokens, cached_prompt_tokens);
}

/// The `source` of a row a task's NATIVE loop spent (i83 G): one row per
/// loop, carrying the task id.
pub const TASK_SOURCE: &str = "task";

/// One loop's tokens, as a task spent them. What [`record_task`] writes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TaskUsage {
    /// The node that served it; `None` for a cloud model (no node did).
    pub node_id: Option<String>,
    /// The backend type: `vllm`, `llamacpp`, `cloud-anthropic`, … or
    /// `harness:<kind>` for a foreign loop.
    pub backend: String,
    pub model: String,
    /// [`TASK_SOURCE`] for a native loop, [`HARNESS_SOURCE`] for a foreign one.
    pub source: &'static str,
    /// The task's owner.
    pub username: String,
    pub harness_kind: Option<String>,
    pub task_id: String,
    pub prompt_tokens: u32,
    pub completion_tokens: u32,
}

/// Record a task loop's tokens and WAIT for the write, so the loop-boundary
/// budget check that follows sees them (`task_budget`). Still never an error
/// to the caller: a failed write is a warning, exactly as for [`record`].
pub async fn record_task(db: &sqlx::PgPool, u: &TaskUsage) {
    if u.prompt_tokens == 0 && u.completion_tokens == 0 {
        return;
    }
    let actor = UsageActor::user(u.username.clone(), if u.harness_kind.is_some() { "harness" } else { "task" }).normalised();
    crate::request_trace::note_usage(u.node_id.as_deref(), &u.backend, &u.model, u.prompt_tokens, u.completion_tokens);
    let trace_id = crate::request_trace::current_trace_id();
    let node_id = match &u.node_id {
        Some(host) => Some(resolve_node_id(db, host).await),
        None => None,
    };
    let row = Row {
        node_id: &node_id,
        backend: &u.backend,
        model: &u.model,
        source: u.source,
        actor: &actor,
        harness_kind: u.harness_kind.as_deref(),
        task_id: Some(&u.task_id),
        trace_id: trace_id.as_deref(),
        prompt_tokens: u.prompt_tokens,
        completion_tokens: u.completion_tokens,
    };
    write(db, &row).await;
}

/// The `source` of a row a node harness reported (the `usage` rail op).
pub const HARNESS_SOURCE: &str = "harness";

/// Record the tokens a foreign loop on a node harness used (i83 E1b), as
/// its wire translator counted them and the `usage` rail op reported them.
///
/// The row: `node_id` = the token's node, `source` = [`HARNESS_SOURCE`],
/// `backend` = `harness:<kind>` (so the monthly rollup, which has no
/// `harness_kind` column, still tells kinds apart), the person from the
/// token with consumer `harness`, and `harness_kind` = the kind (089).
pub fn record_harness(
    db: sqlx::PgPool,
    node_id: String,
    model: String,
    kind: String,
    username: String,
    prompt_tokens: u32,
    completion_tokens: u32,
) {
    spawn_record(
        db,
        Some(node_id),
        format!("harness:{kind}"),
        model,
        HARNESS_SOURCE,
        UsageActor::user(username, "harness"),
        Some(kind),
        prompt_tokens,
        completion_tokens,
        None,
    );
}

#[allow(clippy::too_many_arguments)]
fn spawn_record(
    db: sqlx::PgPool,
    node_id: Option<String>,
    backend: String,
    model: String,
    source: &'static str,
    actor: UsageActor,
    harness_kind: Option<String>,
    prompt_tokens: u32,
    completion_tokens: u32,
    cached_prompt_tokens: Option<u32>,
) {
    if prompt_tokens == 0 && completion_tokens == 0 {
        return;
    }
    let actor = actor.normalised();
    // Read before the spawn: the request's trace is a task-local and does
    // not cross it.
    crate::request_trace::note_usage(node_id.as_deref(), &backend, &model, prompt_tokens, completion_tokens);
    if let Some(n) = cached_prompt_tokens {
        crate::request_trace::note_cached_prompt_tokens(n);
    }
    let trace_id = crate::request_trace::current_trace_id();
    tokio::spawn(async move {
        let node_id = match node_id {
            Some(host) => Some(resolve_node_id(&db, &host).await),
            None => None,
        };
        let row = Row {
            node_id: &node_id,
            backend: &backend,
            model: &model,
            source,
            actor: &actor,
            harness_kind: harness_kind.as_deref(),
            task_id: None,
            trace_id: trace_id.as_deref(),
            prompt_tokens,
            completion_tokens,
        };
        write(&db, &row).await;
    });
}

/// Insert one row, healing a missing month partition once. Every failure
/// ends in a warning, never an error.
async fn write(db: &sqlx::PgPool, row: &Row<'_>) {
    match insert(db, row).await {
        Ok(()) => {}
        // The month rolled over onto a partition nobody created yet:
        // ensure current + next month, then retry the insert ONCE.
        Err(e) if e.to_string().contains("no partition of relation") => {
            for months_ahead in ["0 months", "1 month"] {
                if let Err(e2) = sqlx::query(
                    "SELECT noo_ensure_usage_partition(
                         EXTRACT(YEAR FROM now() + $1::interval)::int,
                         EXTRACT(MONTH FROM now() + $1::interval)::int)",
                )
                .bind(months_ahead)
                .execute(db)
                .await
                {
                    tracing::warn!(error = %e2, "usage_partition_ensure_failed");
                }
            }
            if let Err(e2) = insert(db, row).await {
                tracing::warn!(error = %e2, "usage_record_failed_after_heal");
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "usage_record_failed");
        }
    }
}

// ─── Node vs cloud (i83 G) ───────────────────────────────────────────────
//
// A report never merges what a node served with what a cloud provider
// billed: rows fall on exactly one side, by what the writer recorded. A
// cloud completion's backend is `cloud-<provider>` (no node served it); a
// foreign loop's is `harness:<kind>` with `harness_kind` set; everything
// else a node served.

/// Which column a usage row is reported in.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Side {
    /// A node's own backend served it.
    Node,
    /// A cloud provider served it (`cloud-anthropic`, `cloud-openai`, …).
    Cloud,
    /// A foreign loop on a node harness, by kind.
    Harness(String),
}

/// The one classification, from a row's own columns.
pub fn side_of(backend: &str, harness_kind: Option<&str>) -> Side {
    if let Some(k) = harness_kind.map(str::trim).filter(|k| !k.is_empty()) {
        return Side::Harness(k.to_string());
    }
    if let Some(k) = backend.strip_prefix("harness:") {
        return Side::Harness(k.to_string());
    }
    if backend.starts_with("cloud-") {
        return Side::Cloud;
    }
    Side::Node
}

/// The setting that prices models: a JSON object of model-name prefix →
/// USD per million tokens (prompt + completion), e.g.
/// `{"claude-": 6.0, "gpt-4o": 5.0}`. Reported, never enforced.
pub const COST_SETTING: &str = "NOO_MODEL_COST_USD_PER_MTOK";

/// Parse the price map; anything unreadable is no prices at all.
pub fn parse_cost_map(raw: Option<&str>) -> Vec<(String, f64)> {
    let Some(v) = raw.and_then(|r| serde_json::from_str::<Value>(r).ok()) else { return Vec::new() };
    let Some(obj) = v.as_object() else { return Vec::new() };
    obj.iter().filter_map(|(k, v)| v.as_f64().filter(|p| p.is_finite() && *p >= 0.0).map(|p| (k.clone(), p))).collect()
}

/// The price map in force (`noo_settings` → env).
pub fn cost_map() -> Vec<(String, f64)> {
    parse_cost_map(crate::settings::get(COST_SETTING).as_deref())
}

/// A model's price per million tokens: the LONGEST matching prefix wins.
pub fn usd_per_mtok(model: &str, map: &[(String, f64)]) -> Option<f64> {
    map.iter().filter(|(p, _)| model.starts_with(p.as_str())).max_by_key(|(p, _)| p.len()).map(|(_, v)| *v)
}

// ─── Streamed completions ───────────────────────────────────────────────
//
// The two streaming surfaces (`/api/inference/stream`, `/v1/chat/completions`
// with `stream: true`) proxy the backend's SSE bytes straight through, so
// there is no `CoordinatorResult` to consume. The usage frame is still on
// the wire — OpenAI-style backends send it in the LAST chunk when asked
// (`stream_options.include_usage`), ollama in its final `done` object,
// llama.cpp in its final `stop` object. `UsageTap` watches the bytes go by,
// remembers the last usage frame it can parse, and records it when the
// stream ends. It never buffers the stream and never delays a chunk.

/// Extract (prompt, completion) token counts from one backend JSON object,
/// whichever dialect it speaks. `None` when the object carries no usage.
pub fn usage_from_frame(v: &Value) -> Option<(u32, u32)> {
    let n = |x: Option<&Value>| x.and_then(Value::as_u64).map(|u| u.min(u32::MAX as u64) as u32);
    // OpenAI / vLLM: {"usage": {"prompt_tokens", "completion_tokens"}}
    if let Some(u) = v.get("usage").filter(|u| u.is_object()) {
        if let (Some(p), Some(c)) = (n(u.get("prompt_tokens")), n(u.get("completion_tokens"))) {
            return Some((p, c));
        }
    }
    // Responses API: the `response.completed` event carries
    // {"response": {"usage": {"input_tokens", "output_tokens"}}}.
    if let Some(u) = v.pointer("/response/usage").filter(|u| u.is_object()) {
        if let (Some(p), Some(c)) = (n(u.get("input_tokens")), n(u.get("output_tokens"))) {
            return Some((p, c));
        }
    }
    // ollama: {"done": true, "prompt_eval_count", "eval_count"}
    if let (Some(p), Some(c)) = (n(v.get("prompt_eval_count")), n(v.get("eval_count"))) {
        return Some((p, c));
    }
    // llama.cpp: {"stop": true, "tokens_evaluated", "tokens_predicted"}
    if let (Some(p), Some(c)) = (n(v.get("tokens_evaluated")), n(v.get("tokens_predicted"))) {
        return Some((p, c));
    }
    None
}

/// The prompt tokens the engine served from its prefix cache, from one
/// OpenAI-style frame: `usage.prompt_tokens_details.cached_tokens`. vLLM
/// sends it when started with `--enable-prompt-tokens-details`. `None` when
/// the frame does not say (no details, a null, another dialect): absent is
/// never 0.
pub fn cached_tokens_from_frame(v: &Value) -> Option<u32> {
    v.pointer("/usage/prompt_tokens_details/cached_tokens")
        .and_then(Value::as_u64)
        .map(|u| u.min(u32::MAX as u64) as u32)
}

/// Scan a chunk of SSE / NDJSON text for the last parseable usage frame,
/// with the cached prompt tokens that same frame reported (if any).
/// Lines may be `data: {...}` (SSE) or bare `{...}` (ollama NDJSON).
pub fn last_usage_detail_in_text(text: &str) -> Option<(u32, u32, Option<u32>)> {
    let mut found = None;
    for line in text.lines() {
        let line = line.trim();
        let payload = line.strip_prefix("data:").map(str::trim).unwrap_or(line);
        if !payload.starts_with('{') {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<Value>(payload) {
            if let Some((p, c)) = usage_from_frame(&v) {
                found = Some((p, c, cached_tokens_from_frame(&v)));
            }
        }
    }
    found
}

/// Everything the record needs except the token counts, captured up front
/// so the tap owns no borrow of the request.
#[derive(Clone, Debug)]
pub struct StreamUsageCtx {
    pub db: sqlx::PgPool,
    pub node_id: Option<String>,
    pub backend: String,
    pub model: String,
    pub source: &'static str,
    pub actor: UsageActor,
    /// The raw proxy's cut watch (i802 step 1): when the stream's own count
    /// shows the backend cut the prompt, the metric and the hourly warn.
    /// Boxed: it rides in `raw_chat::Outcome::Stream`, and clippy keeps that
    /// enum's variants within 200 bytes of each other.
    pub cut: Option<Box<crate::context_cut::CutWatch>>,
    /// Where the chat token counters are kept ([`CHAT_PROMPT_TOKENS`],
    /// [`CHAT_CACHED_PROMPT_TOKENS`]); `None` on a path that does not count.
    pub chat_counters: Option<ChatCounters>,
}

/// The counter of prompt tokens served on the chat path.
pub const CHAT_PROMPT_TOKENS: &str = "noo_chat_prompt_tokens_total";
/// The counter of those prompt tokens the engine served from its prefix
/// cache. Counted only for an answer that reported the figure, so against
/// [`CHAT_PROMPT_TOKENS`] it reads as a hit share only for an engine that
/// reports it on every answer.
pub const CHAT_CACHED_PROMPT_TOKENS: &str = "noo_chat_cached_prompt_tokens_total";

/// What the chat token counters need beyond the tokens: the registry and
/// what caller affinity did to the request (`hit`, `moved`, `none`, …: the
/// `result` of `noo_chat_affinity_total`).
#[derive(Clone)]
pub struct ChatCounters {
    pub metrics: std::sync::Arc<crate::metrics::MetricsState>,
    pub affinity: &'static str,
}

impl std::fmt::Debug for ChatCounters {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChatCounters").field("affinity", &self.affinity).finish_non_exhaustive()
    }
}

impl ChatCounters {
    /// Count one answer's prompt tokens, and its cached prompt tokens when it
    /// reported them. Labels: the backend's kind (`vllm`, not the lane key),
    /// the node and the affinity result; never a caller (cardinality).
    pub async fn count(&self, node: Option<&str>, backend: &str, prompt_tokens: u32, cached: Option<u32>) {
        let labels = std::collections::HashMap::from([
            ("backend".to_string(), crate::backend_key::kind_of(backend).to_string()),
            ("node".to_string(), node.unwrap_or("unknown").to_string()),
            ("result".to_string(), self.affinity.to_string()),
        ]);
        self.metrics.inc_counter(CHAT_PROMPT_TOKENS, Some(&labels), u64::from(prompt_tokens)).await;
        if let Some(n) = cached {
            self.metrics.inc_counter(CHAT_CACHED_PROMPT_TOKENS, Some(&labels), u64::from(n)).await;
        }
    }
}

/// Wrap a byte stream so the last usage frame seen is recorded when the
/// stream ends (or is dropped by a disconnecting client — whatever was
/// already generated was still generated). Chunks pass through untouched.
pub fn tap_stream<S, E>(inner: S, ctx: StreamUsageCtx) -> impl futures::Stream<Item = Result<Bytes, E>>
where
    S: futures::Stream<Item = Result<Bytes, E>>,
{
    use futures::StreamExt as _;
    // Built inside the request; read when the stream ends, on whichever task
    // drops it, where the request's task-local is gone (i359).
    let trace = crate::request_trace::current();
    let tap = UsageTap { ctx, scanner: FrameScanner::default(), trace };
    inner.scan(tap, |tap, item| {
        if let Ok(chunk) = &item {
            let seen = tap.scanner.observe(chunk);
            if let Some(rec) = tap.trace.as_deref() {
                if seen.queue_end {
                    crate::request_trace::note_queue_end(rec);
                }
                if seen.first_token {
                    crate::request_trace::note_first_token(rec);
                }
            }
        }
        futures::future::ready(Some(item))
    })
}

/// The parsing half of the tap, with no database in it so it can be tested
/// on bytes alone.
#[derive(Default)]
struct FrameScanner {
    /// A frame can be split across chunks; keep the unterminated tail.
    carry: String,
    last: Option<(u32, u32)>,
    /// The cached prompt tokens the last usage frame reported, if it did.
    /// Set with `last`; kept after [`FrameScanner::finish`] takes it.
    last_cached: Option<u32>,
    /// The node agent's `: queued…` comments were seen.
    queued: bool,
    /// The queue ended (a line other than `: queued…` followed them).
    queue_ended: bool,
    /// A frame carrying content was seen (time to first token is stamped once).
    first_token: bool,
}

/// What a chunk told the tap, for the request's trace.
#[derive(Debug, Default, PartialEq, Eq)]
struct Seen {
    /// The queue ended in this chunk.
    queue_end: bool,
    /// The first content frame arrived in this chunk.
    first_token: bool,
}

/// Does this frame's payload (after `data:`, or a bare NDJSON line) carry
/// content the caller sees: text, reasoning or a tool call? A role-only delta
/// (vLLM's opening chunk), a usage-only frame and `[DONE]` do not; nor does
/// anything that is not JSON. Time to first token is the first frame that
/// does, never the gateway's metadata frame (sent outside this tap) or the
/// node agent's `: queued` / `: keep-alive` comments.
fn carries_content(payload: &str) -> bool {
    if !payload.starts_with('{') {
        return false;
    }
    let Ok(v) = serde_json::from_str::<Value>(payload) else { return false };
    let text = |x: Option<&Value>| x.and_then(Value::as_str).is_some_and(|s| !s.is_empty());
    let list = |x: Option<&Value>| x.and_then(Value::as_array).is_some_and(|a| !a.is_empty());
    if let Some(choices) = v.get("choices").and_then(Value::as_array) {
        return choices.iter().any(|c| {
            let d = c.get("delta").or_else(|| c.get("message"));
            text(c.get("text"))
                || d.is_some_and(|d| {
                    text(d.get("content")) || text(d.get("reasoning_content")) || text(d.get("reasoning")) || list(d.get("tool_calls"))
                })
        });
    }
    // ollama NDJSON: {"message": {"content", "thinking", "tool_calls"}} / {"response"}
    if let Some(m) = v.get("message") {
        return text(m.get("content")) || text(m.get("thinking")) || list(m.get("tool_calls"));
    }
    text(v.get("response"))
}

impl FrameScanner {
    fn observe(&mut self, chunk: &[u8]) -> Seen {
        let mut seen = Seen::default();
        self.carry.push_str(&String::from_utf8_lossy(chunk));
        // Scan complete lines; keep the trailing partial one for next time.
        let complete_upto = self.carry.rfind('\n').map(|i| i + 1).unwrap_or(0);
        if complete_upto > 0 {
            if let Some((p, c, cached)) = last_usage_detail_in_text(&self.carry[..complete_upto]) {
                self.last = Some((p, c));
                self.last_cached = cached;
            }
            if !self.first_token {
                for line in self.carry[..complete_upto].lines() {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with("event:") || line.starts_with("id:") || line.starts_with("retry:") {
                        continue;
                    }
                    if line.starts_with(": queued") {
                        self.queued = true;
                        continue;
                    }
                    // Anything else after the queue comments ends the queue.
                    if self.queued && !self.queue_ended {
                        self.queue_ended = true;
                        seen.queue_end = true;
                    }
                    if line.starts_with(':') {
                        continue; // `: keep-alive` and other comments
                    }
                    let payload = line.strip_prefix("data:").map(str::trim).unwrap_or(line);
                    if payload != "[DONE]" && carries_content(payload) {
                        self.first_token = true;
                        seen.first_token = true;
                        break;
                    }
                }
            }
            self.carry.drain(..complete_upto);
        }
        // Bound the carry: a usage frame is small, a runaway line is not ours.
        if self.carry.len() > 64 * 1024 {
            self.carry.clear();
        }
        seen
    }

    /// The final line often has no trailing newline.
    fn finish(&mut self) -> Option<(u32, u32)> {
        if let Some((p, c, cached)) = last_usage_detail_in_text(&self.carry) {
            self.last = Some((p, c));
            self.last_cached = cached;
        }
        self.carry.clear();
        self.last.take()
    }
}

struct UsageTap {
    ctx: StreamUsageCtx,
    scanner: FrameScanner,
    /// The request the stream answers, so its tokens land on that trace.
    trace: Option<std::sync::Arc<crate::request_trace::Recorder>>,
}

impl Drop for UsageTap {
    fn drop(&mut self) {
        if let Some((p, c)) = self.scanner.finish() {
            // A cut is judged here, from the stream's last usage frame; the
            // metric and the warn need the runtime, which a test may lack.
            if let Some(w) = self.ctx.cut.clone() {
                if let Some(cut) = w.judge(u64::from(p)) {
                    if let Ok(rt) = tokio::runtime::Handle::try_current() {
                        rt.spawn(async move { w.note(&cut).await });
                    }
                }
            }
            let cached = self.scanner.last_cached;
            if let Some(counters) = self.ctx.chat_counters.clone() {
                if let Ok(rt) = tokio::runtime::Handle::try_current() {
                    let (node, backend) = (self.ctx.node_id.clone(), self.ctx.backend.clone());
                    rt.spawn(async move { counters.count(node.as_deref(), &backend, p, cached).await });
                }
            }
            crate::request_trace::with_recorder(self.trace.clone(), || {
                record_cached(
                    self.ctx.db.clone(),
                    self.ctx.node_id.clone(),
                    self.ctx.backend.clone(),
                    self.ctx.model.clone(),
                    self.ctx.source,
                    self.ctx.actor.clone(),
                    p,
                    c,
                    cached,
                )
            });
        }
    }
}

// ─── Node attribution (IP → node name) ──────────────────────────────────
//
// `node_from_backend_url` hands us the HOST of the backend URL. For remote
// backends that is usually the node's LAN IP, so usage rows said
// `192.0.2.124` where the operator expects `host8`. The registry the
// gateway already holds (`cluster_nodes`: node_id, ip_address, hostname)
// answers the mapping; snapshot it with the same in-process 60s-TTL cache
// idiom as `service_keys::resolve` so accounting stays a non-event on the
// serving path. An unresolvable host is kept verbatim — attribution may be
// ugly, but it is never dropped.

struct NodeCache {
    /// ip_address | hostname | node_id → node_id.
    map: HashMap<String, String>,
    loaded: Instant,
}

static NODE_CACHE: OnceLock<RwLock<Option<NodeCache>>> = OnceLock::new();
const NODE_TTL: Duration = Duration::from_secs(60);

fn node_cache() -> &'static RwLock<Option<NodeCache>> {
    NODE_CACHE.get_or_init(|| RwLock::new(None))
}

/// The pure mapping half: a host against a registry snapshot. Hits resolve
/// to the node_id; misses (unregistered hosts, cloud endpoints, the
/// "controller" label) come back unchanged.
fn map_host_to_node(map: &HashMap<String, String>, host: &str) -> String {
    map.get(host).cloned().unwrap_or_else(|| host.to_string())
}

/// Resolve a backend host to its registered node_id, refreshing the
/// snapshot from `cluster_nodes` at most once per [`NODE_TTL`]. A failed
/// refresh is not cached: this attempt keeps the raw host and the next
/// record retries the query.
async fn resolve_node_id(db: &sqlx::PgPool, host: &str) -> String {
    if let Ok(guard) = node_cache().read() {
        if let Some(c) = guard.as_ref() {
            if c.loaded.elapsed() < NODE_TTL {
                return map_host_to_node(&c.map, host);
            }
        }
    }

    let rows = match crate::repo::cluster::all_nodes(db).await {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!(error = %e, "usage_node_resolve_query_failed");
            return host.to_string();
        }
    };
    let mut map = HashMap::new();
    for (node_id, ip_address, hostname) in rows {
        // NOT NULL columns, but blank is possible — a blank key would soak
        // up empty hosts that should stay unresolved.
        if !ip_address.is_empty() {
            map.insert(ip_address, node_id.clone());
        }
        if !hostname.is_empty() {
            map.insert(hostname, node_id.clone());
        }
        // node_id keys itself so an already-resolved id is a no-op.
        map.insert(node_id.clone(), node_id);
    }

    let resolved = map_host_to_node(&map, host);
    if let Ok(mut guard) = node_cache().write() {
        *guard = Some(NodeCache { map, loaded: Instant::now() });
    }
    resolved
}

/// One row's columns, borrowed for the insert and its one retry.
struct Row<'a> {
    node_id: &'a Option<String>,
    backend: &'a str,
    model: &'a str,
    source: &'a str,
    actor: &'a UsageActor,
    /// The harness kind, for a row a node harness reported (089); NULL
    /// for every other writer.
    harness_kind: Option<&'a str>,
    /// The task the tokens were spent on (091); NULL outside a task.
    task_id: Option<&'a str>,
    /// The request that spent them (104, i359); NULL outside a traced request.
    trace_id: Option<&'a str>,
    prompt_tokens: u32,
    completion_tokens: u32,
}

/// The INSERT itself. Runtime API, not the `query!` macro — sqlx-drift only
/// prepares macro queries, and this table postdates the offline cache.
async fn insert(db: &sqlx::PgPool, row: &Row<'_>) -> Result<(), sqlx::Error> {
    // The name → uuid resolution happens IN the insert: one round trip, no
    // cache to go stale on a rename, and a name with no account yields NULL
    // rather than a made-up identity.
    sqlx::query(
        "INSERT INTO noo_token_usage
             (node_id, backend, model, source, user_uuid, consumer, trace_id,
              prompt_tokens, completion_tokens, harness_kind, task_id)
         VALUES ($1, $2, $3, $4,
                 (SELECT u.user_uuid FROM noo_users u WHERE u.username = $5),
                 $6, $7, $8, $9, $10, $11)",
    )
    .bind(row.node_id.as_deref())
    .bind(row.backend)
    .bind(row.model)
    .bind(row.source)
    .bind(row.actor.username.as_deref())
    .bind(row.actor.consumer.as_deref())
    .bind(row.trace_id)
    .bind(row.prompt_tokens as i32)
    .bind(row.completion_tokens as i32)
    .bind(row.harness_kind)
    .bind(row.task_id)
    .execute(db)
    .await
    .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::HashMap;

    fn registry() -> HashMap<String, String> {
        let mut m = HashMap::new();
        for k in ["192.0.2.124", "host8", "host8-node"] {
            m.insert(k.to_string(), "host8-node".to_string());
        }
        m
    }

    /// The live symptom: usage rows attributed to `192.0.2.124` instead of
    /// the node name. IP, hostname and node_id all resolve to the node_id.
    #[test]
    fn registered_hosts_resolve_to_the_node_id() {
        let m = registry();
        assert_eq!(map_host_to_node(&m, "192.0.2.124"), "host8-node");
        assert_eq!(map_host_to_node(&m, "host8"), "host8-node");
        // Already a node_id → no-op.
        assert_eq!(map_host_to_node(&m, "host8-node"), "host8-node");
    }

    /// Unresolvable hosts keep the raw value — never drop attribution just
    /// because the registry hasn't caught up (or the backend is a cloud
    /// endpoint / the controller's own label).
    #[test]
    fn unresolvable_hosts_are_kept_verbatim() {
        let m = registry();
        assert_eq!(map_host_to_node(&m, "10.0.0.99"), "10.0.0.99");
        assert_eq!(map_host_to_node(&m, "controller"), "controller");
        assert_eq!(map_host_to_node(&HashMap::new(), "host9"), "host9");
    }

    /// PINNED (i83 G): cloud rows, harness rows and node rows fall on
    /// exactly one side each.
    #[test]
    fn rows_fall_on_exactly_one_side() {
        assert_eq!(side_of("cloud-anthropic", None), Side::Cloud);
        assert_eq!(side_of("cloud-openai", None), Side::Cloud);
        assert_eq!(side_of("cloud-gemini", None), Side::Cloud);
        assert_eq!(side_of("harness:copilot", Some("copilot")), Side::Harness("copilot".into()));
        assert_eq!(side_of("harness:claude-code", None), Side::Harness("claude-code".into()));
        assert_eq!(side_of("vllm", None), Side::Node);
        assert_eq!(side_of("llamacpp", Some("")), Side::Node);
        assert_eq!(side_of("ollama", None), Side::Node);
    }

    #[test]
    fn prices_match_the_longest_prefix_and_ignore_junk() {
        let map = parse_cost_map(Some(r#"{"claude-": 6.0, "claude-opus": 30, "gpt-4o": 5, "bad": "x", "neg": -1}"#));
        assert_eq!(usd_per_mtok("claude-opus-5", &map), Some(30.0));
        assert_eq!(usd_per_mtok("claude-sonnet-5", &map), Some(6.0));
        assert_eq!(usd_per_mtok("gemma-4", &map), None);
        assert_eq!(usd_per_mtok("bad", &map), None);
        assert!(parse_cost_map(Some("not json")).is_empty());
        assert!(parse_cost_map(None).is_empty());
    }

    #[test]
    fn actor_blank_strings_become_none() {
        let a = UsageActor { username: Some("  ".into()), consumer: Some("".into()), keyed: false }.normalised();
        assert_eq!(a, UsageActor::unknown());
        let a = UsageActor::user(" alice ", "api").normalised();
        assert_eq!(a.username.as_deref(), Some("alice"));
        assert_eq!(a.consumer.as_deref(), Some("api"));
    }

    #[test]
    fn usage_frames_parse_in_all_three_dialects() {
        assert_eq!(
            usage_from_frame(&json!({"usage": {"prompt_tokens": 12, "completion_tokens": 30, "total_tokens": 42}})),
            Some((12, 30))
        );
        assert_eq!(
            usage_from_frame(&json!({"done": true, "prompt_eval_count": 7, "eval_count": 9})),
            Some((7, 9))
        );
        assert_eq!(
            usage_from_frame(&json!({"stop": true, "tokens_evaluated": 3, "tokens_predicted": 4})),
            Some((3, 4))
        );
        // A content chunk with no usage — the common case — is not a frame.
        assert_eq!(
            usage_from_frame(&json!({"type": "response.completed", "response": {"usage": {"input_tokens": 5, "output_tokens": 2}}})),
            Some((5, 2)),
            "Responses API completed event"
        );
        assert_eq!(usage_from_frame(&json!({"choices": [{"delta": {"content": "hi"}}]})), None);
        // OpenAI streams send `usage: null` on every chunk but the last.
        assert_eq!(usage_from_frame(&json!({"choices": [], "usage": null})), None);
    }

    #[test]
    fn the_last_usage_frame_in_an_sse_body_wins() {
        let body = "data: {\"choices\":[{\"delta\":{\"content\":\"a\"}}],\"usage\":null}\n\n\
                    data: {\"choices\":[],\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":1}}\n\n\
                    data: [DONE]\n\n";
        assert_eq!(last_usage_detail_in_text(body), Some((5, 1, None)));
        // ollama NDJSON, no `data:` prefix.
        let nd = "{\"message\":{\"content\":\"x\"},\"done\":false}\n{\"done\":true,\"prompt_eval_count\":2,\"eval_count\":8}\n";
        assert_eq!(last_usage_detail_in_text(nd), Some((2, 8, None)));
        assert_eq!(last_usage_detail_in_text("data: [DONE]\n"), None);
    }

    /// A frame split across two chunks must still be seen once whole.
    #[test]
    fn scanner_reassembles_split_frames() {
        let mut sc = FrameScanner::default();
        sc.observe(b"data: {\"usage\":{\"prompt_tok");
        assert_eq!(sc.last, None, "half a frame is not a frame");
        sc.observe(b"ens\":11,\"completion_tokens\":22}}\n\ndata: [DONE]\n");
        assert_eq!(sc.last, Some((11, 22)));
        assert_eq!(sc.finish(), Some((11, 22)));
        // An unterminated final frame is still read at finish.
        let mut sc = FrameScanner::default();
        sc.observe(b"{\"done\":true,\"prompt_eval_count\":1,\"eval_count\":2}");
        assert_eq!(sc.last, None);
        assert_eq!(sc.finish(), Some((1, 2)));
    }
}

/// Time to first token and queue wait (speed review 2026-11-11): stamped at
/// the first upstream frame that carries content, never at the first byte.
/// The first bytes of a queued stream are the node agent's `: queued` and
/// `: keep-alive` comments (admission.go), and a first-byte TTFT would read
/// ~0 for exactly the streams that never got a token.
#[cfg(test)]
mod first_token_tests {
    use super::*;

    const ROLE: &str = "data: {\"choices\":[{\"delta\":{\"role\":\"assistant\",\"content\":\"\"}}]}\n\n";
    const HI: &str = "data: {\"choices\":[{\"delta\":{\"content\":\"Hi\"}}]}\n\n";

    #[test]
    fn a_queued_stream_stamps_the_queue_end_then_the_first_content_frame() {
        let mut sc = FrameScanner::default();
        assert_eq!(sc.observe(b": queued ahead=1\n\n"), Seen::default());
        assert_eq!(sc.observe(b": queued\n\n"), Seen::default(), "still queued");
        assert_eq!(sc.observe(b": keep-alive\n\n"), Seen { queue_end: true, first_token: false }, "a slot: prefill begins");
        assert_eq!(sc.observe(ROLE.as_bytes()), Seen::default(), "a role-only delta is not a token");
        assert_eq!(sc.observe(HI.as_bytes()), Seen { queue_end: false, first_token: true });
        assert_eq!(sc.observe(HI.as_bytes()), Seen::default(), "stamped once");
    }

    /// The 191 empty paiserve streams: only comments, then the caller hung up.
    #[test]
    fn comments_only_never_stamp_a_first_token() {
        let mut sc = FrameScanner::default();
        for c in [": queued ahead=3\n\n", ": queued\n\n", ": queued\n\n"] {
            assert_eq!(sc.observe(c.as_bytes()), Seen::default());
        }
        assert!(!sc.first_token && !sc.queue_ended, "TTFT stays null; the queue never ended");
    }

    #[test]
    fn done_and_usage_frames_are_not_tokens() {
        let mut sc = FrameScanner::default();
        assert_eq!(sc.observe(b"data: [DONE]\n"), Seen::default());
        assert_eq!(sc.observe(b"data: {\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":0}}\n"), Seen::default());
        assert!(!sc.first_token);
    }

    #[test]
    fn a_stream_that_never_queued_has_no_queue_end() {
        let mut sc = FrameScanner::default();
        assert_eq!(sc.observe(HI.as_bytes()), Seen { queue_end: false, first_token: true });
    }

    #[test]
    fn a_content_frame_split_across_chunks_is_found_when_it_completes() {
        let mut sc = FrameScanner::default();
        assert_eq!(sc.observe(b"data: {\"choices\":[{\"delta\":{\"content\":\"H"), Seen::default());
        assert_eq!(sc.observe(b"i\"}}]}\n"), Seen { queue_end: false, first_token: true });
    }

    #[test]
    fn reasoning_tool_calls_and_ollama_lines_count_as_content() {
        for frame in [
            "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"Let me\"}}]}\n",
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0}]}}]}\n",
            "data: {\"choices\":[{\"text\":\"x\"}]}\n",
            "{\"message\":{\"role\":\"assistant\",\"content\":\"x\"},\"done\":false}\n",
            "{\"message\":{\"thinking\":\"hmm\"},\"done\":false}\n",
        ] {
            let mut sc = FrameScanner::default();
            assert!(sc.observe(frame.as_bytes()).first_token, "{frame}");
        }
        let mut sc = FrameScanner::default();
        assert!(!sc.observe(b"{\"message\":{\"role\":\"assistant\",\"content\":\"\"},\"done\":false}\n").first_token);
    }

    /// The tap stamps the request's trace; the usage scan is unchanged.
    #[test]
    fn the_usage_scan_still_finds_the_last_usage_frame() {
        let mut sc = FrameScanner::default();
        sc.observe(HI.as_bytes());
        sc.observe(b"data: {\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":7}}\n\ndata: [DONE]\n");
        assert_eq!(sc.finish(), Some((5, 7)));
    }
}

/// The prompt tokens an engine served from its prefix cache
/// (`usage.prompt_tokens_details.cached_tokens`): read when the engine says
/// it, absent (never 0) when it does not, counted per backend kind, node and
/// affinity result.
#[cfg(test)]
mod cached_tokens_tests {
    use super::*;
    use serde_json::json;

    const WITH: &str = "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":120,\"completion_tokens\":9,\"prompt_tokens_details\":{\"cached_tokens\":96}}}\n\n";
    const WITHOUT: &str = "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":120,\"completion_tokens\":9}}\n\n";

    #[test]
    fn a_frame_with_prompt_token_details_gives_the_cached_count() {
        let v = json!({"usage": {"prompt_tokens": 120, "completion_tokens": 9, "prompt_tokens_details": {"cached_tokens": 96}}});
        assert_eq!(usage_from_frame(&v), Some((120, 9)), "the totals are read as before");
        assert_eq!(cached_tokens_from_frame(&v), Some(96));
        let zero = json!({"usage": {"prompt_tokens": 5, "completion_tokens": 1, "prompt_tokens_details": {"cached_tokens": 0}}});
        assert_eq!(cached_tokens_from_frame(&zero), Some(0), "a reported zero is a zero");
    }

    #[test]
    fn a_frame_without_the_field_gives_none_not_zero() {
        for v in [
            json!({"usage": {"prompt_tokens": 5, "completion_tokens": 1}}),
            json!({"usage": {"prompt_tokens": 5, "completion_tokens": 1, "prompt_tokens_details": null}}),
            json!({"usage": {"prompt_tokens": 5, "completion_tokens": 1, "prompt_tokens_details": {}}}),
            json!({"usage": {"prompt_tokens": 5, "completion_tokens": 1, "prompt_tokens_details": {"cached_tokens": null}}}),
            json!({"usage": null}),
            json!({"prompt_eval_count": 2, "eval_count": 8}),
        ] {
            assert_eq!(cached_tokens_from_frame(&v), None, "{v}");
        }
    }

    #[test]
    fn the_streams_final_usage_chunk_carries_the_cached_count() {
        let mut sc = FrameScanner::default();
        sc.observe(b"data: {\"choices\":[{\"delta\":{\"content\":\"a\"}}],\"usage\":null}\n\n");
        sc.observe(WITH.as_bytes());
        sc.observe(b"data: [DONE]\n\n");
        assert_eq!(sc.finish(), Some((120, 9)));
        assert_eq!(sc.last_cached, Some(96));
    }

    #[test]
    fn a_stream_whose_usage_chunk_has_no_details_leaves_the_count_absent() {
        let mut sc = FrameScanner::default();
        sc.observe(WITHOUT.as_bytes());
        assert_eq!(sc.finish(), Some((120, 9)));
        assert_eq!(sc.last_cached, None);
        // The count is the LAST usage frame's own: a later frame without it clears it.
        let mut sc = FrameScanner::default();
        sc.observe(WITH.as_bytes());
        sc.observe(WITHOUT.as_bytes());
        assert_eq!(sc.finish(), Some((120, 9)));
        assert_eq!(sc.last_cached, None);
    }

    #[test]
    fn an_unterminated_final_usage_chunk_is_read_at_finish() {
        let mut sc = FrameScanner::default();
        sc.observe(WITH.trim_end().as_bytes());
        assert_eq!(sc.finish(), Some((120, 9)));
        assert_eq!(sc.last_cached, Some(96));
    }

    #[tokio::test]
    async fn the_counters_are_labelled_by_backend_kind_node_and_affinity_and_never_by_caller() {
        let metrics = std::sync::Arc::new(crate::metrics::MetricsState::new());
        let c = ChatCounters { metrics: metrics.clone(), affinity: "hit" };
        c.count(Some("node-a"), "vllm:b", 120, Some(96)).await;
        c.count(Some("node-a"), "vllm:b", 80, None).await;
        c.count(None, "ollama", 7, None).await;
        let out = metrics.render().await;
        let line = |name: &str, labels: &str| out.lines().find(|l| l.starts_with(name) && l.contains(labels)).map(str::to_string);
        let p = line(CHAT_PROMPT_TOKENS, "node=\"node-a\"").expect("prompt counter");
        assert!(p.contains("backend=\"vllm\"") && p.contains("result=\"hit\"") && p.ends_with(" 200"), "{p}");
        let k = line(CHAT_CACHED_PROMPT_TOKENS, "node=\"node-a\"").expect("cached counter");
        assert!(k.ends_with(" 96"), "only the answer that reported it adds: {k}");
        let o = line(CHAT_PROMPT_TOKENS, "backend=\"ollama\"").expect("ollama prompt counter");
        assert!(o.contains("node=\"unknown\"") && o.ends_with(" 7"), "{o}");
        assert!(line(CHAT_CACHED_PROMPT_TOKENS, "backend=\"ollama\"").is_none(), "a backend that never said has no cached series");
        for l in out.lines().filter(|l| l.starts_with("noo_chat_")) {
            assert!(!l.contains("user=") && !l.contains("consumer=") && !l.contains("actor="), "{l}");
        }
    }

    /// The tap hands every chunk on untouched, `prompt_tokens_details` included.
    #[tokio::test]
    async fn the_stream_reaches_the_client_with_its_prompt_token_details() {
        use futures::StreamExt as _;
        let frames: Vec<Result<Bytes, std::io::Error>> = vec![Ok(Bytes::from_static(WITH.as_bytes())), Ok(Bytes::from_static(b"data: [DONE]\n\n"))];
        let ctx = StreamUsageCtx {
            db: sqlx::postgres::PgPoolOptions::new()
                .acquire_timeout(Duration::from_millis(300))
                .connect_lazy("postgres://nobody@127.0.0.1:1/nothing")
                .expect("lazy pool"),
            node_id: None,
            backend: "vllm".into(),
            model: "m".into(),
            source: "api",
            actor: UsageActor::unknown(),
            cut: None,
            chat_counters: Some(ChatCounters { metrics: std::sync::Arc::new(crate::metrics::MetricsState::new()), affinity: "none" }),
        };
        let got: Vec<u8> = tap_stream(futures::stream::iter(frames), ctx)
            .map(|c| c.expect("chunk"))
            .collect::<Vec<_>>()
            .await
            .concat();
        assert_eq!(String::from_utf8(got).unwrap(), format!("{WITH}data: [DONE]\n\n"));
    }
}
