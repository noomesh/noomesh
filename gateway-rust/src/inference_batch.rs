// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Batch chat inference: one call takes an array of chat items, runs each
//! through the EXISTING single-chat path under a bound, and answers with a
//! result per item (in the same call when they finish in time, else a handle
//! to poll).
//!
//! WHAT THIS FILE IS. The store (`noo_inference_batches` and
//! `noo_inference_batch_items`), the body renderer, the gate, the runner, the
//! boot reconcile and the sweeps. The two HTTP adapters over one core are in
//! `routes/inference_batch.rs`.
//!
//! NO SECOND ROUTING PATH. An item is rendered to an ordinary chat-completions
//! body and handed to `raw_chat::chat_completions_with` with the source
//! `"batch"`: candidate resolution, failover, in-flight tickets, stall
//! handling, the inline-media refusal, the thinking budget, the context
//! overflow mode, the node pin rules and `usage::record` are that function's,
//! unchanged. The source is not interactive (`expected_wait::interactive`), so
//! an item skips chat admission and the expected-wait refusal: this module's
//! gate is what keeps batch work off the interactive callers' capacity.
//!
//! IDENTITY. A detached task has no request around it, so the identity is
//! passed explicitly: the batch carries the submitter's `UsageActor` (the one
//! `bind_identity` makes for the lane) from submit to every item, and the
//! single-chat function charges usage to it exactly as for a direct call. What
//! a detached item does NOT have is the request's task-locals: no request
//! trace row is written for an item (`request_trace::note_*` are no-ops
//! outside a request), and no bus principal is bound (chat does not publish).
//!
//! THE GATE. Per process. At most `inference.batch_slots` items run at once
//! (all batches together), a batch runs at most its own `concurrency`, owners
//! with queued items are served in weighted round robin, and an item is
//! released only while the lanes it could be served by have headroom: a lane's
//! cap is its reported slots minus one (so one slot stays free for an
//! interactive caller), one when it has a single slot, and eight (vLLM) or one
//! (other engines) when the slots are unknown. Items are released one at a
//! time, waiting for the released item's first backend attempt to show in the
//! in-flight count (or 250 ms) so simultaneous items do not all resolve to the
//! same first candidate.
//!
//! FINALITY AND RESTARTS. Every terminal write is conditional on the row still
//! being live, so a late runner cannot overwrite a cancel. A cancel is a row
//! flag the runner reads each tick (any gateway instance can set it). A
//! gateway restart ends its detached tasks: at boot, and by a stale-heartbeat
//! sweep for an instance that vanished, the batch's `queued` and `running`
//! items become `failed` with the code `gateway_restarted` (retry safe), done
//! items keep their results, and the batch ends `partial`. Resuming a batch is
//! a later slice.
//!
//! CONTENT RULE. Message content, prompts and result text never appear in a
//! log line, a trace, a metric or an error string here: only ids, counts,
//! lengths and codes. An item's `request` is nulled when the item ends, and
//! the batch's stored `defaults` carry settings only.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};
use sqlx::{PgPool, Row};
use tokio::sync::Notify;
use tokio::task::AbortHandle;
use uuid::Uuid;

use crate::coordinator::classes;
use crate::state::AppState;
use crate::usage::UsageActor;

// ───────────────────────────── limits ─────────────────────────────

/// Items in one batch: a User, and an Operator or above on the JWT lane.
pub const MAX_ITEMS: usize = 64;
pub const MAX_ITEMS_OPERATOR: usize = 256;
/// The rendered chat body of one item.
pub const MAX_ITEM_REQUEST_BYTES: usize = 256 * 1024;
/// The whole submit body.
pub const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
/// The stored result of one item: over it the item fails `result_too_large`.
pub const MAX_RESULT_BYTES: usize = 256 * 1024;
/// Batches an owner may have live, and items not yet ended across them.
pub const MAX_LIVE_BATCHES_PER_OWNER: i64 = 4;
pub const MAX_QUEUED_ITEMS_PER_OWNER: i64 = 256;
pub const DEFAULT_CONCURRENCY: u64 = 8;
pub const MAX_CONCURRENCY: u64 = 16;
pub const DEFAULT_DEADLINE_SECS: u64 = 1800;
pub const MAX_DEADLINE_SECS: u64 = 7200;
pub const DEFAULT_WAIT_SECS: u64 = 20;
/// The longest any call holds a request open (the ops long-poll bound).
pub const MAX_WAIT_SECS: u64 = 25;
pub const DEFAULT_PAGE: i64 = 50;
pub const MAX_PAGE: i64 = 200;
/// Submits per owner per hour (`check_named_limit("batch-submit", ...)`).
pub const SUBMITS_PER_WINDOW: i64 = 60;
pub const SUBMIT_WINDOW_SECS: i64 = 3600;
/// Attempts an item gets when the mesh answers busy or a node restarts.
pub const MAX_ATTEMPTS: i32 = 3;
/// A Retry-After is honoured up to this; none given means the default.
pub const MAX_RETRY_AFTER_SECS: u64 = 30;
pub const DEFAULT_RETRY_AFTER_SECS: u64 = 5;
/// Results (and the idempotency key) are kept this long after the batch ends.
pub const RESULT_TTL: Duration = Duration::from_secs(24 * 3600);
/// The gate's cadence, and the wait for a released item's first attempt.
pub const TICK: Duration = Duration::from_secs(1);
pub const RELEASE_PACING: Duration = Duration::from_millis(250);
/// The cap of a lane whose slots the agent does not report: vLLM batches
/// internally; every other engine is one at a time.
pub const VLLM_UNKNOWN_LANE_CAP: u32 = 8;
pub const OTHER_UNKNOWN_LANE_CAP: u32 = 1;
/// `inference.batch_slots` when the config does not say.
pub const DEFAULT_BATCH_SLOTS: usize = 8;
/// How often the sweeper runs and how stale a heartbeat must be (four sweeps).
pub const SWEEP_INTERVAL_SECS: u64 = 30;
const STALE_HEARTBEAT_SECS: f64 = (SWEEP_INTERVAL_SECS * 4) as f64;
/// The weight every owner has in this slice (the fair-share lane is later).
pub const DEFAULT_OWNER_WEIGHT: u32 = 1;
const STRIDE_BASE: u64 = 720_720;

/// A batch status after which its items never change again (but for expiry).
pub fn is_ended(status: &str) -> bool {
    matches!(status, "completed" | "partial" | "cancelled" | "expired")
}

// ───────────────────────────── refusals ─────────────────────────────

/// A refusal the caller can act on: a status, a machine-readable `code` and a
/// sentence that names fields and limits, never content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
    pub retry_after: Option<u64>,
}

impl Refusal {
    pub fn new(status: u16, code: &'static str, message: impl Into<String>) -> Self {
        Self { status, code, message: message.into(), retry_after: None }
    }

    pub fn with_retry_after(mut self, secs: u64) -> Self {
        self.retry_after = Some(secs);
        self
    }

    /// The body: the external surface's `{"error": {...}}` shape plus `code`.
    pub fn body(&self) -> Value {
        let kind = match self.status {
            400 => "bad_request",
            404 => "not_found",
            413 => "request_too_large",
            429 => "rate_limited",
            s if s >= 500 => "server_error",
            _ => "error",
        };
        json!({"error": {"message": self.message, "type": kind, "code": self.code}})
    }
}

fn bad(code: &'static str, message: impl Into<String>) -> Refusal {
    Refusal::new(400, code, message)
}

/// 404 for a batch that is not the caller's or does not exist.
pub fn not_found() -> Refusal {
    Refusal::new(404, "not_found", "no such batch")
}

// ───────────────────────────── the submit body ─────────────────────────────

const TOP_KEYS: [&str; 5] = ["defaults", "items", "concurrency", "deadline_s", "wait"];
const DEFAULT_KEYS: [&str; 8] = ["model", "max_tokens", "temperature", "system", "messages", "response_format", "tools", "reasoning"];
const ITEM_KEYS: [&str; 12] =
    ["id", "messages", "prompt", "system", "model", "max_tokens", "temperature", "response_format", "tools", "reasoning", "node", "node_strict"];
/// The settings an item inherits from `defaults` and passes to the backend.
const SETTING_KEYS: [&str; 6] = ["model", "max_tokens", "temperature", "response_format", "tools", "reasoning"];

/// What the gate needs to know about an item: which class it routes through.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct GateKey {
    pub hint: Option<String>,
    pub node: Option<String>,
    pub strict: bool,
}

impl GateKey {
    /// The key of a rendered body, read the way `chat_completions_with` reads
    /// it: the model hint, and the body's node pin.
    pub fn of(body: &Value) -> GateKey {
        let model = body.get("model").and_then(Value::as_str);
        GateKey {
            hint: crate::coordinator::model_hint(model).map(str::to_string),
            node: body.get("node").and_then(Value::as_str).map(str::trim).filter(|n| !n.is_empty()).map(str::to_string),
            strict: body.get("node_strict").and_then(Value::as_bool).unwrap_or(false),
        }
    }
}

/// One item, rendered to an ordinary chat-completions body.
#[derive(Clone, Debug)]
pub struct ItemSpec {
    pub id: String,
    pub body: Value,
    pub key: GateKey,
}

/// A validated submit.
#[derive(Clone, Debug)]
pub struct SubmitSpec {
    pub items: Vec<ItemSpec>,
    pub concurrency: usize,
    pub deadline_secs: u64,
    pub wait_secs: u64,
    /// What the batch row keeps of `defaults`: settings only, no content.
    pub settings: Value,
}

fn field_list(keys: &[&str]) -> String {
    keys.join(", ")
}

fn unknown_field(label: &str, key: &str, allowed: &[&str]) -> Refusal {
    let place = if label.is_empty() { String::new() } else { format!("{label}.") };
    bad("unknown_field", format!("'{place}{key}' is not accepted here; allowed: {}", field_list(allowed)))
}

/// An integer in `lo..=hi`, or the default when absent.
fn uint_in(v: Option<&Value>, name: &str, default: u64, lo: u64, hi: u64, code: &'static str) -> Result<u64, Refusal> {
    match v {
        None | Some(Value::Null) => Ok(default),
        Some(x) => match x.as_u64() {
            Some(n) if (lo..=hi).contains(&n) => Ok(n),
            _ => Err(bad(code, format!("'{name}' must be a whole number from {lo} to {hi}"))),
        },
    }
}

/// One field's type and bounds. `label` names where it sits (`defaults`,
/// `items[2]`) so the refusal says which.
fn check_value(label: &str, key: &str, v: &Value) -> Result<(), Refusal> {
    let at = format!("{label}.{key}");
    let wrong = |what: &str| Err(bad("bad_value", format!("'{at}' must be {what}")));
    match key {
        "model" => match v.as_str() {
            Some(s) if !s.trim().is_empty() && s.len() <= 200 => Ok(()),
            _ => wrong("a model name of 1 to 200 characters"),
        },
        "max_tokens" => match v.as_u64() {
            Some(n) if (1..=1_000_000).contains(&n) => Ok(()),
            _ => wrong("a whole number from 1 to 1000000"),
        },
        "temperature" => match v.as_f64() {
            Some(t) if (0.0..=2.0).contains(&t) => Ok(()),
            _ => wrong("a number from 0 to 2"),
        },
        "system" | "prompt" => match v.as_str() {
            Some(s) if !s.is_empty() => Ok(()),
            _ => wrong("a non-empty string"),
        },
        "messages" => match v.as_array() {
            Some(a) if !a.is_empty() && a.len() <= 512 && a.iter().all(|m| m.get("role").is_some_and(Value::is_string)) => Ok(()),
            _ => wrong("a list of 1 to 512 messages, each an object with a string 'role'"),
        },
        "response_format" | "reasoning" => {
            if v.is_object() {
                Ok(())
            } else {
                wrong("an object")
            }
        }
        "tools" => match v.as_array() {
            Some(a) if a.len() <= 128 => Ok(()),
            _ => wrong("a list of at most 128 tools"),
        },
        "node" => match v.as_str() {
            Some(s) if !s.trim().is_empty() && s.len() <= 128 => Ok(()),
            _ => wrong("a node id of 1 to 128 characters"),
        },
        "node_strict" => {
            if v.is_boolean() {
                Ok(())
            } else {
                wrong("true or false")
            }
        }
        _ => Ok(()),
    }
}

fn present<'a>(o: &'a Map<String, Value>, key: &str) -> Option<&'a Value> {
    o.get(key).filter(|v| !v.is_null())
}

/// What the batch row stores of `defaults`: the settings and which content
/// fields were present, never a message, a system prompt or a schema.
fn stored_settings(defaults: &Map<String, Value>, concurrency: usize) -> Value {
    let mut s = Map::new();
    for k in ["model", "max_tokens", "temperature", "reasoning"] {
        if let Some(v) = present(defaults, k) {
            s.insert(k.to_string(), v.clone());
        }
    }
    for (flag, k) in [("has_system", "system"), ("has_messages", "messages"), ("has_tools", "tools"), ("has_response_format", "response_format")] {
        if present(defaults, k).is_some() {
            s.insert(flag.to_string(), json!(true));
        }
    }
    s.insert("concurrency".to_string(), json!(concurrency));
    Value::Object(s)
}

/// Validate a submit body and render every item to a chat-completions body.
/// `max_items` is the caller's cap (64, or 256 for an Operator on the JWT
/// lane). Nothing outside the listed fields reaches a backend: an unknown
/// field is a 400 naming it.
pub fn render(body: &Value, max_items: usize) -> Result<SubmitSpec, Refusal> {
    let top = body.as_object().ok_or_else(|| bad("body_not_object", "the body must be a JSON object"))?;
    if let Some(k) = top.keys().find(|k| !TOP_KEYS.contains(&k.as_str())) {
        return Err(unknown_field("", k, &TOP_KEYS));
    }
    let concurrency = uint_in(top.get("concurrency"), "concurrency", DEFAULT_CONCURRENCY, 1, MAX_CONCURRENCY, "bad_concurrency")? as usize;
    let deadline_secs = uint_in(top.get("deadline_s"), "deadline_s", DEFAULT_DEADLINE_SECS, 1, MAX_DEADLINE_SECS, "bad_deadline")?;
    let wait_secs = uint_in(top.get("wait"), "wait", DEFAULT_WAIT_SECS, 0, MAX_WAIT_SECS, "bad_wait")?;
    let defaults: Map<String, Value> = match top.get("defaults") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(o)) => o.clone(),
        Some(_) => return Err(bad("bad_value", "'defaults' must be an object")),
    };
    if let Some(k) = defaults.keys().find(|k| !DEFAULT_KEYS.contains(&k.as_str())) {
        return Err(unknown_field("defaults", k, &DEFAULT_KEYS));
    }
    for (k, v) in defaults.iter().filter(|(_, v)| !v.is_null()) {
        check_value("defaults", k, v)?;
    }
    let raw_items = match top.get("items") {
        Some(Value::Array(a)) => a,
        None | Some(Value::Null) => return Err(bad("missing_items", "'items' is required: a list of chat items")),
        Some(_) => return Err(bad("bad_value", "'items' must be a list")),
    };
    if raw_items.is_empty() {
        return Err(bad("no_items", "'items' is empty: send at least one item"));
    }
    if raw_items.len() > max_items {
        return Err(bad("too_many_items", format!("{} items sent; one batch takes at most {max_items}", raw_items.len())));
    }
    let mut seen: HashSet<String> = HashSet::new();
    let mut items = Vec::with_capacity(raw_items.len());
    for (i, raw) in raw_items.iter().enumerate() {
        let label = format!("items[{i}]");
        let o = raw.as_object().ok_or_else(|| bad("bad_value", format!("'{label}' must be an object")))?;
        if let Some(k) = o.keys().find(|k| !ITEM_KEYS.contains(&k.as_str())) {
            return Err(unknown_field(&label, k, &ITEM_KEYS));
        }
        let id = match o.get("id") {
            None | Some(Value::Null) => return Err(bad("missing_item_id", format!("'{label}' has no 'id'"))),
            Some(Value::String(s)) if !s.is_empty() && s.chars().count() <= 128 && !s.chars().any(char::is_control) => s.clone(),
            Some(_) => return Err(bad("bad_item_id", format!("'{label}.id' must be a string of 1 to 128 characters"))),
        };
        if !seen.insert(id.clone()) {
            return Err(bad("duplicate_item_id", format!("'{label}': the id '{id}' is used by another item")));
        }
        for (k, v) in o.iter().filter(|(k, v)| !v.is_null() && k.as_str() != "id") {
            check_value(&label, k, v)?;
        }
        if present(o, "messages").is_some() && present(o, "prompt").is_some() {
            return Err(bad("ambiguous_input", format!("'{label}' has both 'messages' and 'prompt': send one")));
        }
        let mut msgs: Vec<Value> = Vec::new();
        if let Some(sys) = present(o, "system").or_else(|| present(&defaults, "system")) {
            msgs.push(json!({"role": "system", "content": sys}));
        }
        if let Some(p) = present(o, "prompt") {
            msgs.push(json!({"role": "user", "content": p}));
        } else if let Some(Value::Array(m)) = present(o, "messages").or_else(|| present(&defaults, "messages")) {
            msgs.extend(m.iter().cloned());
        } else {
            return Err(bad("missing_messages", format!("'{label}' has no 'messages' or 'prompt', and 'defaults' has no 'messages'")));
        }
        let mut chat = Map::new();
        chat.insert("messages".to_string(), Value::Array(msgs));
        for k in SETTING_KEYS {
            if let Some(v) = present(o, k).or_else(|| present(&defaults, k)) {
                chat.insert(k.to_string(), v.clone());
            }
        }
        for k in ["node", "node_strict"] {
            if let Some(v) = present(o, k) {
                chat.insert(k.to_string(), v.clone());
            }
        }
        let chat = Value::Object(chat);
        let size = chat.to_string().len();
        if size > MAX_ITEM_REQUEST_BYTES {
            return Err(Refusal::new(
                413,
                "item_too_large",
                format!("'{label}' renders to {size} bytes; one item may be at most {MAX_ITEM_REQUEST_BYTES}"),
            ));
        }
        let key = GateKey::of(&chat);
        items.push(ItemSpec { id, body: chat, key });
    }
    Ok(SubmitSpec { items, concurrency, deadline_secs, wait_secs, settings: stored_settings(&defaults, concurrency) })
}

// ───────────────────────────── the gate ─────────────────────────────

/// One lane (a node's backend) a class could serve an item from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lane {
    pub url: String,
    pub backend: String,
    /// The agent's reported slot count; `None` when it reports none.
    pub slots_total: Option<u32>,
    /// The agent's count of open requests, every caller included.
    pub agent_in_flight: u32,
}

/// How many batch items one lane may carry: its slots minus one (one stays
/// free for an interactive caller), one when it has a single slot, and when
/// the slots are unknown eight for a vLLM and one for any other engine.
pub fn lane_cap(backend: &str, slots_total: Option<u32>) -> u32 {
    match slots_total {
        Some(n) if n >= 2 => n - 1,
        Some(1) => 1,
        _ if backend.starts_with("vllm") => VLLM_UNKNOWN_LANE_CAP,
        _ => OTHER_UNKNOWN_LANE_CAP,
    }
}

/// The free room across `lanes`: per lane its cap minus the busier of the
/// agent's count and this gateway's own (never below zero, so one overfull
/// lane does not cancel another's room). An item is released only when it is
/// positive.
pub fn headroom(lanes: &[Lane], local_in_flight: &dyn Fn(&Lane) -> usize) -> i64 {
    lanes
        .iter()
        .map(|l| {
            let busy = i64::from(l.agent_in_flight).max(local_in_flight(l) as i64);
            (i64::from(lane_cap(&l.backend, l.slots_total)) - busy).max(0)
        })
        .sum()
}

/// The distinct lanes of a selection's candidates.
pub fn lanes_of(cands: &[classes::Candidate]) -> Vec<Lane> {
    let mut out: Vec<Lane> = Vec::new();
    for c in cands {
        if out.iter().any(|l| l.url == c.url && l.backend == c.backend) {
            continue;
        }
        out.push(Lane {
            url: c.url.clone(),
            backend: c.backend.clone(),
            slots_total: c.slots.map(|s| s.total).filter(|t| *t > 0),
            agent_in_flight: c.slots.map(|s| s.in_flight).unwrap_or(0),
        });
    }
    out
}

/// The owner to serve next among `owners` (those with an item ready): the
/// lowest pass, the earlier name on a tie. An owner without a pass is at 0.
pub fn pick_owner(owners: &[String], pass: &HashMap<String, u64>) -> Option<usize> {
    owners.iter().enumerate().min_by_key(|(i, o)| (pass.get(*o).copied().unwrap_or(0), *i)).map(|(i, _)| i)
}

/// Charge `owner` one release: its pass rises by a stride that shrinks with
/// its weight, so a weight of two is served twice as often.
pub fn charge(pass: &mut HashMap<String, u64>, owner: &str, weight: u32) {
    *pass.entry(owner.to_string()).or_insert(0) += STRIDE_BASE / u64::from(weight.max(1));
}

// ───────────────────────────── the seam to the single-chat path ─────────────────────────────

/// What one item hands the chat path.
#[derive(Clone, Debug)]
pub struct ExecJob {
    pub body: Value,
    pub actor: UsageActor,
}

/// Who answered, as the item reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServedInfo {
    pub node: String,
    pub backend: String,
    pub model: String,
    pub class: String,
    pub fallback: bool,
}

#[derive(Clone, Debug)]
pub struct ExecOk {
    pub data: Value,
    pub served: ServedInfo,
}

/// A refusal from the chat path, reduced to what an item may keep: the kind,
/// the status, the general public message and the reference. The operator
/// detail (which may carry upstream text) is not kept.
#[derive(Clone, Debug)]
pub struct ExecErr {
    pub kind: String,
    pub status: u16,
    pub message: String,
    pub retry_after: Option<u64>,
    pub reference: String,
}

impl ExecErr {
    fn from_raw(e: &crate::routes::raw_chat::RawChatError) -> ExecErr {
        ExecErr {
            kind: e.kind.to_string(),
            status: e.status.as_u16(),
            message: e.public_message(),
            retry_after: e.retry_after,
            reference: e.reference.clone(),
        }
    }

    fn internal(what: &str) -> ExecErr {
        ExecErr { kind: "internal".into(), status: 500, message: what.to_string(), retry_after: None, reference: String::new() }
    }
}

pub type ExecFuture = Pin<Box<dyn Future<Output = Result<ExecOk, ExecErr>> + Send>>;
pub type ExecFn = Arc<dyn Fn(ExecJob) -> ExecFuture + Send + Sync>;
pub type ProbeFuture = Pin<Box<dyn Future<Output = Option<Vec<Lane>>> + Send>>;
/// The lanes an item with this key could be served from, or `None` when the
/// class cannot be read or refuses (the item is then released and answered
/// with the refusal itself).
pub type ProbeFn = Arc<dyn Fn(GateKey) -> ProbeFuture + Send + Sync>;
pub type InFlightFn = Arc<dyn Fn(&Lane) -> usize + Send + Sync>;

async fn run_chat(state: &AppState, job: ExecJob) -> Result<ExecOk, ExecErr> {
    use crate::routes::raw_chat::{self, Outcome};
    let mut body = job.body;
    match raw_chat::chat_completions_with(state, &mut body, "batch", job.actor, &raw_chat::PinHeaders::default(), |_, _| {}).await {
        Ok(Outcome::Json { data, served }) => Ok(ExecOk {
            data,
            served: ServedInfo {
                node: served.node_id,
                backend: served.backend_type,
                model: served.model,
                class: served.class,
                fallback: served.fallback,
            },
        }),
        Ok(Outcome::Stream { .. }) => {
            Err(ExecErr { kind: "backend_error".into(), status: 502, message: "the backend streamed a non-streaming request".into(), retry_after: None, reference: String::new() })
        }
        Err(e) => Err(ExecErr::from_raw(&e)),
    }
}

async fn probe_lanes(state: &AppState, key: &GateKey) -> Option<Vec<Lane>> {
    let table = classes::load_table(state).await.ok()?;
    let sel = classes::select(&table, key.hint.as_deref(), key.node.as_deref(), key.strict, &|_| false).ok()?;
    Some(lanes_of(&sel.candidates))
}

// ───────────────────────────── what an item answers with ─────────────────────────────

/// The terminal write of one item.
#[derive(Clone, Debug)]
pub struct Ended {
    pub status: &'static str,
    pub result: Option<Value>,
    pub error: Option<Value>,
    pub finish_reason: Option<String>,
    pub prompt_tokens: Option<i32>,
    pub completion_tokens: Option<i32>,
    pub served: Option<ServedInfo>,
    pub elapsed_ms: i64,
}

/// The item error shape: `{code, message, retry_safe}` and, when the chat path
/// gave one, its reference.
pub fn error_json(code: &str, message: &str, retry_safe: bool, reference: Option<&str>) -> Value {
    let mut e = json!({"code": code, "message": message, "retry_safe": retry_safe});
    if let Some(r) = reference.filter(|r| !r.is_empty()) {
        e["ref"] = json!(r);
    }
    e
}

/// A failure worth sending again: the mesh was busy, a node was restarting, a
/// backend timed out or was down. A refusal of the request itself is not.
fn retry_safe_status(status: u16) -> bool {
    status == 408 || status == 429 || status >= 500
}

/// The mesh said "busy" or "restarting": the item goes back to the queue.
fn is_busy(e: &ExecErr) -> bool {
    e.kind == "backend_busy" || e.kind == crate::node_restart::CODE || (e.status == 503 && e.retry_after.is_some())
}

/// How long to hold an item back before its next attempt, or `None` when it
/// has had its [`MAX_ATTEMPTS`] or the answer is not a busy one.
pub fn requeue_delay(e: &ExecErr, attempts: i32) -> Option<Duration> {
    if !is_busy(e) || attempts >= MAX_ATTEMPTS {
        return None;
    }
    Some(Duration::from_secs(e.retry_after.unwrap_or(DEFAULT_RETRY_AFTER_SECS).clamp(1, MAX_RETRY_AFTER_SECS)))
}

pub fn failed_end(e: &ExecErr, attempts: i32, elapsed_ms: i64) -> Ended {
    let (code, message, safe) = if is_busy(e) {
        ("retries_exhausted".to_string(), format!("the mesh was still busy after {attempts} attempts (last answer: {})", e.kind), true)
    } else {
        (e.kind.clone(), e.message.clone(), retry_safe_status(e.status))
    };
    Ended {
        status: "failed",
        result: None,
        error: Some(error_json(&code, &message, safe, Some(&e.reference))),
        finish_reason: None,
        prompt_tokens: None,
        completion_tokens: None,
        served: None,
        elapsed_ms,
    }
}

fn plain_failure(code: &str, message: &str, safe: bool) -> Ended {
    Ended {
        status: "failed",
        result: None,
        error: Some(error_json(code, message, safe, None)),
        finish_reason: None,
        prompt_tokens: None,
        completion_tokens: None,
        served: None,
        elapsed_ms: 0,
    }
}

/// The text of an assistant message's `content`: a string, or the text parts
/// of a list.
fn content_text(c: Option<&Value>) -> Option<String> {
    match c? {
        Value::String(s) => Some(s.clone()),
        Value::Array(parts) => {
            let joined: String = parts.iter().filter_map(|p| p.get("text").and_then(Value::as_str)).collect();
            if joined.is_empty() {
                None
            } else {
                Some(joined)
            }
        }
        _ => None,
    }
}

fn token_count(v: Option<&Value>) -> Option<i32> {
    v.and_then(Value::as_i64).map(|n| n.clamp(0, i64::from(i32::MAX)) as i32)
}

pub fn done_end(ok: ExecOk, elapsed_ms: i64) -> Ended {
    let choice = ok.data.pointer("/choices/0");
    let message = choice.and_then(|c| c.get("message"));
    let text = content_text(message.and_then(|m| m.get("content")));
    let tool_calls = message.and_then(|m| m.get("tool_calls")).filter(|t| !t.is_null()).cloned();
    let finish_reason = choice.and_then(|c| c.get("finish_reason")).and_then(Value::as_str).map(str::to_string);
    let stored = json!({"text": text, "tool_calls": tool_calls});
    if stored.to_string().len() > MAX_RESULT_BYTES {
        let mut e = plain_failure(
            "result_too_large",
            &format!("the answer is over the {MAX_RESULT_BYTES}-byte limit for a stored result; ask for a shorter one"),
            false,
        );
        e.served = Some(ok.served);
        e.elapsed_ms = elapsed_ms;
        return e;
    }
    Ended {
        status: "done",
        result: Some(stored),
        error: None,
        finish_reason,
        prompt_tokens: token_count(ok.data.pointer("/usage/prompt_tokens")),
        completion_tokens: token_count(ok.data.pointer("/usage/completion_tokens")),
        served: Some(ok.served),
        elapsed_ms,
    }
}

// ───────────────────────────── callers ─────────────────────────────

/// Whose rows a read or a cancel may touch.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Who {
    /// An Operator or above on the JWT lane.
    pub all: bool,
    pub owner: Option<Uuid>,
    pub consumer: Option<String>,
}

/// The submitter, as the core needs them. The adapters build it from the
/// credential and nothing in the body can change it.
#[derive(Clone, Debug)]
pub struct Caller {
    /// The account's `user_uuid`; `None` for an unbound service key.
    pub owner_uuid: Option<Uuid>,
    /// The key's name (stored for audit; it is also the owner of an unbound key).
    pub consumer: Option<String>,
    /// A stable text for locks, wait slots and the rate limit.
    pub owner_key: String,
    /// Who usage is charged to: handed to every item.
    pub actor: UsageActor,
    /// The service key whose audit row each item writes (external lane).
    pub audit_consumer: Option<String>,
    pub max_items: usize,
    pub weight: u32,
    pub sees_all: bool,
}

impl Caller {
    pub fn who(&self) -> Who {
        Who { all: self.sees_all, owner: self.owner_uuid, consumer: self.consumer.clone() }
    }
}

// ───────────────────────────── the store ─────────────────────────────

pub(crate) mod store {
    use super::*;

    /// A batch row.
    #[derive(Clone, Debug)]
    pub struct BatchRow {
        pub batch_id: Uuid,
        pub status: String,
        pub defaults: Value,
        pub total: i32,
        pub done: i32,
        pub failed: i32,
        pub cancelled: i32,
        pub cancel_requested: bool,
        pub created_at: chrono::DateTime<chrono::Utc>,
        pub deadline_at: chrono::DateTime<chrono::Utc>,
        pub expires_at: chrono::DateTime<chrono::Utc>,
        pub finished_at: Option<chrono::DateTime<chrono::Utc>>,
    }

    const BATCH_COLS: &str = "batch_id, status, defaults, total, done, failed, cancelled, cancel_requested, created_at, deadline_at, expires_at, finished_at";

    impl BatchRow {
        fn from_row(r: &sqlx::postgres::PgRow) -> Result<Self, sqlx::Error> {
            Ok(Self {
                batch_id: r.try_get("batch_id")?,
                status: r.try_get("status")?,
                defaults: r.try_get("defaults")?,
                total: r.try_get("total")?,
                done: r.try_get("done")?,
                failed: r.try_get("failed")?,
                cancelled: r.try_get("cancelled")?,
                cancel_requested: r.try_get("cancel_requested")?,
                created_at: r.try_get("created_at")?,
                deadline_at: r.try_get("deadline_at")?,
                expires_at: r.try_get("expires_at")?,
                finished_at: r.try_get("finished_at")?,
            })
        }
    }

    /// An item row.
    #[derive(Clone, Debug)]
    pub struct ItemRow {
        pub item_id: String,
        pub status: String,
        pub result: Option<Value>,
        pub error: Option<Value>,
        pub finish_reason: Option<String>,
        pub prompt_tokens: Option<i32>,
        pub completion_tokens: Option<i32>,
        pub node_id: Option<String>,
        pub backend: Option<String>,
        pub model: Option<String>,
        pub class: Option<String>,
        pub fallback: bool,
        pub attempts: i32,
        pub queued_ms: Option<i64>,
        pub elapsed_ms: Option<i64>,
    }

    const ITEM_COLS: &str = "item_id, status, result, error, finish_reason, prompt_tokens, completion_tokens, \
                             node_id, backend, model, class, fallback, attempts, queued_ms, elapsed_ms";

    impl ItemRow {
        fn from_row(r: &sqlx::postgres::PgRow) -> Result<Self, sqlx::Error> {
            Ok(Self {
                item_id: r.try_get("item_id")?,
                status: r.try_get("status")?,
                result: r.try_get("result")?,
                error: r.try_get("error")?,
                finish_reason: r.try_get("finish_reason")?,
                prompt_tokens: r.try_get("prompt_tokens")?,
                completion_tokens: r.try_get("completion_tokens")?,
                node_id: r.try_get("node_id")?,
                backend: r.try_get("backend")?,
                model: r.try_get("model")?,
                class: r.try_get("class")?,
                fallback: r.try_get("fallback")?,
                attempts: r.try_get("attempts")?,
                queued_ms: r.try_get("queued_ms")?,
                elapsed_ms: r.try_get("elapsed_ms")?,
            })
        }
    }

    /// `$2` all, `$3` owner, `$4` consumer: the visibility rule. The owner
    /// must match; a batch with no owner is visible to its consumer alone.
    const VISIBLE: &str = "($2::bool OR (owner_uuid IS NOT DISTINCT FROM $3::uuid AND ($3::uuid IS NOT NULL OR consumer = $4::text)))";

    /// A batch the caller may see, or `None`: the same `None` whether the id
    /// is another caller's or never existed.
    pub async fn load_visible(db: &PgPool, who: &Who, batch_id: Uuid) -> Result<Option<BatchRow>, sqlx::Error> {
        let sql = format!("SELECT {BATCH_COLS} FROM noo_inference_batches WHERE batch_id = $1 AND {VISIBLE}");
        let row = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(batch_id)
            .bind(who.all)
            .bind(who.owner)
            .bind(who.consumer.as_deref())
            .fetch_optional(db)
            .await?;
        row.as_ref().map(BatchRow::from_row).transpose()
    }

    /// `(queued, running)` item counts of a batch.
    pub async fn live_counts(db: &PgPool, batch_id: Uuid) -> Result<(i64, i64), sqlx::Error> {
        let rows: Vec<(String, i64)> =
            sqlx::query_as("SELECT status, count(*)::bigint FROM noo_inference_batch_items WHERE batch_id = $1 GROUP BY status")
                .bind(batch_id)
                .fetch_all(db)
                .await?;
        let n = |s: &str| rows.iter().find(|(k, _)| k == s).map(|(_, c)| *c).unwrap_or(0);
        Ok((n("queued"), n("running")))
    }

    /// A window of a batch's items in submit order, and how many items match.
    pub async fn load_items(db: &PgPool, batch_id: Uuid, finished_only: bool, limit: i64, offset: i64) -> Result<(Vec<ItemRow>, i64), sqlx::Error> {
        let sql = format!(
            "SELECT {ITEM_COLS} FROM noo_inference_batch_items WHERE batch_id = $1 \
             AND ($2::bool = false OR status IN ('done','failed','cancelled')) ORDER BY seq LIMIT $3 OFFSET $4"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(batch_id).bind(finished_only).bind(limit).bind(offset).fetch_all(db).await?;
        let total: i64 = sqlx::query_scalar(
            "SELECT count(*)::bigint FROM noo_inference_batch_items WHERE batch_id = $1 AND ($2::bool = false OR status IN ('done','failed','cancelled'))",
        )
        .bind(batch_id)
        .bind(finished_only)
        .fetch_one(db)
        .await?;
        let items = rows.iter().map(ItemRow::from_row).collect::<Result<Vec<_>, _>>()?;
        Ok((items, total))
    }

    /// `(status, ended items)` of a batch, for the long poll; `None` when gone.
    pub async fn progress(db: &PgPool, batch_id: Uuid) -> Result<Option<(String, i64)>, sqlx::Error> {
        let row: Option<(String, i32, i32, i32)> =
            sqlx::query_as("SELECT status, done, failed, cancelled FROM noo_inference_batches WHERE batch_id = $1")
                .bind(batch_id)
                .fetch_optional(db)
                .await?;
        Ok(row.map(|(s, d, f, c)| (s, i64::from(d) + i64::from(f) + i64::from(c))))
    }

    pub enum Inserted {
        New(Uuid),
        Replay(Uuid),
        Refused(Refusal),
    }

    /// The same-owner match for the counting and idempotency queries
    /// (`$1` owner, `$2` consumer).
    const SAME_OWNER: &str = "owner_uuid IS NOT DISTINCT FROM $1::uuid AND ($1::uuid IS NOT NULL OR consumer = $2::text)";

    async fn replay_of(db: &PgPool, caller: &Caller, key: &str) -> Result<Option<Uuid>, sqlx::Error> {
        let sql = format!(
            "SELECT batch_id FROM noo_inference_batches WHERE {SAME_OWNER} AND idempotency_key = $3 \
             AND created_at > now() - interval '24 hours'"
        );
        sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .bind(caller.owner_uuid)
            .bind(caller.consumer.as_deref())
            .bind(key)
            .fetch_optional(db)
            .await
    }

    /// Count the owner's live batches and unended items, refuse past the
    /// caps, and insert the batch with its items: one transaction under a
    /// per-owner advisory lock, so concurrent submits cannot all read "3 of 4".
    /// The same Idempotency-Key from the same owner within 24 h returns the
    /// batch it made.
    pub async fn insert_batch(db: &PgPool, caller: &Caller, spec: &SubmitSpec, idem: Option<&str>, instance: &str) -> Result<Inserted, sqlx::Error> {
        let mut tx = db.begin().await?;
        let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtext($1))")
            .bind(format!("noo:inference-batch:{}", caller.owner_key))
            .fetch_one(&mut *tx)
            .await?;
        if !locked {
            return Ok(Inserted::Refused(
                Refusal::new(429, "submit_contended", "another submit for this account is in progress; retry in a moment").with_retry_after(1),
            ));
        }
        if let Some(k) = idem {
            // A key older than the window is free again.
            let clear = format!(
                "UPDATE noo_inference_batches SET idempotency_key = NULL WHERE {SAME_OWNER} AND idempotency_key = $3 \
                 AND created_at <= now() - interval '24 hours'"
            );
            sqlx::query(sqlx::AssertSqlSafe(clear)).bind(caller.owner_uuid).bind(caller.consumer.as_deref()).bind(k).execute(&mut *tx).await?;
            let sql = format!(
                "SELECT batch_id FROM noo_inference_batches WHERE {SAME_OWNER} AND idempotency_key = $3 \
                 AND created_at > now() - interval '24 hours'"
            );
            let found: Option<Uuid> = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
                .bind(caller.owner_uuid)
                .bind(caller.consumer.as_deref())
                .bind(k)
                .fetch_optional(&mut *tx)
                .await?;
            if let Some(id) = found {
                return Ok(Inserted::Replay(id));
            }
        }
        let count_sql = format!(
            "SELECT count(*)::bigint, COALESCE(sum(total - done - failed - cancelled), 0)::bigint FROM noo_inference_batches \
             WHERE {SAME_OWNER} AND status IN ('queued','running')"
        );
        let (live, unended): (i64, i64) =
            sqlx::query_as(sqlx::AssertSqlSafe(count_sql)).bind(caller.owner_uuid).bind(caller.consumer.as_deref()).fetch_one(&mut *tx).await?;
        if live >= MAX_LIVE_BATCHES_PER_OWNER {
            return Ok(Inserted::Refused(
                Refusal::new(429, "too_many_batches", format!("{live} batches are already running; at most {MAX_LIVE_BATCHES_PER_OWNER} at once"))
                    .with_retry_after(30),
            ));
        }
        let n = spec.items.len() as i64;
        if unended + n > MAX_QUEUED_ITEMS_PER_OWNER {
            return Ok(Inserted::Refused(
                Refusal::new(
                    429,
                    "too_many_queued_items",
                    format!("{unended} items are still waiting or running and this batch adds {n}; at most {MAX_QUEUED_ITEMS_PER_OWNER} at once"),
                )
                .with_retry_after(30),
            ));
        }
        let batch_id = Uuid::new_v4();
        let inserted = sqlx::query(
            "INSERT INTO noo_inference_batches (batch_id, owner_uuid, consumer, defaults, total, idempotency_key, runner_instance, deadline_at, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, now() + make_interval(secs => $8), now() + make_interval(secs => $8) + interval '24 hours')",
        )
        .bind(batch_id)
        .bind(caller.owner_uuid)
        .bind(caller.consumer.as_deref())
        .bind(&spec.settings)
        .bind(spec.items.len() as i32)
        .bind(idem)
        .bind(instance)
        .bind(spec.deadline_secs as f64)
        .execute(&mut *tx)
        .await;
        match inserted {
            Ok(_) => {}
            Err(sqlx::Error::Database(e)) if e.is_unique_violation() && idem.is_some() => {
                // Another submit with the same key won the race.
                drop(tx);
                return Ok(match replay_of(db, caller, idem.unwrap_or_default()).await? {
                    Some(id) => Inserted::Replay(id),
                    None => Inserted::Refused(Refusal::new(409, "idempotency_conflict", "the Idempotency-Key is in use; retry")),
                });
            }
            Err(e) => return Err(e),
        }
        let seqs: Vec<i32> = (0..spec.items.len() as i32).collect();
        let ids: Vec<String> = spec.items.iter().map(|i| i.id.clone()).collect();
        let reqs: Vec<String> = spec.items.iter().map(|i| i.body.to_string()).collect();
        sqlx::query(
            "INSERT INTO noo_inference_batch_items (batch_id, seq, item_id, request) \
             SELECT $1, t.seq, t.item_id, t.req::jsonb FROM unnest($2::int4[], $3::text[], $4::text[]) AS t(seq, item_id, req)",
        )
        .bind(batch_id)
        .bind(seqs)
        .bind(ids)
        .bind(reqs)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Inserted::New(batch_id))
    }

    /// The batch row says the runner has begun.
    pub async fn mark_running(db: &PgPool, batch_id: Uuid) -> Result<(), sqlx::Error> {
        sqlx::query("UPDATE noo_inference_batches SET status = 'running' WHERE batch_id = $1 AND status = 'queued'").bind(batch_id).execute(db).await?;
        Ok(())
    }

    /// queued -> running for one item; false when it is no longer queued.
    pub async fn start_item(db: &PgPool, batch_id: Uuid, seq: i32, queued_ms: i64) -> Result<bool, sqlx::Error> {
        let r = sqlx::query(
            "UPDATE noo_inference_batch_items SET status = 'running', attempts = attempts + 1, queued_ms = COALESCE(queued_ms, $3) \
             WHERE batch_id = $1 AND seq = $2 AND status = 'queued'",
        )
        .bind(batch_id)
        .bind(seq)
        .bind(queued_ms)
        .execute(db)
        .await?;
        Ok(r.rows_affected() > 0)
    }

    /// running -> queued (a busy answer); false when the item is no longer running.
    pub async fn requeue_item(db: &PgPool, batch_id: Uuid, seq: i32) -> Result<bool, sqlx::Error> {
        let r = sqlx::query("UPDATE noo_inference_batch_items SET status = 'queued' WHERE batch_id = $1 AND seq = $2 AND status = 'running'")
            .bind(batch_id)
            .bind(seq)
            .execute(db)
            .await?;
        Ok(r.rows_affected() > 0)
    }

    const FINALIZE: &str = "UPDATE noo_inference_batches SET \
        status = CASE WHEN cancel_requested THEN 'cancelled' WHEN failed = 0 AND cancelled = 0 THEN 'completed' ELSE 'partial' END, \
        finished_at = now(), expires_at = now() + make_interval(secs => $2) \
        WHERE batch_id = $1 AND status IN ('queued','running') AND done + failed + cancelled >= total";

    /// Add to the batch's counters and end it when every item has ended.
    async fn settle(tx: &mut sqlx::PgConnection, batch_id: Uuid, done: i32, failed: i32, cancelled: i32) -> Result<bool, sqlx::Error> {
        sqlx::query("UPDATE noo_inference_batches SET done = done + $2, failed = failed + $3, cancelled = cancelled + $4 WHERE batch_id = $1")
            .bind(batch_id)
            .bind(done)
            .bind(failed)
            .bind(cancelled)
            .execute(&mut *tx)
            .await?;
        let ended = sqlx::query(FINALIZE).bind(batch_id).bind(RESULT_TTL.as_secs() as f64).execute(&mut *tx).await?.rows_affected() > 0;
        Ok(ended)
    }

    /// The terminal write of one item. Conditional on the item still being
    /// live, so a late runner cannot overwrite a cancel; false when it lost.
    pub async fn finish_item(db: &PgPool, batch_id: Uuid, seq: i32, end: &Ended) -> Result<bool, sqlx::Error> {
        let mut tx = db.begin().await?;
        let served = end.served.as_ref();
        let r = sqlx::query(
            "UPDATE noo_inference_batch_items SET status = $3, result = $4, error = $5, finish_reason = $6, prompt_tokens = $7, \
             completion_tokens = $8, node_id = $9, backend = $10, model = $11, class = $12, fallback = $13, elapsed_ms = $14, request = NULL \
             WHERE batch_id = $1 AND seq = $2 AND status IN ('queued','running')",
        )
        .bind(batch_id)
        .bind(seq)
        .bind(end.status)
        .bind(end.result.as_ref())
        .bind(end.error.as_ref())
        .bind(end.finish_reason.as_deref())
        .bind(end.prompt_tokens)
        .bind(end.completion_tokens)
        .bind(served.map(|s| s.node.as_str()))
        .bind(served.map(|s| s.backend.as_str()))
        .bind(served.map(|s| s.model.as_str()))
        .bind(served.map(|s| s.class.as_str()))
        .bind(served.is_some_and(|s| s.fallback))
        .bind(end.elapsed_ms)
        .execute(&mut *tx)
        .await?;
        if r.rows_affected() == 0 {
            tx.rollback().await?;
            return Ok(false);
        }
        let (done, failed) = if end.status == "done" { (1, 0) } else { (0, 1) };
        settle(&mut tx, batch_id, done, failed, 0).await?;
        tx.commit().await?;
        Ok(true)
    }

    /// End every live item of a batch (or just `seqs`) with one status and
    /// error: a cancel, a deadline, a lost runner. Returns how many ended.
    pub async fn end_live_items(db: &PgPool, batch_id: Uuid, status: &str, error: &Value, seqs: Option<&[i32]>) -> Result<u64, sqlx::Error> {
        let mut tx = db.begin().await?;
        let r = sqlx::query(
            "UPDATE noo_inference_batch_items SET status = $2, error = $3, request = NULL \
             WHERE batch_id = $1 AND status IN ('queued','running') AND ($4::int4[] IS NULL OR seq = ANY($4))",
        )
        .bind(batch_id)
        .bind(status)
        .bind(error)
        .bind(seqs)
        .execute(&mut *tx)
        .await?;
        let n = r.rows_affected();
        if n > 0 {
            let (failed, cancelled) = if status == "cancelled" { (0, n as i32) } else { (n as i32, 0) };
            settle(&mut tx, batch_id, 0, failed, cancelled).await?;
        }
        tx.commit().await?;
        Ok(n)
    }

    /// Ask for a cancel: the runner reads the flag on its next tick.
    pub async fn request_cancel(db: &PgPool, batch_id: Uuid) -> Result<(), sqlx::Error> {
        sqlx::query("UPDATE noo_inference_batches SET cancel_requested = true WHERE batch_id = $1 AND status IN ('queued','running')")
            .bind(batch_id)
            .execute(db)
            .await?;
        Ok(())
    }

    /// Of `ids` (a runner's live batches): those whose row says cancel, has
    /// ended, or is gone (an erase).
    pub async fn gone_or_cancelled(db: &PgPool, ids: &[Uuid]) -> Result<Vec<Uuid>, sqlx::Error> {
        sqlx::query_scalar(
            "SELECT x FROM unnest($1::uuid[]) AS x WHERE NOT EXISTS (SELECT 1 FROM noo_inference_batches b \
             WHERE b.batch_id = x AND NOT b.cancel_requested AND b.status IN ('queued','running'))",
        )
        .bind(ids)
        .fetch_all(db)
        .await
    }

    pub async fn heartbeat(db: &PgPool, ids: &[Uuid]) -> Result<(), sqlx::Error> {
        sqlx::query("UPDATE noo_inference_batches SET heartbeat_at = now() WHERE batch_id = ANY($1) AND status IN ('queued','running')")
            .bind(ids)
            .execute(db)
            .await?;
        Ok(())
    }

    /// Live batches of `instance` created before `before` (the boot reconcile).
    pub async fn live_of_instance(db: &PgPool, instance: &str, before: chrono::DateTime<chrono::Utc>) -> Result<Vec<Uuid>, sqlx::Error> {
        sqlx::query_scalar(
            "SELECT batch_id FROM noo_inference_batches WHERE status IN ('queued','running') AND runner_instance = $1 AND created_at < $2",
        )
        .bind(instance)
        .bind(before)
        .fetch_all(db)
        .await
    }

    /// Live batches whose runner stopped reporting.
    pub async fn live_stale(db: &PgPool) -> Result<Vec<Uuid>, sqlx::Error> {
        sqlx::query_scalar(
            "SELECT batch_id FROM noo_inference_batches WHERE status IN ('queued','running') \
             AND heartbeat_at < now() - make_interval(secs => $1)",
        )
        .bind(STALE_HEARTBEAT_SECS)
        .fetch_all(db)
        .await
    }

    /// The live batches of an account (an erase stops them first).
    pub async fn live_of_account(db: &PgPool, username: &str) -> Result<Vec<Uuid>, sqlx::Error> {
        sqlx::query_scalar(
            "SELECT batch_id FROM noo_inference_batches WHERE status IN ('queued','running') \
             AND owner_uuid = (SELECT user_uuid FROM noo_users WHERE username = $1)",
        )
        .bind(username)
        .fetch_all(db)
        .await
    }

    /// Past the TTL a finished batch's payloads are cleared and the batch is
    /// `expired` (its id still answers); a day later the tombstone goes.
    /// Returns `(expired, purged)`.
    pub async fn expire(db: &PgPool) -> Result<(u64, u64), sqlx::Error> {
        let mut tx = db.begin().await?;
        let ids: Vec<Uuid> = sqlx::query_scalar(
            "UPDATE noo_inference_batches SET status = 'expired', idempotency_key = NULL, defaults = '{}'::jsonb \
             WHERE status IN ('completed','partial','cancelled') AND expires_at < now() RETURNING batch_id",
        )
        .fetch_all(&mut *tx)
        .await?;
        if !ids.is_empty() {
            sqlx::query("UPDATE noo_inference_batch_items SET request = NULL, result = NULL, error = NULL WHERE batch_id = ANY($1)")
                .bind(&ids)
                .execute(&mut *tx)
                .await?;
        }
        let purged = sqlx::query("DELETE FROM noo_inference_batches WHERE status = 'expired' AND expires_at < now() - interval '1 day'")
            .execute(&mut *tx)
            .await?
            .rows_affected();
        tx.commit().await?;
        Ok((ids.len() as u64, purged))
    }
}

// ───────────────────────────── the engine ─────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IState {
    Queued,
    Running,
    Ended,
}

struct ItemRun {
    key: GateKey,
    body: Value,
    state: IState,
    attempts: i32,
    not_before: Option<Instant>,
    abort: Option<AbortHandle>,
}

/// A batch the runner holds in memory: the rendered items (so a release needs
/// no read), the submitter's identity and the bounds.
pub struct BatchRun {
    batch_id: Uuid,
    owner: String,
    weight: u32,
    concurrency: usize,
    deadline: Instant,
    accepted: Instant,
    actor: UsageActor,
    audit_consumer: Option<String>,
    items: Vec<ItemRun>,
    running: usize,
    marked_running: bool,
}

impl BatchRun {
    pub fn new(batch_id: Uuid, caller: &Caller, spec: &SubmitSpec) -> BatchRun {
        let now = Instant::now();
        BatchRun {
            batch_id,
            owner: caller.owner_key.clone(),
            weight: caller.weight,
            concurrency: spec.concurrency,
            deadline: now + Duration::from_secs(spec.deadline_secs),
            accepted: now,
            actor: caller.actor.clone(),
            audit_consumer: caller.audit_consumer.clone(),
            items: spec
                .items
                .iter()
                .map(|i| ItemRun { key: i.key.clone(), body: i.body.clone(), state: IState::Queued, attempts: 0, not_before: None, abort: None })
                .collect(),
            running: 0,
            marked_running: false,
        }
    }

    /// The first queued item that may be released now and is not skipped.
    fn first_eligible(&self, now: Instant, skipped: &HashSet<(String, GateKey)>) -> Option<usize> {
        self.items.iter().position(|it| {
            it.state == IState::Queued && it.not_before.is_none_or(|t| t <= now) && !skipped.contains(&(self.owner.clone(), it.key.clone()))
        })
    }

    fn all_ended(&self) -> bool {
        self.items.iter().all(|i| i.state == IState::Ended)
    }
}

#[derive(Default)]
struct Inner {
    batches: Vec<BatchRun>,
    pass: HashMap<String, u64>,
}

impl Inner {
    fn running_total(&self) -> usize {
        self.batches.iter().map(|b| b.running).sum()
    }

    /// Drop a batch from memory; its owner's pass goes with its last batch.
    fn remove(&mut self, batch_id: Uuid) -> Option<BatchRun> {
        let at = self.batches.iter().position(|b| b.batch_id == batch_id)?;
        let run = self.batches.remove(at);
        if !self.batches.iter().any(|b| b.owner == run.owner) {
            self.pass.remove(&run.owner);
        }
        Some(run)
    }
}

struct Pick {
    batch_id: Uuid,
    seq: usize,
    owner: String,
    key: GateKey,
}

struct Claimed {
    batch_id: Uuid,
    seq: usize,
    job: ExecJob,
    queued_ms: i64,
    first: bool,
}

/// Aborts its task when dropped, so aborting an item's task also stops the
/// chat call it is awaiting (a dropped `JoinHandle` would only detach it).
struct AbortOnDrop(AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The runner: the gate and the item tasks of this gateway process.
pub struct Engine {
    db: PgPool,
    instance: String,
    slots: usize,
    exec: ExecFn,
    probe: ProbeFn,
    in_flight: InFlightFn,
    wake: Notify,
    inner: Mutex<Inner>,
}

static ENGINE: OnceLock<Arc<Engine>> = OnceLock::new();

/// The process's engine, once [`spawn`] has made it.
pub fn engine() -> Option<&'static Arc<Engine>> {
    ENGINE.get()
}

impl Engine {
    pub fn new(db: PgPool, instance: String, slots: usize, exec: ExecFn, probe: ProbeFn, in_flight: InFlightFn) -> Arc<Engine> {
        Arc::new(Engine { db, instance, slots, exec, probe, in_flight, wake: Notify::new(), inner: Mutex::new(Inner::default()) })
    }

    fn production(state: Arc<AppState>) -> Arc<Engine> {
        let slots = state.config.inference.batch_slots();
        let exec_state = state.clone();
        let exec: ExecFn = Arc::new(move |job: ExecJob| {
            let st = exec_state.clone();
            Box::pin(async move { run_chat(&st, job).await }) as ExecFuture
        });
        let probe_state = state.clone();
        let probe: ProbeFn = Arc::new(move |key: GateKey| {
            let st = probe_state.clone();
            Box::pin(async move { probe_lanes(&st, &key).await }) as ProbeFuture
        });
        let in_flight: InFlightFn = Arc::new(|l: &Lane| classes::in_flight(&l.url, &l.backend));
        Engine::new(state.db.clone(), crate::ops::instance_id().to_string(), slots, exec, probe, in_flight)
    }

    pub fn db(&self) -> &PgPool {
        &self.db
    }

    pub fn instance(&self) -> &str {
        &self.instance
    }

    pub fn slots(&self) -> usize {
        self.slots
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Wake the gate now (a submit, a cancel, an item that ended).
    pub fn nudge(&self) {
        self.wake.notify_one();
    }

    /// Hand a stored batch to the runner.
    pub fn admit(&self, run: BatchRun) {
        {
            let mut inner = self.lock();
            let floor = inner.pass.values().min().copied().unwrap_or(0);
            inner.pass.entry(run.owner.clone()).or_insert(floor);
            inner.batches.push(run);
        }
        self.nudge();
    }

    /// The batches this process is running.
    pub fn live_ids(&self) -> Vec<Uuid> {
        self.lock().batches.iter().map(|b| b.batch_id).collect()
    }

    /// Start the gate's loop. A panic in one tick is logged and the loop goes on.
    pub fn start_loop(self: &Arc<Self>) {
        let eng = self.clone();
        tokio::spawn(async move {
            loop {
                let tick = tokio::spawn({
                    let e = eng.clone();
                    async move { e.tick().await }
                });
                if let Err(join) = tick.await {
                    if join.is_panic() {
                        tracing::error!("inference_batch_tick_panicked");
                    }
                }
                tokio::select! {
                    _ = eng.wake.notified() => {}
                    _ = tokio::time::sleep(TICK) => {}
                }
            }
        });
    }

    /// One pass of the gate: cancels, deadlines, releases.
    pub async fn tick(self: &Arc<Self>) {
        self.apply_cancels().await;
        self.apply_deadlines().await;
        self.release().await;
    }

    async fn apply_cancels(self: &Arc<Self>) {
        let ids = self.live_ids();
        if ids.is_empty() {
            return;
        }
        match store::gone_or_cancelled(&self.db, &ids).await {
            Ok(stop) => {
                for id in stop {
                    self.cancel_local(id).await;
                }
            }
            Err(e) => tracing::warn!(error = %e, "inference_batch_cancel_poll_failed"),
        }
    }

    /// Stop a batch here: abort its running item tasks (dropping their
    /// backend connections and tickets) and end what is left as cancelled.
    pub async fn cancel_local(self: &Arc<Self>, batch_id: Uuid) {
        let handles: Vec<AbortHandle> = {
            let mut inner = self.lock();
            match inner.remove(batch_id) {
                Some(run) => run.items.into_iter().filter_map(|i| i.abort).collect(),
                None => Vec::new(),
            }
        };
        for h in handles {
            h.abort();
        }
        let err = error_json("cancelled", "the batch was cancelled before this item finished", false, None);
        if let Err(e) = store::end_live_items(&self.db, batch_id, "cancelled", &err, None).await {
            tracing::warn!(batch = %batch_id, error = %e, "inference_batch_cancel_write_failed");
        }
        crate::wait::batch_changed().notify_waiters();
    }

    /// Stop batches without writing anything (their rows are being erased).
    pub fn forget(&self, ids: &[Uuid]) {
        let handles: Vec<AbortHandle> = {
            let mut inner = self.lock();
            ids.iter().filter_map(|id| inner.remove(*id)).flat_map(|run| run.items.into_iter().filter_map(|i| i.abort)).collect()
        };
        for h in handles {
            h.abort();
        }
    }

    /// Items not started by the batch deadline end `failed {deadline}`.
    async fn apply_deadlines(self: &Arc<Self>) {
        let now = Instant::now();
        let due: Vec<(Uuid, Vec<i32>)> = {
            let mut inner = self.lock();
            let mut due = Vec::new();
            let mut emptied = Vec::new();
            for b in inner.batches.iter_mut().filter(|b| now >= b.deadline) {
                let seqs: Vec<i32> = b
                    .items
                    .iter_mut()
                    .enumerate()
                    .filter(|(_, it)| it.state == IState::Queued)
                    .map(|(i, it)| {
                        it.state = IState::Ended;
                        i as i32
                    })
                    .collect();
                if !seqs.is_empty() {
                    due.push((b.batch_id, seqs));
                }
                if b.all_ended() {
                    emptied.push(b.batch_id);
                }
            }
            for id in emptied {
                inner.remove(id);
            }
            due
        };
        for (id, seqs) in due {
            let err = error_json("deadline", "the batch deadline passed before this item started", true, None);
            if let Err(e) = store::end_live_items(&self.db, id, "failed", &err, Some(seqs.as_slice())).await {
                tracing::warn!(batch = %id, error = %e, "inference_batch_deadline_write_failed");
            }
            crate::wait::batch_changed().notify_waiters();
        }
    }

    /// The next item to release, or `None`: global slots free, an owner by
    /// weighted round robin, a batch with room under its own bound.
    fn pick(&self, skipped: &HashSet<(String, GateKey)>) -> Option<Pick> {
        let now = Instant::now();
        let inner = self.lock();
        if inner.running_total() >= self.slots {
            return None;
        }
        let mut ready: BTreeSet<String> = BTreeSet::new();
        for b in inner.batches.iter().filter(|b| b.running < b.concurrency) {
            if b.first_eligible(now, skipped).is_some() {
                ready.insert(b.owner.clone());
            }
        }
        let owners: Vec<String> = ready.into_iter().collect();
        let owner = owners.get(pick_owner(&owners, &inner.pass)?)?;
        for b in inner.batches.iter().filter(|b| &b.owner == owner && b.running < b.concurrency) {
            if let Some(seq) = b.first_eligible(now, skipped) {
                return Some(Pick { batch_id: b.batch_id, seq, owner: owner.clone(), key: b.items[seq].key.clone() });
            }
        }
        None
    }

    /// Reserve the picked item: it is `Running` from here, in memory.
    fn claim(&self, pick: &Pick) -> Option<Claimed> {
        let mut inner = self.lock();
        if inner.running_total() >= self.slots {
            return None;
        }
        let b = inner.batches.iter_mut().find(|b| b.batch_id == pick.batch_id)?;
        if b.running >= b.concurrency || b.items.get(pick.seq)?.state != IState::Queued {
            return None;
        }
        let first = !b.marked_running;
        b.marked_running = true;
        let job = ExecJob { body: b.items[pick.seq].body.clone(), actor: b.actor.clone() };
        let queued_ms = b.accepted.elapsed().as_millis().min(i64::MAX as u128) as i64;
        let it = &mut b.items[pick.seq];
        it.state = IState::Running;
        it.attempts += 1;
        it.not_before = None;
        b.running += 1;
        let weight = b.weight;
        charge(&mut inner.pass, &pick.owner, weight);
        Some(Claimed { batch_id: pick.batch_id, seq: pick.seq, job, queued_ms, first })
    }

    /// Put a claimed item back (the database refused or failed the start).
    fn unclaim(&self, batch_id: Uuid, seq: usize, ended: bool) {
        let mut inner = self.lock();
        let mut drop_batch = false;
        if let Some(b) = inner.batches.iter_mut().find(|b| b.batch_id == batch_id) {
            if let Some(it) = b.items.get_mut(seq) {
                if it.state == IState::Running {
                    b.running = b.running.saturating_sub(1);
                }
                it.attempts -= 1;
                if ended {
                    it.state = IState::Ended;
                } else {
                    it.state = IState::Queued;
                    it.not_before = Some(Instant::now() + TICK);
                }
            }
            drop_batch = b.all_ended();
        }
        if drop_batch {
            inner.remove(batch_id);
        }
    }

    /// Release items one at a time while there is room.
    async fn release(self: &Arc<Self>) {
        let mut probes: HashMap<GateKey, Option<Vec<Lane>>> = HashMap::new();
        let mut skipped: HashSet<(String, GateKey)> = HashSet::new();
        loop {
            let Some(pick) = self.pick(&skipped) else { return };
            let lanes = match probes.get(&pick.key) {
                Some(l) => l.clone(),
                None => {
                    let l = (self.probe)(pick.key.clone()).await;
                    probes.insert(pick.key.clone(), l.clone());
                    l
                }
            };
            if let Some(l) = &lanes {
                if headroom(l, &*self.in_flight) <= 0 {
                    skipped.insert((pick.owner.clone(), pick.key.clone()));
                    continue;
                }
            }
            let before = lanes.as_ref().map(|l| self.lanes_in_flight(l));
            let Some(claimed) = self.claim(&pick) else { continue };
            if !self.start(claimed).await {
                continue;
            }
            self.pace(lanes.as_deref(), before).await;
        }
    }

    fn lanes_in_flight(&self, lanes: &[Lane]) -> usize {
        lanes.iter().map(|l| (self.in_flight)(l)).sum()
    }

    /// Wait for the released item's first attempt to show in the in-flight
    /// count of its lanes, or [`RELEASE_PACING`].
    async fn pace(&self, lanes: Option<&[Lane]>, before: Option<usize>) {
        let (Some(lanes), Some(before)) = (lanes, before) else { return };
        let until = Instant::now() + RELEASE_PACING;
        while self.lanes_in_flight(lanes) <= before && Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// The database start, then the item task. False when the item did not start.
    async fn start(self: &Arc<Self>, c: Claimed) -> bool {
        let (batch_id, seq) = (c.batch_id, c.seq);
        match store::start_item(&self.db, batch_id, seq as i32, c.queued_ms).await {
            Ok(true) => {}
            Ok(false) => {
                self.unclaim(batch_id, seq, true);
                return false;
            }
            Err(e) => {
                tracing::warn!(batch = %batch_id, error = %e, "inference_batch_start_failed");
                self.unclaim(batch_id, seq, false);
                return false;
            }
        }
        if c.first {
            if let Err(e) = store::mark_running(&self.db, batch_id).await {
                tracing::warn!(batch = %batch_id, error = %e, "inference_batch_mark_running_failed");
            }
        }
        let eng = self.clone();
        let began = Instant::now();
        let job = c.job;
        let handle = tokio::spawn(async move {
            let inner = tokio::spawn((eng.exec)(job));
            let _guard = AbortOnDrop(inner.abort_handle());
            let res = match inner.await {
                Ok(r) => r,
                Err(j) if j.is_panic() => Err(ExecErr::internal("the item's chat call panicked")),
                Err(_) => Err(ExecErr::internal("the item's chat call was stopped")),
            };
            eng.complete(batch_id, seq, res, began.elapsed()).await;
        });
        let mut inner = self.lock();
        if let Some(it) = inner.batches.iter_mut().find(|b| b.batch_id == batch_id).and_then(|b| b.items.get_mut(seq)) {
            if it.state == IState::Running {
                it.abort = Some(handle.abort_handle());
            }
        }
        true
    }

    /// An item's chat call answered: end it, or put it back after a busy answer.
    async fn complete(self: &Arc<Self>, batch_id: Uuid, seq: usize, res: Result<ExecOk, ExecErr>, took: Duration) {
        let (attempts, audit) = {
            let inner = self.lock();
            let Some(b) = inner.batches.iter().find(|b| b.batch_id == batch_id) else { return };
            let Some(it) = b.items.get(seq) else { return };
            (it.attempts, b.audit_consumer.clone())
        };
        let elapsed_ms = took.as_millis().min(i64::MAX as u128) as i64;
        let end = match res {
            Ok(ok) => done_end(ok, elapsed_ms),
            Err(e) => {
                if let Some(delay) = requeue_delay(&e, attempts) {
                    self.requeue(batch_id, seq, delay).await;
                    return;
                }
                tracing::info!(batch = %batch_id, seq, code = %e.kind, status = e.status, reference = %e.reference, "inference_batch_item_failed");
                failed_end(&e, attempts, elapsed_ms)
            }
        };
        let applied = match store::finish_item(&self.db, batch_id, seq as i32, &end).await {
            Ok(applied) => applied,
            Err(e) => {
                tracing::warn!(batch = %batch_id, seq, error = %e, "inference_batch_finish_failed");
                false
            }
        };
        if applied {
            if let Some(consumer) = audit {
                self.audit_item(consumer, &end);
            }
        }
        self.mark_ended(batch_id, seq);
        crate::wait::batch_changed().notify_waiters();
        self.nudge();
    }

    /// One external-surface audit row per item that ran a request, as the
    /// single route writes: model, backend, the usage units and the status,
    /// with the failure's code and reference (never its detail).
    fn audit_item(&self, consumer: String, end: &Ended) {
        let ok = end.status == "done";
        let code = end.error.as_ref().and_then(|e| e.get("code")).and_then(Value::as_str).map(str::to_string);
        let reference = end.error.as_ref().and_then(|e| e.get("ref")).and_then(Value::as_str).map(str::to_string);
        let units = ok.then(|| json!({"prompt_tokens": end.prompt_tokens, "completion_tokens": end.completion_tokens}));
        tokio::spawn(crate::service_keys::record_external_request(
            self.db.clone(),
            consumer,
            "/api/external/inference/batches",
            Some("batch_item".to_string()),
            end.served.as_ref().map(|s| s.model.clone()),
            end.served.as_ref().map(|s| s.backend.clone()),
            units,
            if ok { 200 } else { 502 },
            end.elapsed_ms,
            reference,
            code,
        ));
    }

    async fn requeue(self: &Arc<Self>, batch_id: Uuid, seq: usize, delay: Duration) {
        match store::requeue_item(&self.db, batch_id, seq as i32).await {
            Ok(true) => {
                let mut inner = self.lock();
                if let Some(b) = inner.batches.iter_mut().find(|b| b.batch_id == batch_id) {
                    if let Some(it) = b.items.get_mut(seq) {
                        if it.state == IState::Running {
                            it.state = IState::Queued;
                            it.not_before = Some(Instant::now() + delay);
                            it.abort = None;
                            b.running = b.running.saturating_sub(1);
                        }
                    }
                }
                drop(inner);
                self.nudge();
            }
            // Cancelled or ended meanwhile: nothing to put back.
            Ok(false) => {
                self.mark_ended(batch_id, seq);
                self.nudge();
            }
            Err(e) => {
                tracing::warn!(batch = %batch_id, seq, error = %e, "inference_batch_requeue_failed");
                self.mark_ended(batch_id, seq);
            }
        }
    }

    /// The item is over in memory; a batch with every item over leaves it.
    fn mark_ended(&self, batch_id: Uuid, seq: usize) {
        let mut inner = self.lock();
        let mut finished = false;
        if let Some(b) = inner.batches.iter_mut().find(|b| b.batch_id == batch_id) {
            if let Some(it) = b.items.get_mut(seq) {
                if it.state == IState::Running {
                    b.running = b.running.saturating_sub(1);
                }
                it.state = IState::Ended;
                it.abort = None;
            }
            finished = b.all_ended();
        }
        if finished {
            inner.remove(batch_id);
        }
    }
}

// ───────────────────────────── the public core ─────────────────────────────

#[derive(Debug)]
pub enum SubmitError {
    Refused(Refusal),
    Db(sqlx::Error),
}

impl From<sqlx::Error> for SubmitError {
    fn from(e: sqlx::Error) -> Self {
        SubmitError::Db(e)
    }
}

/// A batch the submit answers about, and whether it was an earlier submit's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Submitted {
    pub batch_id: Uuid,
    pub replay: bool,
}

/// Store a validated submit and hand it to the runner.
pub async fn submit(eng: &Arc<Engine>, caller: &Caller, spec: &SubmitSpec, idem: Option<&str>) -> Result<Submitted, SubmitError> {
    if eng.slots() == 0 {
        return Err(SubmitError::Refused(Refusal::new(
            503,
            "batch_disabled",
            "batch inference is off on this gateway (inference.batch_slots is 0)",
        )));
    }
    match store::insert_batch(eng.db(), caller, spec, idem, eng.instance()).await? {
        store::Inserted::New(batch_id) => {
            eng.admit(BatchRun::new(batch_id, caller, spec));
            Ok(Submitted { batch_id, replay: false })
        }
        store::Inserted::Replay(batch_id) => Ok(Submitted { batch_id, replay: true }),
        store::Inserted::Refused(r) => Err(SubmitError::Refused(r)),
    }
}

/// Where a page of items starts and how long it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Page {
    pub limit: i64,
    pub offset: i64,
}

impl Page {
    pub fn new(limit: Option<i64>, offset: Option<i64>) -> Page {
        Page { limit: limit.unwrap_or(DEFAULT_PAGE).clamp(1, MAX_PAGE), offset: offset.unwrap_or(0).max(0) }
    }

    /// Every item of the largest batch.
    pub fn all() -> Page {
        Page { limit: MAX_ITEMS_OPERATOR as i64, offset: 0 }
    }
}

fn item_json(r: &store::ItemRow) -> Value {
    let part = |k: &str| r.result.as_ref().and_then(|v| v.get(k)).cloned().unwrap_or(Value::Null);
    let usage = if r.prompt_tokens.is_some() || r.completion_tokens.is_some() {
        json!({"prompt_tokens": r.prompt_tokens, "completion_tokens": r.completion_tokens})
    } else {
        Value::Null
    };
    let served = if r.node_id.is_some() || r.backend.is_some() || r.model.is_some() {
        json!({"node": r.node_id, "backend": r.backend, "model": r.model, "class": r.class, "fallback": r.fallback})
    } else {
        Value::Null
    };
    json!({
        "id": r.item_id,
        "state": r.status,
        "text": part("text"),
        "tool_calls": part("tool_calls"),
        "finish_reason": r.finish_reason,
        "usage": usage,
        "served": served,
        "queued_ms": r.queued_ms,
        "elapsed_ms": r.elapsed_ms,
        "attempts": r.attempts,
        "error": r.error.clone().unwrap_or(Value::Null),
    })
}

/// The batch as the API shows it. `base` is the lane's collection path (the
/// handle is `<base>/<batch_id>`); `finished_only` lists only the items that
/// ended (the handle a submit answers with).
pub async fn view(db: &PgPool, row: &store::BatchRow, base: &str, page: Page, finished_only: bool) -> Result<Value, sqlx::Error> {
    let (queued, running) = store::live_counts(db, row.batch_id).await?;
    let (rows, matching) = store::load_items(db, row.batch_id, finished_only, page.limit, page.offset).await?;
    let returned = rows.len() as i64;
    let truncated = page.offset + returned < matching;
    let mut v = json!({
        "batch_id": row.batch_id,
        "status": row.status,
        "path": format!("{base}/{}", row.batch_id),
        "counts": {
            "total": row.total, "done": row.done, "failed": row.failed, "cancelled": row.cancelled,
            "queued": queued, "running": running,
        },
        "cancel_requested": row.cancel_requested,
        "created_at": row.created_at,
        "deadline_at": row.deadline_at,
        "finished_at": row.finished_at,
        "expires_at": row.expires_at,
        "defaults": row.defaults,
        "items": rows.iter().map(item_json).collect::<Vec<_>>(),
        "truncated": truncated,
        "returned": returned,
        "total": matching,
    });
    if truncated {
        v["next"] = json!({"offset": page.offset + returned});
    }
    Ok(v)
}

/// Whether the caller may see this batch (a cheap read, for before a wait).
pub async fn visible(db: &PgPool, who: &Who, batch_id: Uuid) -> Result<bool, sqlx::Error> {
    Ok(store::load_visible(db, who, batch_id).await?.is_some())
}

/// Read a batch the caller may see: whether it has ended, and its view.
/// `None` when it is not theirs or never existed (the same answer).
pub async fn read(db: &PgPool, who: &Who, batch_id: Uuid, base: &str, page: Page, finished_only: bool) -> Result<Option<(bool, Value)>, sqlx::Error> {
    let Some(row) = store::load_visible(db, who, batch_id).await? else { return Ok(None) };
    let v = view(db, &row, base, page, finished_only).await?;
    Ok(Some((is_ended(&row.status), v)))
}

/// Hold the call until the batch ends or, with `after_done`, until more items
/// than that have ended; at most `secs` (never over [`MAX_WAIT_SECS`]). The
/// wake is the batch notify; another gateway instance's change is found on
/// the half-second fallback read.
pub async fn wait_progress(db: &PgPool, batch_id: Uuid, secs: u64, after_done: Option<i64>) -> Result<(), sqlx::Error> {
    let max = Duration::from_secs(secs.min(MAX_WAIT_SECS));
    let fetch = move || store::progress(db, batch_id);
    let done = move |p: &Option<(String, i64)>| match p {
        None => true,
        Some((status, ended)) => is_ended(status) || after_done.is_some_and(|a| *ended > a),
    };
    crate::wait::wait_until(fetch, done, max, Duration::from_millis(500), crate::wait::batch_changed()).await?;
    Ok(())
}

/// What a cancel found.
#[derive(Debug, PartialEq, Eq)]
pub enum Cancelled {
    /// The flag is set; the runner is ending the batch.
    Requested,
    /// The batch had already ended.
    AlreadyEnded,
}

/// Ask for a cancel of a batch the caller may see; `None` when it may not.
pub async fn cancel(eng: &Arc<Engine>, who: &Who, batch_id: Uuid) -> Result<Option<Cancelled>, sqlx::Error> {
    let Some(row) = store::load_visible(eng.db(), who, batch_id).await? else { return Ok(None) };
    if is_ended(&row.status) {
        return Ok(Some(Cancelled::AlreadyEnded));
    }
    store::request_cancel(eng.db(), batch_id).await?;
    eng.nudge();
    crate::wait::batch_changed().notify_waiters();
    Ok(Some(Cancelled::Requested))
}

// ───────────────────────────── restarts and sweeps ─────────────────────────────

fn lost_error() -> Value {
    error_json("gateway_restarted", "the gateway running this batch restarted or stopped reporting; resubmit the item", true, None)
}

/// Fail what the dead runner left live in `ids`: queued and running items end
/// `failed {gateway_restarted}`, done items keep their results and the batch
/// ends `partial`.
async fn fail_lost(db: &PgPool, ids: &[Uuid]) -> Result<u64, sqlx::Error> {
    let err = lost_error();
    let mut n = 0;
    for id in ids {
        n += store::end_live_items(db, *id, "failed", &err, None).await?;
    }
    if !ids.is_empty() {
        crate::wait::batch_changed().notify_waiters();
    }
    Ok(n)
}

/// Boot: this instance's detached tasks died with the process, so its live
/// batches (those made before this boot) can never report. Returns how many
/// items were failed.
pub async fn reconcile_boot(db: &PgPool, instance: &str, before: chrono::DateTime<chrono::Utc>) -> Result<u64, sqlx::Error> {
    let ids = store::live_of_instance(db, instance, before).await?;
    fail_lost(db, &ids).await
}

/// What one sweep did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SweepReport {
    pub lost: u64,
    pub expired: u64,
    pub purged: u64,
}

/// One sweep: refresh the heartbeats of the batches running here, fail the
/// batches whose runner stopped reporting, expire results past their TTL and
/// purge the tombstones a day on.
pub async fn sweep(db: &PgPool, live_here: &[Uuid]) -> Result<SweepReport, sqlx::Error> {
    if !live_here.is_empty() {
        store::heartbeat(db, live_here).await?;
    }
    let stale = store::live_stale(db).await?;
    let lost = fail_lost(db, &stale).await?;
    let (expired, purged) = store::expire(db).await?;
    Ok(SweepReport { lost, expired, purged })
}

/// Stop an erased account's live batches here before their rows go: a
/// detached task outlives its row.
pub async fn abort_live_for_account(db: &PgPool, username: &str) -> Result<usize, sqlx::Error> {
    let ids = store::live_of_account(db, username).await?;
    if let Some(eng) = engine() {
        eng.forget(&ids);
    }
    Ok(ids.len())
}

/// Boot wiring: make the engine, fail this instance's orphans from before
/// the boot, start the gate and the sweeper (a managed loop, so a dead sweeper
/// pages the operator like every other loop).
pub fn spawn(state: Arc<AppState>) {
    let eng = Engine::production(state.clone());
    if ENGINE.set(eng.clone()).is_err() {
        return;
    }
    let booted = chrono::Utc::now();
    let st = state.clone();
    tokio::spawn(async move {
        match reconcile_boot(&st.db, crate::ops::instance_id(), booted).await {
            Ok(0) => {}
            Ok(n) => tracing::warn!(failed = n, instance = crate::ops::instance_id(), "inference_batch_boot_reconcile_failed_orphans"),
            Err(e) => tracing::warn!(error = %e, "inference_batch_boot_reconcile_error"),
        }
    });
    eng.start_loop();
    crate::managed_loop::spawn_managed_loop("inference_batch_sweep", SWEEP_INTERVAL_SECS, state, |st| async move {
        let live = engine().map(|e| e.live_ids()).unwrap_or_default();
        let report = sweep(&st.db, &live).await?;
        if report != SweepReport::default() {
            tracing::info!(lost = report.lost, expired = report.expired, purged = report.purged, "inference_batch_sweep");
        }
        Ok(())
    });
}

#[cfg(test)]
mod tests;
