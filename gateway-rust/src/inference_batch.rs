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
//! (all batches together), a batch runs at most its own `concurrency`, and
//! owners with queued items are served in weighted round robin. An item goes
//! to ONE lane: the gate builds the lanes from the item's class's own
//! candidates (the fallback tier is not a lane), in the order the chat path
//! tries them, and picks the lane with the most room (ties by that order). A
//! lane's cap is its reported slots minus one (so one slot stays free for an
//! interactive caller), one when it has a single slot, and eight (vLLM) or one
//! (other engines) when the slots are unknown; room is the cap minus the
//! busiest of the agent's count, this gateway's live count and the items the
//! gate itself has put on the lane (counted until the item ends). The item
//! runs with a non-strict preference for that lane's node, so a failure can
//! still fail over; nothing is released when no single lane has room. Items
//! are released one at a time, waiting for the released item's first attempt
//! to show on its lane (or 250 ms). The class table is loaded once per gate
//! pass. Each item counts against the caller's own request limit (a key's
//! `rpm_limit`): a caller at its limit waits. Before releasing, the gate
//! re-checks (at most every 30 s per batch) that the key or account that
//! submitted the batch is still allowed; if not the batch is cancelled.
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
//! lengths and codes. The batch's shared `defaults` are stored once, and each
//! item stores only its own fields (`request`); both are nulled when they are
//! no longer needed (an item's when it ends, the batch's when it ends) and are
//! covered by erase and expiry.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};
use sqlx::PgPool;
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
pub(crate) const STALE_HEARTBEAT_SECS: f64 = (SWEEP_INTERVAL_SECS * 4) as f64;
/// The most different models one batch may name (each is a class lookup).
pub const MAX_MODELS_PER_BATCH: usize = 8;
/// The most the items of one batch render to in all, defaults counted for
/// each item as it will be sent.
pub const MAX_RENDERED_BYTES: usize = 8 * 1024 * 1024;
/// The most the live batches of one gateway process hold in memory; over it a
/// submit answers 503 with a Retry-After.
pub const MAX_RESIDENT_BYTES: usize = 256 * 1024 * 1024;
/// How long a credential check is trusted for a running batch.
pub const CRED_RECHECK: Duration = Duration::from_secs(30);
/// The error code of an item cancelled because its submitter's credential
/// stopped being allowed.
pub const CALLER_STOPPED: &str = "caller_no_longer_allowed";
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
const DEFAULT_KEYS: [&str; 9] = ["model", "max_tokens", "temperature", "system", "messages", "response_format", "tools", "reasoning", "user"];
const ITEM_KEYS: [&str; 13] =
    ["id", "messages", "prompt", "system", "model", "max_tokens", "temperature", "response_format", "tools", "reasoning", "node", "node_strict", "user"];
/// What a User-tier caller may send on the JWT lane, as `/api/inference`'s raw
/// branch takes it: text only, no tools, no response format, no reasoning
/// settings, no node preference, and no `user`: a signed-in account's batch
/// takes no caller-chosen affinity key (the 403 `not_allowed_for_tier` any
/// other field outside this list gets).
const BASIC_ITEM_KEYS: [&str; 7] = ["id", "messages", "prompt", "system", "model", "max_tokens", "temperature"];
const BASIC_DEFAULT_KEYS: [&str; 5] = ["model", "max_tokens", "temperature", "system", "messages"];
/// The settings an item inherits from `defaults` and passes to the backend.
/// `user` is the OpenAI field a caller sends to keep its requests on the
/// engine that holds their prompt prefix (`chat_affinity`); an item's own
/// value wins over the batch's default, and the gate does not read it.
const SETTING_KEYS: [&str; 7] = ["model", "max_tokens", "temperature", "response_format", "tools", "reasoning", "user"];

/// Which fields a caller's tier may send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    /// Every field (the service-key lane, and Operator or above on the JWT lane).
    Full,
    /// A User on the JWT lane: the fields the single route's raw branch takes;
    /// thinking is turned off the same way it does.
    Basic,
}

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

/// One item: the fields it sent itself (what is stored for it), and the gate
/// key of the body it will be sent as. The shared `defaults` are not copied
/// into it.
#[derive(Clone, Debug)]
pub struct ItemSpec {
    pub id: String,
    pub own: Value,
    pub key: GateKey,
}

/// A validated submit.
#[derive(Clone, Debug)]
pub struct SubmitSpec {
    pub items: Vec<ItemSpec>,
    /// The batch's shared settings and content, held once.
    pub defaults: Map<String, Value>,
    pub concurrency: usize,
    pub deadline_secs: u64,
    pub wait_secs: u64,
    /// What the batch holds in memory while it runs (defaults once, every
    /// item's own fields): counted against [`MAX_RESIDENT_BYTES`].
    pub resident_bytes: usize,
}

fn field_list(keys: &[&str]) -> String {
    keys.join(", ")
}

fn unknown_field(label: &str, key: &str, allowed: &[&str]) -> Refusal {
    let place = if label.is_empty() { String::new() } else { format!("{label}.") };
    bad("unknown_field", format!("'{place}{key}' is not accepted here; allowed: {}", field_list(allowed)))
}

fn tier_refused(what: &str) -> Refusal {
    Refusal::new(403, "not_allowed_for_tier", format!("{what} is not available to your account tier on this path"))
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

/// The Basic tier's messages: user and assistant turns, text only.
fn check_basic_messages(at: &str, v: &Value) -> Result<(), Refusal> {
    let ok = v.as_array().is_some_and(|a| {
        a.iter().all(|m| {
            m.as_object().is_some_and(|o| {
                o.keys().all(|k| k == "role" || k == "content")
                    && matches!(o.get("role").and_then(Value::as_str), Some("user" | "assistant"))
                    && o.get("content").is_some_and(Value::is_string)
            })
        })
    });
    if ok {
        Ok(())
    } else {
        Err(tier_refused(&format!("'{at}' with a role other than user or assistant, or content that is not a plain string")))
    }
}

fn present<'a>(o: &'a Map<String, Value>, key: &str) -> Option<&'a Value> {
    o.get(key).filter(|v| !v.is_null())
}

/// Whether any string in `v` (a value, or a key of an object inside it)
/// holds U+0000, which Postgres text cannot store.
fn has_nul(v: &Value) -> bool {
    match v {
        Value::String(s) => s.contains('\0'),
        Value::Array(a) => a.iter().any(has_nul),
        Value::Object(o) => o.iter().any(|(k, x)| k.contains('\0') || has_nul(x)),
        _ => false,
    }
}

fn nul_refusal(where_: &str) -> Refusal {
    bad("nul_character", format!("{where_} contains a NUL character (U+0000), which cannot be stored; remove it"))
}

/// Refuse a NUL anywhere in the body, naming the item id and the field and
/// never echoing content. Runs first: nothing is stored or charged for it.
fn refuse_nul(top: &Map<String, Value>) -> Result<(), Refusal> {
    if top.keys().any(|k| k.contains('\0')) {
        return Err(nul_refusal("a top-level field name"));
    }
    if let Some(Value::Object(d)) = top.get("defaults") {
        for (k, v) in d {
            if k.contains('\0') {
                return Err(nul_refusal("a field name in 'defaults'"));
            }
            if has_nul(v) {
                return Err(nul_refusal(&format!("'defaults.{k}'")));
            }
        }
    }
    if let Some(Value::Array(items)) = top.get("items") {
        for (i, item) in items.iter().enumerate() {
            let Some(o) = item.as_object() else { continue };
            let id_ok = o.get("id").and_then(Value::as_str).is_some_and(|s| !s.contains('\0') && !s.chars().any(char::is_control));
            let who = if id_ok { format!("item '{}'", o["id"].as_str().unwrap_or_default()) } else { format!("items[{i}]") };
            for (k, v) in o {
                if k.contains('\0') {
                    return Err(nul_refusal(&format!("a field name of {who}")));
                }
                if has_nul(v) {
                    return Err(nul_refusal(&format!("{who} field '{k}'")));
                }
            }
        }
    }
    Ok(())
}

/// The chat-completions body of one item: the item's own fields over the
/// batch's `defaults`, the system message first. Built when the item runs
/// (and once at submit, to check its size).
pub fn assemble(defaults: &Map<String, Value>, own: &Map<String, Value>) -> Value {
    let mut msgs: Vec<Value> = Vec::new();
    if let Some(sys) = present(own, "system").or_else(|| present(defaults, "system")) {
        msgs.push(json!({"role": "system", "content": sys}));
    }
    if let Some(p) = present(own, "prompt") {
        msgs.push(json!({"role": "user", "content": p}));
    } else if let Some(Value::Array(m)) = present(own, "messages").or_else(|| present(defaults, "messages")) {
        msgs.extend(m.iter().cloned());
    }
    let mut chat = Map::new();
    chat.insert("messages".to_string(), Value::Array(msgs));
    for k in SETTING_KEYS {
        if let Some(v) = present(own, k).or_else(|| present(defaults, k)) {
            chat.insert(k.to_string(), v.clone());
        }
    }
    for k in ["node", "node_strict"] {
        if let Some(v) = present(own, k) {
            chat.insert(k.to_string(), v.clone());
        }
    }
    Value::Object(chat)
}

/// Validate a submit body and check every item renders. `max_items` is the
/// caller's cap (64, or 256 for an Operator on the JWT lane); `profile` is the
/// fields the caller's tier may send. Nothing outside the listed fields
/// reaches a backend: an unknown field is a 400 naming it.
pub fn render(body: &Value, max_items: usize, profile: Profile) -> Result<SubmitSpec, Refusal> {
    let top = body.as_object().ok_or_else(|| bad("body_not_object", "the body must be a JSON object"))?;
    refuse_nul(top)?;
    if let Some(k) = top.keys().find(|k| !TOP_KEYS.contains(&k.as_str())) {
        return Err(unknown_field("", k, &TOP_KEYS));
    }
    let (item_keys, default_keys): (&[&str], &[&str]) =
        if profile == Profile::Basic { (&BASIC_ITEM_KEYS[..], &BASIC_DEFAULT_KEYS[..]) } else { (&ITEM_KEYS[..], &DEFAULT_KEYS[..]) };
    let concurrency = uint_in(top.get("concurrency"), "concurrency", DEFAULT_CONCURRENCY, 1, MAX_CONCURRENCY, "bad_concurrency")? as usize;
    let deadline_secs = uint_in(top.get("deadline_s"), "deadline_s", DEFAULT_DEADLINE_SECS, 1, MAX_DEADLINE_SECS, "bad_deadline")?;
    let wait_secs = uint_in(top.get("wait"), "wait", DEFAULT_WAIT_SECS, 0, MAX_WAIT_SECS, "bad_wait")?;
    let defaults: Map<String, Value> = match top.get("defaults") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(o)) => o.iter().filter(|(_, v)| !v.is_null()).map(|(k, v)| (k.clone(), v.clone())).collect(),
        Some(_) => return Err(bad("bad_value", "'defaults' must be an object")),
    };
    if let Some(k) = defaults.keys().find(|k| !DEFAULT_KEYS.contains(&k.as_str())) {
        return Err(unknown_field("defaults", k, &DEFAULT_KEYS));
    }
    if let Some(k) = defaults.keys().find(|k| !default_keys.contains(&k.as_str())) {
        return Err(tier_refused(&format!("'defaults.{k}'")));
    }
    for (k, v) in &defaults {
        check_value("defaults", k, v)?;
        if profile == Profile::Basic && k == "messages" {
            check_basic_messages("defaults.messages", v)?;
        }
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
    let mut models: HashSet<Option<String>> = HashSet::new();
    let mut rendered_total = 0usize;
    let mut resident = Value::Object(defaults.clone()).to_string().len();
    let mut items = Vec::with_capacity(raw_items.len());
    for (i, raw) in raw_items.iter().enumerate() {
        let label = format!("items[{i}]");
        let o = raw.as_object().ok_or_else(|| bad("bad_value", format!("'{label}' must be an object")))?;
        if let Some(k) = o.keys().find(|k| !ITEM_KEYS.contains(&k.as_str())) {
            return Err(unknown_field(&label, k, &ITEM_KEYS));
        }
        if let Some(k) = o.keys().find(|k| !item_keys.contains(&k.as_str())) {
            return Err(tier_refused(&format!("'{label}.{k}'")));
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
            if profile == Profile::Basic && k == "messages" {
                check_basic_messages(&format!("{label}.messages"), v)?;
            }
        }
        if present(o, "messages").is_some() && present(o, "prompt").is_some() {
            return Err(bad("ambiguous_input", format!("'{label}' has both 'messages' and 'prompt': send one")));
        }
        if present(o, "prompt").is_none() && present(o, "messages").is_none() && present(&defaults, "messages").is_none() {
            return Err(bad("missing_messages", format!("'{label}' has no 'messages' or 'prompt', and 'defaults' has no 'messages'")));
        }
        let own: Map<String, Value> = o.iter().filter(|(k, v)| !v.is_null() && k.as_str() != "id").map(|(k, v)| (k.clone(), v.clone())).collect();
        let chat = assemble(&defaults, &own);
        let size = chat.to_string().len();
        if size > MAX_ITEM_REQUEST_BYTES {
            return Err(Refusal::new(
                413,
                "item_too_large",
                format!("'{label}' renders to {size} bytes; one item may be at most {MAX_ITEM_REQUEST_BYTES}"),
            ));
        }
        rendered_total += size;
        if rendered_total > MAX_RENDERED_BYTES {
            return Err(Refusal::new(
                413,
                "batch_too_large",
                format!("the items render to more than {MAX_RENDERED_BYTES} bytes in all (shared defaults counted for each item); send fewer or smaller items"),
            ));
        }
        models.insert(chat.get("model").and_then(Value::as_str).map(str::to_string));
        if models.len() > MAX_MODELS_PER_BATCH {
            return Err(bad("too_many_models", format!("the items name more than {MAX_MODELS_PER_BATCH} different models; one batch takes at most {MAX_MODELS_PER_BATCH}")));
        }
        let key = GateKey::of(&chat);
        let own = Value::Object(own);
        resident += own.to_string().len() + id.len();
        items.push(ItemSpec { id, own, key });
    }
    Ok(SubmitSpec { items, defaults, concurrency, deadline_secs, wait_secs, resident_bytes: resident })
}

// ───────────────────────────── the gate ─────────────────────────────

/// One lane (a node's backend) a class serves an item from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lane {
    pub node: String,
    pub url: String,
    pub backend: String,
    /// The agent's reported slot count; `None` when it reports none.
    pub slots_total: Option<u32>,
    /// The agent's count of open requests, every caller included.
    pub agent_in_flight: u32,
    /// The chat path would demote or skip this lane now: stalled in the last
    /// [`classes::STALL_DEMOTION`], held or draining, not healthy, or not
    /// placed. The gate counts an item on such a lane only when every lane
    /// of the class is in that state.
    pub down: bool,
}

/// A lane's identity in the gate's own bookkeeping.
pub type LaneId = (String, String);

impl Lane {
    pub fn id(&self) -> LaneId {
        (self.url.clone(), self.backend.clone())
    }
}

/// How many batch items one lane may carry: its slots minus one (one stays
/// free for an interactive caller), one when it has a single slot, and when
/// the slots are unknown eight for a vLLM and one for any other engine.
pub fn lane_cap(backend: &str, slots_total: Option<u32>) -> u32 {
    match slots_total {
        Some(n) if n >= 2 => n - 1,
        Some(1) => 1,
        _ if crate::backend_key::is_vllm(backend) => VLLM_UNKNOWN_LANE_CAP,
        _ => OTHER_UNKNOWN_LANE_CAP,
    }
}

/// The free room of one lane: its cap minus the busiest of the agent's count,
/// this gateway's live count and the items this gate has put on it (never
/// below zero).
pub fn room(lane: &Lane, live_in_flight: usize, assigned: usize) -> i64 {
    let busy = i64::from(lane.agent_in_flight).max(live_in_flight as i64).max(assigned as i64);
    (i64::from(lane_cap(&lane.backend, lane.slots_total)) - busy).max(0)
}

/// The lane an item goes to: the one with the most room, the earlier one (the
/// order the chat path would try them) on a tie. A lane the chat path would
/// demote or skip ([`Lane::down`]) is never chosen while another lane is up;
/// when every lane is down the chat path decides, as it always has. `None`
/// when no single lane has room.
pub fn choose_lane(lanes: &[Lane], busy: &dyn Fn(&Lane) -> (usize, usize)) -> Option<usize> {
    let mut best: Option<(usize, i64)> = None;
    let any_up = lanes.iter().any(|l| !l.down);
    for (i, l) in lanes.iter().enumerate() {
        if any_up && l.down {
            continue;
        }
        let (live, assigned) = busy(l);
        let r = room(l, live, assigned);
        if r > 0 && best.is_none_or(|(_, b)| r > b) {
            best = Some((i, r));
        }
    }
    best.map(|(i, _)| i)
}

/// The distinct lanes of a selection's OWN candidates, in the order the chat
/// path tries them. The fallback tier (substituted classes, and what follows
/// a node preference or the class's own candidates) is not a lane of the gate.
pub fn lanes_of(cands: &[classes::Candidate]) -> Vec<Lane> {
    let mut out: Vec<Lane> = Vec::new();
    for c in cands.iter().filter(|c| !c.rank.starts_with("fallback,")) {
        if out.iter().any(|l| l.url == c.url && l.backend == c.backend) {
            continue;
        }
        out.push(Lane {
            node: c.node_id.clone(),
            url: c.url.clone(),
            backend: c.backend.clone(),
            slots_total: c.slots.map(|s| s.total).filter(|t| *t > 0),
            agent_in_flight: c.slots.map(|s| s.in_flight).unwrap_or(0),
            down: lane_is_down(c, classes::recently_stalled(&c.url, &c.backend), classes::lane_held(&c.node_id, &c.backend)),
        });
    }
    out
}

/// Whether the gate places an item on its counted lane at all, by the node
/// preference and, where the node runs more than one lane of an engine, by
/// the exact lane. Without a model hint the preference would change the class
/// (a node pin with no model selects that node's whole pool), and a strict
/// pin is the caller's own: such an item is counted on the lane but placed by
/// the chat path alone.
pub fn steers(key: &GateKey) -> bool {
    key.hint.is_some() && !key.strict
}

/// A lane the chat path would not start a request on first: stalled, held (a
/// gateway hold or drain mark), unhealthy, or not placed.
pub fn lane_is_down(c: &classes::Candidate, stalled: bool, held: bool) -> bool {
    stalled || held || !c.healthy || c.status == classes::CandidateStatus::Unplaced
}

/// Whether another of the selection's lanes runs the SAME engine kind on
/// `lane`'s node (`vllm` and `vllm:b`, not `vllm` and `ollama`): only then is
/// an item counted on `lane` steered to that exact lane; otherwise the node
/// preference alone places it, as it does for one lane per engine.
pub fn node_has_other_lanes(lanes: &[Lane], lane: &Lane) -> bool {
    lanes
        .iter()
        .any(|l| l.node == lane.node && l.id() != lane.id() && crate::backend_key::kind_of(&l.backend) == crate::backend_key::kind_of(&lane.backend))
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
    /// Turn thinking off on whichever engine answers, as the single route's
    /// raw branch does (a User-tier item).
    pub think_off: bool,
    /// The `(node, backend key)` lane the gate counted the item on, set only
    /// when that node runs more than one lane of the class: the chat path
    /// tries it first. Internal to the gate; no request field or header
    /// carries it.
    pub lane: Option<(String, String)>,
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
    /// Reduce a chat-path refusal to what an item keeps, and log it under its
    /// reference as the single route does: the surface, status, kind and the
    /// detail's length, never its text.
    fn from_raw(e: &crate::routes::raw_chat::RawChatError) -> ExecErr {
        tracing::error!(
            reference = %e.reference,
            surface = "batch",
            status = e.status.as_u16(),
            kind = e.kind,
            detail_chars = e.detail.chars().count(),
            "raw_chat_refused"
        );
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
/// The lanes an item with this key is served from (its class's own
/// candidates in the chat path's order), or `None` when the class cannot be
/// read or refuses (the item is then released and answered with the refusal
/// itself).
pub type LaneLookup = Arc<dyn Fn(&GateKey) -> Option<Vec<Lane>> + Send + Sync>;
pub type PassFuture = Pin<Box<dyn Future<Output = LaneLookup> + Send>>;
/// One call per gate pass: loads the class table once and answers every key.
pub type PassFn = Arc<dyn Fn() -> PassFuture + Send + Sync>;
pub type InFlightFn = Arc<dyn Fn(&Lane) -> usize + Send + Sync>;

/// Whose request limit an item counts against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmitAs {
    pub consumer: Option<String>,
    pub rpm_limit: Option<i64>,
}

/// The caller's own request limit, charged one unit per item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admit {
    Go,
    /// At the limit: no item of this caller is released for this long.
    Wait(Duration),
}

pub type AdmitFuture = Pin<Box<dyn Future<Output = Admit> + Send>>;
pub type AdmitFn = Arc<dyn Fn(AdmitAs) -> AdmitFuture + Send + Sync>;
/// `Some(false)`: the credential is no longer allowed; `None`: not readable now.
pub type AllowedFuture = Pin<Box<dyn Future<Output = Option<bool>> + Send>>;
pub type AllowedFn = Arc<dyn Fn(Cred) -> AllowedFuture + Send + Sync>;
pub type ClockFn = Arc<dyn Fn() -> Instant + Send + Sync>;

async fn run_chat(state: &AppState, job: ExecJob) -> Result<ExecOk, ExecErr> {
    use crate::routes::raw_chat::{self, Outcome};
    let mut body = job.body;
    let think_off = job.think_off;
    // As the single route's raw branch: thinking off on whichever engine answers.
    let pin = move |b: &mut Value, cand: &classes::Candidate| {
        if think_off {
            crate::coordinator::thinking::disable_on_wire(b, "openai", &cand.backend, cand.backend.starts_with("cloud-"));
        }
    };
    let lane = job.lane.as_ref().map(|(n, b)| (n.as_str(), b.as_str()));
    match raw_chat::chat_completions_with(state, &mut body, "batch", job.actor, &raw_chat::PinHeaders::default(), lane, pin).await {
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

/// One class-table load for a gate pass; every key is a lookup in it.
async fn load_lookup(state: &AppState) -> LaneLookup {
    match classes::load_table(state).await {
        Ok(table) => {
            let table = Arc::new(table);
            Arc::new(move |key: &GateKey| {
                let sel = classes::select(&table, key.hint.as_deref(), key.node.as_deref(), key.strict, &|_| false).ok()?;
                Some(lanes_of(&sel.candidates))
            })
        }
        Err(_) => Arc::new(|_: &GateKey| None),
    }
}

/// Charge one item to the caller's request limit through the limiter the
/// single route uses (`check_consumer_quota`, the key's `rpm_limit`). Without
/// a limit, or without the limiter, the item goes, as the single route does.
async fn admit_item(state: &AppState, who: AdmitAs) -> Admit {
    let (Some(limit), Some(name), Some(redis)) = (who.rpm_limit, who.consumer.as_deref(), state.redis.as_ref()) else { return Admit::Go };
    match redis.check_consumer_quota(name, limit).await {
        Ok(crate::cache::RateResult::Limited { retry_after }) => Admit::Wait(Duration::from_secs(retry_after.max(1) as u64)),
        _ => Admit::Go,
    }
}

/// What the single route checks on a new request: the service key is still
/// active with scope `chat`; the account is enabled and, on the JWT lane,
/// still at a tier the route allows.
async fn credential_allowed(state: &AppState, cred: &Cred) -> Option<bool> {
    if let Some(key) = cred.key_id {
        match store::key_may_chat(&state.db, key).await {
            Ok(true) => {}
            Ok(false) => return Some(false),
            Err(e) => {
                tracing::warn!(error = %e, "inference_batch_credential_check_failed");
                return None;
            }
        }
    }
    if let Some(account) = cred.account {
        match store::enabled_account(&state.db, account).await {
            Ok(Some((username, role, scopes))) => {
                if cred.jwt {
                    let role = role.parse::<crate::auth::Role>().unwrap_or(crate::auth::Role::User);
                    let ok = crate::auth::scope_allows_for(&scopes, role, Some(&username), &axum::http::Method::POST, "/api/inference/batches");
                    if !ok {
                        return Some(false);
                    }
                }
            }
            Ok(None) => return Some(false),
            Err(e) => {
                tracing::warn!(error = %e, "inference_batch_credential_check_failed");
                return None;
            }
        }
    }
    Some(true)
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
    /// The status code the item's request had (the audit row's).
    pub http_status: u16,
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
        http_status: if is_busy(e) { 503 } else { e.status },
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
        http_status: 502,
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
        http_status: 200,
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
    /// The service key's own id (an unbound key sees only its own batches).
    pub key_id: Option<Uuid>,
}

/// What the gate re-checks before it releases an item: the credential the
/// batch was submitted with must still be allowed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cred {
    /// The service key (external lane): active, unexpired, scope `chat`.
    pub key_id: Option<Uuid>,
    /// The account behind the credential: enabled.
    pub account: Option<Uuid>,
    /// The JWT lane: the account's tier must still be allowed on the route.
    pub jwt: bool,
}

/// The submitter, as the core needs them. The adapters build it from the
/// credential and nothing in the body can change it.
#[derive(Clone, Debug)]
pub struct Caller {
    /// The account's `user_uuid`; `None` for an unbound service key.
    pub owner_uuid: Option<Uuid>,
    /// The key's name (stored for audit; it is also the owner of an unbound key).
    pub consumer: Option<String>,
    /// The service key's id: with its name, the owner of an unbound key's batches.
    pub key_id: Option<Uuid>,
    /// A stable text for locks, wait slots and the rate limit.
    pub owner_key: String,
    /// Who usage is charged to: handed to every item.
    pub actor: UsageActor,
    /// The service key whose audit row each item writes (external lane).
    pub audit_consumer: Option<String>,
    /// The key's per-minute request limit: every item counts against it.
    pub rpm_limit: Option<i64>,
    pub cred: Cred,
    pub profile: Profile,
    pub max_items: usize,
    pub weight: u32,
    pub sees_all: bool,
}

impl Caller {
    pub fn who(&self) -> Who {
        Who { all: self.sees_all, owner: self.owner_uuid, consumer: self.consumer.clone(), key_id: self.key_id }
    }
}

// ───────────────────────────── the store ─────────────────────────────

pub(crate) use crate::repo::inference_batches as store;

// ───────────────────────────── the engine ─────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IState {
    Queued,
    Running,
    Ended,
}

struct ItemRun {
    key: GateKey,
    /// The item's own fields; the body is assembled with the batch's defaults
    /// when the item runs.
    own: Map<String, Value>,
    state: IState,
    attempts: i32,
    not_before: Option<Instant>,
    abort: Option<AbortHandle>,
    /// The lane the gate counted this item against while it runs.
    lane: Option<LaneId>,
}

/// A batch the runner holds in memory: the shared defaults once, the items'
/// own fields, the submitter's identity and the bounds.
pub struct BatchRun {
    batch_id: Uuid,
    owner: String,
    weight: u32,
    concurrency: usize,
    deadline: Instant,
    accepted: Instant,
    actor: UsageActor,
    audit_consumer: Option<String>,
    consumer: Option<String>,
    rpm_limit: Option<i64>,
    cred: Cred,
    cred_checked: Option<Instant>,
    think_off: bool,
    defaults: Arc<Map<String, Value>>,
    items: Vec<ItemRun>,
    running: usize,
    marked_running: bool,
    /// What this batch counts against [`MAX_RESIDENT_BYTES`].
    bytes: usize,
}

impl BatchRun {
    pub fn new(batch_id: Uuid, caller: &Caller, spec: &SubmitSpec, now: Instant) -> BatchRun {
        BatchRun {
            batch_id,
            owner: caller.owner_key.clone(),
            weight: caller.weight,
            concurrency: spec.concurrency,
            deadline: now + Duration::from_secs(spec.deadline_secs),
            accepted: now,
            actor: caller.actor.clone(),
            audit_consumer: caller.audit_consumer.clone(),
            consumer: caller.consumer.clone().filter(|_| caller.rpm_limit.is_some()),
            rpm_limit: caller.rpm_limit,
            cred: caller.cred.clone(),
            cred_checked: Some(now),
            think_off: caller.profile == Profile::Basic,
            defaults: Arc::new(spec.defaults.clone()),
            items: spec
                .items
                .iter()
                .map(|i| ItemRun {
                    key: i.key.clone(),
                    own: i.own.as_object().cloned().unwrap_or_default(),
                    state: IState::Queued,
                    attempts: 0,
                    not_before: None,
                    abort: None,
                    lane: None,
                })
                .collect(),
            running: 0,
            marked_running: false,
            bytes: spec.resident_bytes,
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
    /// Items the gate has put on each lane that have not ended.
    assigned: HashMap<LaneId, usize>,
    /// A caller whose request limit said wait: no item of theirs is released
    /// before the instant.
    held: HashMap<String, Instant>,
    /// Bytes the live batches hold (against [`MAX_RESIDENT_BYTES`]).
    resident: usize,
}

/// One item left its lane.
fn free_lane(assigned: &mut HashMap<LaneId, usize>, lane: Option<LaneId>) {
    if let Some(id) = lane {
        if let Some(n) = assigned.get_mut(&id) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                assigned.remove(&id);
            }
        }
    }
}

impl Inner {
    fn running_total(&self) -> usize {
        self.batches.iter().map(|b| b.running).sum()
    }

    /// Drop a batch from memory; its owner's pass goes with its last batch,
    /// the lanes its running items held and its bytes are given back.
    fn remove(&mut self, batch_id: Uuid) -> Option<BatchRun> {
        let at = self.batches.iter().position(|b| b.batch_id == batch_id)?;
        let mut run = self.batches.remove(at);
        for it in run.items.iter_mut() {
            free_lane(&mut self.assigned, it.lane.take());
        }
        self.resident = self.resident.saturating_sub(run.bytes);
        if !self.batches.iter().any(|b| b.owner == run.owner) {
            self.pass.remove(&run.owner);
        }
        Some(run)
    }

    fn is_held(&self, b: &BatchRun, now: Instant) -> bool {
        b.consumer.as_ref().and_then(|c| self.held.get(c)).is_some_and(|t| *t > now)
    }
}

struct Pick {
    batch_id: Uuid,
    seq: usize,
    owner: String,
    key: GateKey,
    consumer: Option<String>,
    rpm_limit: Option<i64>,
}

struct Claimed {
    batch_id: Uuid,
    seq: usize,
    job: ExecJob,
    queued_ms: i64,
}

/// Aborts its task when dropped, so aborting an item's task also stops the
/// chat call it is awaiting (a dropped `JoinHandle` would only detach it).
struct AbortOnDrop(AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Everything the runner reaches outside itself: the single-chat path, the
/// class table, the live counts, the caller's request limit, the credential
/// check and the clock. Production wires the real ones; tests inject theirs.
#[derive(Clone)]
pub struct Seams {
    pub exec: ExecFn,
    pub pass: PassFn,
    pub in_flight: InFlightFn,
    pub admit: AdmitFn,
    pub allowed: AllowedFn,
    pub clock: ClockFn,
}

/// The test hook that holds an item between its task being made and its abort
/// handle being stored.
#[cfg(test)]
pub(crate) struct AttachHook {
    pub reached: Notify,
    pub go: Notify,
}

/// The runner: the gate and the item tasks of this gateway process.
pub struct Engine {
    db: PgPool,
    instance: String,
    slots: usize,
    seams: Seams,
    wake: Notify,
    inner: Mutex<Inner>,
    #[cfg(test)]
    attach_hook: Mutex<Option<Arc<AttachHook>>>,
}

static ENGINE: std::sync::RwLock<Option<Arc<Engine>>> = std::sync::RwLock::new(None);

/// The process's engine, once [`spawn`] has made it.
pub fn engine() -> Option<Arc<Engine>> {
    ENGINE.read().unwrap_or_else(|p| p.into_inner()).clone()
}

/// Test hook: the engine the routes and the erase reach for.
#[cfg(test)]
pub(crate) fn install_engine_for_test(eng: Arc<Engine>) {
    *ENGINE.write().unwrap_or_else(|p| p.into_inner()) = Some(eng);
}

impl Engine {
    pub fn new(db: PgPool, instance: String, slots: usize, seams: Seams) -> Arc<Engine> {
        Arc::new(Engine {
            db,
            instance,
            slots,
            seams,
            wake: Notify::new(),
            inner: Mutex::new(Inner::default()),
            #[cfg(test)]
            attach_hook: Mutex::new(None),
        })
    }

    fn production(state: Arc<AppState>) -> Arc<Engine> {
        let slots = state.config.inference.batch_slots();
        let exec_state = state.clone();
        let exec: ExecFn = Arc::new(move |job: ExecJob| {
            let st = exec_state.clone();
            Box::pin(async move { run_chat(&st, job).await }) as ExecFuture
        });
        let pass_state = state.clone();
        let pass: PassFn = Arc::new(move || {
            let st = pass_state.clone();
            Box::pin(async move { load_lookup(&st).await }) as PassFuture
        });
        let in_flight: InFlightFn = Arc::new(|l: &Lane| classes::in_flight(&l.url, &l.backend));
        let admit_state = state.clone();
        let admit: AdmitFn = Arc::new(move |who: AdmitAs| {
            let st = admit_state.clone();
            Box::pin(async move { admit_item(&st, who).await }) as AdmitFuture
        });
        let allowed_state = state.clone();
        let allowed: AllowedFn = Arc::new(move |cred: Cred| {
            let st = allowed_state.clone();
            Box::pin(async move { credential_allowed(&st, &cred).await }) as AllowedFuture
        });
        let clock: ClockFn = Arc::new(Instant::now);
        Engine::new(state.db.clone(), crate::ops::instance_id().to_string(), slots, Seams { exec, pass, in_flight, admit, allowed, clock })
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

    /// The runner's clock (the injected one in tests).
    pub fn now(&self) -> Instant {
        (self.seams.clock)()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Wake the gate now (a submit, a cancel, an item that ended).
    pub fn nudge(&self) {
        self.wake.notify_one();
    }

    /// Reserve `bytes` of the process-wide resident budget; false when the
    /// live batches already hold too much.
    pub fn reserve(&self, bytes: usize) -> bool {
        let mut inner = self.lock();
        if inner.resident.saturating_add(bytes) > MAX_RESIDENT_BYTES {
            return false;
        }
        inner.resident += bytes;
        true
    }

    /// Give a reservation back (the submit did not become a live batch).
    pub fn unreserve(&self, bytes: usize) {
        let mut inner = self.lock();
        inner.resident = inner.resident.saturating_sub(bytes);
    }

    /// What the live batches hold.
    #[cfg(test)]
    pub fn resident_bytes(&self) -> usize {
        self.lock().resident
    }

    /// Hand a stored batch to the runner. Its bytes are already reserved.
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
        let err = error_json("cancelled", "the batch was cancelled before this item finished", false, None);
        self.end_cancelled(batch_id, err).await;
    }

    /// The credential that submitted the batch is no longer allowed: cancel it,
    /// its remaining items ending `cancelled` with that code.
    async fn stop_batch(self: &Arc<Self>, batch_id: Uuid) {
        if let Err(e) = store::request_cancel(&self.db, batch_id).await {
            tracing::warn!(batch = %batch_id, error = %e, "inference_batch_stop_flag_failed");
        }
        let err = error_json(CALLER_STOPPED, "the credential that submitted this batch is no longer allowed to run it", false, None);
        self.end_cancelled(batch_id, err).await;
    }

    async fn end_cancelled(self: &Arc<Self>, batch_id: Uuid, err: Value) {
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
        if let Err(e) = store::end_live_items(&self.db, batch_id, "cancelled", &err, None).await {
            tracing::warn!(batch = %batch_id, error = %e, "inference_batch_cancel_write_failed");
        }
        crate::wait::batch_changed().notify_waiters();
    }

    /// Stop batches without writing anything (their rows are being erased).
    /// Idempotent: a batch already gone is skipped.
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
        let now = self.now();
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
    /// weighted round robin, a batch with room under its own bound whose
    /// caller is not held by its request limit.
    fn pick(&self, skipped: &HashSet<(String, GateKey)>) -> Option<Pick> {
        let now = self.now();
        let inner = self.lock();
        if inner.running_total() >= self.slots {
            return None;
        }
        let open = |b: &&BatchRun| b.running < b.concurrency && !inner.is_held(b, now);
        let mut ready: BTreeSet<String> = BTreeSet::new();
        for b in inner.batches.iter().filter(open) {
            if b.first_eligible(now, skipped).is_some() {
                ready.insert(b.owner.clone());
            }
        }
        let owners: Vec<String> = ready.into_iter().collect();
        let owner = owners.get(pick_owner(&owners, &inner.pass)?)?;
        for b in inner.batches.iter().filter(open).filter(|b| &b.owner == owner) {
            if let Some(seq) = b.first_eligible(now, skipped) {
                return Some(Pick {
                    batch_id: b.batch_id,
                    seq,
                    owner: owner.clone(),
                    key: b.items[seq].key.clone(),
                    consumer: b.consumer.clone(),
                    rpm_limit: b.rpm_limit,
                });
            }
        }
        None
    }

    /// Reserve the picked item on `lane`: it is `Running` from here, in
    /// memory, and counted against the lane. The body is assembled now, with
    /// a non-strict preference for the lane's node.
    fn claim(&self, pick: &Pick, lane: Option<&Lane>, exact: bool) -> Option<Claimed> {
        let now = self.now();
        let mut inner = self.lock();
        if inner.running_total() >= self.slots {
            return None;
        }
        let Inner { batches, pass, assigned, .. } = &mut *inner;
        let b = batches.iter_mut().find(|b| b.batch_id == pick.batch_id)?;
        if b.running >= b.concurrency || b.items.get(pick.seq)?.state != IState::Queued {
            return None;
        }
        let mut body = assemble(&b.defaults, &b.items[pick.seq].own);
        if let Some(l) = lane {
            if steers(&pick.key) {
                body["node"] = json!(l.node);
                body["node_strict"] = json!(false);
            }
            *assigned.entry(l.id()).or_insert(0) += 1;
        }
        let steer = lane.filter(|_| exact && steers(&pick.key)).map(|l| (l.node.clone(), l.backend.clone()));
        let job = ExecJob { body, actor: b.actor.clone(), think_off: b.think_off, lane: steer };
        let queued_ms = now.saturating_duration_since(b.accepted).as_millis().min(i64::MAX as u128) as i64;
        let it = &mut b.items[pick.seq];
        it.state = IState::Running;
        it.attempts += 1;
        it.not_before = None;
        it.lane = lane.map(Lane::id);
        b.running += 1;
        let weight = b.weight;
        charge(pass, &pick.owner, weight);
        Some(Claimed { batch_id: pick.batch_id, seq: pick.seq, job, queued_ms })
    }

    /// Put a claimed item back (the database refused or failed the start).
    fn unclaim(&self, batch_id: Uuid, seq: usize, ended: bool) {
        let now = self.now();
        let mut inner = self.lock();
        let mut drop_batch = false;
        let Inner { batches, assigned, .. } = &mut *inner;
        if let Some(b) = batches.iter_mut().find(|b| b.batch_id == batch_id) {
            if let Some(it) = b.items.get_mut(seq) {
                if it.state == IState::Running {
                    b.running = b.running.saturating_sub(1);
                }
                free_lane(assigned, it.lane.take());
                it.attempts -= 1;
                if ended {
                    it.state = IState::Ended;
                } else {
                    it.state = IState::Queued;
                    it.not_before = Some(now + TICK);
                }
            }
            drop_batch = b.all_ended();
        }
        if drop_batch {
            inner.remove(batch_id);
        }
    }

    /// Re-check the credential before releasing an item of the picked batch
    /// (the answer is kept for [`CRED_RECHECK`]). False when it stopped: the
    /// batch is cancelled and the caller picks again.
    async fn credential_ok(self: &Arc<Self>, pick: &Pick) -> bool {
        let now = self.now();
        let cred = {
            let inner = self.lock();
            let Some(b) = inner.batches.iter().find(|b| b.batch_id == pick.batch_id) else { return false };
            if b.cred_checked.is_some_and(|t| now.saturating_duration_since(t) < CRED_RECHECK) {
                return true;
            }
            b.cred.clone()
        };
        match (self.seams.allowed)(cred).await {
            Some(true) => {
                let mut inner = self.lock();
                if let Some(b) = inner.batches.iter_mut().find(|b| b.batch_id == pick.batch_id) {
                    b.cred_checked = Some(now);
                }
                true
            }
            Some(false) => {
                self.stop_batch(pick.batch_id).await;
                false
            }
            // Could not be read: not a stop, asked again at the next release.
            None => true,
        }
    }

    /// Release items one at a time while there is room: each goes to the one
    /// lane of its class with the most room, counted against it until it ends.
    async fn release(self: &Arc<Self>) {
        let mut skipped: HashSet<(String, GateKey)> = HashSet::new();
        if self.pick(&skipped).is_none() {
            return;
        }
        // One class-table load for the whole pass; each key is a lookup.
        let lookup = (self.seams.pass)().await;
        loop {
            let Some(pick) = self.pick(&skipped) else { return };
            if !self.credential_ok(&pick).await {
                continue;
            }
            let lanes = lookup(&pick.key).filter(|l| !l.is_empty());
            let lane: Option<Lane> = match &lanes {
                None => None,
                Some(ls) => {
                    let chosen = {
                        let inner = self.lock();
                        choose_lane(ls, &|l| ((self.seams.in_flight)(l), inner.assigned.get(&l.id()).copied().unwrap_or(0)))
                    };
                    match chosen {
                        Some(i) => Some(ls[i].clone()),
                        None => {
                            skipped.insert((pick.owner.clone(), pick.key.clone()));
                            continue;
                        }
                    }
                }
            };
            // Every item counts against the caller's own request limit; a
            // caller at its limit waits, the others go on.
            if let Admit::Wait(d) = (self.seams.admit)(AdmitAs { consumer: pick.consumer.clone(), rpm_limit: pick.rpm_limit }).await {
                match &pick.consumer {
                    Some(c) => {
                        let until = self.now() + d;
                        let mut inner = self.lock();
                        let e = inner.held.entry(c.clone()).or_insert(until);
                        *e = (*e).max(until);
                    }
                    None => {
                        skipped.insert((pick.owner.clone(), pick.key.clone()));
                    }
                }
                continue;
            }
            let before = lane.as_ref().map(|l| (self.seams.in_flight)(l));
            let exact = match (&lane, &lanes) {
                (Some(l), Some(ls)) => node_has_other_lanes(ls, l),
                _ => false,
            };
            let Some(claimed) = self.claim(&pick, lane.as_ref(), exact) else { continue };
            if !self.start(claimed).await {
                continue;
            }
            self.pace(lane.as_ref(), before).await;
        }
    }

    /// Wait for the released item's first attempt to show in its lane's
    /// in-flight count, or [`RELEASE_PACING`].
    async fn pace(&self, lane: Option<&Lane>, before: Option<usize>) {
        let (Some(lane), Some(before)) = (lane, before) else { return };
        let until = Instant::now() + RELEASE_PACING;
        while (self.seams.in_flight)(lane) <= before && Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[cfg(test)]
    async fn attach_pause(&self) {
        let hook = self.attach_hook.lock().unwrap_or_else(|p| p.into_inner()).clone();
        if let Some(h) = hook {
            h.reached.notify_one();
            h.go.notified().await;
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
        // The batch is `running` once its first item really started.
        let first = {
            let mut inner = self.lock();
            inner.batches.iter_mut().find(|b| b.batch_id == batch_id).is_some_and(|b| !std::mem::replace(&mut b.marked_running, true))
        };
        if first {
            if let Err(e) = store::mark_running(&self.db, batch_id).await {
                tracing::warn!(batch = %batch_id, error = %e, "inference_batch_mark_running_failed");
            }
        }
        let eng = self.clone();
        let began = Instant::now();
        let job = c.job;
        let (go_tx, go_rx) = tokio::sync::oneshot::channel::<()>();
        // The task waits for its abort handle to be stored before it runs, so
        // a forget or a cancel always finds a handle for a started item.
        let handle = tokio::spawn(async move {
            if go_rx.await.is_err() {
                return;
            }
            let inner = tokio::spawn((eng.seams.exec)(job));
            let _guard = AbortOnDrop(inner.abort_handle());
            let res = match inner.await {
                Ok(r) => r,
                Err(j) if j.is_panic() => Err(ExecErr::internal("the item's chat call panicked")),
                Err(_) => Err(ExecErr::internal("the item's chat call was stopped")),
            };
            eng.complete(batch_id, seq, res, began.elapsed()).await;
        });
        #[cfg(test)]
        self.attach_pause().await;
        let attached = {
            let mut inner = self.lock();
            match inner.batches.iter_mut().find(|b| b.batch_id == batch_id).and_then(|b| b.items.get_mut(seq)) {
                Some(it) if it.state == IState::Running => {
                    it.abort = Some(handle.abort_handle());
                    true
                }
                _ => false,
            }
        };
        if attached {
            let _ = go_tx.send(());
        } else {
            // Erased or cancelled before the handle could be stored.
            handle.abort();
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
    /// single route writes: model, backend, the usage units and the item's
    /// real status code, with the failure's code and reference (never its
    /// detail).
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
            end.http_status,
            end.elapsed_ms,
            reference,
            code,
        ));
    }

    async fn requeue(self: &Arc<Self>, batch_id: Uuid, seq: usize, delay: Duration) {
        match store::requeue_item(&self.db, batch_id, seq as i32).await {
            Ok(true) => {
                let now = self.now();
                let mut inner = self.lock();
                let Inner { batches, assigned, .. } = &mut *inner;
                if let Some(b) = batches.iter_mut().find(|b| b.batch_id == batch_id) {
                    if let Some(it) = b.items.get_mut(seq) {
                        if it.state == IState::Running {
                            it.state = IState::Queued;
                            it.not_before = Some(now + delay);
                            it.abort = None;
                            free_lane(assigned, it.lane.take());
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

    /// Test hook: lift every retry hold so a requeued item is released by the
    /// next tick instead of after its Retry-After.
    #[cfg(test)]
    pub(crate) fn release_holds(&self) {
        for b in self.lock().batches.iter_mut() {
            for it in b.items.iter_mut() {
                it.not_before = None;
            }
        }
        self.nudge();
    }

    /// Test hook: pause every item start between its task being made and its
    /// abort handle being stored.
    #[cfg(test)]
    pub(crate) fn set_attach_hook(&self, hook: Option<Arc<AttachHook>>) {
        *self.attach_hook.lock().unwrap_or_else(|p| p.into_inner()) = hook;
    }

    /// The item is over in memory; a batch with every item over leaves it.
    fn mark_ended(&self, batch_id: Uuid, seq: usize) {
        let mut inner = self.lock();
        let mut finished = false;
        let Inner { batches, assigned, .. } = &mut *inner;
        if let Some(b) = batches.iter_mut().find(|b| b.batch_id == batch_id) {
            if let Some(it) = b.items.get_mut(seq) {
                if it.state == IState::Running {
                    b.running = b.running.saturating_sub(1);
                }
                free_lane(assigned, it.lane.take());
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
    if !eng.reserve(spec.resident_bytes) {
        return Err(SubmitError::Refused(
            Refusal::new(503, "batch_memory_full", "this gateway holds as many running batches as it can; retry shortly").with_retry_after(30),
        ));
    }
    match store::insert_batch(eng.db(), caller, spec, idem, eng.instance()).await {
        Ok(store::Inserted::New(batch_id)) => {
            eng.admit(BatchRun::new(batch_id, caller, spec, eng.now()));
            Ok(Submitted { batch_id, replay: false })
        }
        Ok(store::Inserted::Replay(batch_id)) => {
            eng.unreserve(spec.resident_bytes);
            Ok(Submitted { batch_id, replay: true })
        }
        Ok(store::Inserted::Refused(r)) => {
            eng.unreserve(spec.resident_bytes);
            Err(SubmitError::Refused(r))
        }
        Err(e) => {
            eng.unreserve(spec.resident_bytes);
            Err(SubmitError::Db(e))
        }
    }
}

/// [`submit`] on its own task: the caller awaits it, but a caller whose
/// request is dropped mid-commit does not leave a stored batch the runner
/// never learns of.
pub async fn submit_detached(eng: Arc<Engine>, caller: Caller, spec: Arc<SubmitSpec>, idem: Option<String>) -> Result<Submitted, SubmitError> {
    let task = tokio::spawn(async move { submit(&eng, &caller, &spec, idem.as_deref()).await });
    match task.await {
        Ok(r) => r,
        Err(_) => Err(SubmitError::Refused(Refusal::new(500, "internal_error", "the submit did not complete; try again").with_retry_after(5))),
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

/// The batch as the API shows it: one list of every item, in submit order,
/// paged by `page`. `base` is the lane's collection path (the handle is
/// `<base>/<batch_id>`). `total` is the batch's item count.
pub async fn view(db: &PgPool, row: &store::BatchRow, base: &str, page: Page) -> Result<Value, sqlx::Error> {
    let (queued, running) = store::live_counts(db, row.batch_id).await?;
    let rows = store::load_items(db, row.batch_id, page.limit, page.offset).await?;
    let returned = rows.len() as i64;
    let total = i64::from(row.total);
    let truncated = page.offset + returned < total;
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
        "items": rows.iter().map(item_json).collect::<Vec<_>>(),
        "truncated": truncated,
        "returned": returned,
        "total": total,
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
/// `page` of `None` is a submit's answer: every item when the batch has
/// ended, else the first default page (the `next` of which a GET follows).
/// `None` when it is not theirs or never existed (the same answer).
pub async fn read(db: &PgPool, who: &Who, batch_id: Uuid, base: &str, page: Option<Page>) -> Result<Option<(bool, Value)>, sqlx::Error> {
    let Some(row) = store::load_visible(db, who, batch_id).await? else { return Ok(None) };
    let ended = is_ended(&row.status);
    let page = page.unwrap_or(if ended { Page::all() } else { Page::new(None, None) });
    let v = view(db, &row, base, page).await?;
    Ok(Some((ended, v)))
}

/// Hold the call until the batch ends or, with `after_done`, until more items
/// than that have ended; at most `secs` (never over [`MAX_WAIT_SECS`]). The
/// wake is the batch notify; another gateway instance's change is found on
/// the half-second fallback read. It decides only when the call returns, not
/// what it lists.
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

/// The live batches of an account, read inside an erase's transaction. Their
/// tasks are stopped with [`forget_batches`] once the erase has committed (a
/// rolled-back erase leaves them running).
pub async fn live_batches_of_account(db: &PgPool, username: &str) -> Result<Vec<Uuid>, sqlx::Error> {
    store::live_of_account(db, username).await
}

/// Stop batches here whose rows an erase has removed: a detached task
/// outlives its row. Safe to call twice.
pub fn forget_batches(ids: &[Uuid]) {
    if let Some(eng) = engine() {
        eng.forget(ids);
    }
}

/// Boot wiring: make the engine, fail this instance's orphans from before
/// the boot, start the gate and the sweeper (a managed loop, so a dead sweeper
/// pages the operator like every other loop).
pub fn spawn(state: Arc<AppState>) {
    let eng = Engine::production(state.clone());
    {
        let mut slot = ENGINE.write().unwrap_or_else(|p| p.into_inner());
        if slot.is_some() {
            return;
        }
        *slot = Some(eng.clone());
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

