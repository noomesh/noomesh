// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! `noo inference batch …` — many chat prompts as one batch (gateway
//! `routes/inference_batch.rs`, `POST|GET|DELETE /api/inference/batches`).
//!
//! * `noo inference batch <file|-> [flags]`: each input line is one item (a JSON
//!   object, or with `--text` a plain prompt). The flags fill the batch's
//!   `defaults`. The call submits with a wait, and when the batch has not
//!   ended follows it with long-polls until it does, then prints every item
//!   in input order;
//! * `noo inference batch status <batch_id> [--wait]`: one batch, every item;
//!   `--wait` follows it to its end;
//! * `noo inference batch cancel <batch_id>`: stop it, keep what finished.
//!
//! Exit codes (the contract in `output.rs`): 0 every item done; 7 the batch
//! ended `partial` (some item failed or was cancelled); 8 it ended `cancelled`
//! or `expired`; a refused submit keeps the codes every command uses (2 bad
//! input, 3 gateway unreachable, 4 not signed in or not allowed, 5 the gateway
//! refused it, with `Retry-After` named).
//!
//! The wire is a seam ([`Wire`]): the flow ([`drive`], [`follow`],
//! [`complete`]) runs against a scripted fake in the tests and against
//! `http::call_raw` live. Ctrl-C while following prints the batch id and how to
//! resume or cancel; it never cancels the batch.

use std::io::Read;
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use super::urlencode;
use crate::args::{ArgError, Args};
use crate::http::RawAnswer;
use crate::output::{fail, ExitCode};
use crate::ui;
use crate::{Globals, Unhandled};

const BATCHES: &str = "/api/inference/batches";
/// The most items one batch takes (an Operator or above; a User-tier account
/// gets [`MAX_ITEMS_USER`], which the route enforces and names).
const MAX_ITEMS: usize = 256;
const MAX_ITEMS_USER: usize = 64;
/// One item's request, and the whole submit body (the route's own bounds).
const MAX_ITEM_BYTES: usize = 256 * 1024;
const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
/// The largest input file read.
const MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024;
/// The longest the submit and each status poll are asked to hold (the route's bound).
const WAIT_SECS: u64 = 25;
/// The request budget of one call: the wait plus margin.
const CALL_TIMEOUT_SECS: u64 = 60;
/// Items per page when the whole list is read (the route's maximum).
const PAGE: u64 = 200;
/// Consecutive failed polls before a follow gives up (the batch keeps running).
const MAX_POLL_MISSES: u32 = 5;
/// Retries of a refused submit, only ever with an idempotency key.
const SUBMIT_RETRIES: u32 = 3;
const MAX_RETRY_SLEEP_SECS: u64 = 30;
/// A poll that returned at once with nothing new is not repeated faster than this.
const MIN_POLL_GAP: Duration = Duration::from_millis(500);

// ───────────────────────────── the wire seam ─────────────────────────────

/// What the flow needs of a transport: one request, and a way to wait.
pub(crate) trait Wire {
    fn call(&mut self, method: &str, path: &str, body: Option<&Value>, headers: &[(&str, &str)]) -> Result<RawAnswer, String>;
    fn sleep(&mut self, d: Duration);
}

/// The live gateway.
struct Live<'a> {
    g: &'a Globals,
}

impl Wire for Live<'_> {
    fn call(&mut self, method: &str, path: &str, body: Option<&Value>, headers: &[(&str, &str)]) -> Result<RawAnswer, String> {
        crate::http::call_raw(self.g, method, path, body, headers, CALL_TIMEOUT_SECS)
    }

    fn sleep(&mut self, d: Duration) {
        std::thread::sleep(d);
    }
}

// ───────────────────────────── failures ─────────────────────────────

/// A stop with its exit code, a machine-readable kind, the sentence and the next step.
#[derive(Debug, PartialEq)]
pub(crate) struct Failure {
    pub exit: ExitCode,
    pub kind: &'static str,
    pub msg: String,
    pub hint: Option<String>,
}

impl Failure {
    fn new(exit: ExitCode, kind: &'static str, msg: impl Into<String>) -> Failure {
        Failure { exit, kind, msg: msg.into(), hint: None }
    }

    fn hint(mut self, h: impl Into<String>) -> Failure {
        self.hint = Some(h.into());
        self
    }

    fn die(self, json: bool) -> ! {
        fail(json, self.exit, self.kind, &self.msg, self.hint.as_deref())
    }
}

fn unreachable_failure(msg: String) -> Failure {
    Failure::new(ExitCode::GatewayUnreachable, "gateway_unreachable", msg).hint("noo health")
}

fn bad_response(what: &str) -> Failure {
    Failure::new(ExitCode::Generic, "bad_response", format!("the gateway answered {what}"))
}

/// A failure after the batch exists: it keeps running, and this is how to pick it up.
fn resumable(f: Failure, id: &str) -> Failure {
    Failure { msg: format!("{} (batch {id} keeps running)", f.msg), hint: Some(format!("noo inference batch status {id} --wait")), ..f }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Op {
    Submit,
    Read,
    Cancel,
}

/// The route's refusal: `{"error": {"message", "code"}}`.
fn route_error(body: &str) -> Option<(String, String)> {
    let v: Value = serde_json::from_str(body).ok()?;
    let e = v.get("error")?;
    let code = e.get("code")?.as_str()?.to_string();
    let message = e.get("message").and_then(Value::as_str).unwrap_or("").to_string();
    Some((code, message))
}

/// The failure a non-2xx answer is.
fn failure_for(op: Op, a: &RawAnswer) -> Failure {
    let parsed = route_error(&a.body);
    let sentence = match &parsed {
        Some((code, message)) if !message.is_empty() => format!("{message} ({code})"),
        Some((code, _)) => code.clone(),
        None => crate::http::remote_error_message(a.status, BATCHES, &a.body),
    };
    match a.status {
        401 => Failure::new(ExitCode::AuthFailed, "auth_failed", "the gateway did not accept your sign-in").hint("noo auth login"),
        403 => Failure::new(ExitCode::AuthFailed, "forbidden", sentence),
        404 if op != Op::Submit && parsed.as_ref().is_some_and(|(c, _)| c == "not_found") => Failure::new(
            ExitCode::RemoteError,
            "not_found",
            "no such batch: it does not exist, belongs to another account, or its results have expired",
        ),
        404 => Failure::new(
            ExitCode::RemoteError,
            "gateway_needs_upgrade",
            "this gateway does not serve batch inference (no /api/inference/batches route): it needs an upgrade",
        )
        .hint("noo upgrade --stack"),
        429 | 503 => {
            let when = match a.retry_after {
                Some(s) => format!("retry in {s}s"),
                None => "retry shortly".to_string(),
            };
            Failure::new(ExitCode::RemoteError, "retry_later", format!("{sentence} — {when}"))
        }
        _ => Failure::new(ExitCode::RemoteError, "remote_error", sentence),
    }
}

fn parse_ok(a: &RawAnswer) -> Result<Value, Failure> {
    serde_json::from_str::<Value>(&a.body).map_err(|_| bad_response("with a body that is not JSON"))
}

// ───────────────────────────── the batch view ─────────────────────────────

/// A status after which a batch's items never change again.
pub(crate) fn is_ended(v: &Value) -> bool {
    matches!(v["status"].as_str(), Some("completed" | "partial" | "cancelled" | "expired"))
}

fn count(v: &Value, key: &str) -> i64 {
    v["counts"][key].as_i64().unwrap_or(0)
}

/// Items that have ended, whichever way: the number `after_done` waits past.
pub(crate) fn ended_count(v: &Value) -> i64 {
    count(v, "done") + count(v, "failed") + count(v, "cancelled")
}

/// The exit code of a batch's final view: 0 everything done (and any batch
/// still running), 7 partial, 8 cancelled or expired.
pub(crate) fn exit_code_for(v: &Value) -> i32 {
    match v["status"].as_str() {
        Some("partial") => ExitCode::BatchPartial as i32,
        Some("cancelled" | "expired") => ExitCode::BatchEnded as i32,
        _ => 0,
    }
}

fn short_id(v: &Value) -> String {
    let id = v["batch_id"].as_str().unwrap_or("?");
    id.get(..8).unwrap_or(id).to_string()
}

/// One line of progress for stderr.
pub(crate) fn progress_line(v: &Value) -> String {
    let mut parts = vec![format!("{} of {} ended", ended_count(v), count(v, "total")), format!("{} done", count(v, "done"))];
    for (key, word) in [("failed", "failed"), ("cancelled", "cancelled"), ("running", "running"), ("queued", "queued")] {
        if count(v, key) > 0 {
            parts.push(format!("{} {word}", count(v, key)));
        }
    }
    let replay = if v["idempotent_replay"] == json!(true) { " (the same submit as an earlier call)" } else { "" };
    format!("batch {}: {}{replay}", short_id(v), parts.join(", "))
}

/// The closing (or current) line of a batch.
pub(crate) fn summary_line(v: &Value) -> String {
    let mut parts = vec![format!("{} of {} done", count(v, "done"), count(v, "total"))];
    for key in ["failed", "cancelled", "running", "queued"] {
        if count(v, key) > 0 {
            parts.push(format!("{} {key}", count(v, key)));
        }
    }
    format!("{}: {}", v["status"].as_str().unwrap_or("?"), parts.join(", "))
}

/// Prints a progress line only when it says something new.
#[derive(Default)]
pub(crate) struct ProgressLog {
    last: String,
}

impl ProgressLog {
    pub(crate) fn line_if_new(&mut self, v: &Value) -> Option<String> {
        let line = progress_line(v);
        if line == self.last {
            return None;
        }
        self.last = line.clone();
        Some(line)
    }
}

fn batch_path(id: &str) -> String {
    format!("{BATCHES}/{}", urlencode(id))
}

// ───────────────────────────── the flow ─────────────────────────────

struct ReadErr {
    transient: bool,
    failure: Failure,
    retry_after: Option<u64>,
}

/// One status read. A poll that fails for a reason that may pass (no answer,
/// 429, 5xx) is `transient`; a refusal that will not change is not.
fn read_view(w: &mut dyn Wire, id: &str, query: &str) -> Result<Value, ReadErr> {
    let path = format!("{}?{query}", batch_path(id));
    let a = match w.call("GET", &path, None, &[]) {
        Ok(a) => a,
        Err(m) => return Err(ReadErr { transient: true, failure: unreachable_failure(m), retry_after: None }),
    };
    if a.status == 200 {
        return parse_ok(&a).map_err(|failure| ReadErr { transient: false, failure, retry_after: None });
    }
    let transient = a.status == 429 || a.status >= 500;
    Err(ReadErr { transient, failure: failure_for(Op::Read, &a), retry_after: a.retry_after })
}

/// The submit. A refused one (429, 503) is retried, bounded, only when the
/// caller gave an idempotency key: the same key makes the retry safe.
fn submit(w: &mut dyn Wire, body: &Value, key: Option<&str>) -> Result<Value, Failure> {
    let headers: Vec<(&str, &str)> = key.map(|k| vec![("Idempotency-Key", k)]).unwrap_or_default();
    let mut retries = 0u32;
    loop {
        let a = w.call("POST", BATCHES, Some(body), &headers).map_err(unreachable_failure)?;
        if matches!(a.status, 200 | 202) {
            return parse_ok(&a);
        }
        if matches!(a.status, 429 | 503) && key.is_some() && retries < SUBMIT_RETRIES {
            retries += 1;
            let secs = a.retry_after.unwrap_or(5).clamp(1, MAX_RETRY_SLEEP_SECS);
            if !ui::quiet() {
                eprintln!("the gateway asked to wait: retrying in {secs}s with the same idempotency key ({retries} of {SUBMIT_RETRIES})");
            }
            w.sleep(Duration::from_secs(secs));
            continue;
        }
        return Err(failure_for(Op::Submit, &a));
    }
}

/// Follow a batch with long-polls until it has ended: `after_done` advances
/// with what has ended, so each call wakes on progress. A poll that fails for a
/// passing reason is retried (bounded); the batch is never cancelled here.
fn follow(w: &mut dyn Wire, id: &str, first: Value, progress: &mut dyn FnMut(&Value)) -> Result<Value, Failure> {
    let mut view = first;
    progress(&view);
    let mut misses = 0u32;
    while !is_ended(&view) {
        let began = Instant::now();
        let query = format!("wait={WAIT_SECS}&after_done={}&limit=1", ended_count(&view));
        match read_view(w, id, &query) {
            Ok(next) => {
                misses = 0;
                progress(&next);
                let moved = ended_count(&next) != ended_count(&view) || next["status"] != view["status"];
                view = next;
                if !moved && began.elapsed() < MIN_POLL_GAP {
                    w.sleep(MIN_POLL_GAP);
                }
            }
            Err(e) if e.transient => {
                misses += 1;
                if misses >= MAX_POLL_MISSES {
                    return Err(e.failure);
                }
                w.sleep(Duration::from_secs(e.retry_after.unwrap_or(2).clamp(1, MAX_RETRY_SLEEP_SECS)));
            }
            Err(e) => return Err(e.failure),
        }
    }
    Ok(view)
}

/// Every item of the batch: `first` is a page from offset 0; the rest is read
/// by following `next` until the list is whole. The answer is `first`'s view
/// with one complete item list and no `next`.
fn complete(w: &mut dyn Wire, id: &str, first: Value) -> Result<Value, Failure> {
    let mut view = first;
    let mut items: Vec<Value> = view["items"].as_array().cloned().unwrap_or_default();
    while view["truncated"].as_bool() == Some(true) {
        let offset = view["next"]["offset"].as_u64().unwrap_or(items.len() as u64);
        let next = read_view(w, id, &format!("limit={PAGE}&offset={offset}")).map_err(|e| e.failure)?;
        let got = next["items"].as_array().cloned().unwrap_or_default();
        if got.is_empty() {
            return Err(bad_response("with an empty page before the item list was whole"));
        }
        items.extend(got);
        view = next;
    }
    view["returned"] = json!(items.len());
    view["items"] = Value::Array(items);
    view["truncated"] = json!(false);
    if let Some(o) = view.as_object_mut() {
        o.remove("next");
    }
    Ok(view)
}

/// What a submit came to.
#[derive(Debug)]
pub(crate) enum Driven {
    /// `--no-wait`: the handle, the batch still running.
    Handle(Value),
    /// The batch ended: its view with every item.
    Done(Value),
}

/// Submit, then (unless `no_wait`) follow to the end and read every item.
/// `on_handle` gets the batch id once the batch exists and is still running.
pub(crate) fn drive(
    w: &mut dyn Wire,
    body: &Value,
    key: Option<&str>,
    no_wait: bool,
    progress: &mut dyn FnMut(&Value),
    on_handle: &mut dyn FnMut(&str),
) -> Result<Driven, Failure> {
    let first = submit(w, body, key)?;
    let id = first["batch_id"].as_str().ok_or_else(|| bad_response("without a batch id"))?.to_string();
    if is_ended(&first) {
        return complete(w, &id, first).map(Driven::Done).map_err(|f| resumable(f, &id));
    }
    if no_wait {
        return Ok(Driven::Handle(first));
    }
    on_handle(&id);
    let ended = follow(w, &id, first, progress).map_err(|f| resumable(f, &id))?;
    complete(w, &id, ended).map(Driven::Done).map_err(|f| resumable(f, &id))
}

/// One batch's view with every item; with `wait`, after following it to its end.
pub(crate) fn status_flow(w: &mut dyn Wire, id: &str, wait: bool, progress: &mut dyn FnMut(&Value)) -> Result<Value, Failure> {
    let first = read_view(w, id, "limit=1").map_err(|e| e.failure)?;
    let view = if wait && !is_ended(&first) { follow(w, id, first, progress).map_err(|f| resumable(f, id))? } else { first };
    complete(w, id, view)
}

/// Cancel: the route answers with the batch and `cancel: requested | already_ended`.
pub(crate) fn cancel_flow(w: &mut dyn Wire, id: &str) -> Result<Value, Failure> {
    let a = w.call("DELETE", &batch_path(id), None, &[]).map_err(unreachable_failure)?;
    if a.status == 200 {
        return parse_ok(&a);
    }
    Err(failure_for(Op::Cancel, &a))
}

// ───────────────────────────── input ─────────────────────────────

/// One input line as an item, with the line it came from.
pub(crate) type Numbered = (usize, Value);

/// The items of an input file, in order. A line is a JSON object (an item;
/// `id` defaults to the line number) or, with `plain`, a prompt. Blank lines
/// are skipped but counted, so an id and an error name the line in the file.
/// An error names the line and never repeats its content.
pub(crate) fn parse_input(text: &str, plain: bool) -> Result<Vec<Numbered>, String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut items = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let n = i + 1;
        if line.trim().is_empty() {
            continue;
        }
        if plain {
            items.push((n, json!({"id": n.to_string(), "prompt": line})));
            continue;
        }
        let parsed: Value = serde_json::from_str(line).map_err(|e| format!("line {n}: not valid JSON (column {})", e.column()))?;
        let Value::Object(mut o) = parsed else {
            return Err(format!("line {n}: each line must be a JSON object (an item)"));
        };
        let new_id: Option<String> = match o.get("id") {
            None | Some(Value::Null) => Some(n.to_string()),
            Some(Value::String(_)) => None,
            Some(Value::Number(num)) => Some(num.to_string()),
            Some(_) => return Err(format!("line {n}: \"id\" must be a string or a number")),
        };
        if let Some(id) = new_id {
            o.insert("id".to_string(), Value::String(id));
        }
        items.push((n, Value::Object(o)));
    }
    Ok(items)
}

/// The route's limits, checked here for a clear early message; the route
/// stays the judge (a User-tier account's 64-item cap is its to name).
pub(crate) fn check_limits(items: &[Numbered], body: &Value) -> Result<(), String> {
    if items.is_empty() {
        return Err("the input has no items (blank lines are skipped)".to_string());
    }
    if items.len() > MAX_ITEMS {
        return Err(format!(
            "{} items: one batch takes at most {MAX_ITEMS} ({MAX_ITEMS_USER} for a user-tier account); split the file",
            items.len()
        ));
    }
    for (line, item) in items {
        let size = item.to_string().len();
        if size > MAX_ITEM_BYTES {
            return Err(format!("line {line}: the item is {size} bytes; one item may be at most {MAX_ITEM_BYTES}"));
        }
    }
    let total = body.to_string().len();
    if total > MAX_BODY_BYTES {
        return Err(format!("the batch is {total} bytes; one submit takes at most {MAX_BODY_BYTES}; split the file"));
    }
    Ok(())
}

/// What `noo inference batch` was asked.
#[derive(Debug, PartialEq)]
pub(crate) struct SubmitArgs {
    pub file: String,
    pub model: Option<String>,
    pub system: Option<String>,
    pub max_tokens: Option<u64>,
    pub temperature: Option<f64>,
    pub concurrency: Option<u64>,
    pub deadline: Option<u64>,
    pub no_wait: bool,
    pub key: Option<String>,
    pub text: bool,
}

fn within(name: &str, v: Option<u64>, lo: u64, hi: u64) -> Result<Option<u64>, ArgError> {
    match v {
        Some(n) if !(lo..=hi).contains(&n) => Err(ArgError::new(format!("{name} must be a whole number from {lo} to {hi}"))),
        other => Ok(other),
    }
}

/// Every flag is asked before the positional (the usage tie test relies on it).
pub(crate) fn parse_submit_with(a: &mut Args) -> Result<SubmitArgs, ArgError> {
    let model = a.value(&["--model", "-m"])?;
    let system = a.value(&["--system"])?;
    let max_tokens = within("--max-tokens", a.number::<u64>(&["--max-tokens"])?, 1, 1_000_000)?;
    let temperature = a.number::<f64>(&["--temperature", "-t"])?;
    let concurrency = within("--concurrency", a.number::<u64>(&["--concurrency"])?, 1, 16)?;
    let deadline = within("--deadline", a.number::<u64>(&["--deadline"])?, 1, 7200)?;
    let wait = a.flag(&["--wait"]);
    let no_wait = a.flag(&["--no-wait"]);
    let key = a.value(&["--idempotency-key"])?;
    let text = a.flag(&["--text"]);
    let file = a.one("<file>")?;
    if wait && no_wait {
        return Err(ArgError::new("--wait and --no-wait cannot be used together"));
    }
    if let Some(t) = temperature {
        if !(0.0..=2.0).contains(&t) {
            return Err(ArgError::new("--temperature must be a number from 0 to 2"));
        }
    }
    if let Some(k) = &key {
        if k.is_empty() || k.len() > 200 || !k.chars().all(|c| c.is_ascii_graphic()) {
            return Err(ArgError::new("--idempotency-key must be 1-200 visible ASCII characters"));
        }
    }
    Ok(SubmitArgs { file, model, system, max_tokens, temperature, concurrency, deadline, no_wait, key, text })
}

/// The submit body: the items, the flags as `defaults`, the batch settings,
/// and `wait` (the route's long wait, or 0 for `--no-wait`).
pub(crate) fn build_body(a: &SubmitArgs, items: &[Numbered]) -> Value {
    let mut defaults = Map::new();
    if let Some(m) = &a.model {
        defaults.insert("model".to_string(), json!(m));
    }
    if let Some(s) = &a.system {
        defaults.insert("system".to_string(), json!(s));
    }
    if let Some(n) = a.max_tokens {
        defaults.insert("max_tokens".to_string(), json!(n));
    }
    if let Some(t) = a.temperature {
        defaults.insert("temperature".to_string(), json!(t));
    }
    let mut body = Map::new();
    body.insert("items".to_string(), Value::Array(items.iter().map(|(_, v)| v.clone()).collect()));
    if !defaults.is_empty() {
        body.insert("defaults".to_string(), Value::Object(defaults));
    }
    if let Some(c) = a.concurrency {
        body.insert("concurrency".to_string(), json!(c));
    }
    if let Some(d) = a.deadline {
        body.insert("deadline_s".to_string(), json!(d));
    }
    body.insert("wait".to_string(), json!(if a.no_wait { 0 } else { WAIT_SECS }));
    Value::Object(body)
}

/// The input: a file, or stdin for `-`. Never more than [`MAX_INPUT_BYTES`].
fn read_input(file: &str) -> Result<String, String> {
    let mut buf = Vec::new();
    let read = if file == "-" {
        std::io::stdin().lock().take(MAX_INPUT_BYTES + 1).read_to_end(&mut buf)
    } else {
        std::fs::File::open(file).and_then(|f| f.take(MAX_INPUT_BYTES + 1).read_to_end(&mut buf))
    };
    read.map_err(|e| format!("cannot read {}: {e}", if file == "-" { "stdin" } else { file }))?;
    if buf.len() as u64 > MAX_INPUT_BYTES {
        return Err(format!("the input is over {MAX_INPUT_BYTES} bytes; split the file"));
    }
    String::from_utf8(buf).map_err(|_| "the input is not valid UTF-8".to_string())
}

// ───────────────────────────── rendering ─────────────────────────────

fn seconds(ms: i64) -> String {
    format!("{:.1}s", ms as f64 / 1000.0)
}

/// One item as a block: its id, state, where it ran and how long it took,
/// then its text, or for one that did not finish the code and message.
pub(crate) fn render_item(item: &Value) -> String {
    let id = item["id"].as_str().unwrap_or("?");
    let state = item["state"].as_str().unwrap_or("?");
    let mut head = format!("{}  {}", ui::emph(id), ui::state(state));
    if let Some(s) = item["served"].as_object() {
        let node = s.get("node").and_then(Value::as_str);
        let model = s.get("model").and_then(Value::as_str);
        let served = match (node, model) {
            (Some(n), Some(m)) => Some(format!("{n} / {m}")),
            (Some(x), None) | (None, Some(x)) => Some(x.to_string()),
            (None, None) => None,
        };
        if let Some(sv) = served {
            head.push_str(&format!("  {}", ui::muted(&sv)));
        }
    }
    if let Some(ms) = item["elapsed_ms"].as_i64() {
        head.push_str(&format!("  {}", ui::muted(&seconds(ms))));
    }
    let mut out = vec![head];
    match item["text"].as_str().filter(|t| !t.is_empty()) {
        Some(text) => out.push(text.to_string()),
        None => {
            if let Some(e) = item["error"].as_object() {
                let code = e.get("code").and_then(Value::as_str).unwrap_or("error");
                let message = e.get("message").and_then(Value::as_str).unwrap_or("");
                let safe = if e.get("retry_safe").and_then(Value::as_bool) == Some(true) { " (safe to resubmit)" } else { "" };
                out.push(format!("{code} {} {message}{safe}", ui::dash()));
            }
        }
    }
    out.join("\n")
}

// ───────────────────────────── Ctrl-C ─────────────────────────────

/// What is written to stderr when Ctrl-C ends a follow.
pub(crate) fn interrupt_note(id: &str) -> String {
    format!(
        "\nStopped following batch {id}; it keeps running.\n  resume: noo inference batch status {id} --wait\n  cancel: noo inference batch cancel {id}\n"
    )
}

static INTERRUPT_NOTE: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();

extern "C" fn on_interrupt(sig: libc::c_int) {
    if let Some(note) = INTERRUPT_NOTE.get() {
        // SAFETY: write(2) of an immutable buffer is async-signal-safe.
        let _ = unsafe { libc::write(2, note.as_ptr() as *const libc::c_void, note.len()) };
    }
    // Re-raise with the default action so the exit status is the signal's.
    // SAFETY: restoring a disposition and raising on our own process.
    unsafe {
        libc::signal(sig, libc::SIG_DFL);
        libc::raise(sig);
    }
}

/// From now until the process ends, Ctrl-C prints [`interrupt_note`] for `id`
/// and stops. It does not cancel the batch.
fn install_interrupt_note(id: &str) {
    if INTERRUPT_NOTE.set(interrupt_note(id).into_bytes()).is_err() {
        return;
    }
    // SAFETY: installing a handler for one signal on our own process.
    unsafe {
        let handler = on_interrupt as *const () as libc::sighandler_t;
        libc::signal(libc::SIGINT, handler);
    }
}

// ───────────────────────────── commands ─────────────────────────────

/// A batch's items and summary, and the exit code its status maps to.
fn print_final(g: &Globals, v: &Value) -> i32 {
    let code = exit_code_for(v);
    if g.json {
        println!("{v}");
        return code;
    }
    let items = v["items"].as_array().cloned().unwrap_or_default();
    if g.quiet {
        for item in &items {
            if let Some(t) = item["text"].as_str().filter(|t| !t.is_empty()) {
                ui::value(t);
            }
        }
        return code;
    }
    for item in &items {
        ui::say(&render_item(item));
        ui::blank();
    }
    let line = summary_line(v);
    if !is_ended(v) {
        ui::step(&line);
    } else if code == 0 {
        ui::done(&line);
    } else {
        ui::warned(&line);
    }
    code
}

fn print_handle(g: &Globals, v: &Value) {
    if g.json {
        println!("{v}");
        return;
    }
    let id = v["batch_id"].as_str().unwrap_or("?");
    ui::done("batch submitted");
    ui::value(id);
    ui::guide(&[
        (&format!("noo inference batch status {id} --wait"), "follow it to its end and print every result"),
        (&format!("noo inference batch cancel {id}"), "stop it; the results already finished are kept"),
    ]);
}

/// `noo inference batch <file|-> [-m <model>] [--system <text>] [--max-tokens <n>]
///  [-t <temperature>] [--concurrency <n>] [--deadline <secs>] [--text]
///  [--wait | --no-wait] [--idempotency-key <key>]` — POST /api/inference/batches.
pub fn inference_batch_run(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let a = parse_submit_with(&mut Args::new(args))?;
    let text = read_input(&a.file).unwrap_or_else(|m| fail(g.json, ExitCode::Usage, "bad_input", &m, None));
    let items = parse_input(&text, a.text).unwrap_or_else(|m| {
        fail(g.json, ExitCode::Usage, "bad_input", &m, Some("one JSON object per line, or --text for one prompt per line"))
    });
    let body = build_body(&a, &items);
    if let Err(m) = check_limits(&items, &body) {
        fail(g.json, ExitCode::Usage, "batch_too_large", &m, None);
    }
    let show = !g.json && !ui::quiet();
    let mut log = ProgressLog::default();
    let mut progress = |v: &Value| {
        if show {
            if let Some(line) = log.line_if_new(v) {
                eprintln!("{line}");
            }
        }
    };
    let mut live = Live { g };
    match drive(&mut live, &body, a.key.as_deref(), a.no_wait, &mut progress, &mut |id: &str| install_interrupt_note(id)) {
        Ok(Driven::Handle(v)) => {
            print_handle(g, &v);
            Ok(0)
        }
        Ok(Driven::Done(v)) => Ok(print_final(g, &v)),
        Err(f) => f.die(g.json),
    }
}

/// `noo inference batch status <batch_id> [--wait]` — GET /api/inference/batches/{id}.
pub fn inference_batch_status(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let mut a = Args::new(args);
    let wait = a.flag(&["--wait"]);
    let id = a.one("<batch_id>")?;
    let show = !g.json && !ui::quiet();
    let mut log = ProgressLog::default();
    let mut progress = |v: &Value| {
        if wait {
            install_interrupt_note(&id);
        }
        if show {
            if let Some(line) = log.line_if_new(v) {
                eprintln!("{line}");
            }
        }
    };
    let mut live = Live { g };
    match status_flow(&mut live, &id, wait, &mut progress) {
        Ok(v) => Ok(print_final(g, &v)),
        Err(f) => f.die(g.json),
    }
}

/// `noo inference batch cancel <batch_id>` — DELETE /api/inference/batches/{id}.
pub fn inference_batch_cancel(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let id = Args::new(args).one("<batch_id>")?;
    let mut live = Live { g };
    match cancel_flow(&mut live, &id) {
        Ok(v) => {
            if g.json {
                println!("{v}");
            } else {
                match v["cancel"].as_str() {
                    Some("already_ended") => ui::done("the batch had already ended; nothing to cancel"),
                    _ => ui::done("cancel requested: running items stop and the rest end cancelled"),
                }
                ui::say(&summary_line(&v));
                ui::guide(&[(&format!("noo inference batch status {id}"), "every item, with the results already finished")]);
            }
            Ok(0)
        }
        Err(f) => f.die(g.json),
    }
}

// ───────────────────────────── tests ─────────────────────────────

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::*;

    fn a(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn args_of(v: &[&str]) -> Result<SubmitArgs, ArgError> {
        parse_submit_with(&mut Args::new(&a(v)))
    }

    /// One recorded call: method, path, body, extra headers.
    type Call = (String, String, Option<Value>, Vec<(String, String)>);

    /// A scripted gateway: replies in order, every call recorded.
    struct Fake {
        replies: VecDeque<Result<RawAnswer, String>>,
        calls: Vec<Call>,
        slept: Vec<Duration>,
    }

    impl Fake {
        fn new(replies: Vec<Result<RawAnswer, String>>) -> Fake {
            Fake { replies: replies.into(), calls: Vec::new(), slept: Vec::new() }
        }

        fn paths(&self) -> Vec<String> {
            self.calls.iter().map(|c| format!("{} {}", c.0, c.1)).collect()
        }
    }

    impl Wire for Fake {
        fn call(&mut self, method: &str, path: &str, body: Option<&Value>, headers: &[(&str, &str)]) -> Result<RawAnswer, String> {
            self.calls.push((
                method.to_string(),
                path.to_string(),
                body.cloned(),
                headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
            ));
            self.replies.pop_front().expect("the flow made a call the script did not expect")
        }

        fn sleep(&mut self, d: Duration) {
            self.slept.push(d);
        }
    }

    fn reply(status: u16, v: Value) -> Result<RawAnswer, String> {
        Ok(RawAnswer { status, retry_after: None, body: v.to_string() })
    }

    fn refusal(status: u16, code: &str, message: &str, retry_after: Option<u64>) -> Result<RawAnswer, String> {
        Ok(RawAnswer { status, retry_after, body: json!({"error": {"message": message, "type": "x", "code": code}}).to_string() })
    }

    const ID: &str = "3f2a9c1e-0000-4000-8000-000000000001";

    fn item(id: &str, state: &str) -> Value {
        let text = if state == "done" { json!(format!("answer {id}")) } else { Value::Null };
        json!({"id": id, "state": state, "text": text, "usage": null, "served": null, "elapsed_ms": 1200, "error": null})
    }

    /// A batch view: `items` is the page, `total` the batch's count.
    fn view(status: &str, counts: [i64; 4], items: Vec<Value>, total: i64, offset: i64) -> Value {
        let [done, failed, cancelled, running] = counts;
        let returned = items.len() as i64;
        let truncated = offset + returned < total;
        let mut v = json!({
            "batch_id": ID, "status": status, "path": format!("{BATCHES}/{ID}"),
            "counts": {"total": total, "done": done, "failed": failed, "cancelled": cancelled,
                       "queued": total - done - failed - cancelled - running, "running": running},
            "items": items, "truncated": truncated, "returned": returned, "total": total,
        });
        if truncated {
            v["next"] = json!({"offset": offset + returned});
        }
        v
    }

    fn noop_progress() -> impl FnMut(&Value) {
        |_| {}
    }

    // ── input ──

    #[test]
    fn jsonl_lines_become_items_with_the_line_number_as_the_default_id() {
        let text = "{\"prompt\": \"a\"}\n\n   \n{\"id\": \"x\", \"prompt\": \"b\", \"system\": \"s\"}\n{\"id\": 7, \"messages\": [{\"role\": \"user\", \"content\": \"c\"}]}\r\n";
        let items = parse_input(text, false).unwrap();
        let lines: Vec<usize> = items.iter().map(|(n, _)| *n).collect();
        assert_eq!(lines, vec![1, 4, 5], "blank lines are skipped but counted");
        assert_eq!(items[0].1["id"], "1");
        assert_eq!(items[1].1["id"], "x");
        assert_eq!(items[1].1["system"], "s", "per-item fields pass through");
        assert_eq!(items[2].1["id"], "7", "a numeric id becomes the string the route wants");
    }

    #[test]
    fn a_bad_line_names_its_line_and_never_its_content() {
        let e = parse_input("{\"prompt\": \"ok\"}\n{\"prompt\": \"SECRET-TOKEN-123\" oops}\n", false).unwrap_err();
        assert!(e.contains("line 2") && e.contains("not valid JSON"), "{e}");
        assert!(!e.contains("SECRET"), "the content is never echoed: {e}");
        let e = parse_input("[\"SECRET-TOKEN-123\"]", false).unwrap_err();
        assert!(e.contains("line 1") && e.contains("JSON object") && !e.contains("SECRET"), "{e}");
        let e = parse_input("{\"id\": [\"SECRET-TOKEN-123\"], \"prompt\": \"p\"}", false).unwrap_err();
        assert!(e.contains("line 1") && e.contains("\"id\"") && !e.contains("SECRET"), "{e}");
    }

    #[test]
    fn text_mode_takes_one_prompt_per_line() {
        let items = parse_input("first prompt\n\nsecond {\"not\": \"json\"}\n", true).unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].1, json!({"id": "1", "prompt": "first prompt"}));
        assert_eq!(items[1].0, 3);
        assert_eq!(items[1].1["prompt"], "second {\"not\": \"json\"}", "a line is a prompt, never parsed");
        assert!(parse_input("\u{feff}hello\n", true).unwrap()[0].1["prompt"] == "hello", "a BOM is dropped");
    }

    #[test]
    fn the_limits_are_checked_before_anything_is_sent() {
        let body = json!({"items": []});
        assert!(check_limits(&[], &body).unwrap_err().contains("no items"));
        let many: Vec<Numbered> = (1..=MAX_ITEMS + 1).map(|n| (n, json!({"id": n.to_string(), "prompt": "p"}))).collect();
        let e = check_limits(&many, &body).unwrap_err();
        assert!(e.contains("257 items") && e.contains("256") && e.contains("64"), "{e}");
        let big = vec![(3usize, json!({"id": "a", "prompt": "x".repeat(MAX_ITEM_BYTES)}))];
        let e = check_limits(&big, &body).unwrap_err();
        assert!(e.contains("line 3") && e.contains("at most 262144"), "{e}");
        let huge_body = json!({"items": ["x".repeat(MAX_BODY_BYTES)]});
        let small = vec![(1usize, json!({"id": "a", "prompt": "p"}))];
        assert!(check_limits(&small, &huge_body).unwrap_err().contains("2097152"));
        assert!(check_limits(&small, &body).is_ok());
    }

    // ── arguments and body ──

    #[test]
    fn the_flags_fill_the_defaults_and_the_body_carries_the_settings() {
        let args = args_of(&[
            "in.jsonl", "-m", "qwen", "--system", "be brief", "--max-tokens", "64", "--temperature", "0.2",
            "--concurrency", "4", "--deadline", "600", "--idempotency-key", "run-1",
        ])
        .unwrap();
        assert_eq!(args.file, "in.jsonl");
        assert_eq!(args.key.as_deref(), Some("run-1"));
        let items = parse_input("{\"prompt\": \"a\"}\n{\"prompt\": \"b\", \"model\": \"own\"}\n", false).unwrap();
        let body = build_body(&args, &items);
        assert_eq!(body["defaults"], json!({"model": "qwen", "system": "be brief", "max_tokens": 64, "temperature": 0.2}));
        assert_eq!(body["items"][1]["model"], "own", "an item keeps its own override");
        assert_eq!((body["concurrency"].clone(), body["deadline_s"].clone(), body["wait"].clone()), (json!(4), json!(600), json!(25)));
        assert!(body.get("idempotency_key").is_none(), "the key is a header, never a body field");
    }

    #[test]
    fn no_flags_means_no_defaults_and_no_wait_sends_zero() {
        let body = build_body(&args_of(&["-"]).unwrap(), &parse_input("p\n", true).unwrap());
        assert!(body.get("defaults").is_none() && body.get("concurrency").is_none() && body.get("deadline_s").is_none(), "{body}");
        let body = build_body(&args_of(&["f", "--no-wait"]).unwrap(), &parse_input("p\n", true).unwrap());
        assert_eq!(body["wait"], 0);
        assert!(args_of(&["f", "--wait"]).is_ok());
    }

    #[test]
    fn bad_arguments_are_refused_with_a_reason() {
        assert!(args_of(&[]).unwrap_err().0.contains("missing <file>"));
        assert!(args_of(&["a", "b"]).is_err());
        assert!(args_of(&["f", "--wait", "--no-wait"]).unwrap_err().0.contains("together"));
        assert!(args_of(&["f", "--concurrency", "17"]).unwrap_err().0.contains("1 to 16"));
        assert!(args_of(&["f", "--deadline", "0"]).unwrap_err().0.contains("1 to 7200"));
        assert!(args_of(&["f", "--max-tokens", "0"]).is_err());
        assert!(args_of(&["f", "--temperature", "3"]).unwrap_err().0.contains("0 to 2"));
        assert!(args_of(&["f", "--idempotency-key", "has space"]).unwrap_err().0.contains("visible ASCII"));
        assert!(args_of(&["f", "--bogus"]).is_err());
        let g = Globals { json: false, verbose: false, gateway_override: None, timeout_secs: None, token: None, quiet: false };
        assert!(inference_batch_run(&g, &a(&[])).is_err());
        assert!(inference_batch_status(&g, &a(&[])).is_err());
        assert!(inference_batch_cancel(&g, &a(&["a", "b"])).is_err());
    }

    // ── the flow ──

    #[test]
    fn a_small_batch_comes_back_whole_from_the_submit_alone() {
        let done = view("completed", [2, 0, 0, 0], vec![item("a", "done"), item("b", "done")], 2, 0);
        let mut w = Fake::new(vec![reply(200, done)]);
        let body = json!({"items": [{"id": "a", "prompt": "p"}], "wait": 25});
        let out = drive(&mut w, &body, Some("run-1"), false, &mut noop_progress(), &mut |_| panic!("no handle for an ended batch")).unwrap();
        let Driven::Done(v) = out else { panic!("expected a final view") };
        assert_eq!(v["items"].as_array().unwrap().len(), 2);
        assert_eq!(exit_code_for(&v), 0);
        assert_eq!(w.paths(), vec![format!("POST {BATCHES}")]);
        assert_eq!(w.calls[0].2.as_ref().unwrap(), &body);
        assert_eq!(w.calls[0].3, vec![("Idempotency-Key".to_string(), "run-1".to_string())], "the key rides as the header");
    }

    #[test]
    fn a_submit_without_a_key_sends_no_idempotency_header() {
        let mut w = Fake::new(vec![reply(200, view("completed", [1, 0, 0, 0], vec![item("a", "done")], 1, 0))]);
        drive(&mut w, &json!({}), None, false, &mut noop_progress(), &mut |_| {}).unwrap();
        assert!(w.calls[0].3.is_empty());
    }

    #[test]
    fn a_running_batch_is_followed_with_after_done_advancing_then_every_item_is_read() {
        let first = view("running", [0, 0, 0, 3], vec![item("a", "running")], 3, 0);
        let mid = view("running", [1, 0, 0, 2], vec![item("a", "done")], 3, 0);
        let last = view("completed", [3, 0, 0, 0], vec![item("a", "done")], 3, 0);
        let rest = view("completed", [3, 0, 0, 0], vec![item("b", "done"), item("c", "done")], 3, 1);
        let mut w = Fake::new(vec![reply(202, first), reply(200, mid), reply(200, last), reply(200, rest)]);
        let mut seen = Vec::new();
        let mut handle = None;
        let out = drive(&mut w, &json!({}), None, false, &mut |v: &Value| seen.push(ended_count(v)), &mut |id: &str| handle = Some(id.to_string())).unwrap();
        assert_eq!(handle.as_deref(), Some(ID), "the id is handed over before the follow starts");
        assert_eq!(
            w.paths(),
            vec![
                format!("POST {BATCHES}"),
                format!("GET {BATCHES}/{ID}?wait=25&after_done=0&limit=1"),
                format!("GET {BATCHES}/{ID}?wait=25&after_done=1&limit=1"),
                format!("GET {BATCHES}/{ID}?limit=200&offset=1"),
            ]
        );
        assert_eq!(seen, vec![0, 1, 3], "one callback per answer, first the submit's");
        let Driven::Done(v) = out else { panic!("expected a final view") };
        let ids: Vec<&str> = v["items"].as_array().unwrap().iter().map(|i| i["id"].as_str().unwrap()).collect();
        assert_eq!(ids, vec!["a", "b", "c"], "input order, one whole list");
        assert_eq!((v["truncated"].clone(), v["returned"].clone()), (json!(false), json!(3)));
        assert!(v.get("next").is_none());
        assert!(w.calls.iter().all(|c| c.0 != "DELETE"), "following never cancels");
    }

    #[test]
    fn no_wait_prints_the_handle_and_follows_nothing() {
        let mut w = Fake::new(vec![reply(202, view("queued", [0, 0, 0, 0], vec![item("a", "queued")], 1, 0))]);
        let out = drive(&mut w, &json!({"wait": 0}), None, true, &mut noop_progress(), &mut |_| panic!("no follow")).unwrap();
        assert!(matches!(out, Driven::Handle(ref v) if v["batch_id"] == ID), "{out:?}");
        assert_eq!(w.calls.len(), 1);
    }

    #[test]
    fn the_item_list_is_assembled_across_pages() {
        let p1 = view("completed", [5, 0, 0, 0], vec![item("a", "done"), item("b", "done")], 5, 0);
        let p2 = view("completed", [5, 0, 0, 0], vec![item("c", "done"), item("d", "done")], 5, 2);
        let p3 = view("completed", [5, 0, 0, 0], vec![item("e", "done")], 5, 4);
        let mut w = Fake::new(vec![reply(200, p2), reply(200, p3)]);
        let v = complete(&mut w, ID, p1).unwrap();
        assert_eq!(v["items"].as_array().unwrap().len(), 5);
        assert_eq!(w.paths(), vec![format!("GET {BATCHES}/{ID}?limit=200&offset=2"), format!("GET {BATCHES}/{ID}?limit=200&offset=4")]);
        // A page that comes back empty while the list is short stops, never loops.
        let short = view("completed", [5, 0, 0, 0], vec![item("a", "done")], 5, 0);
        let empty = json!({"batch_id": ID, "status": "completed", "items": [], "truncated": true, "next": {"offset": 1}});
        let mut w = Fake::new(vec![reply(200, empty)]);
        assert_eq!(complete(&mut w, ID, short).unwrap_err().kind, "bad_response");
    }

    #[test]
    fn the_exit_code_follows_how_the_batch_ended() {
        let code = |s: &str| exit_code_for(&json!({"status": s}));
        assert_eq!(code("completed"), 0);
        assert_eq!(code("running"), 0);
        assert_eq!(code("partial"), 7);
        assert_eq!(code("cancelled"), 8);
        assert_eq!(code("expired"), 8);
        assert_ne!(code("partial"), code("cancelled"));
    }

    #[test]
    fn the_new_exit_codes_are_in_every_place_the_contract_is_written() {
        assert_eq!(ExitCode::BatchPartial as i32, 7);
        assert_eq!(ExitCode::BatchEnded as i32, 8);
        let readme = include_str!("../../../docs/cli/README.md");
        assert!(readme.contains("| 7 | a batch ended `partial`"), "docs/cli/README.md exit-code table");
        assert!(readme.contains("| 8 | a batch ended `cancelled` or `expired`"), "docs/cli/README.md exit-code table");
        let main = include_str!("../main.rs");
        assert!(main.contains("7 a batch ended partial") && main.contains("8 a batch ended cancelled or expired"), "the Agent contract header in main.rs");
        let out = include_str!("../output.rs");
        assert!(out.contains("BatchPartial = 7") && out.contains("BatchEnded = 8"));
        let (_, about) = crate::usage::lookup(&["inference", "batch"]).expect("usage row");
        assert!(about.contains('7') && about.contains('8'), "the help line names the exit codes: {about}");
    }

    // ── refusals ──

    #[test]
    fn a_gateway_without_the_route_is_told_to_upgrade() {
        let mut w = Fake::new(vec![Ok(RawAnswer { status: 404, retry_after: None, body: String::new() })]);
        let f = drive(&mut w, &json!({}), None, false, &mut noop_progress(), &mut |_| {}).unwrap_err();
        assert_eq!((f.exit as i32, f.kind), (5, "gateway_needs_upgrade"));
        assert!(f.msg.contains("upgrade"), "{}", f.msg);
        // The same status on a read, with the route's own answer, is a missing batch.
        let mut w = Fake::new(vec![refusal(404, "not_found", "no such batch", None)]);
        let f = status_flow(&mut w, ID, false, &mut noop_progress()).unwrap_err();
        assert_eq!(f.kind, "not_found");
        let mut w = Fake::new(vec![Ok(RawAnswer { status: 404, retry_after: None, body: "not found".into() })]);
        assert_eq!(cancel_flow(&mut w, ID).unwrap_err().kind, "gateway_needs_upgrade");
    }

    #[test]
    fn a_busy_submit_without_a_key_says_when_to_retry_and_is_not_retried() {
        let mut w = Fake::new(vec![refusal(429, "submit_rate_limited", "batch submit limit reached", Some(7))]);
        let f = drive(&mut w, &json!({}), None, false, &mut noop_progress(), &mut |_| {}).unwrap_err();
        assert_eq!(w.calls.len(), 1, "no key, no automatic retry");
        assert!(f.msg.contains("retry in 7s") && f.msg.contains("submit_rate_limited"), "{}", f.msg);
        assert_eq!(f.exit as i32, 5);
        let mut w = Fake::new(vec![refusal(503, "batch_unavailable", "not started", None)]);
        let f = drive(&mut w, &json!({}), None, false, &mut noop_progress(), &mut |_| {}).unwrap_err();
        assert!(f.msg.contains("retry shortly"), "{}", f.msg);
    }

    #[test]
    fn a_busy_submit_with_a_key_is_retried_with_the_same_key_and_bounded() {
        let ok = view("completed", [1, 0, 0, 0], vec![item("a", "done")], 1, 0);
        let mut w = Fake::new(vec![refusal(503, "limiter_unavailable", "try again", Some(2)), reply(200, ok)]);
        drive(&mut w, &json!({}), Some("k1"), false, &mut noop_progress(), &mut |_| {}).unwrap();
        assert_eq!(w.slept, vec![Duration::from_secs(2)]);
        assert!(w.calls.iter().all(|c| c.3 == vec![("Idempotency-Key".to_string(), "k1".to_string())]));
        let busy = || refusal(429, "submit_rate_limited", "limit", Some(90));
        let mut w = Fake::new(vec![busy(), busy(), busy(), busy()]);
        let f = drive(&mut w, &json!({}), Some("k1"), false, &mut noop_progress(), &mut |_| {}).unwrap_err();
        assert_eq!(w.calls.len() as u32, 1 + SUBMIT_RETRIES, "bounded");
        assert!(w.slept.iter().all(|d| *d == Duration::from_secs(MAX_RETRY_SLEEP_SECS)), "a long Retry-After is capped: {:?}", w.slept);
        assert!(f.msg.contains("retry in 90s"));
    }

    #[test]
    fn the_other_refusals_keep_the_repos_exit_codes() {
        let run = |r: Result<RawAnswer, String>| {
            let mut w = Fake::new(vec![r]);
            drive(&mut w, &json!({}), None, false, &mut noop_progress(), &mut |_| {}).unwrap_err()
        };
        let f = run(refusal(400, "unknown_field", "'items[0].tools' is not accepted here", None));
        assert_eq!((f.exit as i32, f.kind), (5, "remote_error"));
        assert!(f.msg.contains("unknown_field") && f.msg.contains("not accepted"), "{}", f.msg);
        let f = run(refusal(403, "not_allowed_for_tier", "'items[0].tools' is not available to your account tier on this path", None));
        assert_eq!(f.exit as i32, 4, "a refusal of this account's tier is an auth failure");
        assert!(f.msg.contains("tier"), "{}", f.msg);
        let f = run(refusal(401, "unauthenticated", "no", None));
        assert_eq!((f.exit as i32, f.hint.as_deref()), (4, Some("noo auth login")));
        let f = run(Err("cannot reach gateway at https://x: refused".to_string()));
        assert_eq!((f.exit as i32, f.kind), (3, "gateway_unreachable"));
        let f = run(Ok(RawAnswer { status: 200, retry_after: None, body: "<html>".into() }));
        assert_eq!(f.kind, "bad_response");
    }

    // ── following ──

    #[test]
    fn a_poll_that_fails_for_a_passing_reason_is_retried_and_the_batch_is_never_cancelled() {
        let first = view("running", [0, 0, 0, 1], vec![item("a", "running")], 1, 0);
        let last = view("completed", [1, 0, 0, 0], vec![item("a", "done")], 1, 0);
        let mut w = Fake::new(vec![reply(202, first), refusal(503, "batch_unavailable", "busy", Some(3)), Err("cannot reach gateway".into()), reply(200, last)]);
        let out = drive(&mut w, &json!({}), None, false, &mut noop_progress(), &mut |_| {}).unwrap();
        assert!(matches!(out, Driven::Done(_)));
        assert_eq!(w.slept, vec![Duration::from_secs(3), Duration::from_secs(2)]);
        assert!(w.calls.iter().all(|c| c.0 != "DELETE"));
    }

    #[test]
    fn a_follow_that_cannot_reach_the_gateway_gives_up_naming_how_to_resume() {
        let first = view("running", [0, 0, 0, 1], vec![item("a", "running")], 1, 0);
        let mut script = vec![reply(202, first)];
        script.extend((0..MAX_POLL_MISSES).map(|_| Err("cannot reach gateway".to_string())));
        let mut w = Fake::new(script);
        let f = drive(&mut w, &json!({}), None, false, &mut noop_progress(), &mut |_| {}).unwrap_err();
        assert_eq!(f.exit as i32, 3);
        assert!(f.msg.contains(ID) && f.msg.contains("keeps running"), "{}", f.msg);
        assert_eq!(f.hint.as_deref(), Some(format!("noo inference batch status {ID} --wait").as_str()));
        assert!(w.calls.iter().all(|c| c.0 != "DELETE"));
    }

    #[test]
    fn a_batch_that_vanishes_mid_follow_stops_the_follow() {
        let first = view("running", [0, 0, 0, 1], vec![item("a", "running")], 1, 0);
        let mut w = Fake::new(vec![reply(202, first), refusal(404, "not_found", "no such batch", None)]);
        let f = drive(&mut w, &json!({}), None, false, &mut noop_progress(), &mut |_| {}).unwrap_err();
        assert!(f.msg.contains("no such batch") && f.msg.contains(ID), "{}", f.msg);
        assert_eq!(w.calls.len(), 2, "a refusal that will not change is not retried");
    }

    #[test]
    fn a_gateway_that_ignores_wait_is_not_hammered() {
        let running = |n: i64| view("running", [n, 0, 0, 3 - n], vec![item("a", "running")], 3, 0);
        let last = view("completed", [3, 0, 0, 0], vec![item("a", "done")], 3, 0);
        // The fake answers at once: a poll with nothing new waits the minimum gap,
        // one that moved does not.
        let mut w = Fake::new(vec![reply(200, running(0)), reply(200, running(1)), reply(200, last)]);
        let ended = follow(&mut w, ID, running(0), &mut noop_progress()).unwrap();
        assert_eq!(ended["status"], "completed");
        assert_eq!(w.slept, vec![MIN_POLL_GAP]);
    }

    #[test]
    fn status_reads_one_page_then_the_rest_and_wait_follows() {
        let p1 = view("completed", [3, 0, 0, 0], vec![item("a", "done")], 3, 0);
        let p2 = view("completed", [3, 0, 0, 0], vec![item("b", "done"), item("c", "done")], 3, 1);
        let mut w = Fake::new(vec![reply(200, p1), reply(200, p2)]);
        let v = status_flow(&mut w, ID, true, &mut noop_progress()).unwrap();
        assert_eq!(v["items"].as_array().unwrap().len(), 3);
        assert_eq!(w.paths(), vec![format!("GET {BATCHES}/{ID}?limit=1"), format!("GET {BATCHES}/{ID}?limit=200&offset=1")], "an ended batch is not waited on");
        // A running one without --wait is read once and left running.
        let running = view("running", [1, 0, 0, 1], vec![item("a", "done"), item("b", "running")], 2, 0);
        let mut w = Fake::new(vec![reply(200, running)]);
        let v = status_flow(&mut w, ID, false, &mut noop_progress()).unwrap();
        assert_eq!((v["status"].clone(), exit_code_for(&v)), (json!("running"), 0));
        assert_eq!(w.calls.len(), 1);
    }

    #[test]
    fn cancel_sends_a_delete_and_returns_the_route_answer() {
        let mut answer = view("cancelled", [1, 0, 2, 0], vec![item("a", "done")], 3, 0);
        answer["cancel"] = json!("requested");
        let mut w = Fake::new(vec![reply(200, answer.clone())]);
        assert_eq!(cancel_flow(&mut w, ID).unwrap(), answer);
        assert_eq!(w.paths(), vec![format!("DELETE {BATCHES}/{ID}")]);
        // An id is encoded into one path segment.
        let mut w = Fake::new(vec![refusal(404, "not_found", "no such batch", None)]);
        assert!(cancel_flow(&mut w, "a/b?c").is_err());
        assert_eq!(w.calls[0].1, format!("{BATCHES}/a%2Fb%3Fc"));
    }

    // ── rendering ──

    #[test]
    fn an_item_block_has_its_id_state_node_and_elapsed_then_its_text() {
        let mut done = item("a", "done");
        done["served"] = json!({"node": "node_a", "model": "qwen", "backend": "vllm"});
        let out = ui::plain(&render_item(&done));
        let lines: Vec<&str> = out.lines().collect();
        assert!(lines[0].contains('a') && lines[0].contains("Done") && lines[0].contains("node_a / qwen") && lines[0].contains("1.2s"), "{out}");
        assert_eq!(lines[1], "answer a");
    }

    #[test]
    fn a_failed_item_shows_its_code_and_message() {
        let mut failed = item("b", "failed");
        failed["error"] = json!({"code": "backend_error", "message": "the node answered 500", "retry_safe": true});
        let out = ui::plain(&render_item(&failed));
        assert!(out.contains("Failed") && out.contains("backend_error") && out.contains("the node answered 500") && out.contains("safe to resubmit"), "{out}");
        let queued = ui::plain(&render_item(&json!({"id": "c", "state": "queued", "text": null, "error": null})));
        assert_eq!(queued.lines().count(), 1, "{queued}");
    }

    #[test]
    fn progress_is_one_line_per_change() {
        let mut log = ProgressLog::default();
        let v0 = view("running", [0, 0, 0, 2], vec![], 4, 0);
        let v1 = view("running", [1, 1, 0, 1], vec![], 4, 0);
        let first = log.line_if_new(&v0).unwrap();
        assert!(first.contains("0 of 4 ended") && first.contains("3f2a9c1e"), "{first}");
        assert!(log.line_if_new(&v0).is_none(), "the same state is not repeated");
        let second = log.line_if_new(&v1).unwrap();
        assert!(second.contains("2 of 4 ended") && second.contains("1 failed"), "{second}");
        assert!(summary_line(&v1).starts_with("running: 1 of 4 done, 1 failed"));
    }

    #[test]
    fn ctrl_c_names_the_batch_and_how_to_resume_or_cancel_it() {
        let note = interrupt_note(ID);
        assert!(note.contains(ID) && note.contains("keeps running"), "{note}");
        assert!(note.contains(&format!("noo inference batch status {ID} --wait")), "{note}");
        assert!(note.contains(&format!("noo inference batch cancel {ID}")), "{note}");
        // Source guard: the interrupt path only writes the note; the one DELETE
        // in this module is the cancel command's.
        let own = crate::test_src::own_code(include_str!("inference_batch.rs"));
        let handler = crate::test_src::fn_body(&own, "extern \"C\" fn on_interrupt(");
        assert!(!handler.contains("DELETE") && !handler.contains("cancel_flow"), "{handler}");
        for f in ["fn drive(", "fn follow(", "fn complete(", "fn status_flow("] {
            assert!(!crate::test_src::fn_body(&own, f).contains("DELETE"), "{f} must never cancel");
        }
        assert!(crate::test_src::fn_body(&own, "fn cancel_flow(").contains("\"DELETE\""));
    }

    #[test]
    fn the_usage_row_and_registry_agree() {
        let (syntax, about) = crate::usage::lookup(&["inference", "batch"]).expect("usage row");
        for f in ["--model", "--system", "--max-tokens", "--temperature", "--concurrency", "--deadline", "--text", "--wait", "--no-wait", "--idempotency-key"] {
            assert!(syntax.contains(f), "{f} missing: {syntax}");
        }
        assert!(!about.is_empty());
        assert!(crate::usage::lookup(&["inference", "batch", "status"]).is_some());
        assert!(crate::usage::lookup(&["inference", "batch", "cancel"]).is_some());
    }
}
