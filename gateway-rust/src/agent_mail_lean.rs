// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Agent mail that is cheap for an agent to read: compact rows, the counts
//! around them, and a wait that blocks inside the gateway.
//!
//! Every inbox read is a model turn and its result is model input. A row in
//! the full shape carries the whole body and a dozen envelope fields, so one
//! listing of a busy mailbox was tens of kilobytes. The compact row keeps what
//! decides the next step: which message (`id`), from whom, in which thread, when,
//! what kind, and a one-line `preview`. The body is one `noo_agent_thread` read
//! away.
//!
//! The wait ([`wait_for`]) is the same read repeated inside the handler: it
//! returns as soon as the mailbox view has a row, or empty at the deadline.
//! The agent spends one turn on it, not one per poll. It sleeps on
//! [`crate::repo::agent_messages::arrived`] (woken when the recorder stores a
//! row) and re-reads on a short fallback tick, so a row stored by another
//! replica, or a wake missed across a restart, costs a few seconds, never the
//! whole wait. It holds no lock and no connection while it sleeps (each read
//! takes and returns a pooled connection), and it ends when its future is
//! dropped, which is what a disconnected client does to a handler.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use sqlx::PgPool;
use tokio::sync::Notify;

use crate::repo::agent_messages::{self as repo, Filter};

/// The preview of a body: this many characters, whitespace collapsed.
pub const PREVIEW_CHARS: usize = 160;

/// How many compact rows a listing returns when the caller names no limit.
pub const DEFAULT_LIMIT: i64 = 20;

/// The longest one wait holds a request: the gateway's bound for holding any
/// request (`ops::MAX_WAIT_SECS`), short of the 30 s a door allows a tool's
/// self-call and of every proxy timeout in front of the gateway.
pub const WAIT_MAX_SECS: u64 = crate::ops::MAX_WAIT_SECS;

/// The wait when the caller names none.
pub const WAIT_DEFAULT_SECS: u64 = WAIT_MAX_SECS;

/// How often a wait re-reads the table when no wake arrives.
pub const WAIT_POLL: Duration = Duration::from_secs(2);

/// Waits one account may hold open at once. One conversation needs one; the
/// account's other windows and labels each need their own, so the bound is
/// per account rather than per mailbox name (a client cannot widen it by
/// varying `as`). Each open wait is one parked handler and one cheap read
/// every [`WAIT_POLL`], so eight caps an account's cost at four reads a
/// second without limiting a person running several agents.
pub const MAX_WAITS_PER_ACCOUNT: usize = 8;

/// The text of a message body: its `text` when it has one, a bare string as
/// it is, anything else as compact JSON.
pub fn body_text(body: &Value) -> String {
    match body {
        Value::String(s) => s.clone(),
        Value::Object(o) => match o.get("text").and_then(Value::as_str) {
            Some(t) => t.to_string(),
            None => body.to_string(),
        },
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// One line, at most [`PREVIEW_CHARS`] characters: runs of whitespace become
/// one space, and a cut text ends in an ellipsis. Walks the words, so a huge
/// body is not collapsed whole to keep its first line.
pub fn preview(text: &str) -> String {
    let mut out = String::new();
    let mut chars = 0usize;
    let mut cut = false;
    'words: for (i, word) in text.split_whitespace().enumerate() {
        if i > 0 {
            if chars + 1 > PREVIEW_CHARS {
                cut = true;
                break;
            }
            out.push(' ');
            chars += 1;
        }
        for c in word.chars() {
            if chars == PREVIEW_CHARS {
                cut = true;
                break 'words;
            }
            out.push(c);
            chars += 1;
        }
    }
    if cut {
        out.push('\u{2026}');
    }
    out
}

/// A full row (`repo::agent_messages::list`) as the compact row.
pub fn compact_row(row: &Value) -> Value {
    let closed = row["enc"].as_str().is_some_and(|e| e.ends_with(":closed"));
    let line = if closed { "(sealed: the body could not be opened)".to_string() } else { preview(&body_text(&row["body"])) };
    json!({
        "id": row["id"],
        "from": row["from"],
        "thread": row["thread_id"],
        "ts": row["ts"],
        "kind": row["kind"],
        "preview": line,
    })
}

/// The answer to a mailbox read: the rows (compact or full), how many came
/// back, and, when the read was a mailbox view, `total` (what the view holds
/// before its limit) and `left_out` (what its two exclusions hid).
pub fn view_json(rows: Vec<Value>, compact: bool, counts: Option<(repo::Breakdown, repo::InboxView<'_>)>) -> Value {
    let messages: Vec<Value> = if compact { rows.iter().map(compact_row).collect() } else { rows };
    let count = messages.len();
    let mut out = json!({ "messages": messages, "count": count });
    if let Some((b, v)) = counts {
        out["total"] = json!(b.total(&v));
        out["left_out"] = json!({
            "acknowledged": if v.include_acknowledged { 0 } else { b.acknowledged },
            "own": if v.include_own { 0 } else { b.own },
        });
    }
    out
}

/// One mailbox read: the rows of `f`, and the counts when `f` is a mailbox view.
pub async fn read_inbox(db: &PgPool, f: &Filter<'_>, compact: bool) -> Result<Value, String> {
    let rows = repo::list(db, f).await.map_err(|e| e.to_string())?;
    let counts = counts_for(db, f).await?;
    Ok(view_json(rows, compact, counts))
}

async fn counts_for<'a>(db: &PgPool, f: &Filter<'a>) -> Result<Option<(repo::Breakdown, repo::InboxView<'a>)>, String> {
    match f.inbox {
        Some(v) => Ok(Some((repo::breakdown(db, f, v.me).await.map_err(|e| e.to_string())?, v))),
        None => Ok(None),
    }
}

/// Wait up to `secs` (capped at [`WAIT_MAX_SECS`]) for `f`'s mailbox view to
/// hold a row, then answer like [`read_inbox`] plus `arrived` and `waited_s`.
/// An empty answer says so in words, so an agent does not read silence.
pub async fn wait_inbox(db: &PgPool, f: &Filter<'_>, compact: bool, secs: u64) -> Result<Value, String> {
    let max = Duration::from_secs(secs.min(WAIT_MAX_SECS));
    // References are Copy: the closure and each future it returns own theirs.
    let read = move || async move { repo::list(db, f).await.map_err(|e| e.to_string()) };
    let (rows, waited) = wait_for(read, max, WAIT_POLL, repo::arrived()).await?;
    let arrived = !rows.is_empty();
    let counts = counts_for(db, f).await?;
    let mut out = view_json(rows, compact, counts);
    out["arrived"] = json!(arrived);
    out["waited_s"] = json!(waited.as_secs());
    if !arrived {
        out["note"] = json!(format!("nothing arrived in {} s; call noo_agent_wait again to keep waiting", max.as_secs()));
    }
    Ok(out)
}

/// Call `fetch` until it returns rows or `max` passes. Between calls it
/// sleeps until `wake` fires or `poll` elapses. `wake` is armed before each
/// read, so a row stored between the read and the sleep still wakes it.
/// Returns the last read and how long the wait took.
pub async fn wait_for<F, Fut>(mut fetch: F, max: Duration, poll: Duration, wake: &Notify) -> Result<(Vec<Value>, Duration), String>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<Vec<Value>, String>>,
{
    let started = tokio::time::Instant::now();
    let deadline = started + max;
    loop {
        let notified = wake.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let rows = fetch().await?;
        let now = tokio::time::Instant::now();
        if !rows.is_empty() || now >= deadline {
            return Ok((rows, now - started));
        }
        let nap = poll.min(deadline - now);
        tokio::select! {
            _ = &mut notified => {}
            _ = tokio::time::sleep(nap) => {}
        }
    }
}

/// The instant just after a message, for "everything after this one": the
/// listing's `since` is inclusive, so the bound is one microsecond later.
pub fn just_after(row: &Value) -> Option<chrono::DateTime<chrono::Utc>> {
    let ts = chrono::DateTime::parse_from_rfc3339(row["ts"].as_str()?).ok()?;
    Some(ts.with_timezone(&chrono::Utc) + chrono::Duration::microseconds(1))
}

/// The one answer to an `after=` anchor the caller cannot use, whether the
/// message does not exist or lies outside the caller's scope: the lookup is
/// made inside that scope, so the two cannot be told apart.
pub const AFTER_REFUSAL: &str = "after: no such message";

/// The bound for "after this message" from the rows of an in-scope lookup of
/// its id (empty when the id is unknown or not the caller's to read).
pub fn anchor_time(rows: &[Value]) -> Result<chrono::DateTime<chrono::Utc>, &'static str> {
    rows.first().and_then(just_after).ok_or(AFTER_REFUSAL)
}

/// How many waits each account holds open, bounded.
pub struct WaitSlots {
    max: usize,
    held: Mutex<HashMap<String, usize>>,
}

/// One open wait. Dropping it (the wait ended, or its request was cancelled)
/// frees the slot.
pub struct WaitSlot<'a> {
    slots: &'a WaitSlots,
    key: String,
}

impl WaitSlots {
    pub fn new(max: usize) -> Self {
        Self { max, held: Mutex::new(HashMap::new()) }
    }

    /// Take a slot for `key`, or refuse in words when it holds `max` already.
    pub fn acquire(&self, key: &str) -> Result<WaitSlot<'_>, String> {
        let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
        let n = held.entry(key.to_string()).or_insert(0);
        if *n >= self.max {
            return Err(format!(
                "{} waits are already open for this account; end one, or read with noo_agent_inbox",
                self.max
            ));
        }
        *n += 1;
        Ok(WaitSlot { slots: self, key: key.to_string() })
    }

    fn open(&self, key: &str) -> usize {
        self.held.lock().unwrap_or_else(|e| e.into_inner()).get(key).copied().unwrap_or(0)
    }
}

impl Drop for WaitSlot<'_> {
    fn drop(&mut self) {
        let mut held = self.slots.held.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = held.get_mut(&self.key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                held.remove(&self.key);
            }
        }
    }
}

/// The gateway's wait slots.
pub static SLOTS: LazyLock<WaitSlots> = LazyLock::new(|| WaitSlots::new(MAX_WAITS_PER_ACCOUNT));

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    fn full_row(id: &str, from: &str, body: Value) -> Value {
        json!({
            "id": id, "thread_id": "thr_1", "from": from, "to": "alice/claude-a", "kind": "message",
            "body": body, "refs": [], "ts": "2026-12-01T10:00:00.000000+00:00",
            "delivered_at": null, "read_at": null, "received_at": "2026-12-01T10:00:00.100000+00:00",
            "sig_verified": true, "enc": "sealed",
            "from_id": {"user": "bob", "node": "node_a", "harness": "claude-code"},
            "to_id": {"user": "alice", "node": "node_a", "harness": "claude-code"},
        })
    }

    #[test]
    fn a_preview_is_one_bounded_line() {
        assert_eq!(preview("  one \n\n two\t three  "), "one two three");
        assert_eq!(preview(""), "");
        let long = "word ".repeat(100);
        let p = preview(&long);
        assert_eq!(p.chars().count(), PREVIEW_CHARS + 1, "the cap plus the ellipsis: {p}");
        assert!(p.ends_with('\u{2026}') && !p.contains('\n'));
        // exactly at the cap: not cut, no ellipsis
        let exact = "x".repeat(PREVIEW_CHARS);
        assert_eq!(preview(&exact), exact);
        let over = "x".repeat(PREVIEW_CHARS + 1);
        assert_eq!(preview(&over), format!("{exact}\u{2026}"));
        // multi-byte characters count as characters
        let wide = "\u{e9}".repeat(PREVIEW_CHARS + 5);
        assert_eq!(preview(&wide).chars().count(), PREVIEW_CHARS + 1);
    }

    #[test]
    fn a_body_reads_as_its_text() {
        assert_eq!(body_text(&json!({"text": "hi"})), "hi");
        assert_eq!(body_text(&json!("bare")), "bare");
        assert_eq!(body_text(&json!({"task": "x"})), r#"{"task":"x"}"#);
        assert_eq!(body_text(&Value::Null), "");
    }

    #[test]
    fn a_compact_row_keeps_six_fields_and_no_body() {
        let row = full_row("msg_1", "bob/claude-b", json!({"text": "line one\nline two"}));
        let c = compact_row(&row);
        assert_eq!(
            c,
            json!({"id": "msg_1", "from": "bob/claude-b", "thread": "thr_1", "ts": "2026-12-01T10:00:00.000000+00:00", "kind": "message", "preview": "line one line two"})
        );
        let mut closed = row.clone();
        closed["enc"] = json!("sealed:closed");
        assert!(compact_row(&closed)["preview"].as_str().unwrap().starts_with("(sealed"));
    }

    /// The same 50 messages, as whole envelopes and as compact rows (the
    /// default view also drops the acknowledged and own ones; this is the
    /// row shape alone). Fixture bodies of 600 characters, sizes in bytes.
    #[test]
    fn the_compact_view_is_a_fraction_of_the_full_listing() {
        let rows: Vec<Value> = (0..50)
            .map(|i| full_row(&format!("msg_{i:04}"), "bob/claude-b", json!({"text": format!("{i} {}", "status update ".repeat(43))})))
            .collect();
        let full = view_json(rows.clone(), false, None).to_string().len();
        let lean = view_json(rows, true, None).to_string().len();
        eprintln!("fixture of 50 messages: full {full} bytes, compact {lean} bytes");
        assert!(lean * 3 < full, "full {full}, compact {lean}");
    }

    #[test]
    fn the_counts_say_what_the_view_left_out() {
        let b = repo::Breakdown { unread: 3, acknowledged: 40, own: 7 };
        let lean = repo::InboxView { me: "alice/claude-a", include_own: false, include_acknowledged: false };
        let out = view_json(vec![], true, Some((b, lean)));
        assert_eq!((out["total"].as_i64(), out["left_out"]["acknowledged"].as_i64(), out["left_out"]["own"].as_i64()), (Some(3), Some(40), Some(7)));
        let with_own = repo::InboxView { include_own: true, ..lean };
        let out = view_json(vec![], true, Some((b, with_own)));
        assert_eq!((out["total"].as_i64(), out["left_out"]["acknowledged"].as_i64(), out["left_out"]["own"].as_i64()), (Some(10), Some(40), Some(0)));
        let all = repo::InboxView { include_own: true, include_acknowledged: true, ..lean };
        let out = view_json(vec![], true, Some((b, all)));
        assert_eq!((out["total"].as_i64(), out["left_out"]["acknowledged"].as_i64()), (Some(50), Some(0)));
        assert!(view_json(vec![], true, None).get("total").is_none(), "a plain listing has no counts");
    }

    #[test]
    fn an_anchor_outside_the_lookup_is_the_one_refusal() {
        let mine = full_row("msg_mine", "alice/claude-a", json!("t"));
        assert_eq!(anchor_time(&[mine]).unwrap().to_rfc3339(), "2026-12-01T10:00:00.000001+00:00");
        // an unknown id and another account's id both come back as no rows
        assert_eq!(anchor_time(&[]), Err(AFTER_REFUSAL));
    }

    #[test]
    fn after_a_message_is_one_microsecond_later() {
        let row = full_row("m", "bob/x", json!("t"));
        let t = just_after(&row).unwrap();
        assert_eq!(t.to_rfc3339(), "2026-12-01T10:00:00.000001+00:00");
        assert!(just_after(&json!({})).is_none());
    }

    fn rows_after(calls: &Arc<AtomicUsize>, ready_on_call: usize) -> impl FnMut() -> std::future::Ready<Result<Vec<Value>, String>> {
        let calls = calls.clone();
        move || {
            let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
            std::future::ready(Ok(if n >= ready_on_call { vec![json!({"id": "msg_1"})] } else { vec![] }))
        }
    }

    #[tokio::test]
    async fn a_wait_returns_at_once_when_mail_is_already_there() {
        let calls = Arc::new(AtomicUsize::new(0));
        let wake = Notify::new();
        let started = std::time::Instant::now();
        let (rows, _) = wait_for(rows_after(&calls, 1), Duration::from_secs(30), Duration::from_secs(30), &wake).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(calls.load(Ordering::SeqCst), 1, "one read, no sleeping");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    /// The poll is set far past the test, so only the notify can end the wait.
    #[tokio::test]
    async fn a_wait_ends_when_a_message_is_stored_during_it() {
        let calls = Arc::new(AtomicUsize::new(0));
        let wake = Arc::new(Notify::new());
        let sender = {
            let (calls, wake) = (calls.clone(), wake.clone());
            tokio::spawn(async move {
                // the second read is the one that finds the mail
                while calls.load(Ordering::SeqCst) < 1 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                wake.notify_waiters();
            })
        };
        let started = std::time::Instant::now();
        let (rows, _) = wait_for(rows_after(&calls, 2), Duration::from_secs(60), Duration::from_secs(3600), &wake).await.unwrap();
        sender.await.unwrap();
        assert_eq!(rows.len(), 1);
        assert!(started.elapsed() < Duration::from_secs(10), "the notify woke it, not the hour-long poll");
    }

    #[tokio::test]
    async fn a_wait_answers_empty_at_the_deadline() {
        let calls = Arc::new(AtomicUsize::new(0));
        let wake = Notify::new();
        let (rows, waited) = wait_for(rows_after(&calls, usize::MAX), Duration::from_millis(60), Duration::from_millis(10), &wake).await.unwrap();
        assert!(rows.is_empty());
        assert!(waited >= Duration::from_millis(60) && waited < Duration::from_secs(5), "{waited:?}");
        assert!(calls.load(Ordering::SeqCst) >= 2, "the fallback poll re-read the table");
    }

    #[tokio::test]
    async fn a_failed_read_ends_the_wait_with_its_error() {
        let wake = Notify::new();
        let e = wait_for(|| std::future::ready(Err::<Vec<Value>, _>("db down".to_string())), Duration::from_secs(30), Duration::from_secs(1), &wake)
            .await
            .unwrap_err();
        assert_eq!(e, "db down");
    }

    /// A client that disconnects drops the handler's future: the wait stops
    /// and (below) its slot comes back.
    #[tokio::test]
    async fn a_dropped_wait_stops() {
        let calls = Arc::new(AtomicUsize::new(0));
        let wake = Notify::new();
        let fut = wait_for(rows_after(&calls, usize::MAX), Duration::from_secs(600), Duration::from_millis(5), &wake);
        let r = tokio::time::timeout(Duration::from_millis(60), fut).await;
        assert!(r.is_err(), "still waiting when the timeout dropped it");
        let seen = calls.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(calls.load(Ordering::SeqCst), seen, "no read after the drop");
    }

    #[test]
    fn an_account_holds_a_bounded_number_of_waits_and_a_dropped_one_frees_its_slot() {
        let slots = WaitSlots::new(2);
        let a = slots.acquire("alice").unwrap();
        let b = slots.acquire("alice").unwrap();
        let e = slots.acquire("alice").err().expect("the third is refused");
        assert!(e.starts_with("2 waits are already open"), "{e}");
        assert!(slots.acquire("bob").is_ok(), "another account has its own bound");
        drop(a);
        assert_eq!(slots.open("alice"), 1);
        let c = slots.acquire("alice").unwrap();
        drop((b, c));
        assert_eq!(slots.open("alice"), 0, "a drained account leaves no entry");
    }

    /// The door gives the tool's self-call `timeout_secs`; a wait must end
    /// well inside it, or the caller is told the gateway did not answer.
    #[test]
    fn the_wait_ends_well_inside_the_door_timeout() {
        for raw in [include_str!("../mcp-tools.json"), include_str!("../mcp-tools-local.json")] {
            let manifest: Value = serde_json::from_str(raw).expect("manifest parses");
            let tool = manifest["tools"].as_array().unwrap().iter().find(|t| t["name"] == "noo_agent_wait").expect("the wait tool is declared");
            let door = tool["timeout_secs"].as_u64().unwrap();
            assert!(door >= WAIT_MAX_SECS + 3, "door timeout {door} s, wait cap {WAIT_MAX_SECS} s");
            assert_eq!(tool["input_schema"]["properties"]["timeout_s"]["default"], json!(WAIT_DEFAULT_SECS));
        }
    }
}
