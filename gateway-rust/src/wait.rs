// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! The bounded wait every "block until it finishes" call shares.
//!
//! An agent that waits for mail, a job, an operation or a task should spend
//! one call on it, not one per poll. Each of those waits is the same shape:
//! read the thing, stop if it is done, otherwise sleep until the writer says
//! it changed or a short fallback tick passes, then read again. [`wait_until`]
//! is that loop, generic over what is read and what "done" means. [`SLOTS`]
//! is the one bound on how many such waits an account holds open at once,
//! whatever they wait for.
//!
//! The notifies ([`job_finished`], [`op_finished`], [`task_changed`]) are
//! process-local and carry no data: a woken wait re-reads the row itself. A
//! change made by another gateway instance is found on the fallback tick, so
//! it costs a short delay, never the whole wait.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use tokio::sync::Notify;

/// Waits one account may hold open at once, across mail, job, operation and
/// task waits. One conversation needs one; the account's other windows and
/// labels each need their own, so the bound is per account rather than per
/// mailbox name (a client cannot widen it by varying `as`). Each open wait is
/// one parked handler and one cheap read every fallback tick, so eight caps
/// an account's cost at a few reads a second without limiting a person
/// running several agents.
pub const MAX_WAITS_PER_ACCOUNT: usize = 8;

/// Call `fetch` until `done` accepts what it returned or `max` passes.
/// Between calls it sleeps until `wake` fires or `poll` elapses. `wake` is
/// armed before each read, so a change made between the read and the sleep
/// still wakes it. Returns the last read, how long the wait took, and whether
/// `done` accepted it (false = the wait ran out).
pub async fn wait_until<T, E, F, Fut, D>(mut fetch: F, done: D, max: Duration, poll: Duration, wake: &Notify) -> Result<(T, Duration, bool), E>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, E>>,
    D: Fn(&T) -> bool,
{
    let started = tokio::time::Instant::now();
    let deadline = started + max;
    loop {
        let notified = wake.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let value = fetch().await?;
        let now = tokio::time::Instant::now();
        let finished = done(&value);
        if finished || now >= deadline {
            return Ok((value, now - started, finished));
        }
        let nap = poll.min(deadline - now);
        tokio::select! {
            _ = &mut notified => {}
            _ = tokio::time::sleep(nap) => {}
        }
    }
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
    /// `instead` finishes the sentence for the caller: what to do other than
    /// waiting (it follows "...open for this account; ").
    pub fn acquire(&self, key: &str, instead: &str) -> Result<WaitSlot<'_>, String> {
        let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
        let n = held.entry(key.to_string()).or_insert(0);
        if *n >= self.max {
            return Err(format!("{} waits are already open for this account; {instead}", self.max));
        }
        *n += 1;
        Ok(WaitSlot { slots: self, key: key.to_string() })
    }

    #[cfg(test)]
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

/// The gateway's wait slots: one bound for every kind of wait.
pub static SLOTS: LazyLock<WaitSlots> = LazyLock::new(|| WaitSlots::new(MAX_WAITS_PER_ACCOUNT));

static JOB_FINISHED: Notify = Notify::const_new();
static OP_FINISHED: Notify = Notify::const_new();
static TASK_CHANGED: Notify = Notify::const_new();
static BATCH_CHANGED: Notify = Notify::const_new();
static NODE_CHANGED: Notify = Notify::const_new();

/// Woken when a job reaches a terminal state on this instance.
pub fn job_finished() -> &'static Notify {
    &JOB_FINISHED
}

/// Woken when an operation finishes, is cancelled or is failed by the sweep.
pub fn op_finished() -> &'static Notify {
    &OP_FINISHED
}

/// Woken when a task's state changes.
pub fn task_changed() -> &'static Notify {
    &TASK_CHANGED
}

/// Woken when an item of an inference batch ends or a batch ends, is
/// cancelled or is failed by the sweep on this instance.
pub fn batch_changed() -> &'static Notify {
    &BATCH_CHANGED
}

/// Woken when a node record or a placement may have changed: a heartbeat or
/// a registration written on this instance, and the change feed's `node`
/// and `placement` kinds from any instance (`routes/cluster_wait.rs`).
pub fn node_changed() -> &'static Notify {
    &NODE_CHANGED
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// A fetch that counts its calls and reports `n` once it has been called `ready_on` times.
    fn counter(calls: &Arc<AtomicUsize>, ready_on: usize) -> impl FnMut() -> std::future::Ready<Result<usize, String>> {
        let calls = calls.clone();
        move || {
            let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
            std::future::ready(Ok(if n >= ready_on { 1 } else { 0 }))
        }
    }

    fn done(v: &usize) -> bool {
        *v == 1
    }

    #[tokio::test]
    async fn returns_at_once_when_already_done() {
        let calls = Arc::new(AtomicUsize::new(0));
        let wake = Notify::new();
        let (v, _, finished) = wait_until(counter(&calls, 1), done, Duration::from_secs(30), Duration::from_secs(30), &wake).await.unwrap();
        assert_eq!((v, finished), (1, true));
        assert_eq!(calls.load(Ordering::SeqCst), 1, "one read, no sleeping");
    }

    /// The fallback is set far past the test, so only the notify can end the wait.
    #[tokio::test]
    async fn wakes_on_notify_well_before_the_fallback() {
        let calls = Arc::new(AtomicUsize::new(0));
        let wake = Arc::new(Notify::new());
        let sender = {
            let (calls, wake) = (calls.clone(), wake.clone());
            tokio::spawn(async move {
                while calls.load(Ordering::SeqCst) < 1 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                wake.notify_waiters();
            })
        };
        let started = std::time::Instant::now();
        let (_, _, finished) = wait_until(counter(&calls, 2), done, Duration::from_secs(60), Duration::from_secs(3600), &wake).await.unwrap();
        sender.await.unwrap();
        assert!(finished);
        assert!(started.elapsed() < Duration::from_secs(10), "the notify woke it, not the hour-long fallback");
    }

    #[tokio::test]
    async fn reports_timed_out_at_the_cap() {
        let calls = Arc::new(AtomicUsize::new(0));
        let wake = Notify::new();
        let (v, waited, finished) =
            wait_until(counter(&calls, usize::MAX), done, Duration::from_millis(60), Duration::from_millis(10), &wake).await.unwrap();
        assert_eq!((v, finished), (0, false));
        assert!(waited >= Duration::from_millis(60) && waited < Duration::from_secs(5), "{waited:?}");
        assert!(calls.load(Ordering::SeqCst) >= 2, "the fallback tick re-read it");
    }

    /// The change lands (and notifies) inside the read itself, after the
    /// wake was armed and before the sleep: the wake must not be lost, or the
    /// wait would sleep the whole hour-long fallback.
    #[tokio::test]
    async fn a_notify_between_the_read_and_the_sleep_is_not_lost() {
        let wake = Arc::new(Notify::new());
        let calls = Arc::new(AtomicUsize::new(0));
        let fetch = {
            let (wake, calls) = (wake.clone(), calls.clone());
            move || {
                let (wake, calls) = (wake.clone(), calls.clone());
                async move {
                    let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
                    // The first read sees the old value; the writer then
                    // changes it and notifies before the read returns.
                    let seen = if n == 1 { 0usize } else { 1 };
                    if n == 1 {
                        wake.notify_waiters();
                    }
                    Ok::<usize, String>(seen)
                }
            }
        };
        let started = std::time::Instant::now();
        let (_, _, finished) = wait_until(fetch, done, Duration::from_secs(60), Duration::from_secs(3600), &wake).await.unwrap();
        assert!(finished);
        assert!(started.elapsed() < Duration::from_secs(10), "{:?}", started.elapsed());
    }

    #[tokio::test]
    async fn a_failed_read_ends_the_wait_with_its_error() {
        let wake = Notify::new();
        let e = wait_until(|| std::future::ready(Err::<usize, _>("db down".to_string())), done, Duration::from_secs(30), Duration::from_secs(1), &wake)
            .await
            .unwrap_err();
        assert_eq!(e, "db down");
    }

    /// A client that disconnects drops the handler's future: the wait stops.
    #[tokio::test]
    async fn a_dropped_wait_stops_reading() {
        let calls = Arc::new(AtomicUsize::new(0));
        let wake = Notify::new();
        let fut = wait_until(counter(&calls, usize::MAX), done, Duration::from_secs(600), Duration::from_millis(5), &wake);
        assert!(tokio::time::timeout(Duration::from_millis(60), fut).await.is_err(), "still waiting when the timeout dropped it");
        let seen = calls.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(calls.load(Ordering::SeqCst), seen, "no read after the drop");
    }

    #[test]
    fn an_account_holds_a_bounded_number_of_waits_and_a_dropped_one_frees_its_slot() {
        let slots = WaitSlots::new(2);
        let a = slots.acquire("alice", "x").unwrap();
        let b = slots.acquire("alice", "x").unwrap();
        let e = slots.acquire("alice", "read it without wait").err().expect("the third is refused");
        assert_eq!(e, "2 waits are already open for this account; read it without wait");
        assert!(slots.acquire("bob", "x").is_ok(), "another account has its own bound");
        drop(a);
        assert_eq!(slots.open("alice"), 1);
        let c = slots.acquire("alice", "x").unwrap();
        drop((b, c));
        assert_eq!(slots.open("alice"), 0, "a drained account leaves no entry");
    }

    /// Mail, job, operation and task waits draw on one bound: the ninth open
    /// wait is refused whichever kinds the first eight were.
    #[test]
    fn the_ninth_open_wait_is_refused_across_mixed_kinds() {
        let slots = WaitSlots::new(MAX_WAITS_PER_ACCOUNT);
        let kinds = ["mail", "job", "op", "task"];
        let held: Vec<_> = (0..MAX_WAITS_PER_ACCOUNT).map(|i| slots.acquire("alice", kinds[i % kinds.len()]).unwrap()).collect();
        for k in kinds {
            let e = slots.acquire("alice", k).err().expect("the ninth is refused");
            assert!(e.starts_with("8 waits are already open") && e.ends_with(k), "{e}");
        }
        assert!(slots.acquire("bob", "job").is_ok());
        drop(held);
        assert_eq!(slots.open("alice"), 0);
    }

    /// A wait whose future is dropped mid-sleep frees its slot.
    #[tokio::test]
    async fn a_cancelled_wait_frees_its_slot() {
        let slots = Arc::new(WaitSlots::new(1));
        let wake = Notify::new();
        let calls = Arc::new(AtomicUsize::new(0));
        let held = {
            let slots = slots.clone();
            async move {
                let _slot = slots.acquire("alice", "x").unwrap();
                wait_until(counter(&calls, usize::MAX), done, Duration::from_secs(600), Duration::from_millis(5), &wake).await
            }
        };
        assert!(tokio::time::timeout(Duration::from_millis(40), held).await.is_err());
        assert_eq!(slots.open("alice"), 0);
        assert!(slots.acquire("alice", "x").is_ok());
    }

    /// The job, op, batch status and node wait tools declare `wait` with the gateway's bound
    /// and a door timeout that outlasts it.
    #[test]
    fn the_status_tools_declare_wait_with_its_bounds() {
        for raw in [include_str!("../mcp-tools.json"), include_str!("../mcp-tools-local.json")] {
            let manifest: serde_json::Value = serde_json::from_str(raw).expect("manifest parses");
            for name in ["noo_job_status", "noo_op_status", "noo_inference_batch_status", "noo_cluster_wait"] {
                let tool = manifest["tools"].as_array().unwrap().iter().find(|t| t["name"] == name).unwrap_or_else(|| panic!("{name} is declared"));
                let wait = &tool["input_schema"]["properties"]["wait"];
                let int = wait["anyOf"].as_array().expect("wait is optional").iter().find(|v| v["type"] == "integer").expect("an integer");
                assert_eq!((int["minimum"].as_u64(), int["maximum"].as_u64()), (Some(0), Some(crate::ops::MAX_WAIT_SECS)), "{name}");
                assert!(tool["timeout_secs"].as_u64().unwrap() >= crate::ops::MAX_WAIT_SECS + 3, "{name}: the door outlasts the wait");
                assert!(tool["description"].as_str().unwrap().contains("wait"), "{name}");
            }
        }
    }
}
