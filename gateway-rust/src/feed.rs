// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! The change feed: a gateway process tells the other gateway processes that
//! something it just wrote is worth re-reading.
//!
//! A message is a wake-up, never data. It names a kind (`placement`, `class`,
//! `node`, `job`) and an id, and the process that hears it drops its cached
//! copy or runs its pass and reads the state again. Nothing else ever goes in
//! a message: no model names, no config, no content. A lost, duplicated or
//! reordered message therefore cannot cause a wrong action, and the timers
//! that exist today stay as the fallback.
//!
//! * Subject: `feed.changed.<kind>`, core NATS only. It is outside every
//!   JetStream stream's subjects (a feed message is not stored), and only the
//!   gateway principal's grant covers it: node, worker and add-on grants are
//!   allow-lists that do not name it.
//! * [`changed`] is synchronous and never blocks or fails: it runs this
//!   process's listeners at once, then hands the message to a bounded queue
//!   that one publisher task drains. A full queue or a bus that is down drops
//!   the message and counts it.
//! * [`spawn`] subscribes to `feed.changed.*`, drops what is oversize,
//!   unparseable, of an unknown kind, carries a bad id or came from this very
//!   process, and runs the listeners with per-kind coalescing. On every bus
//!   reconnect after the first it runs every listener once, so a blip does not
//!   leave a stale cache until its TTL.
//!
//! The pure parts (encode/decode, the listener registry, the coalescer, the
//! handling of one incoming payload, the queue) live on [`Feed`], which tests
//! build privately; the process-wide instance is a thin wrapper around one.
//! Only the tasks at the bottom touch `async_nats`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, Notify};
use tokio_stream::StreamExt;

use crate::metrics::MetricsState;
use crate::state::AppState;

/// Every feed subject starts with this. Never under `events.`, `tasks.`,
/// `work.` or any other prefix a JetStream stream owns.
pub const SUBJECT_PREFIX: &str = "feed.changed.";
/// What the subscriber listens on.
const SUBSCRIBE_SUBJECT: &str = "feed.changed.*";
/// The largest message that is published or accepted.
pub const MAX_PAYLOAD_BYTES: usize = 512;
/// The longest id a message may carry.
pub const MAX_ID_LEN: usize = 128;
/// The longest origin token accepted from the wire.
const MAX_ORIGIN_LEN: usize = 64;
/// Messages waiting for the publisher task.
pub const QUEUE_CAPACITY: usize = 256;
/// A listener for one kind runs at most once per this many milliseconds for
/// incoming messages; a trailing run covers what arrived inside the window.
pub const COALESCE: Duration = Duration::from_millis(100);
/// Seconds between attempts to subscribe when the subscribe failed or ended.
pub const SUBSCRIBE_RETRY_DELAY: Duration = Duration::from_secs(30);
/// The payload schema version.
const PAYLOAD_VERSION: u8 = 1;

const M_PUBLISHED: &str = "noo_feed_published_total";
const M_RECEIVED: &str = "noo_feed_received_total";
const M_DROPPED: &str = "noo_feed_dropped_total";
const M_RESYNC: &str = "noo_feed_resync_total";

/// What changed. Fixed: a new kind is a code change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    Placement,
    Class,
    Node,
    Job,
}

impl Kind {
    pub const ALL: [Kind; 4] = [Kind::Placement, Kind::Class, Kind::Node, Kind::Job];

    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Placement => "placement",
            Kind::Class => "class",
            Kind::Node => "node",
            Kind::Job => "job",
        }
    }

    pub fn parse(s: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.as_str() == s)
    }

    pub fn subject(self) -> String {
        format!("{SUBJECT_PREFIX}{}", self.as_str())
    }
}

/// The whole message. A field added here is a field on the wire: the test
/// `payload_has_only_kind_id_version_origin` destructures it exhaustively.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Payload {
    v: u8,
    kind: String,
    id: String,
    /// The publisher's clock in unix ms, raised to at least the last value it
    /// used. A hint only: no listener reads it.
    version: u64,
    /// A random token per process, so a process can skip its own messages.
    origin: String,
}

/// The id for a change that names nothing in particular. Every listener
/// ignores the id (it re-reads the state), and the ids a request supplies (a
/// class or alias name may hold `/`, a node name is not checked) need not fit
/// [`valid_id`], so a writer announces with this and a message is never dropped
/// for its id.
pub const ANY: &str = "any";

/// An id a message may carry: a node id, a class or alias name, a job id.
pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID_LEN
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// The wire form of one change, or `None` when the id is not valid or the
/// result would exceed [`MAX_PAYLOAD_BYTES`].
fn encode(kind: Kind, id: &str, version: u64, origin: &str) -> Option<Vec<u8>> {
    if !valid_id(id) {
        return None;
    }
    let p = Payload { v: PAYLOAD_VERSION, kind: kind.as_str().to_string(), id: id.to_string(), version, origin: origin.to_string() };
    let bytes = serde_json::to_vec(&p).ok()?;
    (bytes.len() <= MAX_PAYLOAD_BYTES).then_some(bytes)
}

/// Why an incoming message is dropped. The label values of
/// `noo_feed_dropped_total{reason}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    Oversize,
    Malformed,
    UnknownKind,
    BadId,
    OwnOrigin,
}

impl Refusal {
    fn reason(self) -> &'static str {
        match self {
            Refusal::Oversize => "oversize",
            Refusal::Malformed => "malformed",
            Refusal::UnknownKind => "unknown_kind",
            Refusal::BadId => "bad_id",
            Refusal::OwnOrigin => "own_origin",
        }
    }
}

/// Check one incoming message. The kind comes from the subject and must agree
/// with the payload; the size is checked before anything is parsed.
fn decode(subject: &str, payload: &[u8], own_origin: &str) -> Result<(Kind, String), Refusal> {
    if payload.len() > MAX_PAYLOAD_BYTES {
        return Err(Refusal::Oversize);
    }
    let kind = subject.strip_prefix(SUBJECT_PREFIX).and_then(Kind::parse).ok_or(Refusal::UnknownKind)?;
    let p: Payload = serde_json::from_slice(payload).map_err(|_| Refusal::Malformed)?;
    if p.v != PAYLOAD_VERSION || p.origin.is_empty() || p.origin.len() > MAX_ORIGIN_LEN {
        return Err(Refusal::Malformed);
    }
    if Kind::parse(&p.kind) != Some(kind) {
        return Err(Refusal::UnknownKind);
    }
    if !valid_id(&p.id) {
        return Err(Refusal::BadId);
    }
    if p.origin == own_origin {
        return Err(Refusal::OwnOrigin);
    }
    Ok((kind, p.id))
}

type Listener = Arc<dyn Fn(&str) + Send + Sync>;

/// The listeners registered per kind.
#[derive(Default)]
struct Listeners {
    by_kind: Mutex<HashMap<Kind, Vec<Listener>>>,
}

impl Listeners {
    fn add(&self, kind: Kind, f: impl Fn(&str) + Send + Sync + 'static) {
        self.by_kind.lock().unwrap_or_else(|e| e.into_inner()).entry(kind).or_default().push(Arc::new(f));
    }

    fn has(&self, kind: Kind) -> bool {
        self.by_kind.lock().unwrap_or_else(|e| e.into_inner()).get(&kind).is_some_and(|v| !v.is_empty())
    }

    /// Run every listener of `kind`. The lock is not held while they run.
    fn run(&self, kind: Kind, id: &str) {
        let list: Vec<Listener> = self.by_kind.lock().unwrap_or_else(|e| e.into_inner()).get(&kind).cloned().unwrap_or_default();
        for f in list {
            f(id);
        }
    }

    /// Every listener of every kind, once. The id is empty: a resync names
    /// nothing in particular.
    fn run_all(&self) {
        for kind in Kind::ALL {
            self.run(kind, "");
        }
    }
}

/// What to do with an accepted incoming message.
#[derive(Debug, PartialEq, Eq)]
enum Admit {
    /// Run the listeners now.
    RunNow,
    /// A run is due after this long; the caller schedules [`Coalescer::take_trailing`].
    Defer(Duration),
    /// Folded into a run that is already scheduled.
    Absorbed,
}

#[derive(Default)]
struct Slot {
    last_run: Option<Instant>,
    pending: Option<String>,
    scheduled: bool,
}

/// Per-kind spacing for incoming messages: the first runs at once, the rest
/// inside the window collapse into one trailing run.
struct Coalescer {
    gap: Duration,
    slots: Mutex<HashMap<Kind, Slot>>,
}

impl Coalescer {
    fn new(gap: Duration) -> Self {
        Self { gap, slots: Mutex::new(HashMap::new()) }
    }

    fn admit(&self, kind: Kind, id: &str, now: Instant) -> Admit {
        let mut slots = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        let slot = slots.entry(kind).or_default();
        let since = slot.last_run.map(|t| now.saturating_duration_since(t));
        match since {
            Some(s) if s < self.gap => {
                slot.pending = Some(id.to_string());
                if slot.scheduled {
                    Admit::Absorbed
                } else {
                    slot.scheduled = true;
                    Admit::Defer(self.gap - s)
                }
            }
            _ => {
                slot.last_run = Some(now);
                slot.pending = None;
                Admit::RunNow
            }
        }
    }

    /// The trailing run: the id to run with, if anything arrived inside the
    /// window and no run has covered it since.
    fn take_trailing(&self, kind: Kind, now: Instant) -> Option<String> {
        let mut slots = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        let slot = slots.entry(kind).or_default();
        slot.scheduled = false;
        let id = slot.pending.take();
        if id.is_some() {
            slot.last_run = Some(now);
        }
        id
    }
}

/// Counts bumped from synchronous code and added to the gateway's metrics by
/// the tasks, which are async. `(metric, label value)`, label value empty for
/// an unlabelled metric.
#[derive(Default)]
struct Counters {
    cells: Mutex<HashMap<(&'static str, &'static str), u64>>,
}

impl Counters {
    fn bump(&self, metric: &'static str, label: &'static str) {
        *self.cells.lock().unwrap_or_else(|e| e.into_inner()).entry((metric, label)).or_insert(0) += 1;
    }

    fn take(&self) -> Vec<((&'static str, &'static str), u64)> {
        std::mem::take(&mut *self.cells.lock().unwrap_or_else(|e| e.into_inner())).into_iter().collect()
    }

    /// Move what has been counted into the metrics registry.
    async fn flush(&self, metrics: &MetricsState) {
        for ((metric, label), n) in self.take() {
            if label.is_empty() {
                metrics.inc_counter(metric, None, n).await;
            } else {
                let key = if metric == M_DROPPED { "reason" } else { "kind" };
                let labels = HashMap::from([(key.to_string(), label.to_string())]);
                metrics.inc_counter(metric, Some(&labels), n).await;
            }
        }
    }
}

/// What the subscriber does with one incoming message.
#[derive(Debug, PartialEq, Eq)]
enum Incoming {
    Run(Kind, String),
    Defer(Kind, Duration),
    Absorbed,
    Dropped(&'static str),
}

struct Queued {
    kind: Kind,
    payload: Vec<u8>,
}

/// One feed: the listeners, the coalescer, the counters, the publish queue.
pub struct Feed {
    origin: String,
    version: AtomicU64,
    listeners: Listeners,
    coalescer: Coalescer,
    counters: Counters,
    tx: mpsc::Sender<Queued>,
    rx: Mutex<Option<mpsc::Receiver<Queued>>>,
}

fn unix_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// A fresh random token: 128 bits, hex.
fn new_origin() -> String {
    use rand::Rng;
    let mut b = [0u8; 16];
    rand::rng().fill_bytes(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl Feed {
    fn new(origin: String, capacity: usize) -> Self {
        let (tx, rx) = mpsc::channel(capacity);
        Self {
            origin,
            version: AtomicU64::new(0),
            listeners: Listeners::default(),
            coalescer: Coalescer::new(COALESCE),
            counters: Counters::default(),
            tx,
            rx: Mutex::new(Some(rx)),
        }
    }

    /// `max(previous + 1, now)`: strictly rising within this process.
    fn next_version(&self) -> u64 {
        let now = unix_ms();
        let prev = self.version.try_update(Ordering::Relaxed, Ordering::Relaxed, |p| Some((p + 1).max(now)));
        prev.map(|p| (p + 1).max(now)).unwrap_or(now)
    }

    /// Run the local listeners, then queue the message. Never blocks, never fails.
    pub fn changed(&self, kind: Kind, id: &str) {
        self.listeners.run(kind, id);
        self.enqueue(kind, id);
    }

    fn enqueue(&self, kind: Kind, id: &str) {
        let Some(payload) = encode(kind, id, self.next_version(), &self.origin) else {
            self.counters.bump(M_DROPPED, "bad_id");
            return;
        };
        if self.tx.try_send(Queued { kind, payload }).is_err() {
            self.counters.bump(M_DROPPED, "queue_full");
        }
    }

    /// Decide what to do with one message that arrived on `subject`.
    fn handle_incoming(&self, subject: &str, payload: &[u8], now: Instant) -> Incoming {
        match decode(subject, payload, &self.origin) {
            Err(d) => {
                self.counters.bump(M_DROPPED, d.reason());
                Incoming::Dropped(d.reason())
            }
            Ok((kind, id)) => {
                self.counters.bump(M_RECEIVED, kind.as_str());
                match self.coalescer.admit(kind, &id, now) {
                    Admit::RunNow => Incoming::Run(kind, id),
                    Admit::Defer(d) => Incoming::Defer(kind, d),
                    Admit::Absorbed => Incoming::Absorbed,
                }
            }
        }
    }
}

static FEED: LazyLock<Feed> = LazyLock::new(|| Feed::new(new_origin(), QUEUE_CAPACITY));

/// The listener table: Placement, Class and Node drop the placement caches;
/// Job wakes the dispatch loop.
fn register_into(l: &Listeners) {
    for kind in [Kind::Placement, Kind::Class, Kind::Node] {
        l.add(kind, |_| crate::coordinator::classes::invalidate_placement_caches());
    }
    l.add(Kind::Job, |_| crate::scheduler_engine::wake_dispatch());
    // A node or placement change wakes the node waits, which re-read the list.
    for kind in [Kind::Placement, Kind::Node] {
        l.add(kind, |_| crate::wait::node_changed().notify_waiters());
    }
}

/// Register the listeners every process has. Called once at startup.
pub fn register_defaults() {
    register_into(&FEED.listeners);
}

/// Register one more listener for `kind`.
pub fn on_changed(kind: Kind, listener: impl Fn(&str) + Send + Sync + 'static) {
    FEED.listeners.add(kind, listener);
}

/// Something of `kind` named `id` changed. Runs this process's listeners now
/// and queues the message for the other processes.
pub fn changed(kind: Kind, id: &str) {
    FEED.changed(kind, id);
}

static BUS_CONNECTS: AtomicU64 = AtomicU64::new(0);
static BUS_CONNECTED: LazyLock<Notify> = LazyLock::new(Notify::new);

/// Called from the bus event callback on every `Connected`.
pub(crate) fn bus_connected_event() {
    BUS_CONNECTS.fetch_add(1, Ordering::SeqCst);
    BUS_CONNECTED.notify_one();
}

/// A resync is due when the connect count has passed both what was handled and
/// the first connect.
fn resync_due(handled: u64, connects: u64) -> bool {
    connects > handled.max(1)
}

/// Start the publisher, the reconnect resync and the subscriber.
pub fn spawn(state: Arc<AppState>) {
    let feed: &'static Feed = &FEED;
    if let Some(rx) = feed.rx.lock().unwrap_or_else(|e| e.into_inner()).take() {
        tokio::spawn(publisher(state.clone(), feed, rx));
    }
    tokio::spawn(resync_loop(state.clone(), feed));
    tokio::spawn(subscriber(state, feed));
}

async fn publisher(state: Arc<AppState>, feed: &'static Feed, mut rx: mpsc::Receiver<Queued>) {
    while let Some(q) = rx.recv().await {
        if !crate::state::bus_connected(&state.nats) {
            feed.counters.bump(M_DROPPED, "bus_down");
        } else {
            match state.nats.publish(q.kind.subject(), q.payload.into()).await {
                Ok(()) => feed.counters.bump(M_PUBLISHED, q.kind.as_str()),
                Err(_) => feed.counters.bump(M_DROPPED, "publish_failed"),
            }
        }
        feed.counters.flush(&state.metrics).await;
    }
}

async fn resync_loop(state: Arc<AppState>, feed: &'static Feed) {
    let mut handled = 0;
    loop {
        BUS_CONNECTED.notified().await;
        let connects = BUS_CONNECTS.load(Ordering::SeqCst);
        if resync_due(handled, connects) {
            tracing::info!("feed.resync — bus reconnected, running every listener once");
            feed.listeners.run_all();
            feed.counters.bump(M_RESYNC, "");
            feed.counters.flush(&state.metrics).await;
        }
        handled = connects;
    }
}

async fn subscriber(state: Arc<AppState>, feed: &'static Feed) {
    loop {
        match state.nats.subscribe(SUBSCRIBE_SUBJECT).await {
            Ok(mut sub) => {
                while let Some(msg) = sub.next().await {
                    match feed.handle_incoming(msg.subject.as_str(), &msg.payload, Instant::now()) {
                        Incoming::Run(kind, id) => feed.listeners.run(kind, &id),
                        Incoming::Defer(kind, wait) => {
                            tokio::spawn(async move {
                                tokio::time::sleep(wait).await;
                                if let Some(id) = feed.coalescer.take_trailing(kind, Instant::now()) {
                                    feed.listeners.run(kind, &id);
                                }
                            });
                        }
                        Incoming::Absorbed | Incoming::Dropped(_) => {}
                    }
                    feed.counters.flush(&state.metrics).await;
                }
                tracing::warn!("feed.subscription_ended — resubscribing");
            }
            Err(e) => tracing::warn!(error = %e, "feed.subscribe_failed — retrying"),
        }
        tokio::time::sleep(SUBSCRIBE_RETRY_DELAY).await;
    }
}

/// Test seam: what this process does when another process announces
/// `kind`/`id`: the incoming checks, then the default listener table, on a
/// private feed (no bus, no process-wide state). `true` when the listeners ran.
#[cfg(test)]
pub(crate) fn hear_from_another_process(kind: Kind, id: &str) -> bool {
    let f = Feed::new("this-process".to_string(), 1);
    register_into(&f.listeners);
    let payload = encode(kind, id, 1, "another-process").expect("a valid message encodes");
    match f.handle_incoming(&kind.subject(), &payload, Instant::now()) {
        Incoming::Run(k, id) => {
            f.listeners.run(k, &id);
            true
        }
        _ => false,
    }
}

/// Test seam: a write on this process, with the default listener table and no
/// publisher draining the queue (a bus that is down). Returns how many
/// messages were dropped for their id.
#[cfg(test)]
pub(crate) fn change_here_with_no_bus(kind: Kind, id: &str) -> u64 {
    let f = Feed::new("this-process".to_string(), 1);
    register_into(&f.listeners);
    f.changed(kind, id);
    counter_of(&f, M_DROPPED, "bad_id")
}

#[cfg(test)]
fn counter_of(f: &Feed, metric: &'static str, label: &'static str) -> u64 {
    f.counters.cells.lock().unwrap().get(&(metric, label)).copied().unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_src::{fn_body, own_code};
    use std::sync::atomic::AtomicUsize;

    const OTHER: &str = "other-process";

    fn feed(cap: usize) -> Feed {
        Feed::new("this-process".to_string(), cap)
    }

    fn wire(kind: Kind, id: &str, origin: &str) -> Vec<u8> {
        encode(kind, id, 1, origin).expect("a valid message encodes")
    }

    fn counter(f: &Feed, metric: &'static str, label: &'static str) -> u64 {
        f.counters.cells.lock().unwrap().get(&(metric, label)).copied().unwrap_or(0)
    }

    #[test]
    fn changed_runs_local_listeners_before_it_returns() {
        let f = feed(8);
        let ran = Arc::new(AtomicUsize::new(0));
        let r = ran.clone();
        f.listeners.add(Kind::Placement, move |id| {
            assert_eq!(id, "node_a");
            r.fetch_add(1, Ordering::SeqCst);
        });
        let other = ran.clone();
        f.listeners.add(Kind::Job, move |_| {
            other.fetch_add(100, Ordering::SeqCst);
        });
        f.changed(Kind::Placement, "node_a");
        // No await and no yield between the call and this read: the listener
        // ran on this thread, inside the call.
        assert_eq!(ran.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_burst_of_one_thousand_changes_runs_a_bounded_number_of_passes() {
        let f = feed(8);
        let now = Instant::now();
        let payload = wire(Kind::Placement, "node_a", OTHER);
        let (mut run, mut defer, mut absorbed) = (0, 0, 0);
        for _ in 0..1000 {
            match f.handle_incoming("feed.changed.placement", &payload, now) {
                Incoming::Run(..) => run += 1,
                Incoming::Defer(..) => defer += 1,
                Incoming::Absorbed => absorbed += 1,
                Incoming::Dropped(r) => panic!("dropped: {r}"),
            }
        }
        let trailing = usize::from(f.coalescer.take_trailing(Kind::Placement, now + COALESCE).is_some());
        assert_eq!((run, defer), (1, 1), "one run now, one trailing run scheduled");
        assert_eq!(absorbed, 998);
        assert_eq!(run + trailing, 2, "a thousand messages cost two passes");
        // A different kind is not held back by this one.
        let job = wire(Kind::Job, "j1", OTHER);
        assert!(matches!(f.handle_incoming("feed.changed.job", &job, now), Incoming::Run(..)));
        // After the window, the next message runs at once again.
        let later = now + COALESCE * 2;
        assert!(matches!(f.handle_incoming("feed.changed.placement", &payload, later), Incoming::Run(..)));
    }

    #[test]
    fn a_full_queue_drops_and_never_blocks_the_caller() {
        // Nothing drains the queue: capacity 2, five changes.
        let f = feed(2);
        for _ in 0..5 {
            f.changed(Kind::Class, "fast");
        }
        assert_eq!(counter(&f, M_DROPPED, "queue_full"), 3);
        let mut rx = f.rx.lock().unwrap().take().unwrap();
        assert!(rx.try_recv().is_ok() && rx.try_recv().is_ok() && rx.try_recv().is_err(), "exactly the first two were queued");
        // An id that cannot be published is counted and still runs locally.
        let ran = Arc::new(AtomicUsize::new(0));
        let r = ran.clone();
        f.listeners.add(Kind::Class, move |_| {
            r.fetch_add(1, Ordering::SeqCst);
        });
        f.changed(Kind::Class, "has a space");
        assert_eq!(ran.load(Ordering::SeqCst), 1);
        assert_eq!(counter(&f, M_DROPPED, "bad_id"), 1);
    }

    #[test]
    fn an_oversize_or_malformed_or_unknown_kind_message_is_dropped() {
        let f = feed(8);
        let now = Instant::now();
        let ok = wire(Kind::Node, "node_a", OTHER);
        assert!(matches!(f.handle_incoming("feed.changed.node", &ok, now), Incoming::Run(Kind::Node, _)));

        // Oversize: a valid message padded past the cap.
        let mut big = ok.clone();
        big.resize(MAX_PAYLOAD_BYTES + 1, b' ');
        assert_eq!(f.handle_incoming("feed.changed.node", &big, now), Incoming::Dropped("oversize"));
        // The cap is the only reason: the same bytes at the cap parse.
        let mut at_cap = ok.clone();
        at_cap.resize(MAX_PAYLOAD_BYTES, b' ');
        assert!(!matches!(f.handle_incoming("feed.changed.node", &at_cap, now), Incoming::Dropped(_)));

        // Malformed: not JSON, wrong version, an extra field, a missing field.
        for bad in [
            &b"not json"[..],
            br#"{"v":2,"kind":"node","id":"a","version":1,"origin":"o"}"#,
            br#"{"v":1,"kind":"node","id":"a","version":1,"origin":"o","extra":"x"}"#,
            br#"{"v":1,"kind":"node","id":"a","version":1}"#,
        ] {
            assert_eq!(f.handle_incoming("feed.changed.node", bad, now), Incoming::Dropped("malformed"));
        }

        // Unknown kind: in the subject, in the payload, or a foreign prefix.
        let unknown = br#"{"v":1,"kind":"backend","id":"a","version":1,"origin":"o"}"#;
        assert_eq!(f.handle_incoming("feed.changed.backend", unknown, now), Incoming::Dropped("unknown_kind"));
        assert_eq!(f.handle_incoming("feed.changed.node", unknown, now), Incoming::Dropped("unknown_kind"));
        let job_on_node = wire(Kind::Job, "j", OTHER);
        assert_eq!(f.handle_incoming("feed.changed.node", &job_on_node, now), Incoming::Dropped("unknown_kind"));
        assert_eq!(f.handle_incoming("events.changed.node", &ok, now), Incoming::Dropped("unknown_kind"));
        assert_eq!(f.handle_incoming("feed.changed.node.extra", &ok, now), Incoming::Dropped("unknown_kind"));

        // Bad id: charset and length.
        for id in ["a b", "a/b", "a%b", "", &"x".repeat(MAX_ID_LEN + 1)] {
            let p = format!(r#"{{"v":1,"kind":"node","id":"{id}","version":1,"origin":"o"}}"#);
            assert_eq!(f.handle_incoming("feed.changed.node", p.as_bytes(), now), Incoming::Dropped("bad_id"), "id {id:?}");
        }
        assert!(valid_id(&"x".repeat(MAX_ID_LEN)) && valid_id("a.B_c:d-1"));

        // Every drop was counted under its reason.
        for reason in ["oversize", "malformed", "unknown_kind", "bad_id"] {
            assert!(counter(&f, M_DROPPED, reason) > 0, "{reason} not counted");
        }
    }

    #[test]
    fn a_message_from_this_process_is_not_run_twice() {
        let f = feed(8);
        let now = Instant::now();
        let mine = wire(Kind::Placement, "node_a", "this-process");
        assert_eq!(f.handle_incoming("feed.changed.placement", &mine, now), Incoming::Dropped("own_origin"));
        let theirs = wire(Kind::Placement, "node_a", OTHER);
        assert!(matches!(f.handle_incoming("feed.changed.placement", &theirs, now), Incoming::Run(Kind::Placement, _)));
        // What this feed publishes is exactly what it would drop on the way back.
        f.changed(Kind::Class, "fast");
        let queued = f.rx.lock().unwrap().as_mut().unwrap().try_recv().unwrap();
        assert_eq!(decode(&queued.kind.subject(), &queued.payload, &f.origin), Err(Refusal::OwnOrigin));
        assert_eq!(counter(&f, M_DROPPED, "own_origin"), 1);
    }

    #[test]
    fn a_reconnect_runs_every_listener_once() {
        let f = feed(8);
        let counts: Vec<Arc<AtomicUsize>> = Kind::ALL.iter().map(|_| Arc::new(AtomicUsize::new(0))).collect();
        for (kind, c) in Kind::ALL.iter().zip(&counts) {
            let c = c.clone();
            f.listeners.add(*kind, move |_| {
                c.fetch_add(1, Ordering::SeqCst);
            });
        }
        f.listeners.run_all();
        assert!(counts.iter().all(|c| c.load(Ordering::SeqCst) == 1), "each kind's listener ran exactly once");
        // The first connect is not a reconnect; every later one is.
        assert!(!resync_due(0, 1));
        assert!(resync_due(1, 2));
        assert!(resync_due(0, 2), "two connects before the task looked: one was a reconnect");
        assert!(!resync_due(2, 2));
        // The resync task counts and runs; the source says it runs every listener.
        let own = own_code(include_str!("feed.rs"));
        let body = fn_body(&own, "async fn resync_loop(");
        assert!(body.contains("resync_due(") && body.contains("run_all()"));
    }

    #[test]
    fn payload_has_only_kind_id_version_origin() {
        let bytes = encode(Kind::Job, "job-1", 42, "tok").unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(|k| k.as_str()).collect();
        keys.sort();
        assert_eq!(keys, ["id", "kind", "origin", "v", "version"]);
        // An exhaustive destructure: a sixth field does not compile until it
        // is added here, where a reviewer sees it.
        let Payload { v, kind, id, version, origin } = serde_json::from_slice::<Payload>(&bytes).unwrap();
        assert_eq!((v, kind.as_str(), id.as_str(), version, origin.as_str()), (1, "job", "job-1", 42, "tok"));
        // The largest legal message fits the cap with room to spare.
        let largest = encode(Kind::Placement, &"x".repeat(MAX_ID_LEN), u64::MAX, &"f".repeat(32)).unwrap();
        assert!(largest.len() <= MAX_PAYLOAD_BYTES);
        // An id that does not fit the charset is never encoded.
        assert!(encode(Kind::Job, "a b", 1, "tok").is_none());
        // Versions rise within one process.
        let f = feed(1);
        let (a, b) = (f.next_version(), f.next_version());
        assert!(b > a);
    }

    /// Whether NATS subject patterns `a` and `b` can match a common subject.
    fn overlaps(a: &str, b: &str) -> bool {
        let (ta, tb): (Vec<&str>, Vec<&str>) = (a.split('.').collect(), b.split('.').collect());
        for i in 0..ta.len().max(tb.len()) {
            match (ta.get(i), tb.get(i)) {
                (Some(&">"), _) | (_, Some(&">")) => return true,
                (Some(x), Some(y)) if *x == "*" || *y == "*" || x == y => {}
                _ => return false,
            }
        }
        true
    }

    #[test]
    fn subject_is_not_under_a_jetstream_stream() {
        assert!(SUBJECT_PREFIX.starts_with("feed.") && !SUBJECT_PREFIX.starts_with("events."));
        let configs = crate::scheduler_engine::job_plane_stream_configs();
        assert!(!configs.is_empty());
        let mut subjects = vec![SUBSCRIBE_SUBJECT.to_string()];
        subjects.extend(Kind::ALL.iter().map(|k| k.subject()));
        for cfg in &configs {
            for stream_subject in &cfg.subjects {
                for s in &subjects {
                    assert!(!overlaps(s, stream_subject), "{s} overlaps stream {} ({stream_subject})", cfg.name);
                }
            }
        }
        // The matcher is not vacuous: it sees the overlap it is meant to catch.
        assert!(overlaps("events.changed.node", "events.>") && overlaps("feed.changed.*", "feed.>"));
        assert!(!overlaps("feed.changed.*", "tasks.>"));
        // And the subscriber's pattern is the prefix plus one token.
        assert_eq!(SUBSCRIBE_SUBJECT, format!("{SUBJECT_PREFIX}*"));
    }

    #[test]
    fn the_default_listeners_cover_every_kind() {
        let l = Listeners::default();
        register_into(&l);
        for kind in Kind::ALL {
            assert!(l.has(kind), "{} has no default listener", kind.as_str());
        }
    }

    #[test]
    fn changed_never_awaits() {
        let own = own_code(include_str!("feed.rs"));
        for marker in ["pub fn changed(kind", "pub fn changed(&self"] {
            let body = fn_body(&own, marker);
            assert!(!body.contains(".await"), "`{marker}` awaits: the caller would wait on the bus");
        }
        let enqueue = fn_body(&own, "fn enqueue(");
        assert!(enqueue.contains("try_send(") && !enqueue.contains(".await") && !enqueue.contains("blocking_send"));
    }

    #[test]
    fn the_neutral_id_passes_validation() {
        assert!(valid_id(ANY));
        assert!(encode(Kind::Class, ANY, 1, "tok").is_some());
        // A real class name can hold `/` and is not a valid id: that is why
        // the writers announce with ANY.
        assert!(!valid_id("org/model-alias"));
    }

    #[test]
    fn the_listener_table_maps_each_kind_to_its_action() {
        let own = own_code(include_str!("feed.rs"));
        let body = fn_body(&own, "fn register_into(");
        let caches = body.find("invalidate_placement_caches()").expect("the cache listener");
        let wake = body.find("wake_dispatch()").expect("the dispatch listener");
        for kind in ["Kind::Placement", "Kind::Class", "Kind::Node"] {
            let at = body.find(kind).unwrap_or_else(|| panic!("{kind} has no listener"));
            assert!(at < caches, "{kind} is registered with the cache listener");
        }
        let job = body.find("Kind::Job").expect("the job listener");
        assert!(caches < job && job < wake, "Job is registered with the dispatch wake");
        assert!(body.contains("l.add(Kind::Job, |_| crate::scheduler_engine::wake_dispatch())"));
    }

    /// Outside the feed's own listener table, nothing calls the cache
    /// invalidation or the dispatch wake: a writer announces on the feed, which
    /// runs them here and in every other process.
    #[test]
    fn no_writer_calls_the_listener_actions_directly() {
        fn walk(dir: &std::path::Path, out: &mut Vec<(String, String)>) {
            for e in std::fs::read_dir(dir).expect("src dir") {
                let p = e.expect("entry").path();
                if p.is_dir() {
                    walk(&p, out);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    let rel = p.strip_prefix(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src")).unwrap().to_string_lossy().replace('\\', "/");
                    out.push((rel, own_code(&std::fs::read_to_string(&p).expect("read"))));
                }
            }
        }
        let mut files = Vec::new();
        walk(&std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut files);
        assert!(files.len() > 50, "the walk found the tree");
        for (rel, code) in &files {
            if rel == "feed.rs" {
                continue;
            }
            // The definitions are not calls.
            let code = code.replace("fn invalidate_placement_caches(", "").replace("fn wake_dispatch(", "");
            assert!(!code.contains("invalidate_placement_caches("), "{rel} calls invalidate_placement_caches directly: announce with feed::changed");
            assert!(!code.contains("wake_dispatch("), "{rel} calls wake_dispatch directly: announce with feed::changed");
        }
    }
}
