// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! How much the gateway holds at once for bridged MCP tool calls.
//!
//! Two settings in `mcp_bridge` (noomesh.yaml, applied at a gateway restart)
//! set the capacity: `in_flight_mib`, the bytes held gateway-wide for bridged
//! calls in flight (request bodies over the 256 KiB door limit while they are
//! read and sent, and replies as they arrive), and `calls_per_key`, the
//! bridged calls one key has in flight.
//!
//! A door admits a request AFTER its key is checked and BEFORE a byte of its
//! body is read (`mcp_size::keyed_read`). A body that may be over the door
//! limit reserves its declared length, or the per-call maximum when no length
//! is declared, and one of its key's calls; once read, the reservation
//! becomes the size received, and a body within the door limit gives both
//! back. A bridged `tools/call` within the door limit takes one of its key's
//! calls at dispatch ([`Ticket::bridged_call`]) and needs no bytes.
//!
//! A reply is counted as it arrives ([`Gate::hold`], grown before each chunk
//! is kept), not reserved at its maximum up front: most replies are small,
//! and reserving the 17 MiB a reply may reach for every call would let only
//! three bridged calls run at once under the default 64 MiB. The held total
//! never passes the setting either way, and the lowest accepted setting
//! (33 MiB) holds one call at its largest request and reply.
//!
//! A limit that is reached refuses at once; nothing waits for room. Before
//! anything runs, the refusal is the JSON-RPC error `bridge_busy` (code
//! -32031, HTTP 200) naming the limit and its value. While a reply is read,
//! it is a tool error beginning `bridge_busy` that says the tool ran. Every
//! reservation is a guard whose Drop gives it back, so it is released
//! however the request ends: an answer, an error, a client that went away,
//! a timeout or a panic.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use axum::{http::StatusCode, response::Response};
use serde_json::{json, Value};

use crate::config::McpBridgeConfig;

/// JSON-RPC implementation-defined code for a call refused for capacity,
/// next to `request_too_large` (-32030).
pub(crate) const ERR_BRIDGE_BUSY: i32 = -32031;
/// The stable name of the refusal.
pub(crate) const BRIDGE_BUSY: &str = "bridge_busy";

/// Which limit refused a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Limit {
    /// `mcp_bridge.calls_per_key`.
    CallsPerKey,
    /// `mcp_bridge.in_flight_mib`, for a request body.
    RequestBytes,
    /// `mcp_bridge.in_flight_mib`, for a reply being read.
    ReplyBytes,
}

const LIMITS: [Limit; 3] = [Limit::CallsPerKey, Limit::RequestBytes, Limit::ReplyBytes];

impl Limit {
    /// The `reason` label on the refusal counter.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Limit::CallsPerKey => "calls_per_key",
            Limit::RequestBytes => "request_bytes",
            Limit::ReplyBytes => "reply_bytes",
        }
    }

    /// The setting an operator changes.
    pub(crate) fn setting(self) -> &'static str {
        match self {
            Limit::CallsPerKey => "mcp_bridge.calls_per_key",
            Limit::RequestBytes | Limit::ReplyBytes => "mcp_bridge.in_flight_mib",
        }
    }

    fn index(self) -> usize {
        match self {
            Limit::CallsPerKey => 0,
            Limit::RequestBytes => 1,
            Limit::ReplyBytes => 2,
        }
    }
}

/// A call refused for capacity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Busy {
    pub(crate) limit: Limit,
    /// The limit's value: calls for `CallsPerKey`, else bytes.
    pub(crate) value: usize,
    /// Bytes held gateway-wide when refused (0 for `CallsPerKey`).
    pub(crate) held: usize,
    /// Bytes asked for (0 for `CallsPerKey`).
    pub(crate) needed: usize,
}

impl Busy {
    pub(crate) fn message(&self) -> String {
        let setting = self.limit.setting();
        match self.limit {
            Limit::CallsPerKey => format!(
                "{BRIDGE_BUSY}: this key has {} bridged tool calls in flight, the most {setting} allows; nothing ran, retry when one of them has answered",
                self.value
            ),
            Limit::RequestBytes => format!(
                "{BRIDGE_BUSY}: the gateway holds {} bytes for bridged calls in flight and this request needs {} more, over the {}-byte limit {setting}; nothing ran, retry shortly",
                self.held, self.needed, self.value
            ),
            Limit::ReplyBytes => format!(
                "{BRIDGE_BUSY}: the gateway reached its {}-byte limit {setting} for bridged calls in flight while it read this reply; the tool ran and its reply was not kept, so a retry runs the tool again",
                self.value
            ),
        }
    }

    /// `error.data`: the stable name, which limit, its setting and value.
    pub(crate) fn data(&self) -> Value {
        json!({ "name": BRIDGE_BUSY, "limit": self.limit.label(), "setting": self.limit.setting(), "limit_value": self.value, "retry": true })
    }

    /// The JSON-RPC answer for a call refused before anything ran: HTTP 200,
    /// as `request_too_large` is.
    pub(crate) fn response(&self, id: Value) -> Response {
        crate::mcp_protocol::modern_error(StatusCode::OK, id, ERR_BRIDGE_BUSY, &self.message(), Some(self.data()))
    }
}

struct Inner {
    /// `in_flight_mib`, in bytes.
    budget: usize,
    /// `calls_per_key`.
    per_key: usize,
    held: AtomicUsize,
    calls: Mutex<HashMap<String, usize>>,
    refused: [AtomicU64; 3],
}

impl Inner {
    /// Take `n` bytes if the total stays within the budget; else the bytes
    /// held now.
    fn take(&self, n: usize) -> Result<(), usize> {
        self.held
            .try_update(Ordering::AcqRel, Ordering::Acquire, |h| h.checked_add(n).filter(|t| *t <= self.budget))
            .map(|_| ())
    }

    fn give(&self, n: usize) {
        if n > 0 {
            self.held.fetch_sub(n, Ordering::AcqRel);
        }
    }

    fn calls(&self) -> MutexGuard<'_, HashMap<String, usize>> {
        self.calls.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn refuse(&self, busy: Busy) -> Busy {
        self.refused[busy.limit.index()].fetch_add(1, Ordering::Relaxed);
        busy
    }
}

/// The bytes and calls held for bridged calls in flight. One lives in the
/// process ([`gate`]); a test makes its own.
#[derive(Clone)]
pub(crate) struct Gate {
    inner: Arc<Inner>,
}

impl Gate {
    pub(crate) fn new(cfg: &McpBridgeConfig) -> Gate {
        Gate::with_limits(cfg.in_flight_bytes(), cfg.key_call_cap())
    }

    fn with_limits(budget: usize, per_key: usize) -> Gate {
        Gate {
            inner: Arc::new(Inner {
                budget,
                per_key,
                held: AtomicUsize::new(0),
                calls: Mutex::new(HashMap::new()),
                refused: [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)],
            }),
        }
    }

    /// Bytes held now, gateway-wide.
    pub(crate) fn held(&self) -> usize {
        self.inner.held.load(Ordering::Acquire)
    }

    /// The byte limit.
    pub(crate) fn budget(&self) -> usize {
        self.inner.budget
    }

    /// Bridged calls `key` has in flight.
    #[cfg(test)]
    pub(crate) fn calls_of(&self, key: &str) -> usize {
        self.inner.calls().get(key).copied().unwrap_or(0)
    }

    /// Keys with a call in flight.
    #[cfg(test)]
    pub(crate) fn keys_in_flight(&self) -> usize {
        self.inner.calls().len()
    }

    /// Refusals by `limit` since the process started.
    pub(crate) fn refused(&self, limit: Limit) -> u64 {
        self.inner.refused[limit.index()].load(Ordering::Relaxed)
    }

    /// An empty hold, grown with [`Held::grow_to`] as a reply arrives.
    pub(crate) fn hold(&self) -> Held {
        Held { gate: self.inner.clone(), n: 0 }
    }

    /// One of `key`'s bridged calls, or the refusal when it has its limit.
    fn slot(&self, key: &str) -> Result<Slot, Busy> {
        let mut calls = self.inner.calls();
        let n = calls.get(key).copied().unwrap_or(0);
        if n >= self.inner.per_key {
            drop(calls);
            return Err(self.inner.refuse(Busy { limit: Limit::CallsPerKey, value: self.inner.per_key, held: 0, needed: 0 }));
        }
        calls.insert(key.to_string(), n + 1);
        Ok(Slot { gate: self.inner.clone(), key: key.to_string() })
    }

    /// Admit a door request for `key` before its body is read. `declared` is
    /// the request's Content-Length, `door` the limit within which a body
    /// needs nothing, `most` the most any body may be. A body that may be
    /// over `door` takes one of the key's calls and reserves its declared
    /// length (`most` when none is declared); a declared length over `most`
    /// reserves nothing, since the size rule refuses it unread.
    pub(crate) fn admit(&self, key: &str, declared: Option<usize>, door: usize, most: usize) -> Result<Ticket, Busy> {
        let mut ticket = Ticket { gate: self.clone(), key: key.to_string(), bytes: self.hold(), slot: None };
        let need = match declared {
            Some(n) if n <= door || n > most => return Ok(ticket),
            Some(n) => n,
            None => most,
        };
        ticket.slot = Some(self.slot(key)?);
        ticket.bytes.grow(need, Limit::RequestBytes)?;
        Ok(ticket)
    }
}

/// Bytes held against the budget; Drop gives them back.
pub(crate) struct Held {
    gate: Arc<Inner>,
    n: usize,
}

impl Held {
    /// Bytes this hold has.
    #[cfg(test)]
    pub(crate) fn bytes(&self) -> usize {
        self.n
    }

    /// Hold `total` bytes in all for a reply, taking what is missing from
    /// the budget; the refusal when it would pass it (the hold is unchanged).
    pub(crate) fn grow_to(&mut self, total: usize) -> Result<(), Busy> {
        self.grow(total, Limit::ReplyBytes)
    }

    fn grow(&mut self, total: usize, limit: Limit) -> Result<(), Busy> {
        let more = total.saturating_sub(self.n);
        if more == 0 {
            return Ok(());
        }
        match self.gate.take(more) {
            Ok(()) => {
                self.n = total;
                Ok(())
            }
            Err(held) => Err(self.gate.refuse(Busy { limit, value: self.gate.budget, held, needed: more })),
        }
    }

    /// Give back all but `total` bytes.
    pub(crate) fn shrink_to(&mut self, total: usize) {
        if total < self.n {
            self.gate.give(self.n - total);
            self.n = total;
        }
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.gate.give(self.n);
        self.n = 0;
    }
}

/// One of a key's bridged calls in flight; Drop gives it back.
struct Slot {
    gate: Arc<Inner>,
    key: String,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut calls = self.gate.calls();
        if let Some(n) = calls.get_mut(&self.key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                calls.remove(&self.key);
            }
        }
    }
}

/// What one door request holds, from admission until its answer is built.
pub(crate) struct Ticket {
    gate: Gate,
    key: String,
    bytes: Held,
    slot: Option<Slot>,
}

impl std::fmt::Debug for Ticket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ticket").field("key", &self.key).field("bytes", &self.bytes.n).field("call", &self.slot.is_some()).finish()
    }
}

impl Ticket {
    /// After the body is read: one within `door` gives back its bytes and
    /// its call (a bridged call it makes takes one at dispatch); a larger
    /// one keeps what it received.
    pub(crate) fn settle(&mut self, received: usize, door: usize) {
        if received <= door {
            self.bytes.shrink_to(0);
            self.slot = None;
        } else {
            self.bytes.shrink_to(received);
        }
    }

    /// A bridged `tools/call`: one of the key's calls, unless the body's
    /// admission already holds it.
    pub(crate) fn bridged_call(&mut self) -> Result<(), Busy> {
        if self.slot.is_none() {
            self.slot = Some(self.gate.slot(&self.key)?);
        }
        Ok(())
    }

    /// Bytes this request holds for its body.
    #[cfg(test)]
    pub(crate) fn body_bytes(&self) -> usize {
        self.bytes.bytes()
    }

    /// Whether this request holds one of its key's calls.
    #[cfg(test)]
    pub(crate) fn holds_call(&self) -> bool {
        self.slot.is_some()
    }
}

static GATE: OnceLock<Gate> = OnceLock::new();

/// The process's gate, made from the settings on first use (they change at
/// a gateway restart only).
pub(crate) fn gate(cfg: &McpBridgeConfig) -> &'static Gate {
    GATE.get_or_init(|| Gate::new(cfg))
}

/// The lines for `/metrics`: refusals by reason, the bytes held now and the
/// limit. Zeros before the first bridged call made the gate.
pub fn metrics_text() -> String {
    render(GATE.get())
}

fn render(gate: Option<&Gate>) -> String {
    let mut out = String::from(
        "# HELP noo_mcp_bridge_busy_total Bridged MCP calls refused because a limit on calls in flight was reached, by reason.\n\
         # TYPE noo_mcp_bridge_busy_total counter\n",
    );
    for limit in LIMITS {
        let n = gate.map(|g| g.refused(limit)).unwrap_or(0);
        out.push_str(&format!("noo_mcp_bridge_busy_total{{reason=\"{}\"}} {n}\n", limit.label()));
    }
    out.push_str(&format!(
        "# HELP noo_mcp_bridge_in_flight_bytes Bytes held now for bridged MCP calls in flight (request bodies and replies).\n\
         # TYPE noo_mcp_bridge_in_flight_bytes gauge\n\
         noo_mcp_bridge_in_flight_bytes {}\n",
        gate.map(Gate::held).unwrap_or(0)
    ));
    if let Some(g) = gate {
        out.push_str(&format!(
            "# HELP noo_mcp_bridge_in_flight_limit_bytes The most held at once for bridged MCP calls in flight (mcp_bridge.in_flight_mib).\n\
             # TYPE noo_mcp_bridge_in_flight_limit_bytes gauge\n\
             noo_mcp_bridge_in_flight_limit_bytes {}\n",
            g.budget()
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: usize = 1 << 20;
    const DOOR: usize = 256 * 1024;
    const MOST: usize = 16 * MIB;

    fn gate_of(budget_mib: usize, per_key: usize) -> Gate {
        Gate::with_limits(budget_mib * MIB, per_key)
    }

    /// A ticket for a small request, as the door holds before dispatch.
    fn small(g: &Gate, key: &str) -> Ticket {
        g.admit(key, Some(100), DOOR, MOST).expect("a small request needs nothing")
    }

    /// Mutation: compare with `>` instead of `>=`, count per gateway instead
    /// of per key, or never give a call back.
    #[test]
    fn the_call_past_a_keys_cap_is_refused_and_admitted_again_after_one_answers() {
        let g = gate_of(64, 4);
        let mut held: Vec<Ticket> = Vec::new();
        for _ in 0..4 {
            let mut t = small(&g, "alice");
            t.bridged_call().expect("within the cap");
            held.push(t);
        }
        assert_eq!(g.calls_of("alice"), 4);
        let mut fifth = small(&g, "alice");
        let busy = fifth.bridged_call().unwrap_err();
        assert_eq!((busy.limit, busy.value), (Limit::CallsPerKey, 4));
        assert_eq!(
            busy.message(),
            "bridge_busy: this key has 4 bridged tool calls in flight, the most mcp_bridge.calls_per_key allows; nothing ran, retry when one of them has answered"
        );
        assert!(!fifth.holds_call());
        assert_eq!(g.calls_of("alice"), 4, "a refusal takes nothing");
        assert_eq!(g.refused(Limit::CallsPerKey), 1);

        let mut bob = small(&g, "bob");
        bob.bridged_call().expect("another key has its own cap");

        drop(held.pop());
        assert_eq!(g.calls_of("alice"), 3);
        fifth.bridged_call().expect("admitted once one has answered");
        assert_eq!(g.calls_of("alice"), 4);
        fifth.bridged_call().expect("a second ask on the same request takes nothing more");
        assert_eq!(g.calls_of("alice"), 4);
    }

    /// A body over the door limit takes one of its key's calls at admission,
    /// so the dispatch of that call takes no second one.
    #[test]
    fn a_large_body_holds_its_keys_call_from_admission() {
        let g = gate_of(64, 1);
        let mut big = g.admit("alice", Some(2 * MIB), DOOR, MOST).expect("room");
        assert!(big.holds_call());
        big.bridged_call().expect("the call it already holds");
        assert_eq!(g.calls_of("alice"), 1);
        let busy = g.admit("alice", Some(2 * MIB), DOOR, MOST).unwrap_err();
        assert_eq!(busy.limit, Limit::CallsPerKey);
        assert_eq!(g.held(), 2 * MIB, "the refused one reserved nothing");
    }

    /// Mutation: compare with `<` instead of `<=`, reserve for a small body,
    /// or never check the budget.
    #[test]
    fn the_byte_budget_refuses_past_it_and_admits_a_small_call_that_needs_none() {
        let g = gate_of(40, 64);
        let a = g.admit("alice", Some(16 * MIB), DOOR, MOST).expect("16 of 40");
        let b = g.admit("bob", Some(16 * MIB), DOOR, MOST).expect("32 of 40");
        assert_eq!(g.held(), 32 * MIB);
        let busy = g.admit("carol", Some(16 * MIB), DOOR, MOST).unwrap_err();
        assert_eq!((busy.limit, busy.value, busy.held, busy.needed), (Limit::RequestBytes, 40 * MIB, 32 * MIB, 16 * MIB));
        assert_eq!(
            busy.message(),
            format!("bridge_busy: the gateway holds {} bytes for bridged calls in flight and this request needs {} more, over the {}-byte limit mcp_bridge.in_flight_mib; nothing ran, retry shortly", 32 * MIB, 16 * MIB, 40 * MIB)
        );
        assert_eq!(g.held(), 32 * MIB, "a refusal holds nothing");
        assert_eq!(g.calls_of("carol"), 0, "nor a call of its key");
        assert_eq!(g.refused(Limit::RequestBytes), 1);

        // Exactly to the limit is admitted.
        let c = g.admit("carol", Some(8 * MIB), DOOR, MOST).expect("40 of 40");
        assert_eq!(g.held(), 40 * MIB);

        // A small call needs no bytes: admitted with the budget full.
        let mut d = small(&g, "dave");
        assert_eq!(d.body_bytes(), 0);
        d.bridged_call().expect("a small call needs no bytes");
        assert_eq!(g.held(), 40 * MIB);

        drop((a, b, c, d));
        assert_eq!(g.held(), 0);
    }

    /// No declared length reserves the most a body may be; a declared length
    /// over that reserves nothing (the size rule refuses it unread).
    #[test]
    fn no_length_reserves_the_per_call_maximum() {
        let g = gate_of(64, 4);
        let t = g.admit("alice", None, DOOR, MOST).expect("room");
        assert_eq!((t.body_bytes(), g.held()), (MOST, MOST));
        let over = g.admit("alice", Some(MOST + 1), DOOR, MOST).expect("left to the size rule");
        assert_eq!((over.body_bytes(), over.holds_call()), (0, false));
        assert_eq!(g.held(), MOST);
    }

    /// After the read, a body within the door limit gives everything back;
    /// a larger one keeps what it received. Mutation: keep the maximum, or
    /// keep the call of a small body.
    #[test]
    fn settling_keeps_what_was_received() {
        let g = gate_of(64, 4);
        let mut small_body = g.admit("alice", None, DOOR, MOST).unwrap();
        small_body.settle(300, DOOR);
        assert_eq!((g.held(), g.calls_of("alice")), (0, 0));
        let mut large = g.admit("alice", None, DOOR, MOST).unwrap();
        large.settle(3 * MIB, DOOR);
        assert_eq!((g.held(), g.calls_of("alice"), large.body_bytes()), (3 * MIB, 1, 3 * MIB));
    }

    /// A reply grows its hold as it arrives, never past the budget; the
    /// refusal says the tool ran. Mutation: grow without the check, or count
    /// the whole total again on each chunk.
    #[test]
    fn a_reply_hold_grows_as_bytes_arrive_and_stops_at_the_budget() {
        let g = gate_of(40, 4);
        let body = g.admit("alice", Some(16 * MIB), DOOR, MOST).unwrap();
        let mut reply = g.hold();
        reply.grow_to(MIB).unwrap();
        reply.grow_to(10 * MIB).unwrap();
        reply.grow_to(4 * MIB).unwrap();
        assert_eq!((reply.bytes(), g.held()), (10 * MIB, 26 * MIB), "running totals, never counted twice");
        let busy = reply.grow_to(25 * MIB).unwrap_err();
        assert_eq!((busy.limit, busy.held, busy.needed), (Limit::ReplyBytes, 26 * MIB, 15 * MIB));
        assert!(busy.message().contains("the tool ran and its reply was not kept, so a retry runs the tool again"), "{}", busy.message());
        assert_eq!((reply.bytes(), g.held()), (10 * MIB, 26 * MIB), "a refused growth takes nothing");
        assert_eq!(g.refused(Limit::ReplyBytes), 1);
        reply.grow_to(24 * MIB).expect("exactly to the limit");
        assert_eq!(g.held(), 40 * MIB);
        drop(reply);
        drop(body);
        assert_eq!(g.held(), 0);
    }

    /// With nothing else in flight, one call at the largest request and the
    /// largest reply fits under the lowest budget the settings accept.
    /// Mutation: lower the floor below one call.
    #[test]
    fn one_call_at_its_largest_fits_under_the_lowest_budget() {
        let lowest = McpBridgeConfig { in_flight_mib: 0, ..McpBridgeConfig::default() };
        let g = Gate::new(&lowest);
        assert_eq!(g.budget(), 33 * MIB);
        let body = g.admit("alice", Some(MOST), DOOR, MOST).expect("the largest request");
        let mut reply = g.hold();
        reply.grow_to(crate::mcp_size::REPLY_READ_CAP).expect("the largest reply");
        assert_eq!(g.held(), MOST + crate::mcp_size::REPLY_READ_CAP);
        drop((body, reply));
        assert_eq!(g.held(), 0);
    }

    /// The settings make the gate.
    #[test]
    fn the_gate_takes_its_limits_from_the_settings() {
        let g = Gate::new(&McpBridgeConfig::default());
        assert_eq!(g.budget(), 64 * MIB);
        let mut tickets: Vec<Ticket> = (0..4).map(|_| small(&g, "alice")).collect();
        for t in tickets.iter_mut() {
            t.bridged_call().unwrap();
        }
        assert!(small(&g, "alice").bridged_call().is_err(), "the fifth of one key");
    }

    /// Every exit path gives the reservation back: an answer, an error
    /// (the ticket dropped early), a panic while it is held and a future
    /// dropped before it finished (a client that went away, a timeout).
    #[tokio::test]
    async fn every_exit_path_gives_the_reservation_back() {
        let g = gate_of(64, 4);

        // An answer.
        {
            let mut t = g.admit("alice", Some(2 * MIB), DOOR, MOST).unwrap();
            t.bridged_call().unwrap();
            let mut reply = g.hold();
            reply.grow_to(MIB).unwrap();
            assert_eq!(g.held(), 3 * MIB);
        }
        assert_eq!((g.held(), g.keys_in_flight()), (0, 0), "after an answer");

        // An error part way.
        let fails = |g: &Gate| -> Result<(), Busy> {
            let _t = g.admit("alice", Some(2 * MIB), DOOR, MOST)?;
            let mut reply = g.hold();
            reply.grow_to(MIB)?;
            reply.grow_to(1000 * MIB)?;
            Ok(())
        };
        assert!(fails(&g).is_err());
        assert_eq!((g.held(), g.keys_in_flight()), (0, 0), "after an error");

        // A panic while held.
        let g2 = g.clone();
        let joined = tokio::spawn(async move {
            let _t = g2.admit("alice", Some(2 * MIB), DOOR, MOST).unwrap();
            let mut reply = g2.hold();
            reply.grow_to(MIB).unwrap();
            panic!("the handler panicked");
        })
        .await;
        assert!(joined.is_err_and(|e| e.is_panic()));
        assert_eq!((g.held(), g.keys_in_flight()), (0, 0), "after a panic");

        // A future dropped part way: it holds its reservation while it
        // waits, and gives it back when dropped.
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let g3 = g.clone();
        let waiting = async move {
            let mut t = g3.admit("alice", Some(2 * MIB), DOOR, MOST).unwrap();
            t.bridged_call().unwrap();
            let mut reply = g3.hold();
            reply.grow_to(MIB).unwrap();
            let _ = rx.await;
        };
        let timed_out = tokio::time::timeout(std::time::Duration::from_millis(20), waiting).await;
        assert!(timed_out.is_err(), "the call was still waiting");
        assert_eq!((g.held(), g.keys_in_flight()), (0, 0), "after a dropped future");
        drop(tx);
    }

    /// The refusal is a JSON-RPC error with its own code, named in the
    /// message and in `error.data`, HTTP 200 like `request_too_large`.
    #[tokio::test]
    async fn the_refusal_is_a_named_json_rpc_error() {
        let busy = Busy { limit: Limit::CallsPerKey, value: 4, held: 0, needed: 0 };
        let resp = busy.response(json!(5));
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 1 << 16).await.unwrap();
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["id"], json!(5));
        assert_eq!(v["error"]["code"], json!(-32031));
        assert_ne!(ERR_BRIDGE_BUSY, crate::mcp_size::ERR_REQUEST_TOO_LARGE);
        assert_eq!(
            v["error"]["data"],
            json!({"name": "bridge_busy", "limit": "calls_per_key", "setting": "mcp_bridge.calls_per_key", "limit_value": 4, "retry": true})
        );
        assert!(v["error"]["message"].as_str().unwrap().starts_with("bridge_busy:"));
    }

    /// Mutation: count a refusal under the wrong reason, or report a stale
    /// held total.
    #[test]
    fn the_metrics_count_refusals_by_reason_and_show_the_bytes_held() {
        let g = gate_of(40, 1);
        let _a = g.admit("alice", Some(16 * MIB), DOOR, MOST).unwrap();
        let mut reply = g.hold();
        reply.grow_to(14 * MIB).unwrap();
        assert!(g.admit("alice", Some(MIB), DOOR, MOST).is_err());
        assert!(g.admit("bob", Some(16 * MIB), DOOR, MOST).is_err());
        let text = render(Some(&g));
        assert!(text.contains("# TYPE noo_mcp_bridge_busy_total counter\n"), "{text}");
        assert!(text.contains("noo_mcp_bridge_busy_total{reason=\"calls_per_key\"} 1\n"), "{text}");
        assert!(text.contains("noo_mcp_bridge_busy_total{reason=\"request_bytes\"} 1\n"), "{text}");
        assert!(text.contains("noo_mcp_bridge_busy_total{reason=\"reply_bytes\"} 0\n"), "{text}");
        assert!(text.contains(&format!("# TYPE noo_mcp_bridge_in_flight_bytes gauge\nnoo_mcp_bridge_in_flight_bytes {}\n", 30 * MIB)), "{text}");
        assert!(text.contains(&format!("noo_mcp_bridge_in_flight_limit_bytes {}\n", 40 * MIB)), "{text}");
        let none = render(None);
        assert!(none.contains("noo_mcp_bridge_in_flight_bytes 0\n") && !none.contains("limit_bytes"), "{none}");
    }
}
