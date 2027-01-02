// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! What decision calls count in `/metrics`.
//!
//! Every label value is one of the constants below, chosen by a `match`: no
//! model, class, id, key or account, and nothing a caller sent. Every series
//! is shown from the start, at zero. A field of
//! [`crate::metrics::MetricsState`], which renders it.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::decision::{ConfidenceSource, Failure};

/// The `outcome` of a call: accepted and answered (its items may have failed),
/// refused for what it asked (4xx), not possible now (5xx), or refused because
/// the caller's key lacks the `decision` scope.
const OUTCOMES: [&str; 4] = ["answered", "refused", "unavailable", "forbidden"];
const FORBIDDEN: usize = 3;
/// The scope whose absence counts as `forbidden`.
const SCOPE: &str = "decision";
/// The `code` an item ended with: `done`, or its error's code.
const CODES: [&str; 5] = ["done", "invalid_choice", "deadline", "backend_error", "context_too_small"];
/// The `lane` that answered an item: the model that was asked for, or another
/// one in its place (the answer's `served.fallback`).
const LANES: [&str; 2] = ["decision", "fallback"];
/// The `source` of an answered item's confidence, as the answer itself says
/// it (`confidence_source`): `native` for a decider, `none` without a number.
const SOURCES: [&str; 3] = ["none", "logprob", "native"];

fn source_at(source: ConfidenceSource) -> usize {
    match source {
        ConfidenceSource::None => 0,
        ConfidenceSource::Logprob => 1,
        ConfidenceSource::Native => 2,
    }
}

/// Upper bounds of both histograms, in seconds. A call's time is at most 60 s.
const BOUNDS: [f64; 11] = [0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0];

fn code_at(failure: Option<Failure>) -> usize {
    match failure {
        None => 0,
        Some(Failure::InvalidChoice) => 1,
        Some(Failure::Deadline) => 2,
        Some(Failure::Backend | Failure::BackendRefused) => 3,
        Some(Failure::ContextTooSmall) => 4,
    }
}

/// By the HTTP status the call was answered with.
fn outcome_at(status: u16) -> usize {
    match status {
        0..=399 => 0,
        400..=499 => 1,
        _ => 2,
    }
}

#[derive(Default)]
struct Histogram {
    /// One per bound and one for everything above the last; not cumulative.
    buckets: [AtomicU64; 12],
    sum_micros: AtomicU64,
}

impl Histogram {
    fn observe(&self, took: Duration) {
        let secs = took.as_secs_f64();
        let at = BOUNDS.iter().position(|bound| secs <= *bound).unwrap_or(BOUNDS.len());
        self.buckets[at].fetch_add(1, Ordering::Relaxed);
        self.sum_micros.fetch_add(took.as_micros() as u64, Ordering::Relaxed);
    }

    fn render(&self, out: &mut String, name: &str, help: &str) {
        out.push_str(&format!("# HELP {name} {help}\n# TYPE {name} histogram\n"));
        let mut seen = 0;
        for (i, count) in self.buckets.iter().enumerate() {
            seen += count.load(Ordering::Relaxed);
            let bound = BOUNDS.get(i).map_or_else(|| "+Inf".to_string(), f64::to_string);
            out.push_str(&format!("{name}_bucket{{le=\"{bound}\"}} {seen}\n"));
        }
        let sum = self.sum_micros.load(Ordering::Relaxed) as f64 / 1e6;
        out.push_str(&format!("{name}_sum {sum}\n{name}_count {seen}\n"));
    }
}

/// One item's wait for a slot, counted when this goes: with the slot in hand,
/// or when the call's time ends the wait.
pub(crate) struct SlotWait<'a> {
    waits: &'a Histogram,
    since: Instant,
}

impl Drop for SlotWait<'_> {
    fn drop(&mut self) {
        self.waits.observe(self.since.elapsed());
    }
}

#[derive(Default)]
pub(crate) struct DecisionMetrics {
    calls: [AtomicU64; 4],
    items: [AtomicU64; 5],
    served: [AtomicU64; 2],
    sources: [AtomicU64; 3],
    slot_waits: Histogram,
    calls_took: Histogram,
}

impl DecisionMetrics {
    /// One call, with the HTTP status it was answered with.
    pub(crate) fn call(&self, status: u16, took: Duration) {
        self.calls[outcome_at(status)].fetch_add(1, Ordering::Relaxed);
        self.calls_took.observe(took);
    }

    /// One call refused because its key lacks `scope`, when that is the
    /// decision scope. The refusals are shared by every kind, so each hands in
    /// the scope it asked for. Not timed: nothing of the call was read.
    pub(crate) fn lacked(&self, scope: &str) {
        if scope == SCOPE {
            self.calls[FORBIDDEN].fetch_add(1, Ordering::Relaxed);
        }
    }

    /// One item of an accepted call. `answer` is its answer's
    /// `served.fallback` and `confidence_source`, `None` for an item without
    /// an answer.
    pub(crate) fn item(&self, failure: Option<Failure>, answer: Option<(bool, ConfidenceSource)>) {
        self.items[code_at(failure)].fetch_add(1, Ordering::Relaxed);
        if let Some((fallback, source)) = answer {
            self.served[usize::from(fallback)].fetch_add(1, Ordering::Relaxed);
            self.sources[source_at(source)].fetch_add(1, Ordering::Relaxed);
        }
    }

    /// An item starts to wait for a slot.
    pub(crate) fn slot_wait(&self) -> SlotWait<'_> {
        SlotWait { waits: &self.slot_waits, since: Instant::now() }
    }

    /// The families in Prometheus exposition format.
    pub(crate) fn render(&self) -> String {
        let mut out = String::with_capacity(3072);
        for (name, help, label, values, counts) in [
            ("noo_decision_calls_total", "Decision calls by how they were answered.", "outcome", &OUTCOMES[..], &self.calls[..]),
            ("noo_decision_items_total", "Items of accepted decision calls by the code they ended with.", "code", &CODES[..], &self.items[..]),
            ("noo_decision_items_served_total", "Answered decision items by whether the model asked for answered or another in its place.", "lane", &LANES[..], &self.served[..]),
            ("noo_decision_items_confidence_total", "Answered decision items by where their confidence comes from.", "source", &SOURCES[..], &self.sources[..]),
        ] {
            out.push_str(&format!("# HELP {name} {help}\n# TYPE {name} counter\n"));
            for (value, count) in values.iter().zip(counts) {
                out.push_str(&format!("{name}{{{label}=\"{value}\"}} {}\n", count.load(Ordering::Relaxed)));
            }
        }
        self.slot_waits.render(&mut out, "noo_decision_slot_wait_seconds", "How long a decision item waited for a slot (inference.decision_slots).");
        self.calls_took.render(&mut out, "noo_decision_call_seconds", "How long a decision call took, refused calls included, those without the scope excepted.");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The label is the code the caller sees on the item.
    #[test]
    fn an_items_label_is_its_errors_code() {
        assert_eq!(CODES[code_at(None)], "done");
        for f in [Failure::InvalidChoice, Failure::Deadline, Failure::ContextTooSmall, Failure::Backend, Failure::BackendRefused] {
            assert_eq!(CODES[code_at(Some(f))], f.code());
        }
        for (status, outcome) in [(200, "answered"), (400, "refused"), (413, "refused"), (404, "refused"), (500, "unavailable"), (503, "unavailable")] {
            assert_eq!(OUTCOMES[outcome_at(status)], outcome, "{status}");
        }
    }

    /// The label is the `confidence_source` the caller sees on the item.
    #[test]
    fn a_source_label_is_the_answers_confidence_source() {
        for s in [ConfidenceSource::None, ConfidenceSource::Logprob, ConfidenceSource::Native] {
            assert_eq!(serde_json::to_value(s).expect("json"), SOURCES[source_at(s)]);
        }
    }

    #[test]
    fn only_a_missing_decision_scope_counts_as_forbidden() {
        let m = DecisionMetrics::default();
        for scope in ["chat", "decision", "embeddings", "decision", ""] {
            m.lacked(scope);
        }
        let out = m.render();
        for line in [
            "noo_decision_calls_total{outcome=\"forbidden\"} 2",
            "noo_decision_calls_total{outcome=\"refused\"} 0",
            "noo_decision_call_seconds_count 0",
        ] {
            assert!(out.lines().any(|l| l == line), "{line}\n{out}");
        }
    }

    #[test]
    fn a_histogram_counts_up_to_each_bound() {
        let h = Histogram::default();
        for ms in [5, 10, 200, 90_000] {
            h.observe(Duration::from_millis(ms));
        }
        let mut out = String::new();
        h.render(&mut out, "x_seconds", "X.");
        for line in [
            "# TYPE x_seconds histogram",
            "x_seconds_bucket{le=\"0.01\"} 2",
            "x_seconds_bucket{le=\"0.1\"} 2",
            "x_seconds_bucket{le=\"0.25\"} 3",
            "x_seconds_bucket{le=\"60\"} 3",
            "x_seconds_bucket{le=\"+Inf\"} 4",
            "x_seconds_sum 90.215",
            "x_seconds_count 4",
        ] {
            assert!(out.lines().any(|l| l == line), "{line}\n{out}");
        }
    }
}
