// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! A bounded preference for quicker replicas within a declared pool.
//! The expected-wait refresh supplies medians. Selection never queries the DB.
//! An old, sparse or incomparable sample leaves the existing order intact.

use super::classes::{pool_key, Candidate};
use crate::repo::request_trace::ReplicaSample;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

#[derive(Default)]
struct Snapshot {
    read_at: Option<Instant>,
    samples: Vec<ReplicaSample>,
}

static RECENT: RwLock<Option<Arc<Snapshot>>> = RwLock::new(None);

pub(super) fn update(samples: Vec<ReplicaSample>) {
    if let Ok(mut cache) = RECENT.write() {
        *cache = Some(Arc::new(Snapshot {
            read_at: Some(Instant::now()),
            samples,
        }));
    }
}

impl Snapshot {
    fn sample(&self, c: &Candidate) -> Option<&ReplicaSample> {
        self.samples.iter().find(|r| {
            r.node == c.node_id
                && r.backend == c.backend
                && r.model.eq_ignore_ascii_case(&c.model)
        })
    }
}

pub(super) fn order(
    peers: &mut [&Candidate],
    busy: &dyn Fn(&Candidate) -> usize,
    stalled: &dyn Fn(&Candidate) -> bool,
) {
    let snapshot = RECENT
        .read()
        .ok()
        .and_then(|r| r.clone())
        .unwrap_or_default();
    sort(peers, busy, stalled, &snapshot);
}

fn sort(
    peers: &mut [&Candidate],
    busy: &dyn Fn(&Candidate) -> usize,
    stalled: &dyn Fn(&Candidate) -> bool,
    snapshot: &Snapshot,
) {
    // Take each live reading once so a concurrent completion cannot change
    // the comparison halfway through the sort.
    let fresh = snapshot.read_at.is_some_and(|at| at.elapsed() <= Duration::from_secs(3 * super::expected_wait::REFRESH_SECS));
    let mut rows: Vec<_> = peers
        .iter()
        .map(|&c| (c, pool_key(c, busy(c), stalled(c)), snapshot.sample(c)))
        .collect();
    rows.sort_by_key(|(_, k, _)| *k);
    let mut start = 0;
    while start < rows.len() {
        let (first, key, _) = rows[start];
        let mut end = start + 1;
        // Never move past a different availability group, model, engine,
        // or an idle peer. A slower free replica beats an occupied one.
        while let Some((next, k, _)) = rows.get(end) {
            if (key.0, key.1, key.2, key.3, key.4, key.5 == 0)
                != (k.0, k.1, k.2, k.3, k.4, k.5 == 0)
                || crate::backend_key::kind_of(&first.backend) != crate::backend_key::kind_of(&next.backend)
                || !first.model.eq_ignore_ascii_case(&next.model)
            {
                break;
            }
            end += 1;
        }
        if fresh && end - start > 1 && key.0 == 0 && key.1 == 0 && key.2 == (0, 0, 0) {
            let group = &mut rows[start..end];
            let samples: Option<Vec<_>> = group.iter().map(|(_, _, sample)| *sample).collect();
            if let Some(fastest) = samples.as_deref().and_then(comparable) {
                // Approximate cost for this request plus open work. Cap the
                // speed advantage at 2x so occupancy still wins under load.
                group.sort_by_key(|(_, k, sample)| {
                    let cost = sample.map_or(fastest, |r| r.ms.min(fastest.saturating_mul(2)));
                    cost.saturating_mul((k.5 as i64).saturating_add(1))
                });
            }
        }
        start = end;
    }
    for (slot, (candidate, _, _)) in peers.iter_mut().zip(rows) {
        *slot = candidate;
    }
}

// Duration alone confuses a longer request mix with a slower machine.
// Require similar median input and output sizes and at least a 20% gap.
fn comparable(samples: &[&ReplicaSample]) -> Option<i64> {
    let spread = |key: fn(&ReplicaSample) -> i64| {
        let values = samples.iter().map(|s| key(s));
        (values.clone().min().unwrap_or(0), values.max().unwrap_or(0))
    };
    let (low, high) = spread(|r| r.ms);
    let (short, long) = spread(|r| r.prompt);
    let (few, many) = spread(|r| r.completion);
    (low > 0
        && high.saturating_mul(5) >= low.saturating_mul(6)
        && long <= short.saturating_mul(2)
        && many <= few.saturating_mul(2))
    .then_some(low)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coordinator::classes::Slots;

    fn peer(id: &str) -> Candidate {
        Candidate::synthetic(
            id.into(),
            "engine".into(),
            "Model-12B".into(),
            String::new(),
        )
    }

    fn sample(id: &str, ms: i64) -> ReplicaSample {
        ReplicaSample {
            node: id.into(),
            backend: "engine".into(),
            model: "model-12b".into(),
            ms,
            prompt: 500,
            completion: 40,
        }
    }

    fn stats() -> Snapshot {
        Snapshot {
            read_at: Some(Instant::now()),
            samples: vec![sample("a", 9000), sample("b", 3000)],
        }
    }

    fn first(a: usize, b: usize, fast: &Candidate, stats: &Snapshot) -> String {
        let slow = peer("a");
        let mut peers = [&slow, fast];
        sort(
            &mut peers,
            &|c| if c.node_id == "a" { a } else { b },
            &|_| false,
            stats,
        );
        peers[0].node_id.clone()
    }

    #[test]
    fn equal_work_favors_speed_but_idle_and_large_backlogs_win() {
        let b = peer("b");
        assert_eq!(first(0, 0, &b, &stats()), "b");
        assert_eq!(first(1, 1, &b, &stats()), "b");
        assert_eq!(first(1, 2, &b, &stats()), "b");
        assert_eq!(first(0, 1, &b, &stats()), "a");
        assert_eq!(first(1, 3, &b, &stats()), "a");
    }

    #[test]
    fn missing_stale_mixed_and_near_equal_samples_preserve_order() {
        let b = peer("b");
        assert_eq!(first(0, 0, &b, &Snapshot::default()), "a");
        let mut s = stats();
        s.read_at = Some(Instant::now() - Duration::from_secs(300));
        assert_eq!(first(0, 0, &b, &s), "a");
        for change in 0..5 {
            let mut s = stats();
            match change {
                0 => s.samples[1].model = "other".into(),
                1 => s.samples[1].completion = 5,
                2 => s.samples[1].prompt = 2000,
                3 => s.samples[1].ms = 8500,
                _ => s.samples.truncate(1),
            }
            assert_eq!(first(0, 0, &b, &s), "a");
        }
    }

    #[test]
    fn never_bypass_health_or_known_slot_limits() {
        for change in 0..5 {
            let mut b = peer("b");
            match change {
                0 => b.healthy = false,
                1 => b.degraded = true,
                2 => {
                    b.slots = Some(Slots {
                        in_flight: 1,
                        total: 1,
                        queued: 0,
                    })
                }
                3 => b.thermal = Some("serious".into()),
                _ => b.gpu_shared = true,
            }
            assert_eq!(first(0, 0, &b, &stats()), "a");
        }
    }
}
