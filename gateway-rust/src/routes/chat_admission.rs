// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Optional per-gateway admission for interactive chats. Shares apply only
//! to queued work. Running generations keep their slots until completion.
use std::{
    cmp::Reverse,
    collections::{HashMap, HashSet, VecDeque},
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};
use tokio::sync::oneshot;

const MAX_WAITING: usize = 128;
const PER_CALLER: usize = 16;
const MAX_WAIT: Duration = Duration::from_secs(15);

#[derive(Debug)]
pub(super) struct Busy;

struct Flow {
    caller: Option<String>,
    weight: i64,
    credit: i64,
    queue: VecDeque<(u64, oneshot::Sender<()>)>,
}

#[derive(Default)]
struct State {
    next: u64,
    active: HashSet<u64>,
    waiting: Vec<Flow>,
}

impl State {
    // Smooth weighted round robin over backlogged callers. Ties go to
    // the oldest head. An idle caller accumulates no credit.
    fn dispatch(&mut self, slots: usize) {
        while self.active.len() < slots && !self.waiting.is_empty() {
            let mut total = 0;
            for flow in &mut self.waiting {
                total += flow.weight;
                flow.credit += flow.weight;
            }
            let (index, winner) = self
                .waiting
                .iter_mut()
                .enumerate()
                .max_by_key(|(_, f)| (f.credit, Reverse(f.queue[0].0)))
                .expect("at least one waiting caller");
            winner.credit -= total;
            let (id, sender) = winner.queue.pop_front().expect("nonempty flow");
            if winner.queue.is_empty() {
                self.waiting.swap_remove(index);
            }
            if sender.send(()).is_ok() {
                self.active.insert(id);
            }
        }
    }
}

struct Gate {
    slots: usize,
    weights: HashMap<String, u8>,
    state: Mutex<State>,
}

impl Gate {
    fn new(slots: u16, weights: HashMap<String, u8>) -> Option<Arc<Self>> {
        (slots > 0).then(|| {
            Arc::new(Self {
                slots: usize::from(slots),
                weights,
                state: Mutex::default(),
            })
        })
    }

    fn enqueue(
        self: &Arc<Self>,
        caller: Option<String>,
    ) -> Result<(Permit, oneshot::Receiver<()>), Busy> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.waiting.iter().map(|f| f.queue.len()).sum::<usize>() >= MAX_WAITING {
            return Err(Busy);
        }
        let id = state.next;
        state.next += 1;
        let (tx, rx) = oneshot::channel();
        if let Some(flow) = state.waiting.iter_mut().find(|f| f.caller == caller) {
            if flow.queue.len() >= PER_CALLER {
                return Err(Busy);
            }
            flow.queue.push_back((id, tx));
        } else {
            let weight = caller
                .as_ref()
                .and_then(|key| self.weights.get(key))
                .copied()
                .unwrap_or(1)
                .clamp(1, 8);
            state.waiting.push(Flow {
                caller,
                weight: i64::from(weight),
                credit: 0,
                queue: VecDeque::from([(id, tx)]),
            });
        }
        state.dispatch(self.slots);
        Ok((
            Permit {
                gate: self.clone(),
                id,
            },
            rx,
        ))
    }

    async fn acquire(
        self: &Arc<Self>,
        caller: Option<String>,
        limit: Duration,
    ) -> Result<Arc<Permit>, Busy> {
        let (permit, rx) = self.enqueue(caller)?;
        tokio::time::timeout(limit, rx)
            .await
            .map_err(|_| Busy)?
            .map_err(|_| Busy)?;
        Ok(Arc::new(permit))
    }
}

// Owned before the first await. Cancellation (including a timeout racing
// a grant) removes either the queued waiter or its active reservation.
pub(super) struct Permit {
    gate: Arc<Gate>,
    id: u64,
}

impl std::fmt::Debug for Permit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ChatPermit")
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut state = self.gate.state.lock().unwrap_or_else(|e| e.into_inner());
        if !state.active.remove(&self.id) {
            state.waiting.retain_mut(|flow| {
                flow.queue.retain(|(id, _)| *id != self.id);
                !flow.queue.is_empty()
            });
        }
        state.dispatch(self.gate.slots);
    }
}

pub(super) async fn acquire() -> Result<Option<Arc<Permit>>, Busy> {
    static GATE: OnceLock<Option<Arc<Gate>>> = OnceLock::new();
    let Some(gate) = GATE.get_or_init(|| {
        let cfg = &crate::config::global().inference;
        Gate::new(cfg.chat_slots, cfg.chat_weights.clone())
    }) else {
        return Ok(None);
    };

    // Authentication stamps the principal. Client-provided attribution,
    // model hints and request fields must never select a share.
    let caller = crate::request_trace::authenticated_actor();
    gate.acquire(caller, MAX_WAIT).await.map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_off_and_reads_weights() {
        let cfg: crate::config::InferenceConfig = serde_yaml::from_str("{}").unwrap();
        assert!(Gate::new(cfg.chat_slots, cfg.chat_weights).is_none());
        let cfg: crate::config::InferenceConfig =
            serde_yaml::from_str("chat_slots: 2\nchat_weights: {user/example: 3}").unwrap();
        let gate = Gate::new(cfg.chat_slots, cfg.chat_weights).unwrap();
        assert_eq!(gate.slots, 2);
        assert_eq!(gate.weights["user/example"], 3);
    }

    /// A share is one authenticated principal: requests under one principal
    /// queue in one flow and another principal has its own. The flow is
    /// chosen from the principal [`crate::request_trace::authenticated_actor`]
    /// stamps, and `acquire` reads nothing the request sends.
    #[test]
    fn a_share_is_one_authenticated_principal_and_no_request_field_selects_it() {
        let gate = Gate::new(1, HashMap::new()).unwrap();
        let _active = gate.enqueue(Some("user/owner-one".into())).unwrap();
        let _one = gate.enqueue(Some("user/owner-one".into())).unwrap();
        let _again = gate.enqueue(Some("user/owner-one".into())).unwrap();
        let _two = gate.enqueue(Some("user/owner-two".into())).unwrap();
        {
            let state = gate.state.lock().unwrap();
            let mut shares: Vec<(Option<String>, usize)> = state.waiting.iter().map(|f| (f.caller.clone(), f.queue.len())).collect();
            shares.sort();
            assert_eq!(shares, vec![(Some("user/owner-one".to_string()), 2), (Some("user/owner-two".to_string()), 1)]);
        }
        let code = crate::test_src::own_code(include_str!("chat_admission.rs"));
        let entry = crate::test_src::fn_body(&code, "pub(super) async fn acquire()");
        assert!(entry.contains("let caller = crate::request_trace::authenticated_actor();"), "{entry}");
        assert!(entry.contains("gate.acquire(caller, MAX_WAIT)"), "{entry}");
        for field in ["header", "body", "user", "hint", "model", "Json", "Extension"] {
            assert!(!entry.contains(field), "the entry reads `{field}`: {entry}");
        }
    }

    #[tokio::test]
    async fn borrows_spare_slots_and_keeps_streams_until_last_clone_drops() {
        let gate = Gate::new(2, HashMap::new()).unwrap();
        let a = gate.acquire(None, MAX_WAIT).await.unwrap();
        let b = gate.acquire(None, MAX_WAIT).await.unwrap();
        let stream = a.clone();
        drop(a);
        let (_permit, mut next) = gate.enqueue(Some("user/example".into())).unwrap();
        assert_eq!(next.try_recv(), Err(oneshot::error::TryRecvError::Empty));
        drop(stream);
        next.try_recv().unwrap();
        drop(b);
    }

    #[test]
    fn weighted_backlog_preserves_fifo_and_makes_progress_for_both() {
        let gate = Gate::new(1, HashMap::from([("user/fast".to_string(), 3)])).unwrap();
        let first = gate.enqueue(None).unwrap();
        let mut fast = VecDeque::new();
        let mut regular = VecDeque::new();
        for _ in 0..12 {
            fast.push_back(gate.enqueue(Some("user/fast".into())).unwrap());
            regular.push_back(gate.enqueue(None).unwrap());
        }
        drop(first);
        for _ in 0..3 {
            for priority in [true, false, true, true] {
                let queue = if priority { &mut fast } else { &mut regular };
                let (_permit, mut rx) = queue.pop_front().unwrap();
                rx.try_recv().unwrap();
            }
        }
    }

    #[tokio::test]
    async fn timeouts_and_abandoned_grants_release_capacity() {
        let gate = Gate::new(1, HashMap::new()).unwrap();
        let first = gate.acquire(None, MAX_WAIT).await.unwrap();
        assert!(gate.acquire(None, Duration::ZERO).await.is_err());
        assert!(gate.state.lock().unwrap().waiting.is_empty());
        let abandoned = gate.enqueue(None).unwrap();
        let (_permit, mut rx) = gate.enqueue(None).unwrap();
        drop(first);
        drop(abandoned);
        rx.try_recv().unwrap();
    }

    #[test]
    fn bounds_total_and_individual_queues_and_unlinks_cancelled_waiters() {
        let gate = Gate::new(1, HashMap::new()).unwrap();
        let _active = gate.enqueue(None).unwrap();
        let mut backlog: Vec<_> = (0..PER_CALLER)
            .map(|_| gate.enqueue(None).unwrap())
            .collect();
        assert!(gate.enqueue(None).is_err());
        for i in PER_CALLER..MAX_WAITING {
            backlog.push(gate.enqueue(Some(format!("user/{i}"))).unwrap());
        }
        assert!(gate.enqueue(Some("user/new".into())).is_err());
        backlog.pop();
        assert!(gate.enqueue(Some("user/new".into())).is_ok());
    }
}
