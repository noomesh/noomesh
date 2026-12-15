// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Caller affinity for chat routing: a caller's consecutive requests reach
//! the engine that already holds their prompt prefix in its cache.
//!
//! A multi-round tool loop re-sends the same long prompt plus a little each
//! round. A pool of engines serving one model picks by load, so round two
//! can land on another engine and miss the prefix cache. A caller that sends
//! the OpenAI `user` field (a stable id per end user or agent) is remembered
//! here: after a request is served, `key -> (engine url, backend key)`; the
//! next request with the same key is ranked as before and the remembered
//! engine is then moved to the front, within bounds (see
//! `raw_chat::prefer_affine`). This module is the memory and the key; the
//! bounded move is beside `prefer_lane` in `routes/raw_chat.rs`.
//!
//! What it keeps:
//! - The key is a 128-bit keyed hash (two independent SipHash keys drawn at
//!   process start) of the caller's identity as the gateway knows it (the
//!   account name and the service key's consumer name, never a secret), the
//!   `user` string, the resolved class and the requested model. The `user`
//!   value is not logged and not stored in clear.
//! - The map is bounded ([`MAX_ENTRIES`], the oldest entry goes first) and
//!   each entry expires `inference.affinity_ttl_secs` after it was served
//!   (default [`DEFAULT_TTL_SECS`]; `0` turns the feature off). Per gateway
//!   process: a restart, or another gateway, starts empty.
//! - One short lock, taken and released inside a call; nothing awaits while
//!   it is held. A request without a usable `user` takes none and allocates
//!   nothing here.

use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, HashMap};
use std::hash::{BuildHasher, Hash, Hasher};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::usage::UsageActor;

/// The counter: requests that carried a usable `user`, by what affinity did.
pub const METRIC: &str = "noo_chat_affinity_total";

/// `inference.affinity_ttl_secs` when the config does not say.
pub const DEFAULT_TTL_SECS: u64 = 600;
/// `inference.affinity_slack` when the config does not say.
pub const DEFAULT_SLACK: usize = 1;
/// The largest `inference.affinity_slack`.
pub const MAX_SLACK: usize = 8;
/// Entries kept at most; the oldest is evicted for a new key.
pub const MAX_ENTRIES: usize = 50_000;
/// The longest `user` (bytes, after trimming) that earns affinity.
pub const MAX_USER_BYTES: usize = 128;

/// A caller's key: two 64-bit keyed hashes.
pub type Key = (u64, u64);

/// What affinity did to one request's candidate order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// No `user`, the feature is off, or nothing is remembered for the key.
    None,
    /// The remembered engine was already first.
    Hit,
    /// The remembered engine was moved to the front.
    Moved,
    /// Left in place: the engine stands worse than the first candidate, is
    /// not of the class's own tier, or sits behind a declared order that
    /// affinity never overrides.
    SkippedStanding,
    /// Left in place: the engine has more requests in flight than the first
    /// candidate plus the slack.
    SkippedLoad,
}

impl Outcome {
    /// The value of the log field and of the metric's `result` label.
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::None => "none",
            Outcome::Hit => "hit",
            Outcome::Moved => "moved",
            Outcome::SkippedStanding => "skipped_standing",
            Outcome::SkippedLoad => "skipped_load",
        }
    }
}

/// The caller's `user` field, trimmed: a string of 1..=[`MAX_USER_BYTES`]
/// bytes. Anything else (absent, not a string, blank, longer) earns no
/// affinity and changes nothing else about the request.
pub fn user_of(body: &Value) -> Option<&str> {
    let u = body.get("user")?.as_str()?.trim();
    (!u.is_empty() && u.len() <= MAX_USER_BYTES).then_some(u)
}

/// What one request asks of the memory. Borrowed from the request; made only
/// when the feature is on and the request carries a usable `user`.
pub struct Input<'a> {
    pub actor: &'a UsageActor,
    pub user: &'a str,
    /// The model the caller named (the hint), or empty.
    pub model: &'a str,
    pub ttl: Duration,
    pub slack: usize,
}

impl<'a> Input<'a> {
    /// `None` when `ttl_secs` is 0 (the feature is off) or the body has no
    /// usable `user`.
    pub fn of(body: &'a Value, actor: &'a UsageActor, model: Option<&'a str>, ttl_secs: u64, slack: usize) -> Option<Input<'a>> {
        if ttl_secs == 0 {
            return None;
        }
        let user = user_of(body)?;
        Some(Input { actor, user, model: model.unwrap_or(""), ttl: Duration::from_secs(ttl_secs), slack: slack.min(MAX_SLACK) })
    }

    /// The key for the class the request resolved to.
    pub fn key(&self, class: &str) -> Key {
        key_with(hashers(), self.actor, self.user, class, self.model)
    }
}

type Hashers = (RandomState, RandomState);

/// Two independent random SipHash keys, drawn once per process.
fn hashers() -> &'static Hashers {
    static H: OnceLock<Hashers> = OnceLock::new();
    H.get_or_init(|| (RandomState::new(), RandomState::new()))
}

/// The key under the given hashers. Every field is hashed with its own
/// terminator, so no two field splits hash alike.
pub fn key_with(h: &Hashers, actor: &UsageActor, user: &str, class: &str, model: &str) -> Key {
    let one = |s: &RandomState| {
        let mut x = s.build_hasher();
        actor.username.as_deref().hash(&mut x);
        actor.consumer.as_deref().hash(&mut x);
        actor.keyed.hash(&mut x);
        user.hash(&mut x);
        class.hash(&mut x);
        model.hash(&mut x);
        x.finish()
    };
    (one(&h.0), one(&h.1))
}

struct Slot {
    url: String,
    backend: String,
    at: Instant,
    seq: u64,
}

/// The remembered engines, bounded, oldest out first.
pub struct Store {
    map: HashMap<Key, Slot>,
    /// `seq -> key`, oldest first: the eviction order.
    order: BTreeMap<u64, Key>,
    next: u64,
    cap: usize,
}

impl Store {
    pub fn new(cap: usize) -> Store {
        Store { map: HashMap::new(), order: BTreeMap::new(), next: 0, cap: cap.max(1) }
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Remember that `key` was served by `(url, backend)` at `now`,
    /// replacing what it held; a new key at the bound evicts the oldest.
    pub fn remember(&mut self, key: Key, url: &str, backend: &str, now: Instant) {
        if let Some(old) = self.map.remove(&key) {
            self.order.remove(&old.seq);
        }
        while self.map.len() >= self.cap {
            let Some((_, oldest)) = self.order.pop_first() else { break };
            self.map.remove(&oldest);
        }
        let seq = self.next;
        self.next += 1;
        self.order.insert(seq, key);
        self.map.insert(key, Slot { url: url.to_string(), backend: backend.to_string(), at: now, seq });
    }

    /// The engine remembered for `key`, unless it was served more than `ttl`
    /// before `now` (an expired entry is dropped).
    pub fn recall(&mut self, key: &Key, ttl: Duration, now: Instant) -> Option<(String, String)> {
        let slot = self.map.get(key)?;
        if now.saturating_duration_since(slot.at) > ttl {
            if let Some(old) = self.map.remove(key) {
                self.order.remove(&old.seq);
            }
            return None;
        }
        Some((slot.url.clone(), slot.backend.clone()))
    }
}

fn global() -> &'static Mutex<Store> {
    static S: OnceLock<Mutex<Store>> = OnceLock::new();
    S.get_or_init(|| Mutex::new(Store::new(MAX_ENTRIES)))
}

/// [`Store::recall`] on the process-wide memory.
pub fn recall(key: &Key, ttl: Duration) -> Option<(String, String)> {
    global().lock().unwrap_or_else(|e| e.into_inner()).recall(key, ttl, Instant::now())
}

/// [`Store::remember`] on the process-wide memory.
pub fn remember(key: Key, url: &str, backend: &str) {
    global().lock().unwrap_or_else(|e| e.into_inner()).remember(key, url, backend, Instant::now());
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn actor(consumer: &str) -> UsageActor {
        UsageActor::consumer(consumer)
    }

    fn key(a: &UsageActor, user: &str, class: &str, model: &str) -> Key {
        key_with(hashers(), a, user, class, model)
    }

    #[test]
    fn only_a_trimmed_string_of_one_to_128_bytes_is_a_user() {
        assert_eq!(user_of(&json!({"user": "  agent-7 "})), Some("agent-7"));
        assert_eq!(user_of(&json!({"user": "a".repeat(128)})).map(str::len), Some(128));
        assert_eq!(user_of(&json!({"user": "a".repeat(129)})), None);
        assert_eq!(user_of(&json!({"user": format!("  {}  ", "a".repeat(128))})).map(str::len), Some(128), "the bound is after trimming");
        for bad in [json!({}), json!({"user": null}), json!({"user": ""}), json!({"user": "   "}), json!({"user": 7}), json!({"user": ["a"]}), json!({"user": {"id": "a"}})] {
            assert_eq!(user_of(&bad), None, "{bad}");
        }
    }

    #[test]
    fn a_ttl_of_zero_turns_the_feature_off_and_a_missing_user_asks_for_nothing() {
        let a = actor("svc");
        let body = json!({"user": "u"});
        assert!(Input::of(&body, &a, None, 0, 1).is_none());
        assert!(Input::of(&body, &a, None, 600, 1).is_some());
        assert!(Input::of(&json!({"messages": []}), &a, None, 600, 1).is_none());
        assert_eq!(Input::of(&body, &a, None, 600, 99).unwrap().slack, MAX_SLACK, "the slack is clamped");
    }

    #[test]
    fn the_config_keys_default_to_600_seconds_and_a_slack_of_one() {
        let mut c = crate::config::InferenceConfig::default();
        assert_eq!((c.affinity_ttl_secs(), c.affinity_slack()), (600, 1));
        c.affinity_ttl_secs = Some(0);
        c.affinity_slack = Some(0);
        assert_eq!((c.affinity_ttl_secs(), c.affinity_slack()), (0, 0));
        c.affinity_slack = Some(200);
        assert_eq!(c.affinity_slack(), 8, "clamped to 8");
        let y: crate::config::InferenceConfig = serde_yaml::from_str("affinity_ttl_secs: 30\naffinity_slack: 3").unwrap();
        assert_eq!((y.affinity_ttl_secs(), y.affinity_slack()), (30, 3));
    }

    #[test]
    fn the_key_separates_callers_users_classes_and_models() {
        let (a, b) = (actor("svc-a"), actor("svc-b"));
        let base = key(&a, "u", "pool", "m");
        assert_eq!(base, key(&a, "u", "pool", "m"));
        assert_ne!(base, key(&b, "u", "pool", "m"), "another caller's same user does not share");
        assert_ne!(base, key(&a, "v", "pool", "m"));
        assert_ne!(base, key(&a, "u", "other", "m"));
        assert_ne!(base, key(&a, "u", "pool", "n"));
        assert_ne!(key(&a, "ab", "c", "m"), key(&a, "a", "bc", "m"), "no two field splits hash alike");
        let person = UsageActor::user("someone", "api");
        assert_ne!(base, key(&person, "u", "pool", "m"));
        assert_ne!(base.0, base.1, "two independent keys");
    }

    #[test]
    fn an_entry_is_recalled_until_its_ttl_and_a_later_serve_replaces_it() {
        let mut s = Store::new(10);
        let t0 = Instant::now();
        let k = (1, 2);
        assert_eq!(s.recall(&k, Duration::from_secs(600), t0), None);
        s.remember(k, "http://a", "vllm", t0);
        assert_eq!(s.recall(&k, Duration::from_secs(600), t0 + Duration::from_secs(599)), Some(("http://a".into(), "vllm".into())));
        // Served elsewhere (a failover): the entry follows where it was served.
        s.remember(k, "http://b", "vllm:b", t0 + Duration::from_secs(10));
        assert_eq!(s.len(), 1);
        assert_eq!(s.recall(&k, Duration::from_secs(600), t0 + Duration::from_secs(20)), Some(("http://b".into(), "vllm:b".into())));
        assert_eq!(s.recall(&k, Duration::from_secs(600), t0 + Duration::from_secs(611)), None, "expired");
        assert_eq!(s.len(), 0, "an expired entry is dropped");
    }

    #[test]
    fn the_memory_is_bounded_and_the_oldest_entry_goes_first() {
        let mut s = Store::new(3);
        let t0 = Instant::now();
        for i in 0..3u64 {
            s.remember((i, 0), "u", "b", t0 + Duration::from_secs(i));
        }
        // Touching the oldest by serving it again makes it the newest.
        s.remember((0, 0), "u2", "b", t0 + Duration::from_secs(5));
        s.remember((9, 0), "u", "b", t0 + Duration::from_secs(6));
        assert_eq!(s.len(), 3);
        let ttl = Duration::from_secs(600);
        let now = t0 + Duration::from_secs(7);
        assert!(s.recall(&(1, 0), ttl, now).is_none(), "the oldest was evicted");
        assert!(s.recall(&(0, 0), ttl, now).is_some());
        assert!(s.recall(&(2, 0), ttl, now).is_some());
        assert!(s.recall(&(9, 0), ttl, now).is_some());
        assert_eq!(MAX_ENTRIES, 50_000);
    }

    /// The `user` string is never written to a log, and the module's one
    /// store holds a hash, not the string.
    #[test]
    fn the_user_string_is_never_logged_or_stored_in_clear() {
        let own = crate::test_src::own_code(include_str!("chat_affinity.rs"));
        assert!(!own.contains("tracing::"), "this module logs nothing");
        let slot = own.find("struct Slot {").expect("the slot");
        let slot_end = own[slot..].find('}').unwrap() + slot;
        assert!(!own[slot..slot_end].contains("user"), "{}", &own[slot..slot_end]);
        let routes = crate::test_src::own_code(include_str!("routes/raw_chat.rs"));
        for f in ["fn log_selection(", "pub async fn send_with_failover_pinned<F>("] {
            let body = crate::test_src::fn_body(&routes, f);
            for (at, _) in body.match_indices("tracing::") {
                let call = &body[at..];
                let end = call.find(");").unwrap_or(call.len());
                assert!(!call[..end].contains("user"), "a log call names the user: {}", &call[..end]);
            }
        }
        let with = crate::test_src::fn_body(&routes, "pub async fn chat_completions_with(");
        assert!(!with.contains("tracing::"), "{with}");
    }
}
