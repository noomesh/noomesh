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
//! A second key needs no `user`: the leading messages of the prompt. A
//! chain of keyed hashes is taken over the request as the engine will see it
//! (caller identity, class, model, the leading system messages, `tools` and
//! the reasoning settings, then each further message in turn); after a serve
//! the last two message boundaries are remembered against the engine, and a
//! later request whose chain reaches one of them (a tool loop's next round
//! contains the previous round's whole request) follows it. The system and
//! tools alone never match: a boundary after at least one more message is
//! required. At most [`MAX_MESSAGES`] messages and [`MAX_HASHED_BYTES`] bytes
//! are hashed, nothing of the prompt is stored, and the hashes are not logged.
//!
//! What it keeps:
//! - The `user` key is a 128-bit keyed hash (two independent SipHash keys
//!   drawn at process start) of the caller's identity as the gateway knows
//!   it (the account name and the service key's consumer name, never a
//!   secret), the `user` string, the resolved class and the requested model.
//!   The `user` value is not logged and not stored in clear.
//! - The map is bounded ([`MAX_ENTRIES`] entries, up to three per served
//!   request: its `user` key and two prompt boundaries; the oldest entry goes
//!   first, across all callers) and
//!   each entry expires `inference.affinity_ttl_secs` after it was served
//!   (default [`DEFAULT_TTL_SECS`]; `0` turns the feature off). Per gateway
//!   process: a restart, or another gateway, starts empty.
//! - One short lock, taken and released inside a call; nothing awaits while
//!   it is held. A request is hashed (a bounded chain, no copy of the prompt)
//!   and remembered when the feature is on and its class has two or more
//!   candidates of its own tier; a `user` adds its own key.

use std::collections::hash_map::{DefaultHasher, RandomState};
use std::collections::{BTreeMap, HashMap};
use std::hash::{BuildHasher, Hash, Hasher};
use std::io::Write;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::usage::UsageActor;

/// The counter: served requests that carried a `user` or whose prompt was
/// hashed, by what affinity did and which key found the engine.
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

/// The most messages hashed per request.
pub const MAX_MESSAGES: usize = 64;
/// The most bytes of prompt content hashed per request.
pub const MAX_HASHED_BYTES: usize = 256 * 1024;
/// `inference.affinity_min_prefix_bytes` when the config does not say.
pub const DEFAULT_MIN_PREFIX_BYTES: usize = 2048;

/// A caller's key: two 64-bit keyed hashes.
pub type Key = (u64, u64);

/// Which key an affinity engine was found by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    None,
    User,
    Prefix,
}

impl Via {
    /// The value of the log field `affinity_key` and the metric's `key` label.
    pub fn as_str(self) -> &'static str {
        match self {
            Via::None => "none",
            Via::User => "user",
            Via::Prefix => "prefix",
        }
    }
}

/// What affinity did to one request, for the logs and the metric.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Note {
    pub outcome: Outcome,
    pub via: Via,
    /// A key was taken for the request (a `user`, or a prompt chain): it is
    /// counted in the metric once served.
    pub active: bool,
}

impl Note {
    pub const NONE: Note = Note { outcome: Outcome::None, via: Via::None, active: false };

    /// The note as the served line may say it: a move (or a hit) that did
    /// not decide the engine that answered is `overridden`.
    pub fn judged(self, engine_decided: bool) -> Note {
        if !engine_decided && matches!(self.outcome, Outcome::Hit | Outcome::Moved) {
            Note { outcome: Outcome::Overridden, ..self }
        } else {
            self
        }
    }
}

/// What a request asked of the memory and what to remember once it is served.
#[derive(Clone, Debug)]
pub struct Applied {
    pub user: Option<Key>,
    /// `(key, content bytes hashed so far)` at each message boundary.
    pub chain: Vec<(Key, usize)>,
    pub note: Note,
}

impl Applied {
    /// A key was taken for this request (a `user`, or a prompt chain).
    pub fn active(&self) -> bool {
        self.user.is_some() || !self.chain.is_empty()
    }
}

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
    /// The order was moved (or already led) toward the remembered engine, but
    /// another engine answered: a failover, the expected-wait plan or the
    /// overflow filter decided. Only ever said on the served line and in the
    /// metric, never at selection.
    Overridden,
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
            Outcome::Overridden => "overridden",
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
/// when the feature is on (`inference.affinity_ttl_secs` is not 0).
pub struct Input<'a> {
    pub actor: &'a UsageActor,
    pub body: &'a Value,
    /// The caller's usable `user`, when it sent one.
    pub user: Option<&'a str>,
    /// The model the caller named (the hint), or empty.
    pub model: &'a str,
    pub ttl: Duration,
    pub slack: usize,
    /// The least hashed content a prompt-prefix match must cover.
    pub min_prefix: usize,
}

impl<'a> Input<'a> {
    /// `None` when `ttl_secs` is 0: the feature is off.
    pub fn of(body: &'a Value, actor: &'a UsageActor, model: Option<&'a str>, ttl_secs: u64, slack: usize, min_prefix: usize) -> Option<Input<'a>> {
        if ttl_secs == 0 {
            return None;
        }
        Some(Input { actor, body, user: user_of(body), model: model.unwrap_or(""), ttl: Duration::from_secs(ttl_secs), slack: slack.min(MAX_SLACK), min_prefix })
    }

    /// The `user` key for the class the request resolved to.
    pub fn user_key(&self, class: &str) -> Option<Key> {
        self.user.map(|u| key_with(hashers(), self.actor, u, class, self.model))
    }

    /// The prompt chain for the class the request resolved to.
    pub fn chain(&self, class: &str) -> Vec<(Key, usize)> {
        chain_with(hashers(), self.actor, class, self.model, self.body)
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

/// Two keyed hashers fed alike, counting what they were fed against a cap.
struct Pair {
    a: DefaultHasher,
    b: DefaultHasher,
    fed: usize,
    limit: usize,
    over: bool,
}

impl Pair {
    fn new(h: &Hashers) -> Pair {
        Pair { a: h.0.build_hasher(), b: h.1.build_hasher(), fed: 0, limit: usize::MAX, over: false }
    }
    fn key(&self) -> Key {
        (self.a.finish(), self.b.finish())
    }
    /// A field separator, so no two splits of the same bytes hash alike.
    fn sep(&mut self, tag: u8) {
        self.a.write_u8(tag);
        self.b.write_u8(tag);
    }
}

impl Write for Pair {
    /// Takes up to the cap and ignores the rest, saying so in `over`.
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let room = self.limit.saturating_sub(self.fed);
        let take = buf.len().min(room);
        self.a.write(&buf[..take]);
        self.b.write(&buf[..take]);
        self.fed += take;
        if take < buf.len() {
            // Past the cap: an error stops a serialiser walking the rest.
            self.over = true;
            return Err(std::io::Error::other("hash budget spent"));
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A non-text content part's size without serialising it: the byte length of
/// the strings it holds, in the part and one object level down (an image's
/// URL or data, an audio clip's data).
fn part_len(part: &Value) -> usize {
    fn strings(v: &Value) -> usize {
        match v {
            Value::String(s) => s.len(),
            _ => 0,
        }
    }
    match part {
        Value::Object(o) => o
            .values()
            .map(|v| match v {
                Value::Object(inner) => inner.values().map(strings).sum(),
                other => strings(other),
            })
            .sum(),
        other => strings(other),
    }
}

fn is_system(m: &Value) -> bool {
    matches!(m.get("role").and_then(Value::as_str), Some("system" | "developer"))
}

/// One message into the chain: its role, its content (text as text, any
/// other part as a fixed marker and its byte length) and its tool-call
/// fields.
fn feed_message(p: &mut Pair, m: &Value) {
    p.sep(1);
    let _ = p.write_all(m.get("role").and_then(Value::as_str).unwrap_or("").as_bytes());
    p.sep(2);
    match m.get("content") {
        Some(Value::String(t)) => {
            let _ = p.write_all(t.as_bytes());
        }
        Some(Value::Array(parts)) => {
            for part in parts {
                if p.over {
                    break;
                }
                match (part.get("type").and_then(Value::as_str), part.get("text").and_then(Value::as_str)) {
                    (Some("text"), Some(t)) => {
                        p.sep(3);
                        let _ = p.write_all(t.as_bytes());
                    }
                    _ => {
                        p.sep(4);
                        let _ = p.write_all(&part_len(part).to_le_bytes());
                    }
                }
            }
        }
        _ => {}
    }
    for field in ["tool_calls", "tool_call_id", "name"] {
        if let Some(v) = m.get(field) {
            p.sep(5);
            let _ = p.write_all(field.as_bytes());
            let _ = serde_json::to_writer(&mut *p, v);
        }
    }
}

/// The prompt chain under the given hashers: one `(key, content bytes)` per
/// message boundary after the leading system messages. The seed holds the
/// caller's identity, class, model, those system messages, the `tools` in
/// the order sent and the reasoning settings, and is never a boundary by
/// itself. At most [`MAX_MESSAGES`] messages and [`MAX_HASHED_BYTES`] bytes
/// of content are hashed; past either the chain stops extending, keeping
/// what it has (a seed over the byte cap leaves no boundary at all).
pub fn chain_with(h: &Hashers, actor: &UsageActor, class: &str, model: &str, body: &Value) -> Vec<(Key, usize)> {
    let Some(msgs) = body.get("messages").and_then(Value::as_array) else { return Vec::new() };
    let mut p = Pair::new(h);
    p.sep(b'p');
    actor.username.as_deref().hash(&mut p.a);
    actor.username.as_deref().hash(&mut p.b);
    actor.consumer.as_deref().hash(&mut p.a);
    actor.consumer.as_deref().hash(&mut p.b);
    actor.keyed.hash(&mut p.a);
    actor.keyed.hash(&mut p.b);
    for text in [class, model] {
        p.sep(6);
        let _ = p.write_all(text.as_bytes());
    }
    // From here on what is fed counts against the cap.
    p.limit = p.fed.saturating_add(MAX_HASHED_BYTES);
    let base = p.fed;
    let mut next = 0;
    for m in msgs.iter().take(MAX_MESSAGES) {
        if !is_system(m) {
            break;
        }
        feed_message(&mut p, m);
        next += 1;
    }
    if let Some(tools) = body.get("tools").and_then(Value::as_array) {
        for t in tools {
            if p.over {
                break;
            }
            p.sep(7);
            let _ = serde_json::to_writer(&mut p, t);
        }
    }
    for field in ["reasoning", "reasoning_effort", "think"] {
        p.sep(8);
        let _ = p.write_all(field.as_bytes());
        if let Some(v) = body.get(field) {
            let _ = serde_json::to_writer(&mut p, v);
        }
    }
    let mut out = Vec::new();
    if p.over {
        return out;
    }
    for m in msgs.iter().take(MAX_MESSAGES).skip(next) {
        feed_message(&mut p, m);
        if p.over {
            break;
        }
        out.push((p.key(), p.fed - base));
    }
    out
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

    /// [`recall_prefix`] on this store.
    pub fn recall_prefix(&mut self, chain: &[(Key, usize)], ttl: Duration, min_bytes: usize, now: Instant) -> Option<(String, String)> {
        for (key, bytes) in chain.iter().rev() {
            if *bytes < min_bytes {
                break;
            }
            if let Some(at) = self.recall(key, ttl, now) {
                return Some(at);
            }
        }
        None
    }

    /// [`remember_served`] on this store.
    pub fn remember_applied(&mut self, applied: &Applied, url: &str, backend: &str, now: Instant) {
        if let Some(k) = applied.user {
            self.remember(k, url, backend, now);
        }
        for (k, _) in applied.chain.iter().rev().take(2) {
            self.remember(*k, url, backend, now);
        }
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
#[cfg(test)]
pub fn remember(key: Key, url: &str, backend: &str) {
    global().lock().unwrap_or_else(|e| e.into_inner()).remember(key, url, backend, Instant::now());
}

/// The engine remembered for the longest boundary of `chain` that covers at
/// least `min_bytes` of hashed content, under one short lock.
pub fn recall_prefix(chain: &[(Key, usize)], ttl: Duration, min_bytes: usize) -> Option<(String, String)> {
    if chain.is_empty() {
        return None;
    }
    global().lock().unwrap_or_else(|e| e.into_inner()).recall_prefix(chain, ttl, min_bytes, Instant::now())
}

/// Remember a served request: its `user` key, and its chain's last two
/// message boundaries (the whole request and the one before it).
pub fn remember_served(applied: &Applied, url: &str, backend: &str) {
    global().lock().unwrap_or_else(|e| e.into_inner()).remember_applied(applied, url, backend, Instant::now());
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
        assert!(Input::of(&body, &a, None, 0, 1, 2048).is_none());
        assert!(Input::of(&json!({"messages": []}), &a, None, 0, 1, 2048).is_none(), "off for the prompt chain too");
        assert_eq!(Input::of(&body, &a, None, 600, 1, 2048).unwrap().user, Some("u"));
        assert_eq!(Input::of(&json!({"messages": []}), &a, None, 600, 1, 2048).unwrap().user, None, "no user: the prompt chain alone");
        assert_eq!(Input::of(&body, &a, None, 600, 99, 2048).unwrap().slack, MAX_SLACK, "the slack is clamped");
    }

    #[test]
    fn the_config_keys_default_to_600_seconds_and_a_slack_of_one() {
        let mut c = crate::config::InferenceConfig::default();
        assert_eq!((c.affinity_ttl_secs(), c.affinity_slack(), c.affinity_min_prefix_bytes()), (600, 1, 2048));
        c.affinity_ttl_secs = Some(0);
        c.affinity_slack = Some(0);
        assert_eq!((c.affinity_ttl_secs(), c.affinity_slack()), (0, 0));
        c.affinity_slack = Some(200);
        assert_eq!(c.affinity_slack(), 8, "clamped to 8");
        let y: crate::config::InferenceConfig = serde_yaml::from_str("affinity_ttl_secs: 30\naffinity_slack: 3").unwrap();
        assert_eq!((y.affinity_ttl_secs(), y.affinity_slack()), (30, 3));
    }

    fn chain(a: &UsageActor, class: &str, body: &Value) -> Vec<(Key, usize)> {
        chain_with(hashers(), a, class, "m", body)
    }

    fn big(n: usize) -> String {
        "x".repeat(n)
    }

    fn round(extra: &[Value]) -> Value {
        let mut messages = vec![json!({"role": "system", "content": big(3000)}), json!({"role": "user", "content": "do the thing"})];
        messages.extend(extra.iter().cloned());
        json!({"messages": messages, "tools": [{"type": "function", "function": {"name": "t"}}]})
    }

    fn served(store: &mut Store, chain: Vec<(Key, usize)>, url: &str, now: Instant) {
        let applied = Applied { user: None, chain, note: Note::NONE };
        store.remember_applied(&applied, url, "vllm", now);
    }

    #[test]
    fn round_two_of_a_tool_loop_follows_round_one_without_a_user() {
        let a = actor("svc");
        let (mut s, now, ttl) = (Store::new(100), Instant::now(), Duration::from_secs(600));
        served(&mut s, chain(&a, "pool", &round(&[])), "http://one", now);
        let two = round(&[json!({"role": "assistant", "content": null, "tool_calls": [{"id": "c1"}]}), json!({"role": "tool", "tool_call_id": "c1", "content": "ok"})]);
        let c2 = chain(&a, "pool", &two);
        assert_eq!(c2.len(), 3);
        assert_eq!(s.recall_prefix(&c2, ttl, 2048, now), Some(("http://one".into(), "vllm".into())));
        served(&mut s, c2.clone(), "http://two", now);
        // Round three follows round two (the last two boundaries are kept).
        let mut more = vec![json!({"role": "assistant", "content": null, "tool_calls": [{"id": "c1"}]}), json!({"role": "tool", "tool_call_id": "c1", "content": "ok"})];
        more.extend([json!({"role": "assistant", "content": "next"}), json!({"role": "tool", "content": "r2"})]);
        assert_eq!(s.recall_prefix(&chain(&a, "pool", &round(&more)), ttl, 2048, now).map(|x| x.0), Some("http://two".into()));
    }

    #[test]
    fn two_callers_with_identical_prompts_do_not_share_and_neither_do_other_classes() {
        let (a, b) = (actor("svc-a"), actor("svc-b"));
        let (mut s, now, ttl) = (Store::new(100), Instant::now(), Duration::from_secs(600));
        served(&mut s, chain(&a, "pool", &round(&[])), "http://a", now);
        assert_eq!(s.recall_prefix(&chain(&b, "pool", &round(&[])), ttl, 0, now), None);
        assert_eq!(s.recall_prefix(&chain(&a, "other", &round(&[])), ttl, 0, now), None);
        assert!(s.recall_prefix(&chain(&a, "pool", &round(&[])), ttl, 0, now).is_some());
    }

    #[test]
    fn two_accounts_with_identical_prompts_do_not_share_a_chain() {
        let (a, b) = (UsageActor::user("account-one", "api"), UsageActor::user("account-two", "api"));
        let (mut s, now, ttl) = (Store::new(100), Instant::now(), Duration::from_secs(600));
        let (ca, cb) = (chain(&a, "pool", &round(&[])), chain(&b, "pool", &round(&[])));
        assert!(!ca.is_empty() && ca != cb, "the account is part of the chain");
        served(&mut s, ca.clone(), "http://a", now);
        assert_eq!(s.recall_prefix(&cb, ttl, 0, now), None, "another account's identical prompt does not follow it");
        assert_eq!(s.recall_prefix(&ca, ttl, 0, now).map(|x| x.0), Some("http://a".into()), "the same account does");
    }

    #[test]
    fn a_request_sharing_only_system_and_tools_is_not_matched() {
        let a = actor("svc");
        let (mut s, now, ttl) = (Store::new(100), Instant::now(), Duration::from_secs(600));
        served(&mut s, chain(&a, "pool", &round(&[])), "http://a", now);
        let mut other = round(&[]);
        other["messages"][1]["content"] = json!("a different task");
        assert_eq!(s.recall_prefix(&chain(&a, "pool", &other), ttl, 0, now), None);
        // Nor does a request with no message after the system text have a boundary.
        let only = json!({"messages": [{"role": "system", "content": big(5000)}]});
        assert!(chain(&a, "pool", &only).is_empty());
    }

    #[test]
    fn a_short_prefix_below_the_minimum_does_not_steer() {
        let a = actor("svc");
        let (mut s, now, ttl) = (Store::new(100), Instant::now(), Duration::from_secs(600));
        let small = json!({"messages": [{"role": "user", "content": "hi"}]});
        served(&mut s, chain(&a, "pool", &small), "http://a", now);
        let c = chain(&a, "pool", &small);
        assert!(s.recall_prefix(&c, ttl, 0, now).is_some());
        assert_eq!(s.recall_prefix(&c, ttl, 2048, now), None);
    }

    #[test]
    fn the_message_and_byte_caps_stop_the_chain_without_error() {
        let a = actor("svc");
        let many: Vec<Value> = (0..100).map(|i| json!({"role": "user", "content": format!("m{i}")})).collect();
        let c = chain(&a, "pool", &json!({"messages": many}));
        assert_eq!(c.len(), MAX_MESSAGES, "the 65th message is not hashed");
        let few: Vec<Value> = (0..MAX_MESSAGES).map(|i| json!({"role": "user", "content": format!("m{i}")})).collect();
        assert_eq!(chain(&a, "pool", &json!({"messages": few})), c, "the same first 64 give the same chain");
        // Content past 256 KiB: the chain keeps the boundaries before the cap.
        let msgs = vec![
            json!({"role": "user", "content": big(100_000)}),
            json!({"role": "user", "content": big(100_000)}),
            json!({"role": "user", "content": big(100_000)}),
            json!({"role": "user", "content": "tail"}),
        ];
        let c = chain(&a, "pool", &json!({"messages": msgs}));
        assert_eq!(c.len(), 2);
        assert!(c.iter().all(|(_, b)| *b <= MAX_HASHED_BYTES));
        // A seed over the cap (huge tools) leaves nothing to match.
        let tools = json!([{"type": "function", "function": {"name": "t", "description": big(300_000)}}]);
        assert!(chain(&a, "pool", &json!({"messages": [{"role": "user", "content": "x"}], "tools": tools})).is_empty());
    }

    #[test]
    fn non_text_parts_hash_as_a_marker_and_their_length_and_tools_in_order_sent_matter() {
        let a = actor("svc");
        let msg = |url: &str| json!({"messages": [{"role": "user", "content": [{"type": "text", "text": "look"}, {"type": "image_url", "image_url": {"url": url}}]}]});
        assert_eq!(chain(&a, "p", &msg("aaaa")), chain(&a, "p", &msg("bbbb")), "same length, same marker");
        assert_ne!(chain(&a, "p", &msg("aaaa")), chain(&a, "p", &msg("aaaaa")));
        let t = |order: [&str; 2]| json!({"messages": [{"role": "user", "content": "q"}], "tools": [{"n": order[0]}, {"n": order[1]}]});
        assert_ne!(chain(&a, "p", &t(["a", "b"])), chain(&a, "p", &t(["b", "a"])));
    }

    #[test]
    fn a_non_text_part_is_sized_without_being_serialised() {
        let img = |u: &str| json!({"type": "image_url", "image_url": {"url": u}});
        assert_eq!(part_len(&img("abcd")) + 1, part_len(&img("abcde")));
        assert_eq!(part_len(&json!({"type": "input_audio", "input_audio": {"data": "x".repeat(1000), "format": "wav"}})), 11 + 1000 + 3);
        // Tools past the cap stop the walk: the chain is empty and returns.
        let tools: Vec<Value> = (0..2000).map(|i| json!({"type": "function", "function": {"name": format!("t{i}"), "description": "d".repeat(1000)}})).collect();
        assert!(chain(&actor("svc"), "p", &json!({"messages": [{"role": "user", "content": "x"}], "tools": tools})).is_empty());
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
    fn two_accounts_sending_the_same_user_string_get_different_keys() {
        let (a, b) = (UsageActor::user("account-one", "api"), UsageActor::user("account-two", "api"));
        assert_eq!(key(&a, "u", "pool", "m"), key(&a, "u", "pool", "m"));
        assert_ne!(key(&a, "u", "pool", "m"), key(&b, "u", "pool", "m"), "the account is part of the key");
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

    /// Every function in the crate that receives the clear `user` string
    /// (the request's `Input`, `user_of`, `user_key`, `affinity_ask`) is found
    /// by reading the source tree, and none of them writes the string to a
    /// log or a stream: a new holder is scanned without being listed.
    #[test]
    fn no_function_holding_the_user_string_writes_it_to_a_log() {
        fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for e in std::fs::read_dir(dir).expect("read src tree") {
                let p = e.expect("dir entry").path();
                if p.is_dir() {
                    walk(&p, out)
                } else if p.extension().is_some_and(|x| x == "rs") {
                    out.push(p)
                }
            }
        }
        let mut files = Vec::new();
        walk(std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/src")), &mut files);
        assert!(files.len() > 50, "walked {} files: the tree is not where this test thinks", files.len());
        let holds = ["chat_affinity::Input", "Input<'", "Input::of(", "user_of(", "user_key(", "affinity_ask("];
        let sinks = ["tracing::", "println!", "eprintln!", "dbg!"];
        let mut holders: Vec<String> = Vec::new();
        for f in files {
            let src = std::fs::read_to_string(&f).expect("read");
            if !["chat_affinity::Input", "user_of(", "user_key(", "affinity_ask("].iter().any(|h| src.contains(h)) {
                continue;
            }
            let name = f.file_name().and_then(|n| n.to_str()).unwrap_or("").to_string();
            let code = crate::test_src::own_code(&src);
            let mut at = 0;
            while let Some(rel) = code[at..].find("fn ") {
                let start = at + rel;
                at = start + 3;
                if code[..start].chars().next_back().is_some_and(|c| c.is_alphanumeric() || c == '_') {
                    continue;
                }
                let len = code[at..].find(|c: char| !(c.is_alphanumeric() || c == '_')).unwrap_or(0);
                if len == 0 || !matches!(code[at + len..].chars().next(), Some('(' | '<')) {
                    continue;
                }
                let marker = &code[start..at + len + 1];
                let body = crate::test_src::fn_body(&code[start..], marker);
                if !holds.iter().any(|h| body.contains(h)) {
                    continue;
                }
                holders.push(format!("{name}:{marker}"));
                for sink in sinks {
                    for (hit, _) in body.match_indices(sink) {
                        let call = &body[hit..];
                        let end = call.find(");").unwrap_or(call.len());
                        assert!(!call[..end].contains("user"), "{name}:{marker} writes the user string: {}", &call[..end]);
                    }
                }
            }
        }
        // The holders this was written for are found (a renamed one fails here, not silently).
        for expected in ["raw_chat.rs:fn finish_selection(", "raw_chat.rs:fn affinity_ask<", "chat_affinity.rs:fn of(", "chat_affinity.rs:fn user_key(", "chat_affinity.rs:fn user_of("] {
            assert!(holders.iter().any(|h| h == expected), "{expected} not found among {holders:?}");
        }
    }
}
