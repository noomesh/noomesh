// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Which stored conversation a turn runs in.
//!
//! A conversation is loaded only for its owner. A client names a conversation
//! with an id it chose or was given; every route that runs a turn for a caller
//! passes that id through [`turn_conversation`] before anything is loaded, and
//! the turn uses the stored id it returns:
//!
//! - an id whose conversation is the caller's own: that conversation;
//! - a UUID nobody has stored yet: a new conversation, claimed for the caller;
//! - any other id: a conversation of the caller's own, whose stored id is
//!   derived from the caller and the presented id, so the next turn that
//!   presents the same id continues it.
//!
//! The caller sees the id it presented in every case, so the answer is the one
//! an id that does not exist gets. There is no role exception: Operator and
//! above READ any conversation (`GET /api/conversations/{id}`), and a turn is
//! still the caller's own. Turns the gateway starts itself (channels,
//! heartbeat, workflows, tasks) name their conversation server-side and do not
//! come through here (`tests::EXEMPT` names each).
//!
//! While the turn runs ([`TurnConversation::scope`]) its log lines and frames
//! name the shown id ([`shown`]), and its writes require that the stored
//! conversation is still the account's ([`turn_account`]). One log line,
//! `turn_conversation`, records the shown and the stored id together.
//!
//! A derived id is keyed with the gateway's JWT secret, so only the gateway
//! can compute it. When that secret is replaced, an id that is not the
//! caller's own stored one derives to a new conversation; the earlier one stays
//! in the caller's list and continues under the id the list shows.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, OnceLock};

use hmac::{Hmac, KeyInit, Mac};
use serde_json::Value;
use sha2::Sha256;
use sqlx::PgPool;
use uuid::Uuid;

use crate::auth::{account_of, AuthActor, ClusterKind, ClusterNode};
use crate::repo::conversations;
use crate::service_keys::Consumer;
use crate::session::stored_conversation_id;
use crate::state::AppState;

/// Who a turn's conversation belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TurnCaller {
    /// An account: a login, a door token, a key bound to a user.
    Account(String),
    /// A credential with no account (an unbound service key, a node). Its
    /// conversations carry no user, and are its own by their derived id.
    Machine(String),
    /// One of the controller's own services, which resolves the conversation
    /// itself before it calls.
    Internal,
}

impl TurnCaller {
    /// From what the auth layer put on the request, in the order
    /// `routes::inference::bind_identity` reads it.
    pub(crate) fn of(actor: Option<&AuthActor>, cluster: Option<&ClusterNode>, consumer: Option<&Consumer>) -> Self {
        if let Some(sub) = actor.map(|a| a.0.trim()).filter(|s| !s.is_empty()) {
            return Self::account(sub);
        }
        match (cluster, consumer) {
            (Some(ClusterNode(_, ClusterKind::Internal)), _) => Self::Internal,
            (Some(ClusterNode(node, ClusterKind::Node)), _) => Self::Machine(format!("node:{node}")),
            (None, Some(Consumer { user: Some(u), .. })) => Self::account(u),
            (None, Some(c)) => Self::Machine(format!("key:{}", c.name)),
            (None, None) => Self::Machine("anonymous".into()),
        }
    }

    /// The account behind a subject; its connection label is dropped.
    pub(crate) fn account(sub: &str) -> Self {
        Self::Account(account_of(sub.trim()).to_string())
    }
}

/// The conversation a turn runs in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TurnConversation {
    /// The id the caller sees: the one it presented, or a new one.
    pub shown: String,
    /// The id the turn loads and stores under.
    pub stored: String,
    /// The account whose conversation it is, when the caller has one.
    pub account: Option<String>,
}

tokio::task_local! {
    static CURRENT: TurnConversation;
}

/// The accounts whose turns are running, by [`stored_conversation_id`]. A turn dispatched to a
/// node writes through `/api/harness/call`, another task, so a task-local
/// alone does not reach every write.
fn live_turns() -> &'static Mutex<HashMap<String, Vec<String>>> {
    static LIVE: OnceLock<Mutex<HashMap<String, Vec<String>>>> = OnceLock::new();
    LIVE.get_or_init(Default::default)
}

/// Lists a turn in [`live_turns`] until dropped.
struct LiveTurn {
    stored: String,
    account: String,
}

impl LiveTurn {
    fn start(c: &TurnConversation) -> Option<Self> {
        let account = c.account.clone()?;
        let stored = stored_conversation_id(&c.stored);
        let mut live = live_turns().lock().unwrap_or_else(|e| e.into_inner());
        live.entry(stored.clone()).or_default().push(account.clone());
        Some(Self { stored, account })
    }
}

impl Drop for LiveTurn {
    fn drop(&mut self) {
        let mut live = live_turns().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(accounts) = live.get_mut(&self.stored) {
            if let Some(i) = accounts.iter().position(|a| *a == self.account) {
                accounts.swap_remove(i);
            }
            if accounts.is_empty() {
                live.remove(&self.stored);
            }
        }
    }
}

impl TurnConversation {
    /// Run a turn as this conversation's.
    pub(crate) async fn scope<F: std::future::Future>(&self, turn: F) -> F::Output {
        let _live = LiveTurn::start(self);
        // Boxed: a turn's future is large, and each wrapper would copy it.
        CURRENT.scope(self.clone(), Box::pin(turn)).await
    }

    /// `v` as the caller sees it: the shown id wherever the stored one is.
    pub(crate) fn show(&self, v: &mut Value) {
        show_in(v, &self.stored, &self.shown);
    }
}

/// Replace `stored` with `shown` in every string of `v`.
pub(crate) fn show_in(v: &mut Value, stored: &str, shown: &str) {
    if stored == shown {
        return;
    }
    match v {
        Value::String(s) if s.contains(stored) => *s = s.replace(stored, shown),
        Value::Array(a) => a.iter_mut().for_each(|x| show_in(x, stored, shown)),
        Value::Object(m) => m.values_mut().for_each(|x| show_in(x, stored, shown)),
        _ => {}
    }
}

/// The id a log line or a prompt of the current turn names for `stored`: the
/// shown one inside that turn's scope, `stored` itself anywhere else.
pub(crate) fn shown(stored: &str) -> String {
    CURRENT
        .try_with(|c| (c.stored == stored || stored_conversation_id(&c.stored) == stored_conversation_id(stored)).then(|| c.shown.clone()))
        .ok()
        .flatten()
        .unwrap_or_else(|| stored.to_string())
}

/// The account whose running turn a write to `stored` belongs to: such a write
/// requires that the conversation is that account's. `None` for every other
/// writer: a channel's shared space is one conversation many people write to.
pub(crate) fn turn_account(stored: &str, writer: Option<&str>) -> Option<String> {
    let live = live_turns().lock().unwrap_or_else(|e| e.into_inner());
    live.get(&stored_conversation_id(stored))?.iter().find(|a| writer.is_none_or(|w| account_of(w) == a.as_str())).cloned()
}

/// Drop deleted conversations from the session cache, under every spelling of
/// their ids.
pub(crate) async fn forget(state: &AppState, deleted: &[String]) {
    if deleted.is_empty() {
        return;
    }
    let deleted: HashSet<String> = deleted.iter().map(|id| stored_conversation_id(id)).collect();
    state.session_cache.write().await.retain(|id, _| !deleted.contains(&stored_conversation_id(id)));
}

/// The stored id `caller` gets for a presented id that is not its own: keyed,
/// so nobody else can compute it.
fn derived_id(key: &[u8], caller: &str, presented: Uuid) -> Uuid {
    let mut mac = <Hmac<Sha256>>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(format!("noomesh:turn-conversation:v1\n{caller}\n{presented}").as_bytes());
    let digest = mac.finalize().into_bytes();
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    uuid::Builder::from_random_bytes(id).into_uuid()
}

/// `(stored id, whether its row was created by this call)`. The stored id of
/// an identified caller is always in a UUID's canonical spelling.
async fn resolve(db: &PgPool, key: &[u8], caller: &TurnCaller, presented: &str) -> Result<(String, bool), sqlx::Error> {
    let (name, owner) = match caller {
        TurnCaller::Internal => return Ok((presented.to_string(), false)),
        TurnCaller::Account(a) => (format!("account:{a}"), Some(a.as_str())),
        TurnCaller::Machine(m) => (format!("machine:{m}"), None),
    };
    let is_uuid = Uuid::parse_str(presented).is_ok();
    let id = Uuid::parse_str(&crate::session::coerce_conversation_id(presented)).expect("a coerced id is a UUID");
    if let Some(account) = owner {
        // A name that is not a UUID is not unique across callers, so it is
        // never claimed as it stands; the caller's own stored one continues.
        if is_uuid {
            if let Some(fresh) = conversations::claim(db, id, owner).await? {
                return Ok((id.to_string(), fresh));
            }
        } else if conversations::exists_for(db, &id.to_string(), Some(account)).await? {
            return Ok((id.to_string(), false));
        }
    }
    let own = derived_id(key, &name, id);
    if let Some(fresh) = conversations::claim(db, own, owner).await? {
        return Ok((own.to_string(), fresh));
    }
    // The derived row is someone else's: a new conversation, this turn only.
    tracing::warn!(
        caller = %name,
        conversation_id = %crate::coordinator::log_conversation_id(presented),
        "turn_conversation: the caller's derived conversation has another owner; this turn starts a new one"
    );
    Ok((Uuid::new_v4().to_string(), false))
}

/// The conversation this caller's turn runs in. `presented` is the id the
/// request carried (blank or absent: a new conversation). An error means the
/// store could not say whose the id is; the route answers [`UNAVAILABLE`] and
/// runs nothing.
pub(crate) async fn turn_conversation(
    state: &AppState,
    caller: &TurnCaller,
    presented: Option<&str>,
) -> Result<TurnConversation, sqlx::Error> {
    let account = match caller {
        TurnCaller::Account(a) => Some(a.clone()),
        TurnCaller::Machine(_) | TurnCaller::Internal => None,
    };
    let Some(shown) = presented.filter(|s| !s.is_empty()).map(str::to_string) else {
        let id = Uuid::new_v4().to_string();
        return Ok(TurnConversation { shown: id.clone(), stored: id, account });
    };
    let (stored, fresh) = resolve(&state.db, crate::auth::jwt_secret().as_bytes(), caller, &shown).await?;
    if fresh {
        // A row created just now has no history; neither may the cache.
        state.session_cache.write().await.remove(&stored_conversation_id(&stored));
    }
    tracing::info!(
        conversation_id = %crate::coordinator::log_conversation_id(&shown),
        stored_conversation_id = %crate::coordinator::log_conversation_id(&stored),
        "turn_conversation"
    );
    Ok(TurnConversation { shown, stored, account })
}

/// What a route says when [`turn_conversation`] fails (HTTP: a 503).
pub(crate) const UNAVAILABLE: &str = "the conversation store is not answering; send it again in a moment";

/// [`UNAVAILABLE`] as an HTTP answer.
pub(crate) fn unavailable(e: &sqlx::Error) -> axum::response::Response {
    use axum::response::IntoResponse;
    tracing::error!(error = %e, "turn_conversation_unresolved");
    (
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        axum::Json(serde_json::json!({"success": false, "code": "conversation_store_unavailable", "error": UNAVAILABLE})),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repo::conversations::fixtures;
    use crate::routes::conversation_import::tests::{cleanup, database, user};

    const KEY: &[u8] = b"test-key";

    fn key(name: &str, user: Option<&str>) -> Consumer {
        Consumer { name: name.into(), scopes: vec![], rpm_limit: None, user: user.map(str::to_string), user_scopes: vec![], user_role: None, key_id: None, account_disabled: false }
    }

    #[test]
    fn the_caller_is_the_account_behind_the_credential() {
        let sub = AuthActor("alice/laptop".into());
        let node = ClusterNode("node_a".into(), ClusterKind::Node);
        let internal = ClusterNode("gateway".into(), ClusterKind::Internal);
        assert_eq!(TurnCaller::of(Some(&sub), None, None), TurnCaller::Account("alice".into()));
        assert_eq!(TurnCaller::of(None, None, Some(&key("ci", Some("alice")))), TurnCaller::Account("alice".into()));
        assert_eq!(TurnCaller::of(None, None, Some(&key("ci", None))), TurnCaller::Machine("key:ci".into()));
        assert_eq!(TurnCaller::of(None, Some(&node), None), TurnCaller::Machine("node:node_a".into()));
        assert_eq!(TurnCaller::of(None, Some(&internal), None), TurnCaller::Internal);
        assert_eq!(TurnCaller::of(None, None, None), TurnCaller::Machine("anonymous".into()));
    }

    #[test]
    fn a_derived_id_is_stable_and_differs_per_caller() {
        let id = Uuid::new_v4();
        assert_eq!(derived_id(b"test-key", "account:alice", id), derived_id(b"test-key", "account:alice", id));
        assert_ne!(derived_id(b"test-key", "account:alice", id), derived_id(b"test-key", "account:bob", id));
        assert_ne!(derived_id(b"test-key", "account:alice", id), derived_id(b"test-key", "machine:alice", id));
        assert_ne!(derived_id(b"test-key", "account:alice", id), derived_id(b"other-key", "account:alice", id), "keyed");
    }

    async fn says(db: &PgPool, stored: &str, text: &str, user: Option<&str>) {
        crate::session::save_message(db, stored, "user", text, None, user).await.expect("save");
    }

    async fn history(db: &PgPool, stored: &str) -> Vec<String> {
        crate::session::load_session(db, stored, 50)
            .await
            .expect("load")
            .iter()
            .filter_map(|m| m["content"].as_str().map(str::to_string))
            .collect()
    }

    /// Alice's turn on bob's id runs in a conversation of her own that starts
    /// empty and continues; bob's is untouched, and his own turn finds it.
    #[tokio::test]
    async fn a_turn_loads_a_conversation_only_for_its_owner() {
        let Some(db) = database().await else { return };
        let (alice, bob) = (user(&db).await, user(&db).await);
        let (a, b) = (TurnCaller::account(&alice), TurnCaller::account(&bob));

        let id = Uuid::new_v4().to_string();
        let (stored, fresh) = resolve(&db, KEY, &b, &id).await.unwrap();
        assert_eq!((stored.as_str(), fresh), (id.as_str(), true), "an unknown UUID is a new conversation under that id");
        says(&db, &stored, "bob's words", Some(&bob)).await;
        assert_eq!(resolve(&db, KEY, &b, &id).await.unwrap(), (id.clone(), false), "bob continues his own");

        let (hers, fresh) = resolve(&db, KEY, &a, &id).await.unwrap();
        assert!(fresh && hers != id);
        assert!(history(&db, &hers).await.is_empty(), "it starts empty");
        says(&db, &hers, "alice's words", Some(&alice)).await;
        assert_eq!(resolve(&db, KEY, &a, &id).await.unwrap(), (hers.clone(), false), "the same id continues hers");
        assert_eq!(resolve(&db, KEY, &a, &hers).await.unwrap(), (hers.clone(), false), "and so does the id her list shows");
        assert_eq!(history(&db, &hers).await, vec!["alice's words"]);
        assert_eq!(history(&db, &id).await, vec!["bob's words"]);
        cleanup(&db, &[&alice, &bob]).await;
    }

    /// An id that is a plain name belongs to each caller separately, and an
    /// earlier conversation the caller owns under it continues.
    #[tokio::test]
    async fn a_named_id_is_each_callers_own() {
        let Some(db) = database().await else { return };
        let (alice, bob) = (user(&db).await, user(&db).await);
        let (a, b) = (TurnCaller::account(&alice), TurnCaller::account(&bob));
        let name = format!("cli-{}", Uuid::new_v4());
        let (hers, _) = resolve(&db, KEY, &a, &name).await.unwrap();
        let (his, _) = resolve(&db, KEY, &b, &name).await.unwrap();
        assert_ne!(hers, his);
        assert_eq!(resolve(&db, KEY, &a, &name).await.unwrap(), (hers, false));

        let stored_name = format!("cli-{}", Uuid::new_v4());
        says(&db, &stored_name, "hello", Some(&alice)).await;
        let stored_id = crate::session::coerce_conversation_id(&stored_name);
        assert_eq!(resolve(&db, KEY, &a, &stored_name).await.unwrap(), (stored_id.clone(), false));
        assert_ne!(resolve(&db, KEY, &b, &stored_name).await.unwrap().0, stored_id);
        cleanup(&db, &[&alice, &bob]).await;
    }

    /// A conversation with no user is nobody's to continue by id, and a
    /// credential with no account keeps to its own.
    #[tokio::test]
    async fn an_unowned_conversation_is_not_continued_by_id() {
        let Some(db) = database().await else { return };
        let alice = user(&db).await;
        let a = TurnCaller::account(&alice);
        let m = TurnCaller::Machine(format!("key:{}", Uuid::new_v4()));
        let unowned = Uuid::new_v4().to_string();
        says(&db, &unowned, "a task's words", None).await;
        assert_ne!(resolve(&db, KEY, &a, &unowned).await.unwrap().0, unowned);
        let (own, fresh) = resolve(&db, KEY, &m, &unowned).await.unwrap();
        assert!(fresh && own != unowned);
        assert_eq!(resolve(&db, KEY, &m, &unowned).await.unwrap(), (own.clone(), false), "the key continues its own");
        assert_ne!(resolve(&db, KEY, &a, &own).await.unwrap().0, own, "which is not alice's");
        // The controller's own services name the conversation themselves.
        assert_eq!(resolve(&db, KEY, &TurnCaller::Internal, &unowned).await.unwrap(), (unowned.clone(), false));
        for id in [&unowned, &own] {
            fixtures::erase_conversation(&db, Uuid::parse_str(id).unwrap()).await;
        }
        cleanup(&db, &[&alice]).await;
    }

    /// One conversation, however its UUID is spelled.
    #[tokio::test]
    async fn a_uuid_is_stored_in_its_canonical_spelling() {
        let Some(db) = database().await else { return };
        let alice = user(&db).await;
        let a = TurnCaller::account(&alice);
        let id = Uuid::new_v4();
        let upper = id.to_string().to_ascii_uppercase();
        assert_eq!(resolve(&db, KEY, &a, &upper).await.unwrap(), (id.to_string(), true));
        assert_eq!(resolve(&db, KEY, &a, &id.to_string()).await.unwrap(), (id.to_string(), false));
        assert_eq!(resolve(&db, KEY, &a, &id.simple().to_string()).await.unwrap(), (id.to_string(), false));
        cleanup(&db, &[&alice]).await;
    }

    async fn state(db: &PgPool) -> AppState {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        AppState::for_router_harness(&crate::config::AppConfig::default(), db.clone()).await.expect("state")
    }

    /// A turn appends only while the conversation is its account's; a writer
    /// outside such a turn (a channel's shared space) is unchanged.
    #[tokio::test]
    async fn a_turn_appends_only_to_its_accounts_conversation() {
        use crate::coordinator::{HarnessRuntime, InProcessRuntime};
        let Some(db) = database().await else { return };
        let state = state(&db).await;
        let rt = InProcessRuntime::new(&state);
        let (alice, bob) = (user(&db).await, user(&db).await);
        let c = turn_conversation(&state, &TurnCaller::account(&alice), Some(&Uuid::new_v4().to_string())).await.unwrap();
        let id = Uuid::parse_str(&c.stored).unwrap();
        c.scope(async { rt.save_message(&c.stored, "user", "own", None, Some(&alice)).await }).await.expect("the account's own");
        c.scope(async { rt.save_message(&c.stored, "user", "a role run", None, None).await }).await.expect("a run with no user is the account's");

        fixtures::set_owner(&db, id, &bob).await;
        let before = fixtures::conversation(&db, id).await;
        c.scope(async {
            assert!(rt.save_message(&c.stored, "user", "late", None, Some(&alice)).await.is_err());
            assert!(rt.save_message(&c.stored, "user", "late", None, None).await.is_err());
            assert!(rt.update_conversation_metadata(&c.stored, &serde_json::json!({"model": "m"})).await.is_err());
        })
        .await;
        assert_eq!(fixtures::conversation(&db, id).await, before);
        rt.save_message(&c.stored, "user", "from a shared space", None, Some(&alice)).await.expect("no account turn is running");
        assert_eq!(fixtures::entries(&db, id).await.len(), 3);

        // A tool call is stored by a task of its own. The second is no account
        // turn's, so it is stored; it starts after the first, and its result is
        // the last entry it writes.
        let args = serde_json::json!({});
        c.scope(async { rt.record_tool_call(&c.stored, "late_tool", &args, true, "out", None, 1).await }).await;
        rt.record_tool_call(&c.stored, "control_tool", &args, true, "control result", None, 1).await;
        let recorded = |e: &(String, String, Value)| e.0 == "tool_result" && e.1 == "control result";
        let mut stored = fixtures::entries(&db, id).await;
        for _ in 0..200 {
            if stored.iter().any(recorded) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            stored = fixtures::entries(&db, id).await;
        }
        assert!(stored.iter().any(recorded), "{stored:?}");
        assert!(!stored.iter().any(|e| e.1.contains("late_tool")), "{stored:?}");
        cleanup(&db, &[&alice, &bob]).await;
    }

    /// With no answer from the store there is no conversation to run a turn
    /// in, for an account or a machine, and the answer is a 503. Needs no
    /// database: this one never answers.
    #[tokio::test]
    async fn no_turn_has_a_conversation_when_the_store_does_not_answer() {
        let state = state(&crate::ops::tests::dead_pool()).await;
        let id = Uuid::new_v4().to_string();
        for caller in [TurnCaller::account("alice"), TurnCaller::Machine("key:ci".into())] {
            for presented in [id.as_str(), "cli-1"] {
                let e = turn_conversation(&state, &caller, Some(presented)).await.expect_err("nobody can say whose it is");
                let answer = unavailable(&e);
                assert_eq!(answer.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
                let body = axum::body::to_bytes(answer.into_body(), 64 * 1024).await.expect("body");
                let said: Value = serde_json::from_slice(&body).expect("json");
                assert_eq!(said["code"], "conversation_store_unavailable", "{said}");
            }
        }
    }

    /// The conversation derived for alice from bob's id is hers only while its
    /// row is: once it is another account's, her turn runs in a new one.
    #[tokio::test]
    async fn a_derived_conversation_of_another_account_is_not_continued() {
        let Some(db) = database().await else { return };
        let (alice, bob) = (user(&db).await, user(&db).await);
        let a = TurnCaller::account(&alice);
        let id = Uuid::new_v4().to_string();
        assert!(resolve(&db, KEY, &TurnCaller::account(&bob), &id).await.unwrap().1);
        let (derived, _) = resolve(&db, KEY, &a, &id).await.unwrap();
        fixtures::set_owner(&db, Uuid::parse_str(&derived).unwrap(), &bob).await;
        let (third, _) = resolve(&db, KEY, &a, &id).await.unwrap();
        assert!(third != derived && third != id, "{third}");
        assert!(Uuid::parse_str(&third).is_ok());
        cleanup(&db, &[&alice, &bob]).await;
    }

    /// A conversation created by this turn starts with no cached session; one
    /// that was already there keeps its own.
    #[tokio::test]
    async fn a_new_conversation_starts_with_no_cached_session() {
        let Some(db) = database().await else { return };
        let state = state(&db).await;
        let alice = user(&db).await;
        let id = Uuid::new_v4().to_string();
        for (cached_after, why) in [(false, "the row is new"), (true, "the row was there")] {
            let session = crate::session::Session::new(id.clone(), "dashboard".into());
            state.session_cache.write().await.insert(id.clone(), crate::state::CachedSession { session, last_access: std::time::Instant::now() });
            let c = turn_conversation(&state, &TurnCaller::account(&alice), Some(&id)).await.unwrap();
            assert_eq!(c.stored, id);
            assert_eq!(state.session_cache.read().await.contains_key(&id), cached_after, "{why}");
        }
        cleanup(&db, &[&alice]).await;
    }

    #[tokio::test]
    async fn a_deleted_conversation_leaves_the_session_cache() {
        let Some(db) = database().await else { return };
        let state = state(&db).await;
        let (gone, kept) = (Uuid::new_v4(), Uuid::new_v4());
        for id in [gone.to_string(), gone.to_string().to_ascii_uppercase(), kept.to_string()] {
            let session = crate::session::Session::new(id.clone(), "dashboard".into());
            state.session_cache.write().await.insert(id, crate::state::CachedSession { session, last_access: std::time::Instant::now() });
        }
        forget(&state, &[gone.to_string()]).await;
        // Only the kept conversation is left.
        let left: Vec<String> = state.session_cache.read().await.keys().map(|k| k.to_ascii_lowercase()).collect();
        assert!(left.contains(&kept.to_string()) && !left.contains(&gone.to_string()), "{left:?}");
        assert_eq!(left.len(), 1, "{left:?}");
    }

    /// Every spelling of an id reads and writes one cached session.
    #[tokio::test]
    async fn a_conversation_is_cached_once() {
        use crate::coordinator::{HarnessRuntime, InProcessRuntime};
        let Some(db) = database().await else { return };
        let state = state(&db).await;
        let rt = InProcessRuntime::new(&state);
        let id = Uuid::new_v4();
        let upper = id.to_string().to_ascii_uppercase();
        for spelled in [upper.clone(), id.to_string(), id.simple().to_string()] {
            let mut session = crate::session::Session::new(spelled.clone(), "dashboard".into());
            session.turn_count = 7;
            rt.cache_session(&spelled, session).await;
        }
        assert_eq!(state.session_cache.read().await.keys().cloned().collect::<Vec<_>>(), [id.to_string()]);
        assert_eq!(rt.load_session(&upper, "dashboard").await.turn_count, 7);
        forget(&state, &[upper]).await;
        assert!(state.session_cache.read().await.is_empty());
    }

    /// Every handler that deletes conversations drops them from the cache.
    #[test]
    fn every_delete_forgets_the_cached_session() {
        for (src, handler) in [
            (include_str!("routes/conversation_import.rs"), "async fn receive("),
            (include_str!("routes/memory.rs"), "async fn cleanup("),
            (include_str!("routes/users.rs"), "async fn user_erase("),
        ] {
            let own = crate::test_src::own_code(src);
            assert!(crate::test_src::fn_body(&own, handler).contains("conversation_owner::forget(&state, "), "{handler}");
        }
    }

    fn named(shown: &str, stored: &str) -> TurnConversation {
        TurnConversation { shown: shown.into(), stored: stored.into(), account: Some("alice".into()) }
    }

    /// Inside its scope a turn's log lines name the id the caller presented.
    #[tokio::test]
    async fn a_turns_log_identity_is_the_shown_id() {
        let c = named("cli-1", "stored-1");
        assert_eq!(c.scope(async { shown("stored-1") }).await, "cli-1");
        assert_eq!(c.scope(async { shown("another") }).await, "another", "a nested turn has its own");
        assert_eq!(shown("stored-1"), "stored-1");
        let own = crate::test_src::own_code(include_str!("coordinator/agent_loop.rs"));
        assert_eq!(
            own.matches("let turn_conv = log_conversation_id(&crate::conversation_owner::shown(conversation_id));").count(),
            2,
            "both loops log the shown id"
        );
        assert!(!own.contains("conversation_id = %conversation_id"), "no loop line names the stored id");
        let harness = crate::test_src::own_code(include_str!("harness_main.rs"));
        assert!(harness.contains("turn_conversation().scope("), "a turn on a node runs in the same scope");
    }

    #[tokio::test]
    async fn a_running_turn_is_its_accounts_until_it_ends() {
        let c = named("cli-2", "stored-2");
        c.scope(async {
            assert_eq!(turn_account("stored-2", Some("alice/laptop")).as_deref(), Some("alice"));
            assert_eq!(turn_account("stored-2", None).as_deref(), Some("alice"));
            assert_eq!(turn_account("stored-2", Some("bob")), None);
            c.scope(async {}).await;
            assert!(turn_account("stored-2", None).is_some(), "the outer turn still runs");
        })
        .await;
        assert_eq!(turn_account("stored-2", None), None);

        let id = Uuid::new_v4().to_string();
        let upper = id.to_ascii_uppercase();
        named("cli-3", &upper)
            .scope(async {
                for spelled in [&id, &upper] {
                    assert_eq!(turn_account(spelled, None).as_deref(), Some("alice"), "{spelled}");
                    assert_eq!(shown(spelled), "cli-3");
                }
            })
            .await;
        assert_eq!((turn_account(&id, None), turn_account(&upper, None)), (None, None));
    }

    /// The callers of the coordinator that do not resolve a presented id, and
    /// why each may not need to. `(file, function, reason)`.
    const EXEMPT: &[(&str, &str, &str)] = &[
        ("agent_roles.rs", "run_agent", "its caller agent_run resolves the id"),
        ("channels/google_chat_pipeline.rs", "process_message", "the conversation is the chat space's, found server-side"),
        ("channels/telegram.rs", "handle_update", "the conversation is the chat's, found server-side"),
        ("harness_main.rs", "run_turn", "on a node: the gateway resolved the id before dispatch"),
        ("heartbeat_actions.rs", "action_self_benchmark", "the task names its own conversation"),
        ("heartbeat_actions.rs", "non_answer_retry", "the task names its own conversation"),
        ("heartbeat_actions.rs", "research_corrective_retry", "the task names its own conversation"),
        ("heartbeat_actions.rs", "run_llm_action_inner", "the task names its own conversation"),
        ("research_pipeline.rs", "run_research_pipeline", "the run names its own conversation"),
        ("research_pipeline.rs", "run_section", "the run names its own conversation"),
        ("routes/inference.rs", "native_inference_stream", "a cloud completion loads and stores no conversation"),
        ("tasks.rs", "run_task_loops", "a task's conversation is minted with the task"),
        ("tools.rs", "native_inference_tool", "a new conversation per call"),
        ("workflows.rs", "run_workflow", "the workflow names its own conversation"),
    ];

    /// `(file under src, source)` of every production file outside the
    /// coordinator itself.
    fn sources() -> Vec<(String, String)> {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let (mut dirs, mut out) = (vec![root.clone()], Vec::new());
        while let Some(d) = dirs.pop() {
            for e in std::fs::read_dir(&d).expect("src") {
                let p = e.expect("entry").path();
                let name = p.strip_prefix(&root).unwrap().to_string_lossy().replace('\\', "/");
                if p.is_dir() {
                    if name != "coordinator" && !name.ends_with("tests") {
                        dirs.push(p);
                    }
                } else if name.ends_with(".rs") && !name.ends_with("tests.rs") {
                    out.push((name, crate::test_src::own_code(&std::fs::read_to_string(&p).expect("readable"))));
                }
            }
        }
        out
    }

    /// Whether the match on `turn_conversation(..)` that `asked` starts with
    /// leaves on `Err`: a route returns the 503, the socket loop tells the
    /// client and goes on to the next message.
    fn leaves_when_unresolved(asked: &str) -> bool {
        const ARM: &str = "Err(e) =>";
        let Some(at) = asked.find(ARM) else { return false };
        // The first `Err` arm is this match's own: no statement ends before it.
        if asked[..at].contains(';') {
            return false;
        }
        let arm = asked[at + ARM.len()..].trim_start();
        if !arm.starts_with('{') {
            return arm.starts_with("return crate::conversation_owner::unavailable(&e),");
        }
        let block = crate::test_src::fn_body(&asked[at..], ARM);
        block.contains(".send_event(\"error\"") && block.strip_suffix('}').is_some_and(|b| b.trim_end().ends_with("continue;"))
    }

    #[test]
    fn an_arm_that_goes_on_to_the_turn_is_told_from_one_that_leaves() {
        let asked = |arm: &str| format!("turn_conversation(&state, &caller, None).await {{ Ok(c) => c, {arm} }}; run();");
        assert!(leaves_when_unresolved(&asked("Err(e) => return crate::conversation_owner::unavailable(&e),")));
        assert!(leaves_when_unresolved(&asked("Err(e) => { w.send_event(\"error\", why).await; continue; }")));
        assert!(!leaves_when_unresolved(&asked("Err(e) => { log(&e); continue; }")), "the client is not told");
        assert!(!leaves_when_unresolved(&asked("Err(e) => { w.send_event(\"error\", why).await; fallback() }")));
        assert!(!leaves_when_unresolved(&asked("Err(e) => { w.send_event(\"error\", why).await; if x { continue; } fallback() }")));
        assert!(!leaves_when_unresolved("turn_conversation(&state, &caller, None).await.unwrap_or(c); match x { Err(e) => return crate::conversation_owner::unavailable(&e), }"));
    }

    /// Every caller of the coordinator either resolves the conversation first
    /// (and runs nothing when it cannot) and runs in the stored one, or is named in [`EXEMPT`] with its reason.
    #[test]
    fn every_caller_of_the_coordinator_resolves_or_is_exempt() {
        let call = regex::Regex::new(r"\bcoordinator::run\w*\(|\brun_agent\(").unwrap();
        let name = regex::Regex::new(r"\bfn (\w+)").unwrap();
        let imported = regex::Regex::new(r"use [\w:]*coordinator::(\{[^;]*\b)?run(_\w+)?\b").unwrap();
        let (mut resolved, mut exempt) = (std::collections::BTreeSet::new(), std::collections::BTreeSet::new());
        for (file, src) in sources() {
            assert!(!imported.is_match(&src), "{file}: call the coordinator by path, so this census sees it");
            for m in call.find_iter(&src) {
                if src[..m.start()].ends_with("fn ") {
                    continue;
                }
                let f = name.captures_iter(&src[..m.start()]).last().expect("a call sits in a function")[1].to_string();
                if EXEMPT.iter().any(|(ef, en, _)| *ef == file && *en == f) {
                    exempt.insert((file.clone(), f));
                    continue;
                }
                let body = crate::test_src::fn_body(&src, &format!("fn {f}("));
                let asked = body
                    .find("conversation_owner::turn_conversation(")
                    .unwrap_or_else(|| panic!("{file} {f} runs a turn without resolving its conversation; resolve it, or name it in EXEMPT with the reason"));
                let runs = body.find(m.as_str()).expect("the call");
                assert!(asked < runs, "{file} {f}: resolve before the turn");
                assert!(leaves_when_unresolved(&body[asked..runs]), "{file} {f}: no turn runs when its conversation is not resolved");
                assert!(body[asked..runs].contains("conversation.scope("), "{file} {f}: the turn runs in the conversation's scope");
                let args: String = body[runs..].chars().take(260).collect();
                assert!(args.contains("&conversation.stored"), "{file} {f}: the turn runs in the stored conversation: {args}");
                resolved.insert(f);
            }
        }
        let want = ["agent_run", "coordinator_chat_stream", "handle_chat", "native_inference_inner"];
        assert_eq!(resolved.iter().map(String::as_str).collect::<Vec<_>>(), want);
        assert_eq!(exempt.len(), EXEMPT.len(), "an EXEMPT entry names no caller any more: {exempt:?}");
    }
}
