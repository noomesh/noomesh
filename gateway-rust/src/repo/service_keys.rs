// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! The keys an account mints for itself — `noo_service_keys` rows whose
//! consumer is `self:<username>` (the unnamed key) or
//! `self:<username>:<name>` (one per client).
//!
//! Which rows are "this account's" is decided in ONE place, `own_rows!`:
//! bound to the account (`user_id`), active, and a consumer that is exactly
//! `self:<username>` or begins with `self:<username>:`. The prefix is compared
//! with `left()`, not `LIKE`: `_` is a legal username character and `_`/`%`
//! are wildcards in a pattern, so a pattern could reach another account's rows.
//!
//! Every function here that changes a row drops the resolved-key cache after
//! the change (see `service_keys::invalidation_guard`, which names them), so a
//! revoked key stops answering now and a new one answers now.

use sqlx::PgPool;

/// Consumer of the account's unnamed key.
pub fn unnamed_consumer(username: &str) -> String {
    format!("self:{username}")
}

/// The leading text of every consumer of the account's named keys.
pub fn named_prefix(username: &str) -> String {
    format!("self:{username}:")
}

/// Consumer of the key named `name` (the unnamed key when `None`).
pub fn consumer_of(username: &str, name: Option<&str>) -> String {
    match name {
        Some(n) => format!("self:{username}:{n}"),
        None => unnamed_consumer(username),
    }
}

/// The keys matching a condition, locked in id order before the statement
/// writes any of them. Every statement that writes more than one key names its
/// rows through this, so two calls on the same keys take them in one order and
/// the second waits for the first. The array is evaluated once, whole, and a
/// key that no longer matches when its lock is granted is not in it.
macro_rules! key_rows_in_order {
    ($($rows:tt)+) => {
        concat!("id = ANY(ARRAY(SELECT id FROM noo_service_keys WHERE ", $($rows)+, " ORDER BY id FOR UPDATE))")
    };
}
pub(crate) use key_rows_in_order;

/// The rows that are THIS account's active self keys: `$1` username, `$2`
/// `self:<u>`, `$3` `self:<u>:`.
macro_rules! own_rows {
    () => {
        "user_id = $1 AND active = true AND \
         (consumer = $2 OR left(consumer, char_length($3::text)) = $3::text)"
    };
}

/// Active self keys of the account, and how many of them carry consumer `$4`.
pub(crate) const COUNT_SQL: &str = concat!("SELECT count(*), count(*) FILTER (WHERE consumer = $4) FROM noo_service_keys WHERE ", own_rows!());

/// The account's active self keys, newest first (`$1`-`$3`).
pub(crate) const LIST_SQL: &str = concat!("SELECT consumer, created_at, last_used_at, note, rpm_limit FROM noo_service_keys WHERE ", own_rows!(), " ORDER BY created_at DESC");

/// Deactivate one key of the caller: bound to them (`$1`), exactly consumer
/// `$2`. Used to rotate a name and to revoke it.
pub(crate) const DEACTIVATE_ONE_SQL: &str = concat!("UPDATE noo_service_keys SET active = false WHERE ", key_rows_in_order!("user_id = $1 AND consumer = $2 AND active = true"));

/// Deactivate every self key of the caller (`$1`-`$3`).
pub(crate) const DEACTIVATE_ALL_SQL: &str = concat!("UPDATE noo_service_keys SET active = false WHERE ", key_rows_in_order!(own_rows!()));

/// One active self key, as listed: `(consumer, created_at, last_used_at, note,
/// rpm_limit)`.
pub type KeyRow = (String, Option<jiff_sqlx::Timestamp>, Option<jiff_sqlx::Timestamp>, Option<String>, Option<i64>);

/// One key of the whole listing, any state: `(consumer, scopes, active,
/// created_at, last_used_at, note, rpm_limit, user_id, superseded_at,
/// context_overflow, expires_at, id)`. Never the hash.
pub type ListedKey = (
    String,
    serde_json::Value,
    bool,
    Option<jiff_sqlx::Timestamp>,
    Option<jiff_sqlx::Timestamp>,
    Option<String>,
    Option<i64>,
    Option<String>,
    Option<jiff_sqlx::Timestamp>,
    String,
    Option<jiff_sqlx::Timestamp>,
    uuid::Uuid,
);

/// Every key, oldest first. `superseded_at` is there because an unfinished
/// rotation is a state an operator has to be able to SEE: two live keys for
/// one consumer is correct during a rotation and wrong if it is still true
/// next week.
pub async fn list_all(db: &PgPool) -> Result<Vec<ListedKey>, sqlx::Error> {
    sqlx::query_as(
        "SELECT consumer, scopes, active, created_at, last_used_at, note, rpm_limit, user_id, \
                superseded_at, context_overflow, expires_at, id \
         FROM noo_service_keys ORDER BY created_at",
    )
    .fetch_all(db)
    .await
}

/// The accounts the active keys of `consumer` are bound to, each once. The
/// consumer is the exact stored name.
pub async fn bound_accounts(db: &PgPool, consumer: &str) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT DISTINCT user_id::text FROM noo_service_keys \
         WHERE consumer = $1 AND active = true AND user_id IS NOT NULL",
    )
    .bind(consumer)
    .fetch_all(db)
    .await
}

/// `(rpm_limit, account)` of the newest active key of `consumer`.
pub type Newest = (Option<i64>, Option<String>);

/// The newest active key of `consumer`, the one a rotation replaces.
pub async fn newest_active(db: impl sqlx::PgExecutor<'_>, consumer: &str) -> Result<Option<Newest>, sqlx::Error> {
    sqlx::query_as(
        "SELECT rpm_limit, user_id::text FROM noo_service_keys \
         WHERE consumer = $1 AND active = true ORDER BY created_at DESC LIMIT 1",
    )
    .bind(consumer)
    .fetch_optional(db)
    .await
}

/// Lock every active key of `consumer` until the caller's transaction ends, in
/// the order `key_rows_in_order!` takes them.
pub async fn lock_active(tx: impl sqlx::PgExecutor<'_>, consumer: &str) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT id FROM noo_service_keys WHERE consumer = $1 AND active = true ORDER BY id FOR UPDATE")
        .bind(consumer)
        .execute(tx)
        .await?;
    Ok(())
}

/// [`newest_active`], the row locked until the caller's transaction ends. Read
/// after [`lock_active`], so it sees a key committed while that waited.
pub async fn newest_active_held(tx: impl sqlx::PgExecutor<'_>, consumer: &str) -> Result<Option<Newest>, sqlx::Error> {
    sqlx::query_as(
        "SELECT rpm_limit, user_id::text FROM noo_service_keys \
         WHERE consumer = $1 AND active = true ORDER BY created_at DESC LIMIT 1 FOR UPDATE",
    )
    .bind(consumer)
    .fetch_optional(tx)
    .await
}

/// `(consumer, account)` of the active key with this id.
pub async fn active_by_id(db: &PgPool, id: uuid::Uuid) -> Result<Option<(String, Option<String>)>, sqlx::Error> {
    sqlx::query_as("SELECT consumer, user_id::text FROM noo_service_keys WHERE id = $1 AND active = true")
        .bind(id)
        .fetch_optional(db)
        .await
}

/// Deactivate the key with this id while it is bound to `account`; the number
/// of keys revoked.
pub async fn revoke_by_id(db: &PgPool, id: uuid::Uuid, account: Option<&str>) -> Result<u64, sqlx::Error> {
    let n = sqlx::query(
        "UPDATE noo_service_keys SET active = false WHERE id = $1 AND active = true AND user_id::text IS NOT DISTINCT FROM $2::text",
    )
    .bind(id)
    .bind(account)
    .execute(db)
    .await?
    .rows_affected();
    crate::service_keys::invalidate_cache();
    Ok(n)
}

/// Whether the newest active key of `consumer` carries no mark
/// (`reserved_consumers::marked`): its name is an ordinary one, or its
/// prefix's owner minted it. `false` when there is no such key.
pub async fn unmarked(db: &PgPool, consumer: &str) -> Result<bool, sqlx::Error> {
    let row: Option<(Option<String>, serde_json::Value, bool)> = sqlx::query_as(
        "SELECT user_id::text, scopes, expires_at IS NOT NULL FROM noo_service_keys \
         WHERE consumer = $1 AND active = true ORDER BY created_at DESC LIMIT 1",
    )
    .bind(consumer)
    .fetch_optional(db)
    .await?;
    Ok(row.is_some_and(|(user, scopes, expires)| {
        crate::reserved_consumers::marked(consumer, user.as_deref(), &scope_words(&scopes), expires).is_none()
    }))
}

/// A `scopes` column as words.
pub fn scope_words(scopes: &serde_json::Value) -> Vec<String> {
    scopes.as_array().map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect()).unwrap_or_default()
}

/// What [`issue_self`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum SelfIssue {
    /// The key is stored; `replaced` earlier keys of the same consumer were
    /// deactivated.
    Issued { replaced: u64 },
    /// The account already holds `active` keys, the limit, and the consumer is
    /// not one of them; nothing was written.
    AtLimit { active: i64 },
}

/// Store a new self key for `username` under `consumer`, replacing the active
/// key of that consumer if there is one.
///
/// Count, rotate and insert run in ONE transaction under a per-account
/// advisory lock, so two requests racing for the last slot cannot both take
/// it. A consumer that already has an active key is rotated even at the limit
/// (it needs no free slot). The raw key never reaches this layer: the caller
/// passes `key_hash`.
pub async fn issue_self(
    db: &PgPool,
    username: &str,
    consumer: &str,
    note: &Option<String>,
    key_hash: &str,
    rpm: i64,
    limit: i64,
) -> Result<SelfIssue, sqlx::Error> {
    let exact = unnamed_consumer(username);
    let prefix = named_prefix(username);
    let mut tx = db.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("noo:self-keys:{username}"))
        .execute(&mut *tx)
        .await?;
    let (active, same): (i64, i64) = sqlx::query_as(COUNT_SQL)
        .bind(username)
        .bind(&exact)
        .bind(&prefix)
        .bind(consumer)
        .fetch_one(&mut *tx)
        .await?;
    if same == 0 && active >= limit {
        return Ok(SelfIssue::AtLimit { active });
    }
    let replaced = sqlx::query(DEACTIVATE_ONE_SQL)
        .bind(username)
        .bind(consumer)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    sqlx::query(
        "INSERT INTO noo_service_keys (id, consumer, key_hash, scopes, note, rpm_limit, user_id) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(uuid::Uuid::new_v4())
    .bind(consumer)
    .bind(key_hash)
    .bind(serde_json::json!(["mcp"]))
    .bind(note)
    .bind(rpm)
    .bind(username)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    crate::service_keys::invalidate_cache();
    Ok(SelfIssue::Issued { replaced })
}

/// The account's active self keys, newest first.
pub async fn list(db: &PgPool, username: &str) -> Result<Vec<KeyRow>, sqlx::Error> {
    sqlx::query_as(LIST_SQL)
        .bind(username)
        .bind(unnamed_consumer(username))
        .bind(named_prefix(username))
        .fetch_all(db)
        .await
}

/// Deactivate the caller's key `consumer`; the number of keys revoked.
pub async fn revoke_one(db: &PgPool, username: &str, consumer: &str) -> Result<u64, sqlx::Error> {
    let n = sqlx::query(DEACTIVATE_ONE_SQL).bind(username).bind(consumer).execute(db).await?.rows_affected();
    // A revoked key stops answering now, not up to one cache TTL later.
    crate::service_keys::invalidate_cache();
    Ok(n)
}

/// Deactivate every self key of the caller; the number revoked.
pub async fn revoke_all(db: &PgPool, username: &str) -> Result<u64, sqlx::Error> {
    let n = sqlx::query(DEACTIVATE_ALL_SQL)
        .bind(username)
        .bind(unnamed_consumer(username))
        .bind(named_prefix(username))
        .execute(db)
        .await?
        .rows_affected();
    crate::service_keys::invalidate_cache();
    Ok(n)
}

/// Deactivate every active harness door key bound to `username`
/// (`service_keys::mint_door_key`), and nothing else of theirs; the number
/// revoked. For an account that is disabled: its harness can no longer
/// revoke the key itself, and the key must not answer if the account is
/// enabled again before it expires.
pub async fn revoke_door_keys_of(db: &PgPool, username: &str) -> Result<u64, sqlx::Error> {
    let n = sqlx::query(concat!(
        "UPDATE noo_service_keys SET active = false WHERE ",
        key_rows_in_order!("user_id = $1 AND active = true AND left(consumer, char_length($2::text)) = $2::text")
    ))
    .bind(username)
    .bind(crate::service_keys::DOOR_KEY_CONSUMER_PREFIX)
    .execute(db)
    .await?
    .rows_affected();
    crate::service_keys::invalidate_cache();
    Ok(n)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Every key of `consumer` revoked, in a transaction left open.
    pub(crate) async fn hold_revoked(db: &PgPool, consumer: &str) -> sqlx::Transaction<'static, sqlx::Postgres> {
        let mut tx = db.begin().await.expect("begin");
        sqlx::query("UPDATE noo_service_keys SET active = false WHERE consumer = $1").bind(consumer).execute(&mut *tx).await.expect("revoke");
        tx
    }

    /// Every key of `consumer` bound to `user`, in a transaction left open.
    pub(crate) async fn hold_rebound(db: &PgPool, consumer: &str, user: &str) -> sqlx::Transaction<'static, sqlx::Postgres> {
        let mut tx = db.begin().await.expect("begin");
        sqlx::query("UPDATE noo_service_keys SET user_id = $2 WHERE consumer = $1")
            .bind(consumer)
            .bind(user)
            .execute(&mut *tx)
            .await
            .expect("bind");
        tx
    }

    /// The one key `id` bound to `user`, in a transaction left open.
    pub(crate) async fn hold_key_rebound(db: &PgPool, id: uuid::Uuid, user: &str) -> sqlx::Transaction<'static, sqlx::Postgres> {
        let mut tx = db.begin().await.expect("begin");
        sqlx::query("UPDATE noo_service_keys SET user_id = $2 WHERE id = $1").bind(id).bind(user).execute(&mut *tx).await.expect("bind");
        tx
    }

    /// Store a key of `consumer` with this `id`, bound to `user`, superseded.
    pub(crate) async fn put_superseded(db: &PgPool, id: uuid::Uuid, consumer: &str, user: &str) {
        sqlx::query(
            "INSERT INTO noo_service_keys (id, consumer, key_hash, scopes, user_id, superseded_at) \
             VALUES ($1, $2, $3, '[\"chat\"]'::jsonb, $4, now())",
        )
        .bind(id)
        .bind(consumer)
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(user)
        .execute(db)
        .await
        .expect("store");
    }

    /// The key `id` locked, in a transaction left open.
    pub(crate) async fn hold_key(db: &PgPool, id: uuid::Uuid) -> sqlx::Transaction<'static, sqlx::Postgres> {
        let mut tx = db.begin().await.expect("begin");
        sqlx::query("SELECT id FROM noo_service_keys WHERE id = $1 FOR UPDATE").bind(id).execute(&mut *tx).await.expect("lock");
        tx
    }

    /// Whether no transaction holds the key `id`.
    pub(crate) async fn is_free(db: &PgPool, id: uuid::Uuid) -> bool {
        let got: Option<uuid::Uuid> = sqlx::query_scalar("SELECT id FROM noo_service_keys WHERE id = $1 FOR UPDATE SKIP LOCKED")
            .bind(id)
            .fetch_optional(db)
            .await
            .expect("read the key");
        got.is_some()
    }

    /// From here a supersede is ended by the database, as it ends one of two
    /// transactions that wait for each other, once its name holds two keys.
    pub(crate) async fn end_supersedes(db: &PgPool) {
        sqlx::raw_sql(
            "CREATE FUNCTION end_supersede() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN \
               IF (SELECT count(*) FROM noo_service_keys WHERE consumer = NEW.consumer) = 2 THEN \
                 RAISE EXCEPTION 'ended' USING ERRCODE = '40P01'; \
               END IF; \
               RETURN NEW; \
             END $f$; \
             CREATE TRIGGER end_supersede BEFORE UPDATE OF superseded_at ON noo_service_keys \
               FOR EACH ROW EXECUTE FUNCTION end_supersede()",
        )
        .execute(db)
        .await
        .expect("trigger");
    }

    /// Whether a statement in this database waits for a lock.
    pub(crate) async fn a_call_waits(db: &PgPool) -> bool {
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock')")
            .fetch_one(db)
            .await
            .expect("read the activity")
    }
    use crate::routes::users::SELF_KEY_MAX_PER_ACCOUNT as LIMIT;

    /// A scratch database holding just the columns these statements touch.
    /// `None` without NOO_BROKER_TEST_DSN (CI sets it).
    async fn scratch(name: &str) -> Option<(PgPool, PgPool)> {
        let dsn = std::env::var("NOO_BROKER_TEST_DSN").ok().filter(|s| !s.is_empty())?;
        let admin = sqlx::postgres::PgPoolOptions::new().max_connections(1).connect(&dsn).await.expect("connect");
        let drop_sql = format!("DROP DATABASE IF EXISTS {name} (FORCE)");
        let _ = sqlx::raw_sql(sqlx::AssertSqlSafe(&*drop_sql)).execute(&admin).await;
        let create_sql = format!("CREATE DATABASE {name}");
        sqlx::raw_sql(sqlx::AssertSqlSafe(&*create_sql)).execute(&admin).await.expect("create scratch db");
        let (head, _) = dsn.rsplit_once('/').expect("dsn has a path");
        let db = sqlx::postgres::PgPoolOptions::new()
            .max_connections(8)
            .connect(&format!("{head}/{name}"))
            .await
            .expect("connect scratch");
        sqlx::raw_sql(
            "CREATE TABLE noo_service_keys ( \
                 id uuid PRIMARY KEY, \
                 consumer text NOT NULL, \
                 key_hash text NOT NULL UNIQUE, \
                 scopes jsonb NOT NULL DEFAULT '[]'::jsonb, \
                 note text, \
                 rpm_limit bigint, \
                 user_id text, \
                 active boolean NOT NULL DEFAULT true, \
                 created_at timestamptz NOT NULL DEFAULT NOW(), \
                 last_used_at timestamptz, \
                 superseded_at timestamptz, \
                 expires_at timestamptz, \
                 context_overflow text NOT NULL DEFAULT 'flag' )",
        )
        .execute(&db)
        .await
        .expect("create table");
        Some((admin, db))
    }

    async fn drop_scratch(admin: PgPool, db: PgPool, name: &str) {
        drop(db);
        let drop_sql = format!("DROP DATABASE {name} (FORCE)");
        let _ = sqlx::raw_sql(sqlx::AssertSqlSafe(&*drop_sql)).execute(&admin).await;
    }

    /// Issue through the real function; each call carries its own hash.
    async fn issue(db: &PgPool, user: &str, name: Option<&str>) -> SelfIssue {
        issue_noted(db, user, name, &None).await
    }

    async fn issue_noted(db: &PgPool, user: &str, name: Option<&str>, note: &Option<String>) -> SelfIssue {
        issue_self(db, user, &consumer_of(user, name), note, &uuid::Uuid::new_v4().to_string(), 120, LIMIT)
            .await
            .expect("issue")
    }

    /// A row written directly, to set up a state the API cannot reach.
    async fn put_key(db: &PgPool, consumer: &str, user: Option<&str>, active: bool) {
        sqlx::query("INSERT INTO noo_service_keys (id, consumer, key_hash, scopes, user_id, active) VALUES ($1, $2, $3, '[\"mcp\"]'::jsonb, $4, $5)")
            .bind(uuid::Uuid::new_v4())
            .bind(consumer)
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(user)
            .bind(active)
            .execute(db)
            .await
            .expect("insert row");
    }

    #[tokio::test]
    async fn an_accounts_door_keys_are_revoked_and_no_other_key() {
        let Some((admin, db)) = scratch("door_keys_of_account").await else { return };
        put_key(&db, "harness:node_a:11112222", Some("alice"), true).await;
        put_key(&db, "harness:node_b:33334444", Some("alice"), true).await;
        put_key(&db, "harness:node_c:55556666", Some("alice"), false).await;
        put_key(&db, "harness:node_a:77778888", Some("bob"), true).await;
        put_key(&db, "self:alice", Some("alice"), true).await;
        assert_eq!(revoke_door_keys_of(&db, "alice").await.unwrap(), 2);
        assert_eq!(active_consumers(&db).await, ["harness:node_a:77778888", "self:alice"]);
        assert_eq!(revoke_door_keys_of(&db, "alice").await.unwrap(), 0);
        drop_scratch(admin, db, "door_keys_of_account").await;
    }

    async fn active_consumers(db: &PgPool) -> Vec<String> {
        // Sorted here, bytewise: the database's collation may order `:` and
        // `.` differently and the tests compare whole lists.
        let mut v: Vec<String> = sqlx::query_scalar("SELECT consumer FROM noo_service_keys WHERE active = true")
            .fetch_all(db)
            .await
            .expect("list");
        v.sort();
        v
    }

    /// The caller's own active count, through the real statement.
    async fn own_count(db: &PgPool, user: &str) -> i64 {
        let exact = unnamed_consumer(user);
        let (n, _): (i64, i64) = sqlx::query_as(COUNT_SQL)
            .bind(user)
            .bind(&exact)
            .bind(named_prefix(user))
            .bind(&exact)
            .fetch_one(db)
            .await
            .expect("count");
        n
    }

    #[test]
    fn consumer_names() {
        assert_eq!(unnamed_consumer("alice"), "self:alice");
        assert_eq!(named_prefix("alice"), "self:alice:");
        assert_eq!(consumer_of("alice", None), "self:alice");
        assert_eq!(consumer_of("alice", Some("laptop")), "self:alice:laptop");
    }

    /// A stored key with a reserved name is still listed, active, and carries
    /// the mark; a key its owner minted, and an ordinary one, do not.
    #[tokio::test]
    async fn a_stored_reserved_name_is_listed_active_with_its_mark() {
        let Some((admin, db)) = scratch("service_key_list_mark_test").await else { return };
        put_key(&db, "operator:laptop", Some("alice"), true).await;
        put_key(&db, "ci-bot", Some("alice"), true).await;
        issue(&db, "alice", Some("laptop")).await;
        let mut got: Vec<(String, bool, Option<&'static str>)> = list_all(&db)
            .await
            .expect("list")
            .into_iter()
            .map(|(consumer, scopes, active, _, _, _, _, user, _, _, expires, _)| {
                let mark = crate::reserved_consumers::marked(&consumer, user.as_deref(), &scope_words(&scopes), expires.is_some());
                (consumer, active, mark)
            })
            .collect();
        got.sort();
        assert_eq!(
            got,
            vec![
                ("ci-bot".to_string(), true, None),
                ("operator:laptop".to_string(), true, Some("operator:")),
                ("self:alice:laptop".to_string(), true, None),
            ]
        );
        drop_scratch(admin, db, "service_key_list_mark_test").await;
    }

    /// A consumer is its exact stored name, and every account its active keys
    /// are bound to is named.
    #[tokio::test]
    async fn the_accounts_of_a_consumer_are_read_by_its_exact_name() {
        let Some((admin, db)) = scratch("service_key_bound_test").await else { return };
        put_key(&db, "ci-bot", Some("alice"), true).await;
        put_key(&db, "ci-bot", Some("bob"), true).await;
        put_key(&db, "ci-bot", Some("carol"), false).await;
        put_key(&db, "ci-bot", None, true).await;
        put_key(&db, " ci-bot", Some("dave"), true).await;
        let mut got = bound_accounts(&db, "ci-bot").await.expect("read");
        got.sort();
        assert_eq!(got, ["alice", "bob"]);
        assert_eq!(bound_accounts(&db, " ci-bot").await.expect("read"), ["dave"]);
        assert!(bound_accounts(&db, "ci-bot ").await.expect("read").is_empty());

        issue(&db, "alice", Some("laptop")).await;
        assert!(unmarked(&db, "self:alice:laptop").await.expect("read"));
        assert!(!unmarked(&db, " ci-bot").await.expect("read"));
        assert!(!unmarked(&db, "self:bob").await.expect("read"), "no such key");
        drop_scratch(admin, db, "service_key_bound_test").await;
    }

    #[tokio::test]
    async fn the_unnamed_self_key_is_unchanged_and_still_rotates() {
        let Some((admin, db)) = scratch("self_key_unnamed_test").await else { return };
        let first = issue_noted(&db, "alice", None, &Some("first".into())).await;
        assert_eq!(first, SelfIssue::Issued { replaced: 0 });
        let second = issue(&db, "alice", None).await;
        assert_eq!(second, SelfIssue::Issued { replaced: 1 }, "re-issuing the unnamed key replaces the previous one");
        assert_eq!(active_consumers(&db).await, vec!["self:alice"]);
        let (scopes, rpm, user): (serde_json::Value, Option<i64>, Option<String>) =
            sqlx::query_as("SELECT scopes, rpm_limit, user_id FROM noo_service_keys WHERE active = true")
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(scopes, serde_json::json!(["mcp"]));
        assert_eq!(rpm, Some(120));
        assert_eq!(user.as_deref(), Some("alice"));
        drop_scratch(admin, db, "self_key_unnamed_test").await;
    }

    #[tokio::test]
    async fn a_named_key_leaves_the_others_alone_and_rotates_only_itself() {
        let Some((admin, db)) = scratch("self_key_named_test").await else { return };
        issue(&db, "alice", None).await;
        assert_eq!(issue(&db, "alice", Some("laptop")).await, SelfIssue::Issued { replaced: 0 });
        issue(&db, "alice", Some("desktop")).await;
        assert_eq!(active_consumers(&db).await, vec!["self:alice", "self:alice:desktop", "self:alice:laptop"]);

        assert_eq!(issue(&db, "alice", Some("laptop")).await, SelfIssue::Issued { replaced: 1 });
        assert_eq!(
            active_consumers(&db).await,
            vec!["self:alice", "self:alice:desktop", "self:alice:laptop"],
            "still three active: only the laptop key was replaced"
        );
        let old_laptop: i64 = sqlx::query_scalar("SELECT count(*) FROM noo_service_keys WHERE consumer = 'self:alice:laptop' AND active = false")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(old_laptop, 1);

        // Re-issuing the unnamed key touches no named one.
        assert_eq!(issue(&db, "alice", None).await, SelfIssue::Issued { replaced: 1 });
        assert_eq!(active_consumers(&db).await.len(), 3);
        drop_scratch(admin, db, "self_key_named_test").await;
    }

    #[tokio::test]
    async fn the_cap_refuses_a_new_name_but_not_a_rotation_and_a_revoke_frees_a_slot() {
        let Some((admin, db)) = scratch("self_key_cap_test").await else { return };
        issue(&db, "alice", None).await;
        for i in 1..LIMIT {
            issue(&db, "alice", Some(&format!("k{i}"))).await;
        }
        assert_eq!(own_count(&db, "alice").await, LIMIT);

        assert_eq!(issue(&db, "alice", Some("one-more")).await, SelfIssue::AtLimit { active: LIMIT });
        assert_eq!(own_count(&db, "alice").await, LIMIT, "a refused issue creates nothing");

        // Rotating a name that already exists needs no free slot.
        assert_eq!(issue(&db, "alice", Some("k3")).await, SelfIssue::Issued { replaced: 1 });
        issue(&db, "alice", None).await;
        assert_eq!(own_count(&db, "alice").await, LIMIT);

        // Another account is not held to this account's count.
        assert_eq!(issue(&db, "bob", Some("laptop")).await, SelfIssue::Issued { replaced: 0 });

        // Revoking one frees exactly one slot.
        assert_eq!(revoke_one(&db, "alice", "self:alice:k5").await.unwrap(), 1);
        assert_eq!(issue(&db, "alice", Some("one-more")).await, SelfIssue::Issued { replaced: 0 });
        assert_eq!(issue(&db, "alice", Some("and-another")).await, SelfIssue::AtLimit { active: LIMIT });
        drop_scratch(admin, db, "self_key_cap_test").await;
    }

    /// An issue waits while another holder has the account's lock, and an
    /// issue for a different account does not. This is what makes the count
    /// and the insert one step: without the lock two requests can both read
    /// "one slot left". The key text is the one `issue_self` locks on.
    #[tokio::test]
    async fn an_issue_waits_for_the_accounts_lock_and_only_for_its_own() {
        let Some((admin, db)) = scratch("self_key_lock_test").await else { return };
        let mut holder = db.begin().await.expect("begin");
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
            .bind("noo:self-keys:alice")
            .execute(&mut *holder)
            .await
            .expect("take the lock");

        let pool = db.clone();
        let mut waiting = tokio::spawn(async move { issue(&pool, "alice", Some("laptop")).await });
        let early = tokio::time::timeout(std::time::Duration::from_millis(500), &mut waiting).await;
        assert!(early.is_err(), "alice's issue must wait for alice's lock, it finished: {early:?}");
        assert_eq!(own_count(&db, "alice").await, 0, "nothing is written while it waits");

        // Another account is not held up by alice's lock.
        let other = tokio::time::timeout(std::time::Duration::from_secs(10), issue(&db, "bob", Some("laptop"))).await;
        assert_eq!(other.expect("bob is not blocked"), SelfIssue::Issued { replaced: 0 });

        holder.commit().await.expect("release");
        let done = tokio::time::timeout(std::time::Duration::from_secs(10), waiting).await.expect("finishes once released");
        assert_eq!(done.expect("task"), SelfIssue::Issued { replaced: 0 });
        assert_eq!(own_count(&db, "alice").await, 1);
        drop_scratch(admin, db, "self_key_lock_test").await;
    }

    /// `_` is legal in an account name and is a wildcard in a SQL pattern.
    /// The prefix is compared as text: a row bound to `a_ice` whose consumer
    /// sits under `self:alice:` is not one of `a_ice`'s self keys, so it is
    /// neither counted, listed nor revoked as one.
    #[tokio::test]
    async fn an_underscore_in_an_account_name_matches_only_itself() {
        let Some((admin, db)) = scratch("self_key_wildcard_test").await else { return };
        put_key(&db, "self:a_ice", Some("a_ice"), true).await;
        put_key(&db, "self:a_ice:laptop", Some("a_ice"), true).await;
        // Bound to a_ice, but under a name the pattern `self:a_ice:%` would match.
        put_key(&db, "self:alice:odd", Some("a_ice"), true).await;
        put_key(&db, "self:aXice:odd", Some("a_ice"), true).await;

        assert_eq!(own_count(&db, "a_ice").await, 2);
        let listed: Vec<String> = list(&db, "a_ice").await.expect("list").into_iter().map(|r| r.0).collect();
        assert_eq!(listed.len(), 2, "{listed:?}");
        assert!(listed.iter().all(|c| c == "self:a_ice" || c == "self:a_ice:laptop"), "{listed:?}");

        assert_eq!(revoke_all(&db, "a_ice").await.expect("revoke all"), 2);
        assert_eq!(active_consumers(&db).await, vec!["self:aXice:odd".to_string(), "self:alice:odd".to_string()]);
        drop_scratch(admin, db, "self_key_wildcard_test").await;
    }

    /// Two requests racing for the last slots cannot both take them.
    #[tokio::test]
    async fn concurrent_issues_cannot_exceed_the_cap() {
        let Some((admin, db)) = scratch("self_key_race_test").await else { return };
        let mut tasks = Vec::new();
        for i in 0..30 {
            let db = db.clone();
            tasks.push(tokio::spawn(async move { issue(&db, "alice", Some(&format!("c{i}"))).await }));
        }
        let mut ok = 0;
        for t in tasks {
            if matches!(t.await.unwrap(), SelfIssue::Issued { .. }) {
                ok += 1;
            }
        }
        assert_eq!(ok, LIMIT, "exactly the limit succeeds");
        assert_eq!(own_count(&db, "alice").await, LIMIT);
        drop_scratch(admin, db, "self_key_race_test").await;
    }

    /// The count and the revokes see this account's rows and no others: not an
    /// account whose name is a prefix of ours (or ours of theirs), not a row
    /// bound to someone else under our consumer name, not inactive rows, and
    /// not a name `_` or `%` could widen into.
    #[tokio::test]
    async fn the_count_and_the_revokes_only_see_the_callers_own_rows() {
        let Some((admin, db)) = scratch("self_key_scope_test").await else { return };
        // alice's own
        put_key(&db, "self:alice", Some("alice"), true).await;
        put_key(&db, "self:alice:laptop", Some("alice"), true).await;
        put_key(&db, "self:alice:desktop", Some("alice"), true).await;
        put_key(&db, "self:alice:old", Some("alice"), false).await;
        // neighbours whose names share a prefix with hers
        put_key(&db, "self:al", Some("al"), true).await;
        put_key(&db, "self:al:laptop", Some("al"), true).await;
        put_key(&db, "self:alice.b", Some("alice.b"), true).await;
        put_key(&db, "self:alice.b:laptop", Some("alice.b"), true).await;
        put_key(&db, "self:alicex", Some("alicex"), true).await;
        put_key(&db, "self:alicex:laptop", Some("alicex"), true).await;
        put_key(&db, "self:a_ice", Some("a_ice"), true).await;
        put_key(&db, "self:a_ice:laptop", Some("a_ice"), true).await;
        // a row in alice's namespace that is bound to somebody else, or to nobody
        put_key(&db, "self:alice:foreign", Some("bob"), true).await;
        put_key(&db, "self:alice:unbound", None, true).await;

        assert_eq!(own_count(&db, "alice").await, 3, "unnamed + two named, active, hers");
        assert_eq!(own_count(&db, "al").await, 2);
        assert_eq!(own_count(&db, "alice.b").await, 2);
        assert_eq!(own_count(&db, "a_ice").await, 2, "'_' is not a wildcard: alice's rows are not a_ice's");
        assert_eq!(own_count(&db, "alic%").await, 0, "'%' is not a wildcard");
        assert_eq!(own_count(&db, "bob").await, 0, "a row under another's consumer is not bob's by name alone");
        let listed: Vec<String> = list(&db, "alice").await.unwrap().into_iter().map(|r| r.0).collect();
        assert_eq!(listed.len(), 3);
        assert!(listed.iter().all(|c| c == "self:alice" || c.starts_with("self:alice:")));

        // revoke ONE name: only that row.
        assert_eq!(revoke_one(&db, "alice", "self:alice:laptop").await.unwrap(), 1);
        assert_eq!(own_count(&db, "alice").await, 2);
        // the unnamed key only.
        assert_eq!(revoke_one(&db, "alice", "self:alice").await.unwrap(), 1);
        assert_eq!(own_count(&db, "alice").await, 1);
        // a name that is not hers revokes nothing of anyone else's.
        assert_eq!(revoke_one(&db, "alice", "self:alice:foreign").await.unwrap(), 0, "bound to bob: not alice's to revoke");

        // rotating a name does not reach a row bound to somebody else either.
        assert_eq!(issue(&db, "alice", Some("foreign")).await, SelfIssue::Issued { replaced: 0 });
        assert!(active_consumers(&db).await.contains(&"self:alice:unbound".to_string()));

        // revoke ALL: every one of hers, none of the neighbours'.
        put_key(&db, "self:alice:again", Some("alice"), true).await;
        assert_eq!(revoke_all(&db, "alice").await.unwrap(), 3, "desktop, again and the new foreign");
        assert_eq!(own_count(&db, "alice").await, 0);
        assert_eq!(
            active_consumers(&db).await,
            vec![
                "self:a_ice",
                "self:a_ice:laptop",
                "self:al",
                "self:al:laptop",
                "self:alice.b",
                "self:alice.b:laptop",
                "self:alice:foreign",
                "self:alice:unbound",
                "self:alicex",
                "self:alicex:laptop",
            ]
        );
        drop_scratch(admin, db, "self_key_scope_test").await;
    }
}
