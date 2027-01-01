// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! The SQL of batch chat inference (`noo_inference_batches` and
//! `noo_inference_batch_items`): the store `inference_batch.rs` runs on.
//! Every terminal write is conditional on the item or batch still being live.

use serde_json::Value;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::inference_batch::{
    Caller, Ended, Refusal, SubmitSpec, Who, MAX_LIVE_BATCHES_PER_OWNER, MAX_QUEUED_ITEMS_PER_OWNER, RESULT_TTL, STALE_HEARTBEAT_SECS,
};


/// A batch row.
#[derive(Clone, Debug)]
pub struct BatchRow {
    pub batch_id: Uuid,
    pub status: String,
    pub defaults: Value,
    pub total: i32,
    pub done: i32,
    pub failed: i32,
    pub cancelled: i32,
    pub cancel_requested: bool,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub deadline_at: chrono::DateTime<chrono::Utc>,
    pub expires_at: chrono::DateTime<chrono::Utc>,
    pub finished_at: Option<chrono::DateTime<chrono::Utc>>,
}

const BATCH_COLS: &str = "batch_id, status, defaults, total, done, failed, cancelled, cancel_requested, created_at, deadline_at, expires_at, finished_at";

impl BatchRow {
    fn from_row(r: &sqlx::postgres::PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            batch_id: r.try_get("batch_id")?,
            status: r.try_get("status")?,
            defaults: r.try_get("defaults")?,
            total: r.try_get("total")?,
            done: r.try_get("done")?,
            failed: r.try_get("failed")?,
            cancelled: r.try_get("cancelled")?,
            cancel_requested: r.try_get("cancel_requested")?,
            created_at: r.try_get("created_at")?,
            deadline_at: r.try_get("deadline_at")?,
            expires_at: r.try_get("expires_at")?,
            finished_at: r.try_get("finished_at")?,
        })
    }
}

/// An item row.
#[derive(Clone, Debug)]
pub struct ItemRow {
    pub item_id: String,
    pub status: String,
    pub result: Option<Value>,
    pub error: Option<Value>,
    pub finish_reason: Option<String>,
    pub prompt_tokens: Option<i32>,
    pub completion_tokens: Option<i32>,
    pub node_id: Option<String>,
    pub backend: Option<String>,
    pub model: Option<String>,
    pub class: Option<String>,
    pub fallback: bool,
    pub attempts: i32,
    pub queued_ms: Option<i64>,
    pub elapsed_ms: Option<i64>,
}

const ITEM_COLS: &str = "item_id, status, result, error, finish_reason, prompt_tokens, completion_tokens, \
                         node_id, backend, model, class, fallback, attempts, queued_ms, elapsed_ms";

impl ItemRow {
    fn from_row(r: &sqlx::postgres::PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            item_id: r.try_get("item_id")?,
            status: r.try_get("status")?,
            result: r.try_get("result")?,
            error: r.try_get("error")?,
            finish_reason: r.try_get("finish_reason")?,
            prompt_tokens: r.try_get("prompt_tokens")?,
            completion_tokens: r.try_get("completion_tokens")?,
            node_id: r.try_get("node_id")?,
            backend: r.try_get("backend")?,
            model: r.try_get("model")?,
            class: r.try_get("class")?,
            fallback: r.try_get("fallback")?,
            attempts: r.try_get("attempts")?,
            queued_ms: r.try_get("queued_ms")?,
            elapsed_ms: r.try_get("elapsed_ms")?,
        })
    }
}

/// `$2` all, `$3` owner, `$4` consumer, `$5` key id: the visibility rule. The
/// owner must match; a batch with no owner is visible to that service key
/// alone (its name AND its id, so a key re-created under the same name sees
/// nothing of the old one's).
const VISIBLE: &str = "($2::bool OR (owner_uuid IS NOT DISTINCT FROM $3::uuid AND \
    ($3::uuid IS NOT NULL OR (consumer = $4::text AND key_id IS NOT DISTINCT FROM $5::uuid))))";

/// A batch the caller may see, or `None`: the same `None` whether the id
/// is another caller's or never existed.
pub async fn load_visible(db: &PgPool, who: &Who, batch_id: Uuid) -> Result<Option<BatchRow>, sqlx::Error> {
    let sql = format!("SELECT {BATCH_COLS} FROM noo_inference_batches WHERE batch_id = $1 AND {VISIBLE}");
    let row = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(batch_id)
        .bind(who.all)
        .bind(who.owner)
        .bind(who.consumer.as_deref())
        .bind(who.key_id)
        .fetch_optional(db)
        .await?;
    row.as_ref().map(BatchRow::from_row).transpose()
}

/// `(queued, running)` item counts of a batch.
pub async fn live_counts(db: &PgPool, batch_id: Uuid) -> Result<(i64, i64), sqlx::Error> {
    let rows: Vec<(String, i64)> =
        sqlx::query_as("SELECT status, count(*)::bigint FROM noo_inference_batch_items WHERE batch_id = $1 GROUP BY status")
            .bind(batch_id)
            .fetch_all(db)
            .await?;
    let n = |s: &str| rows.iter().find(|(k, _)| k == s).map(|(_, c)| *c).unwrap_or(0);
    Ok((n("queued"), n("running")))
}

/// A window of a batch's items in submit order (`seq`).
pub async fn load_items(db: &PgPool, batch_id: Uuid, limit: i64, offset: i64) -> Result<Vec<ItemRow>, sqlx::Error> {
    let sql = format!("SELECT {ITEM_COLS} FROM noo_inference_batch_items WHERE batch_id = $1 ORDER BY seq LIMIT $2 OFFSET $3");
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(batch_id).bind(limit).bind(offset).fetch_all(db).await?;
    rows.iter().map(ItemRow::from_row).collect()
}

/// `(status, ended items)` of a batch, for the long poll; `None` when gone.
pub async fn progress(db: &PgPool, batch_id: Uuid) -> Result<Option<(String, i64)>, sqlx::Error> {
    let row: Option<(String, i32, i32, i32)> =
        sqlx::query_as("SELECT status, done, failed, cancelled FROM noo_inference_batches WHERE batch_id = $1")
            .bind(batch_id)
            .fetch_optional(db)
            .await?;
    Ok(row.map(|(s, d, f, c)| (s, i64::from(d) + i64::from(f) + i64::from(c))))
}

pub enum Inserted {
    New(Uuid),
    Replay(Uuid),
    Refused(Refusal),
}

/// The same-owner match for the counting and idempotency queries
/// (`$1` owner, `$2` consumer, `$3` key id).
const SAME_OWNER: &str =
    "owner_uuid IS NOT DISTINCT FROM $1::uuid AND ($1::uuid IS NOT NULL OR (consumer = $2::text AND key_id IS NOT DISTINCT FROM $3::uuid))";

async fn replay_of(db: &PgPool, caller: &Caller, key: &str) -> Result<Option<Uuid>, sqlx::Error> {
    let sql = format!(
        "SELECT batch_id FROM noo_inference_batches WHERE {SAME_OWNER} AND idempotency_key = $4 \
         AND created_at > now() - interval '24 hours'"
    );
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(caller.owner_uuid)
        .bind(caller.consumer.as_deref())
        .bind(caller.key_id)
        .bind(key)
        .fetch_optional(db)
        .await
}

/// Count the owner's live batches and unended items, refuse past the
/// caps, and insert the batch with its items: one transaction under a
/// per-owner advisory lock, so concurrent submits cannot all read "3 of 4".
/// The same Idempotency-Key from the same owner within 24 h returns the
/// batch it made.
pub async fn insert_batch(db: &PgPool, caller: &Caller, spec: &SubmitSpec, idem: Option<&str>, instance: &str) -> Result<Inserted, sqlx::Error> {
    let mut tx = db.begin().await?;
    // The lock an erase of this account holds for its whole transaction: a
    // submit waits for it, so none slips past an erase that keeps the account.
    if let Some(owner) = caller.owner_uuid {
        crate::ops::lock_owner(&mut tx, owner).await?;
    }
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtext($1))")
        .bind(format!("noo:inference-batch:{}", caller.owner_key))
        .fetch_one(&mut *tx)
        .await?;
    if !locked {
        return Ok(Inserted::Refused(
            Refusal::new(429, "submit_contended", "another submit for this account is in progress; retry in a moment").with_retry_after(1),
        ));
    }
    if let Some(k) = idem {
        // A key older than the window is free again.
        let clear = format!(
            "UPDATE noo_inference_batches SET idempotency_key = NULL WHERE {SAME_OWNER} AND idempotency_key = $4 \
             AND created_at <= now() - interval '24 hours'"
        );
        sqlx::query(sqlx::AssertSqlSafe(clear))
            .bind(caller.owner_uuid)
            .bind(caller.consumer.as_deref())
            .bind(caller.key_id)
            .bind(k)
            .execute(&mut *tx)
            .await?;
        let sql = format!(
            "SELECT batch_id FROM noo_inference_batches WHERE {SAME_OWNER} AND idempotency_key = $4 \
             AND created_at > now() - interval '24 hours'"
        );
        let found: Option<Uuid> = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .bind(caller.owner_uuid)
            .bind(caller.consumer.as_deref())
            .bind(caller.key_id)
            .bind(k)
            .fetch_optional(&mut *tx)
            .await?;
        if let Some(id) = found {
            return Ok(Inserted::Replay(id));
        }
    }
    let count_sql = format!(
        "SELECT count(*)::bigint, COALESCE(sum(total - done - failed - cancelled), 0)::bigint FROM noo_inference_batches \
         WHERE {SAME_OWNER} AND status IN ('queued','running')"
    );
    let (live, unended): (i64, i64) = sqlx::query_as(sqlx::AssertSqlSafe(count_sql))
        .bind(caller.owner_uuid)
        .bind(caller.consumer.as_deref())
        .bind(caller.key_id)
        .fetch_one(&mut *tx)
        .await?;
    if live >= MAX_LIVE_BATCHES_PER_OWNER {
        return Ok(Inserted::Refused(
            Refusal::new(429, "too_many_batches", format!("{live} batches are already running; at most {MAX_LIVE_BATCHES_PER_OWNER} at once"))
                .with_retry_after(30),
        ));
    }
    let n = spec.items.len() as i64;
    if unended + n > MAX_QUEUED_ITEMS_PER_OWNER {
        return Ok(Inserted::Refused(
            Refusal::new(
                429,
                "too_many_queued_items",
                format!("{unended} items are still waiting or running and this batch adds {n}; at most {MAX_QUEUED_ITEMS_PER_OWNER} at once"),
            )
            .with_retry_after(30),
        ));
    }
    let batch_id = Uuid::new_v4();
    let inserted = sqlx::query(
        "INSERT INTO noo_inference_batches (batch_id, owner_uuid, consumer, key_id, defaults, total, idempotency_key, runner_instance, deadline_at, expires_at) \
         VALUES ($1, $2, $3, $9, $4, $5, $6, $7, now() + make_interval(secs => $8), now() + make_interval(secs => $8) + interval '24 hours')",
    )
    .bind(batch_id)
    .bind(caller.owner_uuid)
    .bind(caller.consumer.as_deref())
    .bind(Value::Object(spec.defaults.clone()))
    .bind(spec.items.len() as i32)
    .bind(idem)
    .bind(instance)
    .bind(spec.deadline_secs as f64)
    .bind(caller.key_id)
    .execute(&mut *tx)
    .await;
    match inserted {
        Ok(_) => {}
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() && idem.is_some() => {
            // Another submit with the same key won the race.
            drop(tx);
            return Ok(match replay_of(db, caller, idem.unwrap_or_default()).await? {
                Some(id) => Inserted::Replay(id),
                None => Inserted::Refused(Refusal::new(409, "idempotency_conflict", "the Idempotency-Key is in use; retry")),
            });
        }
        // The account was erased while this submit waited for its lock.
        Err(sqlx::Error::Database(e)) if e.is_foreign_key_violation() => {
            return Ok(Inserted::Refused(Refusal::new(400, "account_not_found", "the account this batch belongs to does not exist")));
        }
        Err(e) => return Err(e),
    }
    let seqs: Vec<i32> = (0..spec.items.len() as i32).collect();
    let ids: Vec<String> = spec.items.iter().map(|i| i.id.clone()).collect();
    let reqs: Vec<String> = spec.items.iter().map(|i| i.own.to_string()).collect();
    sqlx::query(
        "INSERT INTO noo_inference_batch_items (batch_id, seq, item_id, request) \
         SELECT $1, t.seq, t.item_id, t.req::jsonb FROM unnest($2::int4[], $3::text[], $4::text[]) AS t(seq, item_id, req)",
    )
    .bind(batch_id)
    .bind(seqs)
    .bind(ids)
    .bind(reqs)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Inserted::New(batch_id))
}

/// The batch row says the runner has begun.
pub async fn mark_running(db: &PgPool, batch_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE noo_inference_batches SET status = 'running' WHERE batch_id = $1 AND status = 'queued'").bind(batch_id).execute(db).await?;
    Ok(())
}

/// queued -> running for one item; false when it is no longer queued.
pub async fn start_item(db: &PgPool, batch_id: Uuid, seq: i32, queued_ms: i64) -> Result<bool, sqlx::Error> {
    let r = sqlx::query(
        "UPDATE noo_inference_batch_items SET status = 'running', attempts = attempts + 1, queued_ms = COALESCE(queued_ms, $3) \
         WHERE batch_id = $1 AND seq = $2 AND status = 'queued'",
    )
    .bind(batch_id)
    .bind(seq)
    .bind(queued_ms)
    .execute(db)
    .await?;
    Ok(r.rows_affected() > 0)
}

/// running -> queued (a busy answer); false when the item is no longer running.
pub async fn requeue_item(db: &PgPool, batch_id: Uuid, seq: i32) -> Result<bool, sqlx::Error> {
    let r = sqlx::query("UPDATE noo_inference_batch_items SET status = 'queued' WHERE batch_id = $1 AND seq = $2 AND status = 'running'")
        .bind(batch_id)
        .bind(seq)
        .execute(db)
        .await?;
    Ok(r.rows_affected() > 0)
}

const FINALIZE: &str = "UPDATE noo_inference_batches SET \
    status = CASE WHEN cancel_requested AND cancelled > 0 THEN 'cancelled' WHEN failed = 0 AND cancelled = 0 THEN 'completed' ELSE 'partial' END, \
    defaults = '{}'::jsonb, finished_at = now(), expires_at = now() + make_interval(secs => $2) \
    WHERE batch_id = $1 AND status IN ('queued','running') AND done + failed + cancelled >= total";

/// Add to the batch's counters and end it when every item has ended.
async fn settle(tx: &mut sqlx::PgConnection, batch_id: Uuid, done: i32, failed: i32, cancelled: i32) -> Result<bool, sqlx::Error> {
    sqlx::query("UPDATE noo_inference_batches SET done = done + $2, failed = failed + $3, cancelled = cancelled + $4 WHERE batch_id = $1")
        .bind(batch_id)
        .bind(done)
        .bind(failed)
        .bind(cancelled)
        .execute(&mut *tx)
        .await?;
    let ended = sqlx::query(FINALIZE).bind(batch_id).bind(RESULT_TTL.as_secs() as f64).execute(&mut *tx).await?.rows_affected() > 0;
    Ok(ended)
}

/// The terminal write of one item. Conditional on the item still being
/// live, so a late runner cannot overwrite a cancel; false when it lost.
pub async fn finish_item(db: &PgPool, batch_id: Uuid, seq: i32, end: &Ended) -> Result<bool, sqlx::Error> {
    let mut tx = db.begin().await?;
    let served = end.served.as_ref();
    let r = sqlx::query(
        "UPDATE noo_inference_batch_items SET status = $3, result = $4, error = $5, finish_reason = $6, prompt_tokens = $7, \
         completion_tokens = $8, node_id = $9, backend = $10, model = $11, class = $12, fallback = $13, elapsed_ms = $14, request = NULL \
         WHERE batch_id = $1 AND seq = $2 AND status IN ('queued','running')",
    )
    .bind(batch_id)
    .bind(seq)
    .bind(end.status)
    .bind(end.result.as_ref())
    .bind(end.error.as_ref())
    .bind(end.finish_reason.as_deref())
    .bind(end.prompt_tokens)
    .bind(end.completion_tokens)
    .bind(served.map(|s| s.node.as_str()))
    .bind(served.map(|s| s.backend.as_str()))
    .bind(served.map(|s| s.model.as_str()))
    .bind(served.map(|s| s.class.as_str()))
    .bind(served.is_some_and(|s| s.fallback))
    .bind(end.elapsed_ms)
    .execute(&mut *tx)
    .await?;
    if r.rows_affected() == 0 {
        tx.rollback().await?;
        return Ok(false);
    }
    let (done, failed) = if end.status == "done" { (1, 0) } else { (0, 1) };
    settle(&mut tx, batch_id, done, failed, 0).await?;
    tx.commit().await?;
    Ok(true)
}

/// End every live item of a batch (or just `seqs`) with one status and
/// error: a cancel, a deadline, a lost runner. Returns how many ended.
pub async fn end_live_items(db: &PgPool, batch_id: Uuid, status: &str, error: &Value, seqs: Option<&[i32]>) -> Result<u64, sqlx::Error> {
    let mut tx = db.begin().await?;
    let r = sqlx::query(
        "UPDATE noo_inference_batch_items SET status = $2, error = $3, request = NULL \
         WHERE batch_id = $1 AND status IN ('queued','running') AND ($4::int4[] IS NULL OR seq = ANY($4))",
    )
    .bind(batch_id)
    .bind(status)
    .bind(error)
    .bind(seqs)
    .execute(&mut *tx)
    .await?;
    let n = r.rows_affected();
    if n > 0 {
        let (failed, cancelled) = if status == "cancelled" { (0, n as i32) } else { (n as i32, 0) };
        settle(&mut tx, batch_id, 0, failed, cancelled).await?;
    }
    tx.commit().await?;
    Ok(n)
}

/// Ask for a cancel: the runner reads the flag on its next tick.
pub async fn request_cancel(db: &PgPool, batch_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE noo_inference_batches SET cancel_requested = true WHERE batch_id = $1 AND status IN ('queued','running')")
        .bind(batch_id)
        .execute(db)
        .await?;
    Ok(())
}

/// Of `ids` (a runner's live batches): those whose row says cancel, has
/// ended, or is gone (an erase).
pub async fn gone_or_cancelled(db: &PgPool, ids: &[Uuid]) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT x FROM unnest($1::uuid[]) AS x WHERE NOT EXISTS (SELECT 1 FROM noo_inference_batches b \
         WHERE b.batch_id = x AND NOT b.cancel_requested AND b.status IN ('queued','running'))",
    )
    .bind(ids)
    .fetch_all(db)
    .await
}

pub async fn heartbeat(db: &PgPool, ids: &[Uuid]) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE noo_inference_batches SET heartbeat_at = now() WHERE batch_id = ANY($1) AND status IN ('queued','running')")
        .bind(ids)
        .execute(db)
        .await?;
    Ok(())
}

/// Live batches of `instance` created before `before` (the boot reconcile).
pub async fn live_of_instance(db: &PgPool, instance: &str, before: chrono::DateTime<chrono::Utc>) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT batch_id FROM noo_inference_batches WHERE status IN ('queued','running') AND runner_instance = $1 AND created_at < $2",
    )
    .bind(instance)
    .bind(before)
    .fetch_all(db)
    .await
}

/// Live batches whose runner stopped reporting.
pub async fn live_stale(db: &PgPool) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT batch_id FROM noo_inference_batches WHERE status IN ('queued','running') \
         AND heartbeat_at < now() - make_interval(secs => $1)",
    )
    .bind(STALE_HEARTBEAT_SECS)
    .fetch_all(db)
    .await
}

/// The live batches of an account (an erase stops them first).
pub async fn live_of_account(db: &PgPool, username: &str) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT batch_id FROM noo_inference_batches WHERE status IN ('queued','running') \
         AND owner_uuid = (SELECT user_uuid FROM noo_users WHERE username = $1)",
    )
    .bind(username)
    .fetch_all(db)
    .await
}

/// Past the TTL a finished batch's payloads are cleared and the batch is
/// `expired` (its id still answers); a day later the tombstone goes.
/// Returns `(expired, purged)`.
pub async fn expire(db: &PgPool) -> Result<(u64, u64), sqlx::Error> {
    let mut tx = db.begin().await?;
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "UPDATE noo_inference_batches SET status = 'expired', idempotency_key = NULL, defaults = '{}'::jsonb \
         WHERE status IN ('completed','partial','cancelled') AND expires_at < now() RETURNING batch_id",
    )
    .fetch_all(&mut *tx)
    .await?;
    if !ids.is_empty() {
        sqlx::query("UPDATE noo_inference_batch_items SET request = NULL, result = NULL, error = NULL WHERE batch_id = ANY($1)")
            .bind(&ids)
            .execute(&mut *tx)
            .await?;
    }
    let purged = sqlx::query("DELETE FROM noo_inference_batches WHERE status = 'expired' AND expires_at < now() - interval '1 day'")
        .execute(&mut *tx)
        .await?
        .rows_affected();
    tx.commit().await?;
    Ok((ids.len() as u64, purged))
}

/// Whether the service key is still active, unexpired and holds scope `chat`.
pub async fn key_may_chat(db: &PgPool, key_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM noo_service_keys WHERE id = $1 AND active AND (expires_at IS NULL OR expires_at > now()) \
         AND scopes @> '[\"chat\"]'::jsonb)",
    )
    .bind(key_id)
    .fetch_one(db)
    .await
}

/// An account's `(username, role, scopes)` while it is enabled; `None` when it
/// is gone or disabled.
pub async fn enabled_account(db: &PgPool, user_uuid: Uuid) -> Result<Option<(String, String, Vec<String>)>, sqlx::Error> {
    let row: Option<(String, String, Value)> =
        sqlx::query_as("SELECT username, role, scopes FROM noo_users WHERE user_uuid = $1 AND disabled = false").bind(user_uuid).fetch_optional(db).await?;
    Ok(row.map(|(u, r, sc)| {
        let scopes = sc.as_array().map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect()).unwrap_or_default();
        (u, r, scopes)
    }))
}

/// Test support: every audited service-key call of `consumer`, each row whole
/// as JSON text.
#[cfg(test)]
pub async fn external_request_rows(db: &PgPool, consumer: &str) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT to_jsonb(r)::text FROM noo_external_requests r WHERE consumer = $1").bind(consumer).fetch_all(db).await
}

/// Test support: a service key row with `scopes`.
#[cfg(test)]
pub async fn insert_test_key(db: &PgPool, id: Uuid, consumer: &str, key_hash: &str, scopes: &[&str]) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO noo_service_keys (id, consumer, key_hash, scopes, active) VALUES ($1, $2, $3, $4, true)")
        .bind(id)
        .bind(consumer)
        .bind(key_hash)
        .bind(serde_json::json!(scopes))
        .execute(db)
        .await?;
    Ok(())
}
