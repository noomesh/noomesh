// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Request traces — `noo_request_trace` (i359). One row per request the
//! gateway served: metadata and sizes, never text. Written by
//! `crate::request_trace` when a request ends, pruned by its daily loop.
//!
//! Runtime queries, not `query!`: the table postdates the offline cache, as
//! `noo_token_usage`'s writer does.

use crate::request_trace::SummaryRow;

/// The account a row's actor belongs to: a connection login
/// (`alice/laptop`) is the account `alice`'s. None for a non-person caller.
pub fn account_for<'a>(actor: Option<&'a str>, actor_kind: Option<&str>) -> Option<&'a str> {
    match (actor, actor_kind) {
        (Some(a), Some("user")) => Some(crate::auth::account_of(a)),
        _ => None,
    }
}

/// Insert one row. The account is resolved by name IN the insert, as the
/// usage writer does: the ACCOUNT of a connection login, so its rows carry
/// the account's `user_uuid` and an erase finds them. A name with no account
/// (a service key, an internal caller) stores NULL rather than a made-up
/// identity.
pub async fn insert(db: &sqlx::PgPool, row: &SummaryRow) -> Result<(), sqlx::Error> {
    let s = &row.summary;
    let username = account_for(s.actor.as_deref(), s.actor_kind.as_deref());
    sqlx::query(
        "INSERT INTO noo_request_trace
             (trace_id, method, route, status, duration_ms, user_uuid, actor, actor_kind,
              model, backend, node_id, prompt_tokens, completion_tokens, span_count,
              request_bytes, response_bytes, ttft_ms, queue_wait_ms, cached_prompt_tokens)
         VALUES ($1, $2, $3, $4, $5,
                 (SELECT u.user_uuid FROM noo_users u WHERE u.username = $6),
                 $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)",
    )
    .bind(&row.trace_id)
    .bind(&row.method)
    .bind(&row.route)
    .bind(row.status)
    .bind(row.duration_ms)
    .bind(username)
    .bind(s.actor.as_deref())
    .bind(s.actor_kind.as_deref())
    .bind(s.model.as_deref())
    .bind(s.backend.as_deref())
    .bind(s.node.as_deref())
    .bind(s.prompt_tokens)
    .bind(s.completion_tokens)
    .bind(row.span_count)
    .bind(row.request_bytes)
    .bind(row.response_bytes)
    .bind(s.ttft_ms)
    .bind(s.queue_wait_ms)
    .bind(s.cached_prompt_tokens)
    .execute(db)
    .await
    .map(|_| ())
}

/// Delete every row older than `keep_days`; the number deleted.
pub async fn prune(db: &sqlx::PgPool, keep_days: i64) -> Result<u64, sqlx::Error> {
    let res = sqlx::query("DELETE FROM noo_request_trace WHERE at < now() - ($1::bigint * interval '1 day')")
        .bind(keep_days)
        .execute(db)
        .await?;
    Ok(res.rows_affected())
}

/// What `/api/traces/requests` filters on. `None` = no filter.
pub struct Filter<'a> {
    pub hours: i64,
    pub route: Option<&'a str>,
    pub model: Option<&'a str>,
    pub node: Option<&'a str>,
    pub actor: Option<&'a str>,
    pub min_status: Option<i32>,
    pub min_ms: Option<i64>,
    pub limit: i64,
}

/// Recent rows, newest first.
pub async fn recent(db: &sqlx::PgPool, f: &Filter<'_>) -> Result<Vec<sqlx::postgres::PgRow>, sqlx::Error> {
    sqlx::query(
        "SELECT at, trace_id, method, route, status, duration_ms, actor, actor_kind, model, backend, node_id,
                prompt_tokens, completion_tokens, span_count, request_bytes, response_bytes,
                ttft_ms, queue_wait_ms, cached_prompt_tokens
           FROM noo_request_trace
          WHERE at > now() - ($1::bigint * interval '1 hour')
            AND ($2::text IS NULL OR route = $2)
            AND ($3::text IS NULL OR model = $3)
            AND ($4::text IS NULL OR node_id = $4)
            AND ($5::text IS NULL OR split_part(actor, '/', 1) = $5 OR actor = $5)
            AND ($6::int IS NULL OR status >= $6)
            AND ($7::bigint IS NULL OR duration_ms >= $7)
          ORDER BY at DESC
          LIMIT $8",
    )
    .bind(f.hours)
    .bind(f.route)
    .bind(f.model)
    .bind(f.node)
    .bind(f.actor)
    .bind(f.min_status)
    .bind(f.min_ms)
    .bind(f.limit)
    .fetch_all(db)
    .await
}

/// Comparable work on a concrete replica. No caller or request text.
pub(crate) struct ReplicaSample {
    pub node: String,
    pub backend: String,
    pub model: String,
    pub ms: i64,
    pub prompt: i64,
    pub completion: i64,
}

/// Bound both the lookback and cache size. A dropped stream without usage
/// cannot teach the router that a backend finishes unusually quickly.
pub(crate) async fn replica_samples(db: &sqlx::PgPool) -> Result<Vec<ReplicaSample>, sqlx::Error> {
    type Row = (String, String, String, i64, i64, i64);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT node_id, backend, lower(model),
                percentile_disc(0.5) WITHIN GROUP (ORDER BY duration_ms)::bigint,
                percentile_disc(0.5) WITHIN GROUP (ORDER BY prompt_tokens)::bigint,
                percentile_disc(0.5) WITHIN GROUP (ORDER BY completion_tokens)::bigint
           FROM noo_request_trace
          WHERE at > now() - interval '10 minutes'
            AND route IN ('/v1/chat/completions', '/api/external/chat/completions', '/api/inference')
            AND status = 200 AND duration_ms > 0 AND prompt_tokens > 0 AND completion_tokens > 0
            AND node_id IS NOT NULL AND backend IS NOT NULL AND model <> ''
          GROUP BY 1, 2, 3
         HAVING count(*) >= 8 AND max(at) > now() - interval '2 minutes'
          ORDER BY max(at) DESC LIMIT 512",
    )
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().map(|(node, backend, model, ms, prompt, completion)| {
        ReplicaSample { node, backend, model, ms, prompt, completion }
    }).collect())
}

/// The chat routes' recent p50 duration per (node, backend), for the
/// interactive expected-wait rule (coordinator::expected_wait): successful
/// answers in the last `minutes`, with at least `min_samples` each.
pub async fn chat_p50_by_node_backend(
    db: &sqlx::PgPool,
    minutes: i64,
    min_samples: i64,
) -> Result<Vec<(String, String, u64)>, sqlx::Error> {
    let rows: Vec<(String, String, f64)> = sqlx::query_as(
        "SELECT node_id, backend,
                percentile_cont(0.5) WITHIN GROUP (ORDER BY duration_ms)::float8
           FROM noo_request_trace
          WHERE at > now() - ($1::bigint * interval '1 minute')
            AND route IN ('/v1/chat/completions', '/api/external/chat/completions', '/api/inference')
            AND status < 400
            AND node_id IS NOT NULL AND backend IS NOT NULL
          GROUP BY 1, 2
         HAVING count(*) >= $2",
    )
    .bind(minutes)
    .bind(min_samples)
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().map(|(n, b, p)| (n, b, p.max(0.0) as u64)).collect())
}

/// The window grouped by `col`, busiest first. One literal statement per
/// grouping (sqlx takes a `&'static str`, and a column name is never built
/// from text); `col` is one of `routes::traces::GROUP_BY`'s columns, and any
/// other value is refused here too.
pub async fn grouped(
    db: &sqlx::PgPool,
    col: &'static str,
    hours: i64,
    route: Option<&str>,
) -> Result<Vec<sqlx::postgres::PgRow>, sqlx::Error> {
    macro_rules! by {
        ($col:literal) => {
            concat!(
                "SELECT ", $col, " AS key, count(*)::bigint AS requests,
                        count(*) FILTER (WHERE status >= 500)::bigint AS errors,
                        percentile_cont(0.5) WITHIN GROUP (ORDER BY duration_ms)::float8 AS p50_ms,
                        percentile_cont(0.95) WITHIN GROUP (ORDER BY duration_ms)::float8 AS p95_ms,
                        max(duration_ms)::bigint AS max_ms,
                        -- NULL (no content frame) is left out, never counted as 0.
                        count(ttft_ms)::bigint AS ttft_count,
                        percentile_cont(0.5) WITHIN GROUP (ORDER BY ttft_ms)::float8 AS p50_ttft_ms,
                        percentile_cont(0.95) WITHIN GROUP (ORDER BY ttft_ms)::float8 AS p95_ttft_ms,
                        count(queue_wait_ms)::bigint AS queued_count,
                        percentile_cont(0.5) WITHIN GROUP (ORDER BY queue_wait_ms)::float8 AS p50_queue_wait_ms,
                        COALESCE(sum(prompt_tokens), 0)::bigint AS prompt_tokens,
                        COALESCE(sum(completion_tokens), 0)::bigint AS completion_tokens,
                        -- NULL when no request in the group reported it, never 0.
                        sum(cached_prompt_tokens)::bigint AS cached_prompt_tokens
                   FROM noo_request_trace
                  WHERE at > now() - ($1::bigint * interval '1 hour')
                    AND ($2::text IS NULL OR route = $2)
                  GROUP BY 1
                  ORDER BY 2 DESC
                  LIMIT 200"
            )
        };
    }
    let sql: &'static str = match col {
        "route" => by!("route"),
        "model" => by!("model"),
        "node_id" => by!("node_id"),
        "backend" => by!("backend"),
        "actor" => by!("actor"),
        other => return Err(sqlx::Error::Protocol(format!("not a grouping column: {other}"))),
    };
    sqlx::query(sql).bind(hours).bind(route).fetch_all(db).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn replica_history_needs_fresh_successful_completions_for_the_same_model() {
        let _serial = crate::ops::tests::DB_LOCK.lock().await;
        let Some(db) = crate::ops::tests::scratch("pool_history").await else { return };
        sqlx::query(
            "INSERT INTO noo_request_trace
             (trace_id, method, route, status, duration_ms, backend, node_id, model, at, prompt_tokens, completion_tokens)
             SELECT i::text, 'POST', '/v1/chat/completions',
                    CASE WHEN i = 9 THEN 503 ELSE 200 END, i * 100, 'engine', 'node-a',
                    CASE WHEN i = 8 THEN 'another' ELSE 'Main' END,
                    now() - CASE WHEN i = 10 THEN interval '11 minutes' ELSE interval '0' END,
                    500, CASE WHEN i = 11 THEN 0 ELSE 40 END
               FROM generate_series(1, 11) AS i",
        ).execute(&db).await.unwrap();
        assert!(replica_samples(&db).await.unwrap().is_empty());
        sqlx::query("UPDATE noo_request_trace SET model = 'main' WHERE model = 'another'").execute(&db).await.unwrap();
        let samples = replica_samples(&db).await.unwrap();
        assert_eq!(samples.len(), 1);
        assert_eq!((samples[0].ms, samples[0].prompt, samples[0].completion), (400, 500, 40));
        sqlx::query("UPDATE noo_request_trace SET at = now() - interval '4 minutes'").execute(&db).await.unwrap();
        assert!(replica_samples(&db).await.unwrap().is_empty());
    }

    // Test-only readers and the erase runner: inside the test module, so the
    // gateway binary carries no helper that executes a caller's SQL string.
    /// Every row's actor, sorted. For the erase test; operators read rows
    /// through `routes::traces`.
    async fn actors(db: &sqlx::PgPool) -> Result<Vec<String>, sqlx::Error> {
        sqlx::query_scalar("SELECT actor FROM noo_request_trace WHERE actor IS NOT NULL ORDER BY 1").fetch_all(db).await
    }

    /// The account `user_uuid` a row with this exact actor resolved to.
    async fn user_uuid_of(db: &sqlx::PgPool, actor: &str) -> Result<Option<uuid::Uuid>, sqlx::Error> {
        sqlx::query_scalar("SELECT user_uuid FROM noo_request_trace WHERE actor = $1 LIMIT 1").bind(actor).fetch_one(db).await
    }

    /// Run one erase store's archive and delete statements for `username`.
    async fn run_erase_statements(
        db: &sqlx::PgPool,
        statements: &(String, String, &'static str),
        username: &str,
    ) -> Result<(), sqlx::Error> {
        let (snapshot, delete, label) = statements;
        sqlx::query(sqlx::AssertSqlSafe(snapshot.as_str()))
            .bind(username)
            .bind(uuid::Uuid::new_v4())
            .bind(*label)
            .execute(db)
            .await?;
        sqlx::query(sqlx::AssertSqlSafe(delete.as_str())).bind(username).execute(db).await?;
        Ok(())
    }


    /// RTBF for request traces against the real table: alice's rows go,
    /// her connection login's included (`alice/laptop`, which used to keep
    /// its rows); bob's, `alice_x`'s and an internal caller's stay.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rtbf_erases_a_users_request_traces_including_her_connection_logins() {
        let _serial = crate::ops::tests::DB_LOCK.lock().await;
        let Some(db) = crate::ops::tests::scratch("rtbf_traces").await else { return };
        use crate::auth::Role;
        for who in ["alice", "bob", "alice_x"] {
            let _ = crate::ops::tests::account(&db, who, Role::User).await;
        }
        let row = |actor: &str, kind: &str| SummaryRow {
            trace_id: format!("{:032x}", actor.len()),
            method: "POST".into(),
            route: "/v1/chat/completions".into(),
            status: 200,
            duration_ms: 1,
            summary: crate::request_trace::Summary {
                actor: Some(actor.into()),
                actor_kind: Some(kind.into()),
                ..Default::default()
            },
            span_count: 1,
            request_bytes: None,
            response_bytes: None,
        };
        for (actor, kind) in [("alice", "user"), ("alice/laptop", "user"), ("bob", "user"), ("alice_x", "user"), ("internal:cluster:worker", "internal")] {
            insert(&db, &row(actor, kind)).await.unwrap();
        }
        assert!(user_uuid_of(&db, "alice/laptop").await.unwrap().is_some(), "a connection login's row carries its account's user_uuid");
        let st = crate::routes::users::tests::erase_statements("noo_request_trace").expect("noo_request_trace is an erase target");
        run_erase_statements(&db, &st, "alice").await.unwrap();
        assert_eq!(
            actors(&db).await.unwrap(),
            ["alice_x", "bob", "internal:cluster:worker"],
            "alice's rows are gone, her connection's too, nobody else's"
        );
    }

    #[test]
    fn a_connection_login_resolves_to_its_account() {
        assert_eq!(account_for(Some("alice/laptop"), Some("user")), Some("alice"));
        assert_eq!(account_for(Some("alice"), Some("user")), Some("alice"));
        assert_eq!(account_for(Some("internal:cluster:worker"), Some("internal")), None);
        assert_eq!(account_for(None, Some("user")), None);
    }

    /// TTFT and queue wait reach the real table, a NULL stays NULL, and the
    /// grouped percentiles leave NULLs out instead of counting them as 0.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ttft_nulls_are_kept_and_left_out_of_the_percentiles() {
        let _serial = crate::ops::tests::DB_LOCK.lock().await;
        let Some(db) = crate::ops::tests::scratch("trace_ttft").await else { return };
        let row = |i: usize, ttft: Option<i64>, queued: Option<i64>| SummaryRow {
            trace_id: format!("{i:032x}"),
            method: "POST".into(),
            route: "/api/external/chat/completions".into(),
            status: 200,
            duration_ms: 1000,
            summary: crate::request_trace::Summary { ttft_ms: ttft, queue_wait_ms: queued, ..Default::default() },
            span_count: 1,
            request_bytes: None,
            response_bytes: None,
        };
        for (i, ttft, q) in [(1, Some(100), None), (2, Some(300), Some(50)), (3, None, Some(40_000))] {
            insert(&db, &row(i, ttft, q)).await.unwrap();
        }
        let back: Vec<(Option<i64>, Option<i64>)> =
            sqlx::query_as("SELECT ttft_ms, queue_wait_ms FROM noo_request_trace ORDER BY trace_id").fetch_all(&db).await.unwrap();
        assert_eq!(back, vec![(Some(100), None), (Some(300), Some(50)), (None, Some(40_000))], "NULL is stored as NULL");
        let g = grouped(&db, "route", 1, None).await.unwrap();
        use sqlx::Row;
        let r = &g[0];
        assert_eq!(r.get::<i64, _>("requests"), 3);
        assert_eq!(r.get::<i64, _>("ttft_count"), 2, "the stream with no first token is not counted");
        assert_eq!(r.get::<Option<f64>, _>("p50_ttft_ms"), Some(200.0), "median of 100 and 300; the NULL is not a 0");
        assert_eq!(r.get::<i64, _>("queued_count"), 2);
        assert_eq!(r.get::<Option<f64>, _>("p50_queue_wait_ms"), Some(20_025.0));
    }
}
