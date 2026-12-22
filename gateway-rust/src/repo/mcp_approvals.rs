// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Bridged MCP servers' approved tool lists (`noo_mcp_server_approvals`,
//! migration 130) and the list the doors serve (`noo_mcp_server_tools`).
//!
//! One row per registration that has an approved list: the approved copy,
//! who approved it and when, the list the hosting node last reported, the
//! list held as pending with its digest, and the digest last rejected. A
//! registration with no row has no approved list yet; its first reported
//! list is adopted (`mcp_approval::on_report`). The row goes with the server
//! (`ON DELETE CASCADE`).
//!
//! The decisions are in `mcp_approval`; this module only reads and writes.
//! A report and an upgrade of the same server run one at a time: both lock
//! the server's registry row first ([`lock_server`]).
//!
//! Runtime-checked statements with bound parameters, like `mcp_placements.rs`.

use chrono::{DateTime, Utc};
use serde_json::Value;

/// A server's stored gate.
#[derive(Debug, Clone)]
pub struct ApprovalRow {
    pub approved_tools: Value,
    pub approved_at: DateTime<Utc>,
    pub approved_by: String,
    pub reported_tools: Option<Value>,
    pub pending_tools: Option<Value>,
    pub pending_digest: Option<String>,
    pub pending_since: Option<DateTime<Utc>>,
    pub rejected_digest: Option<String>,
}

type RowTuple = (Value, DateTime<Utc>, String, Option<Value>, Option<Value>, Option<String>, Option<DateTime<Utc>>, Option<String>);

fn from_tuple(t: RowTuple) -> ApprovalRow {
    let (approved_tools, approved_at, approved_by, reported_tools, pending_tools, pending_digest, pending_since, rejected_digest) = t;
    ApprovalRow { approved_tools, approved_at, approved_by, reported_tools, pending_tools, pending_digest, pending_since, rejected_digest }
}

/// Whether `server_id` is placed on `node`: a node reports only for a server
/// it hosts.
pub async fn is_placed(db: impl sqlx::PgExecutor<'_>, server_id: &str, node: &str) -> Result<bool, sqlx::Error> {
    let placed: Option<String> = sqlx::query_scalar("SELECT server_id FROM noo_mcp_server_placements WHERE server_id = $1 AND node_id = $2")
        .bind(server_id)
        .bind(node)
        .fetch_optional(db)
        .await?;
    Ok(placed.is_some())
}

/// Lock the server's registry row for the rest of the transaction. False
/// when there is no such server.
pub async fn lock_server(db: impl sqlx::PgExecutor<'_>, server_id: &str) -> Result<bool, sqlx::Error> {
    let id: Option<String> = sqlx::query_scalar("SELECT id FROM noo_mcp_servers WHERE id = $1 FOR UPDATE")
        .bind(server_id)
        .fetch_optional(db)
        .await?;
    Ok(id.is_some())
}

/// The stored gate of one server, if it has an approved list.
pub async fn get(db: impl sqlx::PgExecutor<'_>, server_id: &str) -> Result<Option<ApprovalRow>, sqlx::Error> {
    let row: Option<RowTuple> = sqlx::query_as(
        "SELECT approved_tools, approved_at, approved_by, reported_tools, pending_tools, pending_digest, pending_since, rejected_digest \
         FROM noo_mcp_server_approvals WHERE server_id = $1",
    )
    .bind(server_id)
    .fetch_optional(db)
    .await?;
    Ok(row.map(from_tuple))
}

/// Every stored gate, by server id, for the registry list.
pub async fn all(db: impl sqlx::PgExecutor<'_>) -> Result<Vec<(String, ApprovalRow)>, sqlx::Error> {
    let rows: Vec<(String, Value, DateTime<Utc>, String, Option<Value>, Option<Value>, Option<String>, Option<DateTime<Utc>>, Option<String>)> =
        sqlx::query_as(
            "SELECT server_id, approved_tools, approved_at, approved_by, reported_tools, pending_tools, pending_digest, pending_since, rejected_digest \
             FROM noo_mcp_server_approvals ORDER BY server_id",
        )
        .fetch_all(db)
        .await?;
    Ok(rows
        .into_iter()
        .map(|(id, a, b, c, d, e, f, g, h)| (id, from_tuple((a, b, c, d, e, f, g, h))))
        .collect())
}

/// The first list of a registration with no approved list. Returns false
/// when a row was already there (another report got in first): nothing is
/// overwritten.
pub async fn insert_first(db: impl sqlx::PgExecutor<'_>, server_id: &str, tools: &Value, by: &str) -> Result<bool, sqlx::Error> {
    let res = sqlx::query(
        "INSERT INTO noo_mcp_server_approvals (server_id, approved_tools, approved_by, reported_tools) \
         VALUES ($1, $2, $3, $2) ON CONFLICT (server_id) DO NOTHING",
    )
    .bind(server_id)
    .bind(tools)
    .bind(by)
    .execute(db)
    .await?;
    Ok(res.rows_affected() == 1)
}

/// Keep the last reported list; the gate is otherwise unchanged.
pub async fn set_reported(db: impl sqlx::PgExecutor<'_>, server_id: &str, reported: &Value) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE noo_mcp_server_approvals SET reported_tools = $2, updated_at = now() WHERE server_id = $1")
        .bind(server_id)
        .bind(reported)
        .execute(db)
        .await
        .map(|_| ())
}

/// Hold the reported list as pending under its digest.
pub async fn raise_pending(db: impl sqlx::PgExecutor<'_>, server_id: &str, reported: &Value, digest: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE noo_mcp_server_approvals SET reported_tools = $2, pending_tools = $2, pending_digest = $3, \
            pending_since = now(), updated_at = now() WHERE server_id = $1",
    )
    .bind(server_id)
    .bind(reported)
    .bind(digest)
    .execute(db)
    .await
    .map(|_| ())
}

/// The pending list (`approved`, in the kept form) becomes the approved list,
/// only while the pending digest is `digest`. Returns false when it was not
/// (nothing changed).
pub async fn adopt_pending(db: impl sqlx::PgExecutor<'_>, server_id: &str, digest: &str, by: &str, approved: &Value) -> Result<bool, sqlx::Error> {
    let res = sqlx::query(
        "UPDATE noo_mcp_server_approvals SET approved_tools = $4, approved_at = now(), approved_by = $3, \
            pending_tools = NULL, pending_digest = NULL, pending_since = NULL, rejected_digest = NULL, updated_at = now() \
         WHERE server_id = $1 AND pending_digest = $2 AND pending_tools IS NOT NULL",
    )
    .bind(server_id)
    .bind(digest)
    .bind(by)
    .bind(approved)
    .execute(db)
    .await?;
    Ok(res.rows_affected() == 1)
}

/// The pending list is cleared and its digest kept as rejected, only while
/// its digest is `digest`. Returns false when it was not.
pub async fn reject_pending(db: impl sqlx::PgExecutor<'_>, server_id: &str, digest: &str) -> Result<bool, sqlx::Error> {
    let res = sqlx::query(
        "UPDATE noo_mcp_server_approvals SET rejected_digest = pending_digest, pending_tools = NULL, pending_digest = NULL, \
            pending_since = NULL, updated_at = now() \
         WHERE server_id = $1 AND pending_digest = $2",
    )
    .bind(server_id)
    .bind(digest)
    .execute(db)
    .await?;
    Ok(res.rows_affected() == 1)
}

/// Replace what the doors serve for `server_id` with `tools`, whole. Returns
/// how many tools are served.
pub async fn replace_served(conn: &mut sqlx::PgConnection, server_id: &str, tools: &[crate::mcp_approval::Tool]) -> Result<usize, sqlx::Error> {
    sqlx::query("DELETE FROM noo_mcp_server_tools WHERE server_id = $1").bind(server_id).execute(&mut *conn).await?;
    for t in tools {
        sqlx::query(
            "INSERT INTO noo_mcp_server_tools (server_id, name, description, input_schema, discovered_at) \
             VALUES ($1, $2, $3, $4, now()) \
             ON CONFLICT (server_id, name) DO UPDATE SET description = EXCLUDED.description, \
                 input_schema = EXCLUDED.input_schema, discovered_at = now()",
        )
        .bind(server_id)
        .bind(&t.name)
        .bind(&t.description)
        .bind(&t.input_schema)
        .execute(&mut *conn)
        .await?;
    }
    Ok(tools.len())
}

/// Test support for DSN-gated tests in other modules (the SQL stays in
/// repo/): register a bare `streamable_http` server under `id`, and remove it
/// (its gate, tools and placements go with it) when the test is done.
#[cfg(test)]
pub(crate) async fn register_server_for_test(db: &sqlx::PgPool, id: &str) {
    sqlx::query("INSERT INTO noo_mcp_servers (id, transport, spec) VALUES ($1, 'streamable_http', '{}'::jsonb) ON CONFLICT (id) DO NOTHING")
        .bind(id)
        .execute(db)
        .await
        .expect("a registered server");
}

#[cfg(test)]
pub(crate) async fn forget_server_for_test(db: &sqlx::PgPool, id: &str) {
    sqlx::query("DELETE FROM noo_mcp_servers WHERE id = $1").bind(id).execute(db).await.expect("clean up");
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The statements against the migrated schema (`NOO_TEST_DSN`): a first
    /// list is stored once; a pending list is adopted only under its own
    /// digest, and a confirmation under another digest, or with nothing
    /// pending, changes nothing.
    #[tokio::test]
    async fn a_pending_list_is_adopted_only_under_its_own_digest() {
        let Some(db) = crate::repo::node_model_set_retry::test_pool().await else {
            eprintln!("NOO_TEST_DSN unset: the tool-list approval statements not exercised");
            return;
        };
        let id = format!("rhappr{}", std::process::id());
        register_server_for_test(&db, &id).await;
        let first = serde_json::json!([{"name": "read", "description": "Read", "input_schema": {"type": "object"}}]);
        let pending = serde_json::json!([
            {"name": "read", "description": "Read", "input_schema": {"type": "object"}},
            {"name": "send", "description": "Send", "input_schema": {"type": "object"}}
        ]);
        assert!(insert_first(&db, &id, &first, "first list").await.expect("insert"));
        assert!(!insert_first(&db, &id, &pending, "first list").await.expect("insert"), "a first list is stored once");
        raise_pending(&db, &id, &pending, "sha256:aa").await.expect("raise");

        assert!(!adopt_pending(&db, &id, "sha256:bb", "alice", &pending).await.expect("adopt"), "another digest adopts nothing");
        let row = get(&db, &id).await.expect("get").expect("a row");
        assert_eq!(row.approved_tools, first);
        assert_eq!(row.pending_digest.as_deref(), Some("sha256:aa"));

        assert!(adopt_pending(&db, &id, "sha256:aa", "alice", &pending).await.expect("adopt"));
        let row = get(&db, &id).await.expect("get").expect("a row");
        assert_eq!(row.approved_tools, pending);
        assert_eq!(row.approved_by, "alice");
        assert_eq!(row.pending_digest, None);
        assert!(!adopt_pending(&db, &id, "sha256:aa", "alice", &first).await.expect("adopt"), "nothing pending adopts nothing");
        assert_eq!(get(&db, &id).await.expect("get").expect("a row").approved_tools, pending);

        forget_server_for_test(&db, &id).await;
    }
}
