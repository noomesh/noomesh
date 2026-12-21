// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Bridged MCP server placements: which nodes host a registered server.
//!
//! A change to a server's registration (its spec, kind or enabled flag) or
//! its removal changes what those nodes are asked to run, so the registry
//! routes ask each of them to reconcile at once. A server's removal deletes
//! its placements with it (`ON DELETE CASCADE`), so the nodes are read
//! before the server is deleted.
//!
//! Runtime-checked statements (`query_scalar`), like `settings.rs`.

/// The nodes that hold a placement of `server_id`, in name order. Empty when
/// the server is placed nowhere or does not exist.
pub async fn hosting_nodes(db: &sqlx::PgPool, server_id: &str) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT node_id FROM noo_mcp_server_placements WHERE server_id = $1 ORDER BY node_id")
        .bind(server_id)
        .fetch_all(db)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Against a real catalogue (`NOO_TEST_DSN`, the DSN-gated suite): every
    /// placed node is listed, a node of another server is not, and once the
    /// server is deleted its placements are gone too, which is why a removal
    /// reads the nodes first.
    #[tokio::test]
    async fn the_hosting_nodes_are_the_placed_ones_until_the_server_goes() {
        let Some(db) = crate::repo::node_model_set_retry::test_pool().await else {
            eprintln!("NOO_TEST_DSN unset: MCP hosting nodes not exercised");
            return;
        };
        let pid = std::process::id();
        let id = format!("hosting-{pid}");
        let other = format!("hosting-other-{pid}");
        for s in [&id, &other] {
            sqlx::query("INSERT INTO noo_mcp_servers (id, transport, spec) VALUES ($1, 'streamable_http', '{}'::jsonb)")
                .bind(s)
                .execute(&db)
                .await
                .expect("insert a server");
        }
        for (s, node) in [(&id, "node_b"), (&id, "node_a"), (&other, "node_c")] {
            sqlx::query("INSERT INTO noo_mcp_server_placements (server_id, node_id, desired_state) VALUES ($1, $2, 'running')")
                .bind(s)
                .bind(node)
                .execute(&db)
                .await
                .expect("insert a placement");
        }

        assert_eq!(hosting_nodes(&db, &id).await.unwrap(), vec!["node_a".to_string(), "node_b".to_string()]);
        assert_eq!(hosting_nodes(&db, &other).await.unwrap(), vec!["node_c".to_string()]);
        assert!(hosting_nodes(&db, &format!("absent-{pid}")).await.unwrap().is_empty());

        sqlx::query("DELETE FROM noo_mcp_servers WHERE id = $1").bind(&id).execute(&db).await.expect("delete the server");
        assert!(hosting_nodes(&db, &id).await.unwrap().is_empty(), "a server's removal takes its placements with it");

        let _ = sqlx::query("DELETE FROM noo_mcp_servers WHERE id = $1").bind(&other).execute(&db).await;
    }
}
