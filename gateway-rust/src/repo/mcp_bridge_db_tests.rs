// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! The new SQL against a real catalogue (`NOO_TEST_DSN`, the DSN-gated suite
//! the sqlx-drift job runs on the merge group): migration 129's columns and
//! constraints, the registry row `call` reads, and the call record insert.

use crate::mcp_bridge::{insert_call_row, CallMeta, SERVER_ROW_SQL};
use serde_json::Value;

#[tokio::test]
async fn the_identity_mode_and_the_call_record_round_trip_through_postgres() {
    let Some(dsn) = std::env::var("NOO_TEST_DSN").ok().filter(|v| !v.trim().is_empty()) else {
        eprintln!("NOO_TEST_DSN unset: bridged-server identity storage not exercised");
        return;
    };
    use std::str::FromStr as _;
    let opts = sqlx::postgres::PgConnectOptions::from_str(&dsn).expect("dsn").options([("search_path", "mesh,public")]);
    let admin = sqlx::postgres::PgPoolOptions::new().max_connections(1).connect_with(opts.clone()).await.expect("connect");
    crate::mesh_migrate::apply_baseline(&admin).await.expect("baseline");
    crate::mesh_migrate::apply(&admin).await.expect("migrations");
    let db = sqlx::postgres::PgPoolOptions::new().max_connections(2).connect_with(opts).await.expect("connect");
    let id = format!("srv-idt-{}", std::process::id());

    // A server that names no mode reads `none`; `signed` is stored; the
    // constraint refuses a word that is not one of the three.
    sqlx::query("INSERT INTO noo_mcp_servers (id, transport, spec) VALUES ($1, 'streamable_http', '{}'::jsonb)")
        .bind(&id).execute(&db).await.expect("insert a server");
    sqlx::query("INSERT INTO noo_mcp_server_tools (server_id, name) VALUES ($1, 'render')").bind(&id).execute(&db).await.expect("tool");
    let (_aud, has_tool, mode): (Value, bool, String) =
        sqlx::query_as(SERVER_ROW_SQL).bind(&id).bind("render").fetch_one(&db).await.expect("the row call reads");
    assert!(has_tool);
    assert_eq!(mode, "none");
    sqlx::query("UPDATE noo_mcp_servers SET forward_identity = 'signed' WHERE id = $1").bind(&id).execute(&db).await.expect("signed");
    let (_a, _t, mode): (Value, bool, String) = sqlx::query_as(SERVER_ROW_SQL).bind(&id).bind("render").fetch_one(&db).await.unwrap();
    assert_eq!(mode, "signed");
    assert!(
        sqlx::query("UPDATE noo_mcp_servers SET forward_identity = 'plain' WHERE id = $1").bind(&id).execute(&db).await.is_err(),
        "the constraint refuses an unknown mode"
    );

    // The call record: the audit row carries the request id, door, mode
    // and the asserted account; a repeated request id is refused.
    let meta = CallMeta {
        request_id: uuid::Uuid::new_v4().to_string(),
        door: "user",
        mode: "signed",
        forwarded_sub: Some("alice".into()),
        kid: None,
    };
    insert_call_row(&db, &id, "render", None, true, 7, &meta).await.expect("insert the call row");
    let (rid, door, fmode, sub): (String, String, String, Option<String>) = sqlx::query_as(
        "SELECT request_id::text, door, forward_mode, forwarded_sub FROM noo_mcp_calls WHERE server_id = $1",
    )
    .bind(&id)
    .fetch_one(&db)
    .await
    .expect("read it back");
    assert_eq!((rid.as_str(), door.as_str(), fmode.as_str(), sub.as_deref()), (meta.request_id.as_str(), "user", "signed", Some("alice")));
    assert!(insert_call_row(&db, &id, "render", None, true, 7, &meta).await.is_err(), "one row per request id");
    let none_meta = CallMeta { request_id: uuid::Uuid::new_v4().to_string(), door: "chat", mode: "none", forwarded_sub: None, kid: None };
    insert_call_row(&db, &id, "render", None, false, 1, &none_meta).await.expect("a none-mode row");

    sqlx::query("DELETE FROM noo_mcp_servers WHERE id = $1").bind(&id).execute(&db).await.unwrap();
}
