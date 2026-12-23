// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Background tasks — `noo_tasks`.
//!
//! Single-table statements on the task row: create, state transitions, the
//! loop checkpoint, the token accounting, and the clarification (ask/answer)
//! columns. What stays in `tasks.rs` is the `Task` read model (`SELECT`, a
//! LEFT JOIN to `noo_users` for the owner name, mapped by `row_to_task`) and
//! the statements whose subject is another table (`noo_task_idempotency`,
//! `noo_task_events`, `noo_task_context`, the retention sweep): those name
//! `noo_tasks` only in a sub-select.
//!
//! Every function takes the raw `uuid::Uuid` — parsing the caller's string id
//! (and what a bad one means) is the caller's job. Everything is
//! runtime-checked (`query` / `query_as` / `query_scalar`): statements moved
//! verbatim, and a new `query!` would need the `.sqlx` cache regenerated.
//! Each returns the raw `sqlx::Error`.

use serde_json::Value;
use uuid::Uuid;

/// States in which a task can still be stopped, finished or checkpointed.
/// (Spelled out in each statement below, not interpolated.)
pub const LIVE_STATES: [&str; 3] = ["open", "running", "checkpointed"];

/// A task's state moved: wake the waits on a task (`mcp_user_tasks`' wait
/// re-reads the task itself, so this carries no data). Called after the
/// statement returns; a statement inside a transaction wakes its waiters
/// before the commit, and the wait's fallback tick covers that gap.
fn changed() {
    crate::wait::task_changed().notify_waiters();
}

/// Everything `create` writes. `owner` is a username, resolved to its
/// `user_uuid` inside the statement (`None` = no owner).
pub struct NewTaskRow<'a> {
    pub id: Uuid,
    pub objective: &'a str,
    pub owner: Option<&'a str>,
    pub conversation_id: Uuid,
    pub thread_id: &'a str,
    pub channel: &'a str,
    pub model: Option<&'a str>,
    pub loop_budget: i32,
    pub parent_id: Option<Uuid>,
    pub role: Option<&'a str>,
    pub budget_default: bool,
    pub token_budget: Option<i64>,
    pub created_via: Option<&'a str>,
    /// The perspective snapshot the task was submitted under (i538), as
    /// `perspective::RequesterPerspective` JSON; `None` = the real view.
    pub perspective: Option<Value>,
}

/// Insert a task in state `open`.
pub async fn insert<'e, E>(db: E, t: &NewTaskRow<'_>) -> Result<(), sqlx::Error>
where
    E: sqlx::PgExecutor<'e>,
{
    sqlx::query(
        "INSERT INTO noo_tasks (id, objective, owner_uuid, state, conversation_id, thread_id, channel, model, loop_budget, parent_id, role, budget_default, token_budget, created_via, perspective) \
         VALUES ($1, $2, (SELECT user_uuid FROM noo_users WHERE username = $3), 'open', $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
    )
    .bind(t.id)
    .bind(t.objective)
    .bind(t.owner)
    .bind(t.conversation_id)
    .bind(t.thread_id)
    .bind(t.channel)
    .bind(t.model)
    .bind(t.loop_budget)
    .bind(t.parent_id)
    .bind(t.role)
    .bind(t.budget_default)
    .bind(t.token_budget)
    .bind(t.created_via)
    .bind(&t.perspective)
    .execute(db)
    .await?;
    Ok(())
}

/// Replace a task's loop budget, only while it still carries the default.
pub async fn set_loop_budget_if_default<'e, E>(db: E, id: Uuid, budget: i32) -> Result<(), sqlx::Error>
where
    E: sqlx::PgExecutor<'e>,
{
    sqlx::query("UPDATE noo_tasks SET loop_budget = $2, updated_at = now() WHERE id = $1 AND budget_default")
        .bind(id)
        .bind(budget)
        .execute(db)
        .await?;
    Ok(())
}

/// Ids of `owner`'s unfinished tasks created `via` (an add-on's background work).
pub async fn live_ids_via<'e, E>(db: E, owner: &str, via: &str) -> Result<Vec<Uuid>, sqlx::Error>
where
    E: sqlx::PgExecutor<'e>,
{
    sqlx::query_scalar(
        "SELECT id FROM noo_tasks \
         WHERE owner_uuid = (SELECT user_uuid FROM noo_users WHERE username = $1) AND created_via = $2 \
         AND state IN ('open','running','checkpointed')",
    )
    .bind(owner)
    .bind(via)
    .fetch_all(db)
    .await
}

/// Per node, the live tasks it holds (i227 fix 4): (node, running or
/// checkpointed, open, seconds since the oldest running one's last
/// progress, seconds the oldest open one has waited). Children count; a
/// parked task (`budget_state`) and an aggregation parent (`loop_budget` 0)
/// do not.
pub async fn holds_by_node<'e, E>(db: E) -> Result<Vec<(String, i64, i64, Option<f64>, Option<f64>)>, sqlx::Error>
where
    E: sqlx::PgExecutor<'e>,
{
    sqlx::query_as(
        "SELECT node, \
                COUNT(*) FILTER (WHERE state IN ('running','checkpointed')), \
                COUNT(*) FILTER (WHERE state = 'open'), \
                EXTRACT(EPOCH FROM now() - MIN(COALESCE(last_checkpoint, updated_at)) FILTER (WHERE state IN ('running','checkpointed')))::float8, \
                EXTRACT(EPOCH FROM now() - MIN(updated_at) FILTER (WHERE state = 'open'))::float8 \
         FROM noo_tasks \
         WHERE node IS NOT NULL AND state IN ('open','running','checkpointed') AND budget_state IS NULL AND loop_budget > 0 \
         GROUP BY node",
    )
    .fetch_all(db)
    .await
}

/// Tasks queued for a node's harness (`open`, on a node) longer than
/// `older_than_secs`, oldest first (i227 fix 2). A parked task
/// (`budget_state`) and an aggregation parent (`loop_budget` 0) are not.
pub async fn waiting_ids<'e, E>(db: E, older_than_secs: f64) -> Result<Vec<Uuid>, sqlx::Error>
where
    E: sqlx::PgExecutor<'e>,
{
    sqlx::query_scalar(
        "SELECT id FROM noo_tasks \
         WHERE state = 'open' AND node IS NOT NULL AND budget_state IS NULL AND loop_budget > 0 \
         AND updated_at < now() - make_interval(secs => $1) ORDER BY created_at",
    )
    .bind(older_than_secs)
    .fetch_all(db)
    .await
}

/// Delete a task that never left `open`.
pub async fn delete_if_open<'e, E>(db: E, id: Uuid) -> Result<(), sqlx::Error>
where
    E: sqlx::PgExecutor<'e>,
{
    sqlx::query("DELETE FROM noo_tasks WHERE id = $1 AND state = 'open'").bind(id).execute(db).await?;
    Ok(())
}

/// Move a LIVE task to `open` (queued) or `running`, and set the node when one
/// is given (`None` keeps it). A finished or stopped task is terminal: no
/// statement here moves it again. Returns rows affected (`0` = it was not
/// live, or `state` is not one of the two; ending a task is [`finish`]'s and
/// [`stop_live`]'s).
pub async fn set_state<'e, E>(db: E, id: Uuid, state: &str, node: Option<&str>) -> Result<u64, sqlx::Error>
where
    E: sqlx::PgExecutor<'e>,
{
    let n = sqlx::query(
        "UPDATE noo_tasks SET state = $2, node = COALESCE($3, node), updated_at = now() \
         WHERE id = $1 AND state IN ('open','running','checkpointed') AND $2 IN ('open','running')",
    )
    .bind(id)
    .bind(state)
    .bind(node)
    .execute(db)
    .await?
    .rows_affected();
    changed();
    Ok(n)
}

/// The task's state, `None` when there is no such task.
pub async fn state_of<'e, E>(db: E, id: Uuid) -> Result<Option<String>, sqlx::Error>
where
    E: sqlx::PgExecutor<'e>,
{
    sqlx::query_scalar("SELECT state FROM noo_tasks WHERE id = $1").bind(id).fetch_optional(db).await
}

/// The task's state if (and only if) it is still live.
pub async fn live_state_of<'e, E>(db: E, id: Uuid) -> Result<Option<String>, sqlx::Error>
where
    E: sqlx::PgExecutor<'e>,
{
    sqlx::query_scalar("SELECT state FROM noo_tasks WHERE id = $1 AND state IN ('open','running','checkpointed')")
        .bind(id)
        .fetch_optional(db)
        .await
}

/// `created_via` (`addon:<name>` for a delegated task); `None` for no such
/// task AND for a direct create — no caller distinguishes them.
pub async fn created_via<'e, E>(db: E, id: Uuid) -> Result<Option<String>, sqlx::Error>
where
    E: sqlx::PgExecutor<'e>,
{
    Ok(sqlx::query_scalar::<_, Option<String>>("SELECT created_via FROM noo_tasks WHERE id = $1")
        .bind(id)
        .fetch_optional(db)
        .await?
        .flatten())
}

/// Finish a live task: `done` with `result = text`, or `failed` with
/// `error = text`. Returns rows affected (`0` = it was not live).
pub async fn finish<'e, E>(db: E, id: Uuid, ok: bool, text: &str) -> Result<u64, sqlx::Error>
where
    E: sqlx::PgExecutor<'e>,
{
    let (state, col) = if ok { ("done", "result") } else { ("failed", "error") };
    let n = sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE noo_tasks SET state = $2, {col} = $3, updated_at = now() \
         WHERE id = $1 AND state IN ('open','running','checkpointed')"
    )))
    .bind(id)
    .bind(state)
    .bind(text)
    .execute(db)
    .await?
    .rows_affected();
    changed();
    Ok(n)
}

/// Stop a live task. Returns rows affected (`0` = it was not live).
pub async fn stop_live<'e, E>(db: E, id: Uuid) -> Result<u64, sqlx::Error>
where
    E: sqlx::PgExecutor<'e>,
{
    let n = sqlx::query("UPDATE noo_tasks SET state = 'stopped', updated_at = now() WHERE id = $1 AND state IN ('open','running','checkpointed')")
        .bind(id)
        .execute(db)
        .await?
        .rows_affected();
    changed();
    Ok(n)
}

/// A loop starts on an unparked task between loops: `checkpointed` ->
/// `running`, so `running` means a loop is in flight and `checkpointed`
/// means none is. Returns rows affected (`0` = it was not between loops).
pub async fn start_loop<'e, E>(db: E, id: Uuid) -> Result<u64, sqlx::Error>
where
    E: sqlx::PgExecutor<'e>,
{
    let n = sqlx::query(
        "UPDATE noo_tasks SET state = 'running', updated_at = now() \
         WHERE id = $1 AND state = 'checkpointed' AND budget_state IS NULL",
    )
    .bind(id)
    .execute(db)
    .await?
    .rows_affected();
    changed();
    Ok(n)
}

/// Record a checkpoint: loops so far, the note (kept when `None`), and
/// `running` -> `checkpointed`.
pub async fn checkpoint<'e, E>(db: E, id: Uuid, loops: i32, note: Option<&str>) -> Result<(), sqlx::Error>
where
    E: sqlx::PgExecutor<'e>,
{
    sqlx::query(
        "UPDATE noo_tasks SET loops = $2, last_checkpoint = now(), last_note = COALESCE($3, last_note), \
         state = CASE WHEN state = 'running' THEN 'checkpointed' ELSE state END, updated_at = now() WHERE id = $1",
    )
    .bind(id)
    .bind(loops)
    .bind(note)
    .execute(db)
    .await?;
    changed();
    Ok(())
}

// ── Token accounting ────────────────────────────────────────────────────

/// The accounting UPDATE: one statement, atomic, returning the new total.
pub const ADD_SPENT_SQL: &str =
    "UPDATE noo_tasks SET tokens_spent = tokens_spent + $2, updated_at = now() WHERE id = $1 RETURNING tokens_spent";

/// Add tokens to the task. Returns the new total, `None` for an unknown task.
pub async fn add_spent<'e, E>(db: E, id: Uuid, tokens: i64) -> Result<Option<i64>, sqlx::Error>
where
    E: sqlx::PgExecutor<'e>,
{
    sqlx::query_scalar::<_, i64>(ADD_SPENT_SQL).bind(id).bind(tokens).fetch_optional(db).await
}

/// Change the token cap, nothing else.
pub async fn set_token_budget<'e, E>(db: E, id: Uuid, budget: Option<i64>) -> Result<(), sqlx::Error>
where
    E: sqlx::PgExecutor<'e>,
{
    sqlx::query("UPDATE noo_tasks SET token_budget = $2, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(budget)
        .execute(db)
        .await?;
    Ok(())
}

/// Resume an `exhausted` task, optionally with a new cap: compare-and-set on
/// the parked state, so two resubmits cannot start two runners. Returns rows
/// affected (`0` = it changed under the caller).
pub async fn resume_exhausted<'e, E>(db: E, id: Uuid, new_budget: Option<i64>) -> Result<u64, sqlx::Error>
where
    E: sqlx::PgExecutor<'e>,
{
    Ok(sqlx::query(
        "UPDATE noo_tasks SET token_budget = COALESCE($2, token_budget), budget_state = NULL, updated_at = now() \
         WHERE id = $1 AND budget_state = 'exhausted' AND state IN ('open','running','checkpointed')",
    )
    .bind(id)
    .bind(new_budget)
    .execute(db)
    .await?
    .rows_affected())
}

/// Park a live, unparked task at the boundary: `checkpointed`, `budget_state`
/// set, note recorded. Returns rows affected.
pub async fn park<'e, E>(db: E, id: Uuid, budget_state: &str, note: &str) -> Result<u64, sqlx::Error>
where
    E: sqlx::PgExecutor<'e>,
{
    Ok(sqlx::query(
        "UPDATE noo_tasks SET budget_state = $2, last_note = $3, last_checkpoint = now(), \
         state = CASE WHEN state IN ('open','running') THEN 'checkpointed' ELSE state END, updated_at = now() \
         WHERE id = $1 AND state IN ('open','running','checkpointed') AND budget_state IS NULL",
    )
    .bind(id)
    .bind(budget_state)
    .bind(note)
    .execute(db)
    .await?
    .rows_affected())
}

// ── Clarification (ask / answer) ────────────────────────────────────────

/// The stored clarification JSON, `None` when unset or no such task.
pub async fn clarification<'e, E>(db: E, id: Uuid) -> Result<Option<Value>, sqlx::Error>
where
    E: sqlx::PgExecutor<'e>,
{
    Ok(sqlx::query_scalar::<_, Option<Value>>("SELECT clarification FROM noo_tasks WHERE id = $1")
        .bind(id)
        .fetch_optional(db)
        .await?
        .flatten())
}

/// Hand an ANSWERED clarification over exactly once: clear it and return what
/// it held. `None` when there is nothing answered.
pub async fn take_answered_clarification<'e, E>(db: E, id: Uuid) -> Result<Option<Value>, sqlx::Error>
where
    E: sqlx::PgExecutor<'e>,
{
    sqlx::query_scalar(
        "WITH old AS (SELECT id, clarification FROM noo_tasks WHERE id = $1 FOR UPDATE) \
         UPDATE noo_tasks t SET clarification = NULL FROM old \
         WHERE t.id = old.id AND old.clarification ? 'answer' RETURNING old.clarification",
    )
    .bind(id)
    .fetch_optional(db)
    .await
}

/// Record a question on an unparked live task. NEVER sets `budget_state`:
/// only the boundary parks a task (see [`park`]). Returns rows affected.
pub async fn set_question<'e, E>(db: E, id: Uuid, question: &str) -> Result<u64, sqlx::Error>
where
    E: sqlx::PgExecutor<'e>,
{
    Ok(sqlx::query(
        "UPDATE noo_tasks SET clarification = jsonb_build_object('question', $2::text), last_note = $2, updated_at = now() \
         WHERE id = $1 AND budget_state IS NULL AND state IN ('open','running','checkpointed')",
    )
    .bind(id)
    .bind(question)
    .execute(db)
    .await?
    .rows_affected())
}

/// Record the owner's answer to a parked question and unpark the task.
/// Returns rows affected (`0` = it is not waiting for an answer).
pub async fn set_answer<'e, E>(db: E, id: Uuid, answer: &str) -> Result<u64, sqlx::Error>
where
    E: sqlx::PgExecutor<'e>,
{
    Ok(sqlx::query(
        "UPDATE noo_tasks SET budget_state = NULL, \
         clarification = jsonb_build_object('question', COALESCE(clarification->>'question', last_note, ''), 'answer', $2::text), \
         updated_at = now() WHERE id = $1 AND budget_state = 'awaiting_clarification'",
    )
    .bind(id)
    .bind(answer)
    .execute(db)
    .await?
    .rows_affected())
}

// ── Context revisions ───────────────────────────────────────────────────

/// Lock the task row and read `(state, context_revision)`. Call inside a
/// transaction; `None` when there is no such task.
pub async fn lock_state_and_revision<'e, E>(db: E, id: Uuid) -> Result<Option<(String, i32)>, sqlx::Error>
where
    E: sqlx::PgExecutor<'e>,
{
    sqlx::query_as("SELECT state, context_revision FROM noo_tasks WHERE id = $1 FOR UPDATE")
        .bind(id)
        .fetch_optional(db)
        .await
}

/// Point the task at its newest accepted context revision.
pub async fn set_context_revision<'e, E>(db: E, id: Uuid, revision: i32) -> Result<(), sqlx::Error>
where
    E: sqlx::PgExecutor<'e>,
{
    sqlx::query("UPDATE noo_tasks SET context_revision = $2, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(revision)
        .execute(db)
        .await?;
    Ok(())
}

/// The perspective snapshot a task was submitted under (i538 P1). `None`: no
/// such task; `Some(None)`: submitted without one.
pub async fn perspective<'e, E>(db: E, id: Uuid) -> Result<Option<Option<Value>>, sqlx::Error>
where
    E: sqlx::PgExecutor<'e>,
{
    sqlx::query_scalar("SELECT perspective FROM noo_tasks WHERE id = $1").bind(id).fetch_optional(db).await
}

/// Stop EVERY live task an account owns, in one statement, children included
/// and with no page limit: when it returns there is no queued task of the
/// account left for a freed slot to take. Returns each one stopped as
/// `(id, node, the state it was in)`, read under the row's lock.
pub async fn stop_all_of_owner<'e, E>(db: E, owner: &str) -> Result<Vec<(Uuid, Option<String>, String)>, sqlx::Error>
where
    E: sqlx::PgExecutor<'e>,
{
    let rows = sqlx::query_as::<_, (Uuid, Option<String>, String)>(
        "WITH live AS ( \
             SELECT t.id, t.node, t.state FROM noo_tasks t JOIN noo_users u ON u.user_uuid = t.owner_uuid \
             WHERE u.username = $1 AND t.state IN ('open','running','checkpointed') ORDER BY t.id FOR UPDATE OF t) \
         UPDATE noo_tasks n SET state = 'stopped', updated_at = now() FROM live \
         WHERE n.id = live.id RETURNING n.id, live.node, live.state",
    )
    .bind(owner)
    .fetch_all(db)
    .await?;
    changed();
    Ok(rows)
}

/// Say that a stopped task's loop was cut. Only a task that is
/// `stopped` is written, and once: the same note again changes no row.
/// Returns the rows changed.
pub async fn note_cut<'e, E>(db: E, id: Uuid, note: &str) -> Result<u64, sqlx::Error>
where
    E: sqlx::PgExecutor<'e>,
{
    Ok(sqlx::query("UPDATE noo_tasks SET last_note = $2, updated_at = now() WHERE id = $1 AND state = 'stopped' AND last_note IS DISTINCT FROM $2")
        .bind(id)
        .bind(note)
        .execute(db)
        .await?
        .rows_affected())
}

#[cfg(test)]
mod tests {
    /// Asking must not park the task mid-turn: only the boundary sets
    /// `budget_state` (moved here from `task_budget`'s own source scan when
    /// the statement moved).
    #[test]
    fn asking_never_sets_budget_state() {
        let src = include_str!("tasks.rs");
        let body = &src[src.find("pub async fn set_question<").unwrap()..src.find("pub async fn set_answer<").unwrap()];
        assert!(!body.contains("budget_state = $"), "set_question must not park the task");
    }

    /// Every statement that moves a task's state wakes the waits on tasks.
    #[test]
    fn a_state_change_wakes_the_task_waits() {
        let code = crate::test_src::own_code(include_str!("tasks.rs"));
        for marker in ["pub async fn set_state<", "pub async fn finish<", "pub async fn stop_live<", "pub async fn stop_all_of_owner<", "pub async fn start_loop<", "pub async fn checkpoint<"] {
            assert!(crate::test_src::fn_body(&code, marker).contains("changed();"), "{marker} wakes the waits");
        }
        assert!(crate::test_src::fn_body(&code, "fn changed(").contains("task_changed().notify_waiters()"));
    }

    async fn row_in(db: &sqlx::PgPool, state: &str) -> uuid::Uuid {
        let id = uuid::Uuid::new_v4();
        let row = super::NewTaskRow {
            id, objective: "check the transitions", owner: None, conversation_id: uuid::Uuid::new_v4(), thread_id: "thr_t", channel: "task",
            model: None, loop_budget: 3, parent_id: None, role: None, budget_default: false, token_budget: None, created_via: None, perspective: None,
        };
        super::insert(db, &row).await.expect("insert");
        match state {
            "open" => {}
            "running" => assert_eq!(super::set_state(db, id, "running", None).await.unwrap(), 1),
            "checkpointed" => {
                assert_eq!(super::set_state(db, id, "running", None).await.unwrap(), 1);
                super::checkpoint(db, id, 1, None).await.unwrap();
            }
            "done" => assert_eq!(super::finish(db, id, true, "r").await.unwrap(), 1),
            "failed" => assert_eq!(super::finish(db, id, false, "e").await.unwrap(), 1),
            "stopped" => assert_eq!(super::stop_live(db, id).await.unwrap(), 1),
            other => panic!("no such state {other}"),
        }
        assert_eq!(super::state_of(db, id).await.unwrap().as_deref(), Some(state));
        id
    }

    /// The transition table, against the real schema (skipped without
    /// `NOO_BROKER_TEST_DSN`): every move from every state, allowed or not.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_tasks_state_moves_only_along_allowed_transitions() {
        let _serial = crate::ops::tests::DB_LOCK.lock().await;
        let Some(db) = crate::ops::tests::scratch("task_transitions").await else { return };
        for from in ["open", "running", "checkpointed", "done", "failed", "stopped"] {
            let live = super::LIVE_STATES.contains(&from);
            for to in ["open", "running"] {
                let id = row_in(&db, from).await;
                assert_eq!(super::set_state(&db, id, to, Some("node_a")).await.unwrap(), u64::from(live), "{from} -> {to}");
                assert_eq!(super::state_of(&db, id).await.unwrap().as_deref(), Some(if live { to } else { from }), "{from} -> {to}");
            }
            for to in ["checkpointed", "done", "failed", "stopped"] {
                let id = row_in(&db, from).await;
                assert_eq!(super::set_state(&db, id, to, None).await.unwrap(), 0, "set_state never writes {to}");
            }
            let id = row_in(&db, from).await;
            super::checkpoint(&db, id, 2, Some("n")).await.unwrap();
            assert_eq!(super::state_of(&db, id).await.unwrap().as_deref(), Some(if from == "running" { "checkpointed" } else { from }), "{from}: checkpoint");
            let id = row_in(&db, from).await;
            assert_eq!(super::start_loop(&db, id).await.unwrap(), u64::from(from == "checkpointed"), "{from}: a loop starts");
            let id = row_in(&db, from).await;
            assert_eq!(super::park(&db, id, "exhausted", "n").await.unwrap(), u64::from(live), "{from}: parked");
            for ok in [true, false] {
                let id = row_in(&db, from).await;
                assert_eq!(super::finish(&db, id, ok, "t").await.unwrap(), u64::from(live), "{from}: finish {ok}");
            }
            let id = row_in(&db, from).await;
            assert_eq!(super::stop_live(&db, id).await.unwrap(), u64::from(live), "{from}: stop");
        }
    }

    /// One call stops every live task of the account, and says what each was
    /// doing; an ended task and another account's are left as they are.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn every_live_task_of_an_account_is_stopped_at_once() {
        let _serial = crate::ops::tests::DB_LOCK.lock().await;
        let Some(db) = crate::ops::tests::scratch("task_stop_all").await else { return };
        for u in ["st-alice", "st-bob"] {
            crate::repo::perspectives::fixtures::add_user(&db, u, "user").await;
        }
        let owned = |owner: &'static str| {
            let db = db.clone();
            async move {
                let new = crate::tasks::NewTask { owner: Some(owner), objective: "o", ..Default::default() };
                let t = crate::tasks::create_task(&db, new).await.expect("create");
                uuid::Uuid::parse_str(&t.id).unwrap()
            }
        };
        let (queued, running, between, done, bobs) =
            (owned("st-alice").await, owned("st-alice").await, owned("st-alice").await, owned("st-alice").await, owned("st-bob").await);
        super::set_state(&db, queued, "open", Some("node_a")).await.unwrap();
        super::set_state(&db, running, "running", Some("node_a")).await.unwrap();
        super::set_state(&db, between, "running", Some("node_b")).await.unwrap();
        super::checkpoint(&db, between, 1, None).await.unwrap();
        super::finish(&db, done, true, "r").await.unwrap();
        let mut got = super::stop_all_of_owner(&db, "st-alice").await.unwrap();
        got.sort_by(|a, b| a.2.cmp(&b.2));
        let node = |n: &str| Some(n.to_string());
        assert_eq!(got, vec![
            (between, node("node_b"), "checkpointed".to_string()),
            (queued, node("node_a"), "open".to_string()),
            (running, node("node_a"), "running".to_string()),
        ]);
        for (id, want) in [(queued, "stopped"), (running, "stopped"), (between, "stopped"), (done, "done"), (bobs, "open")] {
            assert_eq!(super::state_of(&db, id).await.unwrap().as_deref(), Some(want));
        }
        assert!(super::stop_all_of_owner(&db, "st-alice").await.unwrap().is_empty(), "once");
    }

    /// A cut is noted once, and only on a stopped task.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_cut_is_noted_once_on_a_stopped_task() {
        let _serial = crate::ops::tests::DB_LOCK.lock().await;
        let Some(db) = crate::ops::tests::scratch("task_note_cut").await else { return };
        let live = row_in(&db, "running").await;
        assert_eq!(super::note_cut(&db, live, "cut").await.unwrap(), 0);
        let stopped = row_in(&db, "stopped").await;
        assert_eq!(super::note_cut(&db, stopped, "cut").await.unwrap(), 1);
        assert_eq!(super::note_cut(&db, stopped, "cut").await.unwrap(), 0, "the same report again");
    }
}
