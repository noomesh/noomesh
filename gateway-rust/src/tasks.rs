// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Tasks: an objective a harness owns across many
//! loops.
//!
//! A task is created for a person, gets its own conversation (the loops
//! accumulate there) and its own agent-message thread (notes and the
//! result post there), and is handed to the harness on the node that
//! holds its model — or run in this process when no harness answers.
//! The runner ([`run_task_loops`]) is generic over the runtime, so the
//! gateway and a node-hosted harness run the same loops.
//!
//! Between loops the runner CHECKPOINTS: it records the loop count and a
//! note, reads the task's state back (the model may have called
//! `noo_task_done`, the operator may have stopped it), and — on a node —
//! receives a renewed credential for the person (decision 1 of the
//! proposal: a task acts as the person, never as a service).
//!
//! State machine: `open → running ⇄ checkpointed → done | failed | stopped`.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::Row;

use crate::coordinator::TaskRuntime;
use crate::repo::tasks::Stopped;
use crate::state::AppState;

pub const STATES: &[&str] = &["open", "running", "checkpointed", "done", "failed", "stopped"];

/// Loops per task when neither the request nor the node says otherwise.
pub const DEFAULT_LOOP_BUDGET: u32 = 20;

/// The cluster's default loop budget: `NOO_TASK_LOOP_BUDGET` (a
/// `noo_settings` override or the env), else [`DEFAULT_LOOP_BUDGET`].
pub fn cluster_loop_budget() -> u32 {
    crate::settings::get("NOO_TASK_LOOP_BUDGET")
        .and_then(|v| v.trim().parse::<u32>().ok())
        .filter(|b| (1..=500).contains(b))
        .unwrap_or(DEFAULT_LOOP_BUDGET)
}

/// A node's default loop budget, from its config row, if set. A database
/// error is `Err`, never "not set": that ran the task under the cluster
/// default instead of the node's declared (possibly stricter) budget.
pub async fn node_loop_budget(db: &sqlx::PgPool, node: &str) -> Result<Option<u32>> {
    let b = sqlx::query_scalar::<_, Option<i32>>("SELECT default_loop_budget FROM noo_node_config WHERE node_id = $1")
        .bind(node)
        .fetch_optional(db)
        .await
        .with_context(|| format!("cannot read node '{node}' loop budget"))?;
    Ok(b.flatten().filter(|b| *b > 0).map(|b| b as u32))
}

/// The subject a node's harness takes tasks on.
pub fn task_subject(node: &str) -> String {
    format!("harness.task.{}", node.replace(['.', '*', '>', ' '], "_"))
}

/// The subject a harness announces itself on when it starts, so the
/// gateway can hand back the node's checkpointed tasks.
pub fn ready_subject(node: &str) -> String {
    format!("harness.ready.{}", node.replace(['.', '*', '>', ' '], "_"))
}

/// When each task this process runs last made progress (i227 fix 1): taken
/// by the harness, or checkpointed. A task is detached from its creator, so
/// it lives by its own progress; the harness's watchdog releases one that
/// has made none for [`progress::stall_bound`].
pub mod progress {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    /// The bound's env name and default: three task-loop timeouts (a vendor
    /// CLI loop is bounded at 900 s), never under ten minutes.
    pub const STALL_ENV: &str = "NOO_HARNESS_TASK_STALL_SECS";
    pub const STALL_DEFAULT_SECS: u64 = 2700;
    pub const STALL_MIN_SECS: u64 = 600;

    fn clock() -> &'static Mutex<HashMap<String, Instant>> {
        static CLOCK: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();
        CLOCK.get_or_init(Mutex::default)
    }

    pub fn touch(task_id: &str) {
        if let Ok(mut c) = clock().lock() {
            c.insert(task_id.to_string(), Instant::now());
        }
    }

    /// Time since the task last made progress; `None` for one never touched.
    pub fn age(task_id: &str) -> Option<Duration> {
        clock().lock().ok()?.get(task_id).map(Instant::elapsed)
    }

    pub fn forget(task_id: &str) {
        if let Ok(mut c) = clock().lock() {
            c.remove(task_id);
        }
    }

    pub fn stall_bound(get: &dyn Fn(&str) -> Option<String>) -> Duration {
        let secs = get(STALL_ENV).and_then(|v| v.trim().parse::<u64>().ok()).unwrap_or(STALL_DEFAULT_SECS);
        Duration::from_secs(secs.max(STALL_MIN_SECS))
    }

    /// The result a stalled task fails with.
    pub fn stalled_note(node: &str, secs: u64) -> String {
        format!("stalled: no progress on {node} for {secs} s; the harness released its slot (i227)")
    }
}

/// A task, as the API returns it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Task {
    pub id: String,
    pub objective: String,
    pub owner: Option<String>,
    pub node: Option<String>,
    pub state: String,
    pub conversation_id: String,
    pub thread_id: String,
    pub channel: String,
    pub model: Option<String>,
    pub loops: u32,
    pub loop_budget: u32,
    pub last_checkpoint: Option<String>,
    pub last_note: Option<String>,
    pub result: Option<String>,
    pub error: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    /// The task that delegated this one, or fanned it out (phase 3).
    #[serde(default)]
    pub parent_id: Option<String>,
    /// The role its loops run under (`agent_roles::AgentRole`), if any.
    #[serde(default)]
    pub role: Option<String>,
    /// The budget was not given: the node's default applies where the
    /// task lands.
    #[serde(default)]
    pub budget_default: bool,
    /// Computed on read: a live task whose last checkpoint (or start) is
    /// older than [`stale_after`] — its runner has probably died. Never
    /// re-run on its own (its tools may have executed); surfaced so the
    /// operator decides.
    #[serde(default)]
    pub stale: bool,
    /// The task's own token cap (i83 G); `None` = no cap.
    #[serde(default)]
    pub token_budget: Option<i64>,
    /// Prompt + completion tokens its loops have spent, native and harness.
    #[serde(default)]
    pub tokens_spent: i64,
    /// `exhausted` | `awaiting_clarification` when the loop-boundary switch
    /// has parked it (`task_budget`); `None` otherwise.
    #[serde(default)]
    pub budget_state: Option<String>,
    /// Computed on read: tokens left under `token_budget`; `None` = no cap.
    #[serde(default)]
    pub remaining: Option<i64>,
    /// Who started it on the person's behalf: `addon:<name>` for a task an
    /// add-on created with a delegated token (i143); `None` = created directly.
    #[serde(default)]
    pub created_via: Option<String>,
}

impl Task {
    /// A parent with no loop budget of its own: it exists to hold its
    /// children and finishes when they do.
    pub fn is_aggregation(&self) -> bool {
        self.loop_budget == 0
    }
}

/// A task as handed to a runner (a node's harness, or this process).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TaskRequest {
    pub task_id: String,
    pub objective: String,
    pub conversation_id: String,
    pub thread_id: String,
    pub channel: String,
    pub user: String,
    #[serde(default)]
    pub model: Option<String>,
    pub loops_done: u32,
    pub loop_budget: u32,
    pub max_iterations: u32,
    /// The person's harness token, pinned to the task's conversation.
    pub token: String,
    /// The role's system prompt, for a delegated or fanned-out child.
    #[serde(default)]
    pub role_prompt: Option<String>,
}

fn row_to_task(r: &sqlx::postgres::PgRow) -> Task {
    let ts = |k: &str| r.try_get::<chrono::DateTime<chrono::Utc>, _>(k).ok().map(|t| t.to_rfc3339());
    Task {
        id: r.try_get::<uuid::Uuid, _>("id").map(|u| u.to_string()).unwrap_or_default(),
        objective: r.try_get("objective").unwrap_or_default(),
        owner: r.try_get("owner").ok().flatten(),
        node: r.try_get("node").ok().flatten(),
        state: r.try_get("state").unwrap_or_default(),
        conversation_id: r.try_get::<uuid::Uuid, _>("conversation_id").map(|u| u.to_string()).unwrap_or_default(),
        thread_id: r.try_get("thread_id").unwrap_or_default(),
        channel: r.try_get("channel").unwrap_or_default(),
        model: r.try_get("model").ok().flatten(),
        loops: r.try_get::<i32, _>("loops").unwrap_or(0).max(0) as u32,
        loop_budget: r.try_get::<i32, _>("loop_budget").unwrap_or(0).max(0) as u32,
        last_checkpoint: ts("last_checkpoint"),
        last_note: r.try_get("last_note").ok().flatten(),
        result: r.try_get("result").ok().flatten(),
        error: r.try_get("error").ok().flatten(),
        created_at: ts("created_at").unwrap_or_default(),
        updated_at: ts("updated_at").unwrap_or_default(),
        parent_id: r.try_get::<Option<uuid::Uuid>, _>("parent_id").ok().flatten().map(|u| u.to_string()),
        role: r.try_get("role").ok().flatten(),
        budget_default: r.try_get("budget_default").unwrap_or(false),
        token_budget: r.try_get::<Option<i64>, _>("token_budget").ok().flatten(),
        tokens_spent: r.try_get::<i64, _>("tokens_spent").unwrap_or(0),
        budget_state: r.try_get::<Option<String>, _>("budget_state").ok().flatten(),
        created_via: r.try_get::<Option<String>, _>("created_via").ok().flatten(),
        remaining: crate::task_budget::remaining_task(crate::task_budget::TaskSpend {
            token_budget: r.try_get::<Option<i64>, _>("token_budget").ok().flatten(),
            tokens_spent: r.try_get::<i64, _>("tokens_spent").unwrap_or(0),
        }),
        stale: {
            let state: String = r.try_get("state").unwrap_or_default();
            let last: Option<chrono::DateTime<chrono::Utc>> = r
                .try_get::<Option<chrono::DateTime<chrono::Utc>>, _>("last_checkpoint")
                .ok()
                .flatten()
                .or_else(|| r.try_get("updated_at").ok());
            let budget: i32 = r.try_get("loop_budget").unwrap_or(0);
            // A parked task (out of budget, or waiting for its owner) is
            // quiet on purpose: its runner stopped at the boundary.
            let parked = r.try_get::<Option<String>, _>("budget_state").ok().flatten().is_some();
            is_stale(&state, last, budget > 0 && !parked, chrono::Utc::now())
        },
    }
}

/// How long a live task may go without a checkpoint before it is
/// reported stale: twice the loop deadline, so one slow loop is not an
/// alarm. `NOO_TASK_STALE_SECS` overrides.
pub fn stale_after() -> chrono::Duration {
    let secs = std::env::var("NOO_TASK_STALE_SECS")
        .ok()
        .and_then(|v| v.parse::<i64>().ok())
        .filter(|s| *s > 0)
        .unwrap_or_else(|| (crate::coordinator::turn_deadline().as_secs() as i64) * 2);
    chrono::Duration::seconds(secs)
}

/// The staleness rule, pure: a task that loops (`loops_itself`), is
/// live, and has not checkpointed within [`stale_after`]. An aggregation
/// parent never loops, so it is never stale by itself.
pub fn is_stale(state: &str, last: Option<chrono::DateTime<chrono::Utc>>, loops_itself: bool, now: chrono::DateTime<chrono::Utc>) -> bool {
    if !loops_itself || !matches!(state, "running" | "checkpointed") {
        return false;
    }
    match last {
        Some(t) => now - t > stale_after(),
        None => false,
    }
}

const SELECT: &str = "SELECT t.id, t.objective, u.username AS owner, t.node, t.state, t.conversation_id, t.thread_id, \
    t.channel, t.model, t.loops, t.loop_budget, t.last_checkpoint, t.last_note, t.result, t.error, t.created_at, t.updated_at, \
    t.parent_id, t.role, t.budget_default, t.token_budget, t.tokens_spent, t.budget_state, t.created_via \
    FROM noo_tasks t LEFT JOIN noo_users u ON u.user_uuid = t.owner_uuid";

/// How a task is created: who for, under which parent, in which thread.
#[derive(Debug, Clone, Default)]
pub struct NewTask<'a> {
    pub owner: Option<&'a str>,
    pub objective: &'a str,
    pub model: Option<&'a str>,
    /// `None` = the default (the node's where it lands, else the cluster's);
    /// `Some(0)` = an aggregation-only parent (phase 3); else 1..=500.
    pub loop_budget: Option<u32>,
    pub parent: Option<&'a Task>,
    pub role: Option<&'a str>,
    /// The task's token cap (i83 G); `None` = no cap.
    pub token_budget: Option<i64>,
    /// `addon:<name>` when an add-on creates it through a delegated token.
    pub created_via: Option<&'a str>,
}

/// The most children one task may fan out or delegate, and how deep a
/// delegation chain may go (a child of a child may not delegate).
pub const MAX_CHILDREN: i64 = 8;
pub const MAX_DEPTH: u32 = 2;

/// The role's system prompt, for a child that runs as one.
pub fn role_prompt_for(role: Option<&str>) -> Option<String> {
    role.and_then(crate::agent_roles::AgentRole::parse).map(|r| r.system_prompt().to_string())
}

pub async fn create_task(db: &sqlx::PgPool, new: NewTask<'_>) -> Result<Task> {
    let id = uuid::Uuid::new_v4();
    let conversation = uuid::Uuid::new_v4();
    // A child loops in its own conversation but posts to its PARENT's
    // thread, so a collaboration reads as one conversation.
    let thread = match new.parent {
        Some(p) => p.thread_id.clone(),
        None => crate::agent_messages::new_id("thr"),
    };
    if let Some(r) = new.role {
        if crate::agent_roles::AgentRole::parse(r).is_none() {
            return Err(anyhow!("unknown role {r:?}; known: {:?}", crate::agent_roles::AgentRole::known_names()));
        }
    }
    let (budget, budget_default) = match new.loop_budget {
        None => (cluster_loop_budget(), true),
        Some(0) => (0, false),
        Some(b) => (b.clamp(1, 500), false),
    };
    let parent_uuid = new.parent.and_then(|p| uuid::Uuid::parse_str(&p.id).ok());
    let channel = new.parent.map(|p| p.channel.as_str()).unwrap_or("task");
    // i538: the perspective the task is submitted under, snapshotted onto
    // the row: the request's (or the turn's) and the parent task's,
    // intersected, so a delegated child is never wider than its parent.
    let parent_snapshot = match parent_uuid {
        Some(pid) => crate::perspective::task_snapshot(db, pid).await,
        None => None,
    };
    let snapshot = crate::perspective::combine(crate::perspective::current(), parent_snapshot);
    crate::repo::tasks::insert(
        db,
        &crate::repo::tasks::NewTaskRow {
            id,
            objective: new.objective,
            owner: new.owner,
            conversation_id: conversation,
            thread_id: &thread,
            channel,
            model: new.model,
            loop_budget: budget as i32,
            parent_id: parent_uuid,
            role: new.role,
            budget_default,
            token_budget: new.token_budget.filter(|b| *b > 0),
            created_via: new.created_via,
            perspective: snapshot.and_then(|p| serde_json::to_value(p).ok()),
        },
    )
    .await?;
    // i143 D: the first event of an add-on's task (a no-op for any other).
    crate::task_events::emit_state(db, &id.to_string(), "open", None).await;
    get(db, &id.to_string()).await?.ok_or_else(|| anyhow!("task vanished after insert"))
}

/// Apply the node's default budget to a task that had none, now that the
/// node is known. Returns the budget in force.
pub async fn apply_node_budget(db: &sqlx::PgPool, task: &Task, node: &str) -> Result<u32> {
    if !task.budget_default {
        return Ok(task.loop_budget);
    }
    let Some(b) = node_loop_budget(db, node).await? else { return Ok(task.loop_budget) };
    let uuid = uuid::Uuid::parse_str(&task.id)?;
    crate::repo::tasks::set_loop_budget_if_default(db, uuid, b as i32).await?;
    Ok(b)
}

/// The children of a task, oldest first.
pub async fn children(db: &sqlx::PgPool, parent_id: &str) -> Result<Vec<Task>> {
    let Ok(uuid) = uuid::Uuid::parse_str(parent_id) else { return Ok(Vec::new()) };
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!("{SELECT} WHERE t.parent_id = $1 ORDER BY t.created_at")))
        .bind(uuid)
        .fetch_all(db)
        .await?;
    Ok(rows.iter().map(row_to_task).collect())
}

/// How deep a task sits: 0 for a root, 1 for its child, and so on.
pub async fn depth(db: &sqlx::PgPool, task: &Task) -> Result<u32> {
    let mut d = 0;
    let mut cur = task.parent_id.clone();
    while let Some(pid) = cur {
        d += 1;
        if d > MAX_DEPTH + 1 {
            break;
        }
        cur = get(db, &pid).await?.and_then(|p| p.parent_id);
    }
    Ok(d)
}

/// Whether a set of children has settled, and into what: `None` while
/// any is still live; otherwise done with their results joined, or
/// failed naming the ones that failed.
pub fn aggregate(children: &[Task]) -> Option<(bool, String)> {
    if children.iter().any(|c| matches!(c.state.as_str(), "open" | "running" | "checkpointed")) {
        return None;
    }
    let failed: Vec<&Task> = children.iter().filter(|c| c.state != "done").collect();
    if failed.is_empty() {
        let text = children
            .iter()
            .map(|c| format!("[{}] {}", c.role.as_deref().unwrap_or("task"), c.result.as_deref().unwrap_or("")))
            .collect::<Vec<_>>()
            .join("\n\n");
        Some((true, text))
    } else {
        let text = failed
            .iter()
            .map(|c| format!("[{}] {}: {}", c.role.as_deref().unwrap_or("task"), c.state, c.error.as_deref().unwrap_or("")))
            .collect::<Vec<_>>()
            .join("\n");
        Some((false, text))
    }
}

/// An aggregation-only parent finishes when its children have settled.
/// A looping parent is left to its own `noo_task_done`.
pub async fn settle_parent(db: &sqlx::PgPool, child: &Task) -> Result<()> {
    let Some(pid) = child.parent_id.as_deref() else { return Ok(()) };
    let Some(parent) = get(db, pid).await? else { return Ok(()) };
    if !parent.is_aggregation() || !matches!(parent.state.as_str(), "open" | "running" | "checkpointed") {
        return Ok(());
    }
    if let Some((ok, text)) = aggregate(&children(db, pid).await?) {
        // A settled aggregation may itself be someone's child: one more
        // level, no recursion — depth is capped at two anyway.
        if finish_row(db, pid, ok, &text).await? {
            if let Some(grand) = parent.parent_id.as_deref() {
                if let Some(gp) = get(db, grand).await? {
                    if gp.is_aggregation() {
                        if let Some((ok2, text2)) = aggregate(&children(db, grand).await?) {
                            finish_row(db, grand, ok2, &text2).await?;
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

pub async fn create(db: &sqlx::PgPool, owner: &str, objective: &str, model: Option<&str>, loop_budget: Option<u32>, token_budget: Option<i64>, created_via: Option<&str>) -> Result<Task> {
    create_task(db, NewTask { owner: Some(owner), objective, model, loop_budget: loop_budget.map(|b| b.max(1)), parent: None, role: None, token_budget, created_via }).await
}

pub async fn get(db: &sqlx::PgPool, id: &str) -> Result<Option<Task>> {
    let Ok(uuid) = uuid::Uuid::parse_str(id) else { return Ok(None) };
    let row = sqlx::query(sqlx::AssertSqlSafe(format!("{SELECT} WHERE t.id = $1"))).bind(uuid).fetch_optional(db).await?;
    Ok(row.as_ref().map(row_to_task))
}

pub async fn list(db: &sqlx::PgPool, owner: Option<&str>, state: Option<&str>, limit: i64) -> Result<Vec<Task>> {
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "{SELECT} WHERE ($1::text IS NULL OR u.username = $1) AND ($2::text IS NULL OR t.state = $2) \
         AND t.parent_id IS NULL ORDER BY t.created_at DESC LIMIT $3"
    )))
    .bind(owner)
    .bind(state)
    .bind(limit.clamp(1, 500))
    .fetch_all(db)
    .await?;
    Ok(rows.iter().map(row_to_task).collect())
}

/// `owner`'s tasks that were created `via` (`addon:<name>`), newest first.
/// What an add-on's delegated token lists: never another account's, never a
/// directly created task.
pub async fn list_via(db: &sqlx::PgPool, owner: &str, via: &str, state: Option<&str>, limit: i64) -> Result<Vec<Task>> {
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "{SELECT} WHERE u.username = $1 AND t.created_via = $2 AND ($3::text IS NULL OR t.state = $3) \
         AND t.parent_id IS NULL ORDER BY t.created_at DESC LIMIT $4"
    )))
    .bind(owner)
    .bind(via)
    .bind(state)
    .bind(limit.clamp(1, 500))
    .fetch_all(db)
    .await?;
    Ok(rows.iter().map(row_to_task).collect())
}

/// Stop every unfinished task of `owner` that was created `via`: "revoke this
/// add-on's background work". One statement stops them all; the caller then
/// hands what it returns to [`cut_stopped`].
pub async fn stop_via(db: &sqlx::PgPool, owner: &str, via: &str) -> Result<Vec<Stopped>> {
    Ok(crate::repo::tasks::stop_all_of_owner(db, owner, Some(via)).await?)
}

/// How long an `Idempotency-Key` is remembered.
pub const IDEMPOTENCY_HOURS: i32 = 24;

/// The task a recent create with this key made, if any. `via` is the empty
/// string for a direct create, `addon:<name>` for a delegated one, so a key
/// never crosses from one to the other.
pub async fn idempotent_task(db: &sqlx::PgPool, owner: &str, via: &str, key: &str) -> Result<Option<String>> {
    let id: Option<uuid::Uuid> = sqlx::query_scalar(
        "SELECT i.task_id FROM noo_task_idempotency i JOIN noo_tasks t ON t.id = i.task_id \
         WHERE i.owner = $1 AND i.via = $2 AND i.key = $3 AND i.created_at > now() - make_interval(hours => $4)",
    )
    .bind(owner)
    .bind(via)
    .bind(key)
    .bind(IDEMPOTENCY_HOURS)
    .fetch_optional(db)
    .await?;
    Ok(id.map(|u| u.to_string()))
}

/// Record that `task_id` is the answer to `(owner, via, key)` and return the
/// task id that now owns the key. Race-safe: of two concurrent creates with
/// one key exactly one wins and both get its id; an expired or orphaned entry
/// is taken over. A caller that gets back an id other than its own has lost.
pub async fn claim_idempotency(db: &sqlx::PgPool, owner: &str, via: &str, key: &str, task_id: &str) -> Result<String> {
    let mine = uuid::Uuid::parse_str(task_id)?;
    let won: Option<uuid::Uuid> = sqlx::query_scalar(
        "INSERT INTO noo_task_idempotency (owner, via, key, task_id) VALUES ($1, $2, $3, $4) \
         ON CONFLICT (owner, via, key) DO UPDATE SET task_id = EXCLUDED.task_id, created_at = now() \
         WHERE noo_task_idempotency.created_at <= now() - make_interval(hours => $5) \
            OR NOT EXISTS (SELECT 1 FROM noo_tasks WHERE id = noo_task_idempotency.task_id) \
         RETURNING task_id",
    )
    .bind(owner)
    .bind(via)
    .bind(key)
    .bind(mine)
    .bind(IDEMPOTENCY_HOURS)
    .fetch_optional(db)
    .await?;
    if let Some(id) = won {
        return Ok(id.to_string());
    }
    // Lost: the live entry's task is the answer.
    idempotent_task(db, owner, via, key).await?.ok_or_else(|| anyhow!("idempotency entry vanished"))
}

/// Remove a task that lost an idempotency race before it was ever started.
pub async fn discard_unstarted(db: &sqlx::PgPool, id: &str) -> Result<()> {
    let uuid = uuid::Uuid::parse_str(id)?;
    crate::repo::tasks::delete_if_open(db, uuid).await?;
    Ok(())
}

/// The running task of a conversation, for the person — what
/// `noo_task_done` acts on.
pub async fn for_conversation(db: &sqlx::PgPool, conversation_id: &str, owner: &str) -> Result<Option<Task>> {
    let Ok(conv) = uuid::Uuid::parse_str(conversation_id) else { return Ok(None) };
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "{SELECT} WHERE t.conversation_id = $1 AND u.username = $2 AND t.state IN ('open','running','checkpointed') \
         ORDER BY t.created_at DESC LIMIT 1"
    )))
    .bind(conv)
    .bind(owner)
    .fetch_optional(db)
    .await?;
    Ok(row.as_ref().map(row_to_task))
}

/// What a move to `open` or `running` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Marked {
    /// The task is in that state now.
    Yes,
    /// The task had ended, in this state (`gone` = no such row), and stays
    /// as it is: the caller must not run it.
    Ended(String),
}

async fn set_state(db: &sqlx::PgPool, id: &str, state: &str, node: Option<&str>) -> Result<Marked> {
    let uuid = uuid::Uuid::parse_str(id)?;
    if crate::repo::tasks::set_state(db, uuid, state, node).await? > 0 {
        return Ok(Marked::Yes);
    }
    let now = crate::repo::tasks::state_of(db, uuid).await?;
    Ok(Marked::Ended(now.unwrap_or_else(|| "gone".into())))
}

/// Finish a task: the model said so (`noo_task_done`), or the budget ran
/// out, or the runner gave up. Only an unfinished task can finish. Then
/// settle its parent, if it has one and the parent only aggregates.
///
/// A claim of SUCCESS (`ok`) passes the evidence gate first — see
/// [`evidence_verdict`]. A refusal comes back as an `Err` whose message is
/// what the model reads as the tool result ("could not finish task: …");
/// the task stays unfinished. Failure is never gated: owning up needs no proof.
///
/// `require_tool_use` says whether that gate applies. The loop's own
/// `noo_task_done` passes `true`: its tool calls are recorded in the task's
/// conversation, so "called nothing" is a fact. The user door's passes
/// `false`: its caller is an external agent whose tool use happens outside
/// that conversation, so the gate would have nothing to look at
/// (`mcp_user_tasks`).
pub async fn finish(db: &sqlx::PgPool, id: &str, ok: bool, text: &str, require_tool_use: bool) -> Result<bool> {
    let mut text = text.to_string();
    if ok && require_tool_use {
        if let Some(task) = get(db, id).await? {
            if matches!(task.state.as_str(), "open" | "running" | "checkpointed") {
                let looked = tools_used(db, &task.conversation_id).await;
                match evidence_verdict(looked, refused_before(id)) {
                    Evidence::Refuse => {
                        note_refusal(id);
                        return Err(anyhow!(
                            "refused: this task has not called a single tool, so nothing in the result can have come \
                             from looking at anything. Use a tool to find out, then call noo_task_done again. If the \
                             objective truly needs no tools, call noo_task_done again and say so in the result."
                        ));
                    }
                    Evidence::DoneWithoutTools => text = format!("{NO_TOOLS_MARK} {text}"),
                    Evidence::Done => {}
                }
            }
        }
    }
    let changed = finish_row(db, id, ok, &text).await?;
    if changed {
        if let Some(t) = get(db, id).await? {
            if let Err(e) = settle_parent(db, &t).await {
                tracing::warn!(task = id, error = %e, "task: parent not settled");
            }
        }
    }
    Ok(changed)
}

/// Prefix on a result the model gave having called no tool at all (its
/// second attempt after a refusal). A reader — a person, or a parent
/// task — can see the answer was written, not looked up.
pub const NO_TOOLS_MARK: &str = "[completed without calling any tool]";

/// Tools that are not looking at anything: the loop's own bookkeeping.
pub(crate) const BOOKKEEPING_TOOLS: &[&str] = &["noo_task_done", "noo_task_ask", "noo_agent_message"];

/// What the evidence gate says about a success claim.
#[derive(Debug, PartialEq, Eq)]
pub enum Evidence {
    /// The task called at least one tool.
    Done,
    /// No tool, first attempt: refuse once.
    Refuse,
    /// No tool, and it was already refused once: honoured, and marked.
    DoneWithoutTools,
}

/// `tools_used` — non-bookkeeping tool calls the task's conversation has
/// made across all its loops; `refused` — whether this task was already
/// refused once. A task that genuinely needs no tools ("write a limerick")
/// still finishes, one call late.
pub fn evidence_verdict(tools_used: i64, refused: bool) -> Evidence {
    match (tools_used > 0, refused) {
        (true, _) => Evidence::Done,
        (false, false) => Evidence::Refuse,
        (false, true) => Evidence::DoneWithoutTools,
    }
}

/// Tasks refused once, in this process. In memory on purpose: it must not
/// depend on the tool-call record having been written (it is
/// fire-and-forget), or a lost row would refuse a task forever. A restart
/// forgets it, costing one more refusal and nothing else.
static REFUSED: std::sync::Mutex<Option<std::collections::HashSet<String>>> = std::sync::Mutex::new(None);

fn refused_before(id: &str) -> bool {
    REFUSED.lock().map(|g| g.as_ref().is_some_and(|s| s.contains(id))).unwrap_or(true)
}

fn note_refusal(id: &str) {
    if let Ok(mut g) = REFUSED.lock() {
        g.get_or_insert_with(Default::default).insert(id.to_string());
    }
}

/// The tools a task's conversation has actually called: how many calls and
/// which tools. The one place this is computed: the evidence gate, the
/// result envelope and `GET /api/tasks/{id}` all read it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ToolsCalled {
    /// Non-bookkeeping calls, across all the task's loops.
    pub count: i64,
    /// Distinct tool names, most-called first.
    pub names: Vec<String>,
}

/// Fold per-tool counts (any order) into a [`ToolsCalled`].
pub fn fold_tools(rows: Vec<(String, i64)>) -> ToolsCalled {
    let mut rows: Vec<(String, i64)> = rows.into_iter().filter(|(n, _)| !BOOKKEEPING_TOOLS.contains(&n.as_str())).collect();
    rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    ToolsCalled { count: rows.iter().map(|r| r.1).sum(), names: rows.into_iter().map(|r| r.0).collect() }
}

impl ToolsCalled {
    /// The result envelope's `refs`: `tool:<name>` per distinct tool, so a
    /// reader (or a parent task) sees what the answer stood on. Capped to
    /// what an envelope accepts; an empty list IS the "zero tools" evidence.
    pub fn refs(&self) -> Vec<String> {
        self.names
            .iter()
            .map(|n| format!("tool:{n}"))
            .filter(|r| r.len() <= crate::agent_messages::MAX_ID_LEN)
            .take(crate::agent_messages::MAX_REFS)
            .collect()
    }
}

/// Which tools the task's conversation has called. `None` when the record
/// could not be read: the caller must not present that as "zero tools".
pub async fn tools_called(db: &sqlx::PgPool, conversation_id: &str) -> Option<ToolsCalled> {
    let conv = uuid::Uuid::parse_str(conversation_id).ok()?;
    let bookkeeping: Vec<String> = BOOKKEEPING_TOOLS.iter().map(|s| s.to_string()).collect();
    match sqlx::query_as::<_, (String, i64)>(
        "SELECT tool_name, count(*) FROM noo_tool_executions WHERE conversation_id = $1 AND NOT (tool_name = ANY($2)) GROUP BY tool_name",
    )
    .bind(conv)
    .bind(&bookkeeping)
    .fetch_all(db)
    .await
    {
        Ok(rows) => Some(fold_tools(rows)),
        Err(e) => {
            tracing::warn!(error = %e, "task: could not read tool calls");
            None
        }
    }
}

/// How many tools the task's conversation has actually called. A failed
/// lookup counts as none: the model is refused once and then honoured, so
/// a broken record can delay a finish by one call but never block it.
async fn tools_used(db: &sqlx::PgPool, conversation_id: &str) -> i64 {
    tools_called(db, conversation_id).await.map_or(0, |t| t.count)
}

/// The row update alone — no parent settlement, so `settle_parent` can
/// use it without the two calling each other forever.
async fn finish_row(db: &sqlx::PgPool, id: &str, ok: bool, text: &str) -> Result<bool> {
    let uuid = uuid::Uuid::parse_str(id)?;
    let n = crate::repo::tasks::finish(db, uuid, ok, text).await?;
    if n > 0 {
        // i143 D: `result` (the answer, or null on failure) then the final
        // `state`. Here, not in `finish`, so a parent settled by
        // `settle_parent` reports too.
        crate::task_events::emit_finished(db, id, ok, text).await;
    }
    Ok(n > 0)
}

/// The message a stop sends to the harness of the node a task is
/// running on (`{"stop": id}` on that node's task subject, which the harness
/// already reads), so the loop in flight is cut there and its slot freed
/// now. The controller's own node is a node like any other: it may run a
/// harness, and the task's row does not say whether the harness or this
/// process runs it, so the harness is asked and answers whether it held the
/// task. `None` for a task that is not running anywhere (`open` and queued,
/// or finished) or has no node.
pub fn cut_signal(task_node: Option<&str>, was: &str, id: &str) -> Option<(String, Vec<u8>)> {
    let node = task_node.map(str::trim).filter(|n| !n.is_empty())?;
    if !matches!(was, "running" | "checkpointed") {
        return None;
    }
    Some((task_subject(node), serde_json::to_vec(&json!({"stop": id})).ok()?))
}

/// What became of the stop sent to a node's harness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cut {
    /// The task was not running anywhere: nothing was sent.
    NotRunning,
    /// The harness confirmed it: the loop in flight is cut.
    Confirmed,
    /// No harness there holds the task: it runs in process (and ends at its
    /// next checkpoint) or its loop is over.
    NotHeld,
    /// Sent, and not confirmed in time: a vendor CLI may still be cleaning
    /// up, or the harness did not answer.
    Unconfirmed,
    /// The bus did not take it.
    NotSent,
}

impl Cut {
    pub fn as_str(self) -> &'static str {
        match self {
            Cut::NotRunning => "not_running",
            Cut::Confirmed => "cut",
            Cut::NotHeld => "not_held",
            Cut::Unconfirmed => "unconfirmed",
            Cut::NotSent => "not_sent",
        }
    }

    /// Did the harness confirm the cut? Only then may anything say the loop
    /// was cut.
    pub fn confirmed(self) -> bool {
        self == Cut::Confirmed
    }
}

/// Read a harness's reply to a stop: `{"cut": bool}`. Anything else confirms
/// nothing.
fn cut_answer(reply: &[u8]) -> Cut {
    match serde_json::from_slice::<Value>(reply).ok().and_then(|v| v.get("cut").and_then(Value::as_bool)) {
        Some(true) => Cut::Confirmed,
        Some(false) => Cut::NotHeld,
        None => Cut::Unconfirmed,
    }
}

/// Send a stopped task's cut ([`cut_signal`]) to its node and wait, briefly,
/// for the harness to say whether it held the task.
pub async fn send_cut(state: &AppState, node: Option<&str>, was: &str, id: &str) -> Cut {
    use async_nats::client::RequestErrorKind;
    let Some((subject, body)) = cut_signal(node, was, id) else { return Cut::NotRunning };
    let request = crate::coordinator::node_request(&state.nats, node.unwrap_or_default().trim(), body);
    let answer = match tokio::time::timeout(std::time::Duration::from_secs(3), state.nats.send_request(subject, request)).await {
        Ok(Ok(msg)) => cut_answer(&msg.payload),
        Ok(Err(e)) => match e.kind() {
            // Nobody reads that node's task subject: no harness holds it.
            RequestErrorKind::NoResponders => Cut::NotHeld,
            RequestErrorKind::TimedOut => Cut::Unconfirmed,
            _ => {
                tracing::warn!(task = id, error = %e, "task: its stop was not sent to its node; its loop ends at the next checkpoint");
                Cut::NotSent
            }
        },
        Err(_) => Cut::Unconfirmed,
    };
    tracing::info!(task = id, node = node.unwrap_or(""), cut = answer.as_str(), "task: stop sent to its node's harness");
    answer
}

/// What stopping several of an account's tasks did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AccountStop {
    /// Tasks stopped.
    pub stopped: usize,
    /// Of those, loops a harness confirmed cut.
    pub cut: usize,
    /// Of those, cuts sent and not confirmed, or not sent.
    pub unconfirmed: usize,
}

impl AccountStop {
    pub fn of(cuts: &[Cut]) -> Self {
        Self {
            stopped: cuts.len(),
            cut: cuts.iter().filter(|c| c.confirmed()).count(),
            unconfirmed: cuts.iter().filter(|c| matches!(c, Cut::Unconfirmed | Cut::NotSent)).count(),
        }
    }
}

/// How many cuts a sweep has waiting for a harness's answer at once.
pub const CUTS_AT_ONCE: usize = 16;

/// Cut the loop in flight of each task a sweep just stopped, and record why
/// each was stopped (`reason`: a `revoked` event, then the final `state`).
/// Every row is stopped before this is called, so a slot a cut frees finds
/// none of them queued. At most [`CUTS_AT_ONCE`] cuts wait for an answer at a
/// time, each for at most 3 s; the events are written beside them and take
/// their own time. One [`Cut`] per task, in order.
pub async fn cut_stopped(state: &AppState, tasks: &[Stopped], reason: &str) -> Vec<Cut> {
    use futures::StreamExt as _;
    // Built first, so the stream holds futures and not a closure over `&T`,
    // which would not be `Send`.
    let mut cuts = Vec::with_capacity(tasks.len());
    for (id, node, was) in tasks {
        cuts.push(async move { send_cut(state, node.as_deref(), was, &id.to_string()).await });
    }
    let events = async {
        for (id, _, _) in tasks {
            let id = id.to_string();
            crate::task_events::emit_revoked(&state.db, &id, reason).await;
            crate::task_events::emit_final_state(&state.db, &id, Some(reason)).await;
        }
    };
    // In order: a caller pairs each cut with its task by position.
    let cuts = futures::stream::iter(cuts).buffered(CUTS_AT_ONCE).collect::<Vec<Cut>>();
    let (cuts, ()) = tokio::join!(cuts, events);
    cuts
}

/// An account was DISABLED: stop every live task it owns, in one statement,
/// and only then cut the loop in flight of each one that was running on a
/// node's harness, so a slot a cut frees finds no queued task of the
/// account. A task running in process ends its loop at the next checkpoint,
/// where it reads that it is stopped. `Err`: the tasks could not be stopped;
/// none was (each is refused at its next start or checkpoint).
pub async fn stop_account_tasks(state: &AppState, owner: &str) -> Result<AccountStop> {
    let tasks = crate::repo::tasks::stop_all_of_owner(&state.db, owner, None).await.context("the account's tasks could not be stopped")?;
    let cuts = cut_stopped(state, &tasks, "account_disabled").await;
    let done = AccountStop::of(&cuts);
    tracing::info!(event = "account_tasks_stopped", user = owner, stopped = done.stopped, cut = done.cut, unconfirmed = done.unconfirmed, "task: a disabled account's tasks stopped");
    Ok(done)
}

/// The note a cut task carries. It says what happened and claims no
/// checkpoint that was not reached: the loop in flight (loop `done + 1`) was
/// ended, and only what the last checkpoint (`done` loops) recorded stands.
pub fn cut_note(node: &str, done: i32) -> String {
    format!(
        "stopped mid-loop: the stop cut loop {} on {node}; nothing after the last checkpoint ({done} loop(s) done) is kept",
        done + 1
    )
}

/// Whether a `cut` report applies to this task: it came on the ready
/// subject of the node the task ran on, and the task is stopped. A node can
/// only describe its own work, and only a stopped task was cut.
pub fn cut_note_applies(task_node: Option<&str>, state: &str, ready_subject_seen: &str) -> bool {
    task_node.is_some_and(|n| ready_subject(n) == ready_subject_seen) && state == "stopped"
}

/// The task ids a harness reported as cut on `harness.ready`.
fn cut_from_ready(body: &serde_json::Value) -> Vec<String> {
    body.get("cut").and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|v| v.as_str()).map(str::to_string).collect()).unwrap_or_default()
}

/// What a cut loop had used, as its harness reported it with the cut
/// (`used` on `harness.ready`): the model calls that had finished. `None`
/// when it reported none, or more than one task was cut.
fn used_from_ready(body: &serde_json::Value) -> Option<crate::coordinator::LoopUsed> {
    if cut_from_ready(body).len() != 1 {
        return None;
    }
    serde_json::from_value(body.get("used")?.clone()).ok()
}

/// The usage row of a cut loop, on the node the task ran on. `None` when
/// there is nothing to charge, or the backend is not one a node serves (the
/// rule the harness rail applies to a loop's own report).
fn cut_loop_usage(task: &Task, used: &crate::coordinator::LoopUsed) -> Option<crate::usage::TaskUsage> {
    let nothing = used.prompt_tokens == 0 && used.completion_tokens == 0;
    if nothing || used.backend.starts_with("cloud-") || used.backend.starts_with("harness:") {
        return None;
    }
    let or_unknown = |s: &str| if s.trim().is_empty() { "unknown".to_string() } else { s.to_string() };
    let clamp = |n: u32| n.min(i32::MAX as u32);
    Some(crate::usage::TaskUsage {
        node_id: task.node.clone(),
        backend: or_unknown(&used.backend),
        model: or_unknown(&used.model),
        source: crate::usage::TASK_SOURCE,
        username: task.owner.clone().unwrap_or_default(),
        harness_kind: None,
        task_id: task.id.clone(),
        prompt_tokens: clamp(used.prompt_tokens),
        completion_tokens: clamp(used.completion_tokens),
    })
}

/// Record that a stopped task's loop was cut, and charge what it had used,
/// once.
async fn note_cut(db: &sqlx::PgPool, id: &str, ready_subject_seen: &str, used: Option<&crate::coordinator::LoopUsed>) {
    let task = match get(db, id).await {
        Ok(Some(t)) => t,
        Ok(None) => return,
        Err(e) => {
            tracing::warn!(task = id, error = %e, "task: cut report not applied");
            return;
        }
    };
    if !cut_note_applies(task.node.as_deref(), &task.state, ready_subject_seen) {
        tracing::warn!(task = id, subject = ready_subject_seen, state = %task.state, "task: cut report from another node or for a task that is not stopped; ignored");
        return;
    }
    let note = cut_note(task.node.as_deref().unwrap_or("its node"), task.loops as i32);
    let Ok(uuid) = uuid::Uuid::parse_str(id) else { return };
    match crate::repo::tasks::note_cut(db, uuid, &note).await {
        Ok(0) => {}
        Ok(_) => {
            tracing::info!(event = "task_cut", task = id, "task: its stop cut the loop in flight");
            if let Some(usage) = used.and_then(|u| cut_loop_usage(&task, u)) {
                if let Err(e) = crate::task_budget::account(db, &usage).await {
                    tracing::warn!(task = id, error = %e, "task: a cut loop's usage not recorded");
                }
            }
        }
        Err(e) => tracing::warn!(task = id, error = %e, "task: cut note not recorded"),
    }
}

/// The owner's stop. A task on a node's harness is also cut there now (the
/// route calls [`send_cut`]); one running in process ends at its next
/// checkpoint.
pub async fn stop(db: &sqlx::PgPool, id: &str) -> Result<bool> {
    stop_with(db, id, "stopped_by_owner").await
}

/// Stop a live task, telling an add-on why (i143 D): a `revoked {reason}`
/// event, then the state change, then the final `state` event.
/// `reason` is `stopped_by_owner` | `account_disabled`. A sweep over several
/// tasks stops their rows in one statement and records the same two events, in
/// the same order, in [`cut_stopped`].
pub async fn stop_with(db: &sqlx::PgPool, id: &str, reason: &str) -> Result<bool> {
    let uuid = uuid::Uuid::parse_str(id)?;
    let live: Option<String> = crate::repo::tasks::live_state_of(db, uuid).await?;
    if live.is_none() {
        return Ok(false);
    }
    crate::task_events::emit_revoked(db, id, reason).await;
    let n = crate::repo::tasks::stop_live(db, uuid).await?;
    if n > 0 {
        crate::task_events::emit_final_state(db, id, Some(reason)).await;
    }
    Ok(n > 0)
}

/// Record a checkpoint and return the task's state AFTER it — which is
/// where the runner learns that the model finished, the operator stopped
/// it, or it may go on. A note becomes a `note` message in the task's
/// thread from the person, so progress reads like a conversation.
pub async fn checkpoint(state: &AppState, id: &str, loops: u32, note: Option<&str>, exhausted: bool) -> Result<String> {
    let Some(task) = get(&state.db, id).await? else { return Err(anyhow!("task {id} not found")) };
    if exhausted && matches!(task.state.as_str(), "open" | "running" | "checkpointed") {
        finish(&state.db, id, false, &format!("loop budget of {} exhausted", task.loop_budget), true).await?;
    }
    let uuid = uuid::Uuid::parse_str(id)?;
    crate::repo::tasks::checkpoint(&state.db, uuid, loops as i32, note).await?;
    if let (Some(n), Some(owner)) = (note.filter(|n| !n.trim().is_empty()), task.owner.as_deref()) {
        let env = crate::agent_messages::Envelope::new(owner, "thread", "note", json!({"text": n, "task_id": id, "loop": loops}), Some(&task.thread_id), vec![])
            .with_from(crate::agent_messages::Identity::new(Some(owner), task.node.as_deref(), Some(owner), Some("task")));
        if let Err(e) = crate::agent_messages::publish(&state.js, &env).await {
            tracing::warn!(error = %e, task = id, "task note not posted");
        }
    }
    let after = get(&state.db, id).await?.map(|t| t.state).unwrap_or_else(|| "failed".into());
    // i143 D: progress at each checkpoint with a note, and the state change
    // it caused. Nothing after a terminal state (the exhausted path above
    // already emitted its final one).
    if matches!(after.as_str(), "open" | "running" | "checkpointed") {
        if let Some(n) = note.filter(|n| !n.trim().is_empty()) {
            crate::task_events::emit_logged(&state.db, id, "progress", json!({"loop": loops, "note": n})).await;
        }
        if task.state == "running" && after == "checkpointed" {
            crate::task_events::emit_state(&state.db, id, "checkpointed", None).await;
        }
    }
    Ok(after)
}

/// What a node's harness said to a dispatch, read from its reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HarnessAnswer {
    /// `{"ack": true}`; `already` when the harness had the task already.
    Taken { already: bool },
    /// `{"ack": false, "busy": true, "running": n, "capacity": N}`.
    Busy { running: u64, capacity: u64 },
    /// A reply that is neither (a refusal, or an unreadable one).
    Refused,
    /// No reply within the ack window.
    Silent,
}

/// Read a harness's reply body (`None` = nothing came back).
pub fn harness_answer(body: Option<&Value>) -> HarnessAnswer {
    let Some(b) = body else { return HarnessAnswer::Silent };
    if b.get("ack").and_then(Value::as_bool) == Some(true) {
        return HarnessAnswer::Taken { already: b.get("already").and_then(Value::as_bool) == Some(true) };
    }
    if b.get("busy").and_then(Value::as_bool) == Some(true) {
        return HarnessAnswer::Busy {
            running: b.get("running").and_then(Value::as_u64).unwrap_or(0),
            capacity: b.get("capacity").and_then(Value::as_u64).unwrap_or(0),
        };
    }
    HarnessAnswer::Refused
}

/// Where a node-placed task goes after the harness's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Placement {
    /// The node's harness runs it.
    Dispatched { already: bool },
    /// The node's harness is busy: the task stays open on the node, queued.
    Queued { why: String, running: u64, capacity: u64 },
    /// The controller runs it, as a named fallback; `answered` says whether
    /// the harness refused or said nothing at all.
    Fallback { why: String, answered: bool },
}

/// The rule (noomesh-internal i176): taken → dispatched; busy → queued for
/// that node, never the controller; a refusal or silence → the controller,
/// named a fallback.
pub fn place_after(node: &str, answer: &HarnessAnswer) -> Placement {
    match answer {
        HarnessAnswer::Taken { already } => Placement::Dispatched { already: *already },
        HarnessAnswer::Busy { running, capacity } => Placement::Queued {
            why: format!("node '{node}' has a harness and it is busy ({running} of {capacity} running); the task is queued for it"),
            running: *running,
            capacity: *capacity,
        },
        HarnessAnswer::Refused => Placement::Fallback {
            why: format!("node '{node}' has a harness and it refused the task; running in process (fallback)"),
            answered: true,
        },
        HarnessAnswer::Silent => Placement::Fallback {
            why: format!("node '{node}' has a harness and it did not answer within 3s — check `noo cluster status` and the harness service on that node; running in process (fallback)"),
            answered: false,
        },
    }
}

/// Keep the task `open`, assigned to `node`, for the node's busy harness to
/// take when a slot frees (its `harness.ready` hand-back lists open tasks
/// on the node).
pub async fn mark_queued(db: &sqlx::PgPool, id: &str, node: &str) -> Result<Marked> {
    set_state(db, id, "open", Some(node)).await
}

/// Mark the task running on `node` (or in process when `None`) before a
/// runner takes it. A task that has ended stays ended ([`Marked::Ended`]).
pub async fn mark_running(db: &sqlx::PgPool, id: &str, node: Option<&str>) -> Result<Marked> {
    // An unreadable prior state is an error (i460), not "not running": read
    // as not running, a resume re-emitted the once-only state event.
    let before = match uuid::Uuid::parse_str(id) {
        Ok(u) => crate::repo::tasks::state_of(db, u)
            .await
            .with_context(|| format!("cannot read task {id}'s state before marking it running"))?,
        Err(_) => None,
    };
    let marked = set_state(db, id, "running", node).await?;
    // i143 D: a state change, once (a resume of a running task is not one).
    if marked == Marked::Yes && before.as_deref() != Some("running") {
        crate::task_events::emit_state(db, id, "running", None).await;
    }
    Ok(marked)
}

/// A node's harness took the task, and [`mark_running`] answered `marked`:
/// must the run there be cut? Yes when the task was stopped (or its row is
/// gone) while the harness was taking it. A task that finished in that
/// moment ran to its end.
fn cut_after_dispatch(marked: &Marked) -> bool {
    matches!(marked, Marked::Ended(state) if !matches!(state.as_str(), "done" | "failed"))
}

// ── whose task may run ──────────────────────────────────────────────────

/// Whether a task may run, by the account that owns it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Admission {
    /// No account owns it (an internal caller's work): it runs, in process.
    Unattended,
    /// Its account is active, with this role.
    Active(crate::auth::Role),
    /// Its account is not active (disabled, or deleted). The task does not
    /// run and is `stopped`; `now` is true when this call stopped it.
    Inactive { now: bool },
    /// Whether the account is active could not be read. The task neither
    /// starts nor stops; the next attempt asks again.
    Unread(String),
}

/// Read the account behind `task` from the database (not the cache: a stop
/// cannot be taken back) and stop the task, once, when it is not active.
pub(crate) async fn admit(db: &sqlx::PgPool, task: &Task) -> Result<Admission> {
    use crate::auth::AccountStanding;
    let Some(owner) = task.owner.as_deref().filter(|o| !o.is_empty()) else { return Ok(Admission::Unattended) };
    match crate::auth::account_standing_now(db, owner).await {
        Ok(AccountStanding::Active(role)) => Ok(Admission::Active(role)),
        Ok(AccountStanding::Inactive) => {
            let now = stop_with(db, &task.id, "account_disabled").await?;
            if now {
                tracing::info!(event = "task_owner_inactive", task = %task.id, user = owner, "task: its account is not active; stopped, not run");
            }
            Ok(Admission::Inactive { now })
        }
        Ok(AccountStanding::UnreadableRole) => Ok(Admission::Unread(format!("the role of account '{owner}' is not one this gateway knows"))),
        Err(e) => Ok(Admission::Unread(format!("account '{owner}' could not be read: {e}"))),
    }
}

/// The in-process loop's checkpoint asks again whether the task's account is
/// active, through the cached read; a cached "no" is confirmed by [`admit`]
/// before it stops anything. Returns the task's state: `after`, or `stopped`.
/// An unreadable account changes nothing here.
pub(crate) async fn recheck_owner(db: &sqlx::PgPool, id: &str, after: String) -> Result<String> {
    use crate::auth::AccountStanding;
    if !is_live(&after) {
        return Ok(after);
    }
    let task = match get(db, id).await {
        Ok(Some(t)) => t,
        Ok(None) => return Ok(after),
        Err(e) => {
            tracing::warn!(task = id, error = %e, "task: its owner could not be read at the checkpoint; asked again at the next");
            return Ok(after);
        }
    };
    let Some(owner) = task.owner.as_deref() else { return Ok(after) };
    match crate::auth::account_standing(db, owner).await {
        Ok(AccountStanding::Inactive) => {}
        Ok(_) => return Ok(after),
        Err(e) => {
            tracing::warn!(task = id, user = owner, error = %e, "task: its account could not be read at the checkpoint; asked again at the next");
            return Ok(after);
        }
    }
    match admit(db, &task).await? {
        Admission::Inactive { .. } => Ok(get(db, id).await?.map_or_else(|| "stopped".to_string(), |t| t.state)),
        Admission::Unread(why) => {
            tracing::warn!(task = id, why, "task: its account could not be read at the checkpoint; asked again at the next");
            Ok(after)
        }
        Admission::Unattended | Admission::Active(_) => Ok(after),
    }
}

fn is_live(state: &str) -> bool {
    crate::repo::tasks::LIVE_STATES.contains(&state)
}

/// The task's row as it is now, or (`Err`) the state it ended in, `gone` for
/// no row. A caller's copy may come from a listing read before a stop.
async fn live_now(db: &sqlx::PgPool, id: &str) -> Result<std::result::Result<Task, String>> {
    Ok(match get(db, id).await? {
        Some(t) if is_live(&t.state) => Ok(t),
        Some(t) => Err(t.state),
        None => Err("gone".to_string()),
    })
}

// ── the runner ──────────────────────────────────────────────────────────

/// The first loop's prompt: the objective and the contract.
pub fn objective_prompt(objective: &str, thread_id: &str, budget: u32) -> String {
    format!(
        "You are working on a TASK, not answering a question. Objective:\n\n{objective}\n\n\
         Work toward it with your tools, one concrete step at a time. You have up to {budget} loops; \
         this conversation carries what you did in earlier loops. Post progress notes with \
         noo_agent_message (kind \"note\", to \"thread\", thread_id \"{thread_id}\"). When the objective is fully \
         achieved, call noo_task_done with a short result. If it cannot be achieved, call noo_task_done \
         with failed=true and the reason. If you cannot go on without the owner deciding something, call \
         noo_task_ask with one clear question and end the loop: the task waits for the answer. Do not claim \
         completion without calling noo_task_done."
    )
}

/// The owner's own words for a loop: the objective, an answer to the
/// task's question, and context added since the last loop. Skills, runbooks
/// and the cluster guidance are chosen from these, not from the prompts'
/// contract text, which names noomesh tools on every task (i658).
pub fn selection_text(objective: &str, answer: Option<&str>, context: Option<&str>) -> String {
    let mut s = objective.trim().to_string();
    for extra in [answer, context].into_iter().flatten().map(str::trim).filter(|e| !e.is_empty()) {
        s.push_str("\n\n");
        s.push_str(extra);
    }
    s
}

/// Every later loop's prompt.
pub fn continuation_prompt(objective: &str, loop_no: u32, budget: u32) -> String {
    format!(
        "Continue the task (loop {loop_no} of {budget}). Objective:\n\n{objective}\n\n\
         Review what this conversation already did, take the next concrete step, and call noo_task_done \
         when the objective is achieved (or failed=true if it cannot be)."
    )
}

/// Whether a runner keeps looping after a checkpoint.
pub fn keep_looping(state_after: &str, loops: u32, budget: u32) -> bool {
    matches!(state_after, "running" | "checkpointed") && loops < budget
}

/// A few hundred characters of the loop's answer, for the checkpoint note.
pub fn excerpt(text: &str) -> String {
    let t = text.trim();
    let mut s: String = t.chars().take(400).collect();
    if t.chars().count() > 400 {
        s.push('…');
    }
    s
}

/// The rule (noomesh-internal i171): a loop that ends in plain text, having
/// called no tool at all, has answered — take that text as the task's
/// result instead of looping until the budget parks it.
///
/// gemma-4 through ollama's tool calling answered "Reply with the single
/// word: ok" with `ok`, twice, never calling `noo_task_done`; the runner
/// checkpointed both loops and ended the task `checkpointed` ("loop budget
/// exhausted"), an answer given twice and a task parked for its owner to
/// stop by hand. A loop that called any tool (bookkeeping included) is
/// still working, or has finished through the tool: not this rule's.
/// `after` is the task's state after the loop's checkpoint — a task the
/// model finished (`done`), the owner stopped, or that parked, is left as
/// it is.
pub fn text_answer(after: &str, tool_calls_in_loop: usize, response: &str) -> bool {
    matches!(after, "running" | "checkpointed") && tool_calls_in_loop == 0 && !response.trim().is_empty()
}

/// Finish a task with the text a loop answered in (i171). The evidence
/// gate's second-attempt rule applies: a task whose conversation called
/// no tool gets the [`NO_TOOLS_MARK`] prefix, so the reader sees the
/// answer was written, not looked up; the result is posted to the task's
/// thread as `noo_task_done` would. Returns the task's state after.
pub async fn finish_text(state: &AppState, id: &str, text: &str) -> Result<String> {
    let Some(task) = get(&state.db, id).await? else { return Err(anyhow!("task {id} not found")) };
    let text = text.trim();
    let text = if tools_used(&state.db, &task.conversation_id).await == 0 { format!("{NO_TOOLS_MARK} {text}") } else { text.to_string() };
    let changed = finish(&state.db, id, true, &text, /* require_tool_use */ false).await?;
    if changed {
        if let Some(owner) = task.owner.as_deref() {
            crate::tools::post_task_result(state, &task, owner, true, &text).await;
        }
    }
    Ok(get(&state.db, id).await?.map(|t| t.state).unwrap_or_else(|| "failed".into()))
}

/// Run a task's loops on any runtime until it is done, failed, stopped or
/// out of budget. Each loop is one `run_inner` in the task's conversation;
/// each checkpoint reads the state back and, remotely, renews the token.
pub async fn run_task_loops<R: TaskRuntime>(mut rt: R, req: &TaskRequest) -> Result<String> {
    let mut loops = req.loops_done;
    let mut failures = 0u32;
    loop {
        if loops >= req.loop_budget {
            return rt.checkpoint(&req.task_id, loops, Some("loop budget exhausted"), true).await;
        }
        // THE TOKEN SWITCH (i83 G): before a loop starts, never inside one.
        // A loop that crossed the budget has finished and checkpointed; this
        // is where the task stops, parked, for its owner.
        let check = match rt.budget_check(&req.task_id).await {
            Ok(c) => c,
            Err(e) => {
                // No verdict, no loop: stop at the checkpoint (not failed), so
                // a restart of the runner picks the task up again.
                tracing::warn!(task = %req.task_id, error = %e, "task: budget check failed; stopping at the checkpoint");
                return rt.checkpoint(&req.task_id, loops, Some(&format!("budget check failed: {e}")), false).await;
            }
        };
        if !check.proceed {
            tracing::info!(task = %req.task_id, reason = check.reason.as_deref().unwrap_or(""), "task: budget switch says no more loops");
            return Ok(check.state);
        }
        let prompt = match &check.clarification {
            Some(c) => crate::task_budget::clarification_prompt(&req.objective, c, loops + 1, req.loop_budget),
            None if loops == 0 => objective_prompt(&req.objective, &req.thread_id, req.loop_budget),
            None => continuation_prompt(&req.objective, loops + 1, req.loop_budget),
        };
        // The owner's context since the last loop (i143 C), in front.
        let prompt = crate::task_budget::with_context(prompt, check.context.as_deref());
        // The words that choose this loop's skills and guidance: what the
        // owner wrote (objective, answer, added context), never the task's
        // contract around it (i658).
        let selection = selection_text(&req.objective, check.clarification.as_ref().and_then(|c| c.answer.as_deref()), check.context.as_deref());
        let outcome = crate::coordinator::with_selection_text(
            selection,
            crate::coordinator::run_inner(
                &rt,
                &prompt,
                &req.conversation_id,
                &req.channel,
                req.max_iterations,
                req.model.as_deref(),
                (!req.user.is_empty()).then_some(req.user.as_str()),
                req.role_prompt.as_deref(),
                true,
            ),
        )
        .await;
        loops += 1;
        // The loop is over: from here its usage is charged below, not by a cut.
        crate::coordinator::clear_loop_used();
        // The loop's tokens, against the task (and in the usage table with
        // its id and real backend) before the next boundary reads them.
        if let Ok(r) = &outcome {
            if let Err(e) = rt.loop_usage(&req.task_id, r).await {
                tracing::warn!(task = %req.task_id, error = %e, "task: loop usage not recorded");
            }
        }
        let note = match &outcome {
            Ok(r) => {
                failures = 0;
                excerpt(&r.response)
            }
            Err(e) => {
                failures += 1;
                format!("loop {loops} failed: {e}")
            }
        };
        let after = rt.checkpoint(&req.task_id, loops, Some(&note), false).await?;
        // i171: a loop that answered in text and called nothing is the answer.
        if let Ok(r) = &outcome {
            if text_answer(&after, r.tool_calls.len(), &r.response) {
                tracing::info!(task = %req.task_id, loop_no = loops, "task: the loop answered in text without noo_task_done; taken as the result");
                return rt.finish_text(&req.task_id, &r.response).await;
            }
        }
        if failures >= 3 {
            return rt.checkpoint(&req.task_id, loops, Some("three consecutive loop failures; giving up"), true).await;
        }
        if !keep_looping(&after, loops, req.loop_budget) {
            return Ok(after);
        }
    }
}

// ── dispatch and resume (gateway side) ──────────────────────────────────

/// Where a task went, and — when it stayed here — why.
///
/// "It ran in process" used to be reported as the controller's container
/// id and nothing else: a twelve-hex string that reads as a node nobody
/// recognises, with no hint that dispatch was even considered. `why` is
/// the missing half.
#[derive(Debug, Clone)]
pub struct Started {
    pub node: String,
    pub dispatched: bool,
    /// The node's harness is busy: the task stays `open` on that node and
    /// is handed back when a slot frees (noomesh-internal i176). Never
    /// run on the controller for that.
    pub queued: bool,
    pub why: Option<String>,
}

impl Started {
    fn dispatched(node: String) -> Self {
        Self { node, dispatched: true, queued: false, why: None }
    }
    fn here(node: String, why: impl Into<String>) -> Self {
        Self { node, dispatched: false, queued: false, why: Some(why.into()) }
    }
    fn queued(node: String, why: impl Into<String>) -> Self {
        Self { node, dispatched: false, queued: true, why: Some(why.into()) }
    }
    /// It runs nowhere, and `why`.
    fn not_started(why: impl Into<String>) -> Self {
        Self { node: "(not started)".into(), dispatched: false, queued: false, why: Some(why.into()) }
    }
    fn ended(state: &str) -> Self {
        Self::not_started(format!("the task is {state}"))
    }
    /// Where it went, for callers that only need the name.
    pub fn node(&self) -> &str {
        &self.node
    }
}

/// Hand a task to the harness on the node that holds its model, or run
/// it in this process when no harness answers. Returns where it went,
/// and why, when it stayed. A task runs only while it is live and its
/// account is active ([`admit`]); an account that could not be read is an
/// error, and leaves the task as it is for the next attempt.
pub async fn start(state: &std::sync::Arc<AppState>, task: &Task) -> Result<Started> {
    let fresh = match live_now(&state.db, &task.id).await? {
        Ok(t) => t,
        Err(ended) => return Ok(Started::ended(&ended)),
    };
    let task = &fresh;
    let live = match admit(&state.db, task).await? {
        Admission::Unattended => None,
        Admission::Active(role) => Some(role),
        Admission::Inactive { now } => {
            if now {
                send_cut(state, task.node.as_deref(), &task.state, &task.id).await;
            }
            return Ok(Started::not_started("its account is not active, so the task is stopped"));
        }
        Admission::Unread(why) => return Err(anyhow!("task {} not started: {why}", task.id)),
    };
    if task.is_aggregation() {
        // Nothing to run: it settles when its children do.
        if let Marked::Ended(s) = mark_running(&state.db, &task.id, None).await? {
            return Ok(Started::ended(&s));
        }
        return Ok(Started::here("(children)".into(), "an aggregation runs nowhere; it settles when its children do"));
    }
    // An unattended task (no person — an internal caller's collaboration)
    // runs in process only: a harness acts as someone.
    let owner = task.owner.as_deref().unwrap_or("");
    let max_iterations = state.config.coordinator.max_iterations;
    let role_prompt = role_prompt_for(task.role.as_deref());
    let target = if owner.is_empty() {
        Err("this task has no owner, and a harness acts as a person — so it runs here".to_string())
    } else {
        crate::coordinator::harness_node_explained(state, task.model.as_deref()).await
    };
    // A harness that was handed the task and gave no answer in time.
    let mut silent: Option<String> = None;
    let mut why = match &target {
        Ok(_) => String::new(),
        Err(e) => e.clone(),
    };
    if let Ok(node) = target {
        if let Some(live) = live {
            // i538: min(owner's live role, the snapshot the task was
            // submitted under), live or not.
            let snapshot = match uuid::Uuid::parse_str(&task.id) {
                Ok(id) => crate::perspective::task_snapshot(&state.db, id).await,
                Err(_) => None,
            };
            let role = crate::perspective::snapshot_role(live, snapshot.as_ref());
            let ttl = crate::coordinator::turn_deadline().as_secs() + 60;
            if let Some(token) = crate::auth::mint_harness_jwt(owner, role, &node, &task.conversation_id, ttl) {
                let loop_budget = apply_node_budget(&state.db, task, &node).await?;
                let req = TaskRequest {
                    task_id: task.id.clone(),
                    objective: task.objective.clone(),
                    conversation_id: task.conversation_id.clone(),
                    thread_id: task.thread_id.clone(),
                    channel: task.channel.clone(),
                    user: owner.to_string(),
                    model: task.model.clone(),
                    loops_done: task.loops,
                    loop_budget,
                    max_iterations,
                    token,
                    role_prompt: role_prompt.clone(),
                };
                let ack = tokio::time::timeout(
                    std::time::Duration::from_secs(3),
                    // Reply on the node's own prefix: survives a NATS reload (i70).
                    state.nats.send_request(task_subject(&node), crate::coordinator::node_request(&state.nats, &node, serde_json::to_vec(&req)?)),
                )
                .await;
                let body = match ack {
                    Ok(Ok(msg)) => Some(serde_json::from_slice::<Value>(&msg.payload).unwrap_or(Value::Null)),
                    _ => None,
                };
                match place_after(&node, &harness_answer(body.as_ref())) {
                    Placement::Dispatched { already } => {
                        if already {
                            tracing::info!(task = %task.id, node = %node, "task_already_on_node");
                        } else {
                            tracing::info!(task = %task.id, node = %node, "task_dispatched");
                        }
                        let marked = mark_running(&state.db, &task.id, Some(&node)).await?;
                        if cut_after_dispatch(&marked) {
                            tracing::info!(task = %task.id, node = %node, "task: stopped while its harness took it; cutting the run there");
                            send_cut(state, Some(&node), "running", &task.id).await;
                            return Ok(Started::ended("stopped"));
                        }
                        return Ok(Started::dispatched(node));
                    }
                    Placement::Queued { why: q, running, capacity } => {
                        // Busy is not dead: the task waits for THIS node's
                        // harness, which hands it back when a slot frees.
                        if let Marked::Ended(s) = mark_queued(&state.db, &task.id, &node).await? {
                            return Ok(Started::ended(&s));
                        }
                        tracing::info!(task = %task.id, node = %node, running, capacity, "task_queued_for_node");
                        return Ok(Started::queued(node.clone(), q));
                    }
                    Placement::Fallback { why: f, answered } => {
                        // No ack at all (or a refusal): the dead case.
                        // Running a node-placed task on the controller is
                        // a fallback, said so in the record and at warn.
                        why = f;
                        silent = (!answered).then(|| node.clone());
                        tracing::warn!(task = %task.id, node = %node, answered, "task: harness did not take it; running in process (fallback)");
                    }
                }
            } else {
                why = format!("no harness token could be minted for '{owner}' on node '{node}'");
            }
        } else {
            why = "this task has no owner, and a harness acts as a person — so it runs here".to_string();
        }
    }
    // In process: the controller's own harness. It acts as the owner's
    // account, narrowed to the snapshot the task was submitted under (i538),
    // so what it signs on the bus, a turn it sends to a node and the external
    // tools it is shown are no wider than that view. Resolved before the task
    // is marked running: a task that has an owner never runs as nobody.
    let snapshot = match uuid::Uuid::parse_str(&task.id) {
        Ok(id) => crate::perspective::task_snapshot(&state.db, id).await,
        Err(_) => None,
    };
    let principal = if owner.is_empty() {
        None
    } else {
        let mut p = task_principal(&state.db, owner, snapshot.clone()).await;
        if p.is_none() {
            // The account is active (read above), so a cached "none" is old.
            crate::bus_principal::invalidate_account(owner);
            p = task_principal(&state.db, owner, snapshot.clone()).await;
        }
        Some(p.ok_or_else(|| anyhow!("task {} not started: the identity of account '{owner}' could not be read", task.id))?)
    };
    let here = crate::agent_messages::controller_node();
    // The budget first: an unreadable one fails the start before the task
    // is marked running, not after.
    let loop_budget = apply_node_budget(&state.db, task, &here).await?;
    if let Marked::Ended(s) = mark_running(&state.db, &task.id, Some(&here)).await? {
        // The silent harness may have taken it all the same.
        send_cut(state, silent.as_deref(), "running", &task.id).await;
        return Ok(Started::ended(&s));
    }
    let req = TaskRequest {
        task_id: task.id.clone(),
        objective: task.objective.clone(),
        conversation_id: task.conversation_id.clone(),
        thread_id: task.thread_id.clone(),
        channel: task.channel.clone(),
        user: owner.to_string(),
        model: task.model.clone(),
        loops_done: task.loops,
        loop_budget,
        max_iterations,
        token: String::new(),
        role_prompt,
    };
    tokio::spawn(run_in_process(state.clone(), req, snapshot, principal));
    Ok(Started::here(here, why))
}

/// The bus principal an in-process task signs as: the owner's account
/// (live role and scopes), narrowed to the task's perspective snapshot
/// (i538), so a task submitted from a `user` view acts on the worker side as
/// a user. `None`: no enabled account.
pub(crate) async fn task_principal(
    db: &sqlx::PgPool,
    owner: &str,
    snapshot: Option<crate::perspective::RequesterPerspective>,
) -> Option<crate::bus_principal::Principal> {
    crate::bus_principal::account_principal(db, owner).await.map(|p| p.narrowed(snapshot))
}

/// The in-process runner as a boxed, type-erased future. A loop's tool
/// call (`noo_task_delegate`) starts a runner whose loops make tool calls;
/// without the erasure the three futures are one opaque type that refers
/// to itself, and the compiler cannot decide whether it is `Send`.
///
/// `principal` is the owner's, from [`start`]. `None` only for a task with no
/// owner: the runner is spawned, so no request principal reaches it, and the
/// no-principal fallback is the read-only floor.
fn run_in_process(
    st: std::sync::Arc<AppState>,
    req: TaskRequest,
    snapshot: Option<crate::perspective::RequesterPerspective>,
    principal: Option<crate::bus_principal::Principal>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
    Box::pin(async move {
        use futures::FutureExt;
        // A panic inside a spawned runner would end the tokio task and
        // leave the record `running` forever with no notice
        // Catch it, and finish the task as failed so the person sees
        // it and a resume does not pick a poisoned task back up.
        let outcome = std::panic::AssertUnwindSafe(async {
            let rt = crate::coordinator::InProcessRuntime::new(&st);
            match principal {
                Some(p) => {
                    crate::perspective::scope(snapshot, crate::bus_principal::with_principal(p, run_task_loops(rt, &req)))
                        .await
                }
                None => run_task_loops(rt, &req).await,
            }
        })
        .catch_unwind()
        .await;
        match outcome {
            Ok(Ok(final_state)) => tracing::info!(task = %req.task_id, state = %final_state, "task_finished"),
            Ok(Err(e)) => {
                tracing::error!(task = %req.task_id, error = %e, "task_runner_failed");
                let _ = finish(&st.db, &req.task_id, false, &format!("runner failed: {e}"), true).await;
            }
            Err(panic) => {
                let what = panic
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| panic.downcast_ref::<&str>().map(|s| s.to_string()))
                    .unwrap_or_else(|| "unknown panic".into());
                tracing::error!(task = %req.task_id, panic = %what, "task_runner_panicked");
                let _ = finish(&st.db, &req.task_id, false, &format!("runner panicked: {}", crate::text::clip(&what, 500)), true).await;
            }
        }
    })
}

/// Re-dispatch a node's unfinished tasks when its harness announces
/// itself, and take back this controller's own at boot. Tasks that were
/// `running` on a node whose harness never returns stay where they are
/// until the operator stops them — silently re-running them elsewhere
/// could double-execute their tools.
pub fn spawn_ready_watcher(state: std::sync::Arc<AppState>) {
    tokio::spawn(async move {
        use futures::StreamExt;
        // Boot: resume what THIS controller was running when it went down.
        let here = crate::agent_messages::controller_node();
        if let Ok(tasks) = list_unfinished_on(&state.db, &here).await {
            for t in tasks {
                tracing::info!(task = %t.id, "task: resuming in process after restart");
                if let Err(e) = start(&state, &t).await {
                    tracing::warn!(task = %t.id, error = %e, "task: resume failed");
                }
            }
        }
        let mut sub = match state.nats.subscribe("harness.ready.*".to_string()).await {
            Ok(s) => s,
            Err(e) => {
                tracing::error!(error = %e, "task: cannot watch harness.ready.*");
                return;
            }
        };
        while let Some(msg) = sub.next().await {
            let Some(node) = msg.subject.strip_prefix("harness.ready.") else { continue };
            let node = node.to_string();
            // i227 fix 1: the harness released these for making no progress.
            // Fail them before the hand-back below, or they would be handed
            // straight back to the node that gave up on them.
            let body: serde_json::Value = serde_json::from_slice(&msg.payload).unwrap_or_default();
            let (stalled, secs) = stalled_from_ready(&body);
            for id in stalled {
                fail_stalled(&state.db, &id, &msg.subject, secs).await;
            }
            // Tasks whose stop cut their loop there; the slot they
            // held is free, and the hand-back below moves the queue up.
            let used = used_from_ready(&body);
            for id in cut_from_ready(&body) {
                note_cut(&state.db, &id, &msg.subject, used.as_ref()).await;
            }
            match list_unfinished_on(&state.db, &node).await {
                Ok(tasks) if !tasks.is_empty() => {
                    tracing::info!(node = %node, count = tasks.len(), "task: harness ready; handing back its tasks");
                    for t in tasks {
                        if let Err(e) = start(&state, &t).await {
                            tracing::warn!(task = %t.id, error = %e, "task: hand-back failed");
                        }
                    }
                }
                Ok(_) => {}
                Err(e) => tracing::warn!(error = %e, "task: resume query failed"),
            }
        }
    });
}

/// The task ids a harness reported as stalled on `harness.ready`, and its
/// bound in seconds (i227 fix 1). Anything else in the body is ignored.
fn stalled_from_ready(body: &serde_json::Value) -> (Vec<String>, u64) {
    let ids = body
        .get("stalled")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|v| v.as_str()).map(str::to_string).collect())
        .unwrap_or_default();
    (ids, body.get("stall_secs").and_then(|v| v.as_u64()).unwrap_or(0))
}

/// Fail a task a node's harness released as stalled — only one that is
/// live AND on the node whose subject the report came in on: a node can
/// end its own work, never another node's.
async fn fail_stalled(db: &sqlx::PgPool, id: &str, ready_subject_seen: &str, secs: u64) {
    let task = match get(db, id).await {
        Ok(Some(t)) => t,
        Ok(None) => return,
        Err(e) => {
            tracing::warn!(task = id, error = %e, "task: stalled report not applied");
            return;
        }
    };
    let Some(node) = task.node.as_deref() else { return };
    if ready_subject(node) != ready_subject_seen || !matches!(task.state.as_str(), "open" | "running" | "checkpointed") {
        tracing::warn!(task = id, subject = ready_subject_seen, node, state = %task.state, "task: stalled report from another node or for a finished task; ignored");
        return;
    }
    match finish(db, id, false, &progress::stalled_note(node, secs), false).await {
        Ok(true) => tracing::warn!(event = "task_stalled", task = id, node, stall_secs = secs, "task: failed; its harness made no progress"),
        Ok(false) => {}
        Err(e) => tracing::warn!(task = id, error = %e, "task: stalled task not failed"),
    }
}

/// Every live task that has gone quiet (see [`is_stale`]), oldest first.
pub async fn list_stale(db: &sqlx::PgPool) -> Result<Vec<Task>> {
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!("{SELECT} WHERE t.state IN ('running','checkpointed') AND t.loop_budget > 0 AND t.budget_state IS NULL ORDER BY t.updated_at")))
        .fetch_all(db)
        .await?;
    Ok(rows.iter().map(row_to_task).filter(|t| t.stale).collect())
}

/// The stale-task sweep: every few minutes, offer queued tasks that have
/// waited a whole window again ([`offer_waiting_again`]), and name the live
/// tasks whose runner has gone quiet — to the log and to the operator
/// alert funnel, once per task per cooldown. It never re-runs or fails
/// them: a task's loops may have executed tools, and only the operator
/// knows whether the node is coming back. `noo tasks list` shows the
/// same tasks flagged; `noo tasks stop <id>` is the operator's answer.
pub fn spawn_stale_sweep(state: std::sync::Arc<AppState>) {
    const INTERVAL_SECS: u64 = 300;
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(INTERVAL_SECS)).await;
            crate::loop_health::record_tick("task_stale_sweep", INTERVAL_SECS);
            let stale = match list_stale(&state.db).await {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(error = %e, "task_stale_sweep: query failed");
                    continue;
                }
            };
            for t in stale {
                let since = t.last_checkpoint.clone().unwrap_or_else(|| t.updated_at.clone());
                tracing::warn!(task = %t.id, node = ?t.node, owner = ?t.owner, since = %since, "task_stale");
                crate::operator_alert::send_operator_alert_detached_with(
                    &state,
                    stale_alert(&t, &since),
                    3600,
                )
                .await;
            }
            offer_waiting_again(&state).await;
        }
    });
}

/// How long a queued task (`open`, assigned to a node whose harness said
/// busy) waits before the gateway offers it again (i227 fix 2): at least a
/// minute, `NOO_TASK_QUEUE_RECHECK_SECS` overrides, default ten minutes.
pub fn queue_recheck_after(get: &dyn Fn(&str) -> Option<String>) -> std::time::Duration {
    let secs = get("NOO_TASK_QUEUE_RECHECK_SECS").and_then(|v| v.trim().parse::<u64>().ok()).unwrap_or(600);
    std::time::Duration::from_secs(secs.max(60))
}

/// Queued tasks that have waited longer than `older_than`, oldest first
/// (`repo::tasks::waiting_ids`: no parked task, no aggregation parent).
async fn list_waiting(db: &sqlx::PgPool, older_than: std::time::Duration) -> Result<Vec<Task>> {
    let mut out = Vec::new();
    for id in crate::repo::tasks::waiting_ids(db, older_than.as_secs_f64()).await? {
        if let Some(t) = get(db, &id.to_string()).await? {
            out.push(t);
        }
    }
    Ok(out)
}

/// i227 fix 2: offer every task that has waited a whole recheck window for
/// a busy node again, through [`start`] and its rules: taken → running;
/// still busy → stays queued, its wait starting over; no answer at all →
/// the in-process fallback, said so in the record. A queued task used to be
/// handed out only on that node's `harness.ready`, so a node whose harness
/// never came back kept it `open` for good.
async fn offer_waiting_again(state: &std::sync::Arc<AppState>) {
    let waiting = match list_waiting(&state.db, queue_recheck_after(&|k| std::env::var(k).ok())).await {
        Ok(w) => w,
        Err(e) => {
            tracing::warn!(error = %e, "task_queue_recheck: query failed");
            return;
        }
    };
    for t in waiting {
        match start(state, &t).await {
            Ok(s) => tracing::info!(task = %t.id, was_queued_on = ?t.node, node = %s.node, dispatched = s.dispatched, queued = s.queued, "task_queue_recheck"),
            Err(e) => tracing::warn!(task = %t.id, error = %e, "task_queue_recheck: offer failed"),
        }
    }
}

/// How to name the thing that was running a task, for an operator.
///
/// A node id is actionable. A CONTAINER id is not: it belonged to a gateway
/// that has since been recreated, so there is no harness anywhere that will
/// claim the task back, and telling someone to restart it wastes their time.
/// The container id itself is evidence for the log, not the channel.
fn describe_runner(node: Option<&str>) -> String {
    match node {
        None => "an unnamed runner".to_string(),
        Some(n) if crate::agent_messages::is_container_id(n) => {
            "a gateway container that no longer exists — nothing will resume this".to_string()
        }
        Some(n) => n.to_string(),
    }
}

/// A node's tasks to hand back. A PARKED task (`budget_state` set) is not
/// one: it waits for its owner's resubmit or answer, not for a harness.
async fn list_unfinished_on(db: &sqlx::PgPool, node: &str) -> Result<Vec<Task>> {
    // `open` with a node: queued for that node's busy harness (i176).
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!("{SELECT} WHERE t.node = $1 AND t.state IN ('open','running','checkpointed') AND t.budget_state IS NULL ORDER BY t.created_at")))
        .bind(node)
        .fetch_all(db)
        .await?;
    Ok(rows.iter().map(row_to_task).collect())
}

/// The operator's page for a task nobody is running.
///
/// It opened with the UUID and named the node by whatever the record held,
/// so a morning's worth of pages read as six identical hex strings on a
/// container id ("Task e39546d9-… on 86c47f153ae0"), and the operator
/// asked what was actually running. What a page is FOR comes
/// first: the objective, then a short id to tell siblings apart; the full
/// id appears once, inside the command that shows it. What to do next
/// (stop it, or restart the harness), the runner's raw id and the loop
/// count are the log's.
pub fn stale_alert(t: &Task, since: &str) -> crate::operator_alert::OperatorAlert {
    let short: String = t.id.chars().take(8).collect();
    let resume = match t.node.as_deref() {
        // A container id here means the controller had no stable name when
        // it claimed the task, so no harness can be restarted to resume it
        // (#378).
        Some(n) if crate::agent_messages::is_container_id(n) => {
            "nothing will resume it; stop it, and set NODE_ID so the controller keeps its name"
        }
        _ => "restarting the node's harness resumes it",
    };
    crate::operator_alert::OperatorAlert::new(
        "task.stale",
        &t.id,
        format!(
            "⏳ Stale task: “{}” ({short}) on {} — {}, no checkpoint since {}.\n\
             Its runner has probably died. It is NOT re-run on its own — its loops may have executed tools.",
            excerpt(&t.objective),
            describe_runner(t.node.as_deref()),
            t.state,
            since,
        ),
    )
    .detail(format!(
        "runner {}; loop {} of {}; `noo tasks stop {}` ends it, {resume}",
        t.node.as_deref().unwrap_or("-"),
        t.loops,
        t.loop_budget,
        t.id,
    ))
    .investigate(format!("noo tasks show {}", t.id))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// i227 fix 1: the progress clock, the stall bound and the report a
    /// harness sends on `harness.ready`.
    #[test]
    fn a_stalled_task_is_measured_bounded_and_reported() {
        let id = "progress-clock-test-task";
        assert_eq!(progress::age(id), None);
        progress::touch(id);
        assert!(progress::age(id).is_some_and(|a| a < std::time::Duration::from_secs(5)));
        progress::forget(id);
        assert_eq!(progress::age(id), None);

        let env = |v: Option<&'static str>| move |k: &str| (k == progress::STALL_ENV).then_some(v).flatten().map(str::to_string);
        assert_eq!(progress::stall_bound(&env(None)).as_secs(), 2700);
        assert_eq!(progress::stall_bound(&env(Some("1200"))).as_secs(), 1200);
        assert_eq!(progress::stall_bound(&env(Some("30"))).as_secs(), 600, "never under ten minutes");
        assert_eq!(progress::stall_bound(&env(Some("soon"))).as_secs(), 2700);

        let note = progress::stalled_note("node-mac", 2700);
        assert!(note.starts_with("stalled:") && note.contains("node-mac") && note.contains("2700 s"), "{note}");

        let body = json!({"node": "node-mac", "slot_freed": true, "stalled": ["a", 7, "b"], "stall_secs": 2700});
        assert_eq!(stalled_from_ready(&body), (vec!["a".to_string(), "b".to_string()], 2700));
        assert_eq!(stalled_from_ready(&json!({"node": "node-mac"})), (Vec::new(), 0));
    }

    /// i227 fix 2: the recheck window, and the sweep offering a long-queued
    /// task again through `start` — only open tasks on a node, never a parked
    /// one or an aggregation parent.
    #[test]
    fn a_long_queued_task_is_offered_again() {
        let env = |v: Option<&'static str>| move |k: &str| (k == "NOO_TASK_QUEUE_RECHECK_SECS").then_some(v).flatten().map(str::to_string);
        assert_eq!(queue_recheck_after(&env(None)).as_secs(), 600);
        assert_eq!(queue_recheck_after(&env(Some("900"))).as_secs(), 900);
        assert_eq!(queue_recheck_after(&env(Some("5"))).as_secs(), 60, "at least a minute");
        assert_eq!(queue_recheck_after(&env(Some("later"))).as_secs(), 600);

        let own = crate::test_src::own_code(include_str!("tasks.rs"));
        let sweep = crate::test_src::fn_body(&own, "pub fn spawn_stale_sweep(");
        assert!(sweep.contains("offer_waiting_again(&state).await;"), "the sweep offers queued tasks again");
        let repo = crate::test_src::own_code(include_str!("repo/tasks.rs"));
        let list = crate::test_src::fn_body(&repo, "pub async fn waiting_ids<");
        assert!(own.split("async fn list_waiting(").nth(1).unwrap().contains("crate::repo::tasks::waiting_ids(db, older_than.as_secs_f64())"));
        for clause in ["state = 'open'", "node IS NOT NULL", "budget_state IS NULL", "loop_budget > 0", "updated_at < now() - make_interval(secs => $1)"] {
            assert!(list.contains(clause), "{clause}");
        }
        let offer = crate::test_src::fn_body(&own, "async fn offer_waiting_again(");
        assert!(offer.contains("start(state, &t).await"), "the offer goes through start's rules");
    }

    /// i171: the text a tool-less loop ends with is the task's result —
    /// only while the task is still the runner's to finish.
    #[test]
    fn a_text_only_loop_answers_the_task() {
        assert!(text_answer("checkpointed", 0, "ok"));
        assert!(text_answer("running", 0, "  ok\n"));
        // the model finished, or the owner stopped it, or it parked: not ours
        for state in ["done", "failed", "stopped", "awaiting_clarification", "open"] {
            assert!(!text_answer(state, 0, "ok"), "{state}");
        }
        // it called a tool (even noo_task_done): still working, or finished through it
        assert!(!text_answer("checkpointed", 1, "ok"));
        // nothing said is not an answer
        assert!(!text_answer("checkpointed", 0, "   "));
    }

    /// The runner takes the text answer AFTER the loop's checkpoint (so the
    /// usage and the note are recorded first) and BEFORE the failure and
    /// budget decisions.
    #[test]
    fn the_text_answer_is_read_after_the_checkpoint_and_before_the_budget() {
        let src = include_str!("tasks.rs");
        let body = &src[src.find("pub async fn run_task_loops").unwrap()..src.find("// ── dispatch and resume").unwrap()];
        let checkpoint = body.find("rt.checkpoint(&req.task_id, loops, Some(&note), false)").unwrap();
        let answer = body.find("text_answer(&after, r.tool_calls.len(), &r.response)").unwrap();
        let finish = body.find("rt.finish_text(").unwrap();
        let budget = body.find("keep_looping(&after").unwrap();
        assert!(checkpoint < answer && answer < finish && finish < budget);
    }

    #[test]
    fn tools_called_counts_names_and_drops_bookkeeping() {
        let t = fold_tools(vec![
            ("noo_task_done".into(), 1),
            ("noo_rag_status".into(), 2),
            ("noo_agent_message".into(), 3),
            ("noo_graph_stats".into(), 5),
        ]);
        assert_eq!(t.count, 7);
        assert_eq!(t.names, vec!["noo_graph_stats", "noo_rag_status"]);
        assert_eq!(t.refs(), vec!["tool:noo_graph_stats", "tool:noo_rag_status"]);
    }

    #[test]
    fn a_task_that_called_nothing_has_empty_evidence_not_missing_evidence() {
        let t = fold_tools(vec![("noo_task_done".into(), 1)]);
        assert_eq!(t, ToolsCalled { count: 0, names: vec![] });
        assert!(t.refs().is_empty());
        assert_eq!(serde_json::to_value(&t).unwrap(), serde_json::json!({"count": 0, "names": []}));
    }

    #[test]
    fn evidence_refs_stay_within_what_an_envelope_accepts() {
        let t = ToolsCalled { count: 99, names: (0..40).map(|i| format!("t{i}")).chain(["x".repeat(200)]).collect() };
        let refs = t.refs();
        assert!(refs.len() <= crate::agent_messages::MAX_REFS);
        assert!(refs.iter().all(|r| r.len() <= crate::agent_messages::MAX_ID_LEN));
    }

    #[test]
    fn a_task_that_called_no_tool_is_refused_once_then_honoured_and_marked() {
        // The first live task finished on loop 1 with
        // invented numbers and no tool call behind them.
        assert_eq!(evidence_verdict(0, false), Evidence::Refuse);
        assert_eq!(evidence_verdict(0, true), Evidence::DoneWithoutTools);
        assert_eq!(evidence_verdict(3, false), Evidence::Done);
        assert_eq!(evidence_verdict(1, true), Evidence::Done);
    }

    #[test]
    fn a_refusal_is_remembered_per_task() {
        assert!(!refused_before("t-216-a"));
        note_refusal("t-216-a");
        assert!(refused_before("t-216-a"));
        assert!(!refused_before("t-216-b"));
    }

    #[test]
    fn a_stale_page_leads_with_the_objective_not_the_uuid() {
        let t = Task {
            id: "e39546d9-563e-4cc4-a5bc-e4466ea4ca9f".into(),
            objective: "Reply with the single word: ok".into(),
            owner: Some("owner".into()),
            node: Some("host3".into()),
            state: "checkpointed".into(),
            conversation_id: "c".into(),
            thread_id: "thr_1".into(),
            channel: "task".into(),
            model: None,
            loops: 1,
            loop_budget: 1,
            last_checkpoint: None,
            last_note: None,
            result: None,
            error: None,
            created_at: "t0".into(),
            updated_at: "t1".into(),
            parent_id: None,
            role: None,
            budget_default: false,
            stale: true,
            token_budget: None,
            tokens_spent: 0,
            budget_state: None,
            remaining: None,
            created_via: None,
        };
        let alert = stale_alert(&t, "2026-09-22T00:20:26Z");
        let text = crate::egress::system(&alert, "ref-0").into_string();
        let obj = text.find("Reply with the single word: ok").expect("objective present");
        let uuid = text.find("e39546d9-563e").expect("full id present, in the command");
        assert!(obj < uuid, "the objective must come before the uuid: {text}");
        assert!(text.contains("(e39546d9)"), "{text}");
        assert!(text.contains("on host3"), "{text}");
        assert!(text.contains("Next: `noo tasks show e39546d9-563e-4cc4-a5bc-e4466ea4ca9f`"), "{text}");
        assert_eq!(text.matches("e39546d9-563e").count(), 1, "the full id appears once: {text}");
        // How to end it is the log's, with the loop count.
        assert!(alert.detail.contains("noo tasks stop e39546d9-563e-4cc4-a5bc-e4466ea4ca9f"), "{}", alert.detail);
        assert!(alert.detail.contains("loop 1 of 1"), "{}", alert.detail);
    }

    #[test]
    fn subjects_and_prompts_are_shaped() {
        assert_eq!(task_subject("host8"), "harness.task.host8");
        assert_eq!(ready_subject("a.b"), "harness.ready.a_b");
        let p = objective_prompt("ship it", "thr_1", 5);
        assert!(p.contains("ship it") && p.contains("noo_task_done") && p.contains("thr_1") && p.contains("5 loops"));
        assert!(continuation_prompt("ship it", 3, 5).contains("loop 3 of 5"));
    }

    /// PINNED: a runner stops on any terminal state and on the budget,
    /// and continues only while the task is live.
    /// noomesh-internal i176, the decision itself: what each harness reply
    /// does to a node-placed task.
    #[test]
    fn a_harness_reply_decides_where_a_task_goes() {
        use serde_json::json;
        let busy = json!({"ack": false, "busy": true, "node": "node-mac", "running": 8, "capacity": 8});
        assert_eq!(harness_answer(Some(&busy)), HarnessAnswer::Busy { running: 8, capacity: 8 });
        match place_after("node-mac", &harness_answer(Some(&busy))) {
            Placement::Queued { why, running: 8, capacity: 8 } => {
                assert!(why.contains("busy (8 of 8 running)") && why.contains("queued for it"), "{why}");
                assert!(!why.contains("fallback") && !why.contains("in process"), "a busy node never means the controller: {why}");
            }
            other => panic!("busy must queue: {other:?}"),
        }
        let taken = json!({"ack": true, "node": "node-mac"});
        assert_eq!(place_after("node-mac", &harness_answer(Some(&taken))), Placement::Dispatched { already: false });
        let already = json!({"ack": true, "already": true, "node": "node-mac"});
        assert_eq!(place_after("node-mac", &harness_answer(Some(&already))), Placement::Dispatched { already: true });
        assert_eq!(harness_answer(None), HarnessAnswer::Silent);
        match place_after("node-mac", &harness_answer(None)) {
            Placement::Fallback { why, answered: false } => assert!(why.contains("did not answer within 3s") && why.ends_with("(fallback)"), "{why}"),
            other => panic!("silence is the fallback: {other:?}"),
        }
        let refused = json!({"ack": false, "node": "node-mac"});
        match place_after("node-mac", &harness_answer(Some(&refused))) {
            Placement::Fallback { why, answered: true } => assert!(why.contains("refused") && why.ends_with("(fallback)"), "{why}"),
            other => panic!("a refusal is the fallback: {other:?}"),
        }
        assert_eq!(harness_answer(Some(&json!("garbage"))), HarnessAnswer::Refused);
        // The outcome the API shows for each.
        let q = Started::queued("node-mac".into(), "busy");
        assert!(q.queued && !q.dispatched);
        assert!(Started::dispatched("node-mac".into()).dispatched);
        let f = Started::here("ctrl".into(), "fallback");
        assert!(!f.queued && !f.dispatched);
    }

    /// noomesh-internal i176: a busy harness keeps the task on its node;
    /// only no answer at all runs it on the controller, and says so.
    #[test]
    fn a_busy_node_queues_the_task_and_only_silence_falls_back() {
        let q = Started::queued("node-mac".into(), "busy");
        assert!(q.queued && !q.dispatched && q.node() == "node-mac");
        assert!(!Started::dispatched("node-mac".into()).queued && !Started::here("ctrl".into(), "x").queued);
        let src = include_str!("tasks.rs").split("fn a_busy_node_queues_the_task_and_only_silence_falls_back").next().unwrap();
        let start = src.split("pub async fn start(").nth(1).unwrap().split("\nfn run_in_process(").next().unwrap();
        let decide = start.find("place_after(&node, &harness_answer(").expect("the reply goes through the one rule");
        let after = &start[decide..];
        let queued = after.find("Placement::Queued {").expect("the queued arm");
        assert!(after[queued..].find("mark_queued(").unwrap() < after[queued..].find("return Ok(Started::queued(").unwrap(), "queued: state set, then returned");
        let fallback = after.find("Placement::Fallback {").expect("the fallback arm");
        assert!(after[fallback..].contains("tracing::warn!(task = %task.id, node = %node, answered"), "the controller run is logged at warn");
        assert!(!after[queued..fallback].contains("tracing::warn!"), "a queued task is not a warning");
        let unfinished = &src[src.find("async fn list_unfinished_on").unwrap()..];
        assert!(unfinished[..500].contains("t.state IN ('open','running','checkpointed')"), "a queued (open) task is handed back");
    }

    #[test]
    fn keep_looping_rule() {
        assert!(keep_looping("checkpointed", 1, 5));
        assert!(keep_looping("running", 4, 5));
        assert!(!keep_looping("checkpointed", 5, 5));
        for s in ["done", "failed", "stopped", "open"] {
            assert!(!keep_looping(s, 1, 5), "{s}");
        }
    }

    fn t(state: &str, role: &str, result: Option<&str>, error: Option<&str>) -> Task {
        Task {
            id: "x".into(), objective: "o".into(), owner: None, node: None, state: state.into(), conversation_id: "c".into(),
            thread_id: "thr".into(), channel: "task".into(), model: None, loops: 0, loop_budget: 5, last_checkpoint: None,
            last_note: None, result: result.map(str::to_string), error: error.map(str::to_string), created_at: String::new(),
            updated_at: String::new(), parent_id: Some("p".into()), role: Some(role.into()), budget_default: false, stale: false,
            token_budget: None, tokens_spent: 0, budget_state: None, remaining: None, created_via: None,
        }
    }

    /// PINNED (phase 3): a parent settles only when every child has, into
    /// done with the results joined or failed naming the failures.
    #[test]
    fn aggregation_waits_for_every_child_then_settles() {
        assert_eq!(aggregate(&[t("done", "researcher", Some("a"), None), t("running", "analyst", None, None)]), None);
        let (ok, text) = aggregate(&[t("done", "researcher", Some("a"), None), t("done", "analyst", Some("b"), None)]).unwrap();
        assert!(ok && text.contains("[researcher] a") && text.contains("[analyst] b"));
        let (ok, text) = aggregate(&[t("done", "researcher", Some("a"), None), t("failed", "analyst", None, Some("boom"))]).unwrap();
        assert!(!ok && text.contains("[analyst] failed: boom") && !text.contains("researcher"));
        let (ok, _) = aggregate(&[t("stopped", "coder", None, None)]).unwrap();
        assert!(!ok);
        assert_eq!(aggregate(&[]), Some((true, String::new())));
    }

    /// PINNED: stale = live, loops itself, quiet longer than
    /// the window. Terminal states, aggregation parents and fresh
    /// checkpoints are never stale; an unknown last time is not either.
    #[test]
    fn staleness_is_quiet_live_looping_tasks_only() {
        std::env::set_var("NOO_TASK_STALE_SECS", "600");
        let now = chrono::Utc::now();
        let old = Some(now - chrono::Duration::seconds(601));
        let fresh = Some(now - chrono::Duration::seconds(30));
        assert!(is_stale("running", old, true, now));
        assert!(is_stale("checkpointed", old, true, now));
        assert!(!is_stale("running", fresh, true, now));
        assert!(!is_stale("done", old, true, now));
        assert!(!is_stale("stopped", old, true, now));
        assert!(!is_stale("running", old, false, now), "an aggregation parent never loops");
        assert!(!is_stale("running", None, true, now));
        std::env::remove_var("NOO_TASK_STALE_SECS");
    }

    /// PINNED (i83 G): the token switch runs at the loop boundary — once per
    /// loop, BEFORE the loop's `run_inner`, after the loop-budget check —
    /// and the loop's tokens are accounted AFTER it. Nothing inside a turn
    /// (the agent loop, the coordinator) ever consults the budget, so a
    /// running turn is never interrupted.
    #[test]
    fn the_budget_switch_sits_at_the_loop_boundary_never_inside_a_turn() {
        let src = include_str!("tasks.rs");
        let body = &src[src.find("pub async fn run_task_loops").unwrap()..src.find("// ── dispatch and resume").unwrap()];
        assert_eq!(body.matches("rt.budget_check(").count(), 1, "one check per loop");
        let check = body.find("rt.budget_check(").unwrap();
        let run = body.find("crate::coordinator::run_inner(").expect("the loop");
        let loop_budget = body.find("if loops >= req.loop_budget").unwrap();
        let usage = body.find("rt.loop_usage(").expect("the loop's tokens are accounted");
        assert!(loop_budget < check && check < run, "the check comes before the loop starts");
        assert!(run < usage, "the tokens are accounted after the loop ends");
        assert!(body[check..run].contains("if !check.proceed"), "a no stops the runner before the loop");
        for (name, other) in [
            ("coordinator/agent_loop.rs", include_str!("coordinator/agent_loop.rs")),
            ("tools.rs", include_str!("tools.rs")),
        ] {
            assert!(!other.contains("task_budget::check("), "{name} must not check the budget mid-turn");
        }
    }

    /// A parked task is neither handed back to a harness nor paged stale:
    /// it waits for its owner.
    #[test]
    fn parked_tasks_are_not_resumed_or_paged() {
        let src = include_str!("tasks.rs");
        let unfinished = &src[src.find("async fn list_unfinished_on").unwrap()..];
        assert!(unfinished[..400].contains("t.budget_state IS NULL"));
        let stale = &src[src.find("pub async fn list_stale").unwrap()..];
        assert!(stale[..400].contains("t.budget_state IS NULL"));
    }

    #[test]
    fn the_cluster_budget_is_bounded_and_defaults() {
        std::env::remove_var("NOO_TASK_LOOP_BUDGET");
        assert_eq!(cluster_loop_budget(), DEFAULT_LOOP_BUDGET);
        std::env::set_var("NOO_TASK_LOOP_BUDGET", "7");
        assert_eq!(cluster_loop_budget(), 7);
        std::env::set_var("NOO_TASK_LOOP_BUDGET", "0");
        assert_eq!(cluster_loop_budget(), DEFAULT_LOOP_BUDGET);
        std::env::set_var("NOO_TASK_LOOP_BUDGET", "9999");
        assert_eq!(cluster_loop_budget(), DEFAULT_LOOP_BUDGET);
        std::env::remove_var("NOO_TASK_LOOP_BUDGET");
    }

    #[test]
    fn roles_resolve_to_their_prompts_and_aggregations_have_no_budget() {
        assert!(role_prompt_for(Some("Reviewer")).unwrap().len() > 20);
        assert_eq!(role_prompt_for(Some("nope")), None);
        assert_eq!(role_prompt_for(None), None);
        let mut p = t("open", "x", None, None);
        p.loop_budget = 0;
        assert!(p.is_aggregation());
    }

    #[test]
    fn task_requests_round_trip_and_excerpts_cap() {
        let req = TaskRequest {
            task_id: "t".into(), objective: "o".into(), conversation_id: "c".into(), thread_id: "thr".into(),
            channel: "task".into(), user: "alice".into(), model: None, loops_done: 0, loop_budget: 3, max_iterations: 8, token: "k".into(),
            role_prompt: Some("be terse".into()),
        };
        let back: TaskRequest = serde_json::from_value(serde_json::to_value(&req).unwrap()).unwrap();
        assert_eq!(back, req);
        assert_eq!(excerpt("  hi  "), "hi");
        assert!(excerpt(&"x".repeat(1000)).ends_with('…'));
    }
}

#[cfg(test)]
mod stale_alert_tests {
    use super::describe_runner;

    #[test]
    fn a_node_name_is_reported_as_itself() {
        assert_eq!(describe_runner(Some("host3")), "host3");
    }

    #[test]
    fn a_container_id_says_nothing_will_resume_it() {
        // The failure this replaced: the alert named a container that no
        // longer existed and told the operator to restart its harness.
        let msg = describe_runner(Some("86c47f153ae0"));
        assert!(msg.contains("no longer exists"), "{msg}");
        assert!(msg.contains("nothing will resume"), "{msg}");
        assert!(!msg.contains("86c47f153ae0"), "the container id is the log's, not the channel's: {msg}");
    }

    #[test]
    fn a_container_runner_page_says_how_to_stop_it_recurring() {
        let t = super::Task {
            id: "e39546d9-563e-4cc4-a5bc-e4466ea4ca9f".into(),
            objective: "o".into(),
            owner: None,
            node: Some("86c47f153ae0".into()),
            state: "running".into(),
            conversation_id: "c".into(),
            thread_id: "t".into(),
            channel: "task".into(),
            model: None,
            loops: 2,
            loop_budget: 5,
            last_checkpoint: None,
            last_note: None,
            result: None,
            error: None,
            created_at: "t0".into(),
            updated_at: "t1".into(),
            parent_id: None,
            role: None,
            budget_default: false,
            stale: true,
            token_budget: None,
            tokens_spent: 0,
            budget_state: None,
            remaining: None,
            created_via: None,
        };
        let alert = super::stale_alert(&t, "t1");
        assert!(alert.detail.contains("NODE_ID"), "it must say how to stop it recurring: {}", alert.detail);
        assert!(alert.detail.contains("86c47f153ae0"), "{}", alert.detail);
        assert!(!alert.summary.contains("86c47f153ae0"), "{}", alert.summary);
    }

    #[test]
    fn no_node_at_all_is_said_plainly() {
        assert_eq!(describe_runner(None), "an unnamed runner");
    }
}

/// An unreadable prior state stops mark_running with its cause (i460): read
/// as "not running", a resume re-emitted the once-only state event.
#[cfg(test)]
mod mark_running_read_error_tests {
    #[tokio::test]
    async fn an_unreadable_prior_state_is_an_error_before_any_write() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(200))
            .connect_lazy("postgres://nobody@127.0.0.1:1/nothing")
            .expect("lazy pool");
        let id = uuid::Uuid::new_v4().to_string();
        let e = super::mark_running(&pool, &id, None).await.expect_err("an unreadable DB is an error");
        assert!(format!("{e:#}").contains("state before marking it running"), "{e:#}");
    }
}

#[cfg(test)]
mod cut_tests {
    //! A stop for a task on a node's harness is sent there and cuts the
    //! loop in flight; the cut task says so, and claims no checkpoint.
    use super::*;

    #[test]
    fn a_running_task_on_a_node_is_cut_there() {
        let (subject, body) = cut_signal(Some("node-a"), "running", "t-1").expect("cut");
        assert_eq!(subject, task_subject("node-a"));
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&body).unwrap(), json!({"stop": "t-1"}));
        assert!(cut_signal(Some("node-a"), "checkpointed", "t-1").is_some(), "between loops it still holds the slot");
    }

    #[test]
    fn nothing_is_sent_for_a_task_that_is_not_running_anywhere() {
        assert!(cut_signal(None, "running", "t-1").is_none());
        assert!(cut_signal(Some(""), "running", "t-1").is_none());
        for was in ["open", "done", "failed", "stopped"] {
            assert!(cut_signal(Some("node-a"), was, "t-1").is_none(), "{was}");
        }
    }

    /// The controller's own node may run a harness, so its tasks are sent
    /// their stop too; the harness says whether it held the task.
    #[test]
    fn a_task_on_the_controllers_own_node_is_sent_its_stop() {
        let here = crate::agent_messages::controller_node();
        let (subject, _) = cut_signal(Some(&here), "running", "t-1").expect("sent");
        assert_eq!(subject, task_subject(&here));
    }

    /// `cut` is what the harness confirmed, never what was sent.
    #[test]
    fn a_cut_is_confirmed_only_by_the_harness() {
        assert_eq!(cut_answer(br#"{"cut": true, "ended": true, "node": "n"}"#), Cut::Confirmed);
        assert_eq!(cut_answer(br#"{"cut": false, "ended": false, "node": "n"}"#), Cut::NotHeld);
        for other in [&b""[..], b"{}", b"not json", br#"{"ack": true}"#, br#"{"cut": "yes"}"#] {
            assert_eq!(cut_answer(other), Cut::Unconfirmed);
        }
        let names = [Cut::NotRunning, Cut::Confirmed, Cut::NotHeld, Cut::Unconfirmed, Cut::NotSent].map(Cut::as_str);
        assert_eq!(names, ["not_running", "cut", "not_held", "unconfirmed", "not_sent"]);
    }

    #[test]
    fn only_a_confirmed_cut_counts_as_cut() {
        assert!(Cut::Confirmed.confirmed());
        for other in [Cut::NotRunning, Cut::NotHeld, Cut::Unconfirmed, Cut::NotSent] {
            assert!(!other.confirmed(), "{other:?}");
        }
    }

    #[test]
    fn an_accounts_stop_counts_confirmed_and_unconfirmed_cuts() {
        let got = AccountStop::of(&[Cut::NotRunning, Cut::Confirmed, Cut::Confirmed, Cut::NotHeld, Cut::Unconfirmed, Cut::NotSent]);
        assert_eq!(got, AccountStop { stopped: 6, cut: 2, unconfirmed: 2 });
        assert_eq!(AccountStop::of(&[]), AccountStop::default());
    }

    #[test]
    fn a_cut_loops_usage_is_read_from_its_harness_report() {
        let used = crate::coordinator::LoopUsed { model: "m".into(), backend: "vllm".into(), prompt_tokens: 900, completion_tokens: 40 };
        let body = json!({"node": "n", "slot_freed": true, "cut": ["a"], "used": used});
        assert_eq!(used_from_ready(&body), Some(used));
        assert_eq!(used_from_ready(&json!({"cut": ["a"]})), None, "a harness that reports none");
        assert_eq!(used_from_ready(&json!({"cut": ["a"], "used": null})), None);
        let two = json!({"cut": ["a", "b"], "used": {"model": "m", "backend": "vllm", "prompt_tokens": 1, "completion_tokens": 1}});
        assert_eq!(used_from_ready(&two), None, "whose it is cannot be told");
    }

    #[test]
    fn the_cut_note_claims_no_checkpoint_it_did_not_reach() {
        let n = cut_note("node-a", 3);
        assert!(n.starts_with("stopped mid-loop: the stop cut loop 4 on node-a"), "{n}");
        assert!(n.contains("nothing after the last checkpoint (3 loop(s) done) is kept"), "{n}");
        assert!(!n.contains("ends at its") && !n.contains("checkpoint reached"), "{n}");
    }

    #[test]
    fn a_cut_report_applies_only_from_the_tasks_node_and_to_a_stopped_task() {
        let subj = ready_subject("node-a");
        assert!(cut_note_applies(Some("node-a"), "stopped", &subj));
        assert!(!cut_note_applies(Some("node-b"), "stopped", &subj), "another node's report");
        assert!(!cut_note_applies(Some("node-a"), "running", &subj), "not stopped: not cut");
        assert!(!cut_note_applies(None, "stopped", &subj));
    }

    /// Every task of the account is stopped before the first cut frees a
    /// slot, and the cuts come from what the stop itself returned. Held on
    /// the routine's own source: it needs a bus to run.
    #[test]
    fn a_disabled_accounts_tasks_are_all_stopped_before_any_is_cut() {
        let own = crate::test_src::own_code(include_str!("tasks.rs"));
        let body = crate::test_src::fn_body(&own, "pub async fn stop_account_tasks(");
        let stop = body.find("let tasks = crate::repo::tasks::stop_all_of_owner(&state.db, owner, None).await").expect("one stop for all");
        let cut = body.find("cut_stopped(state, &tasks, \"account_disabled\").await").expect("the loops in flight are cut");
        assert!(stop < cut, "stop all, then cut what was stopped");
        assert_eq!(body.matches("crate::repo::tasks::").count(), 1, "no earlier listing");
        let body = crate::test_src::fn_body(&own, "pub async fn cut_stopped(");
        assert!(body.contains("for (id, node, was) in tasks {") && body.contains("send_cut(state, node.as_deref(), was,"), "each is cut");
        assert!(body.contains(".buffered(CUTS_AT_ONCE)") && !body.contains("buffer_unordered"), "a bounded number at once, in order");
        assert!(body.find("emit_revoked(").unwrap() < body.find("emit_final_state(").unwrap(), "the reason, then the final state");
    }

    #[test]
    fn the_ready_body_names_the_cut_tasks() {
        assert_eq!(cut_from_ready(&json!({"node": "n", "slot_freed": true, "cut": ["a", "b"]})), vec!["a", "b"]);
        assert!(cut_from_ready(&json!({"node": "n", "slot_freed": true})).is_empty());
    }
}

#[cfg(test)]
mod start_guard_tests {
    //! A task starts only for an account that is active, and a task that has
    //! ended is not started again.
    use super::*;
    use crate::auth::Role;
    use crate::ops::tests::{dead_pool, scratch, DB_LOCK};

    fn task_of(owner: Option<&str>) -> Task {
        Task {
            id: uuid::Uuid::new_v4().to_string(), objective: "o".into(), owner: owner.map(str::to_string), node: None, state: "open".into(),
            conversation_id: "c".into(), thread_id: "thr_1".into(), channel: "task".into(), model: None, loops: 0, loop_budget: 3,
            last_checkpoint: None, last_note: None, result: None, error: None, created_at: "t0".into(), updated_at: "t0".into(),
            parent_id: None, role: None, budget_default: false, stale: false, token_budget: None, tokens_spent: 0, budget_state: None,
            remaining: None, created_via: None,
        }
    }

    async fn made(db: &sqlx::PgPool, owner: Option<&str>) -> Task {
        create_task(db, NewTask { owner, objective: "check the account", ..Default::default() }).await.expect("create")
    }

    async fn state_now(db: &sqlx::PgPool, t: &Task) -> String {
        get(db, &t.id).await.expect("read").expect("a row").state
    }

    #[tokio::test]
    async fn an_account_that_could_not_be_read_neither_starts_nor_stops_a_task() {
        let got = admit(&dead_pool(), &task_of(Some("start-guard-unread"))).await.expect("not an attempt to stop it");
        assert!(matches!(&got, Admission::Unread(why) if why.contains("start-guard-unread") && why.contains("could not be read")), "{got:?}");
    }

    #[tokio::test]
    async fn a_task_with_no_owner_runs_without_asking_for_an_account() {
        assert_eq!(admit(&dead_pool(), &task_of(None)).await.unwrap(), Admission::Unattended);
        assert_eq!(admit(&dead_pool(), &task_of(Some(""))).await.unwrap(), Admission::Unattended);
    }

    #[tokio::test]
    async fn an_ended_task_is_not_asked_about_at_a_checkpoint() {
        for s in ["done", "failed", "stopped"] {
            assert_eq!(recheck_owner(&dead_pool(), "not-read", s.to_string()).await.unwrap(), s);
        }
        // Live, and nothing can be read: the loop goes on.
        let id = uuid::Uuid::new_v4().to_string();
        assert_eq!(recheck_owner(&dead_pool(), &id, "checkpointed".into()).await.unwrap(), "checkpointed");
    }

    #[test]
    fn a_run_taken_by_a_harness_is_cut_only_when_the_task_was_stopped() {
        assert!(cut_after_dispatch(&Marked::Ended("stopped".into())));
        assert!(cut_after_dispatch(&Marked::Ended("gone".into())));
        for m in [Marked::Yes, Marked::Ended("done".into()), Marked::Ended("failed".into())] {
            assert!(!cut_after_dispatch(&m), "{m:?}");
        }
        assert!(cut_signal(Some("node_a"), "running", "t-1").is_some(), "and that cut reaches the node");
    }

    /// `start` needs a gateway to run, so its order is held on its source:
    /// the account before any run, and no run after a lost mark.
    #[test]
    fn start_asks_for_the_account_before_any_run_and_heeds_a_lost_mark() {
        let own = crate::test_src::own_code(include_str!("tasks.rs"));
        let body = crate::test_src::fn_body(&own, "pub async fn start(");
        let row = body.find("match live_now(&state.db, &task.id).await?").expect("the row is read again");
        let admit = body.find("match admit(&state.db, task).await?").expect("the account is asked for");
        assert!(row < admit && body[row..admit].contains("Err(ended) => return Ok(Started::ended(&ended))"), "an ended task goes no further");
        assert!(body.contains("send_cut(state, silent.as_deref(), \"running\", &task.id)"), "a harness that did not answer in time is told too");
        for run in ["task.is_aggregation()", "harness_node_explained(", "send_request(", "mark_running(", "tokio::spawn(run_in_process("] {
            assert!(admit < body.find(run).unwrap_or_else(|| panic!("{run} is gone")), "{run} comes after the account");
        }
        let inactive = &body[body.find("Admission::Inactive").unwrap()..];
        assert!(inactive.find("return Ok(Started::not_started(").unwrap() < inactive.find("Admission::Unread(why) => return Err(").unwrap());
        let cut = body.find("if cut_after_dispatch(&marked)").expect("a lost mark after a dispatch");
        assert!(body[cut..].find("send_cut(state, Some(&node), \"running\", &task.id)").unwrap() < body[cut..].find("return Ok(Started::dispatched(node))").unwrap());
        assert_eq!(body.matches("mark_running(").count(), 3, "aggregation, harness, in process");
        assert_eq!(body.matches("if let Marked::Ended(s) = mark_").count(), 3, "aggregation, queued, in process: nothing runs after a lost mark");
        let spawn = body.find("tokio::spawn(run_in_process(").unwrap();
        assert!(body[..spawn].rfind("return Ok(Started::ended(&s));").unwrap() > body.rfind("mark_running(").unwrap(), "in process: a lost mark returns before the spawn");
        assert!(body.contains("Some(p.ok_or_else("), "a task with an owner never runs as nobody");
    }

    #[test]
    fn an_in_process_checkpoint_asks_for_the_account() {
        let own = crate::test_src::own_code(include_str!("coordinator/runtime.rs"));
        let at = own.find("impl TaskRuntime for InProcessRuntime<'_>").expect("the in-process runtime");
        let body = crate::test_src::fn_body(&own[at..], "async fn checkpoint(");
        let write = body.find("crate::tasks::checkpoint(").expect("records the checkpoint");
        assert!(write < body.find("crate::tasks::recheck_owner(&self.state.db, task_id, after)").expect("then asks for the account"));
        // The runner ends on the state it is handed.
        assert!(!keep_looping("stopped", 1, 5) && !text_answer("stopped", 0, "an answer"));
    }

    // ── against a real schema (skipped without NOO_BROKER_TEST_DSN) ──

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_task_of_an_inactive_account_is_stopped_once_and_not_offered_again() {
        let _serial = DB_LOCK.lock().await;
        let Some(db) = scratch("task_owner_inactive").await else { return };
        crate::repo::perspectives::fixtures::add_user(&db, "sg-alice", "user").await;
        crate::repo::perspectives::fixtures::add_user(&db, "sg-bob", "operator").await;
        let (a, b) = (made(&db, Some("sg-alice")).await, made(&db, Some("sg-bob")).await);
        for t in [&a, &b] {
            assert_eq!(mark_queued(&db, &t.id, "node_a").await.unwrap(), Marked::Yes);
        }
        assert_eq!(admit(&db, &a).await.unwrap(), Admission::Active(Role::User));
        crate::repo::conversations::fixtures::disable_user(&db, "sg-alice").await;
        assert_eq!(admit(&db, &a).await.unwrap(), Admission::Inactive { now: true });
        assert_eq!(admit(&db, &a).await.unwrap(), Admission::Inactive { now: false }, "stopped once");
        assert_eq!(state_now(&db, &a).await, "stopped");
        assert_eq!(admit(&db, &b).await.unwrap(), Admission::Active(Role::Operator), "another account's task runs");
        let offered: Vec<String> = list_unfinished_on(&db, "node_a").await.unwrap().into_iter().map(|t| t.id).collect();
        assert_eq!(offered, vec![b.id.clone()]);
        // No such account: the same answer.
        let gone = Task { owner: Some("sg-nobody".into()), ..b.clone() };
        assert_eq!(admit(&db, &gone).await.unwrap(), Admission::Inactive { now: true });
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_in_process_loop_of_an_inactive_account_ends_at_its_checkpoint() {
        let _serial = DB_LOCK.lock().await;
        let Some(db) = scratch("task_owner_recheck").await else { return };
        crate::repo::perspectives::fixtures::add_user(&db, "sg-carol", "user").await;
        crate::repo::perspectives::fixtures::add_user(&db, "sg-dave", "user").await;
        let (c, d, nobody) = (made(&db, Some("sg-carol")).await, made(&db, Some("sg-dave")).await, made(&db, None).await);
        for t in [&c, &d, &nobody] {
            assert_eq!(mark_running(&db, &t.id, Some("ctrl")).await.unwrap(), Marked::Yes);
        }
        crate::repo::conversations::fixtures::disable_user(&db, "sg-carol").await;
        assert_eq!(recheck_owner(&db, &c.id, "checkpointed".into()).await.unwrap(), "stopped");
        assert_eq!(state_now(&db, &c).await, "stopped");
        for t in [&d, &nobody] {
            assert_eq!(recheck_owner(&db, &t.id, "checkpointed".into()).await.unwrap(), "checkpointed", "it goes on");
            assert_eq!(state_now(&db, t).await, "running");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_task_stopped_before_its_mark_stays_stopped() {
        let _serial = DB_LOCK.lock().await;
        let Some(db) = scratch("task_stop_then_mark").await else { return };
        let t = made(&db, None).await;
        assert_eq!(live_now(&db, &t.id).await.unwrap().map(|r| r.id), Ok(t.id.clone()));
        // `t` is now a copy read before the stop: the row decides.
        assert!(stop(&db, &t.id).await.unwrap());
        assert_eq!(live_now(&db, &t.id).await.unwrap().map(|r| r.id), Err("stopped".to_string()));
        assert_eq!(live_now(&db, &uuid::Uuid::new_v4().to_string()).await.unwrap().map(|r| r.id), Err("gone".to_string()));
        let marked = mark_running(&db, &t.id, Some("node_a")).await.unwrap();
        assert_eq!(marked, Marked::Ended("stopped".into()));
        assert!(cut_after_dispatch(&marked), "the run its harness took is cut");
        assert_eq!(mark_queued(&db, &t.id, "node_a").await.unwrap(), Marked::Ended("stopped".into()));
        assert_eq!(state_now(&db, &t).await, "stopped");
    }

    #[test]
    fn a_cut_loop_is_charged_to_its_task_on_its_node() {
        let used = |p, c, backend: &str| crate::coordinator::LoopUsed { model: "m".into(), backend: backend.into(), prompt_tokens: p, completion_tokens: c };
        let task = Task { node: Some("node_a".into()), ..task_of(Some("alice")) };
        let u = cut_loop_usage(&task, &used(900, 40, "vllm")).expect("charged");
        assert_eq!((u.task_id.as_str(), u.username.as_str(), u.node_id.as_deref()), (task.id.as_str(), "alice", Some("node_a")));
        assert_eq!((u.prompt_tokens, u.completion_tokens, u.backend.as_str(), u.model.as_str()), (900, 40, "vllm", "m"));
        assert!(cut_loop_usage(&task, &used(0, 0, "vllm")).is_none(), "no finished call: nothing to charge");
        assert!(cut_loop_usage(&task, &used(1, 1, "cloud-x")).is_none() && cut_loop_usage(&task, &used(1, 1, "harness:x")).is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_cut_loop_is_charged_once() {
        let _serial = DB_LOCK.lock().await;
        let Some(db) = scratch("task_cut_charge").await else { return };
        let t = made(&db, None).await;
        mark_running(&db, &t.id, Some("node_a")).await.unwrap();
        let used = crate::coordinator::LoopUsed { model: "m".into(), backend: "vllm".into(), prompt_tokens: 900, completion_tokens: 40 };
        let subject = ready_subject("node_a");
        note_cut(&db, &t.id, &subject, Some(&used)).await;
        assert_eq!(get(&db, &t.id).await.unwrap().unwrap().tokens_spent, 0, "a live task was not cut");
        assert!(stop(&db, &t.id).await.unwrap());
        note_cut(&db, &t.id, &ready_subject("node_b"), Some(&used)).await;
        assert_eq!(get(&db, &t.id).await.unwrap().unwrap().tokens_spent, 0, "another node's report");
        for _ in 0..2 {
            note_cut(&db, &t.id, &subject, Some(&used)).await;
            assert_eq!(get(&db, &t.id).await.unwrap().unwrap().tokens_spent, 940);
        }
    }
}
