// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Coordinator agent — the primary agentic loop.
//!
//! Full coordinator implementation matching Python's CoordinatorAgent:
//! - Backend resolution (gossip → mesh → KV, with retry)
//! - Multi-format LLM calls (OpenAI, Ollama /api/chat, llamacpp /completion)
//! - RAG + memory context injection via NATS workers (graceful degradation)
//! - Keyword-based tool schema selection
//! - Streaming via WebSocket + non-streaming REST entry points
//! - Conversation metadata tracking (tokens, latency, tool counts)
//! - Persona support (system prompt from file, NATS KV, or config)
//! - Context window fitting
//! - Think-block stripping before persistence
//!
//! Resolution chain (fastest → slowest):
//!   1. Gossip peer table (local dict, 0ms)
//!   2. Mesh discovery via NATS request/reply (~50ms)
//!   3. NATS KV registry (~20ms)
//!
//! ML-dependent operations (RAG, memory, embeddings) are delegated to
//! Python workers via NATS. If workers are down, the coordinator proceeds
//! in degraded mode (no context injection but still functional).

mod agent_loop;
pub(crate) mod anthropic_wire;
mod backend;
pub mod classes;
pub(crate) mod phase;
mod cloud;
mod context;
mod dispatch;
pub mod expected_wait;
mod pool_speed;
mod gemma_channel;
mod rail;
mod remote;
mod repeat_guard;
mod retrieval_use;
pub(crate) mod route_budget;
pub(crate) mod responses_wire;
mod runtime;
mod session;
mod summary;
pub(crate) mod thinking;
pub(crate) mod turn_cancel;

// Public API — preserves the pre-split `crate::coordinator::X` paths.
// (`allow(unused_imports)`: some re-exports are reachable-but-unreferenced
// right now; they existed as `pub`/`pub(crate)` items pre-split and the
// paths are kept stable.)
#[allow(unused_imports)]
pub use agent_loop::{run, run_streaming, run_with_thinking, CoordinatorResult, UsageStats, run_with_role};
pub use agent_loop::backend_failover_alert;
pub use agent_loop::{backend_cut_alert, BACKEND_CUT_ALERT_KIND};
pub(crate) use agent_loop::{log_conversation_id, estimate_tokens, MAX_LLM_BACKEND_ATTEMPTS, BACKEND_FAILOVER_ALERT_COOLDOWN_SECS};
pub(crate) use backend::{is_context_overflow_body, is_retryable_llm_http_error};
#[cfg(test)]
pub(crate) use backend::ModelNotServed;
pub(crate) use backend::ContextTooSmall;
pub(crate) use backend::non_chat_backends;
pub use backend::{backend_model_not_found, resolve_failure_status, resolve_backend, resolve_backend_for_model, get_tool_nats_subject, local_backend_url, ResolvedBackend};
pub use session::{evict_stale_sessions};
#[allow(unused_imports)]
pub(crate) use runtime::{HarnessRuntime, InProcessRuntime, TaskRuntime};
#[allow(unused_imports)]
pub(crate) use rail::HarnessOp;
#[allow(unused_imports)]
pub(crate) use dispatch::{harness_default_policy, node_record, policy_for_node, self_node_runner_reported, harness_node_explained, harness_node_for, harness_run_subject, node_request, role_of, turn_deadline, TurnRequest};
pub(crate) use dispatch::resolve_node_id;
#[allow(unused_imports)]
pub(crate) use agent_loop::{run_inner, run_streaming_on};
#[allow(unused_imports)]
pub(crate) use backend::api_format_for;
#[allow(unused_imports)]
pub(crate) use backend::model_hint;
#[allow(unused_imports)]
pub(crate) use remote::RemoteRuntime;
#[allow(unused_imports)]
pub(crate) use agent_loop::{StreamedResponse, collect_streaming_response, looks_like_malformed_tool_call, strip_think_blocks, verify_no_scheduling_hallucination};
pub(crate) use backend::{is_node_agent_url, with_backend_hint_url, warn_if_node_agent_outdated, node_from_backend_url};

// Intra-module shared items, surfaced here so sibling files can reach
// them via `use super::*` (private to this module tree).
pub(crate) use backend::is_cloud_model;
use context::{dedup_context_lines, record_layer_chars, time_layer};
use session::{build_history_summary};

pub use cloud::{cloud_gate, cloud_gate_body, cloud_gate_refusal};
#[cfg(test)]
pub use cloud::CloudGateClosed;

tokio::task_local! {
    /// Set by a channel pipeline for a turn in a group chat or shared space.
    static SHARED_ROOM: bool;
    /// The USER's own words for this turn, when the prompt also carries
    /// gateway-authored wrapping (a task's contract). Skills, runbooks and
    /// the cluster guidance are chosen from these words, never from the
    /// wrapper (speed review, noomesh-internal i658: a task's contract
    /// named `noo_agent_message` and `noo_task_done`, so every task drew
    /// the CLI guide and the cluster guidance whatever its objective).
    static SELECTION_TEXT: String;
    /// Where a node harness keeps what its task's current loop has used.
    static LOOP_USED: UsedCell;
}

/// What a task's loop has used in the model calls that have FINISHED. A call
/// still in flight has reported no count, so it is not in here.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct LoopUsed {
    pub model: String,
    pub backend: String,
    pub prompt_tokens: u32,
    pub completion_tokens: u32,
}

/// The current loop's [`LoopUsed`], readable after the loop is cut.
pub type UsedCell = std::sync::Arc<std::sync::Mutex<Option<LoopUsed>>>;

/// Run `fut` (a task's loops) with `cell` keeping the current loop's usage.
pub async fn with_loop_used<F: std::future::Future>(cell: UsedCell, fut: F) -> F::Output {
    LOOP_USED.scope(cell, fut).await
}

fn set_loop_used(used: Option<LoopUsed>) {
    let _ = LOOP_USED.try_with(|cell| {
        if let Ok(mut c) = cell.lock() {
            *c = used;
        }
    });
}

/// The loop's usage so far, after a model call. Nothing outside
/// [`with_loop_used`].
pub(crate) fn note_loop_used(model: &str, backend: &str, prompt_tokens: u32, completion_tokens: u32) {
    set_loop_used(Some(LoopUsed { model: model.to_string(), backend: backend.to_string(), prompt_tokens, completion_tokens }));
}

/// The loop ended by itself: its usage is its result's.
pub(crate) fn clear_loop_used() {
    set_loop_used(None);
}

/// Run `fut` (a whole coordinator turn) with `text` as the words that
/// choose its skills, runbooks and cluster guidance.
pub async fn with_selection_text<F: std::future::Future>(text: String, fut: F) -> F::Output {
    SELECTION_TEXT.scope(text, fut).await
}

/// The words that choose this turn's skills and guidance: the scoped
/// selection text inside a task, else the prompt itself.
pub(crate) fn selection_text_or(prompt: &str) -> String {
    SELECTION_TEXT.try_with(|s| s.clone()).unwrap_or_else(|_| prompt.to_string())
}

/// Run `fut` (a whole coordinator turn) as a turn in a SHARED ROOM when
/// `shared` is true. The reply is posted to everyone in the room, so the
/// turn draws only on shared knowledge: no personal memory, no cross-channel
/// activity, no temporal (per-user) facts, and knowledge retrieval limited
/// to the `company` and `system` tiers. It also never dispatches to a node
/// harness, whose context calls would not carry this flag.
pub async fn with_shared_room<F: std::future::Future>(shared: bool, fut: F) -> F::Output {
    SHARED_ROOM.scope(shared, fut).await
}

/// Whether the current turn is a shared-room turn (false outside one).
pub(crate) fn in_shared_room() -> bool {
    SHARED_ROOM.try_with(|s| *s).unwrap_or(false)
}

/// Run a cloud-model completion (Anthropic / OpenAI / Gemini).
///
/// Public wrapper over `cloud::run_cloud_completion`, which is `pub(super)`.
/// Exposed so route handlers can reach the same provider clients the agent
/// loop uses, instead of delegating cloud work elsewhere.
pub async fn run_cloud(
    state: &crate::state::AppState,
    prompt: &str,
    conversation_id: &str,
    channel: &str,
    model: &str,
) -> anyhow::Result<serde_json::Value> {
    let result = cloud::run_cloud_completion(state, prompt, conversation_id, channel, model).await?;
    Ok(serde_json::json!({
        "response": result.response,
        "model": result.model,
        "conversation_id": conversation_id,
        "engine": "rust-cloud",
    }))
}

#[cfg(test)]
mod loop_used_tests {
    use super::*;

    /// A cut loop leaves what its finished calls used; a loop that ended by
    /// itself leaves nothing, so it is charged once.
    #[tokio::test]
    async fn a_cut_loop_leaves_its_usage_and_an_ended_one_none() {
        note_loop_used("m", "vllm", 1, 1); // outside a task's loop: nothing
        let cell = UsedCell::default();
        let job = tokio::spawn(with_loop_used(cell.clone(), async {
            note_loop_used("m", "vllm", 500, 20);
            note_loop_used("m", "vllm", 900, 40);
            std::future::pending::<()>().await;
        }));
        while cell.lock().unwrap().as_ref().is_none_or(|u| u.prompt_tokens < 900) {
            tokio::task::yield_now().await;
        }
        job.abort();
        assert!(job.await.unwrap_err().is_cancelled());
        let want = LoopUsed { model: "m".into(), backend: "vllm".into(), prompt_tokens: 900, completion_tokens: 40 };
        assert_eq!(*cell.lock().unwrap(), Some(want));
        with_loop_used(cell.clone(), async { clear_loop_used() }).await;
        assert_eq!(*cell.lock().unwrap(), None);
    }

    /// The loop a task runs notes its usage after each model call, and the
    /// runner clears it before it charges the loop's result.
    #[test]
    fn the_loop_notes_each_call_and_the_runner_clears_before_it_charges() {
        let own = crate::test_src::own_code(include_str!("agent_loop.rs"));
        let body = crate::test_src::fn_body(&own, "async fn run_inner_bound<");
        let judged = body.rfind("judge_call(rt, &mut usage").expect("counts a call");
        let noted = body.find("super::note_loop_used(&backend.model, &backend.backend_type, usage.prompt_tokens, usage.completion_tokens);").expect("notes it");
        assert!(judged < noted && noted < body.find("session.messages.push(assistant_msg);").expect("the call's message"));
        let own = crate::test_src::own_code(include_str!("../tasks.rs"));
        let runner = crate::test_src::fn_body(&own, "pub async fn run_task_loops<");
        assert!(runner.find("clear_loop_used()").expect("clears") < runner.find("rt.loop_usage(").expect("charges"));
    }
}
