// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Agentic loop: LLM request building/parsing, tool-call execution,
//! streaming + non-streaming entry points (`run_streaming` / `run`).

use anyhow::Result;
use serde_json::{json, Value};

use std::time::{Duration, Instant};

use crate::state::AppState;
use crate::tools;

use super::runtime::{HarnessRuntime, InProcessRuntime};

#[allow(unused_imports)]
use super::*;

/// Default output-token budget (`VLLM_MAX_TOKENS` / `inference.vllm_max_tokens`).
/// Declared ONCE: request building and the context budget's output reserve
/// are the same quantity and used to carry different fallbacks (4096 vs
/// 8192), so the window shrank by a different amount than the request asked
/// the backend to generate. `docs/reference/env.md` documents this value.
pub(crate) const DEFAULT_VLLM_MAX_TOKENS: u64 = 4096;

/// The configured output-token budget; every reader goes through here.
fn vllm_max_tokens() -> u32 {
    crate::config::env_or_yaml_u64(
        "VLLM_MAX_TOKENS",
        |c| c.inference.vllm_max_tokens.map(u64::from),
        DEFAULT_VLLM_MAX_TOKENS,
    ) as u32
}

// ═══════════════════════════════════════════════════════════════
// Data types
// ═══════════════════════════════════════════════════════════════

/// Result of a coordinator run.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct CoordinatorResult {
    pub response: String,
    pub model: String,
    pub backend: String,
    /// Node that served the completion (usage attribution).
    /// Derived from the resolved backend's URL host; `None` for cloud.
    pub node: Option<String>,
    pub iterations: u32,
    pub tool_calls: Vec<Value>,
    pub elapsed_secs: f64,
    pub usage: UsageStats,
    /// What the per-turn conversation recall did (`{"status":"ok","hits":N}`
    /// or `{"status":"skipped","reason":...}`); None when it did not run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recall: Option<super::context::RecallStatus>,
}

/// Conversation-level usage statistics (mirrors Python's metadata tracking).
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct UsageStats {
    pub prompt_tokens: u32,
    pub completion_tokens: u32,
    pub total_tokens: u32,
    pub total_tool_calls: u32,
    pub total_latency_ms: u64,
    /// The backend cut a call's prompt (i802 D): the worst call of the turn;
    /// `None` when every call was read whole or nothing could tell.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truncated: Option<Truncation>,
}

/// One model call whose prompt the backend cut: the loop's own estimate of
/// what it sent (`estimate_tokens`, raw), what the backend reports
/// evaluating (Ollama's `prompt_eval_count`), and the context it ran at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Truncation {
    pub sent_estimate: u64,
    pub evaluated: u64,
    pub context: u64,
}

impl Truncation {
    /// The worse of two cuts: the smaller share of the prompt read.
    fn worse(self, other: Truncation) -> Truncation {
        // other.evaluated / other.sent < self.evaluated / self.sent, without division.
        if u128::from(other.evaluated) * u128::from(self.sent_estimate) < u128::from(self.evaluated) * u128::from(other.sent_estimate) {
            other
        } else {
            self
        }
    }
}

/// The `done` frame: the turn's accounting, plus `recall` when the recall
/// layer ran -- a skipped recall carries its reason so the console can say
/// the answer was given without memory (ws-protocol.md §2B) -- and
/// `truncated` + `truncation` when a backend cut the prompt (i802 D).
fn done_frame(result: &CoordinatorResult, usage: &UsageStats) -> Value {
    let mut frame = json!({
        "iterations": result.iterations,
        "tool_calls": result.tool_calls.len(),
        "elapsed_seconds": (result.elapsed_secs * 10.0).round() / 10.0,
        "tokens_in": usage.prompt_tokens,
        "tokens_out": usage.completion_tokens,
        "engine": "rust",
    });
    if let Some(r) = &result.recall {
        frame["recall"] = json!(r);
    }
    if let Some(t) = usage.truncated {
        frame["truncated"] = json!(true);
        frame["truncation"] = json!(t);
    }
    frame
}

/// Sanitize tool output — delegates to the security kernel.
fn sanitize_tool_output(output: &str) -> String {
    crate::security::sanitize_tool_output(output)
}

// ═══════════════════════════════════════════════════════════════
// Backend resolution
// ═══════════════════════════════════════════════════════════════

/// After noo_tool_search executes, scan the result for tool names and
/// add matching schemas to the active tool set. This allows iterative
/// tool discovery — the LLM can search for tools, then use them.
fn expand_tools_from_search(
    active_schemas: &mut Vec<Value>,
    all_schemas: &[Value],
    tool_result_output: &str,
) {
    // Collect names already in the active set
    let active_names: std::collections::HashSet<String> = active_schemas.iter()
        .filter_map(|s| {
            s.get("function")
                .and_then(|f| f.get("name"))
                .and_then(|n| n.as_str())
                .map(|s| s.to_string())
        })
        .collect();

    // Scan the tool search result for tool names from the full catalog
    let output_lower = tool_result_output.to_lowercase();
    for schema in all_schemas {
        if let Some(name) = schema.get("function")
            .and_then(|f| f.get("name"))
            .and_then(|n| n.as_str())
        {
            if !active_names.contains(name) && output_lower.contains(&name.to_lowercase()) {
                active_schemas.push(schema.clone());
                tracing::debug!(tool = name, "tool_expanded_from_search");
            }
        }
    }
}

// ═══════════════════════════════════════════════════════════════
// Feedback & recording (Items 6, 8, 9)
// ═══════════════════════════════════════════════════════════════

/// Fire-and-forget: record a tool call + result to the conversation store.
/// Provides an audit trail and enables tool usage analytics.
///
/// Until 2026-04-27 this published `worker.tool.record` to NATS where a
/// Python handler did the INSERTs. That added a NATS hop per tool call —
/// ~5-15 calls per agent turn — for what's a couple of plain SQL
/// statements. Now writes directly via sqlx, mirroring trellion's
/// `add_tool_call` + `add_tool_result` from `conversation_store.py`.
/// the design port. The Python NATS handler is kept as a fallback for
/// Python-primary deployments.
pub(super) async fn record_tool_call(
    state: &AppState,
    conversation_id: &str,
    tool_name: &str,
    arguments: &Value,
    success: bool,
    output: &str,
    error: Option<&str>,
    elapsed_ms: u64,
) {
    let conv_id = crate::session::coerce_conversation_id(conversation_id);
    let entry_id = uuid::Uuid::new_v4().to_string();
    // Own every value we touch inside the tokio::spawn — borrowed `&str`
    // doesn't satisfy the spawned future's `'static` bound.
    let tool_name_owned = tool_name.to_string();
    let truncated_output: String = output.chars().take(2000).collect();
    let stored_output: Option<String> = if !success && error.is_some() {
        None
    } else {
        Some(truncated_output.clone())
    };
    let arguments_json = serde_json::to_string(arguments).unwrap_or_else(|_| "{}".into());
    let metadata_json = json!({
        "tool_name": tool_name,
        "arguments": arguments,
    })
    .to_string();
    let result_metadata_json = json!({
        "success": success,
        "execution_ms": elapsed_ms,
    })
    .to_string();
    let content_call = format!(
        "Tool: {tool_name}\nArguments: {}",
        serde_json::to_string_pretty(arguments).unwrap_or_else(|_| "{}".into())
    );
    let content_result: String = if success {
        if truncated_output.is_empty() {
            String::new()
        } else {
            truncated_output.clone()
        }
    } else {
        format!("Error: {}", error.unwrap_or("(unspecified)"))
    };
    let error_str = error.map(|e| e.to_string());

    let db = state.db.clone();
    tokio::spawn(async move {
        // 1. Ensure the noo_conversations row exists (heartbeat / autonomy /
        //    system tools may invoke us before any user message has created it).
        //
        //    org_id is stamped 'default' here because a tool record has no
        //    user in scope. It must not be left NULL: `conversation_store.py`
        //    applies a HARD org boundary (`c.org_id = :org`), and a NULL org
        //    matches no org at all, so an org-scoped read comes back EMPTY
        //    rather than shorter. 'default' is the org a single-user install's
        //    only account is in, and the org every system caller belongs to.
        //
        //    'default' is a floor, not a verdict. `save_message` upgrades a
        //    'default' row to the user's real org the first time an identified
        //    message arrives, exactly as it fills in a NULL `user_id`.
        if let Err(e) = sqlx::query(
            "INSERT INTO noo_conversations (id, total_messages, total_tool_calls, metadata, org_id) \
             VALUES ($1::uuid, 0, 0, '{}', 'default') \
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(&conv_id)
        .execute(&db)
        .await
        {
            tracing::debug!(error = %e, "tool_record.upsert_conversation_failed");
        }

        // 2. Insert the tool_call entry.
        let call_entry_id = entry_id.clone();
        if let Err(e) = sqlx::query(
            "INSERT INTO noo_entries (id, conversation_id, type, content, metadata) \
             VALUES ($1::uuid, $2::uuid, 'tool_call', $3, $4::jsonb)",
        )
        .bind(&call_entry_id)
        .bind(&conv_id)
        .bind(&content_call)
        .bind(&metadata_json)
        .execute(&db)
        .await
        {
            tracing::debug!(error = %e, "tool_record.insert_call_failed");
            return;
        }

        // 3. Insert the tool_executions row paired with the call entry.
        let _ = sqlx::query(
            "INSERT INTO noo_tool_executions \
             (id, conversation_id, entry_id, tool_name, arguments, success, output, error, execution_ms) \
             VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5::jsonb, $6, $7, $8, $9) \
             ON CONFLICT (id) DO UPDATE SET \
                 success = EXCLUDED.success, \
                 output = EXCLUDED.output, \
                 error = EXCLUDED.error, \
                 execution_ms = EXCLUDED.execution_ms",
        )
        .bind(&call_entry_id)
        .bind(&conv_id)
        .bind(&call_entry_id)
        .bind(&tool_name_owned)
        .bind(&arguments_json)
        .bind(success)
        .bind(stored_output.as_deref())
        .bind(error_str.as_deref())
        .bind(elapsed_ms as i64)
        .execute(&db)
        .await;

        // 4. Insert the tool_result entry as a child of the call.
        let result_entry_id = uuid::Uuid::new_v4().to_string();
        let _ = sqlx::query(
            "INSERT INTO noo_entries (id, conversation_id, parent_id, type, content, metadata) \
             VALUES ($1::uuid, $2::uuid, $3::uuid, 'tool_result', $4, $5::jsonb)",
        )
        .bind(&result_entry_id)
        .bind(&conv_id)
        .bind(&call_entry_id)
        .bind(&content_result)
        .bind(&result_metadata_json)
        .execute(&db)
        .await;

        // 5. Increment the conversation's tool-call counter.
        let _ = sqlx::query(
            "UPDATE noo_conversations \
             SET total_tool_calls = COALESCE(total_tool_calls, 0) + 1 \
             WHERE id = $1::uuid",
        )
        .bind(&conv_id)
        .execute(&db)
        .await;
    });
}

/// Fire-and-forget: send implicit retrieval feedback on tool success.
/// An add-on may consume this feedback; the stack itself only publishes it.
pub(super) async fn record_retrieval_feedback(
    state: &AppState,
    conversation_id: &str,
    tool_name: &str,
    success: bool,
) {
    crate::tools::publish_retrieval_feedback(
        state,
        crate::tools::retrieval_feedback_payload(conversation_id, tool_name, success, Vec::new()),
    )
    .await;
}

/// Record prompt skill usage.
///
/// In-process as of the prompt_skills port. This used to publish
/// fire-and-forget to `worker.prompt_skills.record_usage` — a NATS message,
/// a metered publish and a Python handler, to increment an integer that
/// nothing persisted. The Python counters were process-local too, so this is
/// the same durability with none of the plumbing.
///
/// Still fire-and-forget in effect: unknown names are ignored rather than
/// creating counters, so a stale skill name cannot grow the map unbounded.
pub(super) async fn record_skill_usage(state: &AppState, skill_names: &[String], conversation_id: &str) {
    for name in skill_names {
        state.prompt_skill_usage.record(name);
    }
    // Durable, finally. The process-local counters above are kept for the
    // in-memory view; `noo_prompt_skill_stats` survives restarts.
    crate::repo::prompt_skills::record_usage(&state.db, skill_names, conversation_id).await;
}

// ═══════════════════════════════════════════════════════════════
// Hook system (Item 10) — pre/post-inference extensibility
// ═══════════════════════════════════════════════════════════════

/// Fire pre-inference hooks. Each hook receives the session state via NATS.
/// Add-ons register hooks at startup.
pub(super) async fn fire_pre_inference_hooks(state: &AppState, conversation_id: &str, prompt: &str) {
    let hooks = state.hooks.read().await;
    for hook in &hooks.pre_inference {
        let payload = json!({
            "hook": hook.name,
            "conversation_id": conversation_id,
            "prompt": prompt,
        });
        // A hook's subject is registered at runtime, so this is a second
        // caller-chosen `worker.*` subject (with autonomy's custom action).
        // It signs as the hook runner, never as the turn's user.
        crate::bus_principal::with_internal("hooks", &["read", "write"], async {
            crate::worker_client::publish_fire_and_forget_metered(
                state.nats.clone(),
                state.db.clone(),
                hook.nats_subject.clone(),
                payload,
                state.metrics.clone(),
            );
        })
        .await;
    }
}

/// Fire post-response hooks with result metrics for learning/feedback.
pub(super) async fn fire_post_response_hooks(
    state: &AppState,
    conversation_id: &str,
    result: &CoordinatorResult,
) {
    let hooks = state.hooks.read().await;
    if hooks.post_response.is_empty() {
        return;
    }
    let payload = json!({
        "conversation_id": conversation_id,
        "model": result.model,
        "backend": result.backend,
        "iterations": result.iterations,
        "tool_calls_count": result.tool_calls.len(),
        "elapsed_secs": result.elapsed_secs,
        "tokens_in": result.usage.prompt_tokens,
        "tokens_out": result.usage.completion_tokens,
        "response_length": result.response.len(),
    });
    for hook in &hooks.post_response {
        crate::bus_principal::with_internal("hooks", &["read", "write"], async {
            crate::worker_client::publish_fire_and_forget_metered(
                state.nats.clone(),
                state.db.clone(),
                hook.nats_subject.clone(),
                payload.clone(),
                state.metrics.clone(),
            );
        })
        .await;
    }
}

// ═══════════════════════════════════════════════════════════════
// Session cache (Item 11) — in-memory with TTL
// ═══════════════════════════════════════════════════════════════

/// Core tools always included in every request.
pub(super) const CORE_TOOLS: &[&str] = &[
    "noo_tool_search",
    "noo_rag_query",
    "noo_rag_ingest",       // save→knowledge workflow needs this
    "noo_inference",
    "noo_memory_search",
    "web_search",
    "noo_channel_send",
    "python_tool",
    "local_files",          // file r/w to /workspace + watched dirs (save-to-knowledge skill)
];

/// Tool groups with trigger keywords.
/// Format: (group_name, tool_names, keywords)
pub(super) const TOOL_GROUPS: &[(&str, &[&str], &[&str])] = &[
    ("rag", &["noo_rag_ingest", "noo_rag_status", "noo_docs_list", "noo_memory_health"],
     &["ingest", "document", "upload", "rag", "knowledge base", "pageindex", "embed", "index"]),
    ("graph", &["noo_graph_search_entities", "noo_graph_entity_detail", "noo_graph_neighbors",
                "noo_graph_stats", "noo_graph_navigate", "noo_graph_traverse_with_intent",
                "noo_graph_explain_path", "noo_graph_semantic_search"],
     &["graph", "entity", "entities", "relationship", "knowledge graph", "connected",
       "neighbor", "traverse", "navigate", "cluster", "semantic search"]),
    ("jobs", &["noo_job_submit", "noo_job_status", "noo_job_list", "noo_job_cancel"],
     &["job", "queue", "scheduler", "submit", "batch", "async task"]),
    ("agents", &["noo_agents_collaborate", "noo_workflow_run", "noo_workflow_list", "noo_agentic_inference"],
     &["agent", "collaborate", "workflow", "pipeline", "multi-agent", "team"]),
    ("cluster", &["noo_cluster_status", "noo_models_cached", "noo_models_pull"],
     &["cluster", "node", "gpu", "vram", "backend", "model", "pull", "status", "health",
       "running", "online", "offline"]),
    ("files", &["local_files"],
     &["file", "read", "write", "directory", "folder", "path", "filesystem"]),
    ("devices", &["noo_device_camera", "noo_device_location", "noo_device_clipboard",
                  "noo_device_screenshot", "noo_device_audio", "noo_device_battery"],
     &["camera", "photo", "gps", "location", "clipboard", "screenshot", "phone", "device"]),
    ("coding", &["noo_coding_task"],
     &["code", "implement", "fix bug", "refactor", "coding task", "claude code"]),
    ("channels", &["noo_channel_list", "noo_channel_list_recipients", "noo_channel_read_messages"],
     &["channel", "telegram", "whatsapp", "google chat", "messaging"]),
    // Renamed from the (deprecated) video-memory group; "video memory"
    // stays a keyword because people still say it.
    ("recall_memory", &["noo_recall_search", "noo_recall_status"],
     &["recall memory", "video memory", "recall", "past conversation", "remember", "system 1"]),
    ("config", &["noo_config_get", "noo_config_set"],
     &["config", "setting", "configuration"]),
    ("heartbeat", &["noo_heartbeat_list_actions", "noo_heartbeat_list_tasks",
                    "noo_heartbeat_create_task", "noo_heartbeat_run_task",
                    "noo_heartbeat_toggle_task", "noo_heartbeat_delete_task"],
     // Trigger keywords — kept fairly specific because heartbeat tasks
     // are MEDIUM-risk and we don't want them surfaced on unrelated
     // prompts. Phrases like "every morning", "every monday", "every
     // week" cover the natural-language ways users describe schedules;
     // `daily`/`weekly`/`nightly`/`hourly` cover the adjective forms;
     // `recurring`/`automate`/`set up` cover explicit task-management
     // intent. Bare `every` is intentionally NOT included — too noisy.
     &["heartbeat", "cron", "scheduled", "schedule", "briefing", "periodic",
       "recurring", "daily", "weekly", "nightly", "hourly", "monthly",
       "every morning", "every evening", "every night", "every day",
       "every week", "every monday", "every tuesday", "every wednesday",
       "every thursday", "every friday", "every saturday", "every sunday",
       "each morning", "each day", "each week",
       "automate", "set up a recurring", "set up a scheduled", "set up an automatic"]),
    ("autonomy", &["noo_autonomy_status", "noo_autonomy_audit",
                   "noo_autonomy_enable", "noo_autonomy_disable"],
     &["autonomy", "self-healing", "monitoring"]),
];

/// Select relevant tool schemas based on user message keywords.
/// Always includes core tools. Adds extended groups when keywords match.
fn select_tool_schemas(all_schemas: &[Value], user_message: &str) -> Vec<Value> {
    let msg_lower = user_message.to_lowercase();

    // Build the set of active tool names
    let mut active_names: std::collections::HashSet<&str> = CORE_TOOLS.iter().copied().collect();

    for &(_group, tool_names, keywords) in TOOL_GROUPS {
        if keywords.iter().any(|kw| msg_lower.contains(kw)) {
            for name in tool_names {
                active_names.insert(name);
            }
        }
    }

    // Filter schemas
    let selected: Vec<Value> = all_schemas.iter()
        .filter(|schema| {
            schema.get("function")
                .and_then(|f| f.get("name"))
                .and_then(|n| n.as_str())
                .map(|name| active_names.contains(name))
                .unwrap_or(false)
        })
        .cloned()
        .collect();

    // Safety: if nothing matched, return all core tools from schemas
    if selected.is_empty() {
        return all_schemas.iter()
            .filter(|schema| {
                schema.get("function")
                    .and_then(|f| f.get("name"))
                    .and_then(|n| n.as_str())
                    .map(|name| CORE_TOOLS.contains(&name))
                    .unwrap_or(false)
            })
            .cloned()
            .collect();
    }

    tracing::debug!(
        total = all_schemas.len(),
        selected = selected.len(),
        "tool_schemas_selected"
    );

    selected
}

// ═══════════════════════════════════════════════════════════════
// Multi-format LLM request building
// ═══════════════════════════════════════════════════════════════

/// Build the HTTP request URL and JSON body for the given backend API format.
///
/// Supports:
/// - "openai" (vLLM) — POST /v1/chat/completions {model, messages, tools, stream}
/// - "ollama" — POST /api/chat {model, messages, tools, stream}
/// - "llamacpp" — POST /completion {prompt, stream} (messages flattened to prompt)
/// - "anthropic" (cloud) — POST /v1/messages (see `anthropic_wire`)
///
/// A cloud OpenAI/Gemini backend takes the OpenAI branch with the
/// vLLM-only extras left off (`chat_template_kwargs`, the `max_tokens`
/// guessed from `VLLM_MAX_MODEL_LEN`): a provider rejects parameters it
/// does not know, and each model's own output limit is the right default.
/// `enable_thinking` maps to nothing on a cloud backend in this phase.
///
/// The match is on the WIRE format (`backend::wire_format`), not on
/// `api_format`: a llama.cpp backend takes the OpenAI branch — native
/// tool calls under `--jinja` — unless it has refused tools before.
fn build_llm_request(
    backend: &ResolvedBackend,
    messages: &[Value],
    tools: Option<&[Value]>,
    stream: bool,
    enable_thinking: bool,
    num_ctx: Option<u64>,
) -> (String, Value) {
    let cloud = super::backend::is_cloud_backend(backend);
    match super::backend::wire_format(backend) {
        "anthropic" => {
            let url = format!("{}/v1/messages", backend.url);
            let body = super::anthropic_wire::request_body(
                &backend.model, messages, tools, stream, super::cloud::DEFAULT_MAX_TOKENS,
            );
            (url, body)
        }
        "ollama" => {
            // Ollama's /api/chat takes OpenAI's messages except a tool
            // call's `arguments`, which must be an object: sent as OpenAI's
            // string, every call after a tool call was refused with a 400
            // ("Value looks like object, but can't find closing '}'").
            let url = format!("{}/api/chat", backend.url);
            let mut body = json!({
                "model": backend.model,
                "messages": crate::harness::translator::ollama::history(messages),
                "stream": stream,
            });
            if let Some(tools) = tools {
                if !tools.is_empty() {
                    body["tools"] = Value::Array(tools.to_vec());
                }
            }
            // The decided context (i802); an Ollama without one ran 4,096.
            crate::chat_context::stamp_opt(&mut body, num_ctx);
            (url, body)
        }
        "llamacpp" => {
            // The fallback for a llama-server running WITHOUT `--jinja`
            // (it refused `tools`): /completion with a flattened prompt,
            // tools described in prose, calls parsed back out of text.
            let url = format!("{}/completion", backend.url);

            // Flatten messages to a prompt string
            let prompt = flatten_messages_to_prompt(messages, tools);

            let body = json!({
                "prompt": prompt,
                "stream": stream,
                "n_predict": 4096,
                "temperature": 0.7,
            });
            (url, body)
        }
        _ => {
            // OpenAI-compatible (vLLM, etc.) — /v1/chat/completions.
            // Gemini's OpenAI surface has no `/v1` under its base.
            let url = if backend.backend_type == "cloud-gemini" {
                format!("{}/chat/completions", backend.url)
            } else {
                format!("{}/v1/chat/completions", backend.url)
            };
            if cloud {
                let mut body = json!({
                    "model": backend.model,
                    "messages": cloud_openai_messages(messages),
                    "stream": stream,
                });
                if stream {
                    body["stream_options"] = json!({"include_usage": true});
                }
                if let Some(tools) = tools {
                    if !tools.is_empty() {
                        body["tools"] = Value::Array(tools.to_vec());
                    }
                }
                return (url, body);
            }

            // Dynamic max_tokens: use env default but cap to fit within max_model_len.
            let configured_max = vllm_max_tokens();
            let max_model_len = crate::config::env_or_yaml_u64(
                "VLLM_MAX_MODEL_LEN", |c| c.inference.vllm_max_model_len.map(u64::from), 16384) as u32;
            let input_estimate = messages.iter()
                .map(|m| m.get("content").and_then(|c| c.as_str()).map(|s| s.len()).unwrap_or(50))
                .sum::<usize>() as u32 * 10 / 25 + 200; // ~2.5 chars/token + overhead
            let mut body = json!({
                "model": backend.model,
                "messages": messages,
                "stream": stream,
            });
            if let Some(max_tokens) = output_budget(configured_max, max_model_len, input_estimate) {
                body["max_tokens"] = json!(max_tokens);
            }
            if stream {
                body["stream_options"] = json!({"include_usage": true});
            }
            if let Some(tools) = tools {
                if !tools.is_empty() {
                    body["tools"] = Value::Array(tools.to_vec());
                }
            }
            // For thinking-style models (Qwen3.5, DeepSeek-R1, etc.), vLLM respects
            // chat_template_kwargs to enable/disable the <think> reasoning block.
            // Explicitly set true/false — some models (Qwen3.5) don't produce
            // <think> tags without an explicit enable_thinking=true.
            body["chat_template_kwargs"] = json!({"enable_thinking": enable_thinking});
            // An Ollama behind its node agent speaks this wire; the agent
            // hands `options` to its translator, which merges them (i802).
            // Never on any other engine.
            if crate::chat_context::takes_num_ctx(&backend.backend_type) {
                crate::chat_context::stamp_opt(&mut body, num_ctx);
            }
            (url, body)
        }
    }
}

/// The loop's messages as a cloud OpenAI-compatible API accepts them: a
/// `role:"tool"` message carries only `role`, `content` and `tool_call_id`
/// (the session also records the tool's `name`, which vLLM ignores and a
/// strict provider schema need not).
fn cloud_openai_messages(messages: &[Value]) -> Vec<Value> {
    messages
        .iter()
        .map(|m| {
            if m.get("role").and_then(|r| r.as_str()) == Some("tool") {
                let mut t = json!({"role": "tool", "content": m.get("content").cloned().unwrap_or(json!(""))});
                if let Some(id) = m.get("tool_call_id") {
                    t["tool_call_id"] = id.clone();
                }
                t
            } else {
                m.clone()
            }
        })
        .collect()
}

/// The `max_tokens` to send, or `None` to let the server fill the window.
///
/// The input side is a character-count GUESS (2.5 chars/token) that runs
/// high on English prose — a research prompt measured at 11,110 real tokens
/// was guessed at ~16k. Clamping to "window minus guess" with a 256 floor
/// then capped every reply at 256 tokens with 5k of real room left: the
/// model began planning, never reached a tool call, and every weekly report
/// failed as a stub. So the guess only decides whether the
/// configured cap plainly fits; when it might not, the field is omitted and
/// the server — which knows the real prompt length — uses what is left.
fn output_budget(configured_max: u32, max_model_len: u32, input_estimate: u32) -> Option<u32> {
    (input_estimate.saturating_add(configured_max) <= max_model_len).then_some(configured_max)
}

/// Flatten chat messages into a single prompt string for backends that
/// don't support the chat API (llama.cpp /completion).
fn flatten_messages_to_prompt(messages: &[Value], tools: Option<&[Value]>) -> String {
    let mut prompt = String::new();

    // Inject tool descriptions into the system context
    if let Some(tools) = tools {
        if !tools.is_empty() {
            prompt.push_str("You have access to the following tools:\n\n");
            for tool in tools {
                if let Some(func) = tool.get("function") {
                    let name = func.get("name").and_then(|n| n.as_str()).unwrap_or("?");
                    let desc = func.get("description").and_then(|d| d.as_str()).unwrap_or("");
                    prompt.push_str(&format!("- {name}: {desc}\n"));
                    if let Some(params) = func.get("parameters") {
                        prompt.push_str(&format!("  Parameters: {}\n", params));
                    }
                }
            }
            prompt.push_str("\nTo use a tool, respond with JSON: {\"tool_calls\": [{\"name\": \"...\", \"arguments\": {...}}]}\n\n");
        }
    }

    for msg in messages {
        let role = msg.get("role").and_then(|r| r.as_str()).unwrap_or("user");
        let content = msg.get("content").and_then(|c| c.as_str()).unwrap_or("");
        match role {
            "system" => prompt.push_str(&format!("System: {content}\n\n")),
            "user" => prompt.push_str(&format!("User: {content}\n\n")),
            "assistant" => prompt.push_str(&format!("Assistant: {content}\n\n")),
            "tool" => {
                let name = msg.get("name").and_then(|n| n.as_str()).unwrap_or("tool");
                prompt.push_str(&format!("Tool result ({name}): {content}\n\n"));
            }
            _ => prompt.push_str(&format!("{role}: {content}\n\n")),
        }
    }

    prompt.push_str("Assistant: ");
    prompt
}

/// Accumulator for the streaming-SSE response shape used by the
/// non-streaming `run` path (heartbeat tasks, agent runs, anything
/// without a WebSocket sink).
///
/// Why streaming for the non-streaming path: vLLM's pythonic tool
/// parser reliably extracts tool_calls from per-delta SSE chunks for
/// gemma-4 but fails to extract them from the full non-streaming
/// response (the model emits a "thought:" prefix that confuses the
/// post-hoc parser). Mirroring the streaming accumulation here lets
/// the heartbeat path benefit from the same parser behavior the
/// dashboard chat does, without needing a model swap.
///
/// Mirrors the per-chunk logic in `run_streaming` but skips all
/// `send_event` calls (no WebSocket sink). If we later refactor
/// `run_streaming` to use this helper with an optional callback, both
/// paths would share one implementation.
pub(crate) struct StreamedResponse {
    pub content: String,
    pub reasoning: String,
    pub tool_calls_json: Vec<Value>,
    pub finish_reason: String,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
    /// The backend's own prefill time for the call, when it reports one
    /// (Ollama's prompt_eval_duration, through the node agent's
    /// `usage.prompt_eval_ms`; i802).
    pub prefill_ms: Option<u64>,
    /// The stream broke before it ended (a body error, the idle bound):
    /// [`crate::node_link::stream_cut_message`]. What arrived before the cut
    /// is still in the fields above. A cut is a backend error for the
    /// iteration, never an empty answer to nudge.
    pub cut: Option<String>,
    /// The cut was the node agent's stop and it said so in the stream
    /// (node_restart): how long to wait before the call goes to it again.
    pub restart: Option<Duration>,
    /// `until` passed while the answer was still arriving.
    pub deadline_hit: bool,
}

/// The non-streaming loop sends a model call again whole, once, when the
/// node cut its answer: nothing of it has reached the caller (node_restart:
/// a restarting node cuts these marked calls at once). Never after the
/// turn's deadline, never twice, never for an answer that simply ended.
fn resend_whole_after_cut(s: &StreamedResponse, resent: bool, now: Instant, until: Instant) -> bool {
    s.cut.is_some() && !s.deadline_hit && !resent && now < until
}

/// A stream that ended with bytes but not one readable event: the reason,
/// naming what came back. `None` when an event was read, the body was empty,
/// or the stream already ended as a cut, the deadline or a provider error.
pub(crate) fn unreadable_stream(events_read: usize, body_head: &str, ended_otherwise: bool) -> Option<String> {
    let head = body_head.trim();
    if events_read > 0 || head.is_empty() || ended_otherwise {
        return None;
    }
    let shown: String = head.chars().take(160).collect();
    Some(format!("the model answered with nothing this gateway can read as a stream (it began: {shown:?})"))
}

/// Accumulate a streamed answer. `started` is when the call was sent (for
/// the cut message); `until` is when the turn must stop. A mid-stream
/// failure ends the read and is reported in [`StreamedResponse::cut`], and
/// `until` passing in [`StreamedResponse::deadline_hit`], each with whatever
/// arrived before it.
pub(crate) async fn collect_streaming_response(resp: reqwest::Response, started: Instant, until: Instant) -> Result<StreamedResponse, String> {
    use futures::StreamExt;

    let mut full_content = String::new();
    let mut full_reasoning = String::new();
    let mut tool_calls_json: Vec<Value> = Vec::new();
    let mut finish_reason = String::new();
    let mut prompt_tokens: u64 = 0;
    let mut completion_tokens: u64 = 0;
    let mut total_tokens: u64 = 0;
    let mut prefill_ms: Option<u64> = None;
    let mut in_think = false;
    let mut tag_buffer = String::new();
    let mut buf = String::new();
    // gemma-4 emits a literal `thought\n` prefix at the start of each
    // turn (the format vLLM's dropped `gemma4` reasoning parser used to
    // catch). Synthesize a virtual `<think>` open at the start so the
    // existing tag-based dispatcher routes the reasoning to the UI's
    // collapsible panel. We close it virtually when a tool call delta
    // arrives (reasoning is over → action) or at end of stream.
    // Models that emit proper `<think>` tags themselves (Qwen, DeepSeek)
    // override this — the real `<think>` open will set in_think=true
    // and we never inject a virtual one.
    let mut gemma_thought_pending = true;
    let mut reasoning_filter = super::gemma_channel::ChannelFilter::reasoning();
    let mut content_filter = super::gemma_channel::ChannelFilter::content();

    let mut cut: Option<String> = None;
    let mut restart: Option<Duration> = None;
    let mut deadline_hit = false;
    let mut stream = resp.bytes_stream();
    'read: loop {
        let next = match tokio::time::timeout_at(tokio::time::Instant::from_std(until), stream.next()).await {
            Ok(n) => n,
            Err(_) => {
                deadline_hit = true;
                break;
            }
        };
        let Some(chunk) = next else { break };
        let chunk = match chunk {
            Ok(c) => c,
            Err(e) => {
                let why = crate::node_link::stream_cut_message(started.elapsed(), &e);
                tracing::error!(error = %why, "SSE stream error");
                cut = Some(why);
                break;
            }
        };
        buf.push_str(&String::from_utf8_lossy(&chunk));

        while let Some(line_end) = buf.find('\n') {
            let line = buf[..line_end].trim().to_string();
            buf = buf[line_end + 1..].to_string();
            if !line.starts_with("data: ") { continue; }
            let data = &line[6..];
            if data == "[DONE]" { continue; }
            let Ok(chunk_json) = serde_json::from_str::<Value>(data) else { continue };

            // The node agent's stop cut this call and the stream then ends
            // cleanly: what arrived is not the answer.
            if let Some(wait) = crate::node_restart::restart_wait_in_stream(&chunk_json) {
                let why = format!(
                    "the model stream was cut after {}s: the node agent is restarting (retry after {}s)",
                    started.elapsed().as_secs(),
                    wait.as_secs()
                );
                tracing::warn!(cut = %why, "SSE stream cut by a node restart");
                cut = Some(why);
                restart = Some(wait);
                break 'read;
            }

            let delta = chunk_json.get("choices")
                .and_then(|c| c.get(0))
                .and_then(|c| c.get("delta"))
                .cloned()
                .unwrap_or(json!({}));

            if let Some(fr) = chunk_json.get("choices")
                .and_then(|c| c.get(0))
                .and_then(|c| c.get("finish_reason"))
                .and_then(|f| f.as_str())
            {
                finish_reason = fr.to_string();
            }

            // Reasoning field (vLLM reasoning parser — gemma uses "reasoning")
            let reasoning_val = delta.get("reasoning").and_then(|r| r.as_str())
                .or_else(|| delta.get("reasoning_content").and_then(|r| r.as_str()));
            if let Some(reasoning) = reasoning_val {
                full_reasoning.push_str(&reasoning_filter.push(reasoning));
            }

            // Content tokens — buffer-based <think> tag parsing, mirrors
            // the streaming path in `run_streaming` so reasoning split via
            // <think>...</think> in content is routed to full_reasoning.
            if let Some(token) = delta.get("content").and_then(|c| c.as_str()) {
                let token = content_filter.push(token);
                if !token.is_empty() {
                    tag_buffer.push_str(&token);
                    // gemma-4: detect the literal `thought\n` (or
                    // `Thought\n`) prefix and convert to a virtual
                    // <think> open. Only applies if the buffer hasn't
                    // already been consumed (first content tokens of
                    // the turn) and we haven't already entered <think>
                    // via a real tag.
                    if gemma_thought_pending && !in_think {
                        let lower = tag_buffer.trim_start().to_ascii_lowercase();
                        if lower.starts_with("thought\n") || lower.starts_with("thought:") {
                            // Strip the literal "thought" + delimiter from
                            // the buffer; everything that follows is
                            // reasoning until end-of-stream or first tool call.
                            if let Some(idx) = tag_buffer.find('\n').or_else(|| tag_buffer.find(':')) {
                                tag_buffer = tag_buffer[idx + 1..].to_string();
                            }
                            in_think = true;
                            gemma_thought_pending = false;
                        } else if tag_buffer.len() > 16 {
                            // Past the point where "thought" prefix could
                            // appear — give up on the virtual open
                            gemma_thought_pending = false;
                        }
                    }
                    loop {
                        if tag_buffer.is_empty() { break; }
                        if in_think {
                            if let Some(close_idx) = tag_buffer.find("</think>") {
                                full_reasoning.push_str(&tag_buffer[..close_idx]);
                                tag_buffer = tag_buffer[close_idx + 8..].to_string();
                                in_think = false;
                            } else if tag_buffer.ends_with('<') || tag_buffer.ends_with("</")
                                || tag_buffer.ends_with("</t") || tag_buffer.ends_with("</th")
                                || tag_buffer.ends_with("</thi") || tag_buffer.ends_with("</thin")
                                || tag_buffer.ends_with("</think")
                            { break; } else {
                                full_reasoning.push_str(&tag_buffer);
                                tag_buffer.clear();
                            }
                        } else {
                            if let Some(open_idx) = tag_buffer.find("<think>") {
                                full_content.push_str(&tag_buffer[..open_idx]);
                                tag_buffer = tag_buffer[open_idx + 7..].to_string();
                                in_think = true;
                            } else if tag_buffer.ends_with('<') || tag_buffer.ends_with("<t")
                                || tag_buffer.ends_with("<th") || tag_buffer.ends_with("<thi")
                                || tag_buffer.ends_with("<thin") || tag_buffer.ends_with("<think")
                            { break; } else {
                                full_content.push_str(&tag_buffer);
                                tag_buffer.clear();
                            }
                        }
                    }
                }
            }

            // Tool-call deltas: vLLM emits incremental name/arguments per
            // index. This is the path that works for gemma-4 — accumulate
            // by index, parse arguments JSON at the end.
            if let Some(tc_deltas) = delta.get("tool_calls").and_then(|t| t.as_array()) {
                // First tool call delta closes the virtual `thought\n`
                // reasoning block (transition from planning → action).
                // Flush any remaining tag_buffer to reasoning and exit.
                // gemma_thought_pending=false + in_think=true means we
                // entered via the virtual gemma path (real <think> tags
                // leave gemma_thought_pending unchanged at true).
                if in_think && !gemma_thought_pending {
                    full_reasoning.push_str(&tag_buffer);
                    tag_buffer.clear();
                    in_think = false;
                }
                for tc in tc_deltas {
                    let idx = tc.get("index").and_then(|i| i.as_u64()).unwrap_or(0) as usize;
                    while tool_calls_json.len() <= idx {
                        tool_calls_json.push(json!({"id": "", "type": "function", "function": {"name": "", "arguments": ""}}));
                    }
                    if let Some(func) = tc.get("function") {
                        if let Some(name) = func.get("name").and_then(|n| n.as_str()) {
                            tool_calls_json[idx]["function"]["name"] = json!(name);
                        }
                        if let Some(args) = func.get("arguments").and_then(|a| a.as_str()) {
                            let existing = tool_calls_json[idx]["function"]["arguments"].as_str().unwrap_or("");
                            tool_calls_json[idx]["function"]["arguments"] = json!(format!("{}{}", existing, args));
                        }
                    }
                    if let Some(id) = tc.get("id").and_then(|i| i.as_str()) {
                        tool_calls_json[idx]["id"] = json!(id);
                    }
                }
            }

            if let Some(u) = chunk_json.get("usage") {
                prompt_tokens += u.get("prompt_tokens").and_then(|v| v.as_u64()).unwrap_or(0);
                completion_tokens += u.get("completion_tokens").and_then(|v| v.as_u64()).unwrap_or(0);
                total_tokens += u.get("total_tokens").and_then(|v| v.as_u64()).unwrap_or(0);
                prefill_ms = prefill_ms_of(u).or(prefill_ms);
            }
        }
    }

    // Flush remaining tag buffer
    full_reasoning.push_str(&reasoning_filter.finish());
    tag_buffer.push_str(&content_filter.finish());
    if !tag_buffer.is_empty() {
        if in_think { full_reasoning.push_str(&tag_buffer); }
        else { full_content.push_str(&tag_buffer); }
    }

    Ok(StreamedResponse {
        content: full_content,
        reasoning: full_reasoning,
        tool_calls_json,
        finish_reason,
        prompt_tokens,
        completion_tokens,
        total_tokens,
        prefill_ms,
        cut,
        restart,
        deadline_hit,
    })
}

/// Parse a response from any supported backend format into a normalised
/// OpenAI-style message with `role`, `content`, and optional `tool_calls`.
fn parse_llm_response(api_format: &str, body: &Value) -> Value {
    match api_format {
        "anthropic" => super::anthropic_wire::parse_response(body),
        "ollama" => {
            // Ollama response: {"message": {"role": ..., "content": ..., "tool_calls": [...]}}
            if let Some(msg) = body.get("message") {
                return msg.clone();
            }
            // Streaming chunks also have this format
            json!({"role": "assistant", "content": ""})
        }
        "llamacpp" => {
            // llama.cpp response: {"content": "..."} or {"choices": [...]}
            let content = body.get("content")
                .and_then(|c| c.as_str())
                .or_else(|| {
                    body.get("choices")
                        .and_then(|c| c.get(0))
                        .and_then(|c| c.get("text"))
                        .and_then(|t| t.as_str())
                })
                .unwrap_or("");

            // Try to extract tool calls from the text (llama.cpp has no native tool support)
            if let Some(tool_calls) = parse_text_tool_calls(content) {
                json!({
                    "role": "assistant",
                    "content": "",
                    "tool_calls": tool_calls,
                })
            } else {
                json!({"role": "assistant", "content": content})
            }
        }
        _ => {
            // OpenAI format: {"choices": [{"message": {...}}]}
            let mut msg = body.get("choices")
                .and_then(|c| c.get(0))
                .and_then(|c| c.get("message"))
                .cloned()
                .unwrap_or(json!({"role": "assistant", "content": ""}));

            // Some models put thinking in a separate field: Gemma 4 uses "reasoning",
            // Qwen3/DeepSeek-R1 use "reasoning_content". Merge into <think> tags so
            // send_content_with_thinking can split them for the UI.
            let reasoning_text = msg.get("reasoning").and_then(|r| r.as_str())
                .or_else(|| msg.get("reasoning_content").and_then(|r| r.as_str()));
            // gemma's channel tokens: dropped from reasoning, think tags in content.
            let reasoning = reasoning_text.map(super::gemma_channel::drop_channel_tokens).unwrap_or_default();
            let content = msg.get("content").and_then(|c| c.as_str()).map(|c| {
                let mut f = super::gemma_channel::ChannelFilter::content();
                let mut out = f.push(c);
                out.push_str(&f.finish());
                out
            });
            if let Some(content) = &content {
                msg["content"] = json!(content);
            }
            if !reasoning.is_empty() {
                let merged = format!("<think>{}</think>\n\n{}", reasoning, content.unwrap_or_default());
                msg["content"] = json!(merged);
            }
            msg
        }
    }
}

/// Try to parse tool calls from text output (for backends without native tool_use).
/// Looks for JSON blocks like: {"tool_calls": [{"name": "...", "arguments": {...}}]}
/// Detect the `<execute_tool>` failure mode — gemma occasionally emits
/// a tool-call attempt as literal XML text using a non-supported syntax
/// (`<execute_tool> name{arg:value, ...} </execute_tool>`), bypassing
/// both the structured tool_calls field AND the `<tool_call>` JSON
/// format that `parse_text_tool_calls` handles. The malformed call has
/// unquoted JS-style keys, so parsing it is brittle and risks executing
/// the wrong thing. Better: detect, refuse to save as the answer, and
/// re-prompt the model to either use the real tool protocol or write a
/// text answer.
///
/// Moved to `crate::verify::response::looks_like_malformed_tool_call`.
/// Re-exported here so existing call sites compile without churn.
pub(crate) use crate::verify::response::looks_like_malformed_tool_call;

fn parse_text_tool_calls(text: &str) -> Option<Value> {
    // Hermes format: <tool_call>{"name": "...", "arguments": {...}}</tool_call>
    let mut hermes_calls = Vec::new();
    let mut search = text;
    while let Some(start) = search.find("<tool_call>") {
        let after_tag = &search[start + 11..]; // 11 = len("<tool_call>")
        if let Some(end) = after_tag.find("</tool_call>") {
            let json_str = after_tag[..end].trim();
            if let Ok(parsed) = serde_json::from_str::<Value>(json_str) {
                let name = parsed.get("name").and_then(|n| n.as_str()).unwrap_or("");
                if !name.is_empty() {
                    let args = parsed.get("arguments").cloned().unwrap_or(json!({}));
                    hermes_calls.push(json!({
                        "id": format!("call_{}", &uuid::Uuid::new_v4().to_string()[..8]),
                        "type": "function",
                        "function": {"name": name, "arguments": args.to_string()}
                    }));
                }
            }
            search = &after_tag[end + 12..]; // 12 = len("</tool_call>")
        } else {
            break;
        }
    }
    if !hermes_calls.is_empty() {
        return Some(Value::Array(hermes_calls));
    }

    // JSON format: {"tool_calls": [...]}
    if let Some(start) = text.find("{\"tool_calls\"") {
        let remainder = &text[start..];
        // Find matching closing brace
        let mut depth = 0;
        let mut end = 0;
        for (i, ch) in remainder.char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = i + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        if end > 0 {
            if let Ok(parsed) = serde_json::from_str::<Value>(&remainder[..end]) {
                if let Some(calls) = parsed.get("tool_calls").and_then(|t| t.as_array()) {
                    // Convert to OpenAI format
                    let openai_calls: Vec<Value> = calls.iter()
                        .filter_map(|tc| {
                            let name = tc.get("name").and_then(|n| n.as_str())?;
                            let args = tc.get("arguments").cloned().unwrap_or(json!({}));
                            Some(json!({
                                "id": format!("call_{}", &uuid::Uuid::new_v4().to_string()[..8]),
                                "type": "function",
                                "function": {
                                    "name": name,
                                    "arguments": if args.is_string() { args } else { Value::String(args.to_string()) },
                                },
                            }))
                        })
                        .collect();
                    if !openai_calls.is_empty() {
                        return Some(Value::Array(openai_calls));
                    }
                }
            }
        }
    }
    None
}

// ═══════════════════════════════════════════════════════════════
// Context window management
// ═══════════════════════════════════════════════════════════════

/// Estimate token count for a set of messages (~2.5 chars/token, conservative).
/// The raw proxy's cut watch (`context_cut`) uses the same estimate.
pub(crate) fn estimate_tokens(messages: &[Value]) -> usize {
    let mut total = 0;
    for m in messages {
        let content = m.get("content").and_then(|c| c.as_str()).unwrap_or("");
        total += content.len() * 10 / 25 + 4;
        // Tool calls add tokens too
        if let Some(tcs) = m.get("tool_calls").and_then(|t| t.as_array()) {
            for tc in tcs {
                let args = tc.get("function")
                    .and_then(|f| f.get("arguments"))
                    .map(|a| a.to_string())
                    .unwrap_or_default();
                total += args.len() * 10 / 25 + 10;
            }
        }
    }
    total
}

/// Estimate token count consumed by tool schemas.
fn estimate_tool_tokens(tools: &[Value]) -> usize {
    let mut total = 0;
    for t in tools {
        if let Some(func) = t.get("function") {
            total += func.get("name").and_then(|n| n.as_str()).map(|s| s.len()).unwrap_or(0) * 10 / 25 + 4;
            total += func.get("description").and_then(|d| d.as_str()).map(|s| s.len()).unwrap_or(0) * 10 / 25 + 4;
            if let Some(params) = func.get("parameters") {
                total += params.to_string().len() * 10 / 25 + 8;
            }
        }
    }
    total
}

/// What the first request of a turn is spent on, by part, in the loop's own
/// token estimate (`estimate_tokens`, ~2.5 chars/token): the system message,
/// the retrieved-data frame, earlier history, the person's prompt and the
/// tool schemas, against the window it was fitted to. Logged as
/// `request_size` on every turn, so a small window's budget is measured,
/// not guessed (i278 phase A).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RequestSize {
    system: usize,
    data: usize,
    history: usize,
    prompt: usize,
    tools: usize,
    tool_tokens: usize,
    total: usize,
    window: usize,
    /// The frame as built, in tokens, before it was held to its budget
    /// (equal to `data` when it fit), and the budget it was held to.
    data_before: usize,
    data_budget: usize,
    /// `none` | `untouched` | `trimmed` | `dropped` (see `context::FrameFit`).
    data_outcome: &'static str,
}

impl RequestSize {
    /// Record what the frame's budget did to it.
    fn with_frame(mut self, fit: &super::context::FrameFit) -> RequestSize {
        self.data_before = fit.before;
        self.data_budget = fit.budget;
        self.data_outcome = fit.outcome();
        self
    }
}

fn request_size(messages: &[Value], tools: &[Value], data_frame: Option<&str>, window: usize) -> RequestSize {
    let role = |m: &Value, r: &str| m.get("role").and_then(|x| x.as_str()) == Some(r);
    let system: usize = estimate_tokens(&messages.iter().filter(|m| role(m, "system")).cloned().collect::<Vec<_>>());
    let last_user = messages.iter().rposition(|m| role(m, "user"));
    let user_toks = last_user.map(|i| estimate_tokens(std::slice::from_ref(&messages[i]))).unwrap_or(0);
    let data = data_frame.map(|f| f.len() * 10 / 25).unwrap_or(0).min(user_toks);
    let all = estimate_tokens(messages);
    let tool_tokens = estimate_tool_tokens(tools);
    RequestSize {
        system,
        data,
        history: all.saturating_sub(system + user_toks),
        prompt: user_toks - data,
        tools: tools.len(),
        tool_tokens,
        total: all + tool_tokens,
        window,
        data_before: data,
        data_budget: 0,
        data_outcome: if data_frame.is_some() { "untouched" } else { "none" },
    }
}

/// The longest conversation id a log line carries.
const LOG_CONVERSATION_ID_MAX: usize = 64;

/// A caller's conversation id as the coordinator's log lines carry it:
/// at most `LOG_CONVERSATION_ID_MAX` characters, and only `[A-Za-z0-9._:-]`
/// (anything else becomes `_`). The id repeats on every loop line of a turn,
/// so a caller cannot grow log volume or put control characters into a line
/// through it. What the coordinator ACCEPTS is unchanged: this is the logged
/// form only. A UUID or a `cf-<hex>` id is logged as sent.
pub(crate) fn log_conversation_id(raw: &str) -> String {
    raw.chars()
        .take(LOG_CONVERSATION_ID_MAX)
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-') { c } else { '_' })
        .collect()
}

/// The line also carries the backend's calibration (i802 PR-2): the ratio
/// learned so far (1.0 before any sample) and how many samples taught it.
/// Token counts only, never content.
fn log_request_size(size: &RequestSize, calib: &crate::chat_context::Calibration, tier: WindowTier, path: &'static str, conversation_id: &str) {
    tracing::info!(
        path,
        conversation_id,
        // Which persona tier the turn sent (Full | Compact): what a judge reads (i802).
        tier = ?tier,
        system = size.system,
        data = size.data,
        history = size.history,
        prompt = size.prompt,
        tools = size.tools,
        tool_tokens = size.tool_tokens,
        total = size.total,
        window = size.window,
        // The retrieved-data frame against its budget: what it was built at,
        // the budget, and whether it was kept, trimmed or dropped.
        data_before = size.data_before,
        data_budget = size.data_budget,
        data_outcome = size.data_outcome,
        calib_ratio = calib.ratio,
        calib_samples = calib.samples,
        "request_size"
    );
}

/// The window a turn is fitted to (i802 A).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TurnWindow {
    /// The backend's own context, when known: the `num_ctx` an Ollama call
    /// is stamped with, else a vLLM / llama.cpp placement's engine window.
    ctx: Option<u64>,
    /// The prompt budget, in the backend's tokens.
    max_input: usize,
}

/// `coordinator.max_context_tokens` wins when set; else the backend's own
/// context less its reserve ([`crate::chat_context::max_input_for`]); else
/// the old global window (`VLLM_MAX_MODEL_LEN` less `VLLM_MAX_TOKENS`, at
/// least 2,048).
fn turn_window(override_tokens: Option<u32>, backend_ctx: Option<u64>, global_len: u32, global_reserve: u32) -> TurnWindow {
    let max_input = match (override_tokens, backend_ctx) {
        (Some(n), _) => n as usize,
        (None, Some(ctx)) => crate::chat_context::max_input_for(ctx) as usize,
        (None, None) => global_len.saturating_sub(global_reserve).max(2048) as usize,
    };
    TurnWindow { ctx: backend_ctx, max_input }
}

/// The backend's own context, as the turn's first call will run it: the
/// stamped `num_ctx` on an Ollama, else the engine window of a vLLM or
/// llama.cpp placement. `None` for a cloud backend or when nothing says.
async fn backend_context<R: HarnessRuntime>(rt: &R, backend: &ResolvedBackend) -> Option<u64> {
    if super::backend::is_cloud_backend(backend) {
        return None;
    }
    match rt.chat_num_ctx(backend).await {
        Some(n) => Some(n),
        None => rt.chat_window(backend).await,
    }
}

/// The prompt budget a turn on `backend` is fitted to, as the turn set-up
/// computes it. A test seam for the runtimes' window tests.
#[cfg(test)]
pub(super) async fn window_max_input<R: HarnessRuntime>(rt: &R, backend: &ResolvedBackend, global_len: u32, global_reserve: u32) -> usize {
    turn_window(rt.max_context_tokens(), backend_context(rt, backend).await, global_len, global_reserve).max_input
}

/// The prompt tier a window affords (`coordinator::context::PromptTier`).
type WindowTier = super::context::PromptTier;

/// Below this prompt budget (in the backend's tokens) a known small
/// context would take the compact tier.
const COMPACT_TIER_BELOW: usize = 8192;

fn prompt_tier(window: &TurnWindow) -> WindowTier {
    if window.ctx.is_some() && window.max_input < COMPACT_TIER_BELOW {
        WindowTier::Compact
    } else {
        WindowTier::Full
    }
}

/// The persona for the turn's tier. Compact is the core file (the five
/// safety rules pinned in it); a Full tier, or no prompts dir found, is the
/// configured persona as before.
async fn tier_persona<R: HarnessRuntime>(rt: &R, tier: WindowTier) -> String {
    if tier == WindowTier::Compact {
        let core = super::context::persona_for(WindowTier::Compact);
        if !core.trim().is_empty() {
            return core;
        }
    }
    rt.persona_prompt().await
}

/// A Compact tier keeps only its core tools from `CORE_TOOLS` (the
/// keyword groups' tools stay: the person's words asked for them).
fn tier_tools(schemas: Vec<Value>, tier: WindowTier) -> Vec<Value> {
    if tier != WindowTier::Compact {
        return schemas;
    }
    let keep = super::context::core_tools_for(WindowTier::Compact);
    schemas
        .into_iter()
        .filter(|s| {
            let name = s.get("function").and_then(|f| f.get("name")).and_then(|n| n.as_str()).unwrap_or("");
            !CORE_TOOLS.contains(&name) || keep.contains(&name)
        })
        .collect()
}

/// The one tool the knowledge-base frame already answers: withheld from the
/// first model call of a turn whose frame carries the KB results.
const KB_RETRIEVAL_TOOL: &str = "noo_rag_query";

/// The tool list ONE model call is offered. When this turn's frame already
/// carries the knowledge-base results (`kb_shown`), the first iteration
/// answers from them: the retrieval tool is offered from the next iteration
/// on, so a different query can still run later in the turn. Every other
/// turn, and every other tool, is offered unchanged.
fn offered_tools(tool_schemas: &[Value], iteration: u32, kb_shown: bool) -> Vec<Value> {
    if !(kb_shown && iteration == 1) {
        return tool_schemas.to_vec();
    }
    tool_schemas
        .iter()
        .filter(|s| s.get("function").and_then(|f| f.get("name")).and_then(|n| n.as_str()) != Some(KB_RETRIEVAL_TOOL))
        .cloned()
        .collect()
}

/// What the model is told when it calls the retrieval tool in the first
/// iteration of a turn whose frame already carries the knowledge-base results.
const KB_DEFERRED_TEXT: &str = "The knowledge-base results for this question are already in the context above; answer from them. A retrieval tool is available from your next step if they are not enough.";

/// The result for a first-iteration call to the retrieval tool the frame
/// makes redundant: the call is not run (no retrieval, no tool audit row).
/// `None` for every other call, and for this tool from iteration 2 on.
fn kb_deferred_result(call: &tools::ToolCall, iteration: u32, kb_shown: bool, conversation_id: &str) -> Option<tools::ToolResult> {
    if !(kb_shown && iteration == 1 && call.name == KB_RETRIEVAL_TOOL) {
        return None;
    }
    tracing::info!(conversation_id, iteration, has_rag = true, called = true, tool = KB_RETRIEVAL_TOOL, "coordinator.kb_tool_deferred");
    Some(tools::ToolResult {
        name: call.name.clone(),
        tool_call_id: call.id.clone(),
        success: true,
        output: KB_DEFERRED_TEXT.to_string(),
        error: None,
    })
}

/// The backend's prefill time from a usage object: the node agent's
/// `prompt_eval_ms` (from Ollama's prompt_eval_duration), when present.
fn prefill_ms_of(usage: &Value) -> Option<u64> {
    usage.get("prompt_eval_ms").and_then(Value::as_u64)
}

/// What a turn cannot do without (raw estimate): its system messages, the
/// person's own message, the tool schemas, and the retrieved-data frame that
/// is sent with the question (`frame_tokens`, 0 when there is none).
fn instructions_estimate(messages: &[Value], prompt: &str, tool_tokens: usize, frame_tokens: usize) -> usize {
    let system: Vec<Value> = messages.iter().filter(|m| m.get("role").and_then(|r| r.as_str()) == Some("system")).cloned().collect();
    estimate_tokens(&system) + estimate_tokens(&[json!({"role": "user", "content": prompt})]) + tool_tokens + frame_tokens
}

/// Build the retrieved-data frame, hold it to the turn's budget
/// (`context::frame_budget`) and attach it to the final user message. Older
/// turns the frame now crowds out are shed BEFORE it is attached, as the first
/// fit does, and what they said is outlined into the conversation-continuity
/// layer, so the frame is fitted again with that outline in it. Returns the
/// frame as sent and what the budget did to it. Within the budget the frame is
/// exactly what `build_data_frame` makes.
fn attach_budgeted_data(
    messages: &mut Vec<Value>,
    layers: &[(&str, Option<&str>)],
    fit_budget: usize,
    tool_tokens: usize,
    max_input: usize,
    conversation_id: &str,
) -> (Option<String>, super::context::FrameFit) {
    let budget = super::context::frame_budget(messages, fit_budget, tool_tokens, max_input);
    let (mut frame, mut fit) = super::context::fit_data_frame(layers, budget);
    let shed = fit_context_window(messages, fit_budget.saturating_sub(fit.after), tool_tokens);
    if let Some(outline) = build_history_summary(&shed, conversation_id) {
        let mut found = false;
        let mut owned: Vec<(&str, Option<String>)> = layers
            .iter()
            .map(|(l, t)| {
                let t = t.map(str::to_string);
                if *l == super::context::CONTINUITY_FRAME_LABEL {
                    found = true;
                    (*l, Some(match t {
                        Some(t) => format!("{t}\n\n{outline}"),
                        None => outline.clone(),
                    }))
                } else {
                    (*l, t)
                }
            })
            .collect();
        if !found {
            owned.push((super::context::CONTINUITY_FRAME_LABEL, Some(outline)));
        }
        let refs: Vec<(&str, Option<&str>)> = owned.iter().map(|(l, t)| (*l, t.as_deref())).collect();
        (frame, fit) = super::context::fit_data_frame(&refs, budget);
    }
    let Some(frame) = frame else {
        log_frame_fit(&fit, conversation_id);
        return (None, fit);
    };
    if !super::context::attach_data_frame(messages, &frame) {
        tracing::warn!("retrieved_data_dropped: no user message to attach the data frame to");
        fit.after = 0;
        fit.dropped_all = true;
        fit.reason = "no_user_message";
        fit.kept.clear();
        log_frame_fit(&fit, conversation_id);
        return (None, fit);
    }
    // Safety net only: the outline can make the frame a little larger than
    // the room the shed above was sized to. Turns this drops are not in the
    // outline; the latest question, which carries the frame, is never dropped.
    fit_context_window(messages, fit_budget, tool_tokens);
    log_frame_fit(&fit, conversation_id);
    (Some(frame), fit)
}

/// One line when the frame was trimmed or dropped for the window, with the
/// token counts before and after; silent when it fit.
fn log_frame_fit(fit: &super::context::FrameFit, conversation_id: &str) {
    if matches!(fit.outcome(), "none" | "untouched") {
        return;
    }
    tracing::info!(
        conversation_id,
        outcome = fit.outcome(),
        reason = fit.reason,
        before_tokens = fit.before,
        after_tokens = fit.after,
        budget_tokens = fit.budget,
        dropped = ?fit.dropped,
        items_dropped = fit.items_dropped,
        trimmed = ?fit.trimmed,
        "retrieved_data_budgeted"
    );
}

/// The context to name when a turn is refused (i802 PR-2, step 5): only a
/// context the backend itself runs (never the global guess, never under an
/// operator's override), and only when the instructions and the question
/// alone exceed the prompt budget ([`crate::chat_context::instructions_overflow`]).
fn window_refusal_ctx(window: &TurnWindow, overridden: bool, need_estimate: usize, calib: crate::chat_context::Calibration) -> Option<u64> {
    let ctx = window.ctx.filter(|_| !overridden)?;
    crate::chat_context::instructions_overflow(need_estimate as u64, window.max_input as u64, calib).then_some(ctx)
}

/// The command a line to the person names for picking another model, for
/// this backend: `noo models switch` defaults to `--backend vllm`, so an
/// Ollama is named explicitly. `None` for a backend the verb does not
/// switch (llama.cpp, a cloud provider): the line then names no command.
/// Every line that names the verb takes it from here, so they cannot drift.
fn switch_hint(backend_type: &str) -> Option<&'static str> {
    match backend_type {
        "ollama" => Some("noo models switch <model> --backend ollama"),
        "vllm" => Some("noo models switch <model> --backend vllm"),
        _ => None,
    }
}

/// The one line a refused turn shows the person.
fn too_small_line(model: &str, node: &str, ctx: u64, backend_type: &str) -> String {
    let pick = match switch_hint(backend_type) {
        Some(cmd) => format!("pick a model with a larger one: {cmd}"),
        None => "pick a model with a larger one".to_string(),
    };
    format!(
        "{model} on {node} runs a {ctx}-token context, too small for its instructions and this question. \
         Give it a larger context where the box's memory allows, or {pick}"
    )
}

/// The person's latest message: the last `role:"user"` message that is not
/// the harness's own nudge (a nudge travels as a user message, prefixed
/// [`NUDGE_PREFIX`]).
fn latest_question(messages: &[Value]) -> Option<usize> {
    messages.iter().rposition(|m| {
        m.get("role").and_then(|r| r.as_str()) == Some("user")
            && !m.get("content").and_then(|c| c.as_str()).is_some_and(|c| c.starts_with(NUDGE_PREFIX))
    })
}

/// Truncate messages to fit within the model's context window.
/// Keeps system message + last N messages, drops oldest middle messages.
/// The person's latest question is never dropped nor shortened.
/// Fit messages into the context window, returning dropped messages so
/// callers can build a synthetic summary (Option A for long conversations).
fn fit_context_window(messages: &mut Vec<Value>, max_input_tokens: usize, tool_tokens: usize) -> Vec<Value> {
    let budget = max_input_tokens.saturating_sub(tool_tokens).max(1024);

    if estimate_tokens(messages) <= budget {
        return Vec::new();
    }

    // Separate ALL system messages (must stay at beginning) from conversation
    let system_msgs: Vec<Value> = messages.iter()
        .filter(|m| m.get("role").and_then(|r| r.as_str()) == Some("system"))
        .cloned()
        .collect();

    let non_system: Vec<Value> = messages.iter()
        .filter(|m| m.get("role").and_then(|r| r.as_str()) != Some("system"))
        .cloned()
        .collect();

    // Adaptive tail size. The "last K messages" notion is wrong for agentic
    // loops where one logical turn is 1 user message + N (assistant tool_call,
    // tool_result) pairs — N can be 1 in trivial chats and 20+ in research
    // sessions. A constant tail either bloats trivial chats or amputates the
    // current research turn. Strategy:
    //   - Always keep everything since the most recent user message
    //     (the entire current agentic turn — synthesis step needs all of it)
    //   - Optionally extend back through the prior turn (one user message
    //     before that), giving the model recent conversational context
    //   - Floor at MIN_TAIL = 4 (cold-start / non-agentic chats)
    //   - Cap at MAX_TAIL = 24 (runaway agentic loops can't starve the rest)
    const MIN_TAIL: usize = 4;
    const MAX_TAIL: usize = 24;
    let user_indices: Vec<usize> = non_system
        .iter()
        .enumerate()
        .filter(|(_, m)| m.get("role").and_then(|r| r.as_str()) == Some("user"))
        .map(|(i, _)| i)
        .collect();
    // Prefer one-prior-turn boundary; fall back to current-turn boundary;
    // fall back to MIN_TAIL from the end.
    let tail_start_pref = if user_indices.len() >= 2 {
        user_indices[user_indices.len() - 2]
    } else if let Some(&last) = user_indices.last() {
        last
    } else {
        non_system.len().saturating_sub(MIN_TAIL)
    };
    let mut tail_start = tail_start_pref;
    // Floor: ensure at least MIN_TAIL messages
    if non_system.len().saturating_sub(tail_start) < MIN_TAIL {
        tail_start = non_system.len().saturating_sub(MIN_TAIL);
    }
    // Cap: don't let tail eat the entire history
    if non_system.len().saturating_sub(tail_start) > MAX_TAIL {
        tail_start = non_system.len().saturating_sub(MAX_TAIL);
    }
    let tail = &non_system[tail_start..];
    let mut middle: Vec<Value> = non_system[..tail_start].to_vec();
    // The person's latest question is never dropped (i802 PR-2): a long
    // agentic turn can push it out of the MAX_TAIL tail into the middle.
    let mut pinned: Option<usize> = latest_question(&non_system).filter(|i| *i < tail_start);

    // Pre-compress oversized tool results in the middle BEFORE attempting to
    // drop messages. Heuristic version of layer-3 — losing a tool_result
    // entirely also loses the citation chain ("we searched X and found Y"),
    // which the synthesis step needs to write a grounded report. Compressing
    // to a 400-char abstract preserves the structural breadcrumb (this tool
    // ran with this query, the gist of the result) at ~10% of original cost.
    // The full content stays in noo_entries and is recoverable via Layer C
    // (semantic recall) or noo_memory_search if the model needs detail.
    const TOOL_COMPRESS_THRESHOLD: usize = 800;
    const TOOL_COMPRESS_TARGET: usize = 400;
    for m in middle.iter_mut() {
        let role = m.get("role").and_then(|r| r.as_str()).unwrap_or("");
        if role != "tool" {
            continue;
        }
        if let Some(content) = m.get("content").and_then(|c| c.as_str()) {
            let total = content.chars().count();
            if total > TOOL_COMPRESS_THRESHOLD {
                let truncated: String = content.chars().take(TOOL_COMPRESS_TARGET).collect();
                let elided = total - TOOL_COMPRESS_TARGET;
                m["content"] = json!(format!(
                    "{truncated}... [tool result compressed: {elided} more chars elided — recoverable via noo_memory_search]"
                ));
            }
        }
    }

    // Track dropped messages so callers can build a synthetic summary (Option A)
    let mut dropped_msgs: Vec<Value> = Vec::new();

    // Drop oldest middle messages until under budget
    while !middle.is_empty() {
        let combined: Vec<Value> = system_msgs.iter()
            .chain(middle.iter())
            .chain(tail.iter())
            .cloned()
            .collect();
        if estimate_tokens(&combined) <= budget {
            break;
        }
        let victim = if pinned == Some(0) { 1 } else { 0 };
        if victim >= middle.len() {
            break;
        }
        dropped_msgs.push(middle.remove(victim));
        pinned = pinned.map(|p| if victim < p { p - 1 } else { p });
    }

    let dropped = dropped_msgs.len();
    if dropped > 0 {
        tracing::info!(
            dropped_messages = dropped,
            remaining = system_msgs.len() + middle.len() + tail.len(),
            "context_window_truncated"
        );
    }

    // Rebuild messages
    *messages = system_msgs;
    messages.extend(middle);
    messages.extend(tail.to_vec());

    // If still over budget, truncate large message content (any role) to 1000 chars.
    // This preserves the conversation thread while shedding bulky content.
    if estimate_tokens(messages) > budget {
        // Skip the last message and the person's latest question (after a
        // tool result the last message is the result, not the question;
        // i802 PR-2) — always keep those intact
        let last_idx = messages.len().saturating_sub(1);
        let question = latest_question(messages);
        for (i, m) in messages.iter_mut().enumerate() {
            if i == last_idx || Some(i) == question { continue; }
            let role = m.get("role").and_then(|r| r.as_str()).unwrap_or("");
            // Never truncate the first system message (persona + injected context)
            if role == "system" && i == 0 { continue; }
            if let Some(content) = m.get("content").and_then(|c| c.as_str()) {
                let max_len = if role == "tool" { 500 } else { 1000 };
                if content.chars().count() > max_len {
                    let truncated: String = content.chars().take(max_len).collect();
                    m["content"] = json!(format!("{truncated}... (truncated)"));
                }
            }
        }
    }

    // Legacy path: final tool-only truncation if still over
    if estimate_tokens(messages) > budget {
        for m in messages.iter_mut() {
            if m.get("role").and_then(|r| r.as_str()) == Some("tool") {
                if let Some(content) = m.get("content").and_then(|c| c.as_str()) {
                    if content.chars().count() > 500 {
                        let truncated: String = content.chars().take(500).collect();
                        m["content"] = json!(format!("{truncated}... (truncated)"));
                    }
                }
            }
        }
    }

    dropped_msgs
}

// ═══════════════════════════════════════════════════════════════
// Think-block stripping
// ═══════════════════════════════════════════════════════════════

/// Send content to WebSocket, splitting <think> blocks into separate events.
/// chat.js expects: "thinking" events for reasoning, "content" events for response.
async fn send_content_with_thinking<S: crate::websocket::TurnSink>(writer: &S, text: &str) {
    let mut remaining = text;

    while let Some(start) = remaining.find("<think>") {
        // Send any content before the think block
        let before = remaining[..start].trim();
        if !before.is_empty() {
            let _ = writer.send_event("content", json!(before)).await;
        }

        // Extract and send the thinking content
        if let Some(end) = remaining[start..].find("</think>") {
            let think_content = &remaining[start + 7..start + end]; // 7 = len("<think>")
            if !think_content.trim().is_empty() {
                let _ = writer.send_event("thinking", json!(think_content.trim())).await;
            }
            remaining = &remaining[start + end + 8..]; // 8 = len("</think>")
        } else {
            // Unclosed think block — send rest as thinking
            let think_content = &remaining[start + 7..];
            if !think_content.trim().is_empty() {
                let _ = writer.send_event("thinking", json!(think_content.trim())).await;
            }
            return;
        }
    }

    // Send remaining content after all think blocks
    let remaining = remaining.trim();
    if !remaining.is_empty() {
        let _ = writer.send_event("content", json!(remaining)).await;
    }
}

/// Moved to `crate::verify::response::strip_think_blocks`.
/// Re-exported here so existing call sites compile without churn.
pub(crate) use crate::verify::response::strip_think_blocks;

// Stall-recovery nudges. A nudge is pushed to the session and recorded for
// escalation tracking; the same nudge firing three times in a row is the
// "give up and tell the user" threshold — the Ralph-loop pattern is "keep
// iterating with corrective nudges until the model fixes itself," but a
// model that genuinely cannot produce the right tool call should not burn
// all 15 iterations repeating the same failure.
//
// Nudges are `&'static str` (string literals from `verify::response` or
// inline below), so pointer-equality compare is enough.
//
// (This was a `///` block with a blank line under it, so it documented
// nothing — the function it described moved away and rustc dropped the
// text silently.)

/// Honest nudge for a short-but-nonempty post-tool answer. Sent at most
/// ONCE per turn: if the model answers short again, the short answer is
/// ACCEPTED as final. The old behavior reused the empty-response nudge
/// ("no user-visible content" — false for a 35-char reply) and repeated
/// it until escalation, so a correct short answer to a simple question
/// ("run print(1+1)" → "2") looped three times and surfaced the give-up
/// message to the operator (live, 2026-08-08). Short answers are answers.
const SHORT_SYNTHESIS_NUDGE: &str =
    "Your answer after the tool call was very short. If that IS the complete \
     answer, state it again and it will be accepted; otherwise expand it with \
     the tool result and any needed context.";

/// Every nudge the loop injects is labelled as the harness speaking. It
/// rides in the history as a `user` turn (the only role every backend
/// accepts mid-conversation), and without the label a model reads it AS
/// the user: gemma-4 narrated "the user is pointing out that my previous
/// response was empty" and apologised to a person who had said nothing
/// (2026-09-22, five iterations of it).
pub(crate) const NUDGE_PREFIX: &str = "[harness note — not a message from the user] ";

fn push_nudge_with_escalation(
    session: &mut crate::session::Session,
    nudge_history: &mut Vec<&'static str>,
    nudge: &'static str,
    conversation_id: &str,
) -> Option<String> {
    session.messages.push(json!({
        "role": "user",
        "content": format!("{NUDGE_PREFIX}{nudge}"),
    }));
    nudge_history.push(nudge);

    if nudge_history.len() < 3 {
        return None;
    }
    let n = nudge_history.len();
    let escalate = nudge_history[n - 1] == nudge_history[n - 2]
        && nudge_history[n - 2] == nudge_history[n - 3];
    if !escalate {
        return None;
    }
    let count = nudge_history.iter().filter(|x| **x == nudge).count();
    let nudge_preview: String = nudge.chars().take(160).collect();
    tracing::warn!(
        conversation_id,
        consecutive_count = count,
        "loop.same_nudge_3x_escalating"
    );
    Some(format!(
        "I tried {count} times in a row to recover from the same issue and the model couldn't \
         fix itself. Stopping. Specific issue I kept flagging: \"{nudge_preview}…\"\n\n\
         If this is for a scheduling task, please use the dashboard `/tasks` panel directly, \
         or retry the request and ask for `engine=\"claude\"` on any coding/tool dispatch."
    ))
}

// ═══════════════════════════════════════════════════════════════
// LLM send with bounded multi-backend fallback
// ═══════════════════════════════════════════════════════════════

/// Hard cap on backend attempts per LLM call. Bounds the fallback loop
/// even when later resolution stages (mesh discovery, Python auto-start)
/// ignore the exclusion list and could re-offer a failed backend.
pub(crate) const MAX_LLM_BACKEND_ATTEMPTS: usize = 3;

/// Room left at the end of a turn to save the answer and the session.
const TURN_SAVE_MARGIN: Duration = Duration::from_secs(45);

/// When a turn that started at `start` stops calling the model: the turn
/// deadline (where the controller stops relaying and the harness token
/// expires) minus [`TURN_SAVE_MARGIN`]. Each model call is bounded by it
/// too. 2026-10-17: a turn on node-mac ran four 5-minute model calls (the
/// client's fixed timeout) past the 15-minute deadline; the answer, the
/// user's message and the session metadata were all refused with 401 on
/// the way back, so nothing of that conversation was saved.
pub(crate) fn turn_cutoff(start: Instant) -> Instant {
    start + super::turn_deadline().saturating_sub(TURN_SAVE_MARGIN)
}

/// Dedup window for the backend-failover alert, keyed per failed backend
/// URL. A wedged backend fails on *every* request, so without a window
/// this would alert per request. 15 minutes is long enough to stay quiet
/// during an incident, short enough to keep reminding while it's unfixed.
pub(crate) const BACKEND_FAILOVER_ALERT_COOLDOWN_SECS: i64 = 900;

/// The backend-failover alert, authored in one place for both runtimes.
///
/// The summary is fixed and general; `detail` carries the evidence (backend
/// URLs, the upstream failure) to the log under the alert's reference. The
/// gateway's harness rail rebuilds the alert with this same function from
/// the kind a node sends, so a node-hosted turn cannot author channel text:
/// what it sends as `message` is only ever `detail`.
pub fn backend_failover_alert(target: &str, detail: impl Into<String>) -> crate::operator_alert::OperatorAlert {
    crate::operator_alert::OperatorAlert::new(
        "inference.backend_failover",
        target,
        "⚠️ An inference backend failed and requests fell back to another one. \
         They still succeed, so this is otherwise silent; if it repeats, the \
         backend may be wedged while its container reports healthy.",
    )
    .detail(detail)
    .investigate("noo cluster status")
}

/// The backend-cut alert (i802 D), authored in one place for both runtimes
/// like [`backend_failover_alert`]: a fixed summary, the evidence (backend,
/// model, the numbers) in `detail`. `target` is the backend, so the cooldown
/// is one alert per backend.
pub fn backend_cut_alert(target: &str, detail: impl Into<String>) -> crate::operator_alert::OperatorAlert {
    crate::operator_alert::OperatorAlert::new(
        BACKEND_CUT_ALERT_KIND,
        target,
        "⚠️ A local model's context is smaller than the chat prompt the coordinator \
         sends it, and its backend cut the prompt: answers were made without most of \
         their instructions. Give the model a larger context where the box's memory \
         allows, or pick a model with a larger one.",
    )
    .detail(detail)
    .investigate("noo cluster status")
}

/// The alert kind a cut prompt raises (a node harness may raise it too).
pub const BACKEND_CUT_ALERT_KIND: &str = "coordinator.context_truncated_by_backend";

/// One alert per backend per day: the condition holds until the operator
/// changes the context, and every turn on that backend would raise it.
const BACKEND_CUT_ALERT_COOLDOWN_SECS: i64 = 86_400;

/// Record a cut call on the turn (the worst one is kept) and say so: a warn
/// log and one operator alert per backend per day. Never silent (P3).
/// Token counts only, never content.
async fn note_backend_cut<R: HarnessRuntime>(rt: &R, usage: &mut UsageStats, backend: &ResolvedBackend, cut: Truncation) {
    usage.truncated = Some(match usage.truncated {
        Some(t) => t.worse(cut),
        None => cut,
    });
    let url = crate::redact::scrub_url_userinfo(&backend.url);
    tracing::warn!(
        backend = %backend.backend_type,
        model = %backend.model,
        url = %url,
        ctx = cut.context,
        sent_estimate = cut.sent_estimate,
        evaluated = cut.evaluated,
        "context_truncated_by_backend"
    );
    rt.operator_alert(
        backend_cut_alert(
            &url,
            format!(
                "{} at {url} ran {} with a {}-token context and read {} of about {} prompt tokens (i802)",
                backend.backend_type, backend.model, cut.context, cut.evaluated, cut.sent_estimate
            ),
        ),
        BACKEND_CUT_ALERT_COOLDOWN_SECS,
    )
    .await;
}

/// After one model call (i802 PR-2): judge an Ollama call's count against
/// the cut signature, and teach the backend's calibration from a call it
/// clearly read whole. vLLM is never judged (it refuses an over-long prompt
/// with a 400); a cloud backend is neither judged nor learned.
async fn judge_call<R: HarnessRuntime>(rt: &R, usage: &mut UsageStats, backend: &ResolvedBackend, sent_estimate: u64, evaluated: u64, prefill_ms: Option<u64>, conversation_id: &str) {
    if evaluated == 0 || super::backend::is_cloud_backend(backend) {
        return;
    }
    let ollama = crate::chat_context::takes_num_ctx(&backend.backend_type);
    let ctx = if ollama { rt.chat_num_ctx(backend).await } else { rt.chat_window(backend).await };
    // One line per model call: what was sent, what the backend read, and
    // how long it took to read it (i802: the rc.2 judges' prefill seconds).
    tracing::info!(
        conversation_id,
        backend = %backend.backend_type,
        // The wire the call went out on: "ollama" is a directly dialled
        // Ollama (no node agent in front), the path whose replayed tool
        // calls Ollama refused until the arguments went as objects; the
        // install-cell tool-replay judge reads it, a build without it is
        // NOT JUDGED.
        wire = super::backend::wire_format(backend),
        model = %backend.model,
        ctx = ?ctx,
        sent_estimate,
        evaluated,
        prefill_ms = ?prefill_ms,
        "backend_call"
    );
    let Some(ctx) = ctx else { return };
    let calib = crate::chat_context::calibration(&backend.url, &backend.model);
    let read = crate::chat_context::read_call(ctx, sent_estimate, evaluated, calib);
    match read {
        crate::chat_context::CallRead::Cut if ollama => {
            // the ratio that let this prompt be sent is suspect: back to untrusted
            crate::chat_context::forget(&backend.url, &backend.model);
            note_backend_cut(rt, usage, backend, Truncation { sent_estimate, evaluated, context: ctx }).await;
        }
        crate::chat_context::CallRead::OnTheLine if ollama => {
            tracing::info!(
                backend = %backend.backend_type,
                model = %backend.model,
                ctx,
                sent_estimate,
                evaluated,
                "context_count_on_cut_line: read whole by the estimate, not judged a cut"
            );
        }
        crate::chat_context::CallRead::Whole => {
            crate::chat_context::learn(&backend.url, &backend.model, sent_estimate, evaluated);
        }
        _ => {}
    }
}

/// Keep a request's answer within the window's reserve (i802 A): a larger
/// `max_tokens` / `n_predict` is lowered to it, and an Ollama gets
/// `options.num_predict` (unless the caller set a smaller one; Ollama's own
/// default is unbounded). A vLLM body without `max_tokens` keeps it absent:
/// that server sizes the answer from the real prompt length
/// (`output_budget`), and a guessed cap past its window is a 400. Never on a
/// cloud body (the caller does not call this for one).
fn cap_output_to_reserve(body: &mut Value, reserve: u64, ollama: bool) {
    let Some(obj) = body.as_object_mut() else { return };
    for key in ["max_tokens", "n_predict"] {
        if obj.get(key).and_then(Value::as_u64).is_some_and(|n| n > reserve) {
            obj.insert(key.to_string(), json!(reserve));
        }
    }
    if ollama {
        let options = obj.entry("options").or_insert_with(|| Value::Object(Default::default()));
        if let Some(o) = options.as_object_mut() {
            let keep = o.get("num_predict").and_then(Value::as_u64).is_some_and(|n| n > 0 && n <= reserve);
            if !keep {
                o.insert("num_predict".to_string(), json!(reserve));
            }
        }
    }
}

/// What a re-send knows of the cut it follows (the non-streaming loop only).
#[derive(Clone, Copy)]
struct NodeCut {
    /// How long the node agent asked to wait; `None` when the stream just
    /// stopped (a node agent that says nothing of its restart, a lost link).
    wait: Option<Duration>,
}

/// Wait out a node agent's restart before its call goes to it again: `wait`,
/// within what is left of node_restart::MAX_WAIT for this call (`waited` is
/// what it already used) and of the turn. False, at once, when nothing is
/// left or too many calls already wait on this node.
async fn wait_out_restart(url: &str, wait: Duration, waited: &mut Duration, until: Instant) -> bool {
    let left = crate::node_restart::MAX_WAIT.saturating_sub(*waited).min(until.saturating_duration_since(Instant::now()));
    let w = wait.min(left);
    if w.is_zero() {
        return false;
    }
    let Some(_place) = crate::node_restart::try_wait(url) else {
        tracing::warn!(backend = %url, "llm_node_restart_waiters_full");
        return false;
    };
    tracing::info!(backend = %url, wait_ms = w.as_millis() as u64, "llm_wait_node_restart");
    tokio::time::sleep(w).await;
    *waited += w;
    true
}

/// Send one LLM request, falling back to the next viable backend on
/// unreachable-backend failures.
///
/// Retryable failures — the request is expected to succeed elsewhere:
///   - transport errors (connection refused, timeout, TLS/dial failures)
///   - HTTP 502/503/504 whose body marks the backend itself as down
///     (node-agent proxy `backend_unreachable` / `node_agent_proxy_error`,
///     bare intermediary 502s) — see `is_retryable_llm_http_error`.
///
/// On a retryable failure the backend's URL is pushed to `failed_urls`
/// (each backend is tried at most once per request) and the next candidate
/// is resolved via `resolve_backend_excluding`. `backend` is updated in
/// place so subsequent loop iterations stick with the working backend.
///
/// `force_stream`: `true` always requests SSE (streaming loop); `false`
/// requests SSE only for OpenAI-format backends (non-streaming loop's
/// existing per-format behaviour) — recompute `api_format`-dependent
/// handling from `backend` AFTER this returns, since fallback may have
/// switched formats.
///
/// A cloud backend (`is_cloud_backend`) never fails over, in either
/// direction: a pinned cloud model that errors is reported as that
/// provider's error, never silently answered by a node's model, and a
/// failed node is never replaced by a paid provider. It goes out on the
/// public-internet client with the provider's auth instead of the node
/// hint, and retries 429/5xx/transport failures on the same provider
/// within the same bounded attempts (`send_cloud_attempt`).
///
/// `cut`: this is the re-send of a call `backend` answered and then cut. A
/// cut the node agent called its restart goes to another backend at once, or
/// waits that restart out; and a refused connection right after a cut is the
/// same restart, waited out once (node_restart).
#[allow(clippy::too_many_arguments)]
async fn send_llm_with_fallback<R: HarnessRuntime, S: crate::websocket::TurnSink>(
    rt: &R,
    backend: &mut ResolvedBackend,
    failed_urls: &mut Vec<String>,
    effective_model: Option<&str>,
    messages: &[Value],
    tools: Option<&[Value]>,
    force_stream: bool,
    enable_thinking: bool,
    until: Instant,
    phase: Option<(&S, &mut Option<Value>)>,
    resend_whole: bool,
    cut: Option<NodeCut>,
) -> Result<reqwest::Response> {
    // The console's `routed` frame (super::phase), sent before each attempt
    // on a new backend; the last one is handed back for the stream reader's
    // `: queued` refinement.
    let (sink, mut last_routed) = match phase {
        Some((s, r)) => (Some(s), Some(r)),
        None => (None, None),
    };
    let mut routed_url: Option<String> = None;
    let mut moved: Option<super::phase::Moved> = None;
    // NOO_HARNESS_THINKING: `on`/`off` override the caller's choice for
    // every call on this node; `off` also sets each wire's own switch.
    let thinking = super::thinking::thinking_mode();
    let enable_thinking = super::thinking::effective_enable_thinking(thinking, enable_thinking);
    // What this call already waited out of a node agent's restart, in all
    // (bounded by node_restart::MAX_WAIT).
    let mut restart_waited = std::time::Duration::ZERO;
    // The backend whose last word on this call was a cut: the next attempt
    // there finding nobody is its restart.
    let mut cut_by: Option<String> = cut.map(|_| backend.url.clone());
    if let Some(wait) = cut.and_then(|c| c.wait) {
        let cut_url = backend.url.clone();
        failed_urls.push(cut_url.clone());
        let elsewhere = rt.resolve_backend_excluding(effective_model, failed_urls).await;
        // The caller reads the re-send as it read the cut answer, so only a
        // backend that speaks the same wire takes it over.
        let wire = super::backend::wire_format(backend);
        match elsewhere {
            Ok(b) if !super::backend::is_cloud_backend(&b) && !failed_urls.contains(&b.url) && super::backend::wire_format(&b) == wire => {
                tracing::info!(cut_by = %cut_url, next = %b.url, "llm_cut_call_moved_on");
                *backend = b;
            }
            _ => {
                wait_out_restart(&cut_url, wait, &mut restart_waited, until).await;
                failed_urls.retain(|u| u != &cut_url);
            }
        }
    }
    for attempt in 1..=MAX_LLM_BACKEND_ATTEMPTS {
        // The whole call, streamed body included, ends with the turn — not
        // at the client's fixed backend timeout, which cut a slow answer
        // mid-stream and then let the loop start another call.
        let remaining = until.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            anyhow::bail!("this turn reached its time limit before the model answered");
        }
        if let Some(sink) = sink.filter(|_| routed_url.as_deref() != Some(backend.url.as_str())) {
            routed_url = Some(backend.url.clone());
            if !super::backend::is_cloud_backend(backend) {
                if let Some((node, slots)) = rt.route_facts(&backend.url, &backend.backend_type).await {
                    let busy = super::classes::in_flight(&backend.url, &backend.backend_type);
                    let f = super::phase::routed(&node, &backend.backend_type, &backend.model, slots, busy, attempt, moved.as_ref(), rt.phase_via());
                    sink.send_event("phase", f.clone()).await;
                    if let Some(r) = last_routed.as_mut() {
                        **r = Some(f);
                    }
                }
            }
        }
        let stream = force_stream || super::backend::wire_format(backend) == "openai";
        // Per attempt: a failover may land on another node or engine.
        let num_ctx = rt.chat_num_ctx(backend).await;
        let (url, mut body) = build_llm_request(backend, messages, tools, stream, enable_thinking, num_ctx);
        // The answer stays within this backend's reserve (i802 A): the
        // context this call runs at, the stamped one on an Ollama.
        if !super::backend::is_cloud_backend(backend) {
            let window = match num_ctx {
                Some(n) => Some(n),
                None => rt.chat_window(backend).await,
            };
            if let Some(ctx) = window {
                cap_output_to_reserve(&mut body, crate::chat_context::reserve_for(ctx), crate::chat_context::takes_num_ctx(&backend.backend_type));
            }
        }
        if thinking == super::thinking::ThinkingMode::Off {
            super::thinking::disable_on_wire(
                &mut body,
                super::backend::wire_format(backend),
                &backend.backend_type,
                super::backend::is_cloud_backend(backend),
            );
        }
        if super::backend::is_cloud_backend(backend) {
            match send_cloud_attempt(backend, &url, &body, attempt).await? {
                Some(resp) => return Ok(resp),
                None => continue,
            }
        }
        // A streamed answer goes out on the stream client (no total
        // timeout, an idle bound between reads): a slow node's reasoning
        // must not be cut at NOO_BACKEND_TIMEOUT_SECS while it is still
        // arriving. A whole-body answer keeps the total bound.
        let req = if stream {
            crate::node_link::backend_stream_on(&crate::tls::cluster_stream_client(), reqwest::Method::POST, &url, &backend.backend_type)
        } else {
            crate::node_link::backend_request(reqwest::Method::POST, &url, &backend.backend_type)
        };
        // A call whose answer reaches no caller until it is complete (the
        // non-streaming loop) is re-sent whole if the node cuts it: a
        // restarting node may cut it at once (node_restart).
        let req = if resend_whole { req.header(crate::node_restart::RESEND_HEADER, crate::node_restart::RESEND_WHOLE) } else { req };
        // The caller reads the body, so this span ends at the headers (i359).
        let mut span =
            crate::request_trace::backend_span(&backend.backend_type, &backend.model, &url, crate::request_trace::SpanEnd::Headers);
        let req = crate::request_trace::propagate(req, span.as_ref());
        // Open until this attempt's headers; the caller opens it again for
        // the body, on the backend that answered.
        let _call = super::classes::OpenCall::open(&backend.url, &backend.backend_type);
        // The turn deadline, not the client's fixed backend timeout (#177).
        let mut restart: Option<std::time::Duration> = None;
        let was_cut = cut_by.take().is_some_and(|u| u == backend.url);
        let failure = match req.json(&body).timeout(remaining).send().await {
            Ok(resp) => {
                let status = resp.status();
                if let Some(s) = span.as_mut() {
                    s.status(status.as_u16());
                }
                if status.is_success() {
                    return Ok(resp);
                }
                warn_if_node_agent_outdated(status, &url);
                // The tunnel door's pre-head loss: the model saw nothing
                // back to us, so the call is tried again like a backend down.
                let door_lost = crate::tunnel_door::lost_before_head(status.as_u16(), resp.headers());
                let headers = resp.headers().clone();
                let err_body = resp.text().await.unwrap_or_default();
                restart = crate::node_restart::restart_wait(status.as_u16(), &headers, &err_body);
                if resend_whole && restart.is_some() {
                    cut_by = Some(backend.url.clone());
                }
                if was_cut && (door_lost || crate::tunnel_door::no_live_tunnel(status.as_u16(), &headers)) {
                    restart = Some(crate::node_restart::DEFAULT_WAIT);
                }
                tracing::error!(
                    status = %status,
                    backend = %backend.url,
                    attempt,
                    body = %err_body.chars().take(500).collect::<String>(),
                    "llm_http_error"
                );
                // A llama-server without `--jinja` refuses the `tools`
                // parameter outright. Remember it for this backend and
                // retry the SAME backend on the prompt-flattening path —
                // this is a capability, not a failure, so no failover
                // and no operator alert.
                if backend.api_format == "llamacpp"
                    && !super::backend::uses_legacy_completion(&backend.url)
                    && super::backend::refuses_tools(status.as_u16(), &err_body)
                {
                    tracing::warn!(
                        backend = %backend.url,
                        "llama.cpp refused native tool calls (llama-server without --jinja); using the /completion prompt path for this backend from now on"
                    );
                    super::backend::mark_legacy_completion(&backend.url);
                    continue;
                }
                if restart.is_none() && !door_lost && !is_retryable_llm_http_error(status.as_u16(), &err_body) {
                    // A pinned model this backend does not hold: say so as a
                    // refusal (4xx), not as a backend fault.
                    if let Some(pin) = effective_model {
                        if let Some(refusal) = super::backend::backend_model_not_found(status.as_u16(), &err_body, pin, &backend.url) {
                            return Err(refusal.into());
                        }
                    }
                    anyhow::bail!("{}", backend_error_message(status.as_u16(), &err_body));
                }
                if restart.is_some() {
                    format!("HTTP {status} (the node agent is restarting)")
                } else if door_lost {
                    format!("HTTP {status} (the tunnel to the node dropped before the answer)")
                } else if super::backend::is_context_overflow_body(&err_body) {
                    // The failover alert should say what actually happened —
                    // "unreachable" for a context overflow sent operators
                    // chasing network faults.
                    format!("HTTP {status} (prompt exceeds this backend's context window)")
                } else {
                    format!("HTTP {status} (backend unreachable)")
                }
            }
            Err(e) => {
                tracing::error!(error = %e, backend = %backend.url, attempt, "LLM connection failed");
                if e.is_timeout() {
                    // A timeout is a stall: demote this node for the next
                    // unpinned turns too (`classes::STALL_DEMOTION`), the
                    // same memory the raw chat failover writes.
                    super::classes::note_stall(&backend.url, &backend.backend_type);
                }
                if was_cut && e.is_connect() {
                    restart = Some(crate::node_restart::DEFAULT_WAIT);
                }
                e.to_string()
            }
        };

        // Mark this backend failed for the remainder of the request and
        // resolve the next viable one. Capture the failed backend's identity
        // first — `*backend` is overwritten below.
        let failed_url = backend.url.clone();
        let failed_type = backend.backend_type.clone();
        failed_urls.push(backend.url.clone());
        if sink.is_some() {
            let node = rt.route_facts(&failed_url, &failed_type).await.map(|(n, _)| n).unwrap_or_else(|| failed_url.clone());
            moved = Some(super::phase::Moved { node, reason: failure.clone() });
        }
        let resolved = rt.resolve_backend_excluding(effective_model, failed_urls).await;
        // A restarting node with nowhere else to go is waited out, bounded:
        // the call goes to it again once its Retry-After has passed.
        let usable = matches!(&resolved, Ok(f) if !super::backend::is_cloud_backend(f) && !failed_urls.contains(&f.url));
        if let Some(wait) = restart.filter(|_| !usable) {
            if wait_out_restart(&failed_url, wait, &mut restart_waited, until).await {
                failed_urls.retain(|u| u != &failed_url);
                continue;
            }
        }
        match resolved {
            Ok(fallback) if super::backend::is_cloud_backend(&fallback) => {
                anyhow::bail!("All node backends failed ({failure}); a cloud provider is never a fallback");
            }
            Ok(fallback) if !failed_urls.contains(&fallback.url) => {
                tracing::info!(
                    failed_url = %backend.url,
                    fallback_backend = %fallback.backend_type,
                    fallback_model = %fallback.model,
                    fallback_url = %fallback.url,
                    attempt,
                    "llm_backend_fallback"
                );
                // Falling back keeps the request working, which is exactly why
                // a dead backend can sit unnoticed for days — a wedged vLLM
                // engine still reports its container healthy, and heartbeat
                // tasks keep succeeding on another node. Tell the operator
                // once per backend per cooldown window; detached so the
                // already-degraded request pays no delivery latency.
                rt.operator_alert(
                    backend_failover_alert(
                        &failed_url,
                        format!(
                            "failed: {failed_type} at {failed_url}; reason: {failure}; \
                             now serving: {} at {}",
                            fallback.backend_type, fallback.url,
                        ),
                    ),
                    BACKEND_FAILOVER_ALERT_COOLDOWN_SECS,
                )
                .await;
                *backend = fallback;
            }
            Ok(_) => {
                // Later resolution stages ignore the exclusion list and
                // re-offered an already-failed backend — stop here.
                anyhow::bail!("All viable backends failed: {failure}");
            }
            Err(e) => {
                anyhow::bail!("All backends failed ({failure}); no fallback available: {e}");
            }
        }
    }
    anyhow::bail!("All backends failed after {MAX_LLM_BACKEND_ATTEMPTS} attempts")
}

/// One request to a cloud provider. `Ok(Some)` = success; `Ok(None)` =
/// a retryable failure (429, 5xx, 529 overloaded, transport) with attempts
/// left — the caller retries the SAME provider after the backoff slept
/// here; `Err` = the provider's error as the user sees it (status and
/// reason), on a non-retryable status or the last attempt.
async fn send_cloud_attempt(
    backend: &ResolvedBackend,
    url: &str,
    body: &Value,
    attempt: usize,
) -> Result<Option<reqwest::Response>> {
    let label = super::cloud::provider_label(&backend.backend_type);
    // A streamed provider answer gets the stream client: the unary
    // client's 120 s total cut a long cloud stream exactly as the cluster
    // client's 300 s cut a node's.
    let client = if body.get("stream").and_then(Value::as_bool) == Some(true) {
        crate::tls::external_stream_client()
    } else {
        crate::tls::external_client()
    };
    let req = super::cloud::with_provider_auth(client.post(url).json(body), &backend.backend_type)?;
    let last = attempt >= MAX_LLM_BACKEND_ATTEMPTS;
    let retry_after = match req.send().await {
        Ok(resp) => {
            let status = resp.status();
            if status.is_success() {
                return Ok(Some(resp));
            }
            let retry_after = resp
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<u64>().ok());
            let err_body = resp.text().await.unwrap_or_default();
            let message = super::cloud::provider_error_message(&backend.backend_type, status, &err_body);
            tracing::error!(status = %status, provider = label, model = %backend.model, attempt, "cloud_llm_http_error: {message}");
            let code = status.as_u16();
            let retryable = code == 429 || code == 529 || (500..=599).contains(&code);
            if !retryable || last {
                anyhow::bail!("{message}");
            }
            retry_after
        }
        Err(e) => {
            tracing::error!(error = %e, provider = label, model = %backend.model, attempt, "cloud LLM request failed");
            if last {
                anyhow::bail!("{label} API request failed: {e}");
            }
            None
        }
    };
    let wait = retry_after.unwrap_or(2 * attempt as u64).min(10);
    tokio::time::sleep(Duration::from_secs(wait)).await;
    Ok(None)
}

// ═══════════════════════════════════════════════════════════════
// Agentic loop — streaming (WebSocket entry point)
// ═══════════════════════════════════════════════════════════════

/// Run the full agentic loop with streaming events via WebSocket.
///
/// This is the primary coordinator logic:
/// 1. Load persona prompt
/// 2. Resolve backend (with retry on failure)
/// 3. Load session + inject RAG/memory context (concurrent, timeout-gated)
/// 4. Select relevant tool schemas based on user message
/// 5. Loop: call LLM → stream content → parse tool calls → execute → inject results
/// 6. Persist conversation (with think-block stripping)
/// 7. Track usage metadata
#[allow(clippy::too_many_arguments)]
pub async fn run_streaming(
    writer: &crate::websocket::WsWriter,
    state: &AppState,
    prompt: &str,
    conversation_id: &str,
    max_iterations: u32,
    model: Option<&str>,
    user_id: Option<&str>,
    enable_thinking: bool,
) -> Result<CoordinatorResult> {
    // A node with a placed harness runs the turn;
    // otherwise, or when nobody answers, the gateway runs it here.
    if let Some(result) = super::dispatch::try_dispatch(
        state, writer, true, prompt, conversation_id, "dashboard", max_iterations, model, user_id, None, enable_thinking,
    )
    .await?
    {
        return Ok(result);
    }
    let rt = InProcessRuntime::new(state);
    run_streaming_on(writer, &rt, prompt, conversation_id, max_iterations, model, user_id, enable_thinking).await
}

/// The streaming loop against any [`HarnessRuntime`].
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_streaming_on<R: HarnessRuntime, S: crate::websocket::TurnSink>(
    writer: &S,
    rt: &R,
    prompt: &str,
    conversation_id: &str,
    max_iterations: u32,
    model: Option<&str>,
    user_id: Option<&str>,
    enable_thinking: bool,
) -> Result<CoordinatorResult> {
    // Bind the principal for the WHOLE turn — see `TURN_PRINCIPAL`. The
    // exec-approval gate fires deep inside the tool loop and has no other
    // way to learn whose turn it is interrupting.
    crate::routes::communication::with_turn_principal(
        turn_principal(user_id, conversation_id, "dashboard"),
        run_streaming_on_bound(writer, rt, prompt, conversation_id, max_iterations, model, user_id, enable_thinking),
    )
    .await
}

/// Build the binding stamped onto any approval request raised by this turn.
fn turn_principal(
    user_id: Option<&str>,
    conversation_id: &str,
    channel: &str,
) -> crate::routes::communication::TurnPrincipal {
    crate::routes::communication::TurnPrincipal {
        requester: user_id.unwrap_or("").to_string(),
        conversation_id: conversation_id.to_string(),
        channel: channel.to_string(),
        run_id: uuid::Uuid::new_v4().to_string(),
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_streaming_on_bound<R: HarnessRuntime, S: crate::websocket::TurnSink>(
    writer: &S,
    rt: &R,
    prompt: &str,
    conversation_id: &str,
    max_iterations: u32,
    model: Option<&str>,
    user_id: Option<&str>,
    enable_thinking: bool,
) -> Result<CoordinatorResult> {
    // "default"/"auto"/blank are placeholders, not a pinned model — drop them
    // before anything keys off `model.is_some()`, or they suppress the user's
    // saved preference AND the prompt-detected model while matching no
    // candidate at all (see `backend::model_hint`).
    let model = super::backend::model_hint(model);
    // Resolve model: explicit selection → user preference → natural language detection
    let user_pref = if model.is_none() {
        rt.user_model_preference(user_id.unwrap_or("")).await
    } else {
        None
    };
    let prompt_model = if model.is_none() && user_pref.is_none() {
        rt.detect_model_from_prompt(prompt).await
    } else {
        None
    };
    let effective_model = model
        .map(|s| s.to_string())
        .or(user_pref)
        .or(prompt_model);
    let effective_model = effective_model.as_deref();

    // A cloud model (claude-/gpt-/gemini-) resolves to a cloud backend below
    // and runs this same loop — tools, context, session, usage, hooks.

    let start = Instant::now();
    // The turn's id as the caller sent it, bounded for logging
    // (`log_conversation_id`), so a log reader can match every loop line to
    // its turn. The session store keys the coerced form
    // (`session::coerce_conversation_id`, a UUIDv5 of the raw id).
    let turn_conv = log_conversation_id(&crate::conversation_owner::shown(conversation_id));
    let mut usage = UsageStats::default();

    // 1. Resolve backend — pass user's model preference for targeted routing
    let mut backend = match rt.resolve_backend_for_model(effective_model).await {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(error = %e, "Backend resolution failed, retrying...");
            tokio::time::sleep(Duration::from_millis(500)).await;
            rt.resolve_backend_for_model(effective_model).await?
        }
    };
    // Backends that already failed this request (send_llm_with_fallback
    // marks them so each backend is tried at most once per request).
    let mut failed_backend_urls: Vec<String> = Vec::new();

    // The window this turn is fitted to (i802 A): the backend's own context,
    // decided before the persona so a small one can take a smaller prompt.
    let backend_ctx = backend_context(rt, &backend).await;
    let global_len = crate::config::env_or_yaml_u64(
        "VLLM_MAX_MODEL_LEN", |c| c.inference.vllm_max_model_len.map(u64::from), 16384) as u32;
    let out_reserve = vllm_max_tokens();
    let window = turn_window(rt.max_context_tokens(), backend_ctx, global_len, out_reserve);
    let max_input = window.max_input;
    // The fit compares the CALIBRATED estimate with max_input: in the loop's
    // own estimate units, the budget is max_input / ratio.
    let calib = crate::chat_context::calibration(&backend.url, &backend.model);
    let fit_budget = calib.estimate_budget(max_input as u64) as usize;
    let tier = prompt_tier(&window);

    // A named model is a preference: when the mesh answered with another,
    // say so instead of switching silently.
    let mut opening = json!({
        "conversation_id": conversation_id,
        "model": backend.model,
        "backend": backend.backend_type,
        "api_format": backend.api_format,
        "engine": "rust",
    });
    if let Some(asked) = effective_model.filter(|m| !super::backend::model_matches_pin(&backend.model, m)) {
        opening["requested_model"] = json!(asked);
        opening["fallback"] = json!(true);
    }
    let _ = writer.send_event("metadata", opening).await;

    // 2. Build session — try cache first, then DB
    let mut session = rt.load_session(conversation_id, "dashboard").await;
    super::context::strip_data_frames(&mut session.messages);
    // A Compact tier sends the core persona (its safety rules included);
    // the configured persona is the fallback when no prompts dir is found.
    let mut persona_prompt = tier_persona(rt, tier).await;
    // Skills, runbooks and the cluster guidance are chosen from the user's
    // own words (a task's contract is not the user's; i658).
    let selection = super::selection_text_or(prompt);
    // Node-reported ids and backends are data (framed below); only the operator's guidance is system text,
    // and only when the user's words are about running the cluster.
    let cluster_ctx = rt.cluster_awareness().await;
    if !cluster_ctx.trim().is_empty() && super::context::ops_intent(&selection) {
        persona_prompt.push_str(super::context::CLUSTER_GUIDANCE);
    }
    // Tool rules 7-9 ride with their tool groups (i802 persona split).
    persona_prompt.push_str(&super::context::group_guidance(&super::context::selected_groups(prompt)));
    persona_prompt.push_str(super::context::CLOCK_RULE);
    session.set_system_prompt(&persona_prompt);

    // Fire pre-inference hooks (registered by add-ons)
    rt.fire_pre_inference_hooks(conversation_id, prompt).await;

    // 3. Inject all context sources concurrently (graceful degradation)
    // Merged into a single system message — vLLM/Qwen only allows ONE system message.
    let preferred_skills = rt.preferred_skills().await;

    // Phase 6: dynamic context layers — fetched concurrently, with per-layer
    // latency & invocation counters recorded. Results are NOT written to the
    // system prompt yet; we hold them until after fit_context_window so the
    // final assembly can use the priority ordering (structural first).
    let (rag_ctx, mem_ctx, channel_ctx, video_ctx, skills_ctx, companion_ctx) = tokio::join!(
        time_layer(rt.metrics(), "rag", rt.rag_context(prompt, user_id)),
        time_layer(rt.metrics(), "memory", rt.memory_context(prompt, user_id)),
        time_layer(rt.metrics(), "channel", rt.cross_channel_context(prompt, &session.channel, user_id)),
        time_layer(rt.metrics(), "video", rt.video_context(prompt)),
        time_layer(rt.metrics(), "skills", async { rt.prompt_skills_context(&selection, &preferred_skills) }),
        time_layer(rt.metrics(), "companion", rt.companion_context()),
    );

    // Skills come back as (injection_text, selected_names): the text goes in
    // the prompt, the names go to usage recording. Splitting here keeps the
    // rest of this function reading as before.
    let (skills_ctx, selected_skill_names) = match skills_ctx {
        Some((text, names)) if super::context::max_skills_for(tier) > 0 => (Some(text), Some(names)),
        _ => (None, None),
    };

    let has_rag = rag_ctx.is_some();
    let has_memory = mem_ctx.is_some();
    let has_channel = channel_ctx.is_some();
    let has_video = video_ctx.is_some();
    let has_skills = skills_ctx.is_some();
    let has_companion = companion_ctx.is_some();
    let runbook_ctx = if super::context::runbooks_for(tier) { rt.runbook_context(&selection) } else { None };
    let has_runbook = runbook_ctx.is_some();

    // Record skill usage.
    //
    // Records what was SELECTED, not what was preferred. The previous call
    // passed `preferred_skills` — the caller's hint — so with no preference
    // set it recorded nothing, and with one set it recorded that skill
    // whether or not scoring chose it.
    if let Some(names) = selected_skill_names.as_ref() {
        rt.record_skill_usage(names, conversation_id).await;
    }

    session.add_user_message(prompt);

    // 4. Select relevant tool schemas based on user message
    let mut all_schemas = rt.tool_schemas().await;
    // External MCP tools this caller may see join
    // the list before relevance selection, so they compete on equal terms.
    all_schemas.extend(rt.external_tool_schemas(user_id).await);
    let mut tool_schemas = tier_tools(select_tool_schemas(&all_schemas, prompt), tier);

    // Fit context window (configurable, defaults to max_model_len minus output reserve)
    let tool_toks = estimate_tool_tokens(&tool_schemas);

    let dropped = fit_context_window(&mut session.messages, fit_budget, tool_toks);

    // (D) Temporal graph — always-on. Surfaces user preferences, agent
    // self-identity, and recent project decisions from the bi-temporal graph.
    let temporal_ctx = time_layer(
        rt.metrics(),
        "temporal",
        rt.temporal_context(user_id, Duration::from_secs(2)),
    ).await;

    // (A/B/C) Long-conversation continuity — only when history was dropped.
    // What the recall layer did this turn; None when it did not run
    // (no history was dropped, so nothing needed recalling).
    let mut recall_status: Option<super::context::RecallStatus> = None;
    let abc_ctx: Option<String> = if !dropped.is_empty() {
        let mut s = String::new();
        if let Some(outline) = build_history_summary(&dropped, &turn_conv) {
            s.push_str("\n\n");
            s.push_str(&outline);
        }
        if let Some(summary) = time_layer(
            rt.metrics(),
            "rolling_summary",
            rt.running_summary(conversation_id),
        ).await {
            s.push_str("\n\n[Conversation so far]\n");
            s.push_str(&summary);
        }
        let recall = time_layer(
            rt.metrics(),
            "semantic_recall",
            rt.conversation_recall(conversation_id, prompt, 5),
        ).await;
        if let Some(text) = recall.text.as_deref() {
            s.push_str("\n\n");
            s.push_str(text);
        }
        // Reported in the turn's metadata either way: a skipped recall
        // (cold or failed embedder) must not look like "nothing relevant".
        recall_status = Some(recall.status);
        if s.is_empty() { None } else { Some(s) }
    } else {
        None
    };

    // Phase 6 assembly: structural/identity first (temporal, A+B+C, runbook),
    // then dynamic/domain (rag, memory, channel, video, skills, companion).
    // Rationale: if truncation bites downstream (model-side context window),
    // the LLM keeps "who/what/continuity" and loses fungible domain facts,
    // not vice versa.
    let mut extra_context = String::new();
    let mut push_layer = |label: &str, tagged: &str| {
        extra_context.push_str("\n\n");
        if !label.is_empty() {
            extra_context.push_str(label);
            extra_context.push('\n');
        }
        extra_context.push_str(tagged);
    };

    // Only the gateway's own text goes in the system message. Everything
    // FETCHED (temporal facts, knowledge base, memory, other channels, video
    // recall) is third-party-authored and travels as a delimited data block
    // in the user's message instead - see `context::build_data_frame`.
    // Operator text stays: shipped runbooks and core skills. Summaries and
    // recall (built from messages), evolved skills and device reports are
    // framed below - see `context::split_skills_by_origin`.
    if let Some(ref c) = runbook_ctx { push_layer("", c); }
    let (core_skills, evolved_skills) = super::context::split_skills_by_origin(skills_ctx.as_deref());
    if let Some(ref c) = core_skills { push_layer("", c); }

    // Dedup redundant lines across layers (same fact surfacing in Layer B
    // summary and Layer C recall, etc.) Labels and blank lines preserved.
    let deduped = dedup_context_lines(&extra_context);
    record_layer_chars(rt.metrics(), "total_pre_dedup", &extra_context).await;
    record_layer_chars(rt.metrics(), "total_post_dedup", &deduped).await;

    if !deduped.is_empty() {
        if let Some(first) = session.messages.first_mut() {
            if first.get("role").and_then(|r| r.as_str()) == Some("system") {
                let existing = first.get("content").and_then(|c| c.as_str()).unwrap_or("");
                *first = json!({"role": "system", "content": format!("{}{}", existing, deduped)});
            }
        }
    }

    let (data_frame, frame_fit) = attach_budgeted_data(
        &mut session.messages,
        &[
            ("Known facts about the user", temporal_ctx.as_deref()),
            (super::context::CLUSTER_FRAME_LABEL, Some(cluster_ctx.as_str())),
            (super::context::KB_FRAME_LABEL, rag_ctx.as_deref()),
            ("Memory", mem_ctx.as_deref()),
            ("Other channels", channel_ctx.as_deref()),
            ("Video recall", video_ctx.as_deref()),
            (super::context::CONTINUITY_FRAME_LABEL, abc_ctx.as_deref()),
            ("Skills written at runtime (evolved)", evolved_skills.as_deref()),
            ("Companion devices", companion_ctx.as_deref()),
        ],
        fit_budget,
        tool_toks,
        max_input,
        &turn_conv,
    );
    // A knowledge base cut out of the frame is not "already shown".
    let rag_shown = super::context::rag_if_kept(&frame_fit, rag_ctx.as_deref());
    // The persona was built before the layers were fetched: when THIS turn's
    // frame carries the knowledge base, tell the model it is already shown
    // instead of "call noo_rag_query FIRST" (i1178a, half a).
    super::context::mark_kb_shown(&mut session.messages, data_frame.as_deref(), rag_shown);
    let kb_shown = super::context::kb_in_frame(data_frame.as_deref(), rag_shown);
    super::context::place_clock(&mut session.messages, chrono::Utc::now());
    if let Some(f) = data_frame.as_deref() {
        record_layer_chars(rt.metrics(), "retrieved_data_frame", f).await;
    }

    let stored_conv = Some(log_conversation_id(conversation_id)).filter(|s| *s != turn_conv);
    tracing::info!(
        conversation_id = %turn_conv,
        // Only when it differs from the id the caller presented.
        stored_conversation_id = stored_conv.as_deref(),
        has_rag = has_rag,
        has_memory = has_memory,
        has_channel = has_channel,
        has_video = has_video,
        has_skills = has_skills,
        has_companion = has_companion,
        has_runbook = has_runbook,
        has_temporal = temporal_ctx.is_some(),
        has_abc = abc_ctx.is_some(),
        dropped = dropped.len(),
        pre_dedup_chars = extra_context.len(),
        post_dedup_chars = deduped.len(),
        "context_injected"
    );
    log_request_size(&request_size(&session.messages, &tool_schemas, data_frame.as_deref(), max_input).with_frame(&frame_fit), &calib, tier, "stream", &turn_conv);

    // Instructions and the question alone too large for this backend's
    // context (i802 PR-2, step 5): say so instead of sending a prompt the
    // backend would cut. Not tried first: the next smaller tier (i802
    // follow-up "fall to Compact before refusing").
    let mut window_refusal: Option<String> = None;
    if let Some(ctx) = window_refusal_ctx(&window, rt.max_context_tokens().is_some(), instructions_estimate(&session.messages, prompt, estimate_tool_tokens(&tool_schemas), data_frame.as_deref().map_or(0, super::context::frame_tokens)), calib) {
        let node = match rt.route_facts(&backend.url, &backend.backend_type).await {
            Some((n, _)) => n,
            None => super::backend::node_from_backend_url(&backend.url).unwrap_or_else(|| "its node".to_string()),
        };
        tracing::warn!(backend = %backend.backend_type, model = %backend.model, ctx, max_input, tier = ?tier, "context_too_small_for_instructions");
        window_refusal = Some(too_small_line(&backend.model, &node, ctx, &backend.backend_type));
    }

    // 5. Agentic loop
    let mut result = CoordinatorResult {
        response: String::new(),
        model: backend.model.clone(),
        backend: backend.backend_type.clone(),
        // No node did a cloud backend's work — the summary layer renders
        // NULL as "cloud".
        node: if super::backend::is_cloud_backend(&backend) { None } else { super::backend::node_from_backend_url(&backend.url) },
        iterations: 0,
        tool_calls: Vec::new(),
        elapsed_secs: 0.0,
        usage: UsageStats::default(),
        recall: recall_status,
    };

    // Ralph-loop nudge history. Each stall/hallucination push appends
    // here; helper detects same-nudge-3x to escalate instead of looping
    // forever on a model that can't recover.
    let mut nudge_history: Vec<&'static str> = Vec::new();
    // What this turn's retrieval tools returned (bounded), for the
    // "answer ignored the retrieved material" stall rule (`retrieval_use`).
    let mut retrieved_text = String::new();

    // The person's message is saved now, not after the loop: a turn that
    // ends badly (the deadline, a rail token that ran out) must not lose it.
    save_user_message_early(rt, conversation_id, prompt, user_id).await;
    // When this turn must stop calling the model (turn deadline, or the
    // harness token's life less the relay's margin).
    let ends_at = turn_ends_at(rt, start);
    let mut deadline_stopped = false;

    let mut repeat_guard = super::repeat_guard::RepeatGuard::default();
    // #177's per-call cutoff, never later than this turn's end (deadline or
    // the harness token's life): one clock for the call and the loop.
    let turn_ends = turn_cutoff(Instant::now()).min(ends_at);
    for iteration in 1..=max_iterations {
        if deadline_stop(iteration, Instant::now(), ends_at, model_call_budget()) {
            deadline_stopped = true;
            tracing::warn!(
                iteration,
                conversation_id = %turn_conv,
                remaining_secs = ends_at.saturating_duration_since(Instant::now()).as_secs(),
                "loop.turn_deadline_stop"
            );
            let _ = writer.send_event("metadata", json!({"deadline_stop": true, "iteration": iteration})).await;
            break;
        }
        result.iterations = iteration;
        let iter_start = Instant::now();
        if let Some(line) = window_refusal.take() {
            let _ = writer.send_event("error", json!(line)).await;
            break;
        }
        // What this call sends, in the loop's estimate, and the backend's
        // count before it: the cut check and the calibration read both (i802).
        let offered = offered_tools(&tool_schemas, iteration, kb_shown);
        if offered.len() < tool_schemas.len() {
            tracing::info!(conversation_id = %turn_conv, iteration, has_rag = true, tool = KB_RETRIEVAL_TOOL, "coordinator.kb_tool_deferred");
        }
        let (evaluated_before, sent_estimate) =
            (usage.prompt_tokens, (estimate_tokens(&session.messages) + estimate_tool_tokens(&offered)) as u64);
        let mut call_prefill_ms: Option<u64> = None;

        // Debug: log message roles to diagnose ordering issues
        let roles: Vec<&str> = session.messages.iter()
            .filter_map(|m| m.get("role").and_then(|r| r.as_str()))
            .collect();
        tracing::debug!(roles = ?roles, count = roles.len(), "llm_request_messages");

        // Send with bounded multi-backend fallback: unreachable backends
        // (connection refused, 502 backend_unreachable from the node-agent
        // proxy, timeouts) are excluded and the next viable backend is
        // tried — each backend at most once per request.
        let pre_send_url = backend.url.clone();
        let mut routed_frame: Option<Value> = None;
        let resp = match send_llm_with_fallback(
            rt, &mut backend, &mut failed_backend_urls, effective_model,
            &session.messages, Some(&offered), true, enable_thinking, turn_ends,
            // Its tokens reach the console as they come: never re-sent whole.
            Some((writer, &mut routed_frame)), false, None,
        ).await {
            Ok(r) => {
                if backend.url != pre_send_url {
                    // Fallback switched backends — surface it to the client.
                    let _ = writer.send_event("metadata", json!({
                        "fallback": true,
                        "model": backend.model,
                        "backend": backend.backend_type,
                    })).await;
                }
                r
            }
            Err(e) => {
                let _ = writer.send_event("error", json!(format!("{e}"))).await;
                break;
            }
        };
        // Open until the answer is read (a `break` closes it too).
        let call = super::classes::OpenCall::open(&backend.url, &backend.backend_type);

        // Read SSE stream, accumulate content + tool calls, stream tokens to WebSocket
        let mut full_content = String::new();
        let mut full_reasoning = String::new();
        let mut tool_calls_json: Vec<Value> = Vec::new();
        let mut in_think = false;
        let mut finish_reason = String::new();
        // Tag buffer for handling <think>/<​/think> tags split across SSE chunks
        // (matches Python's tag_buffer approach in coordinator.py:1476-1511)
        let mut tag_buffer = String::new();
        // gemma-4 emits a literal `thought\n` prefix at the start of each
        // turn (the format vLLM's dropped `gemma4` reasoning parser used
        // to catch). Synthesize a virtual `<think>` open at the start so
        // the existing tag-based dispatcher routes the reasoning to the
        // dashboard's collapsible thinking panel. Closes on first tool
        // call delta (transition reasoning → action).
        let mut gemma_thought_pending = true;
        let mut reasoning_filter = super::gemma_channel::ChannelFilter::reasoning();
        let mut content_filter = super::gemma_channel::ChannelFilter::content();

        // The backend answered: it is reading the prompt (a `: queued`
        // comment below turns the line back into a queue). The node agent's
        // occupancy headers size that queue.
        let occupancy = |h: &str| resp.headers().get(h).and_then(|v| v.to_str().ok()).and_then(|v| v.trim().parse::<u32>().ok());
        let (agent_in_flight, agent_slots) = (occupancy("x-noo-in-flight"), occupancy("x-noo-slots"));
        if routed_frame.is_some() {
            let input = estimate_tokens(&session.messages) + estimate_tool_tokens(&tool_schemas);
            let _ = writer.send_event("phase", super::phase::prompt(input)).await;
        }

        // Buffer for reading SSE lines
        let mut stream = resp.bytes_stream();
        let mut buf = String::new();
        // Anthropic streams its own events (`content_block_delta`, ...):
        // each is translated to the OpenAI chunk this reader accumulates,
        // so everything below is shared by every wire.
        let mut anthropic_sse = (super::backend::wire_format(&backend) == "anthropic")
            .then(super::anthropic_wire::SseTranslator::new);
        // A directly dialled Ollama (no node agent in front: a node with no
        // address, a standalone controller's OLLAMA_URL) answers /api/chat in
        // NDJSON, not SSE: each line becomes the SSE chunks below (i411). It
        // used to be skipped line by line, an empty answer with no error.
        let mut ndjson = (super::backend::wire_format(&backend) == "ollama")
            .then(|| crate::harness::translator::ollama::NdjsonToSse::new(&backend.model));
        // What the body was, for the error when nothing in it was readable.
        let mut events_read = 0usize;
        let mut body_head = String::new();
        let mut stream_failed = false;

        // A body error mid-stream (the idle bound, a reset) is a CUT, kept
        // apart from a stream that ended: what arrived is kept and shown,
        // and the iteration ends as a backend error, never as an empty
        // answer the stall guard would nudge. The read is also bounded by
        // the turn's end, so a call that would overrun it stops in time to
        // save.
        let mut stream_cut: Option<String> = None;
        let mut hit_deadline = false;
        use futures::StreamExt;
        loop {
            let next = match tokio::time::timeout_at(tokio::time::Instant::from_std(ends_at), stream.next()).await {
                Ok(n) => n,
                Err(_) => {
                    hit_deadline = true;
                    break;
                }
            };
            let Some(chunk) = next else { break };
            let chunk = match chunk {
                Ok(c) => c,
                Err(e) => {
                    if e.is_timeout() && Instant::now() + Duration::from_secs(2) >= turn_ends {
                        // The per-call timeout is the turn's end, not a
                        // silent model: report it as the deadline.
                        hit_deadline = true;
                    } else {
                        let why = crate::node_link::stream_cut_message(iter_start.elapsed(), &e);
                        tracing::error!(error = %why, backend = %backend.url, "SSE stream error");
                        if e.is_timeout() {
                            super::classes::note_stall(&backend.url, &backend.backend_type);
                        }
                        stream_cut = Some(why);
                    }
                    break;
                }
            };

            let text = String::from_utf8_lossy(&chunk);
            if body_head.len() < 300 {
                body_head.extend(text.chars().take(300 - body_head.len()));
            }
            match ndjson.as_mut() {
                Some(t) => buf.push_str(&t.push(&text)),
                None => buf.push_str(&text),
            }

            // Process complete SSE lines
            while let Some(line_end) = buf.find('\n') {
                let line = buf[..line_end].trim().to_string();
                buf = buf[line_end + 1..].to_string();

                if let (Some(ahead), Some(r)) = (super::phase::queued_ahead(&line), routed_frame.as_ref()) {
                    let _ = writer.send_event("phase", super::phase::queued(r, ahead, agent_in_flight, agent_slots)).await;
                }
                if !line.starts_with("data: ") { continue; }
                let data = &line[6..];
                if data == "[DONE]" { continue; }

                let parsed = serde_json::from_str::<Value>(data).ok();
                let parsed = match (parsed, anthropic_sse.as_mut()) {
                    (Some(event), Some(t)) => match t.translate(&event) {
                        Ok(c) => c,
                        Err(e) => {
                            tracing::error!(error = %e, "SSE stream error");
                            let _ = writer.send_event("error", json!(e)).await;
                            stream_failed = true;
                            break;
                        }
                    },
                    (p, _) => p,
                };
                if let Some(chunk_json) = parsed {
                    events_read += 1;
                    // Extract delta from SSE chunk
                    let delta = chunk_json.get("choices")
                        .and_then(|c| c.get(0))
                        .and_then(|c| c.get("delta"))
                        .cloned()
                        .unwrap_or(json!({}));

                    // Check finish reason
                    if let Some(fr) = chunk_json.get("choices")
                        .and_then(|c| c.get(0))
                        .and_then(|c| c.get("finish_reason"))
                        .and_then(|f| f.as_str())
                    {
                        finish_reason = fr.to_string();
                    }

                    // Handle reasoning/reasoning_content (separate field from vLLM reasoning parser)
                    // Gemma 4 uses "reasoning", Qwen3/DeepSeek-R1 use "reasoning_content"
                    let reasoning_val = delta.get("reasoning").and_then(|r| r.as_str())
                        .or_else(|| delta.get("reasoning_content").and_then(|r| r.as_str()));
                    if let Some(reasoning) = reasoning_val {
                        let reasoning = reasoning_filter.push(reasoning);
                        if !reasoning.is_empty() {
                            full_reasoning.push_str(&reasoning);
                            let _ = writer.send_event("thinking", json!(reasoning)).await;
                        }
                    }

                    // Handle content tokens — buffer-based <think> tag parsing
                    // (matches Python coordinator.py:1476-1511)
                    if let Some(token) = delta.get("content").and_then(|c| c.as_str()) {
                        let token = content_filter.push(token);
                        if !token.is_empty() {
                            tag_buffer.push_str(&token);

                            // gemma-4 virtual <think> open: detect literal
                            // "thought\n" or "thought:" prefix at start of
                            // turn and synthesize the <think> open so the
                            // tag-dispatcher below routes everything that
                            // follows to the thinking channel.
                            if gemma_thought_pending && !in_think {
                                let lower = tag_buffer.trim_start().to_ascii_lowercase();
                                if lower.starts_with("thought\n") || lower.starts_with("thought:") {
                                    if let Some(idx) = tag_buffer.find('\n').or_else(|| tag_buffer.find(':')) {
                                        tag_buffer = tag_buffer[idx + 1..].to_string();
                                    }
                                    in_think = true;
                                    gemma_thought_pending = false;
                                } else if tag_buffer.len() > 16 {
                                    gemma_thought_pending = false;
                                }
                            }

                            // Process buffer for think tags (loop until we need more data)
                            loop {
                                if tag_buffer.is_empty() { break; }

                                if in_think {
                                    if let Some(close_idx) = tag_buffer.find("</think>") {
                                        // Emit thinking content before the close tag
                                        let thinking_text = &tag_buffer[..close_idx];
                                        if !thinking_text.is_empty() {
                                            full_reasoning.push_str(thinking_text);
                                            let _ = writer.send_event("thinking", json!(thinking_text)).await;
                                        }
                                        tag_buffer = tag_buffer[close_idx + 8..].to_string();
                                        in_think = false;
                                        // Continue loop — remaining buffer may have more tags
                                    } else if tag_buffer.ends_with('<')
                                        || tag_buffer.ends_with("</")
                                        || tag_buffer.ends_with("</t")
                                        || tag_buffer.ends_with("</th")
                                        || tag_buffer.ends_with("</thi")
                                        || tag_buffer.ends_with("</thin")
                                        || tag_buffer.ends_with("</think")
                                    {
                                        // Partial close tag at end — wait for more data
                                        break;
                                    } else {
                                        // No close tag found, emit all as thinking
                                        full_reasoning.push_str(&tag_buffer);
                                        let _ = writer.send_event("thinking", json!(&tag_buffer)).await;
                                        tag_buffer.clear();
                                    }
                                } else {
                                    if let Some(open_idx) = tag_buffer.find("<think>") {
                                        // Emit content before the open tag
                                        let before = &tag_buffer[..open_idx];
                                        if !before.is_empty() {
                                            full_content.push_str(before);
                                            let _ = writer.send_event("content", json!(before)).await;
                                        }
                                        tag_buffer = tag_buffer[open_idx + 7..].to_string();
                                        in_think = true;
                                        // Continue loop — remaining buffer may have close tag
                                    } else if tag_buffer.ends_with('<')
                                        || tag_buffer.ends_with("<t")
                                        || tag_buffer.ends_with("<th")
                                        || tag_buffer.ends_with("<thi")
                                        || tag_buffer.ends_with("<thin")
                                        || tag_buffer.ends_with("<think")
                                    {
                                        // Partial open tag at end — wait for more data
                                        break;
                                    } else {
                                        // No open tag, emit all as content
                                        full_content.push_str(&tag_buffer);
                                        let _ = writer.send_event("content", json!(&tag_buffer)).await;
                                        tag_buffer.clear();
                                    }
                                }
                            }
                        }
                    }

                    // Accumulate tool call deltas
                    if let Some(tc_deltas) = delta.get("tool_calls").and_then(|t| t.as_array()) {
                        // Close any open virtual gemma <think> block —
                        // tool call signals reasoning is over.
                        if in_think && !gemma_thought_pending {
                            if !tag_buffer.is_empty() {
                                full_reasoning.push_str(&tag_buffer);
                                let _ = writer.send_event("thinking", json!(&tag_buffer)).await;
                                tag_buffer.clear();
                            }
                            in_think = false;
                        }
                        for tc in tc_deltas {
                            let idx = tc.get("index").and_then(|i| i.as_u64()).unwrap_or(0) as usize;
                            while tool_calls_json.len() <= idx {
                                tool_calls_json.push(json!({"id": "", "type": "function", "function": {"name": "", "arguments": ""}}));
                            }
                            if let Some(func) = tc.get("function") {
                                if let Some(name) = func.get("name").and_then(|n| n.as_str()) {
                                    tool_calls_json[idx]["function"]["name"] = json!(name);
                                }
                                if let Some(args) = func.get("arguments").and_then(|a| a.as_str()) {
                                    let existing = tool_calls_json[idx]["function"]["arguments"].as_str().unwrap_or("");
                                    tool_calls_json[idx]["function"]["arguments"] = json!(format!("{}{}", existing, args));
                                }
                            }
                            if let Some(id) = tc.get("id").and_then(|i| i.as_str()) {
                                tool_calls_json[idx]["id"] = json!(id);
                            }
                        }
                    }

                    // Track usage from final chunk
                    if let Some(u) = chunk_json.get("usage") {
                        usage.prompt_tokens += u.get("prompt_tokens").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                        call_prefill_ms = prefill_ms_of(u).or(call_prefill_ms);
                        usage.completion_tokens += u.get("completion_tokens").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                        usage.total_tokens += u.get("total_tokens").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                    }
                }
            }
            if stream_failed { break; }
        }
        drop(call);
        if let Some(why) = unreadable_stream(events_read, &body_head, stream_cut.is_some() || hit_deadline || stream_failed) {
            // Fail loud (P3): a body with nothing readable in it is the
            // backend's error, not an empty answer to save and nudge (i411).
            let msg = format!("{why} (backend {} at {})", backend.backend_type, crate::redact::scrub_url_userinfo(&backend.url));
            tracing::error!(backend = %crate::redact::scrub_url_userinfo(&backend.url), "{msg}");
            let _ = writer.send_event("error", json!(msg)).await;
            stream_failed = true;
        }
        if stream_failed {
            // The provider ended the stream with an error event (already
            // sent to the client): end the turn, as a failed send does.
            break;
        }
        let evaluated = u64::from(usage.prompt_tokens.saturating_sub(evaluated_before));
        judge_call(rt, &mut usage, &backend, sent_estimate, evaluated, call_prefill_ms, &turn_conv).await;

        // Flush remaining tag buffer after stream ends
        let reasoning_tail = reasoning_filter.finish();
        if !reasoning_tail.is_empty() {
            full_reasoning.push_str(&reasoning_tail);
            let _ = writer.send_event("thinking", json!(reasoning_tail)).await;
        }
        tag_buffer.push_str(&content_filter.finish());
        if !tag_buffer.is_empty() {
            if in_think {
                full_reasoning.push_str(&tag_buffer);
                let _ = writer.send_event("thinking", json!(&tag_buffer)).await;
            } else {
                full_content.push_str(&tag_buffer);
                let _ = writer.send_event("content", json!(&tag_buffer)).await;
            }
            tag_buffer.clear();
        }

        usage.total_latency_ms += iter_start.elapsed().as_millis() as u64;

        if stream_cut.is_some() || hit_deadline {
            // What arrived was already streamed to the client above; it is
            // the answer so far.
            if !strip_think_blocks(&full_content).trim().is_empty() {
                result.response = full_content.clone();
            }
            match stream_cut {
                Some(why) => {
                    let _ = writer.send_event("error", json!(why)).await;
                }
                None => {
                    deadline_stopped = true;
                    tracing::warn!(conversation_id = %turn_conv, iteration, "loop.turn_deadline_stop (mid-stream)");
                    let _ = writer.send_event("metadata", json!({"deadline_stop": true, "iteration": iteration})).await;
                }
            }
            break;
        }

        // Reconstruct the full message for session history
        let combined_content = if !full_reasoning.is_empty() && !full_content.is_empty() {
            format!("<think>{}</think>\n\n{}", full_reasoning, full_content)
        } else if !full_reasoning.is_empty() {
            format!("<think>{}</think>", full_reasoning)
        } else {
            full_content.clone()
        };

        let mut assistant_msg = json!({"role": "assistant", "content": combined_content});
        if !tool_calls_json.is_empty() {
            assistant_msg["tool_calls"] = Value::Array(tool_calls_json.clone());
        }
        tools::fix_tool_call_fields(&mut assistant_msg);
        session.messages.push(assistant_msg);

        // Parse tool calls from accumulated data
        tracing::info!(
            tool_calls_count = tool_calls_json.len(),
            finish_reason = %finish_reason,
            content_len = combined_content.len(),
            reasoning_len = full_reasoning.len(),
            "stream_complete"
        );

        let mut tool_calls = if !tool_calls_json.is_empty() {
            // Structured tool calls from SSE deltas (Gemma4, native parsers)
            tool_calls_json.iter().filter_map(|tc| {
                let func = tc.get("function")?;
                let name = func.get("name")?.as_str()?;
                if name.is_empty() { return None; }
                let args_str = func.get("arguments").and_then(|a| a.as_str()).unwrap_or("{}");
                let arguments: Value = serde_json::from_str(args_str).unwrap_or(json!({}));
                let id = tc.get("id").and_then(|i| i.as_str()).unwrap_or("").to_string();
                Some(tools::ToolCall { name: name.to_string(), arguments, id })
            }).collect::<Vec<_>>()
        } else {
            // Fallback: parse tool calls from text content (Hermes/llama.cpp format)
            tools::parse_tool_calls(&json!({"role": "assistant", "content": &combined_content}))
        };

        if tool_calls.is_empty() {
            // No tools called this turn. Three sub-cases to distinguish a
            // legitimate "I'm done answering" from a stall:
            //   1) finish_reason == "length"  → model was cut off mid-thought.
            //      Auto-continue with a nudge so we don't silently truncate.
            //   2) empty user-facing content (regardless of internal reasoning)
            //      → stall. The model may have produced <think>...</think>
            //      saying "I have enough" but then never wrote the answer.
            //      From the user's seat that's identical to a hang. Auto-nudge
            //      and loop again so the model writes the actual response.
            //   3) normal stop WITH content   → final answer, exit cleanly.
            // Measure USER-VISIBLE content, not raw model output. The
            // dashboard hides anything inside `<think>...</think>` (it
            // becomes the "Thinking (done)" block), so a response of
            // `<think>5000 chars of reasoning</think>` is functionally
            // empty from the user's seat — even though combined_content
            // is 5000+ chars long. Failure mode seen 2026-05-17 with
            // gemma-4-E4B: content_len:5366 reasoning_len:5351 →
            // visible answer was ~0 chars but the old check (which used
            // raw `combined_content.trim()`) thought it was a real
            // answer and exited the loop without recovery.
            let visible = strip_think_blocks(&combined_content);
            let trimmed = visible.trim();
            let length_truncated = finish_reason == "length";
            // Stall = no user-visible content (reasoning is internal only —
            // it doesn't reach the user, so reasoning-only output IS a stall).
            //
            // We ALSO treat a trivially-short response (≤50 trimmed chars)
            // as a stall when there were prior tool results in this turn.
            // Earlier failure mode: gemma called web_search successfully
            // then produced 8 chars of content + 0 reasoning and stopped.
            const POST_TOOL_MIN_SYNTHESIS_CHARS: usize = 50;
            let had_prior_tool_result = session.messages.iter().any(|m| {
                m.get("role").and_then(|r| r.as_str()) == Some("tool")
            });
            // Short NON-empty answers nudge at most once (see
            // SHORT_SYNTHESIS_NUDGE): once the model has been asked and
            // answers short again, the short answer is accepted as final.
            let trivial_after_tool = !length_truncated
                && had_prior_tool_result
                && !trimmed.is_empty()
                && trimmed.chars().count() < POST_TOOL_MIN_SYNTHESIS_CHARS
                && !nudge_history.contains(&SHORT_SYNTHESIS_NUDGE);
            // Third failure mode: model emitted `<execute_tool>...</execute_tool>`
            // as text (malformed tool-call syntax). Caught a heartbeat report
            // that landed in Drive as literal XML on 2026-05-21.
            let malformed_tool_call = !length_truncated
                && looks_like_malformed_tool_call(trimmed);
            // A post-tool answer that uses none of a relevant retrieval
            // result nudges ONCE per turn (rule: `retrieval_use`, i1178a).
            let unused_retrieval = !length_truncated
                && !trivial_after_tool
                && !malformed_tool_call
                && super::retrieval_use::ignores_retrieval(
                    &selection,
                    &retrieved_text,
                    trimmed,
                    !nudge_history.is_empty(),
                );
            let stalled_empty = !length_truncated
                && (trimmed.is_empty() || trivial_after_tool || malformed_tool_call || unused_retrieval);

            if length_truncated && iteration < max_iterations {
                tracing::info!(
                    iteration,
                    conversation_id = %turn_conv,
                    chars = combined_content.chars().count(),
                    "loop.auto_continue_on_length_truncation"
                );
                let _ = writer.send_event("metadata", json!({
                    "auto_continue": "length_truncated",
                    "iteration": iteration,
                })).await;
                // The partial assistant response is already in session.messages
                // (line ~2734 above). Add a continuation nudge — the next
                // iteration's `fit_context_window` will handle compaction
                // proactively, freeing room for the model to finish.
                const CONTINUE_NUDGE: &str = "Continue from exactly where you left off. \
                    Do not repeat what you already produced — pick up the next sentence/section.";
                if let Some(escalation) = push_nudge_with_escalation(
                    &mut session, &mut nudge_history, CONTINUE_NUDGE, &turn_conv,
                ) {
                    result.response = escalation;
                    break;
                }
                continue;
            }

            if stalled_empty && iteration < max_iterations {
                let had_reasoning = !full_reasoning.trim().is_empty();
                tracing::warn!(
                    iteration,
                    conversation_id = %turn_conv,
                    had_reasoning,
                    reasoning_chars = full_reasoning.chars().count(),
                    unused_retrieval,
                    "loop.stall_detected_empty_response"
                );
                let _ = writer.send_event("metadata", json!({
                    "auto_continue": "stall_recovery",
                    "iteration": iteration,
                    "had_reasoning": had_reasoning,
                })).await;
                // Tailor the nudge based on whether the model thought first
                // (typical case after a tool call: it reasons "I have enough"
                // but forgets to actually write the answer).
                // Short, structural nudges — the full do/don't rules live
                // in `heartbeat-discipline` skill (loaded into context for
                // both heartbeat tasks and chat-report mode). Restating
                // them here would drift out of sync with the skill file.
                let nudge: &'static str = if malformed_tool_call {
                    "Your previous message used `<execute_tool>` XML which is not a supported tool-call \
                     syntax — see the Tool Usage Rules in your system prompt. Either call the tool \
                     via the structured tool_calls field, or write the final answer in plain text."
                } else if trivial_after_tool {
                    SHORT_SYNTHESIS_NUDGE
                } else if unused_retrieval {
                    super::retrieval_use::RETRIEVAL_UNUSED_NUDGE
                } else if had_reasoning {
                    "Your previous message had no user-visible content — only `<think>` reasoning. \
                     Every tool result you asked for is already in this conversation; nothing is \
                     still pending. Write the answer for the user now, as plain text outside any \
                     `<think>` block."
                } else {
                    "Your previous message was empty. If more tools are needed, call them now. \
                     Otherwise write the final answer (see Tool Usage Rules in your system prompt)."
                };
                if let Some(escalation) = push_nudge_with_escalation(
                    &mut session, &mut nudge_history, nudge, &turn_conv,
                ) {
                    result.response = escalation;
                    break;
                }
                continue;
            }

            // Ralph-loop: hallucinated scheduling claim — model said
            // "task scheduled" without invoking the scheduling tool.
            // Push a corrective nudge and iterate again (instead of
            // letting the user see a false success and then post-loop
            // verifier warning).
            if !stalled_empty
                && iteration < max_iterations
                && crate::verify::response::detect_scheduling_hallucination(
                    &combined_content,
                    &result.tool_calls,
                )
            {
                tracing::warn!(
                    iteration,
                    conversation_id = %turn_conv,
                    "loop.scheduling_hallucination_nudging"
                );
                let _ = writer.send_event("metadata", json!({
                    "auto_continue": "scheduling_hallucination_recovery",
                    "iteration": iteration,
                })).await;
                let nudge = crate::verify::response::scheduling_hallucination_nudge();
                if let Some(escalation) = push_nudge_with_escalation(
                    &mut session, &mut nudge_history, nudge, &turn_conv,
                ) {
                    result.response = escalation;
                    break;
                }
                continue;
            }

            // Ralph-loop: tool-error hidden by success claim. Model
            // called a tool, tool errored, model said "successfully
            // triggered" anyway. Force a retry with explicit instruction
            // to be honest about the failure.
            if !stalled_empty
                && iteration < max_iterations
                && crate::verify::response::detect_tool_error_hidden_by_success_claim(
                    &combined_content,
                    &result.tool_calls,
                )
            {
                tracing::warn!(
                    iteration,
                    conversation_id = %turn_conv,
                    "loop.tool_error_hidden_nudging"
                );
                let nudge = crate::verify::response::tool_error_hidden_nudge();
                if let Some(escalation) = push_nudge_with_escalation(
                    &mut session, &mut nudge_history, nudge, &turn_conv,
                ) {
                    result.response = escalation;
                    break;
                }
                continue;
            }

            // Ralph-loop: validation errors. ≥2 tool calls this turn
            // failed schema validation (e.g. missing required field).
            // Model is about to misinterpret that as "tools broken."
            // Push a nudge BEFORE it produces final text — the threshold
            // is 2 so we don't fire on a single typo, but kick in once
            // the pattern is real.
            if !stalled_empty
                && iteration < max_iterations
                && crate::verify::response::count_validation_errors(&result.tool_calls) >= 2
            {
                tracing::warn!(
                    iteration,
                    conversation_id = %turn_conv,
                    "loop.validation_errors_nudging"
                );
                let nudge = crate::verify::response::validation_errors_nudge();
                if let Some(escalation) = push_nudge_with_escalation(
                    &mut session, &mut nudge_history, nudge, &turn_conv,
                ) {
                    result.response = escalation;
                    break;
                }
                continue;
            }

            // Normal exit — model gave a final answer with content.
            result.response = combined_content;
            break;
        }

        // Tell the UI to clear any streamed content before showing tool activity.
        // This is critical for Hermes/text-format tool calls where the raw markup
        // was already streamed as "content" events. Matches Python's content_clear
        // in coordinator.py:1320,1353 — chat.js:272 calls clearStreamedContent().
        let _ = writer.send_event("content_clear", json!({})).await;

        // Execute tools. Auto-inject coordinator-side context (conv id +
        // channel="dashboard" since this is the streaming/WS path) into
        // tools that benefit from it (currently noo_coding_task).
        for call in &mut tool_calls {
            tools::inject_coordinator_context(call, conversation_id, "dashboard");
            // A call the loop will not run (the knowledge base is already in
            // front of the model) is not announced as a tool starting.
            let deferred = kb_deferred_result(call, iteration, kb_shown, &turn_conv);
            if deferred.is_none() {
                let _ = writer.send_event("tool_call", json!({
                    "name": call.name,
                    "arguments": call.arguments,
                })).await;
            }

            let tool_start = Instant::now();
            let repeat = deferred.or_else(|| repeat_guard.check(call, iteration));
            let repeated = repeat.is_some();
            let tool_result = match repeat {
                Some(r) => r,
                None => bounded_tool(
                    call,
                    ends_at,
                    &turn_conv,
                    crate::mcp_bridge::CONVERSATION.scope(
                        Some(conversation_id.to_string()),
                        crate::mcp_bridge::CALLER.scope(user_id.map(str::to_string), rt.execute_tool(call)),
                    ),
                )
                .await,
            };
            let tool_elapsed_ms = tool_start.elapsed().as_millis() as u64;

            let output_preview: String = tool_result.output.chars().take(500).collect();
            let _ = writer.send_event("tool_result", json!({
                "name": tool_result.name,
                "success": tool_result.success,
                "output": output_preview,
                "error": tool_result.error,
                "elapsed_ms": tool_elapsed_ms,
            })).await;

            usage.total_tool_calls += 1;
            usage.total_latency_ms += tool_elapsed_ms;

            result.tool_calls.push(json!({
                "name": call.name,
                "arguments": call.arguments,
                "result": {
                    "success": tool_result.success,
                    "output": output_preview,
                    "error": tool_result.error,
                },
            }));

            // Record tool call for audit trail (fire-and-forget). A repeat
            // the guard refused never ran: nothing to audit, and recording it
            // would put one more "Tool: ... trading" row in memory for the
            // next search to find.
            if !repeated {
                rt.record_tool_call(
                    conversation_id, &call.name,
                    &call.arguments, tool_result.success, &tool_result.output,
                    tool_result.error.as_deref(), tool_elapsed_ms,
                ).await;
            }

            // Implicit retrieval feedback for learning loops
            if tool_result.success && !repeated {
                rt.record_retrieval_feedback(
                    conversation_id, &call.name, true,
                ).await;
            }

            // Tool expansion: if this was noo_tool_search, discover new tools
            if call.name == "noo_tool_search" && tool_result.success {
                let all_schemas = rt.tool_schemas().await;
                expand_tools_from_search(&mut tool_schemas, &all_schemas, &tool_result.output);
            }

            if tool_result.success && !repeated && super::retrieval_use::is_retrieval_tool(&call.name) {
                super::retrieval_use::note_retrieval(&mut retrieved_text, &tool_result.output);
            }

            let sanitized_output = sanitize_tool_output(&tool_result.output);
            session.add_tool_result(
                &tool_result.name,
                &sanitized_output,
                &tool_result.tool_call_id,
            );
        }

        // Capture any content alongside tool calls
        if !full_content.is_empty() {
            result.response = combined_content;
        }

        // Re-fit context window after tool results
        fit_context_window(&mut session.messages, fit_budget, tool_toks);
    }

    // Safety net: if we exhausted iterations without a final text response
    if result.response.is_empty() && !result.tool_calls.is_empty() {
        let summaries: Vec<String> = result.tool_calls.iter()
            .rev()
            .take(3)
            .filter_map(|tc| {
                tc.get("result")
                    .and_then(|r| r.get("output"))
                    .and_then(|o| o.as_str())
                    .map(|s| s.chars().take(500).collect::<String>())
            })
            .collect();
        result.response = if summaries.is_empty() {
            "I processed your request using tools but couldn't generate a summary.".to_string()
        } else {
            summaries.join("\n\n")
        };
    }

    if deadline_stopped {
        let (response, shown) = with_deadline_note(&result.response);
        result.response = response;
        let _ = writer.send_event("content", json!(shown)).await;
    }

    // 6. Persist conversation (with think-block stripping). The user's
    // message was saved at the start of the turn.
    let clean_response = strip_think_blocks(&result.response);
    if !clean_response.is_empty() {
        let mut metadata = json!({
            "model": result.model,
            "backend": result.backend,
            "engine": "rust",
            "tokens_in": usage.prompt_tokens,
            "tokens_out": usage.completion_tokens,
            "tool_calls": usage.total_tool_calls,
        });
        if let Some(r) = &result.recall {
            metadata["recall"] = json!(r);
        }
        // Same attribution as the user turn: the row is scoped by whose
        // conversation this is, not by who authored the individual message.
        if let Err(e) = rt.save_message(conversation_id, "assistant", &clean_response, Some(&metadata), user_id,
        ).await {
            tracing::warn!(error = %e, "Failed to save assistant message");
        }
    }

    // Update conversation metadata
    if let Err(e) = rt.update_conversation_metadata(
        conversation_id,
        &json!({
            "engine": "rust",
            "model": result.model,
            "backend": result.backend,
            "tokens_in": usage.prompt_tokens,
            "tokens_out": usage.completion_tokens,
            "total_tokens": usage.total_tokens,
            "tool_calls": usage.total_tool_calls,
            "latency_ms": usage.total_latency_ms,
        }),
    ).await {
        tracing::warn!(error = %e, "Failed to update conversation metadata");
    }

    result.elapsed_secs = start.elapsed().as_secs_f64();
    result.usage = usage.clone();

    let _ = writer.send_event("done", done_frame(&result, &usage)).await;

    // Fire post-response hooks (registered by add-ons)
    rt.fire_post_response_hooks(conversation_id, &result).await;

    // Tag conversation with this node's shard key (idempotent — first write wins)
    rt.tag_conversation_shard(conversation_id).await;

    // Fire-and-forget: extract triples from this turn's user + assistant
    // messages into the temporal graph. Layer D (always-on) will surface
    // them on subsequent turns.
    rt.fire_temporal_extraction(conversation_id, prompt, &result.response, user_id).await;

    // Background: regenerate running summary every N turns (Option B).
    // Use the DB's actual message count as the turn number (accurate across sessions).
    let current_turn: u32 = rt.turn_number(conversation_id).await;
    rt.maybe_regenerate_summary(conversation_id, &backend, current_turn).await;

    // Catch hallucinated scheduling claims (see fn comment).
    verify_no_scheduling_hallucination(&mut result);

    // Trim session and cache for next call
    session.trim(rt.max_session_messages());
    rt.cache_session(conversation_id, session).await;

    Ok(result)
}

// ═══════════════════════════════════════════════════════════════
// Agentic loop — non-streaming (REST entry point for POST /api/inference)
// ═══════════════════════════════════════════════════════════════

/// Run the agentic loop without WebSocket — returns the final result.
///
/// Used by `POST /api/inference` and other REST endpoints.
/// Same logic as `run_streaming` but without WebSocket event emission.
///
/// If `model` is provided and is a cloud model (claude-*, gpt-*, gemini-*),
/// the entire request is delegated to the Python coordinator via NATS.
/// Run the agentic loop with the configured persona.
///
/// Thin wrapper over [`run_inner`] so the seven existing call sites are
/// untouched — adding a parameter to this signature would have churned
/// channels, heartbeat and /api/inference for a feature none of them use.
pub async fn run(
    state: &AppState,
    prompt: &str,
    conversation_id: &str,
    channel: &str,
    max_iterations: u32,
    model: Option<&str>,
    user_id: Option<&str>,
) -> Result<CoordinatorResult> {
    dispatch_or_run_inner(state, prompt, conversation_id, channel, max_iterations, model, user_id, None, true).await
}

/// The non-streaming entry points' shared front: a node with a placed
/// harness runs the turn; otherwise, or when nobody
/// answers, it runs here.
#[allow(clippy::too_many_arguments)]
async fn dispatch_or_run_inner(
    state: &AppState,
    prompt: &str,
    conversation_id: &str,
    channel: &str,
    max_iterations: u32,
    model: Option<&str>,
    user_id: Option<&str>,
    role_prompt: Option<&str>,
    enable_thinking: bool,
) -> Result<CoordinatorResult> {
    // A shared-room turn runs here: a node harness would build its context
    // without the room flag.
    if super::in_shared_room() {
        return run_inner(&InProcessRuntime::new(state), prompt, conversation_id, channel, max_iterations, model, user_id, role_prompt, enable_thinking).await;
    }
    if let Some(result) = super::dispatch::try_dispatch(
        state, &crate::websocket::NullSink, false, prompt, conversation_id, channel, max_iterations, model, user_id, role_prompt, enable_thinking,
    )
    .await?
    {
        return Ok(result);
    }
    run_inner(&InProcessRuntime::new(state), prompt, conversation_id, channel, max_iterations, model, user_id, role_prompt, enable_thinking).await
}

/// Like [`run`] but with explicit control over the model's `<think>`
/// reasoning block. `enable_thinking: false` is for unattended synthesis
/// turns (heartbeat research section writes) where nobody sees the
/// reasoning panel and every think token comes out of the same
/// `max_tokens` budget as the deliverable text.
pub async fn run_with_thinking(
    state: &AppState,
    prompt: &str,
    conversation_id: &str,
    channel: &str,
    max_iterations: u32,
    model: Option<&str>,
    user_id: Option<&str>,
    enable_thinking: bool,
) -> Result<CoordinatorResult> {
    dispatch_or_run_inner(
        state, prompt, conversation_id, channel, max_iterations, model, user_id, None,
        enable_thinking,
    )
    .await
}

/// Run the loop under a ROLE system prompt instead of the persona.
///
/// Backs the agent-role surface (`/api/agent/run`, `/api/agents/collaborate`).
/// A "role" in the Python implementation was never more than a system prompt —
/// `AgentRole` is a five-value enum and `AgentSpec` carries `system_prompt` —
/// so this reuses the audited loop rather than standing up a second agent
/// implementation beside it. Tools, session handling and context injection all
/// come along unchanged.
pub async fn run_with_role(
    state: &AppState,
    prompt: &str,
    conversation_id: &str,
    channel: &str,
    max_iterations: u32,
    model: Option<&str>,
    user_id: Option<&str>,
    role_prompt: &str,
) -> Result<CoordinatorResult> {
    dispatch_or_run_inner(
        state, prompt, conversation_id, channel, max_iterations, model, user_id,
        Some(role_prompt), true,
    )
    .await
}

/// The non-streaming loop against any [`HarnessRuntime`].
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_inner<R: HarnessRuntime>(
    rt: &R,
    prompt: &str,
    conversation_id: &str,
    channel: &str,
    max_iterations: u32,
    model: Option<&str>,
    user_id: Option<&str>,
    role_prompt: Option<&str>,
    enable_thinking: bool,
) -> Result<CoordinatorResult> {
    // Bind the principal for the WHOLE turn — see `TURN_PRINCIPAL`.
    crate::routes::communication::with_turn_principal(
        turn_principal(user_id, conversation_id, channel),
        run_inner_bound(rt, prompt, conversation_id, channel, max_iterations, model, user_id, role_prompt, enable_thinking),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_inner_bound<R: HarnessRuntime>(
    rt: &R,
    prompt: &str,
    conversation_id: &str,
    channel: &str,
    max_iterations: u32,
    model: Option<&str>,
    user_id: Option<&str>,
    role_prompt: Option<&str>,
    enable_thinking: bool,
) -> Result<CoordinatorResult> {
    // "default"/"auto"/blank are placeholders, not a pinned model — drop them
    // before anything keys off `model.is_some()`, or they suppress the user's
    // saved preference AND the prompt-detected model while matching no
    // candidate at all (see `backend::model_hint`).
    let model = super::backend::model_hint(model);
    // Resolve model: explicit selection → user preference → natural language detection
    let user_pref = if model.is_none() {
        rt.user_model_preference(user_id.unwrap_or("")).await
    } else {
        None
    };
    let prompt_model = if model.is_none() && user_pref.is_none() {
        rt.detect_model_from_prompt(prompt).await
    } else {
        None
    };
    let effective_model = model
        .map(|s| s.to_string())
        .or(user_pref)
        .or(prompt_model);
    let effective_model = effective_model.as_deref();

    // A cloud model (claude-/gpt-/gemini-) resolves to a cloud backend below
    // and runs this same loop — tools, context, session, usage, hooks.

    let start = Instant::now();
    // The turn's id as the caller sent it, bounded for logging
    // (`log_conversation_id`), so a log reader can match every loop line to
    // its turn. The session store keys the coerced form
    // (`session::coerce_conversation_id`, a UUIDv5 of the raw id).
    let turn_conv = log_conversation_id(&crate::conversation_owner::shown(conversation_id));
    let mut usage = UsageStats::default();

    // Resolve backend — pass user's model preference for targeted routing
    let mut backend = match rt.resolve_backend_for_model(effective_model).await {
        Ok(b) => b,
        Err(_) => {
            tokio::time::sleep(Duration::from_millis(500)).await;
            rt.resolve_backend_for_model(effective_model).await?
        }
    };
    // Backends that already failed this request (send_llm_with_fallback
    // marks them so each backend is tried at most once per request).
    let mut failed_backend_urls: Vec<String> = Vec::new();

    // The window this turn is fitted to (i802 A): the backend's own context,
    // decided before the persona so a small one can take a smaller prompt.
    let backend_ctx = backend_context(rt, &backend).await;
    let global_len = crate::config::env_or_yaml_u64(
        "VLLM_MAX_MODEL_LEN", |c| c.inference.vllm_max_model_len.map(u64::from), 16384) as u32;
    let out_reserve = vllm_max_tokens();
    let window = turn_window(rt.max_context_tokens(), backend_ctx, global_len, out_reserve);
    let max_input = window.max_input;
    // The fit compares the CALIBRATED estimate with max_input: in the loop's
    // own estimate units, the budget is max_input / ratio.
    let calib = crate::chat_context::calibration(&backend.url, &backend.model);
    let fit_budget = calib.estimate_budget(max_input as u64) as usize;
    let tier = prompt_tier(&window);

    // Build session — try cache first, then DB
    let mut session = rt.load_session(conversation_id, channel).await;
    super::context::strip_data_frames(&mut session.messages);
    // A role REPLACES the persona rather than appending to it: the Python
    // implementation built a fresh agent per role whose system prompt was the
    // role spec alone, so appending would blend two personas and change the
    // behaviour these roles exist to produce. Cluster awareness still rides
    // along — it is situational fact, not persona.
    let mut persona_prompt = match role_prompt {
        Some(rp) => rp.to_string(),
        None => tier_persona(rt, tier).await,
    };
    // Skills, runbooks and the cluster guidance are chosen from the user's
    // own words (a task's contract is not the user's; i658).
    let selection = super::selection_text_or(prompt);
    // Node-reported ids and backends are data (framed below); only the operator's guidance is system text,
    // and only when the user's words are about running the cluster.
    let cluster_ctx = rt.cluster_awareness().await;
    if !cluster_ctx.trim().is_empty() && super::context::ops_intent(&selection) {
        persona_prompt.push_str(super::context::CLUSTER_GUIDANCE);
    }
    // Tool rules 7-9 ride with their tool groups (i802 persona split).
    persona_prompt.push_str(&super::context::group_guidance(&super::context::selected_groups(prompt)));
    persona_prompt.push_str(super::context::CLOCK_RULE);
    session.set_system_prompt(&persona_prompt);

    // Fire pre-inference hooks (registered by add-ons)
    rt.fire_pre_inference_hooks(conversation_id, prompt).await;

    // Phase 6: concurrent dynamic fetches with per-layer metrics.
    // Results are held until after fit_context_window so final assembly
    // can use priority ordering (structural first).
    let (rag_ctx, mem_ctx, channel_ctx, video_ctx, companion_ctx, skills_ctx) = tokio::join!(
        time_layer(rt.metrics(), "rag", rt.rag_context(prompt, user_id)),
        time_layer(rt.metrics(), "memory", rt.memory_context(prompt, user_id)),
        time_layer(rt.metrics(), "channel", rt.cross_channel_context(prompt, &session.channel, user_id)),
        time_layer(rt.metrics(), "video", rt.video_context(prompt)),
        time_layer(rt.metrics(), "companion", rt.companion_context()),
        // Prompt skills were previously injected ONLY in run_streaming, i.e.
        // only for the dashboard WebSocket. Every other caller of run() —
        // /api/inference, the Telegram and Google Chat pipelines, and
        // heartbeat's RustLlm action path — got no skill context at all.
        // Nothing marked that as intentional; skills are described as
        // expertise the agent can invoke, not a dashboard feature.
        time_layer(rt.metrics(), "skills", async {
            rt.prompt_skills_context(&selection, &[])
        }),
    );

    // Split (injection_text, selected_names): text goes in the prompt, names
    // go to usage recording.
    let (skills_ctx, selected_skill_names) = match skills_ctx {
        Some((text, names)) if super::context::max_skills_for(tier) > 0 => (Some(text), Some(names)),
        _ => (None, None),
    };
    if let Some(names) = selected_skill_names.as_ref() {
        rt.record_skill_usage(names, conversation_id).await;
    }

    let runbook_ctx = if super::context::runbooks_for(tier) { rt.runbook_context(&selection) } else { None };

    session.add_user_message(prompt);

    // Select relevant tool schemas
    let mut all_schemas = rt.tool_schemas().await;
    // External MCP tools this caller may see join
    // the list before relevance selection, so they compete on equal terms.
    all_schemas.extend(rt.external_tool_schemas(user_id).await);
    let mut tool_schemas = tier_tools(select_tool_schemas(&all_schemas, prompt), tier);

    let tool_toks = estimate_tool_tokens(&tool_schemas);
    let dropped_run = fit_context_window(&mut session.messages, fit_budget, tool_toks);

    // (D) Temporal graph context — always-on.
    let temporal_ctx = time_layer(
        rt.metrics(),
        "temporal",
        rt.temporal_context(user_id, Duration::from_secs(2)),
    ).await;

    // (A/B/C) Long-conversation continuity.
    // What the recall layer did this turn; None when it did not run
    // (no history was dropped, so nothing needed recalling).
    let mut recall_status: Option<super::context::RecallStatus> = None;
    let abc_ctx: Option<String> = if !dropped_run.is_empty() {
        let mut s = String::new();
        if let Some(outline) = build_history_summary(&dropped_run, &turn_conv) {
            s.push_str("\n\n");
            s.push_str(&outline);
        }
        if let Some(summary) = time_layer(
            rt.metrics(),
            "rolling_summary",
            rt.running_summary(conversation_id),
        ).await {
            s.push_str("\n\n[Conversation so far]\n");
            s.push_str(&summary);
        }
        let recall = time_layer(
            rt.metrics(),
            "semantic_recall",
            rt.conversation_recall(conversation_id, prompt, 5),
        ).await;
        if let Some(text) = recall.text.as_deref() {
            s.push_str("\n\n");
            s.push_str(text);
        }
        // Reported in the turn's metadata either way: a skipped recall
        // (cold or failed embedder) must not look like "nothing relevant".
        recall_status = Some(recall.status);
        if s.is_empty() { None } else { Some(s) }
    } else {
        None
    };

    // Assembly: structural/identity first, dynamic last.
    let mut extra_context = String::new();
    let mut push_layer = |label: &str, tagged: &str| {
        extra_context.push_str("\n\n");
        if !label.is_empty() {
            extra_context.push_str(label);
            extra_context.push('\n');
        }
        extra_context.push_str(tagged);
    };
    // Only the gateway's own text goes in the system message. Everything
    // FETCHED (temporal facts, knowledge base, memory, other channels, video
    // recall) is third-party-authored and travels as a delimited data block
    // in the user's message instead - see `context::build_data_frame`.
    // Operator text stays: shipped runbooks and core skills. Summaries and
    // recall (built from messages), evolved skills and device reports are
    // framed below - see `context::split_skills_by_origin`.
    if let Some(ref c) = runbook_ctx { push_layer("", c); }
    let (core_skills, evolved_skills) = super::context::split_skills_by_origin(skills_ctx.as_deref());
    if let Some(ref c) = core_skills { push_layer("", c); }

    let deduped = dedup_context_lines(&extra_context);
    record_layer_chars(rt.metrics(), "total_pre_dedup", &extra_context).await;
    record_layer_chars(rt.metrics(), "total_post_dedup", &deduped).await;

    if !deduped.is_empty() {
        if let Some(first) = session.messages.first_mut() {
            if first.get("role").and_then(|r| r.as_str()) == Some("system") {
                let existing = first.get("content").and_then(|c| c.as_str()).unwrap_or("");
                *first = json!({"role": "system", "content": format!("{}{}", existing, deduped)});
            }
        }
    }

    let (data_frame, frame_fit) = attach_budgeted_data(
        &mut session.messages,
        &[
            ("Known facts about the user", temporal_ctx.as_deref()),
            (super::context::CLUSTER_FRAME_LABEL, Some(cluster_ctx.as_str())),
            (super::context::KB_FRAME_LABEL, rag_ctx.as_deref()),
            ("Memory", mem_ctx.as_deref()),
            ("Other channels", channel_ctx.as_deref()),
            ("Video recall", video_ctx.as_deref()),
            (super::context::CONTINUITY_FRAME_LABEL, abc_ctx.as_deref()),
            ("Skills written at runtime (evolved)", evolved_skills.as_deref()),
            ("Companion devices", companion_ctx.as_deref()),
        ],
        fit_budget,
        tool_toks,
        max_input,
        &turn_conv,
    );
    // A knowledge base cut out of the frame is not "already shown".
    let rag_shown = super::context::rag_if_kept(&frame_fit, rag_ctx.as_deref());
    // The persona was built before the layers were fetched: when THIS turn's
    // frame carries the knowledge base, tell the model it is already shown
    // instead of "call noo_rag_query FIRST" (i1178a, half a).
    super::context::mark_kb_shown(&mut session.messages, data_frame.as_deref(), rag_shown);
    let kb_shown = super::context::kb_in_frame(data_frame.as_deref(), rag_shown);
    super::context::place_clock(&mut session.messages, chrono::Utc::now());
    if let Some(f) = data_frame.as_deref() {
        record_layer_chars(rt.metrics(), "retrieved_data_frame", f).await;
    }

    tracing::info!(
        has_temporal = temporal_ctx.is_some(),
        has_abc = abc_ctx.is_some(),
        dropped = dropped_run.len(),
        pre_dedup_chars = extra_context.len(),
        post_dedup_chars = deduped.len(),
        "context_injected_nonstream"
    );
    log_request_size(&request_size(&session.messages, &tool_schemas, data_frame.as_deref(), max_input).with_frame(&frame_fit), &calib, tier, "nonstream", &turn_conv);

    // Instructions and the question alone too large for this backend's
    // context (i802 PR-2, step 5): say so instead of sending a prompt the
    // backend would cut. Not tried first: the next smaller tier (i802
    // follow-up "fall to Compact before refusing").
    let mut window_refusal: Option<String> = None;
    if let Some(ctx) = window_refusal_ctx(&window, rt.max_context_tokens().is_some(), instructions_estimate(&session.messages, prompt, estimate_tool_tokens(&tool_schemas), data_frame.as_deref().map_or(0, super::context::frame_tokens)), calib) {
        let node = match rt.route_facts(&backend.url, &backend.backend_type).await {
            Some((n, _)) => n,
            None => super::backend::node_from_backend_url(&backend.url).unwrap_or_else(|| "its node".to_string()),
        };
        tracing::warn!(backend = %backend.backend_type, model = %backend.model, ctx, max_input, tier = ?tier, "context_too_small_for_instructions");
        window_refusal = Some(too_small_line(&backend.model, &node, ctx, &backend.backend_type));
    }

    let mut result = CoordinatorResult {
        response: String::new(),
        model: backend.model.clone(),
        backend: backend.backend_type.clone(),
        // No node did a cloud backend's work — the summary layer renders
        // NULL as "cloud".
        node: if super::backend::is_cloud_backend(&backend) { None } else { super::backend::node_from_backend_url(&backend.url) },
        iterations: 0,
        tool_calls: Vec::new(),
        elapsed_secs: 0.0,
        usage: UsageStats::default(),
        recall: recall_status,
    };

    // Ralph-loop nudge history (see streaming-loop counterpart).
    let mut nudge_history: Vec<&'static str> = Vec::new();
    // What this turn's retrieval tools returned (bounded), for the
    // "answer ignored the retrieved material" stall rule (`retrieval_use`).
    let mut retrieved_text = String::new();

    // An LLM transport failure that aborts the loop. Held rather than
    // returned immediately: an earlier iteration may already have produced
    // content, and partial progress beats a lost answer. Checked after the
    // loop — see the empty-response return below.
    let mut llm_failure: Option<anyhow::Error> = None;

    // Saved now, not after the loop (see the streaming loop).
    save_user_message_early(rt, conversation_id, prompt, user_id).await;
    let ends_at = turn_ends_at(rt, start);
    let mut deadline_stopped = false;

    let mut repeat_guard = super::repeat_guard::RepeatGuard::default();
    // #177's per-call cutoff, never later than this turn's end (deadline or
    // the harness token's life): one clock for the call and the loop.
    let turn_ends = turn_cutoff(Instant::now()).min(ends_at);
    for iteration in 1..=max_iterations {
        if deadline_stop(iteration, Instant::now(), ends_at, model_call_budget()) {
            deadline_stopped = true;
            tracing::warn!(
                iteration,
                conversation_id = %turn_conv,
                remaining_secs = ends_at.saturating_duration_since(Instant::now()).as_secs(),
                "loop.turn_deadline_stop (non-streaming)"
            );
            break;
        }
        result.iterations = iteration;
        super::route_budget::note_iteration(iteration);
        let iter_start = Instant::now();
        if let Some(line) = window_refusal.take() {
            llm_failure = Some(super::backend::ContextTooSmall(line).into());
            break;
        }
        // What this call sends, and the backend's count before it (i802).
        let offered = offered_tools(&tool_schemas, iteration, kb_shown);
        if offered.len() < tool_schemas.len() {
            tracing::info!(conversation_id = %turn_conv, iteration, has_rag = true, tool = KB_RETRIEVAL_TOOL, "coordinator.kb_tool_deferred");
        }
        let (evaluated_before, sent_estimate) =
            (usage.prompt_tokens, (estimate_tokens(&session.messages) + estimate_tool_tokens(&offered)) as u64);
        let mut call_prefill_ms: Option<u64> = None;

        // For OpenAI-compat (vLLM, node-agent proxy), use stream=true even
        // though there's no WebSocket sink — vLLM's pythonic tool parser
        // reliably extracts tool_calls from per-delta SSE chunks for
        // gemma-4 but fails on the full non-streaming response.
        // collect_streaming_response accumulates SSE deltas into the same
        // message shape the rest of this loop expects.
        // For ollama (NDJSON) and a llama.cpp that refused tools (the
        // /completion shape), keep the non-streaming POST +
        // parse_llm_response path.
        // Send with bounded multi-backend fallback (see run_streaming's
        // counterpart). force_stream=false: SSE is requested only for
        // OpenAI-format backends, so `use_streaming` must be recomputed
        // AFTER the call — fallback may have switched api_format.
        let resp = match send_llm_with_fallback(
            rt, &mut backend, &mut failed_backend_urls, effective_model,
            &session.messages, Some(&offered), false, enable_thinking, turn_ends,
            None::<(&crate::websocket::NullSink, &mut Option<Value>)>, true, None,
        ).await {
            Ok(r) => r,
            Err(e) => {
                tracing::error!(error = %e, "llm_all_backends_failed");
                llm_failure = Some(e);
                break;
            }
        };
        let use_streaming = super::backend::wire_format(&backend) == "openai";
        // Open until the answer is read (a `break` closes it too).
        let mut call = Some(super::classes::OpenCall::open(&backend.url, &backend.backend_type));

        let (assistant_msg, content, mut tool_calls) = if use_streaming {
            // The non-streaming loop: nothing of this answer has reached the
            // caller, so an answer the node cut (not the turn's deadline) is
            // sent again whole, once (node_restart: a restarting node cuts
            // these marked calls at once).
            let mut resp = resp;
            let mut resent = false;
            let collected = loop {
                let s = match collect_streaming_response(resp, iter_start, ends_at).await {
                    Ok(s) => s,
                    Err(e) => break Err(anyhow::anyhow!("SSE collection failed: {e}")),
                };
                if resend_whole_after_cut(&s, resent, Instant::now(), ends_at) {
                    resent = true;
                    // The cut call is over: a wait before the re-send holds
                    // no open call.
                    drop(call.take());
                    let node_cut = NodeCut { wait: s.restart };
                    tracing::warn!(conversation_id = %turn_conv, iteration, cut = ?s.cut, "loop.model_call_resent_whole");
                    resp = match send_llm_with_fallback(
                        rt, &mut backend, &mut failed_backend_urls, effective_model,
                        &session.messages, Some(&offered), false, enable_thinking, turn_ends,
                        None::<(&crate::websocket::NullSink, &mut Option<Value>)>, true, Some(node_cut),
                    ).await {
                        Ok(r) => r,
                        Err(e) => break Err(e),
                    };
                    call = Some(super::classes::OpenCall::open(&backend.url, &backend.backend_type));
                    continue;
                }
                break Ok(s);
            };
            let streamed = match collected {
                Ok(s) => s,
                Err(e) => {
                    tracing::error!(error = %e, "SSE collection failed");
                    llm_failure = Some(e);
                    break;
                }
            };
            if streamed.cut.is_some() || streamed.deadline_hit {
                // A cut stream is a backend error for this iteration, and a
                // deadline mid-answer ends the turn: either way what arrived
                // is the answer so far, and nothing is nudged.
                usage.prompt_tokens += streamed.prompt_tokens as u32;
                usage.completion_tokens += streamed.completion_tokens as u32;
                usage.total_tokens += streamed.total_tokens as u32;
                if !strip_think_blocks(&streamed.content).trim().is_empty() {
                    result.response = streamed.content.clone();
                }
                match streamed.cut {
                    Some(why) => llm_failure = Some(anyhow::anyhow!(why)),
                    None => {
                        deadline_stopped = true;
                        tracing::warn!(conversation_id = %turn_conv, iteration, "loop.turn_deadline_stop (non-streaming, mid-stream)");
                    }
                }
                break;
            }

            usage.prompt_tokens += streamed.prompt_tokens as u32;
            usage.completion_tokens += streamed.completion_tokens as u32;
            usage.total_tokens += streamed.total_tokens as u32;
            call_prefill_ms = streamed.prefill_ms;
            let evaluated = u64::from(usage.prompt_tokens.saturating_sub(evaluated_before));
            judge_call(rt, &mut usage, &backend, sent_estimate, evaluated, call_prefill_ms, &turn_conv).await;

            let combined_content = if !streamed.reasoning.is_empty() && !streamed.content.is_empty() {
                format!("<think>{}</think>\n\n{}", streamed.reasoning, streamed.content)
            } else if !streamed.reasoning.is_empty() {
                format!("<think>{}</think>", streamed.reasoning)
            } else {
                streamed.content.clone()
            };
            let content = streamed.content.clone();

            let mut msg = json!({"role": "assistant", "content": combined_content});
            if !streamed.tool_calls_json.is_empty() {
                msg["tool_calls"] = Value::Array(streamed.tool_calls_json.clone());
            }
            tools::fix_tool_call_fields(&mut msg);

            // Prefer SSE-accumulated structured tool calls; fall back to
            // a content scan via parse_tool_calls otherwise.
            let calls = if !streamed.tool_calls_json.is_empty() {
                streamed.tool_calls_json.iter().filter_map(|tc| {
                    let func = tc.get("function")?;
                    let name = func.get("name")?.as_str()?;
                    if name.is_empty() { return None; }
                    let args_str = func.get("arguments").and_then(|a| a.as_str()).unwrap_or("{}");
                    let arguments: Value = serde_json::from_str(args_str).unwrap_or(json!({}));
                    let id = tc.get("id").and_then(|i| i.as_str()).unwrap_or("").to_string();
                    Some(tools::ToolCall { name: name.to_string(), arguments, id })
                }).collect::<Vec<_>>()
            } else {
                tools::parse_tool_calls(&msg)
            };
            (msg, content, calls)
        } else {
            // ollama / llamacpp / anthropic non-streaming — one JSON body.
            let llm_response = match resp.json::<Value>().await {
                Ok(v) => v,
                Err(e) => {
                    tracing::error!(error = %e, "Failed to parse LLM response");
                    break;
                }
            };
            if let Some(u) = llm_response.get("usage") {
                // OpenAI-shaped, or Anthropic's input/output_tokens.
                let (p, c, t) = super::anthropic_wire::usage_tokens(u);
                usage.prompt_tokens += p as u32;
                usage.completion_tokens += c as u32;
                usage.total_tokens += t as u32;
            } else if let Some(p) = llm_response.get("prompt_eval_count").and_then(Value::as_u64) {
                // A directly dialled Ollama's /api/chat body (i802: the
                // cut check needs its count).
                let c = llm_response.get("eval_count").and_then(Value::as_u64).unwrap_or(0);
                call_prefill_ms = llm_response.get("prompt_eval_duration").and_then(Value::as_u64).map(|ns| ns / 1_000_000);
                usage.prompt_tokens += p as u32;
                usage.completion_tokens += c as u32;
                usage.total_tokens += (p + c) as u32;
            }
            let evaluated = u64::from(usage.prompt_tokens.saturating_sub(evaluated_before));
            judge_call(rt, &mut usage, &backend, sent_estimate, evaluated, call_prefill_ms, &turn_conv).await;
            let message = parse_llm_response(super::backend::wire_format(&backend), &llm_response);
            let content = message.get("content").and_then(|c| c.as_str()).unwrap_or("").to_string();
            let mut msg = message.clone();
            tools::fix_tool_call_fields(&mut msg);
            let calls = tools::parse_tool_calls(&message);
            (msg, content, calls)
        };
        drop(call);

        usage.total_latency_ms += iter_start.elapsed().as_millis() as u64;
        super::note_loop_used(&backend.model, &backend.backend_type, usage.prompt_tokens, usage.completion_tokens);
        session.messages.push(assistant_msg);

        if tool_calls.is_empty() {
            // Stall guard — mirrors the streaming path. When the model
            // called tools earlier, got results, then produced a
            // trivially short response on the synthesis step (or only
            // reasoning inside `<think>` with no user-visible answer),
            // treat it as a stall and re-prompt with an explicit "write
            // the answer" nudge. Measure VISIBLE content only — a model
            // that produces 5000 chars of `<think>` reasoning and 0
            // user-facing text is functionally ghosted, not "done."
            const POST_TOOL_MIN_SYNTHESIS_CHARS: usize = 50;
            let visible = strip_think_blocks(&content);
            let trimmed = visible.trim();
            let trimmed_len = trimmed.chars().count();
            let had_prior_tool_result = session.messages.iter().any(|m| {
                m.get("role").and_then(|r| r.as_str()) == Some("tool")
            });
            // A short NON-empty answer nudges at most once (see
            // SHORT_SYNTHESIS_NUDGE): if the model already got that nudge
            // this turn and answered short again, the answer stands.
            let trivial_after_tool = had_prior_tool_result
                && !trimmed.is_empty()
                && trimmed_len < POST_TOOL_MIN_SYNTHESIS_CHARS
                && !nudge_history.contains(&SHORT_SYNTHESIS_NUDGE);
            let malformed_tool_call = looks_like_malformed_tool_call(trimmed);
            // A post-tool answer that uses none of a relevant retrieval
            // result nudges ONCE per turn (rule: `retrieval_use`, i1178a).
            let unused_retrieval = !trivial_after_tool
                && !malformed_tool_call
                && super::retrieval_use::ignores_retrieval(
                    &selection,
                    &retrieved_text,
                    trimmed,
                    !nudge_history.is_empty(),
                );

            if (trimmed.is_empty() || trivial_after_tool || malformed_tool_call || unused_retrieval)
                && iteration < max_iterations
            {
                tracing::warn!(
                    iteration,
                    conversation_id = %turn_conv,
                    visible_chars = trimmed_len,
                    raw_chars = content.chars().count(),
                    had_prior_tool_result,
                    malformed_tool_call,
                    unused_retrieval,
                    "loop.stall_detected_empty_response (non-streaming)"
                );
                // Short structural nudge — see streaming path comment.
                let nudge: &'static str = if malformed_tool_call {
                    "Your previous message used `<execute_tool>` XML which is not a supported tool-call \
                     syntax — see the Tool Usage Rules in your system prompt. Either call the tool \
                     via the structured tool_calls field, or write the final answer in plain text."
                } else if trivial_after_tool {
                    SHORT_SYNTHESIS_NUDGE
                } else if unused_retrieval {
                    super::retrieval_use::RETRIEVAL_UNUSED_NUDGE
                } else {
                    "Your previous message had no user-visible content — only `<think>` reasoning. \
                     Every tool result you asked for is already in this conversation; nothing is \
                     still pending. Write the answer for the user now, as plain text outside any \
                     `<think>` block."
                };
                if let Some(escalation) = push_nudge_with_escalation(
                    &mut session, &mut nudge_history, nudge, &turn_conv,
                ) {
                    result.response = escalation;
                    break;
                }
                continue;
            }

            // Ralph-loop: hallucinated scheduling claim (non-streaming
            // path mirror of the streaming-loop block).
            if !trimmed.is_empty()
                && !trivial_after_tool
                && !malformed_tool_call
                && iteration < max_iterations
                && crate::verify::response::detect_scheduling_hallucination(
                    trimmed,
                    &result.tool_calls,
                )
            {
                tracing::warn!(
                    iteration,
                    conversation_id = %turn_conv,
                    "loop.scheduling_hallucination_nudging (non-streaming)"
                );
                let nudge = crate::verify::response::scheduling_hallucination_nudge();
                if let Some(escalation) = push_nudge_with_escalation(
                    &mut session, &mut nudge_history, nudge, &turn_conv,
                ) {
                    result.response = escalation;
                    break;
                }
                continue;
            }

            // Ralph-loop: tool-error hidden by success claim (non-streaming).
            if !trimmed.is_empty()
                && !trivial_after_tool
                && !malformed_tool_call
                && iteration < max_iterations
                && crate::verify::response::detect_tool_error_hidden_by_success_claim(
                    trimmed,
                    &result.tool_calls,
                )
            {
                tracing::warn!(
                    iteration,
                    conversation_id = %turn_conv,
                    "loop.tool_error_hidden_nudging (non-streaming)"
                );
                let nudge = crate::verify::response::tool_error_hidden_nudge();
                if let Some(escalation) = push_nudge_with_escalation(
                    &mut session, &mut nudge_history, nudge, &turn_conv,
                ) {
                    result.response = escalation;
                    break;
                }
                continue;
            }

            // Ralph-loop: validation errors (non-streaming).
            if !trimmed.is_empty()
                && !trivial_after_tool
                && !malformed_tool_call
                && iteration < max_iterations
                && crate::verify::response::count_validation_errors(&result.tool_calls) >= 2
            {
                tracing::warn!(
                    iteration,
                    conversation_id = %turn_conv,
                    "loop.validation_errors_nudging (non-streaming)"
                );
                let nudge = crate::verify::response::validation_errors_nudge();
                if let Some(escalation) = push_nudge_with_escalation(
                    &mut session, &mut nudge_history, nudge, &turn_conv,
                ) {
                    result.response = escalation;
                    break;
                }
                continue;
            }

            if !content.is_empty() {
                result.response = content;
            }
            break;
        }

        // Execute tools. Auto-inject coordinator-side context (conv id +
        // channel) into tools that benefit from it (currently
        // noo_coding_task) so progress updates can flow back to chat.
        for call in &mut tool_calls {
            tools::inject_coordinator_context(call, conversation_id, channel);
            let tool_start = Instant::now();
            let repeat = kb_deferred_result(call, iteration, kb_shown, &turn_conv).or_else(|| repeat_guard.check(call, iteration));
            let repeated = repeat.is_some();
            let tool_result = match repeat {
                Some(r) => r,
                None => bounded_tool(
                    call,
                    ends_at,
                    &turn_conv,
                    crate::mcp_bridge::CONVERSATION.scope(
                        Some(conversation_id.to_string()),
                        crate::mcp_bridge::CALLER.scope(user_id.map(str::to_string), rt.execute_tool(call)),
                    ),
                )
                .await,
            };
            let tool_elapsed_ms = tool_start.elapsed().as_millis() as u64;

            usage.total_tool_calls += 1;
            usage.total_latency_ms += tool_elapsed_ms;

            let output_truncated: String = tool_result.output.chars().take(2000).collect();
            super::route_budget::note_tool_call();
            result.tool_calls.push(json!({
                "name": call.name,
                "arguments": call.arguments,
                "result": {
                    "success": tool_result.success,
                    "output": output_truncated,
                    "error": tool_result.error,
                },
            }));

            // Record tool call for audit trail (fire-and-forget). A repeat
            // the guard refused never ran: nothing to audit, and recording it
            // would put one more "Tool: ... trading" row in memory for the
            // next search to find.
            if !repeated {
                rt.record_tool_call(
                    conversation_id, &call.name,
                    &call.arguments, tool_result.success, &tool_result.output,
                    tool_result.error.as_deref(), tool_elapsed_ms,
                ).await;
            }

            // Implicit retrieval feedback for learning loops
            if tool_result.success && !repeated {
                rt.record_retrieval_feedback(
                    conversation_id, &call.name, true,
                ).await;
            }

            // Tool expansion: if this was noo_tool_search, discover new tools
            if call.name == "noo_tool_search" && tool_result.success {
                let all_schemas = rt.tool_schemas().await;
                expand_tools_from_search(&mut tool_schemas, &all_schemas, &tool_result.output);
            }

            if tool_result.success && !repeated && super::retrieval_use::is_retrieval_tool(&call.name) {
                super::retrieval_use::note_retrieval(&mut retrieved_text, &tool_result.output);
            }

            let sanitized_output = sanitize_tool_output(&tool_result.output);
            session.add_tool_result(
                &tool_result.name,
                &sanitized_output,
                &tool_result.tool_call_id,
            );
        }

        if !content.is_empty() {
            result.response = content;
        }

        fit_context_window(&mut session.messages, fit_budget, tool_toks);
    }

    // An LLM failure with NOTHING produced is an Err, not an empty success.
    // Ok("") here is what let four days of node-cert TLS failures surface as
    // "unusable output: model produced no user-visible content (all wrapped
    // in <think> tags)" — the quality gate's classification of an empty
    // string — instead of the transport error the operator needed to see.
    // Content from an earlier iteration (or completed tool calls, handled by
    // the safety net below) still returns Ok.
    if result.response.is_empty() && result.tool_calls.is_empty() {
        if let Some(e) = llm_failure {
            return Err(e);
        }
    }

    // Safety net
    if result.response.is_empty() && !result.tool_calls.is_empty() {
        let summaries: Vec<String> = result.tool_calls.iter()
            .rev()
            .take(3)
            .filter_map(|tc| {
                tc.get("result")
                    .and_then(|r| r.get("output"))
                    .and_then(|o| o.as_str())
                    .map(|s| s.chars().take(500).collect::<String>())
            })
            .collect();
        result.response = if summaries.is_empty() {
            "I processed your request using tools but couldn't generate a summary.".to_string()
        } else {
            summaries.join("\n\n")
        };
    }

    if deadline_stopped {
        super::route_budget::note_deadline_stop();
        result.response = with_deadline_note(&result.response).0;
    }

    // Persist conversation. The user's message was saved at the start.
    let clean_response = strip_think_blocks(&result.response);
    if !clean_response.is_empty() {
        let mut metadata = json!({
            "model": result.model,
            "backend": result.backend,
            "engine": "rust",
            "tokens_in": usage.prompt_tokens,
            "tokens_out": usage.completion_tokens,
        });
        if let Some(r) = &result.recall {
            metadata["recall"] = json!(r);
        }
        if let Err(e) = rt.save_message(conversation_id, "assistant", &clean_response, Some(&metadata), user_id,
        ).await {
            tracing::warn!(error = %e, "Failed to save assistant message");
        }
    }

    if let Err(e) = rt.update_conversation_metadata(
        conversation_id,
        &json!({
            "engine": "rust",
            "model": result.model,
            "backend": result.backend,
            "tokens_in": usage.prompt_tokens,
            "tokens_out": usage.completion_tokens,
            "total_tokens": usage.total_tokens,
            "tool_calls": usage.total_tool_calls,
            "latency_ms": usage.total_latency_ms,
        }),
    ).await {
        tracing::warn!(error = %e, "Failed to update conversation metadata");
    }

    result.elapsed_secs = start.elapsed().as_secs_f64();
    result.usage = usage;

    // Fire post-response hooks (registered by add-ons)
    rt.fire_post_response_hooks(conversation_id, &result).await;

    // Tag conversation with this node's shard key
    rt.tag_conversation_shard(conversation_id).await;

    // Fire-and-forget temporal extraction (mirrors streaming path)
    rt.fire_temporal_extraction(conversation_id, prompt, &result.response, user_id).await;

    // Background: regenerate running summary every N turns (Option B)
    let current_turn_run: u32 = rt.turn_number(conversation_id).await;
    rt.maybe_regenerate_summary(conversation_id, &backend, current_turn_run).await;

    // Catch hallucinated scheduling claims (see fn comment).
    verify_no_scheduling_hallucination(&mut result);

    // Trim session and cache for next call
    session.trim(rt.max_session_messages());
    rt.cache_session(conversation_id, session).await;

    Ok(result)
}

/// Moved to `crate::verify::response::verify_no_scheduling_hallucination`.
/// Thin adapter kept here so the two call sites in `run` / `run_streaming`
/// don't need to know about the (response, tool_calls) split — they
/// pass `&mut result` and we destructure here.
pub(crate) fn verify_no_scheduling_hallucination(result: &mut CoordinatorResult) {
    crate::verify::response::verify_no_scheduling_hallucination(
        &mut result.response,
        &result.tool_calls,
    );
}

/// The sentence a non-retryable backend refusal leaves on the task.
///
/// It read `Backend error: 400 Bad Request` and nothing else, while the
/// body — `"harrier:latest" does not support chat` — went only to the
/// gateway's tracing log, which a container recreate erases. Task
/// e7dd417b went stale carrying the status alone and its reason
/// was recovered from the audit table hours later. The task record is the
/// place an operator looks first, so the reason travels with the status:
/// one line, bounded, and the OpenAI-shaped `error.message` unwrapped when
/// the body has one so the sentence reads as the backend wrote it.
fn backend_error_message(status: u16, body: &str) -> String {
    const MAX: usize = 300;
    let reason = serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| {
            // OpenAI's `{"error":{"message":..}}`, or Ollama's (and most
            // others') `{"error":".."}`: the person reads the sentence,
            // never the JSON around it.
            v.pointer("/error/message").and_then(|m| m.as_str()).or_else(|| v.get("error").and_then(|e| e.as_str())).map(str::to_string)
        })
        .unwrap_or_else(|| body.to_string());
    let reason: String = reason.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut reason: String = reason.chars().take(MAX).collect();
    if reason.is_empty() {
        return format!("Backend error: {status}");
    }
    if reason.chars().count() == MAX {
        reason.push('…');
    }
    format!("Backend error: {status}: {reason}")
}

// ═══════════════════════════════════════════════════════════════
// The turn's clock: stop calling the model in time to save
// ═══════════════════════════════════════════════════════════════

/// What a turn the deadline stopped answers when it has nothing else.
pub(crate) const DEADLINE_NOTE: &str =
    "The model did not finish within the turn deadline. Ask again, or ask for something shorter.";

/// Seconds a harness token outlives the gateway's relay of its turn: the
/// gateway mints it for `turn_deadline() + 60` and stops listening at
/// `turn_deadline()` (`dispatch::try_dispatch`). The loop aims at the relay's
/// end, so its result is still heard and the saves still authorised.
const TOKEN_OUTLIVES_RELAY_SECS: u64 = 60;

/// When this turn must stop calling the model: `start` + the turn deadline
/// (`NOO_HARNESS_TURN_TIMEOUT_SECS`), or, for a turn running on a credential
/// that expires (a node harness), that expiry less the relay margin,
/// whichever is sooner.
fn turn_ends_at<R: HarnessRuntime>(rt: &R, start: Instant) -> Instant {
    // checked_add: an absurd NOO_HARNESS_TURN_TIMEOUT_SECS or `exp` must
    // not panic the turn; a year is "no bound" for a turn.
    let far = Duration::from_secs(365 * 86_400);
    // A route that bounds its turn (route_budget, i1178a) shortens it here;
    // every other route keeps the global deadline.
    let deadline = super::route_budget::capped(super::turn_deadline(), super::route_budget::current().map(|b| b.cap));
    let by_clock = start
        .checked_add(deadline)
        .unwrap_or_else(|| start + far);
    let Some(exp) = rt.credential_expires_at() else {
        return by_clock;
    };
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let left = exp.saturating_sub(now_unix).saturating_sub(TOKEN_OUTLIVES_RELAY_SECS);
    match Instant::now().checked_add(Duration::from_secs(left)) {
        Some(by_token) => by_clock.min(by_token),
        None => by_clock,
    }
}

/// What one more model call is expected to need: two stream idle bounds,
/// at most five minutes.
fn model_call_budget() -> Duration {
    super::route_budget::call_budget(
        (crate::tls::stream_idle() * 2).min(Duration::from_secs(300)),
        super::route_budget::current().map(|b| b.cap),
    )
}

/// One tool call, bounded (i1178a): never past the turn's end, and on a
/// route that caps its turn never past the tool timeout either. A tool that
/// does not finish is told to the model as a failed call, so the loop goes
/// on (the model can answer from what it has) instead of waiting in silence.
async fn bounded_tool<F: std::future::Future<Output = crate::tools::ToolResult>>(
    call: &crate::tools::ToolCall,
    ends_at: Instant,
    conversation_id: &str,
    fut: F,
) -> crate::tools::ToolResult {
    let bound = super::route_budget::tool_bound(
        ends_at.saturating_duration_since(Instant::now()),
        crate::tools::tool_timeout(),
        super::route_budget::current().is_some(),
    );
    match tokio::time::timeout(bound, fut).await {
        Ok(r) => r,
        Err(_) => {
            tracing::warn!(conversation_id, tool = %call.name, bound_secs = bound.as_secs(), "loop.tool_timeout");
            crate::tools::ToolResult {
                name: call.name.clone(),
                tool_call_id: call.id.clone(),
                success: false,
                output: String::new(),
                error: Some(format!(
                    "the tool did not finish within {}s; answer from what you already have, or say it timed out",
                    bound.as_secs()
                )),
            }
        }
    }
}

/// Stop before model call `iteration`? Always once `ends_at` has passed;
/// from the second call on, also when less than `budget` is left: a call
/// that cannot finish would only run the turn's token out before its work
/// is saved. The first call always runs while there is any time at all.
pub(crate) fn deadline_stop(iteration: u32, now: Instant, ends_at: Instant, budget: Duration) -> bool {
    let remaining = ends_at.saturating_duration_since(now);
    remaining.is_zero() || (iteration > 1 && remaining < budget)
}

/// The response a deadline-stopped turn ends with, and the text to show
/// the client in addition to what it already saw: the note alone when
/// there is no visible answer, else the answer with the note under it.
fn with_deadline_note(response: &str) -> (String, String) {
    if strip_think_blocks(response).trim().is_empty() {
        (DEADLINE_NOTE.to_string(), DEADLINE_NOTE.to_string())
    } else {
        let tail = format!("\n\n_({DEADLINE_NOTE})_");
        (format!("{response}{tail}"), tail)
    }
}

/// Save the person's message as the turn starts. It used to be saved with
/// the answer after the loop, and a harness turn that overran its token
/// (2026-10-17, node-mac) lost both: every rail call after `exp` was a 401.
async fn save_user_message_early<R: HarnessRuntime>(rt: &R, conversation_id: &str, prompt: &str, user_id: Option<&str>) {
    if let Err(e) = rt.save_message(conversation_id, "user", prompt, None, user_id).await {
        tracing::warn!(error = %e, "Failed to save user message");
    }
}

#[cfg(test)]
mod output_budget_tests {
    use super::output_budget;

    #[test]
    fn the_configured_cap_is_sent_only_when_it_plainly_fits() {
        // Room to spare: the configured cap goes on the wire.
        assert_eq!(output_budget(4096, 16384, 5_000), Some(4096));
        assert_eq!(output_budget(4096, 16384, 12_288), Some(4096));
        // The 2026-09-29 research prompt: guessed at ~16k, really 11,110
        // tokens. The old clamp sent 256 here; now the field is omitted so
        // the server fills the ~5k that was really left.
        assert_eq!(output_budget(4096, 16384, 16_200), None);
        assert_eq!(output_budget(4096, 16384, 12_289), None);
        // A guess past the window must not wrap around into a huge cap.
        assert_eq!(output_budget(4096, 16384, u32::MAX), None);
    }
}

#[cfg(test)]
mod nudge_tests {
    use super::*;

    #[test]
    fn a_nudge_is_labelled_as_the_harness_not_the_user() {
        let mut session = crate::session::Session::new("c1".into(), "dashboard".into());
        let mut history: Vec<&'static str> = Vec::new();
        assert!(push_nudge_with_escalation(&mut session, &mut history, SHORT_SYNTHESIS_NUDGE, "c1").is_none());
        let last = session.messages.last().expect("the nudge was pushed");
        assert_eq!(last["role"], "user", "the one role every backend accepts mid-turn");
        let content = last["content"].as_str().unwrap();
        assert!(content.starts_with(NUDGE_PREFIX), "{content}");
        assert!(content.ends_with(SHORT_SYNTHESIS_NUDGE));
    }

    #[test]
    fn the_third_identical_nudge_escalates_and_the_label_does_not_change_that() {
        let mut session = crate::session::Session::new("c1".into(), "dashboard".into());
        let mut history: Vec<&'static str> = Vec::new();
        assert!(push_nudge_with_escalation(&mut session, &mut history, SHORT_SYNTHESIS_NUDGE, "c1").is_none());
        assert!(push_nudge_with_escalation(&mut session, &mut history, SHORT_SYNTHESIS_NUDGE, "c1").is_none());
        let stop = push_nudge_with_escalation(&mut session, &mut history, SHORT_SYNTHESIS_NUDGE, "c1")
            .expect("three in a row stops the loop");
        assert!(stop.contains("3 times in a row"), "{stop}");
    }
}

#[cfg(test)]
mod llamacpp_wire_tests {

    #[test]
    fn a_backend_refusal_carries_its_reason_onto_the_task() {
        // The live body from task e7dd417b, as ollama wrote it.
        let body = r#"{"error":{"message":"\"harrier:latest\" does not support chat","type":"api_error","code":null}}"#;
        assert_eq!(
            backend_error_message(400, body),
            "Backend error: 400: \"harrier:latest\" does not support chat"
        );
        // A directly dialled Ollama's own shape, `{"error":"<sentence>"}`
        // (the WSL2 one-box cell, 0.6.25-rc.1): the sentence, never the JSON.
        assert_eq!(
            backend_error_message(400, r#"{"error":"Value looks like object, but can't find closing '}' symbol"}"#),
            "Backend error: 400: Value looks like object, but can't find closing '}' symbol"
        );
        // A body that is not OpenAI-shaped still travels, flattened to one line.
        assert_eq!(backend_error_message(502, "upstream\n  gone"), "Backend error: 502: upstream gone");
        // An empty body leaves the status alone — no trailing colon.
        assert_eq!(backend_error_message(400, ""), "Backend error: 400");
        // A body that goes on for pages is cut, and says so.
        let long = "x".repeat(1000);
        let out = backend_error_message(400, &long);
        assert!(out.ends_with('…'), "{out}");
        assert!(out.chars().count() < 330, "{}", out.chars().count());
    }
    use super::*;

    fn llamacpp(url: &str) -> ResolvedBackend {
        ResolvedBackend {
            url: url.to_string(),
            model: "qwen".to_string(),
            backend_type: "llamacpp".to_string(),
            api_format: "llamacpp".to_string(),
        }
    }

    fn tools() -> Vec<Value> {
        vec![json!({"type": "function", "function": {"name": "web_search", "description": "search", "parameters": {"type": "object"}}})]
    }

    /// PINNED: a llama.cpp backend gets the OpenAI chat request with the
    /// tool schemas in `tools` — never the prose-in-prompt shape — until
    /// it refuses them.
    #[test]
    fn llamacpp_native_request_carries_tools_and_streams() {
        let b = llamacpp("http://llamacpp-native-test:8085");
        let messages = vec![json!({"role": "user", "content": "hi"})];
        let (url, body) = build_llm_request(&b, &messages, Some(&tools()), true, false, None);
        assert_eq!(url, "http://llamacpp-native-test:8085/v1/chat/completions");
        assert_eq!(body["tools"].as_array().map(Vec::len), Some(1));
        assert_eq!(body["messages"][0]["content"], "hi");
        assert!(body.get("prompt").is_none());
        assert_eq!(body["stream"], true);
        assert_eq!(body["stream_options"]["include_usage"], true);
    }

    #[test]
    fn llamacpp_that_refused_tools_gets_the_prompt_path() {
        let b = llamacpp("http://llamacpp-legacy-test:8085");
        super::super::backend::mark_legacy_completion(&b.url);
        let messages = vec![json!({"role": "user", "content": "hi"})];
        let (url, body) = build_llm_request(&b, &messages, Some(&tools()), false, false, None);
        assert_eq!(url, "http://llamacpp-legacy-test:8085/completion");
        let prompt = body["prompt"].as_str().unwrap();
        assert!(prompt.contains("web_search"), "tools are described in the prompt");
        assert!(prompt.ends_with("Assistant: "));
        assert!(body.get("tools").is_none());
        // And the legacy response shape still parses tool calls out of text.
        let msg = parse_llm_response("llamacpp", &json!({"content": "<tool_call>{\"name\":\"web_search\",\"arguments\":{\"query\":\"x\"}}</tool_call>"}));
        assert_eq!(msg["tool_calls"][0]["function"]["name"], "web_search");
    }
}

#[cfg(test)]
mod max_tokens_default_tests {
    /// Request building and the context budget's output reserve read
    /// `VLLM_MAX_TOKENS` through one helper over one declared default. Two
    /// literal readers with their own fallbacks (4096 vs 8192) is the bug.
    #[test]
    fn vllm_max_tokens_has_a_single_declared_default() {
        let src = include_str!("agent_loop.rs");
        let prod = crate::test_src::own_code(src);
        let key = concat!("\"VLLM", "_MAX_TOKENS\"");
        assert_eq!(
            prod.matches(key).count(),
            1,
            "only `vllm_max_tokens()` may name the key (and carry the fallback)"
        );
        assert!(prod.matches("= vllm_max_tokens()").count() >= 3, "all three call sites use the helper");
        assert_eq!(super::DEFAULT_VLLM_MAX_TOKENS, 4096, "the value docs/reference/env.md documents");
    }
}

#[cfg(test)]
mod cloud_loop_tests {
    use super::*;

    /// PINNED (i83 phase C): a cloud model runs the full loop. Neither
    /// entry point may short-circuit to the single-turn, no-tool
    /// `run_cloud_completion` again — that is what made a one-box install
    /// with only an API key a chatbot instead of an agent.
    #[test]
    fn neither_loop_entry_point_short_circuits_to_the_single_turn_path() {
        let src = include_str!("agent_loop.rs");
        let prod = crate::test_src::own_code(src);
        let sealed = [
            "run_streaming_on", "run_streaming_on_bound", "run_inner", "run_inner_bound",
            "send_llm_with_fallback", "send_cloud_attempt",
        ];
        let mut current: Option<&str> = None;
        let mut seen = std::collections::HashSet::new();
        let mut offenders = Vec::new();
        for (i, line) in prod.lines().enumerate() {
            if let Some(rest) = line.trim_start().strip_prefix("pub(crate) async fn ").or_else(|| line.trim_start().strip_prefix("pub async fn ")).or_else(|| line.trim_start().strip_prefix("async fn ")).or_else(|| line.trim_start().strip_prefix("fn ")) {
                let name = rest.split(['<', '(']).next().unwrap_or("");
                current = sealed.iter().copied().find(|s| *s == name);
                if let Some(f) = current {
                    seen.insert(f);
                }
                continue;
            }
            if let Some(f) = current {
                let code = line.split("//").next().unwrap_or("");
                if code.contains("run_cloud_completion") || code.contains("run_cloud(") {
                    offenders.push(format!("{f} line {}: {}", i + 1, line.trim()));
                }
            }
        }
        assert!(offenders.is_empty(), "the loop short-circuits cloud models:\n{}", offenders.join("\n"));
        assert_eq!(seen.len(), sealed.len(), "the scan covered every entry point: saw {seen:?}");
    }

    fn cloud(backend_type: &str, api_format: &str, url: &str) -> ResolvedBackend {
        ResolvedBackend {
            url: url.to_string(),
            model: "m".to_string(),
            backend_type: backend_type.to_string(),
            api_format: api_format.to_string(),
        }
    }

    fn tools() -> Vec<Value> {
        vec![json!({"type": "function", "function": {"name": "web_search", "description": "search", "parameters": {"type": "object"}}})]
    }

    #[test]
    fn an_anthropic_backend_gets_a_messages_request_with_tools() {
        let b = cloud("cloud-anthropic", "anthropic", super::super::cloud::ANTHROPIC_BASE_URL);
        let messages = vec![json!({"role": "system", "content": "sys"}), json!({"role": "user", "content": "hi"})];
        let (url, body) = build_llm_request(&b, &messages, Some(&tools()), true, true, None);
        assert_eq!(url, "https://api.anthropic.com/v1/messages");
        assert_eq!(body["system"], "sys");
        assert_eq!(body["tools"][0]["name"], "web_search");
        assert_eq!(body["max_tokens"], super::super::cloud::DEFAULT_MAX_TOKENS);
        assert_eq!(body["stream"], true);
        assert!(body.get("thinking").is_none(), "enable_thinking maps to nothing on Anthropic in this phase");
        assert!(body.get("chat_template_kwargs").is_none());
        // And its non-streaming response parses through the shared entry.
        let msg = parse_llm_response("anthropic", &json!({"content": [{"type": "tool_use", "id": "t1", "name": "web_search", "input": {}}], "stop_reason": "tool_use"}));
        assert_eq!(msg["tool_calls"][0]["function"]["name"], "web_search");
    }

    #[test]
    fn cloud_openai_and_gemini_get_plain_chat_completions() {
        let messages = vec![
            json!({"role": "user", "content": "hi"}),
            json!({"role": "tool", "name": "web_search", "content": "r", "tool_call_id": "c1"}),
        ];
        let o = cloud("cloud-openai", "openai", super::super::cloud::OPENAI_BASE_URL);
        let (url, body) = build_llm_request(&o, &messages, Some(&tools()), true, true, None);
        assert_eq!(url, "https://api.openai.com/v1/chat/completions");
        assert!(body.get("chat_template_kwargs").is_none(), "vLLM-only extras stay off a provider");
        assert!(body.get("max_tokens").is_none());
        assert_eq!(body["tools"].as_array().map(Vec::len), Some(1));
        assert_eq!(body["messages"][1], json!({"role": "tool", "content": "r", "tool_call_id": "c1"}));
        let g = cloud("cloud-gemini", "openai", super::super::cloud::GEMINI_BASE_URL);
        let (url, _) = build_llm_request(&g, &messages, None, false, false, None);
        assert_eq!(url, "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions");
        // A node backend is untouched by any of this.
        let v = cloud("vllm", "openai", "https://noo-vllm:8000");
        let (url, body) = build_llm_request(&v, &messages, None, false, false, None);
        assert_eq!(url, "https://noo-vllm:8000/v1/chat/completions");
        assert!(body.get("chat_template_kwargs").is_some());
    }
}

#[cfg(test)]
mod request_size_tests {
    use super::*;

    /// The parts add up to the request: the data frame is counted out of the
    /// last user message, earlier turns are history, tools are separate
    /// (i278 phase A).
    #[test]
    fn the_first_request_is_sized_by_part() {
        let frame = "x".repeat(250);
        let messages = vec![
            json!({"role": "system", "content": "s".repeat(1000)}),
            json!({"role": "user", "content": "earlier question"}),
            json!({"role": "assistant", "content": "earlier answer"}),
            json!({"role": "user", "content": format!("{frame}\n\nask")}),
        ];
        let tools = vec![json!({"type": "function", "function": {"name": "noo_cluster_status", "description": "status", "parameters": {"type": "object"}}})];
        let s = request_size(&messages, &tools, Some(&frame), 12_288);
        assert_eq!(s.system, 1000 * 10 / 25 + 4);
        assert_eq!(s.data, 100);
        assert_eq!(s.system + s.data + s.history + s.prompt, estimate_tokens(&messages));
        assert_eq!(s.history, estimate_tokens(&messages[1..3]));
        assert_eq!((s.tools, s.tool_tokens), (1, estimate_tool_tokens(&tools)));
        assert_eq!(s.total, estimate_tokens(&messages) + s.tool_tokens);
        assert_eq!(s.window, 12_288);
        // No frame, no user message: nothing underflows.
        let bare = request_size(&messages[..1], &[], None, 4096);
        assert_eq!((bare.data, bare.prompt, bare.history), (0, 0, 0));
    }

    #[test]
    fn both_loop_paths_log_the_request_size() {
        let src = include_str!("agent_loop.rs").split("mod request_size_tests").next().unwrap();
        for path in ["\"stream\", &turn_conv);", "\"nonstream\", &turn_conv);"] {
            assert!(src.contains(&format!("log_request_size(&request_size(&session.messages, &tool_schemas, data_frame.as_deref(), max_input).with_frame(&frame_fit), &calib, tier, {path}")), "{path}");
        }
    }
}

#[cfg(test)]
mod frame_budget_tests {
    use super::*;
    use crate::chat_context::{max_input_for, Calibration};
    use crate::coordinator::context::{
        build_data_frame, fit_data_frame, frame_budget, frame_tokens, mark_kb_shown, rag_if_kept, FrameFit, CLUSTER_FRAME_LABEL, CONTINUITY_FRAME_LABEL,
        DATA_BEGIN, KB_FRAME_LABEL, USER_TEXT_MARK,
    };

    const QUESTION: &str = "What is the leave policy?";

    /// Three tools; by the loop's estimate each is 6 + 84 + 52 = 142 tokens, 426 in all.
    fn tools() -> Vec<Value> {
        (0..3)
            .map(|i| json!({"type": "function", "function": {"name": format!("tool_{i}"), "description": "d".repeat(200), "parameters": {"type": "object", "properties": {"q": {"type": "string", "description": "p".repeat(40)}}}}}))
            .collect()
    }

    /// A compact-tier-sized system prompt: 2,670 chars = 1,072 tokens.
    fn system() -> Value {
        json!({"role": "system", "content": "s".repeat(2670)})
    }

    /// Four 320-char chunks (1,295 chars with the `---` breaks), three citations
    /// and two graph lines: 1,408 chars.
    fn kb() -> String {
        let paras: Vec<String> = (1..=4).map(|i| format!("Chunk {i}. {}", "Leave is accrued monthly. ".repeat(12).trim_end())).collect();
        format!(
            "{}\nSources:\n  - Page A\n  - Page B\n  - Page C\nKnowledge graph relationships:\n  - LEAVEGRAPH linked to policy (confidence: 80%)",
            paras.join("\n---\n")
        )
    }

    /// `n` lines of 42 + digits chars.
    fn memory(n: usize) -> String {
        (0..n).map(|i| format!("MEMORYLINE {i} an earlier message about leave")).collect::<Vec<_>>().join("\n")
    }

    /// 12 lines, 433 chars.
    fn video() -> String {
        (0..12).map(|i| format!("VIDEOLINE {i} a clip about the office")).collect::<Vec<_>>().join("\n")
    }

    fn layers<'a>(kb: &'a str, mem: &'a str, vid: &'a str) -> Vec<(&'a str, Option<&'a str>)> {
        vec![(KB_FRAME_LABEL, Some(kb)), ("Memory", Some(mem)), ("Video recall", Some(vid))]
    }

    fn total(messages: &[Value], tool_toks: usize) -> usize {
        estimate_tokens(messages) + tool_toks
    }

    fn count(frame: &str, what: &str) -> usize {
        frame.matches(what).count()
    }

    /// 4,096-token window (fit budget 3,072, under the small-window bound).
    /// Frame as built: 4,654 chars = 1,882 tokens. Budget: room = 3,072 - 426
    /// tools - 1,072 system - 14 question - 64 slack = 1,496, held to 40% =
    /// 1,228. The video layer (450 chars) goes whole, then memory loses lines
    /// from the end until the frame is 1,228 or under; the knowledge base is
    /// untouched, citations and graph lines included.
    #[test]
    fn a_small_window_drops_the_lowest_ranked_items_and_the_prompt_fits() {
        let fit_budget = max_input_for(4096) as usize;
        assert_eq!(fit_budget, 3072);
        let tools = tools();
        let tool_toks = estimate_tool_tokens(&tools);
        assert_eq!(tool_toks, 426);
        let (kb, mem, vid) = (kb(), memory(45), video());
        let l = layers(&kb, &mem, &vid);
        let full = build_data_frame(&l).unwrap();
        assert!(frame_tokens(&full) > 1800, "the observed ~1,900-token frame: {}", frame_tokens(&full));
        let mut messages = vec![system(), json!({"role": "user", "content": QUESTION})];
        assert!(total(&messages, tool_toks) + frame_tokens(&full) > fit_budget, "unbudgeted it overflows");
        let (frame, fit) = attach_budgeted_data(&mut messages, &l, fit_budget, tool_toks, fit_budget, "t");
        assert_eq!(fit.budget, 1228);
        assert_eq!(fit.outcome(), "trimmed");
        assert_eq!(fit.dropped, vec!["Video recall".to_string()]);
        assert_eq!(fit.trimmed, vec!["Memory".to_string()]);
        assert_eq!(fit.kept, vec![KB_FRAME_LABEL.to_string(), "Memory".to_string()]);
        assert!(fit.after <= fit.budget && fit.before > fit.budget, "{fit:?}");
        let frame = frame.expect("kept");
        assert!(!frame.contains("VIDEOLINE"));
        let kept = count(&frame, "MEMORYLINE ");
        assert!((10..=30).contains(&kept), "{kept} memory lines kept");
        assert_eq!(fit.items_dropped, 11 + 45 - kept, "11 video lines before the layer went, then memory lines");
        for i in 0..kept {
            assert!(frame.contains(&format!("MEMORYLINE {i} ")), "the lowest-ranked (last) lines go first: {i}");
        }
        for page in ["Page A", "Page B", "Page C", "LEAVEGRAPH"] {
            assert!(frame.contains(page), "the knowledge base is whole: {page}");
        }
        assert!(total(&messages, tool_toks) <= fit_budget, "{} > {fit_budget}", total(&messages, tool_toks));
        assert_eq!(messages[1]["content"].as_str().unwrap(), format!("{frame}\n\n{USER_TEXT_MARK}\n{QUESTION}"));
    }

    /// Every layer present, one block each (400 chars): they go in the
    /// documented order, knowledge base last. Budget 560 holds the knowledge
    /// base alone (489 tokens) and not it plus the next layer (661).
    #[test]
    fn layers_are_dropped_in_priority_order_and_the_knowledge_base_last() {
        let order = [
            "Known facts about the user",
            CLUSTER_FRAME_LABEL,
            KB_FRAME_LABEL,
            "Memory",
            "Other channels",
            "Video recall",
            CONTINUITY_FRAME_LABEL,
            "Skills written at runtime (evolved)",
            "Companion devices",
        ];
        let texts: Vec<String> = order.iter().map(|l| format!("{l} text {}", "w ".repeat(190))).collect();
        let l: Vec<(&str, Option<&str>)> = order.iter().zip(&texts).map(|(l, t)| (*l, Some(t.as_str()))).collect();
        let (frame, fit) = fit_data_frame(&l, 560);
        assert!(frame.is_some());
        let expected: Vec<String> = [
            "Video recall",
            "Other channels",
            "Companion devices",
            "Skills written at runtime (evolved)",
            "Memory",
            CLUSTER_FRAME_LABEL,
            CONTINUITY_FRAME_LABEL,
            "Known facts about the user",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(fit.dropped, expected);
        assert_eq!(fit.kept, vec![KB_FRAME_LABEL.to_string()]);
        assert!(fit.trimmed.is_empty() && fit.items_dropped == 0, "{fit:?}");
        assert!(fit.after <= 560, "{fit:?}");
    }

    /// Chunks go from the end (the worker puts `---` between them). Citations
    /// are not aligned to chunks, so a cut layer keeps at most the FIRST
    /// title, and only while the first chunk is whole; the graph lines go
    /// with the first cut. For every budget from the floor up.
    #[test]
    fn knowledge_base_chunks_are_cut_from_the_end_and_citations_shrink_to_the_first() {
        let kb = kb();
        let chunk1 = format!("Chunk 1. {}", "Leave is accrued monthly. ".repeat(12).trim_end());
        let l = vec![(KB_FRAME_LABEL, Some(kb.as_str()))];
        let full = frame_tokens(&build_data_frame(&l).unwrap());
        let mut seen = std::collections::BTreeSet::new();
        for budget in 472..=full {
            let (frame, fit) = fit_data_frame(&l, budget);
            let Some(frame) = frame else {
                assert!(fit.dropped_all && fit.after == 0, "{budget}: {fit:?}");
                continue;
            };
            assert!(fit.after <= budget, "{budget}: {fit:?}");
            let k = count(&frame, "Chunk ");
            let titles = ["Page A", "Page B", "Page C"].iter().filter(|p| frame.contains(**p)).count();
            assert!(k >= 1, "the top chunk is always kept: {budget}");
            if k == 4 {
                assert!(titles == 3 && frame.contains("LEAVEGRAPH"), "{budget}");
            } else {
                assert!(!frame.contains("LEAVEGRAPH"), "{budget}");
                if frame.contains(&chunk1) {
                    assert!(titles == 1 && frame.contains("Page A"), "{budget}: the first title beside a whole first chunk");
                } else {
                    assert_eq!(titles, 0, "{budget}: no Sources beside a cut first chunk");
                }
            }
            seen.insert(k);
        }
        assert_eq!(seen.into_iter().collect::<Vec<_>>(), vec![1, 2, 3, 4], "every cut point was exercised");
    }

    /// A chunk with three internal paragraphs is ONE item, and a trimmed
    /// frame never lists a page whose chunks are not all there: Page B and
    /// Page C appear only with all three chunks, Page A only with chunk 1
    /// whole. Full frame ~754 tokens; budgets from the 472 floor.
    #[test]
    fn a_chunk_with_internal_paragraphs_stays_whole_and_sources_never_name_absent_pages() {
        let a = "Leave is accrued monthly. ".repeat(5).trim_end().to_string();
        let a2 = "Leave is accrued monthly. ".repeat(11).trim_end().to_string();
        let text = format!(
            "C1-P1 {a}\n\nC1-P2 {a}\n\nC1-P3 {a}\n---\nC2 {a2}\n---\nC3 {a2}\nSources:\n  - Page A\n  - Page B\n  - Page C"
        );
        let l = vec![(KB_FRAME_LABEL, Some(text.as_str()))];
        let full = frame_tokens(&build_data_frame(&l).unwrap());
        assert!((700..800).contains(&full), "{full}");
        let mut shapes = std::collections::BTreeSet::new();
        for budget in 472..=full {
            let (frame, fit) = fit_data_frame(&l, budget);
            let Some(frame) = frame else {
                assert!(fit.dropped_all, "{budget}: {fit:?}");
                continue;
            };
            assert!(fit.after <= budget, "{budget}: {fit:?}");
            let (c1, c2, c3) = (frame.contains("C1-P3"), frame.contains("C2 "), frame.contains("C3 "));
            assert!(!c2 || c1, "{budget}: chunks go from the end");
            assert!(!c3 || c2, "{budget}");
            for (page, whole) in [("Page A", c1), ("Page B", c3), ("Page C", c3)] {
                assert!(!frame.contains(page) || whole, "{budget}: {page} listed but its text is absent");
            }
            shapes.insert((c1, c2, c3));
        }
        assert!(shapes.contains(&(true, true, true)) && shapes.contains(&(true, false, false)), "{shapes:?}");
    }

    /// The small-window bound is the REAL input budget (3,072 for a 4,096
    /// window), whatever the calibration ratio does to the fit budget: at
    /// ratios 0.4 and 0.3 the fit budgets are about 7,680 and 10,240 (under
    /// and over 8,192) and both are capped at 40% of themselves. A 16,384
    /// window (real 12,288) is uncapped at both: room only, fit - 482 (404
    /// system + 14 question + 64 slack).
    #[test]
    fn the_small_window_bound_is_judged_on_the_real_budget_at_any_calibration() {
        let bare = [json!({"role": "system", "content": "s".repeat(1000)}), json!({"role": "user", "content": QUESTION})];
        for ratio in [0.4, 0.3] {
            let calib = Calibration { ratio, samples: 3 };
            let small = max_input_for(4096) as usize;
            let fit = calib.estimate_budget(small as u64) as usize;
            assert!((7679..=7680).contains(&fit) || (10239..=10240).contains(&fit), "{ratio}: {fit}");
            assert_eq!(frame_budget(&bare, fit, 0, small), fit * 40 / 100, "{ratio}: capped");
            let large = max_input_for(16384) as usize;
            let fit = calib.estimate_budget(large as u64) as usize;
            assert!(fit > 30_000, "{ratio}: {fit}");
            assert_eq!(frame_budget(&bare, fit, 0, large), fit - 482, "{ratio}: uncapped");
        }
    }

    /// 8 chunks of 320 chars joined by `---`, 2 citations, budget 900: 4
    /// chunks are 880 tokens, 5 are 1,014. The citations shrink to the first.
    #[test]
    fn a_long_answer_loses_whole_chunks_from_the_end() {
        let long = format!(
            "{}\nSources:\n  - Page A\n  - Page B",
            (1..=8).map(|i| format!("Chunk {i}. {}", "Leave is accrued monthly. ".repeat(12).trim_end())).collect::<Vec<_>>().join("\n---\n")
        );
        let l = vec![(KB_FRAME_LABEL, Some(long.as_str()))];
        let (frame, fit) = fit_data_frame(&l, 900);
        let frame = frame.expect("a useful body remains");
        assert_eq!(fit.outcome(), "trimmed");
        assert_eq!((fit.trimmed.clone(), fit.items_dropped), (vec![KB_FRAME_LABEL.to_string()], 4));
        assert!(fit.after <= 900, "{fit:?}");
        assert_eq!(count(&frame, "Chunk "), 4);
        assert!(frame.contains("Chunk 1.") && !frame.contains("Chunk 5."));
        assert!(frame.contains("Page A") && !frame.contains("Page B"), "only the first title survives a cut");
        assert!(frame.contains("the rest was left out"));
        let body = frame.split(&format!("[{KB_FRAME_LABEL}]\n")).nth(1).unwrap().split("\n[...").next().unwrap();
        assert_eq!(body, body.trim_end(), "no stray whitespace before the note");
        for p in body.split("\n---\n") {
            assert!(p.starts_with("Chunk ") && p.ends_with("monthly."), "a whole chunk, never mid-sentence: {p:?}");
        }
    }

    /// With no paragraph or line break to cut at, the cut lands at the end of
    /// a sentence. Frame 956 tokens against 700: the item is cut to ~850 chars.
    #[test]
    fn a_single_paragraph_is_cut_at_a_sentence_end() {
        let one = format!("Chunk 1. {}", "Leave is accrued monthly. ".repeat(60));
        let l = vec![(KB_FRAME_LABEL, Some(one.as_str()))];
        let (frame, fit) = fit_data_frame(&l, 700);
        let frame = frame.expect("a useful body remains");
        assert_eq!(fit.trimmed, vec![KB_FRAME_LABEL.to_string()]);
        assert!(fit.after <= 700, "{fit:?}");
        let body = frame.split(&format!("[{KB_FRAME_LABEL}]\n")).nth(1).unwrap().split("\n[...").next().unwrap();
        assert!(body.starts_with("Chunk 1. Leave") && body.ends_with("accrued monthly."), "{body:?}");
        assert!(body.len() < one.len());
    }

    /// A last item with no boundary of any kind is still cut, never the
    /// whole frame: at whitespace when it has some, else on a character edge.
    #[test]
    fn an_item_with_no_sentence_boundary_is_cut_at_whitespace_or_a_char_edge() {
        let words = "word ".repeat(600);
        let l = vec![(KB_FRAME_LABEL, Some(words.as_str()))];
        let (frame, fit) = fit_data_frame(&l, 700);
        let frame = frame.expect("cut, not dropped");
        assert!(fit.after <= 700 && fit.trimmed == vec![KB_FRAME_LABEL.to_string()], "{fit:?}");
        let body = frame.split(&format!("[{KB_FRAME_LABEL}]\n")).nth(1).unwrap().split("\n[...").next().unwrap();
        assert!(body.len() > 100 && body.split(' ').all(|w| w == "word"), "no partial word: {body:?}");
        for block in ["abcdefghij".repeat(300), "\u{e9}".repeat(1500)] {
            let l = vec![(KB_FRAME_LABEL, Some(block.as_str()))];
            let (frame, fit) = fit_data_frame(&l, 700);
            let frame = frame.expect("cut on a character edge, not dropped");
            assert!(fit.after <= 700 && !fit.dropped_all, "{fit:?}");
            let body = frame.split(&format!("[{KB_FRAME_LABEL}]\n")).nth(1).unwrap().split("\n[...").next().unwrap();
            assert!(body.len() > 100 && body.len() < block.len() && block.starts_with(body), "{}", body.len());
        }
    }

    /// 16,384-token window (fit budget 12,288, over the small-window bound):
    /// a ~6,550-token frame, more than 40% of the budget, is sent byte for
    /// byte. Room = 12,288 - 426 - 1,072 - 14 - 64 = 10,712.
    #[test]
    fn a_large_window_sends_a_big_frame_untouched() {
        let fit_budget = max_input_for(16384) as usize;
        assert_eq!(fit_budget, 12288);
        let tools = tools();
        let tool_toks = estimate_tool_tokens(&tools);
        let (kb, mem, vid) = (kb(), memory(300), video());
        let l = layers(&kb, &mem, &vid);
        let built = build_data_frame(&l).unwrap();
        assert!((6000..8000).contains(&frame_tokens(&built)) && frame_tokens(&built) > fit_budget * 40 / 100, "{}", frame_tokens(&built));
        let mut messages = vec![system(), json!({"role": "user", "content": QUESTION})];
        let (frame, fit) = attach_budgeted_data(&mut messages, &l, fit_budget, tool_toks, fit_budget, "t");
        assert_eq!(fit.budget, 10712);
        assert_eq!(fit.outcome(), "untouched");
        assert_eq!(fit.before, fit.after);
        assert_eq!(frame.as_deref(), Some(built.as_str()));
        assert_eq!(messages[1]["content"].as_str().unwrap(), format!("{built}\n\n{USER_TEXT_MARK}\n{QUESTION}"));
    }

    /// The budget's numbers, pinned. System 1,000 chars = 404, question 14.
    #[test]
    fn the_frame_budget_is_pinned_by_value() {
        let sys = json!({"role": "system", "content": "s".repeat(1000)});
        let q = json!({"role": "user", "content": QUESTION});
        let hist = [json!({"role": "user", "content": "h".repeat(1000)}), json!({"role": "assistant", "content": "a".repeat(1000)})];
        let bare = [sys.clone(), q.clone()];
        let with_history = [sys.clone(), hist[0].clone(), hist[1].clone(), q.clone()];
        // History is 808 but only 25% of 3,000 = 750 is reserved:
        // 3,000 - 1,500 tools - 404 - 14 - 750 - 64 slack = 268.
        assert_eq!(frame_budget(&with_history, 3000, 1500, 3000), 268);
        // No history: 3,000 - 1,500 - 404 - 14 - 64 = 1,018, under the 40% cap of 1,200.
        assert_eq!(frame_budget(&bare, 3000, 1500, 3000), 1018);
        // Small history is reserved in full: 808 < 25% of 6,000 = 1,500.
        // room = 6,000 - 404 - 14 - 808 - 64 = 4,710, held to 40% = 2,400.
        assert_eq!(frame_budget(&with_history, 6000, 0, 6000), 2400);
        // Just under the bound the 40% cap applies (3,276); at it, it does not.
        assert_eq!(frame_budget(&bare, 8191, 0, 8191), 3276);
        assert_eq!(frame_budget(&bare, 8192, 0, 8192), 8192 - 404 - 14 - 64);
        assert_eq!(frame_budget(&bare, 9000, 0, 9000), 8518);
    }

    /// Nothing useful fits: the frame is dropped with a reason, the question
    /// is intact, and a turn whose instructions and question fit is not
    /// refused. System 1,000 chars = 404, question 14, no tools: room =
    /// 1,100 - 404 - 14 - 64 = 618, cap 440; the header and markers cost 322
    /// and the floor is 322 + 150 = 472.
    #[test]
    fn a_window_with_no_room_drops_the_frame_and_does_not_refuse() {
        let fit_budget = 1100;
        let mut messages = vec![json!({"role": "system", "content": "s".repeat(1000)}), json!({"role": "user", "content": QUESTION})];
        let (kb, mem, vid) = (kb(), memory(45), video());
        let l = layers(&kb, &mem, &vid);
        let (frame, fit) = attach_budgeted_data(&mut messages, &l, fit_budget, 0, fit_budget, "t");
        assert!(frame.is_none());
        assert_eq!(fit.budget, 440);
        assert_eq!((fit.outcome(), fit.reason, fit.after), ("dropped", "below_minimum", 0), "{fit:?}");
        assert!(fit.before > 0 && fit.kept.is_empty() && fit.dropped.len() == 3);
        assert_eq!(messages[1]["content"].as_str().unwrap(), QUESTION, "the question is untouched");
        let need = instructions_estimate(&messages, QUESTION, 0, 0);
        assert_eq!(need, 404 + 14);
        let window = TurnWindow { ctx: Some(1500), max_input: fit_budget };
        assert_eq!(window_refusal_ctx(&window, false, need, Calibration::default()), None);
    }

    /// The refusal check counts the frame that will be sent.
    #[test]
    fn the_does_not_fit_estimate_includes_the_frame() {
        let msgs = [json!({"role": "system", "content": "s".repeat(250)})];
        let bare = instructions_estimate(&msgs, "q", 7, 0);
        assert_eq!(bare, 104 + 4 + 7);
        assert_eq!(instructions_estimate(&msgs, "q", 7, 500), bare + 500);
        let small = turn_window(None, Some(4096), 16384, 4096);
        let fresh = Calibration::default();
        assert_eq!(window_refusal_ctx(&small, false, bare, fresh), None);
        assert_eq!(window_refusal_ctx(&small, false, instructions_estimate(&msgs, "q", 7, 20_000), fresh), Some(4096));
        let src = crate::test_src::own_code(include_str!("agent_loop.rs"));
        assert_eq!(src.matches("data_frame.as_deref().map_or(0, super::context::frame_tokens)), calib)").count(), 2, "both loops pass the frame");
    }

    /// Five turns (user 11 tokens, answer 242) are 1,265 tokens of history,
    /// 25% of 3,072 = 768 reserved: budget 3,072 - 426 - 1,072 - 14 - 768 - 64
    /// = 728. The small frame (342 tokens) leaves 3,072 - 342 - 426 = 2,304
    /// for messages beside it and 2,351 are there: the two oldest messages
    /// (11 + 242) are shed BEFORE the frame is attached and outlined into it
    /// (frame ~427 tokens, total ~2,951). A later re-fit changes nothing and
    /// the frame stays in the last user message.
    #[test]
    fn history_makes_room_is_outlined_and_a_refit_keeps_the_budget() {
        let fit_budget = max_input_for(4096) as usize;
        let tools = tools();
        let tool_toks = estimate_tool_tokens(&tools);
        let mut messages = vec![system()];
        for i in 0..5 {
            messages.push(json!({"role": "user", "content": format!("earlier question {i}")}));
            messages.push(json!({"role": "assistant", "content": format!("earlier answer {i} {}", "a".repeat(580))}));
        }
        messages.push(json!({"role": "user", "content": QUESTION}));
        assert_eq!(frame_budget(&messages, fit_budget, tool_toks, fit_budget), 728);
        assert!(total(&messages, tool_toks) <= fit_budget);
        let small = "Chunk 1. Leave is accrued monthly.";
        let l = vec![(KB_FRAME_LABEL, Some(small))];
        let (frame, fit) = attach_budgeted_data(&mut messages, &l, fit_budget, tool_toks, fit_budget, "t");
        let frame = frame.expect("attached");
        assert!(fit.after <= fit.budget, "{fit:?}");
        assert!(frame.contains("messages dropped from context") && frame.contains(&format!("[{CONTINUITY_FRAME_LABEL}]")), "{frame}");
        assert!(total(&messages, tool_toks) <= fit_budget, "{} > {fit_budget}", total(&messages, tool_toks));
        assert_eq!(messages.len(), 1 + 8 + 1, "the two oldest messages were shed: system, 8 left, the question");
        let before = messages.clone();
        assert!(fit_context_window(&mut messages, fit_budget, tool_toks).is_empty(), "the re-fit has nothing left to shed");
        assert_eq!(messages, before);
        let last = messages.last().unwrap()["content"].as_str().unwrap();
        assert!(last.starts_with(DATA_BEGIN) && last.ends_with(QUESTION), "the frame stays in the last user message");
    }

    /// The persona says the knowledge base is "already shown" only while the
    /// frame still carries it.
    #[test]
    fn the_kb_shown_note_follows_whether_the_knowledge_base_survived() {
        let kb = kb();
        let l = vec![(KB_FRAME_LABEL, Some(kb.as_str()))];
        let persona = || vec![json!({"role": "system", "content": "persona"})];
        let (frame, fit) = fit_data_frame(&l, 5000);
        let mut m = persona();
        mark_kb_shown(&mut m, frame.as_deref(), rag_if_kept(&fit, Some(&kb)));
        assert_ne!(m[0]["content"], "persona", "shown: the note is added");
        let (frame, fit) = fit_data_frame(&l, 100);
        assert!(frame.is_none() && rag_if_kept(&fit, Some(&kb)).is_none());
        let mut m = persona();
        mark_kb_shown(&mut m, frame.as_deref(), rag_if_kept(&fit, Some(&kb)));
        assert_eq!(m[0]["content"], "persona", "dropped: the persona is unchanged");
        // A frame that kept only another layer is not a knowledge-base frame either.
        let both = vec![(KB_FRAME_LABEL, None), ("Memory", Some("a fact"))];
        let (frame, fit) = fit_data_frame(&both, 5000);
        let mut m = persona();
        mark_kb_shown(&mut m, frame.as_deref(), rag_if_kept(&fit, None));
        assert_eq!(m[0]["content"], "persona");
    }

    /// Both loops go through the budgeted attach and log what it did.
    #[test]
    fn both_loops_budget_the_frame_and_log_it() {
        let own = crate::test_src::own_code(include_str!("agent_loop.rs"));
        assert_eq!(own.matches("= attach_budgeted_data(").count(), 2);
        assert_eq!(own.matches(".with_frame(&frame_fit)").count(), 2);
        assert_eq!(own.matches("super::context::rag_if_kept(&frame_fit, rag_ctx.as_deref())").count(), 2);
        let helper = crate::test_src::fn_body(&own, "fn attach_budgeted_data(");
        assert!(helper.contains("fit_context_window(messages, fit_budget.saturating_sub(fit.after), tool_tokens)"), "{helper}");
        assert!(helper.contains("frame_budget(messages, fit_budget, tool_tokens, max_input)"));
        let log = crate::test_src::fn_body(&own, "fn log_frame_fit(");
        for field in ["before_tokens", "after_tokens", "budget_tokens", "reason", "items_dropped", "\"retrieved_data_budgeted\""] {
            assert!(log.contains(field), "{field}");
        }
        let line = crate::test_src::fn_body(&own, "fn log_request_size(");
        assert!(line.contains("data_before") && line.contains("data_outcome"));
        let mut fit = FrameFit::default();
        assert_eq!(request_size(&[json!({"role": "user", "content": "q"})], &[], None, 4096).with_frame(&fit).data_outcome, "none");
        fit.before = 900;
        fit.dropped_all = true;
        assert_eq!(request_size(&[json!({"role": "user", "content": "q"})], &[], None, 4096).with_frame(&fit).data_outcome, "dropped");
    }
}

#[cfg(test)]
mod unreadable_stream_tests {
    use super::unreadable_stream;

    #[test]
    fn a_body_with_nothing_readable_is_an_error_not_an_empty_answer() {
        let why = unreadable_stream(0, "  {\"message\":{\"content\":\"hi\"}}\n", false).expect("an error");
        assert!(why.contains("nothing this gateway can read") && why.contains("message"), "{why}");
        assert_eq!(unreadable_stream(1, "data: {}", false), None, "an event was read");
        assert_eq!(unreadable_stream(0, " \n ", false), None, "an empty body is the empty-answer path, as before");
        assert_eq!(unreadable_stream(0, "junk", true), None, "a cut, the deadline or a provider error already said why");
    }
}

#[cfg(test)]
mod recall_metadata_tests {
    use super::*;
    use crate::coordinator::context::RecallStatus;

    fn result_with(recall: Option<RecallStatus>) -> CoordinatorResult {
        CoordinatorResult {
            response: "hi".into(),
            model: "m".into(),
            backend: "b".into(),
            node: None,
            iterations: 1,
            tool_calls: vec![],
            elapsed_secs: 1.0,
            usage: UsageStats::default(),
            recall,
        }
    }

    /// A skipped recall reaches the console: the `done` frame names it and
    /// why, so an answer given without memory is never silent.
    #[test]
    fn a_skipped_recall_is_on_the_done_frame_with_its_reason() {
        let r = result_with(Some(RecallStatus::Skipped { reason: "embedder not ready (timed out after 15 s)".into() }));
        let f = done_frame(&r, &r.usage);
        assert_eq!(f["recall"], json!({"status": "skipped", "reason": "embedder not ready (timed out after 15 s)"}), "{f}");
    }

    #[test]
    fn an_ok_recall_is_on_the_done_frame_with_its_hits() {
        let r = result_with(Some(RecallStatus::Ok { hits: 2 }));
        let f = done_frame(&r, &r.usage);
        assert_eq!(f["recall"], json!({"status": "ok", "hits": 2}), "{f}");
        assert_eq!(f["iterations"], json!(1));
    }

    /// No recall ran (no history was dropped): no `recall` key at all,
    /// and the rest of the frame is unchanged.
    #[test]
    fn no_recall_no_key() {
        let r = result_with(None);
        let f = done_frame(&r, &r.usage);
        assert!(f.get("recall").is_none(), "{f}");
        assert_eq!(f["engine"], json!("rust"));
    }

    /// The result crosses the harness rail (post-hooks) as JSON: the field
    /// survives a round trip and an older peer's body without it still reads.
    #[test]
    fn the_result_round_trips_with_and_without_recall() {
        let r = result_with(Some(RecallStatus::Skipped { reason: "x".into() }));
        let back: CoordinatorResult = serde_json::from_value(serde_json::to_value(&r).unwrap()).unwrap();
        assert_eq!(back, r);
        let mut old = serde_json::to_value(result_with(None)).unwrap();
        assert!(old.get("recall").is_none(), "{old}");
        old.as_object_mut().unwrap().remove("recall");
        let back: CoordinatorResult = serde_json::from_value(old).unwrap();
        assert_eq!(back.recall, None);
    }

    /// Both loops carry the recall layer's status onto the result and the
    /// stream sends it on `done`: the loop itself has no runtime fake, so
    /// the wiring is pinned at the source.
    #[test]
    fn both_loops_report_what_recall_did() {
        let code = crate::test_src::own_code(include_str!("agent_loop.rs"));
        assert_eq!(code.matches("recall_status = Some(recall.status);").count(), 2, "both loops record the status");
        assert_eq!(code.matches("recall: recall_status,").count(), 2, "both loops put it on the result");
        assert_eq!(code.matches("metadata[\"recall\"] = json!(r);").count(), 2, "both loops save it with the message");
        assert_eq!(code.matches("send_event(\"done\", done_frame(&result, &usage))").count(), 1, "the stream sends it on done");
    }
}

#[cfg(test)]
mod num_ctx_tests {
    use super::*;

    fn backend(backend_type: &str, api_format: &str, url: &str) -> ResolvedBackend {
        ResolvedBackend { url: url.to_string(), model: "gemma4:e2b".to_string(), backend_type: backend_type.to_string(), api_format: api_format.to_string() }
    }

    fn hi() -> Vec<Value> {
        vec![json!({"role": "user", "content": "hi"})]
    }

    /// i802: an Ollama dialled natively gets the decided context on /api/chat.
    #[test]
    fn a_native_ollama_body_carries_the_decided_context() {
        let b = backend("ollama", "ollama", "http://ollama-ctx-test:11434");
        let (url, body) = build_llm_request(&b, &hi(), None, true, false, Some(16384));
        assert_eq!(url, "http://ollama-ctx-test:11434/api/chat");
        assert_eq!(body["options"]["num_ctx"], json!(16384), "{body}");
        let (_, none) = build_llm_request(&b, &hi(), None, true, false, None);
        assert!(none.get("options").is_none(), "nothing decided: nothing stamped: {none}");
    }

    /// The turn after a tool call, to a directly dialled Ollama: the
    /// replayed call's `arguments` go as an object. As OpenAI's string,
    /// Ollama refused the whole request with a 400 ("Value looks like
    /// object, but can't find closing '}' symbol"), shown raw to the person
    /// (the one-box WSL2 cell, 0.6.25-rc.1).
    #[test]
    fn a_direct_ollama_gets_tool_call_arguments_as_an_object() {
        let b = backend("ollama", "ollama", "http://ollama-ctx-test:11434");
        let messages = vec![
            json!({"role": "user", "content": "what do my docs say"}),
            json!({"role": "assistant", "content": "", "tool_calls": [
                {"id": "c1", "type": "function", "function": {"name": "noo_rag_query", "arguments": "{\"query\":\"docs\"}"}},
                {"id": "c2", "type": "function", "function": {"name": "noo_rag_query", "arguments": "{\"query\": \"unclosed"}},
            ]}),
            json!({"role": "tool", "name": "noo_rag_query", "tool_call_id": "c1", "content": "r"}),
        ];
        let (_, body) = build_llm_request(&b, &messages, None, false, false, None);
        let calls = &body["messages"][1]["tool_calls"];
        assert_eq!(calls[0]["function"]["arguments"], json!({"query": "docs"}), "{body}");
        assert_eq!(calls[1]["function"]["arguments"], json!({}), "a broken argument string becomes an empty object: {body}");
        assert_eq!(body["messages"][2]["tool_name"], "noo_rag_query", "{body}");
        assert_eq!(body["messages"][0], messages[0], "other messages travel as they were");
        assert_eq!(body["messages"][2]["tool_call_id"], "c1");
    }

    /// An Ollama behind its node agent speaks the OpenAI wire; the agent
    /// forwards `options` to its translator.
    #[test]
    fn an_ollama_behind_its_agent_carries_it_on_the_openai_wire() {
        let b = backend("ollama", "openai", "https://198.51.100.7:8081");
        let (url, body) = build_llm_request(&b, &hi(), None, true, false, Some(8192));
        assert_eq!(url, "https://198.51.100.7:8081/v1/chat/completions");
        assert_eq!(body["options"]["num_ctx"], json!(8192), "{body}");
    }

    /// vLLM, llama.cpp and the cloud never get `options`, whatever is passed.
    #[test]
    fn no_other_engine_gets_options() {
        for b in [
            backend("vllm", "openai", "https://noo-vllm:8000"),
            backend("llamacpp", "llamacpp", "http://llamacpp-ctx-test:8085"),
            backend("cloud-openai", "openai", super::super::cloud::OPENAI_BASE_URL),
            backend("cloud-anthropic", "anthropic", super::super::cloud::ANTHROPIC_BASE_URL),
        ] {
            let (_, body) = build_llm_request(&b, &hi(), None, true, false, Some(16384));
            assert!(body.get("options").is_none(), "{} got options: {body}", b.backend_type);
        }
    }

    /// The loop asks the runtime per attempt (a failover may land on another
    /// node) and hands the answer to the builder.
    #[test]
    fn the_loop_resolves_the_context_per_attempt_and_passes_it_in() {
        let own = crate::test_src::own_code(include_str!("agent_loop.rs"));
        let f = crate::test_src::fn_body(&own, "async fn send_llm_with_fallback<");
        let ask = f.find("let num_ctx = rt.chat_num_ctx(backend).await;").expect("asks the runtime");
        let build = f.find("build_llm_request(backend, messages, tools, stream, enable_thinking, num_ctx)").expect("passes it in");
        let send = f.find(".json(&body)").expect("sends the body");
        assert!(ask < build && build < send, "{f}");
    }
}

#[cfg(test)]
mod window_tests {
    use super::*;
    use crate::chat_context::Calibration;

    /// i802 A: the window is the backend's own context less its reserve
    /// (a quarter, at most 4,096); the operator's override still wins; with
    /// nothing known the old global window stands.
    #[test]
    fn the_window_is_the_backends_own_context_less_its_reserve() {
        assert_eq!(turn_window(None, Some(4096), 16384, 4096), TurnWindow { ctx: Some(4096), max_input: 3072 });
        assert_eq!(turn_window(None, Some(32768), 16384, 4096).max_input, 28_672);
        assert_eq!(turn_window(None, Some(8192), 16384, 4096).max_input, 6144);
        assert_eq!(turn_window(None, None, 16384, 4096), TurnWindow { ctx: None, max_input: 12_288 }, "today's global value");
        assert_eq!(turn_window(None, None, 2048, 4096).max_input, 2048, "never below the old floor");
        assert_eq!(turn_window(Some(6000), Some(4096), 16384, 4096), TurnWindow { ctx: Some(4096), max_input: 6000 }, "the override wins");
    }

    /// The request's answer never exceeds the reserve: a larger cap is
    /// lowered, an Ollama gets num_predict, a vLLM body without max_tokens
    /// keeps it absent (the server sizes it from the real prompt).
    #[test]
    fn the_answer_stays_within_the_reserve() {
        let mut vllm = json!({"model": "m", "messages": [], "max_tokens": 4096});
        cap_output_to_reserve(&mut vllm, 1024, false);
        assert_eq!(vllm["max_tokens"], json!(1024));
        let mut open = json!({"model": "m", "messages": []});
        cap_output_to_reserve(&mut open, 1024, false);
        assert!(open.get("max_tokens").is_none() && open.get("options").is_none(), "{open}");
        let mut small = json!({"model": "m", "messages": [], "max_tokens": 300});
        cap_output_to_reserve(&mut small, 1024, false);
        assert_eq!(small["max_tokens"], json!(300), "a smaller cap stands");
        let mut ollama = json!({"model": "m", "messages": [], "options": {"num_ctx": 4096}});
        cap_output_to_reserve(&mut ollama, 1024, true);
        assert_eq!(ollama["options"], json!({"num_ctx": 4096, "num_predict": 1024}));
        let mut caller = json!({"model": "m", "messages": [], "options": {"num_predict": 200}});
        cap_output_to_reserve(&mut caller, 1024, true);
        assert_eq!(caller["options"]["num_predict"], json!(200), "the caller's smaller value stands");
        let mut unbounded = json!({"model": "m", "messages": [], "options": {"num_predict": -1}});
        cap_output_to_reserve(&mut unbounded, 1024, true);
        assert_eq!(unbounded["options"]["num_predict"], json!(1024), "Ollama's unbounded -1 is bounded");
        let mut completion = json!({"prompt": "p", "n_predict": 4096});
        cap_output_to_reserve(&mut completion, 1024, false);
        assert_eq!(completion["n_predict"], json!(1024));
    }

    #[test]
    fn the_tier_is_compact_only_for_a_known_small_window() {
        assert_eq!(prompt_tier(&turn_window(None, Some(4096), 16384, 4096)), WindowTier::Compact);
        assert_eq!(prompt_tier(&turn_window(None, Some(16384), 16384, 4096)), WindowTier::Full);
        assert_eq!(prompt_tier(&turn_window(Some(3000), None, 16384, 4096)), WindowTier::Full, "an unknown context is never guessed small");
    }

    /// Step 5: instructions and the question that cannot fit are refused with
    /// one line; an uncalibrated box is judged at the most favourable ratio
    /// measured, so it is not refused on its high raw estimate.
    #[test]
    fn a_turn_whose_instructions_cannot_fit_is_refused_with_one_line() {
        let small = turn_window(None, Some(4096), 16384, 4096);
        let fresh = Calibration::default();
        assert_eq!(window_refusal_ctx(&small, false, 20_000, fresh), Some(4096), "20,000 x 0.22 = 4,400 > 3,072");
        assert_eq!(window_refusal_ctx(&small, false, 10_000, fresh), None, "might fit: sent, and judged after");
        let learned = Calibration { ratio: 0.5, samples: 3 };
        assert_eq!(window_refusal_ctx(&small, false, 10_000, learned), Some(4096), "5,000 > 3,072 by the trusted ratio");
        assert_eq!(window_refusal_ctx(&small, true, 20_000, fresh), None, "the operator's override is never second-guessed");
        let unknown = turn_window(None, None, 16384, 4096);
        assert_eq!(window_refusal_ctx(&unknown, false, 90_000, fresh), None, "never refused on the global guess");
        let line = too_small_line("gemma4:e2b", "fa-box", 4096, "ollama");
        assert!(line.starts_with("gemma4:e2b on fa-box runs a 4096-token context, too small for its instructions and this question."), "{line}");
        // `noo models switch` defaults to vLLM: on an Ollama box the line
        // must name the backend, or the command switches the wrong one.
        assert!(line.ends_with("noo models switch <model> --backend ollama") && !line.contains('\n'), "{line}");
        assert!(too_small_line("m", "n", 4096, "vllm").ends_with("noo models switch <model> --backend vllm"));
        let no_verb = too_small_line("m", "n", 4096, "llamacpp");
        assert!(!no_verb.contains("noo models") && no_verb.ends_with("pick a model with a larger one"), "{no_verb}");
        let need = instructions_estimate(&[json!({"role": "system", "content": "s".repeat(250)}), json!({"role": "assistant", "content": "a".repeat(999)})], "q", 7, 0);
        assert_eq!(need, (100 + 4) + 4 + 7, "system, the question and the tools; never history");
    }

    #[test]
    fn the_done_frame_carries_the_cut_and_the_worst_cut_is_kept() {
        let mut usage = UsageStats::default();
        let r = CoordinatorResult {
            response: "hi".into(),
            model: "m".into(),
            backend: "ollama".into(),
            node: None,
            iterations: 1,
            tool_calls: vec![],
            elapsed_secs: 1.0,
            usage: UsageStats::default(),
            recall: None,
        };
        let f = done_frame(&r, &usage);
        assert!(f.get("truncated").is_none() && f.get("truncation").is_none(), "{f}");
        usage.truncated = Some(Truncation { sent_estimate: 8800, evaluated: 2051, context: 4096 });
        let f = done_frame(&r, &usage);
        assert_eq!(f["truncated"], json!(true));
        assert_eq!(f["truncation"], json!({"sent_estimate": 8800, "evaluated": 2051, "context": 4096}));
        let a = Truncation { sent_estimate: 8800, evaluated: 2051, context: 4096 };
        let b = Truncation { sent_estimate: 20_000, evaluated: 2051, context: 4096 };
        assert_eq!(a.worse(b), b);
        assert_eq!(b.worse(a), b);
        let back: UsageStats = serde_json::from_value(json!({"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2, "total_tool_calls": 0, "total_latency_ms": 5})).unwrap();
        assert_eq!(back.truncated, None, "an older peer's usage still reads");
    }

    /// i802 PR-2 step 3: after a tool result the last message is the result,
    /// so the old exemption ("the last message") let the person's question be
    /// shortened. A question over 1,000 chars now survives a forced trim.
    #[test]
    fn a_tool_result_turn_keeps_the_question_intact() {
        let question = format!("Please read this log and tell me what failed: {} -- what failed first?", "line ok; ".repeat(160));
        assert!(question.chars().count() > 1000);
        let mut messages = vec![
            json!({"role": "system", "content": "persona"}),
            json!({"role": "user", "content": question}),
            json!({"role": "assistant", "content": "", "tool_calls": [{"id": "c1", "function": {"name": "noo_logs_search", "arguments": "{}"}}]}),
            json!({"role": "tool", "tool_call_id": "c1", "content": "r".repeat(20_000)}),
        ];
        fit_context_window(&mut messages, 1024, 0);
        assert_eq!(messages[1]["content"], json!(question), "the question is never shortened");
        assert!(messages[3]["content"].as_str().unwrap().chars().count() < 600, "the tool result is what gives");
    }

    /// A long agentic turn pushes the question past the 24-message tail: it
    /// is still never dropped, and stays first after the system message.
    #[test]
    fn a_long_agentic_turn_never_drops_the_question() {
        let mut messages = vec![json!({"role": "system", "content": "persona"}), json!({"role": "user", "content": "what is wrong with the cluster?"})];
        for i in 0..30 {
            messages.push(json!({"role": "assistant", "content": format!("step {i}")}));
            messages.push(json!({"role": "tool", "tool_call_id": format!("c{i}"), "content": "x".repeat(300)}));
        }
        let dropped = fit_context_window(&mut messages, 1024, 0);
        assert!(!dropped.is_empty(), "the budget forced drops");
        assert!(dropped.iter().all(|m| m["role"] != "user"), "{dropped:?}");
        assert_eq!(messages[1]["content"], json!("what is wrong with the cluster?"));
    }

    #[test]
    fn a_nudge_is_not_the_question() {
        let m = vec![
            json!({"role": "user", "content": "the question"}),
            json!({"role": "assistant", "content": "x"}),
            json!({"role": "user", "content": format!("{NUDGE_PREFIX}write the answer")}),
        ];
        assert_eq!(latest_question(&m), Some(0));
        assert_eq!(latest_question(&m[1..2]), None);
    }

    /// Both loops fit to the calibrated budget of the backend's own window,
    /// refuse before the first call, and judge every prompt count but a
    /// cut stream's (an error already); the send path caps the answer.
    #[test]
    fn both_loops_fit_judge_and_refuse() {
        let own = crate::test_src::own_code(include_str!("agent_loop.rs"));
        assert_eq!(own.matches("let window = turn_window(rt.max_context_tokens(), backend_ctx, global_len, out_reserve);").count(), 2);
        assert_eq!(own.matches("let fit_budget = calib.estimate_budget(max_input as u64) as usize;").count(), 2);
        assert_eq!(own.matches("fit_context_window(&mut session.messages, fit_budget, tool_toks)").count(), 4, "first fit and re-fit, both loops");
        assert_eq!(own.matches("fit_context_window(&mut session.messages, max_input").count(), 0);
        assert_eq!(own.matches("if let Some(line) = window_refusal.take() \u{7b}").count(), 2);
        assert_eq!(own.matches("let (evaluated_before, sent_estimate) =").count(), 2);
        let judged = own.matches("let evaluated = u64::from(usage.prompt_tokens.saturating_sub(evaluated_before));").count();
        assert_eq!(own.matches("judge_call(rt, &mut usage, &backend, sent_estimate, evaluated, call_prefill_ms, &turn_conv).await;").count(), judged);
        let added = own.matches("usage.prompt_tokens += ").count();
        assert_eq!((added, judged), (5, 3), "a new prompt-count site must be judged");
        let stream = crate::test_src::fn_body(&own, "async fn run_streaming_on_bound<");
        let refuse = stream.find("if let Some(line) = window_refusal.take() \u{7b}").expect("refuses");
        let send = stream.find("send_llm_with_fallback(").expect("sends");
        assert!(refuse < send, "refused before the first call");
        let f = crate::test_src::fn_body(&own, "async fn send_llm_with_fallback<");
        let build = f.find("build_llm_request(backend, messages, tools, stream, enable_thinking, num_ctx)").expect("builds");
        let cap = f.find("cap_output_to_reserve(&mut body, crate::chat_context::reserve_for(ctx)").expect("caps");
        let out = f.find(".json(&body)").expect("sends");
        assert!(build < cap && cap < out, "{f}");
        let judge = crate::test_src::fn_body(&own, "async fn judge_call<");
        assert!(judge.contains("CallRead::Cut if ollama =>") && judge.contains("note_backend_cut("), "only an Ollama is judged: {judge}");
        assert!(judge.contains("CallRead::Whole =>") && judge.contains("crate::chat_context::learn("), "{judge}");
    }

    #[test]
    fn the_logged_conversation_id_is_bounded_and_plain() {
        // Ids a turn really sends are logged as sent.
        assert_eq!(log_conversation_id("cf-0123456789abcdef0123456789abcdef"), "cf-0123456789abcdef0123456789abcdef");
        assert_eq!(log_conversation_id("3f2504e0-4f89-11d3-9a0c-0305e82c3301"), "3f2504e0-4f89-11d3-9a0c-0305e82c3301");
        // Over-long: cut at the bound.
        let long = "a".repeat(10_000);
        assert_eq!(log_conversation_id(&long).chars().count(), LOG_CONVERSATION_ID_MAX);
        // Control characters, quotes, spaces and `=`: never reach the line.
        assert_eq!(log_conversation_id("x\n\r\t\"y\" z=1\u{1b}[0m"), "x____y__z_1__0m");
        assert!(log_conversation_id("é✓\0").chars().all(|c| c == '_'));
    }

    /// A log reader attributes a turn's lines to one chat by the turn's
    /// conversation id: every `backend_call`, `context_injected`,
    /// `coordinator.kb_tool_deferred` and `loop.*` event names it. Reads each
    /// `tracing::...!(...)` call whole, so a field on another event's line
    /// does not count.
    #[test]
    fn turn_log_lines_carry_the_conversation_id() {
        let own = crate::test_src::own_code(include_str!("agent_loop.rs"));
        let mut seen = std::collections::BTreeMap::<&str, usize>::new();
        for level in ["info", "warn"] {
            let open = format!("tracing::{level}!(");
            for (at, _) in own.match_indices(open.as_str()) {
                let rest = &own[at + open.len()..];
                let (mut depth, mut in_str, mut esc, mut end) = (1usize, false, false, None);
                for (i, c) in rest.char_indices() {
                    if in_str {
                        match (esc, c) {
                            (true, _) => esc = false,
                            (false, '\\') => esc = true,
                            (false, '"') => in_str = false,
                            _ => {}
                        }
                        continue;
                    }
                    match c {
                        '"' => in_str = true,
                        '(' => depth += 1,
                        ')' => {
                            depth -= 1;
                            if depth == 0 {
                                end = Some(i);
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                let call = &rest[..end.expect("a tracing call closes")];
                for name in ["\"backend_call\"", "\"context_injected\"", "\"request_size\"", "\"coordinator.kb_tool_deferred\"", "\"loop."] {
                    if call.contains(name) {
                        *seen.entry(name).or_default() += 1;
                        assert!(call.contains("conversation_id"), "{name} without the conversation id: {call}");
                    }
                }
            }
        }
        // Counts, so a renamed event or a moved emitter fails instead of passing empty.
        assert_eq!(seen.get("\"backend_call\"").copied(), Some(1), "{seen:?}");
        assert_eq!(seen.get("\"context_injected\"").copied(), Some(1), "{seen:?}");
        assert_eq!(seen.get("\"request_size\"").copied(), Some(1), "{seen:?}");
        assert_eq!(seen.get("\"coordinator.kb_tool_deferred\"").copied(), Some(3), "{seen:?}");
        assert!(seen.get("\"loop.").copied().unwrap_or(0) >= 16, "{seen:?}");
    }

    /// The cut alert is one per backend per day, and a node harness may raise
    /// it (the gateway re-authors it from the kind).
    #[test]
    fn the_cut_alert_is_daily_and_allowed_on_the_rail() {
        let a = backend_cut_alert("http://box:11434", "evidence");
        assert_eq!(a.kind, BACKEND_CUT_ALERT_KIND);
        assert_eq!((a.target.as_str(), a.detail.as_str()), ("http://box:11434", "evidence"));
        assert!(!a.summary.contains("evidence"), "the summary is fixed");
        const { assert!(BACKEND_CUT_ALERT_COOLDOWN_SECS == 86_400) };
        let rail = crate::test_src::own_code(include_str!("../routes/harness.rs"));
        assert!(rail.contains("\u{7d} else if kind == crate::coordinator::BACKEND_CUT_ALERT_KIND \u{7b}"), "the rail allows it");
        assert!(rail.contains("crate::coordinator::backend_cut_alert(&target, message)"), "and re-authors it");
    }
}

#[cfg(test)]
mod tier_tools_tests {
    use super::*;

    fn schema(name: &str) -> Value {
        json!({"type": "function", "function": {"name": name, "parameters": {}}})
    }

    /// A Compact turn keeps only the compact core tools out of CORE_TOOLS,
    /// and every tool a keyword group added; a Full turn keeps everything.
    #[test]
    fn a_compact_turn_keeps_its_core_tools_and_the_groups_tools() {
        let extra_core = CORE_TOOLS.iter().find(|t| !super::super::context::core_tools_for(WindowTier::Compact).contains(t)).expect("a core tool Compact leaves out");
        let all = vec![schema("noo_rag_query"), schema("noo_tool_search"), schema(extra_core), schema("noo_job_submit_not_core")];
        let names = |v: Vec<Value>| v.iter().map(|s| s["function"]["name"].as_str().unwrap().to_string()).collect::<Vec<_>>();
        let compact = names(tier_tools(all.clone(), WindowTier::Compact));
        assert!(compact.contains(&"noo_rag_query".to_string()) && compact.contains(&"noo_tool_search".to_string()), "{compact:?}");
        assert!(!compact.contains(&extra_core.to_string()), "a core tool outside the compact set is dropped: {compact:?}");
        assert!(compact.contains(&"noo_job_submit_not_core".to_string()), "a group's tool stays: {compact:?}");
        assert_eq!(tier_tools(all.clone(), WindowTier::Full).len(), all.len());
    }
}

/// The 0.6.26 roll's chat 502 (17:01:09Z): a tunnel lost before the
/// node's head is the backend being down for a moment. The coordinator's
/// model call reads the door's marker before it consumes the body, lets it
/// through the non-retryable bail, and names it in the failover alert. The
/// rule itself is tested in tunnel_door; this holds the wiring by source.
#[cfg(test)]
mod tunnel_lost_wiring {
    #[test]
    fn the_model_call_retries_the_doors_pre_head_loss() {
        let code = crate::test_src::own_code(include_str!("agent_loop.rs"));
        let send = crate::test_src::fn_body(&code, "async fn send_llm_with_fallback<");
        let marker = send.find("let door_lost = crate::tunnel_door::lost_before_head(status.as_u16(), resp.headers());").expect("the marker is read");
        let body = send.find("let err_body = resp.text().await").expect("the body is read");
        assert!(marker < body, "the headers are read before the body consumes the response");
        assert!(send.contains("if restart.is_none() && !door_lost && !is_retryable_llm_http_error(status.as_u16(), &err_body) {"), "the loss passes the bail");
        assert!(send.contains("(the tunnel to the node dropped before the answer)"), "the alert says what happened");
    }
}

/// Option B, gateway half (node_restart): the coordinator's side.
#[cfg(test)]
mod node_restart_wiring {
    use super::*;

    fn cut(cut: Option<&str>, deadline_hit: bool) -> StreamedResponse {
        StreamedResponse {
            content: "half".into(),
            reasoning: String::new(),
            tool_calls_json: vec![],
            finish_reason: String::new(),
            prompt_tokens: 0,
            completion_tokens: 0,
            total_tokens: 0,
            prefill_ms: None,
            cut: cut.map(str::to_string),
            restart: None,
            deadline_hit,
        }
    }

    /// Read `frames` as a node's streamed answer that ends cleanly.
    async fn collected(frames: &[&str]) -> StreamedResponse {
        let body: String = frames.iter().map(|f| format!("data: {f}\n\n")).collect();
        let resp = reqwest::Response::from(axum::http::Response::new(body));
        collect_streaming_response(resp, Instant::now(), Instant::now() + Duration::from_secs(30)).await.expect("read")
    }

    const HALF: &str = r#"{"choices":[{"index":0,"delta":{"content":"half"}}]}"#;
    const REST: &str = r#"{"choices":[{"index":0,"delta":{"content":" more"},"finish_reason":"stop"}]}"#;

    /// The node agent's stop cut the call and said so, and the stream then
    /// ended cleanly: a cut to send again, with the wait it gave, and nothing
    /// after the event is read.
    #[tokio::test]
    async fn a_restart_event_then_a_clean_end_is_a_cut_with_its_wait() {
        let event = r#"{"error":{"code":"node_restarting","message":"m","retry_after":3,"status":503,"type":"node_agent_proxy_error"}}"#;
        for frames in [vec![HALF, event, "[DONE]"], vec![event, "[DONE]"], vec![HALF, event, REST]] {
            let s = collected(&frames).await;
            assert_eq!(s.restart, Some(Duration::from_secs(3)), "{frames:?}");
            assert!(s.cut.as_deref().is_some_and(|c| c.contains("the node agent is restarting")), "{:?}", s.cut);
            assert!(!s.deadline_hit && !s.content.contains("more"), "{:?}", s.content);
            let now = Instant::now();
            assert!(resend_whole_after_cut(&s, false, now, now + Duration::from_secs(60)), "sent again, not returned");
        }
    }

    /// No event, or another error frame: read as before, no cut.
    #[tokio::test]
    async fn no_other_frame_is_a_cut() {
        let other = r#"{"error":{"code":"backend_error","message":"node_restarting","status":502,"type":"node_agent_proxy_error"}}"#;
        for frames in [vec![HALF, REST, "[DONE]"], vec![HALF, other, REST, "[DONE]"]] {
            let s = collected(&frames).await;
            assert_eq!((s.cut, s.restart, s.deadline_hit), (None, None, false), "{frames:?}");
            assert_eq!((s.content.as_str(), s.finish_reason.as_str()), ("half more", "stop"));
        }
    }

    /// One call's waits add up to at most MAX_WAIT, never pass the turn's
    /// end, and take a place among the node's waiters.
    #[tokio::test(start_paused = true)]
    async fn a_restart_wait_is_bounded_in_all_by_the_turn_and_by_the_nodes_places() {
        use crate::node_restart::{try_wait, MAX_WAIT, MAX_WAITERS_PER_NODE};
        let url = "https://restart-wait.test:8081";
        let far = Instant::now() + Duration::from_secs(3600);
        let mut waited = Duration::ZERO;
        let t0 = tokio::time::Instant::now();
        assert!(wait_out_restart(url, Duration::from_secs(20), &mut waited, far).await);
        assert!(wait_out_restart(url, Duration::from_secs(20), &mut waited, far).await, "the 10 s that are left");
        assert_eq!(waited, MAX_WAIT);
        assert!(t0.elapsed() >= MAX_WAIT && t0.elapsed() < MAX_WAIT + Duration::from_secs(1), "{:?}", t0.elapsed());
        assert!(!wait_out_restart(url, Duration::from_secs(1), &mut waited, far).await, "nothing left");

        let mut fresh = Duration::ZERO;
        assert!(!wait_out_restart(url, Duration::from_secs(5), &mut fresh, Instant::now()).await, "the turn is over");
        let places: Vec<_> = (0..MAX_WAITERS_PER_NODE).filter_map(|_| try_wait(url)).collect();
        assert_eq!(places.len(), MAX_WAITERS_PER_NODE, "the waits gave their places back");
        assert!(!wait_out_restart(url, Duration::from_secs(5), &mut fresh, far).await, "no place");
        assert_eq!(fresh, Duration::ZERO);
    }

    /// The non-streaming loop sends a cut answer again whole, once, inside
    /// the turn: never an answer that ended, never after the deadline,
    /// never twice.
    #[test]
    fn a_cut_answer_is_sent_again_whole_once_inside_the_turn() {
        let now = Instant::now();
        let later = now + std::time::Duration::from_secs(60);
        assert!(resend_whole_after_cut(&cut(Some("the stream broke"), false), false, now, later));
        assert!(!resend_whole_after_cut(&cut(Some("the stream broke"), false), true, now, later), "never twice");
        assert!(!resend_whole_after_cut(&cut(None, false), false, now, later), "an answer that ended");
        assert!(!resend_whole_after_cut(&cut(None, true), false, now, later), "the turn's deadline");
        assert!(!resend_whole_after_cut(&cut(Some("x"), false), false, later, now), "past the turn");
    }

    /// The wiring, by source: only the non-streaming loop marks its calls
    /// and re-sends a cut answer; the streaming loop (the console sees its
    /// tokens) never does; a node's restart refusal is read before the body,
    /// passes the final-error bail, and with nowhere else to go is waited
    /// out under the per-node bound; desired-config advertises it.
    #[test]
    fn the_marker_the_wait_and_the_feature_are_wired() {
        let code = crate::test_src::own_code(include_str!("agent_loop.rs"));
        let send = crate::test_src::fn_body(&code, "async fn send_llm_with_fallback<");
        assert!(send.contains("let req = if resend_whole { req.header(crate::node_restart::RESEND_HEADER, crate::node_restart::RESEND_WHOLE) } else { req };"));
        let restart = send.find("restart = crate::node_restart::restart_wait(status.as_u16(), &headers, &err_body);").expect("read");
        let headers = send.find("let headers = resp.headers().clone();").expect("headers kept");
        assert!(headers < restart);
        assert!(send.contains("if restart.is_none() && !door_lost && !is_retryable_llm_http_error(status.as_u16(), &err_body) {"), "past the bail");
        let wait = &send[send.find("if let Some(wait) = restart.filter(|_| !usable) {").expect("the wait")..];
        for step in ["wait_out_restart(&failed_url, wait, &mut restart_waited, until).await", "failed_urls.retain(|u| u != &failed_url);", "continue;"] {
            assert!(wait.contains(step), "{step}");
        }
        let bounded = crate::test_src::fn_body(&code, "async fn wait_out_restart(");
        for step in ["crate::node_restart::MAX_WAIT.saturating_sub(*waited)", "crate::node_restart::try_wait(url)"] {
            assert!(bounded.contains(step), "{step}");
        }
        assert_eq!(code.matches("None::<(&crate::websocket::NullSink, &mut Option<Value>)>, true,").count(), 2, "the non-streaming loop's call and its re-send are marked");
        assert!(code.contains("Some((writer, &mut routed_frame)), false,"), "the streaming loop is not");
        assert!(code.contains("if resend_whole_after_cut(&s, resent, Instant::now(), ends_at) {"), "the non-streaming loop re-sends a cut answer");
        let cluster = crate::test_src::own_code(include_str!("../routes/cluster.rs"));
        let dc = crate::test_src::fn_body(&cluster, "async fn desired_config_get(");
        assert!(dc.contains("\"gateway_features\": [crate::node_restart::FEATURE, "), "the agent learns it may refuse with node_restarting");
    }
}

#[cfg(test)]
mod bounded_tool_tests {
    use super::*;

    fn call() -> crate::tools::ToolCall {
        crate::tools::ToolCall { id: "c1".into(), name: "slow_tool".into(), arguments: serde_json::json!({}) }
    }

    /// i1178a: a tool that never finishes is told to the model as a failed
    /// call within the bound, instead of holding the turn in silence. On a
    /// capped route the bound is the tool timeout even when the turn has
    /// longer left.
    #[tokio::test(start_paused = true)]
    async fn a_tool_that_does_not_finish_becomes_a_failed_call() {
        let budget = super::super::route_budget::RouteBudget::new(Duration::from_secs(240));
        let r = super::super::route_budget::scope(
            budget,
            bounded_tool(&call(), Instant::now() + Duration::from_secs(600), "c1", async {
                tokio::time::sleep(Duration::from_secs(100_000)).await;
                unreachable!("the bound must end it")
            }),
        )
        .await;
        assert!(!r.success);
        let e = r.error.expect("an error the model reads");
        assert!(e.contains(&format!("{}s", crate::tools::tool_timeout().as_secs())), "{e}");
        assert_eq!((r.name.as_str(), r.tool_call_id.as_str()), ("slow_tool", "c1"));
    }

    /// A tool that finishes is returned as it is.
    #[tokio::test(start_paused = true)]
    async fn a_tool_that_finishes_is_untouched() {
        let done = crate::tools::ToolResult { name: "t".into(), tool_call_id: "c1".into(), success: true, output: "ok".into(), error: None };
        let r = bounded_tool(&call(), Instant::now() + Duration::from_secs(600), "c1", async move { done }).await;
        assert!(r.success && r.output == "ok");
    }
}
