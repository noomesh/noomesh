// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Running conversation summary generation, shard tagging, and
//! post-response temporal extraction.

use anyhow::Result;
use serde_json::{json, Value};

use crate::session;
use crate::state::AppState;

#[allow(unused_imports)]
use super::*;

const SUMMARY_TURN_INTERVAL: u32 = 10;

const SUMMARY_MIN_MESSAGES: usize = 8;

/// Fetch the stored running summary for this conversation (if any).
/// Stored in noo_conversations.metadata.running_summary.
pub(super) async fn fetch_running_summary(db: &sqlx::PgPool, conversation_id: &str) -> Option<String> {
    let row: Result<Option<(Value,)>, _> = sqlx::query_as(
        "SELECT metadata FROM noo_conversations WHERE id = $1::uuid"
    )
    .bind(conversation_id)
    .fetch_optional(db)
    .await;

    let (metadata,) = row.ok()??;
    let summary = metadata.get("running_summary").and_then(|s| s.as_str())?;
    if summary.is_empty() { None } else { Some(summary.to_string()) }
}

/// Get the last turn number the summary was generated at.
async fn fetch_last_summary_turn(db: &sqlx::PgPool, conversation_id: &str) -> u32 {
    let row: Result<Option<(Value,)>, _> = sqlx::query_as(
        "SELECT metadata FROM noo_conversations WHERE id = $1::uuid"
    )
    .bind(conversation_id)
    .fetch_optional(db)
    .await;

    row.ok()
        .flatten()
        .and_then(|(m,)| m.get("last_summary_turn").and_then(|v| v.as_u64()).map(|v| v as u32))
        .unwrap_or(0)
}

/// Decide whether the running summary should be regenerated for this conversation.
/// Triggered every SUMMARY_TURN_INTERVAL turns once the conversation has enough messages.
pub(super) async fn should_regenerate_summary(db: &sqlx::PgPool, conversation_id: &str, current_turn: u32) -> bool {
    if current_turn < SUMMARY_MIN_MESSAGES as u32 {
        return false;
    }
    let last = fetch_last_summary_turn(db, conversation_id).await;
    (current_turn - last) >= SUMMARY_TURN_INTERVAL
}

/// Generate and persist a rolling summary of the conversation.
/// Fire-and-forget — runs in background, doesn't block the current turn.
/// Called after each turn when should_regenerate_summary returns true.
///
/// Uses a direct HTTP call to the configured local vLLM (no backend resolution)
/// so the spawned task only needs a cloneable PgPool — not AppState.
pub(super) async fn generate_running_summary(
    db: sqlx::PgPool,
    vllm_url: String,
    vllm_model: String,
    conversation_id: String,
    current_turn: u32,
    num_ctx: Option<u64>,
) {
    let history = match session::load_session(&db, &conversation_id, 40).await {
        Ok(h) => h,
        Err(e) => {
            tracing::debug!(error = %e, "summary_history_load_failed");
            return;
        }
    };
    if history.is_empty() {
        return;
    }

    let prior_summary = fetch_running_summary(&db, &conversation_id).await
        .unwrap_or_else(|| "(none)".to_string());

    let mut transcript = String::new();
    for msg in &history {
        let role = msg.get("role").and_then(|r| r.as_str()).unwrap_or("?");
        let content = msg.get("content").and_then(|c| c.as_str()).unwrap_or("");
        let preview: String = content.chars().take(400).collect();
        transcript.push_str(&format!("\n{role}: {preview}\n"));
    }

    let system_prompt = format!(
        "You are a conversation summarizer. Produce a concise 2-3 paragraph summary \
         preserving: key topics, user goals, decisions made, and pivots. \
         Focus on what a future turn would need to pick up the thread.\n\n\
         Prior summary:\n{prior_summary}\n\n\
         New conversation transcript:\n{transcript}"
    );

    let mut body = json!({
        "model": vllm_model,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": "Produce the summary now."}
        ],
        "max_tokens": 1024,
        "stream": false,
    });
    // `Some` only for an Ollama (the caller resolved it for this backend):
    // the turn's own context, so the summary never reloads the model (i802).
    crate::chat_context::stamp_opt(&mut body, num_ctx);

    // Through the one door for backend calls: a node agent gets its
    // credential and the target node (i1174).
    let url = format!("{vllm_url}/v1/chat/completions");
    let _call = super::classes::OpenCall::open(&vllm_url, "");
    let resp = match crate::node_link::backend_request(reqwest::Method::POST, &url, "").json(&body).send().await {
        Ok(r) if r.status().is_success() => r,
        Ok(r) => {
            tracing::debug!(status = %r.status(), "summary_llm_non_2xx");
            return;
        }
        Err(e) => {
            tracing::debug!(error = %e, "summary_llm_request_failed");
            return;
        }
    };

    // A reply that cannot be read is said, never a silent skip (i460).
    let resp_json = match crate::upstream_body::json_2xx(resp, "the summary model").await {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = %e, "summary_llm_reply_unreadable; the summary is not updated");
            return;
        }
    };

    let summary_text = resp_json.get("choices")
        .and_then(|c| c.as_array())
        .and_then(|arr| arr.first())
        .and_then(|c| c.get("message"))
        .and_then(|m| m.get("content"))
        .and_then(|c| c.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let summary_text = strip_think_blocks(&summary_text);

    if summary_text.is_empty() {
        return;
    }

    let meta = json!({
        "running_summary": summary_text,
        "last_summary_turn": current_turn,
    });
    if let Err(e) = session::update_conversation_metadata(&db, &conversation_id, &meta).await {
        tracing::debug!(error = %e, "summary_persist_failed");
    } else {
        tracing::info!(
            conversation_id = conversation_id,
            turn = current_turn,
            summary_len = summary_text.len(),
            "running_summary_updated"
        );
    }
}

// ═══════════════════════════════════════════════════════════════
// Shard key tracking (for future distributed Postgres routing)
// ═══════════════════════════════════════════════════════════════

/// Get the shard key for this node. Each node owns conversations
/// tagged with its shard_key, enabling future distributed routing.
/// Priority: config.cluster.shard_key > NOO_SHARD_KEY env > NODE_ID env > "default"
fn get_shard_key(state: &AppState) -> String {
    state.config.cluster.shard_key.clone()
        .or_else(|| std::env::var("NOO_SHARD_KEY").ok())
        .or_else(|| std::env::var("NODE_ID").ok())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "default".to_string())
}

/// Tag this conversation with the current node's shard_key.
/// Idempotent — only writes if no shard_key is set yet.
pub(super) async fn tag_conversation_shard(state: &AppState, conversation_id: &str) {
    let shard_key = get_shard_key(state);
    // Only set if not already set (first-write-wins so conversations
    // don't get reassigned between nodes)
    let _ = sqlx::query(
        "UPDATE noo_conversations \
         SET metadata = metadata || jsonb_build_object('shard_key', $2::text) \
         WHERE id = $1::uuid \
           AND (metadata->>'shard_key') IS NULL"
    )
    .bind(conversation_id)
    .bind(&shard_key)
    .execute(&state.db)
    .await;
}

/// Fire-and-forget: publish to NATS for the temporal extractor to process
/// the user prompt + assistant response. Background extraction populates
/// the temporal graph for Layer D recall on future turns.
///
/// Two NATS publishes (one per role) so the LLM extracts triples per
/// message author cleanly.
pub(super) async fn fire_temporal_extraction(
    state: &AppState,
    conversation_id: &str,
    user_message: &str,
    assistant_response: &str,
    user_id: Option<&str>,
) {
    if user_message.trim().is_empty() && assistant_response.trim().is_empty() {
        return;
    }
    // The extractor stamps this org on every entity it writes but the agent's
    // own (i435): project state is read back with a strict org match, so an
    // unstamped project reaches no one. `None` (no caller, a team with no
    // org) is stamped 'default' by the extractor. A database error is NOT
    // `None`: stamping a guessed org could put one org's project state in
    // another's, so the turn is not extracted and the reason is logged.
    let org_id = match crate::temporal_graph::resolve_org(&state.db, user_id).await {
        Ok(org) => org,
        Err(e) => {
            tracing::warn!(
                error = %e,
                conversation_id,
                "temporal_extraction_skipped_org_unreadable"
            );
            return;
        }
    };

    for payload in temporal_extract_payloads(
        conversation_id,
        user_message,
        assistant_response,
        user_id,
        org_id.as_deref(),
    ) {
        crate::worker_client::publish_fire_and_forget_metered(
            state.nats.clone(),
            state.db.clone(),
            "worker.temporal.extract",
            payload,
            state.metrics.clone(),
        );
    }
}

/// One `worker.temporal.extract` request per non-empty message (the user's,
/// then the assistant's, cleaned of think blocks by the caller), each
/// carrying the requester's org for the extractor to stamp (i435).
fn temporal_extract_payloads(
    conversation_id: &str,
    user_message: &str,
    assistant_response: &str,
    user_id: Option<&str>,
    org_id: Option<&str>,
) -> Vec<Value> {
    [("user", user_message), ("assistant", assistant_response)]
        .into_iter()
        .filter(|(_, text)| !text.trim().is_empty())
        .map(|(author, text)| {
            json!({
                "conversation_id": conversation_id,
                "author": author,
                "message_text": text,
                "user_id": user_id,
                "org_id": org_id,
            })
        })
        .collect()
}

#[cfg(test)]
mod temporal_extract_payload_tests {
    use super::temporal_extract_payloads;

    #[test]
    fn every_message_carries_the_requesters_org() {
        let p = temporal_extract_payloads("c1", "we chose rustls", "noted", Some("ada"), Some("acme"));
        assert_eq!(p.len(), 2);
        assert_eq!(p[0]["author"], "user");
        assert_eq!(p[1]["author"], "assistant");
        for m in &p {
            assert_eq!(m["org_id"], "acme");
            assert_eq!(m["user_id"], "ada");
            assert_eq!(m["conversation_id"], "c1");
        }
    }

    #[test]
    fn an_unresolved_org_is_sent_as_null() {
        let p = temporal_extract_payloads("c1", "hello", "", None, None);
        assert_eq!(p.len(), 1, "an empty assistant reply is not extracted");
        assert!(p[0]["org_id"].is_null());
        assert_eq!(p[0]["message_text"], "hello");
    }
}

#[cfg(test)]
mod num_ctx_tests {
    /// i802: the running summary goes to the turn's own model at the turn's
    /// own context (resolved by the runtime before the spawn), stamped on
    /// the body before it is sent, so a summary never reloads the model.
    #[test]
    fn the_summary_body_is_stamped_before_it_is_sent() {
        let own = crate::test_src::own_code(include_str!("summary.rs"));
        let f = crate::test_src::fn_body(&own, "pub(super) async fn generate_running_summary(");
        let stamp = f.find("crate::chat_context::stamp_opt(&mut body, num_ctx);").expect("stamps");
        let send = f.find(".json(&body)").expect("sends");
        assert!(stamp < send, "{f}");
        let rt = crate::test_src::own_code(include_str!("runtime.rs"));
        let m = crate::test_src::fn_body(&rt, "async fn maybe_regenerate_summary(&self, conversation_id: &str, backend: &ResolvedBackend, current_turn: u32) {");
        assert!(m.contains("crate::chat_context::num_ctx_for(self.state, &backend.backend_type, &backend.url, &backend.model).await"), "{m}");
        assert!(m.contains("generate_running_summary(db, url, model, conv_id, current_turn, num_ctx)"), "{m}");
        let ask = crate::test_src::fn_body(&rt, "async fn chat_num_ctx(&self, backend: &ResolvedBackend)");
        assert!(ask.contains("crate::chat_context::num_ctx_for(self.state, &backend.backend_type, &backend.url, &backend.model).await"), "the loop's runtime resolves: {ask}");
    }
}
