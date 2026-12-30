// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! The remote runtime: the agent loop's view of the
//! cluster from a process that is NOT the gateway.
//!
//! Every [`HarnessRuntime`] method becomes one [`HarnessOp`] posted to
//! `POST {gateway}/api/harness/call` under the turn's harness token. The
//! gateway runs the op through its own in-process runtime and answers;
//! this side only serialises and deserialises. There is no database pool,
//! no bus client, no Redis here — a node-hosted harness holds the model
//! endpoint, the gateway URL, and a token good for one conversation.
//!
//! Degradation matches the in-process runtime: a context layer that
//! cannot be fetched is `None` and the turn proceeds without it; a
//! side effect that fails is logged and dropped. Session load is the
//! exception — losing history silently is worse than failing the turn,
//! so a failed load surfaces as an error the caller sees.
//!
//! `cache_session` is a no-op: the per-process LRU is the gateway's, and
//! the ownership key is claimed on the gateway side by the
//! `session_load` op, so two processes never serve one conversation from
//! stale copies.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Result};
use serde_json::Value;

use crate::session::Session;
use crate::tools::{ToolCall, ToolResult};

use super::backend::ResolvedBackend;
use super::rail::HarnessOp;
use super::runtime::HarnessRuntime;
use super::CoordinatorResult;

/// How long a single rail call may take. Tool execution can legitimately
/// wait on an approval (up to `NOO_EXEC_APPROVAL_TIMEOUT_SECS`, max 3600),
/// so this is generous; every other op returns in well under a second.
const RAIL_TIMEOUT: Duration = Duration::from_secs(3700);

pub struct RemoteRuntime {
    gateway: String,
    token: String,
    client: reqwest::Client,
    metrics: Arc<crate::metrics::MetricsState>,
    /// Loaded once from the `config` op; the loop asks for these
    /// synchronously.
    max_context_tokens: Option<u32>,
    max_session_messages: usize,
    /// The prompt-skill registry and runbooks, as the gateway shipped them
    /// at connect: selection is the same pure scoring the gateway runs.
    skills: crate::prompt_skills::SkillRegistry,
    runbooks: Vec<(String, String)>,
    /// The model endpoint this harness was placed next to (phase C). When
    /// set, backend resolution never asks the gateway: the harness is
    /// configured to point at ONE endpoint, and a failure there is the
    /// turn's failure — the gateway's fallback runs at dispatch, not here.
    pinned: Option<ResolvedBackend>,
}

impl RemoteRuntime {
    /// Connect to `gateway` (scheme + host + port, no path) with the turn's
    /// harness token, and fetch the loop's configuration once. `client`
    /// carries the cluster CA (`crate::tls::cluster_client()` on a node
    /// with `NOO_TLS_CA` set).
    pub async fn connect(gateway: &str, token: &str, client: reqwest::Client) -> Result<Self> {
        let mut rt = Self {
            gateway: gateway.trim_end_matches('/').to_string(),
            token: token.to_string(),
            client,
            metrics: Arc::new(crate::metrics::MetricsState::new()),
            max_context_tokens: None,
            max_session_messages: 100,
            skills: crate::prompt_skills::SkillRegistry::default(),
            runbooks: Vec::new(),
            pinned: None,
        };
        let cfg = rt.call(HarnessOp::Config).await?;
        rt.max_context_tokens = cfg.get("max_context_tokens").and_then(|v| v.as_u64()).map(|v| v as u32);
        rt.max_session_messages = cfg.get("max_session_messages").and_then(|v| v.as_u64()).unwrap_or(100) as usize;
        // The catalogs: a gateway that cannot ship them (an older one, a
        // transient failure) leaves the loop without those two layers, as
        // before — logged, not fatal.
        match rt.call(HarnessOp::Catalogs).await {
            Ok(v) => {
                let skills: Vec<crate::prompt_skills::PromptSkill> = Self::field(&v, "skills").unwrap_or_default();
                let runbooks: Vec<(String, String)> = Self::field(&v, "runbooks").unwrap_or_default();
                tracing::info!(skills = skills.len(), runbooks = runbooks.len(), "harness: catalogs received");
                rt.skills = crate::prompt_skills::SkillRegistry::from_skills(skills);
                rt.runbooks = runbooks;
            }
            Err(e) => tracing::warn!(error = %e, "harness: no catalogs from the gateway; skills and runbooks layers off"),
        }
        Ok(rt)
    }

    /// Point every turn at `backend` instead of asking the gateway.
    pub fn pin_backend(mut self, backend: ResolvedBackend) -> Self {
        self.pinned = Some(backend);
        self
    }

    /// Report what a foreign loop's model calls used (i83 E1b): the wire
    /// translator's totals, posted as the `usage` op. The gateway records
    /// them as this token's user on this token's node; `kind` is the
    /// harness kind (`copilot`, `claude-code`, ...). An error is the
    /// caller's to log — the turn's answer does not depend on it.
    pub async fn report_usage(
        &self,
        totals: &crate::harness::translator::UsageTotals,
        model: &str,
        kind: &str,
        task_id: Option<&str>,
    ) -> Result<()> {
        self.call(HarnessOp::Usage {
            prompt_tokens: totals.prompt_tokens,
            completion_tokens: totals.completion_tokens,
            total_tokens: totals.total_tokens,
            calls: totals.calls,
            model: model.to_string(),
            kind: kind.to_string(),
            task_id: task_id.map(str::to_string),
        })
        .await
        .map(|_| ())
    }

    /// `budget_check`: the token switch, asked of the gateway — a runner on
    /// a node never reads the database.
    pub async fn budget_check(&self, task_id: &str) -> Result<crate::task_budget::BudgetCheck> {
        let v = self.call(HarnessOp::BudgetCheck { task_id: task_id.to_string() }).await?;
        serde_json::from_value(v).map_err(|e| anyhow!("harness rail: budget_check: {e}"))
    }

    /// `task_ask`: a loop's question to its owner.
    pub async fn task_ask(&self, task_id: &str, question: &str) -> Result<()> {
        self.call(HarnessOp::TaskAsk { task_id: task_id.to_string(), question: question.to_string() }).await.map(|_| ())
    }

    /// One rail call. Non-2xx and non-JSON answers are errors; the body's
    /// `error` field, when the gateway sent one, is the message.
    pub async fn call(&self, op: HarnessOp) -> Result<Value> {
        rail_post(&self.client, &self.gateway, &self.token, op).await
    }

    async fn text(&self, op: HarnessOp) -> Option<String> {
        match self.call(op).await {
            Ok(v) => v.get("text").and_then(|t| t.as_str()).map(str::to_string),
            Err(e) => {
                tracing::warn!(error = %e, "harness rail: context layer unavailable");
                None
            }
        }
    }

    /// A side effect nothing in this turn reads back (tool-call records,
    /// retrieval feedback, skill usage, post-response hooks, the shard tag,
    /// temporal extraction, the running summary, operator alerts): sent on
    /// its own task, so neither the loop nor the harness's published result
    /// waits on its round trip (speed review 2026-11-11: up to 9 awaited
    /// rail calls per turn, 2 more per tool call). The turn's harness token
    /// is a JWT good for the deadline + 60 s, so a side effect still in
    /// flight after the result is published is authenticated. A harness
    /// stopping mid-flight may drop one, as an error here always could.
    async fn fire(&self, op: HarnessOp) {
        let (client, gateway, token) = (self.client.clone(), self.gateway.clone(), self.token.clone());
        tokio::spawn(async move {
            if let Err(e) = rail_post(&client, &gateway, &token, op).await {
                tracing::warn!(error = %e, "harness rail: side effect dropped");
            }
        });
    }

    /// A side effect the turn still waits for: the pre-inference hooks run
    /// BEFORE the model call, and an add-on's hook may count on having run.
    async fn fire_awaited(&self, op: HarnessOp) {
        if let Err(e) = self.call(op).await {
            tracing::warn!(error = %e, "harness rail: side effect dropped");
        }
    }

    fn field<T: serde::de::DeserializeOwned>(v: &Value, key: &str) -> Result<T> {
        let inner = v.get(key).ok_or_else(|| anyhow!("harness rail: reply lacks {key:?}"))?;
        serde_json::from_value(inner.clone()).map_err(|e| anyhow!("harness rail: {key}: {e}"))
    }
}

impl super::runtime::TaskRuntime for RemoteRuntime {
    async fn checkpoint(&mut self, task_id: &str, loops: u32, note: Option<&str>, exhausted: bool) -> Result<String> {
        crate::tasks::progress::touch(task_id);
        let v = self
            .call(HarnessOp::TaskCheckpoint { task_id: task_id.to_string(), loops, note: note.map(str::to_string), exhausted })
            .await?;
        // Decision 1: the task keeps acting as the person
        // on a credential the gateway renews at every checkpoint.
        if let Some(t) = v.get("token").and_then(|t| t.as_str()).filter(|t| !t.is_empty()) {
            self.token = t.to_string();
        }
        Self::field(&v, "state")
    }

    async fn budget_check(&mut self, task_id: &str) -> Result<crate::task_budget::BudgetCheck> {
        RemoteRuntime::budget_check(self, task_id).await
    }

    async fn finish_text(&mut self, task_id: &str, text: &str) -> Result<String> {
        // The foreign kinds' `task_done`, flagged: the gateway applies the
        // native loop's evidence mark (its tool calls are on record).
        let v = self.call(HarnessOp::TaskDone { task_id: task_id.to_string(), result: text.to_string(), failed: false, text_answer: true }).await?;
        Self::field(&v, "state")
    }

    async fn loop_usage(&mut self, task_id: &str, result: &CoordinatorResult) -> Result<()> {
        self.call(HarnessOp::TaskUsage {
            task_id: task_id.to_string(),
            prompt_tokens: result.usage.prompt_tokens as u64,
            completion_tokens: result.usage.completion_tokens as u64,
            model: result.model.clone(),
            backend: result.backend.clone(),
        })
        .await
        .map(|_| ())
    }
}

impl HarnessRuntime for RemoteRuntime {
    fn max_context_tokens(&self) -> Option<u32> {
        self.max_context_tokens
    }

    /// The node agent's decided context for the pinned model (its
    /// `/harness/placement` `chat_contexts`, i802), which the agent stamps
    /// as options.num_ctx on the way to its Ollama. The loop fits the turn
    /// to it; on the `openai` wire it stamps nothing itself (the agent
    /// does). Without it the loop fell back to the global guess and a task
    /// here ran in a smaller window than a console turn on the same model.
    async fn chat_num_ctx(&self, backend: &ResolvedBackend) -> Option<u64> {
        let pinned = self.pinned.as_ref().filter(|p| p.url == backend.url)?;
        crate::harness::profile::chat_context_for(&pinned.model)
    }

    /// The engine window for the pinned model, from the agent's
    /// `/harness/placement` `chat_windows` (the controller's own reading for
    /// its in-process chats, `chat_context::window_for`, carried to the node).
    /// Looked up by the pin AS GIVEN, with no gate on the backend type: the
    /// shipped harness is pinned `auto` / `openai` (its env file; the node's
    /// proxy substitutes the real model), and the agent states the window of
    /// `auto` (the smallest across the node's chat placements) under that
    /// name. `None` (the loop keeps its global window, as before) for any
    /// endpoint but the pinned one, or when the agent sent no entry.
    async fn chat_window(&self, backend: &ResolvedBackend) -> Option<u64> {
        let pinned = self.pinned.as_ref().filter(|p| p.url == backend.url)?;
        crate::harness::profile::chat_window_for(&pinned.model)
    }

    async fn route_facts(&self, url: &str, _backend: &str) -> Option<(String, Option<super::classes::Slots>)> {
        // The placed endpoint is this node's; the slots come live from its
        // agent (`: queued ahead=N` and the occupancy headers), not from here.
        match &self.pinned {
            Some(p) if p.url == url => jwt_harness_node_unverified(&self.token).map(|n| (n, None)),
            _ => super::backend::node_from_backend_url(url).map(|h| (h, None)),
        }
    }

    fn phase_via(&self) -> &'static str {
        "harness"
    }

    fn credential_expires_at(&self) -> Option<u64> {
        // Read from the token itself, so a task's renewed token (checkpoint)
        // moves the horizon with it.
        jwt_exp_unverified(&self.token)
    }

    fn max_session_messages(&self) -> usize {
        self.max_session_messages
    }

    async fn preferred_skills(&self) -> Vec<String> {
        match self.call(HarnessOp::Config).await {
            Ok(v) => Self::field(&v, "preferred_skills").unwrap_or_default(),
            Err(_) => Vec::new(),
        }
    }

    fn metrics(&self) -> &Arc<crate::metrics::MetricsState> {
        &self.metrics
    }

    async fn user_model_preference(&self, _user_id: &str) -> Option<String> {
        // The person is the token's subject; the gateway resolves it.
        self.call(HarnessOp::ModelPreference).await.ok().and_then(|v| v.get("model").and_then(|m| m.as_str()).map(str::to_string))
    }

    async fn detect_model_from_prompt(&self, prompt: &str) -> Option<String> {
        self.call(HarnessOp::DetectModel { prompt: prompt.to_string() }).await.ok().and_then(|v| v.get("model").and_then(|m| m.as_str()).map(str::to_string))
    }

    async fn resolve_backend_for_model(&self, model: Option<&str>) -> Result<ResolvedBackend> {
        self.resolve_backend_excluding(model, &[]).await
    }

    async fn resolve_backend_excluding(&self, model: Option<&str>, exclude_urls: &[String]) -> Result<ResolvedBackend> {
        // Cloud models run on the controller, which holds the provider keys
        // (dispatch keeps such turns in process). Should one reach a node
        // harness anyway, refuse it rather than answer with the node's model.
        if let Some(m) = model.filter(|m| super::backend::is_cloud_model(m)) {
            anyhow::bail!("harness: '{m}' is a cloud model; cloud models run on the controller, not on a node harness");
        }
        if let Some(pinned) = &self.pinned {
            if exclude_urls.contains(&pinned.url) {
                anyhow::bail!("harness: the placed model endpoint {} failed and a harness has no other", pinned.url);
            }
            return Ok(pinned.clone());
        }
        let v = self.call(HarnessOp::ResolveBackend { model: model.map(str::to_string), exclude_urls: exclude_urls.to_vec() }).await?;
        Self::field(&v, "backend")
    }

    async fn run_cloud_completion(&self, prompt: &str, _conversation_id: &str, channel: &str, model: &str) -> Result<CoordinatorResult> {
        let v = self.call(HarnessOp::CloudRun { prompt: prompt.to_string(), channel: channel.to_string(), model: model.to_string() }).await?;
        Self::field(&v, "result")
    }

    async fn load_session(&self, conversation_id: &str, channel: &str) -> Session {
        match self.call(HarnessOp::SessionLoad { channel: channel.to_string() }).await.and_then(|v| Self::field::<Session>(&v, "session")) {
            Ok(s) => s,
            Err(e) => {
                // Same degradation as the in-process path on a DB miss: a
                // fresh session — but say so loudly, because here it means
                // the rail failed, not that the conversation is new.
                tracing::error!(error = %e, conversation = conversation_id, "harness rail: session load failed; starting the turn without history");
                Session::new(conversation_id.to_string(), channel.to_string())
            }
        }
    }

    async fn cache_session(&self, _conversation_id: &str, _session: Session) {}

    async fn save_message(&self, _conversation_id: &str, role: &str, content: &str, metadata: Option<&Value>, _user_id: Option<&str>) -> Result<()> {
        self.call(HarnessOp::SessionSave { role: role.to_string(), content: content.to_string(), metadata: metadata.cloned() }).await.map(|_| ())
    }

    async fn update_conversation_metadata(&self, _conversation_id: &str, metadata: &Value) -> Result<()> {
        self.call(HarnessOp::SessionMetadata { metadata: metadata.clone() }).await.map(|_| ())
    }

    async fn turn_number(&self, _conversation_id: &str) -> u32 {
        self.call(HarnessOp::TurnNumber).await.ok().and_then(|v| v.get("turn").and_then(|t| t.as_u64())).unwrap_or(0) as u32
    }

    async fn persona_prompt(&self) -> String {
        self.text(HarnessOp::Persona).await.unwrap_or_default()
    }

    async fn cluster_awareness(&self) -> String {
        self.text(HarnessOp::ClusterAwareness).await.unwrap_or_default()
    }

    async fn rag_context(&self, prompt: &str, _user_id: Option<&str>) -> Option<String> {
        self.text(HarnessOp::Rag { prompt: prompt.to_string() }).await
    }

    async fn memory_context(&self, prompt: &str, _user_id: Option<&str>) -> Option<String> {
        self.text(HarnessOp::Memory { prompt: prompt.to_string() }).await
    }

    async fn cross_channel_context(&self, prompt: &str, channel: &str, _user_id: Option<&str>) -> Option<String> {
        self.text(HarnessOp::CrossChannel { prompt: prompt.to_string(), channel: channel.to_string() }).await
    }

    async fn video_context(&self, prompt: &str) -> Option<String> {
        self.text(HarnessOp::Video { prompt: prompt.to_string() }).await
    }

    async fn companion_context(&self) -> Option<String> {
        self.text(HarnessOp::Companion).await
    }

    fn prompt_skills_context(&self, prompt: &str, preferred: &[String]) -> Option<(String, Vec<String>)> {
        // The same selection the gateway runs, over the catalog it shipped
        // at connect. Usage is recorded through the `skill_usage` op.
        super::context::fetch_prompt_skills_context(&self.skills, prompt, preferred)
    }

    fn runbook_context(&self, prompt: &str) -> Option<String> {
        super::context::select_runbook_context(&self.runbooks, prompt)
    }

    async fn temporal_context(&self, _user_id: Option<&str>, timeout: Duration) -> Option<String> {
        self.text(HarnessOp::Temporal { timeout_ms: timeout.as_millis() as u64 }).await
    }

    async fn running_summary(&self, _conversation_id: &str) -> Option<String> {
        self.text(HarnessOp::RunningSummary).await
    }

    async fn conversation_recall(&self, _conversation_id: &str, query: &str, top_k: u32) -> super::context::RecallOutcome {
        match self.call(HarnessOp::Recall { query: query.to_string(), top_k }).await {
            Ok(v) => super::context::RecallOutcome::from_wire(&v),
            Err(e) => {
                tracing::warn!(error = %e, "harness rail: context layer unavailable");
                super::context::RecallOutcome::skipped(format!("recall unavailable over the harness rail: {e}"))
            }
        }
    }

    async fn tool_schemas(&self) -> Vec<Value> {
        self.call(HarnessOp::ToolSchemas).await.ok().and_then(|v| Self::field(&v, "native").ok()).unwrap_or_default()
    }

    async fn external_tool_schemas(&self, _user_id: Option<&str>) -> Vec<Value> {
        self.call(HarnessOp::ToolSchemas).await.ok().and_then(|v| Self::field(&v, "external").ok()).unwrap_or_default()
    }

    async fn execute_tool(&self, call: &ToolCall) -> ToolResult {
        match self.call(HarnessOp::ExecuteTool { call: call.clone() }).await.and_then(|v| Self::field::<ToolResult>(&v, "result")) {
            Ok(r) => r,
            Err(e) => ToolResult {
                name: call.name.clone(),
                tool_call_id: call.id.clone(),
                success: false,
                output: String::new(),
                error: Some(format!("harness rail: {e}")),
            },
        }
    }

    async fn record_tool_call(&self, _conversation_id: &str, tool_name: &str, arguments: &Value, success: bool, output: &str, error: Option<&str>, elapsed_ms: u64) {
        self.fire(HarnessOp::RecordToolCall {
            tool_name: tool_name.to_string(),
            arguments: arguments.clone(),
            success,
            output: output.chars().take(2000).collect(),
            error: error.map(str::to_string),
            elapsed_ms,
        })
        .await
    }

    async fn record_retrieval_feedback(&self, _conversation_id: &str, tool_name: &str, success: bool) {
        self.fire(HarnessOp::RetrievalFeedback { tool_name: tool_name.to_string(), success }).await
    }

    async fn record_skill_usage(&self, skill_names: &[String], _conversation_id: &str) {
        self.fire(HarnessOp::SkillUsage { names: skill_names.to_vec() }).await
    }

    async fn fire_pre_inference_hooks(&self, _conversation_id: &str, prompt: &str) {
        self.fire_awaited(HarnessOp::PreHooks { prompt: prompt.to_string() }).await
    }

    async fn fire_post_response_hooks(&self, _conversation_id: &str, result: &CoordinatorResult) {
        self.fire(HarnessOp::PostHooks { result: result.clone() }).await
    }

    async fn tag_conversation_shard(&self, _conversation_id: &str) {
        self.fire(HarnessOp::Shard).await
    }

    async fn fire_temporal_extraction(&self, _conversation_id: &str, user_message: &str, assistant_response: &str, _user_id: Option<&str>) {
        self.fire(HarnessOp::TemporalExtract { user_message: user_message.to_string(), assistant_response: assistant_response.to_string() }).await
    }

    async fn maybe_regenerate_summary(&self, _conversation_id: &str, backend: &ResolvedBackend, current_turn: u32) {
        self.fire(HarnessOp::MaybeSummary { backend: backend.clone(), turn: current_turn }).await
    }

    async fn operator_alert(&self, alert: crate::operator_alert::OperatorAlert, cooldown_secs: i64) {
        // Only the evidence crosses the rail: the gateway re-authors the
        // summary and command from `kind` (routes/harness.rs), so a node
        // never writes channel text. The wire field keeps its name so an
        // older gateway still parses the op.
        self.fire(HarnessOp::OperatorAlert { kind: alert.kind, target: alert.target, cooldown_secs, message: alert.detail }).await
    }
}

/// The `exp` claim of a JWT, read WITHOUT verifying it. Used only to know
/// when the harness's own turn token stops working on the rail (the gateway
/// verifies it on every call; nothing here trusts the claim for access).
/// `None` for anything that is not a three-part token with a numeric `exp`.
pub(crate) fn jwt_exp_unverified(token: &str) -> Option<u64> {
    let claims = jwt_claims_unverified(token)?;
    let exp = claims.get("exp")?;
    exp.as_u64().or_else(|| exp.as_f64().filter(|f| *f >= 0.0).map(|f| f as u64))
}

/// The node a harness token was minted for (`harness: node:<id>`), read
/// WITHOUT verifying it: only to name this node on the console's phase
/// line, never for access.
pub(crate) fn jwt_harness_node_unverified(token: &str) -> Option<String> {
    let claims = jwt_claims_unverified(token)?;
    let node = claims.get("harness")?.as_str()?.strip_prefix(crate::auth::HARNESS_NODE_PREFIX)?;
    Some(node.to_string()).filter(|n| !n.is_empty())
}

fn jwt_claims_unverified(token: &str) -> Option<Value> {
    use base64::Engine as _;
    let mut parts = token.split('.');
    let (_header, payload, _sig) = (parts.next()?, parts.next()?, parts.next()?);
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// One rail call, on any task: [`RemoteRuntime::call`] and the spawned
/// side effects of [`RemoteRuntime::fire`] both send through here.
async fn rail_post(client: &reqwest::Client, gateway: &str, token: &str, op: HarnessOp) -> Result<Value> {
    let name = op.name();
    let resp = client
        .post(format!("{gateway}/api/harness/call"))
        .bearer_auth(token)
        .timeout(RAIL_TIMEOUT)
        .json(&op)
        .send()
        .await
        .map_err(|e| anyhow!("harness rail {name}: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        let body: Value = resp.json().await.unwrap_or(Value::Null);
        let msg = body.get("error").and_then(|e| e.as_str()).unwrap_or("").to_string();
        return Err(anyhow!("harness rail {name}: HTTP {} {msg}", status.as_u16()));
    }
    // A 2xx that is cut off or not JSON is an error, never `Null` as
    // the op's result (i460).
    crate::upstream_body::json_2xx(resp, "the gateway")
        .await
        .map_err(|e| anyhow!("harness rail {name}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{routing::post, Json, Router};
    use std::sync::Mutex;

    /// The decided-context and engine-window tables are process-wide: the
    /// tests that install them take this first, so none reads another's.
    static TABLES: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// A stand-in gateway that records every op and the bearer it came
    /// with, and answers a fixed body per op name.
    /// Speed review 2026-11-11: a side effect never holds the turn. The
    /// gateway takes 2 s to answer a side-effect op; fire() returns at once
    /// and the op still arrives. The pre-inference hooks are still waited on.
    #[tokio::test]
    async fn a_side_effect_does_not_hold_the_turn_but_still_arrives() {
        let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let s = seen.clone();
        let app = Router::new().route(
            "/api/harness/call",
            post(move |Json(op): Json<Value>| {
                let s = s.clone();
                async move {
                    let name = op["op"].as_str().unwrap_or("").to_string();
                    if name != "config" && name != "catalogs" {
                        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    }
                    s.lock().unwrap().push(name);
                    Json(serde_json::json!({"ok": true}))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let rt = RemoteRuntime::connect(&format!("http://{addr}"), "tok", reqwest::Client::new()).await.unwrap();
        let t0 = std::time::Instant::now();
        rt.record_skill_usage(&["a".to_string()], "c1").await;
        assert!(t0.elapsed() < std::time::Duration::from_millis(500), "fire() waited {:?}", t0.elapsed());
        let t1 = std::time::Instant::now();
        rt.fire_pre_inference_hooks("c1", "hi").await;
        assert!(t1.elapsed() >= std::time::Duration::from_secs(2), "the pre-inference hooks must still be waited on");
        for _ in 0..400 {
            if seen.lock().unwrap().iter().any(|n| n == "skill_usage") {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("the side effect never arrived: {:?}", seen.lock().unwrap());
    }

    async fn fake_gateway(seen: Arc<Mutex<Vec<(String, Value)>>>) -> String {
        let app = Router::new().route(
            "/api/harness/call",
            post(move |headers: axum::http::HeaderMap, Json(op): Json<Value>| {
                let seen = seen.clone();
                async move {
                    let bearer = headers.get("authorization").and_then(|h| h.to_str().ok()).unwrap_or("").to_string();
                    seen.lock().unwrap().push((bearer, op.clone()));
                    let name = op["op"].as_str().unwrap_or("");
                    Json(match name {
                        "config" => serde_json::json!({"ok": true, "max_context_tokens": 4096, "max_session_messages": 7, "preferred_skills": ["a"]}),
                        "catalogs" => serde_json::json!({"ok": true,
                            "skills": [{"name": "kubernetes-ops", "version": "1", "description": "cluster ops", "author": "t", "tags": ["ops"],
                                        "trigger_keywords": ["kubernetes", "pod"], "priority": 5, "fitness": 0.9, "generation": 0, "is_core": true,
                                        "max_context_chars": 2000, "composable": true, "requires_tools": [], "parent_skill": null,
                                        "content": "Check the pods first.", "file_path": null}],
                            "runbooks": [["nats-messaging", "How the bus works."]]}),
                        "rag" => serde_json::json!({"ok": true, "text": "from the kb"}),
                        "memory" => serde_json::json!({"ok": true, "text": null}),
                        "session_load" => serde_json::json!({"ok": true, "session": {"conversation_id": "c1", "messages": [{"role": "user", "content": "hi"}], "channel": "dashboard", "turn_count": 1}}),
                        "execute_tool" => serde_json::json!({"ok": true, "result": {"name": "web_search", "tool_call_id": "t1", "success": true, "output": "42", "error": null}}),
                        "turn_number" => serde_json::json!({"ok": true, "turn": 9}),
                        _ => serde_json::json!({"ok": true}),
                    })
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}")
    }

    /// PINNED: every runtime call becomes exactly one rail op under the
    /// turn's bearer, identity travels only in the token, and the reply
    /// shapes the gateway sends decode into what the loop expects.
    #[tokio::test]
    async fn remote_runtime_speaks_the_rail() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let url = fake_gateway(seen.clone()).await;
        let rt = RemoteRuntime::connect(&url, "tok-123", reqwest::Client::new()).await.unwrap();
        assert_eq!(rt.max_context_tokens(), Some(4096));
        assert_eq!(rt.max_session_messages(), 7);
        // The catalogs arrived and select LOCALLY — no rail call per layer.
        let (skills_text, names) = rt.prompt_skills_context("how do I restart a kubernetes pod", &[]).expect("a skill matched");
        assert_eq!(names, vec!["kubernetes-ops".to_string()]);
        assert!(skills_text.contains("Check the pods first."));
        assert!(rt.runbook_context("publish on nats").unwrap().contains("How the bus works."));
        assert!(rt.runbook_context("the weather").is_none());

        assert_eq!(rt.rag_context("q", Some("alice")).await.as_deref(), Some("from the kb"));
        assert_eq!(rt.memory_context("q", Some("alice")).await, None);
        let s = rt.load_session("c1", "dashboard").await;
        assert_eq!(s.messages.len(), 1);
        assert_eq!(s.turn_count, 1);
        let r = rt.execute_tool(&ToolCall { id: "t1".into(), name: "web_search".into(), arguments: serde_json::json!({"query": "x"}) }).await;
        assert!(r.success && r.output == "42");
        assert_eq!(rt.turn_number("c1").await, 9);
        rt.record_retrieval_feedback("c1", "web_search", true).await;

        // retrieval_feedback is a side effect: fire() sends it on its own
        // task, so wait (bounded) for it to land.
        for _ in 0..200 {
            if seen.lock().unwrap().len() >= 8 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let calls = seen.lock().unwrap().clone();
        assert!(calls.iter().all(|(b, _)| b == "Bearer tok-123"));
        let names: Vec<&str> = calls.iter().map(|(_, op)| op["op"].as_str().unwrap()).collect();
        assert_eq!(names, ["config", "catalogs", "rag", "memory", "session_load", "execute_tool", "turn_number", "retrieval_feedback"]);
        for (_, op) in &calls {
            let text = op.to_string();
            assert!(!text.contains("alice") && !text.contains("\"c1\""), "identity in the body: {text}");
        }
    }

    #[tokio::test]
    async fn a_failed_tool_call_is_a_failed_result_not_a_panic() {
        let rt = RemoteRuntime {
            gateway: "http://127.0.0.1:9".into(), // nothing listens
            token: "t".into(),
            client: reqwest::Client::new(),
            metrics: Arc::new(crate::metrics::MetricsState::new()),
            max_context_tokens: None,
            max_session_messages: 1,
            skills: crate::prompt_skills::SkillRegistry::default(),
            runbooks: Vec::new(),
            pinned: None,
        };
        let r = rt.execute_tool(&ToolCall { id: "1".into(), name: "x".into(), arguments: Value::Null }).await;
        assert!(!r.success);
        assert!(r.error.unwrap().starts_with("harness rail:"));
        assert_eq!(rt.rag_context("q", None).await, None);
    }

    #[tokio::test]
    async fn a_pinned_backend_never_asks_the_gateway_and_has_no_fallback() {
        let pinned = ResolvedBackend { url: "http://noo-llamacpp:8085".into(), model: "qwen".into(), backend_type: "llamacpp".into(), api_format: "llamacpp".into() };
        let rt = RemoteRuntime {
            gateway: "http://127.0.0.1:9".into(),
            token: "t".into(),
            client: reqwest::Client::new(),
            metrics: Arc::new(crate::metrics::MetricsState::new()),
            max_context_tokens: None,
            max_session_messages: 1,
            skills: crate::prompt_skills::SkillRegistry::default(),
            runbooks: Vec::new(),
            pinned: None,
        }
        .pin_backend(pinned.clone());
        assert_eq!(rt.resolve_backend_for_model(Some("anything")).await.unwrap(), pinned);
        assert!(rt.resolve_backend_excluding(None, std::slice::from_ref(&pinned.url)).await.is_err());
        // A cloud model is never silently answered by the pinned node model.
        let e = rt.resolve_backend_for_model(Some("claude-sonnet-4-5")).await.unwrap_err();
        assert!(e.to_string().contains("run on the controller"), "{e}");
    }

    // ── the loop over the rail: cut streams and the turn deadline ──────

    /// Records every event the loop sends to its client.
    #[derive(Default)]
    struct Recorder(Mutex<Vec<(String, Value)>>);

    impl crate::websocket::TurnSink for Recorder {
        async fn send_event(&self, event_type: &str, data: Value) -> bool {
            self.0.lock().unwrap().push((event_type.to_string(), data));
            true
        }
    }

    impl Recorder {
        fn events(&self) -> Vec<(String, Value)> {
            self.0.lock().unwrap().clone()
        }
    }

    /// A model endpoint whose every answer is one content frame and then a
    /// broken body (the connection drops mid-stream). Counts its calls.
    async fn cutting_model(calls: Arc<std::sync::atomic::AtomicUsize>) -> String {
        use axum::body::Body;
        let app = Router::new().route(
            "/v1/chat/completions",
            post(move || {
                let calls = calls.clone();
                async move {
                    calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let frames = futures::stream::unfold(0u8, |i| async move {
                        match i {
                            0 => {
                                let chunk = serde_json::json!({"choices": [{"index": 0, "delta": {"content": "partial answer"}}]});
                                Some((Ok::<String, std::io::Error>(format!("data: {chunk}\n\n")), 1))
                            }
                            1 => {
                                tokio::time::sleep(Duration::from_millis(200)).await;
                                Some((Err(std::io::Error::other("the backend died mid-answer")), 2))
                            }
                            _ => None,
                        }
                    });
                    axum::response::Response::builder()
                        .header("content-type", "text/event-stream")
                        .body(Body::from_stream(frames))
                        .unwrap()
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}")
    }

    fn openai_at(url: &str) -> ResolvedBackend {
        ResolvedBackend { url: url.into(), model: "gemma4:12b".into(), backend_type: "openai".into(), api_format: "openai".into() }
    }

    /// `role` -> `content` of every `session_save` the rail saw, in order.
    fn saves(seen: &Arc<Mutex<Vec<(String, Value)>>>) -> Vec<(String, String)> {
        seen.lock()
            .unwrap()
            .iter()
            .filter(|(_, op)| op["op"] == "session_save")
            .map(|(_, op)| (op["role"].as_str().unwrap_or("").to_string(), op["content"].as_str().unwrap_or("").to_string()))
            .collect()
    }

    /// 2026-10-17: a stream cut mid-answer came back as `stream_complete`
    /// with empty content, and the stall guard nudged the model into another
    /// five-minute call. A cut is an error for the iteration: the client
    /// gets an `error` naming the cut, what arrived is kept and saved, and
    /// the model is NOT called again.
    #[tokio::test]
    async fn a_cut_stream_is_an_error_and_is_not_nudged() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let gw = fake_gateway(seen.clone()).await;
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let model = cutting_model(calls.clone()).await;
        let rt = RemoteRuntime::connect(&gw, "tok-123", reqwest::Client::new()).await.unwrap().pin_backend(openai_at(&model));
        let sink = Recorder::default();

        let result = super::super::run_streaming_on(&sink, &rt, "what is up", "c1", 5, None, Some("alice"), false)
            .await
            .unwrap();

        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1, "a cut stream is not retried by a nudge");
        let events = sink.events();
        let err = events.iter().find(|(k, _)| k == "error").map(|(_, v)| v.clone()).expect("an error event");
        assert!(err.as_str().unwrap_or("").starts_with("the model stream was cut after "), "{err}");
        assert!(events.iter().any(|(k, v)| k == "content" && v.as_str() == Some("partial answer")), "the partial answer reached the client: {events:?}");
        assert!(
            !events.iter().any(|(k, v)| k == "metadata" && v.get("auto_continue").is_some()),
            "no stall nudge after a cut: {events:?}"
        );
        assert_eq!(result.response, "partial answer");
        let saved = saves(&seen);
        assert_eq!(saved.first(), Some(&("user".to_string(), "what is up".to_string())), "the user's message is saved first: {saved:?}");
        assert!(saved.contains(&("assistant".to_string(), "partial answer".to_string())), "{saved:?}");
    }

    /// A harness token whose life (less the relay's 60 s) is already over:
    /// the loop does not start a model call it cannot finish. It saves the
    /// user's message and a note while the token is still good, and
    /// returns at once.
    #[tokio::test]
    async fn the_deadline_stop_saves_the_message_and_a_note_and_returns_in_time() {
        use base64::Engine as _;
        let seen = Arc::new(Mutex::new(Vec::new()));
        let gw = fake_gateway(seen.clone()).await;
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let model = cutting_model(calls.clone()).await;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(serde_json::json!({"exp": now + 30, "harness": "node:node-mac"}).to_string());
        let token = format!("e30.{payload}.sig");
        assert_eq!(jwt_exp_unverified(&token), Some(now + 30));
        let rt = RemoteRuntime::connect(&gw, &token, reqwest::Client::new()).await.unwrap().pin_backend(openai_at(&model));
        assert_eq!(rt.credential_expires_at(), Some(now + 30));
        let sink = Recorder::default();

        let started = std::time::Instant::now();
        let result = super::super::run_streaming_on(&sink, &rt, "a long question", "c1", 5, None, Some("alice"), true)
            .await
            .unwrap();

        assert!(started.elapsed() < Duration::from_secs(20), "returned before the token ran out: {:?}", started.elapsed());
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0, "no model call it could not finish");
        assert_eq!(result.response, super::super::agent_loop::DEADLINE_NOTE);
        let saved = saves(&seen);
        assert_eq!(
            saved,
            vec![
                ("user".to_string(), "a long question".to_string()),
                ("assistant".to_string(), super::super::agent_loop::DEADLINE_NOTE.to_string()),
            ]
        );
        let events = sink.events();
        assert!(events.iter().any(|(k, v)| k == "metadata" && v["deadline_stop"] == true), "{events:?}");
        assert!(events.iter().any(|(k, v)| k == "content" && v.as_str() == Some(super::super::agent_loop::DEADLINE_NOTE)), "{events:?}");
    }

    /// A model endpoint behind a node agent whose every slot is taken: the
    /// agent's `: queued ahead=2` comment and occupancy headers, then the
    /// answer.
    async fn queued_model() -> String {
        use axum::body::Body;
        let app = Router::new().route(
            "/v1/chat/completions",
            post(|| async {
                let content = serde_json::json!({"choices": [{"index": 0, "delta": {"content": "hello"}}]});
                let stop = serde_json::json!({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]});
                let body = format!(": queued ahead=2\n\n: keep-alive\n\ndata: {content}\n\ndata: {stop}\n\ndata: [DONE]\n\n");
                axum::response::Response::builder()
                    .header("content-type", "text/event-stream")
                    .header("x-noo-in-flight", "2")
                    .header("x-noo-slots", "2")
                    .body(Body::from(body))
                    .unwrap()
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}")
    }

    /// The console's phase line (#624): a harness turn on node-mac says where
    /// it went, that the backend began answering, and, from the agent's
    /// comment, that it waits behind two others, all before the first token.
    #[tokio::test]
    async fn a_turn_sends_routed_then_prompt_then_the_agents_queue_before_its_first_token() {
        use base64::Engine as _;
        let seen = Arc::new(Mutex::new(Vec::new()));
        let gw = fake_gateway(seen.clone()).await;
        let model = queued_model().await;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(serde_json::json!({"exp": now + 3600, "harness": "node:node-mac"}).to_string());
        let token = format!("e30.{payload}.sig");
        let rt = RemoteRuntime::connect(&gw, &token, reqwest::Client::new()).await.unwrap().pin_backend(openai_at(&model));
        let sink = Recorder::default();

        let result = super::super::run_streaming_on(&sink, &rt, "what is up", "c1", 5, None, Some("alice"), false).await.unwrap();

        assert_eq!(result.response, "hello");
        let events = sink.events();
        let phases: Vec<&Value> = events.iter().filter(|(k, _)| k == "phase").map(|(_, v)| v).collect();
        assert_eq!(phases.len(), 3, "{events:?}");
        let r = phases[0];
        assert_eq!((r["phase"].as_str(), r["node"].as_str(), r["via"].as_str()), (Some("routed"), Some("node-mac"), Some("harness")));
        assert_eq!((r["attempt"].as_u64(), r["model"].as_str()), (Some(1), Some("gemma4:12b")));
        assert!(r["slots_busy"].is_null(), "a harness knows no heartbeat slots: {r}");
        assert_eq!(phases[1]["phase"], "prompt");
        assert!(phases[1]["input_tokens"].as_u64().is_some_and(|t| t > 0), "{}", phases[1]);
        let q = phases[2];
        assert_eq!((q["phase"].as_str(), q["node"].as_str()), (Some("routed"), Some("node-mac")));
        assert_eq!((q["slots_busy"].as_u64(), q["slots_total"].as_u64(), q["queued_ahead"].as_u64()), (Some(2), Some(2), Some(2)));
        let first_phase = events.iter().position(|(k, _)| k == "phase").unwrap();
        let first_token = events.iter().position(|(k, _)| k == "content").expect("content");
        let last_phase = events.iter().rposition(|(k, _)| k == "phase").unwrap();
        assert!(first_phase < first_token && last_phase < first_token, "every phase before the first token: {events:?}");
    }

    #[test]
    fn the_harness_node_reads_only_a_node_claim() {
        use base64::Engine as _;
        let enc = |v: Value| format!("h.{}.s", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v.to_string()));
        assert_eq!(jwt_harness_node_unverified(&enc(serde_json::json!({"harness": "node:node-mac"}))), Some("node-mac".into()));
        assert_eq!(jwt_harness_node_unverified(&enc(serde_json::json!({"harness": "node-mac"}))), None);
        assert_eq!(jwt_harness_node_unverified(&enc(serde_json::json!({"harness": "node:"}))), None);
        assert_eq!(jwt_harness_node_unverified("tok-123"), None);
    }

    /// An Ollama dialled directly (no node agent in front): `/api/chat`
    /// answers in NDJSON. `body` is what it sends back, as is.
    async fn native_ollama(body: &'static str, calls: Arc<std::sync::atomic::AtomicUsize>) -> String {
        // A fallback, not a `.route`: the openapi drift check reads every
        // route string as a gateway path. The loop posts to `/api/chat`.
        let app = Router::new().fallback(move || {
            let calls = calls.clone();
            async move {
                calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                axum::response::Response::builder()
                    .header("content-type", "application/x-ndjson")
                    .body(axum::body::Body::from(body))
                    .unwrap()
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}")
    }

    fn ollama_at(url: &str) -> ResolvedBackend {
        ResolvedBackend { url: url.into(), model: "gemma4:12b".into(), backend_type: "ollama".into(), api_format: "ollama".into() }
    }

    /// i411: the loop streamed a directly dialled Ollama's NDJSON through an
    /// SSE reader, skipped every line, and saved an empty answer with no
    /// error. Each line is now read: the reasoning streams as `thinking`,
    /// the answer as `content`.
    #[tokio::test]
    async fn a_directly_dialled_ollama_streams_its_answer_and_its_thinking() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let gw = fake_gateway(seen.clone()).await;
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let body = concat!(
            r#"{"model":"gemma4:12b","message":{"role":"assistant","content":"","thinking":"let me see"},"done":false}"#, "\n",
            r#"{"model":"gemma4:12b","message":{"role":"assistant","content":"hello"},"done":false}"#, "\n",
            r#"{"model":"gemma4:12b","message":{"role":"assistant","content":""},"done":true,"done_reason":"stop","prompt_eval_count":9,"eval_count":2}"#, "\n",
        );
        let model = native_ollama(body, calls.clone()).await;
        let rt = RemoteRuntime::connect(&gw, "tok-123", reqwest::Client::new()).await.unwrap().pin_backend(ollama_at(&model));
        let sink = Recorder::default();

        let result = super::super::run_streaming_on(&sink, &rt, "what is up", "c1", 5, None, Some("alice"), true).await.unwrap();

        // The saved turn keeps the reasoning as a `<think>` block, as the SSE
        // path does for a `reasoning` delta (session history); the answer is
        // what is left outside it.
        assert_eq!(result.response, "<think>let me see</think>\n\nhello");
        assert_eq!(crate::verify::response::strip_think_blocks(&result.response).trim(), "hello");
        let events = sink.events();
        assert!(events.iter().any(|(k, v)| k == "thinking" && v.as_str().is_some_and(|t| t.contains("let me see"))), "{events:?}");
        assert!(events.iter().any(|(k, v)| k == "content" && v.as_str() == Some("hello")), "{events:?}");
        assert!(!events.iter().any(|(k, _)| k == "error"), "{events:?}");
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// i802: a node harness's model call carries the context the agent
    /// decided for its pinned model (`/harness/placement` `chat_contexts`),
    /// and the turn is fitted to the same window a console turn on that
    /// model gets. Before, the harness had no context at all: nothing was
    /// stamped and the loop fell back to the global guess.
    #[tokio::test]
    async fn a_node_harness_turn_carries_the_decided_context_on_the_wire() {
        let _tables = TABLES.lock().await;
        let seen = Arc::new(Mutex::new(Vec::new()));
        let gw = fake_gateway(seen.clone()).await;
        let bodies: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let got = bodies.clone();
        // A fallback, not a `.route` (the openapi drift check reads route strings).
        let app = Router::new().fallback(move |Json(b): Json<Value>| {
            let got = got.clone();
            async move {
                got.lock().unwrap().push(b);
                axum::response::Response::builder()
                    .header("content-type", "application/x-ndjson")
                    .body(axum::body::Body::from(concat!(
                        r#"{"message":{"role":"assistant","content":"ok"},"done":true,"done_reason":"stop","prompt_eval_count":9,"eval_count":1}"#,
                        "\n"
                    )))
                    .unwrap()
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut pinned = ollama_at(&format!("http://{addr}"));
        pinned.model = "harness-ctx-wire:1b".into();
        let placement = serde_json::json!({"placed": true, "chat_contexts": {"harness-ctx-wire:1b": 32768}});
        crate::harness::profile::set_chat_contexts(crate::harness::profile::chat_contexts_of(&placement));
        let rt = RemoteRuntime::connect(&gw, "tok-123", reqwest::Client::new()).await.unwrap().pin_backend(pinned.clone());

        assert_eq!(rt.chat_num_ctx(&pinned).await, Some(32768));
        let other = ResolvedBackend { url: "http://elsewhere:11434".into(), ..pinned.clone() };
        assert_eq!(rt.chat_num_ctx(&other).await, None, "only the pinned endpoint is this node's");

        let sink = Recorder::default();
        let _ = super::super::run_streaming_on(&sink, &rt, "what is up", "c1", 2, None, Some("alice"), false).await.unwrap();
        let body = bodies.lock().unwrap().first().cloned().expect("the model was called");
        assert_eq!(body["options"]["num_ctx"], serde_json::json!(32768), "{body}");
        assert_eq!(body["options"]["num_predict"], serde_json::json!(crate::chat_context::reserve_for(32768)), "the reply reserve of the decided window: {body}");
    }

    /// i1411: a node harness fits a turn to the engine's own window for a
    /// llama.cpp or vLLM placement (`/harness/placement` `chat_windows`), as
    /// the gateway does for its in-process chats. A 4096 llama.cpp placement
    /// gives a 3072-token prompt budget, not the global 12288; a missing
    /// value (an older agent) or an unusable one keeps the global window; an
    /// Ollama takes its decided context as before. One test, because the
    /// tables are process-wide.
    #[tokio::test]
    async fn a_node_harness_fits_a_turn_to_the_engines_window() {
        let _tables = TABLES.lock().await;
        use super::super::agent_loop::window_max_input;
        let rt = |pinned: &ResolvedBackend| RemoteRuntime {
            gateway: "http://127.0.0.1:1".into(),
            token: "t".into(),
            client: reqwest::Client::new(),
            metrics: Arc::new(crate::metrics::MetricsState::new()),
            max_context_tokens: None,
            max_session_messages: 1,
            skills: crate::prompt_skills::SkillRegistry::default(),
            runbooks: Vec::new(),
            pinned: Some(pinned.clone()),
        };
        let llama = ResolvedBackend { url: "http://noo-llamacpp:8085".into(), model: "win-llama-3b".into(), backend_type: "llamacpp".into(), api_format: "llamacpp".into() };
        let vllm = ResolvedBackend { url: "http://noo-vllm:8000".into(), model: "win-vllm-7b".into(), backend_type: "vllm".into(), api_format: "openai".into() };
        let (global_len, reserve) = (16384u32, 4096u32);
        let global_input = 12_288usize;

        // An older agent: no `chat_windows`. Today's behaviour exactly.
        crate::harness::profile::set_chat_windows(crate::harness::profile::chat_windows_of(&serde_json::json!({"placed": true})));
        assert_eq!(rt(&llama).chat_window(&llama).await, None);
        assert_eq!(window_max_input(&rt(&llama), &llama, global_len, reserve).await, global_input, "no value: the global window");

        // The agent's table, with a zero and an absurd entry beside the two real ones.
        let placement = serde_json::json!({"placed": true,
            "chat_windows": {"win-llama-3b": 4096, "win-vllm-7b": 8192, "win-zero": 0, "win-absurd": 99_999_999_999u64, "auto": 4096}});
        crate::harness::profile::set_chat_windows(crate::harness::profile::chat_windows_of(&placement));

        assert_eq!(rt(&llama).chat_window(&llama).await, Some(4096));
        assert_eq!(window_max_input(&rt(&llama), &llama, global_len, reserve).await, 3072, "4096 less its 1024 reserve, not the global 12288");
        assert_eq!(rt(&vllm).chat_window(&vllm).await, Some(8192));
        assert_eq!(window_max_input(&rt(&vllm), &vllm, global_len, reserve).await, 6144, "a vLLM placement likewise");

        // The shipped pin (noo-harness.env.tmpl): model `auto`, backend `openai`.
        // The agent states the window of `auto` (the smallest across the
        // node's chat placements); the turn follows it.
        let auto = ResolvedBackend { url: "http://127.0.0.1:8080".into(), model: "auto".into(), backend_type: "openai".into(), api_format: "openai".into() };
        assert_eq!(rt(&auto).chat_window(&auto).await, Some(4096));
        assert_eq!(window_max_input(&rt(&auto), &auto, global_len, reserve).await, 3072, "the production pin fits 4096, not the global 12288");
        // The lookup is the PIN's model, not the backend argument's.
        let other_model = ResolvedBackend { model: "win-vllm-7b".into(), ..auto.clone() };
        assert_eq!(rt(&auto).chat_window(&other_model).await, Some(4096), "keyed by the pin");
        assert_eq!(rt(&llama).chat_window(&ResolvedBackend { model: "auto".into(), ..llama.clone() }).await, Some(4096), "the pin's own entry, not the argument's");

        // Ollama keeps its own table (`chat_num_ctx`, pinned by the test above),
        // asked before this one; the agent's `auto:latest` entry serves the shipped pin.

        // Only the pinned endpoint is this node's.
        let elsewhere = ResolvedBackend { url: "http://elsewhere:8085".into(), ..llama.clone() };
        assert_eq!(rt(&llama).chat_window(&elsewhere).await, None);

        // Zero, absurd, and absent entries are the global window.
        for model in ["win-zero", "win-absurd", "win-not-in-table"] {
            let b = ResolvedBackend { model: model.into(), ..llama.clone() };
            assert_eq!(rt(&b).chat_window(&b).await, None, "{model}");
            assert_eq!(window_max_input(&rt(&b), &b, global_len, reserve).await, global_input, "{model}");
        }

        // A table with no entry for the pinned model, and a cleared table.
        crate::harness::profile::set_chat_windows(crate::harness::profile::chat_windows_of(&serde_json::json!({"chat_windows": {"other-model": 4096}})));
        assert_eq!(rt(&llama).chat_window(&llama).await, None);
        crate::harness::profile::set_chat_windows(None);
        assert_eq!(rt(&vllm).chat_window(&vllm).await, None);
    }

    /// i1411: for the shipped `auto` pin the agent states one window in both
    /// tables. Through one runtime the Ollama lookup and the engine lookup
    /// agree, and the turn is fitted once, to that single window.
    #[tokio::test]
    async fn the_auto_pin_is_fitted_once_when_both_tables_state_it() {
        use super::super::agent_loop::window_max_input;
        let _tables = TABLES.lock().await;
        let placement = serde_json::json!({"placed": true, "chat_contexts": {"auto:latest": 4096}, "chat_windows": {"auto": 4096}});
        crate::harness::profile::set_chat_contexts(crate::harness::profile::chat_contexts_of(&placement));
        crate::harness::profile::set_chat_windows(crate::harness::profile::chat_windows_of(&placement));
        let auto = ResolvedBackend { url: "http://127.0.0.1:8080".into(), model: "auto".into(), backend_type: "openai".into(), api_format: "openai".into() };
        let rt = RemoteRuntime {
            gateway: "http://127.0.0.1:1".into(),
            token: "t".into(),
            client: reqwest::Client::new(),
            metrics: Arc::new(crate::metrics::MetricsState::new()),
            max_context_tokens: None,
            max_session_messages: 1,
            skills: crate::prompt_skills::SkillRegistry::default(),
            runbooks: Vec::new(),
            pinned: Some(auto.clone()),
        };
        assert_eq!(rt.chat_num_ctx(&auto).await, Some(4096));
        assert_eq!(rt.chat_window(&auto).await, Some(4096));
        assert_eq!(rt.chat_num_ctx(&auto).await, rt.chat_window(&auto).await, "the two lookups agree");
        assert_eq!(window_max_input(&rt, &auto, 16384, 4096).await, 3072, "one window: 4096 less its reserve, not applied twice");
        crate::harness::profile::set_chat_contexts(None);
        crate::harness::profile::set_chat_windows(None);
    }

    /// i411, P3: a body with nothing readable in it is the backend's error,
    /// named to the client, never an empty answer the loop saves and nudges.
    #[tokio::test]
    async fn a_body_with_nothing_readable_is_an_error_naming_the_backend() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let gw = fake_gateway(seen.clone()).await;
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let model = native_ollama("<html>502 bad gateway</html>\n", calls.clone()).await;
        let rt = RemoteRuntime::connect(&gw, "tok-123", reqwest::Client::new()).await.unwrap().pin_backend(ollama_at(&model));
        let sink = Recorder::default();

        let _ = super::super::run_streaming_on(&sink, &rt, "what is up", "c1", 5, None, Some("alice"), false).await;

        let events = sink.events();
        let err = events.iter().find(|(k, _)| k == "error").map(|(_, v)| v.as_str().unwrap_or("").to_string()).expect("an error event");
        assert!(err.contains("nothing this gateway can read") && err.contains("502 bad gateway") && err.contains("backend ollama"), "{err}");
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1, "not nudged into another call");
        assert!(!events.iter().any(|(k, v)| k == "metadata" && v.get("auto_continue").is_some()), "{events:?}");
    }

    #[test]
    fn the_token_expiry_reads_only_a_well_formed_exp() {
        use base64::Engine as _;
        let enc = |v: Value| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v.to_string());
        assert_eq!(jwt_exp_unverified(&format!("h.{}.s", enc(serde_json::json!({"exp": 1700000000u64})))), Some(1700000000));
        assert_eq!(jwt_exp_unverified(&format!("h.{}.s", enc(serde_json::json!({"sub": "x"})))), None);
        assert_eq!(jwt_exp_unverified(&format!("h.{}.s", enc(serde_json::json!({"exp": "soon"})))), None);
        assert_eq!(jwt_exp_unverified("tok-123"), None);
        assert_eq!(jwt_exp_unverified("a.!!!.c"), None);
    }

    /// The pure rule: past the end always stops; with time left, only a
    /// LATER call that cannot fit stops.
    #[test]
    fn the_deadline_rule() {
        use super::super::agent_loop::deadline_stop;
        let t0 = std::time::Instant::now();
        let budget = Duration::from_secs(240);
        assert!(deadline_stop(1, t0 + Duration::from_secs(10), t0, budget), "past the end stops even the first call");
        assert!(!deadline_stop(1, t0, t0 + Duration::from_secs(60), budget), "the first call runs while there is any time");
        assert!(deadline_stop(2, t0, t0 + Duration::from_secs(60), budget), "a later call that cannot fit stops");
        assert!(!deadline_stop(4, t0, t0 + Duration::from_secs(600), budget));
    }

    /// i460: a rail answer that is 200 but cut off, or not JSON, is an
    /// error naming the op, never `Null` as the op's result.
    #[tokio::test]
    async fn a_cut_off_or_non_json_rail_answer_is_an_error_not_null() {
        for base in [crate::upstream_body::stub_cut_short().await, crate::upstream_body::stub_not_json().await] {
            let rt = RemoteRuntime {
                gateway: base,
                token: "t".into(),
                client: reqwest::Client::new(),
                metrics: Arc::new(crate::metrics::MetricsState::new()),
                max_context_tokens: None,
                max_session_messages: 1,
                skills: crate::prompt_skills::SkillRegistry::default(),
                runbooks: Vec::new(),
                pinned: None,
            };
            let e = rt.call(HarnessOp::Config).await.unwrap_err().to_string();
            assert!(e.starts_with("harness rail config: the gateway answered HTTP 200"), "{e}");
        }
    }

    // ── a node agent's restart under the non-streaming loop ────────────

    /// A model behind a node agent that stops during its first call: half an
    /// answer, the agent's `node_restarting` event (`retry_after` 1) and a
    /// clean end. Every later call is answered whole. `stop` is told of the
    /// first call; a call without the resend marker is refused.
    fn restarting_model(calls: Arc<std::sync::atomic::AtomicUsize>, stop: Arc<tokio::sync::Notify>) -> Router {
        // A fallback, not a `.route` (the openapi drift check reads route strings).
        Router::new().fallback(move |headers: axum::http::HeaderMap, _body: axum::body::Bytes| {
            let (calls, stop) = (calls.clone(), stop.clone());
            async move {
                let marked = headers.get(crate::node_restart::RESEND_HEADER).is_some_and(|v| v == crate::node_restart::RESEND_WHOLE);
                if !marked {
                    return axum::response::Response::builder().status(400).body(axum::body::Body::from("not marked")).unwrap();
                }
                let frames = if calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                    stop.notify_one();
                    let half = serde_json::json!({"choices": [{"index": 0, "delta": {"content": "half an answer"}}]});
                    let event = serde_json::json!({"error": {"code": "node_restarting", "message": "m", "retry_after": 1, "status": 503, "type": "node_agent_proxy_error"}});
                    format!("data: {half}\n\ndata: {event}\n\ndata: [DONE]\n\n")
                } else {
                    let whole = serde_json::json!({"choices": [{"index": 0, "delta": {"content": KB_ANSWER}, "finish_reason": "stop"}]});
                    format!("data: {whole}\n\ndata: [DONE]\n\n")
                };
                axum::response::Response::builder()
                    .header("content-type", "text/event-stream")
                    .body(axum::body::Body::from(frames))
                    .unwrap()
            }
        })
    }

    /// The non-streaming loop's only node cuts its call and says so: the
    /// event's wait is taken, the call goes out again, and only the whole
    /// answer is the turn's.
    #[tokio::test]
    async fn a_call_cut_by_the_nodes_restart_is_waited_out_and_answered_whole() {
        let gw = fake_gateway(Arc::new(Mutex::new(Vec::new()))).await;
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let app = restarting_model(calls.clone(), Arc::new(tokio::sync::Notify::new()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let rt = RemoteRuntime::connect(&gw, "tok-123", reqwest::Client::new()).await.unwrap().pin_backend(openai_at(&format!("http://{addr}")));

        let t0 = std::time::Instant::now();
        let result = super::super::run_inner(&rt, "when is the launch window", "c1", "dashboard", 5, None, Some("alice"), None, false).await.unwrap();

        assert_eq!(result.response, KB_ANSWER);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2, "sent once more, not more");
        assert!(t0.elapsed() >= Duration::from_secs(1), "the event's retry_after was waited: {:?}", t0.elapsed());
    }

    /// The node is not back when that wait ends: the refused connect is still
    /// its restart, waited out once more, and the call is answered.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_node_still_away_after_the_wait_is_waited_out_once_more() {
        let bound = |addr: std::net::SocketAddr| {
            let s = tokio::net::TcpSocket::new_v4().unwrap();
            s.set_reuseaddr(true).unwrap();
            s.bind(addr).unwrap();
            s
        };
        let gw = fake_gateway(Arc::new(Mutex::new(Vec::new()))).await;
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let stop = Arc::new(tokio::sync::Notify::new());
        let app = restarting_model(calls.clone(), stop.clone());
        // Keeps the port while nothing listens on it.
        let _held = bound("127.0.0.1:0".parse().unwrap());
        let addr = _held.local_addr().unwrap();
        let listener = bound(addr).listen(16).unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app.clone()).with_graceful_shutdown(async move { stop.notified().await }).await.unwrap();
            tokio::time::sleep(Duration::from_secs(3)).await;
            axum::serve(bound(addr).listen(16).unwrap(), app).await.unwrap()
        });
        let rt = RemoteRuntime::connect(&gw, "tok-123", reqwest::Client::new()).await.unwrap().pin_backend(openai_at(&format!("http://{addr}")));

        let t0 = std::time::Instant::now();
        let result = super::super::run_inner(&rt, "when is the launch window", "c1", "dashboard", 5, None, Some("alice"), None, false).await.unwrap();

        assert_eq!(result.response, KB_ANSWER);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2, "the refused connect reached no handler");
        assert!(t0.elapsed() >= Duration::from_secs(1) + crate::node_restart::DEFAULT_WAIT, "both waits: {:?}", t0.elapsed());
    }

    // ── the knowledge-base tool on the first iteration ─────────────────

    /// What the scripted model says on one call.
    enum Reply {
        Call(&'static str, Value),
        Say(&'static str),
    }

    /// An OpenAI-shaped model that records the tool names each request
    /// offered and answers from `script(call_index, offered_names)`.
    async fn scripted_model(offered: Arc<Mutex<Vec<Vec<String>>>>, script: fn(usize, &[String], &str) -> Reply) -> String {
        // A fallback, not a `.route` (the openapi drift check reads route strings).
        let app = Router::new().fallback(move |Json(body): Json<Value>| {
            let offered = offered.clone();
            async move {
                let names: Vec<String> = body["tools"]
                    .as_array()
                    .map(|a| a.iter().filter_map(|t| t["function"]["name"].as_str().map(str::to_string)).collect())
                    .unwrap_or_default();
                let last_tool = body["messages"]
                    .as_array()
                    .and_then(|m| m.iter().rev().find(|x| x["role"] == "tool"))
                    .and_then(|x| x["content"].as_str())
                    .unwrap_or("")
                    .to_string();
                let n = {
                    let mut seen = offered.lock().unwrap();
                    seen.push(names.clone());
                    seen.len() - 1
                };
                let (delta, finish) = match script(n, &names, &last_tool) {
                    Reply::Call(name, args) => (
                        serde_json::json!({"tool_calls": [{"index": 0, "id": format!("call_{n}"), "type": "function", "function": {"name": name, "arguments": args.to_string()}}]}),
                        "tool_calls",
                    ),
                    Reply::Say(text) => (serde_json::json!({"content": text}), "stop"),
                };
                let first = serde_json::json!({"choices": [{"index": 0, "delta": delta}]});
                let last = serde_json::json!({"choices": [{"index": 0, "delta": {}, "finish_reason": finish}]});
                axum::response::Response::builder()
                    .header("content-type", "text/event-stream")
                    .body(axum::body::Body::from(format!("data: {first}\n\ndata: {last}\n\ndata: [DONE]\n\n")))
                    .unwrap()
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}")
    }

    /// A gateway that offers four tools, answers the knowledge-base layer
    /// with `rag` (None: no knowledge-base text), and runs any tool.
    async fn kb_gateway(rag: Option<&'static str>, ops: Arc<Mutex<Vec<String>>>) -> String {
        let schema = |name: &str| serde_json::json!({"type": "function", "function": {"name": name, "description": "d", "parameters": {"type": "object", "properties": {}}}});
        let native = serde_json::json!([schema("noo_rag_query"), schema("noo_memory_search"), schema("web_search"), schema("noo_inference")]);
        let app = Router::new().fallback(move |Json(op): Json<Value>| {
            let native = native.clone();
            let ops = ops.clone();
            async move {
                let name = op["op"].as_str().unwrap_or("");
                ops.lock().unwrap().push(name.to_string());
                Json(match name {
                    "config" => serde_json::json!({"ok": true, "max_context_tokens": 32768, "max_session_messages": 50, "preferred_skills": []}),
                    "catalogs" => serde_json::json!({"ok": true, "skills": [], "runbooks": []}),
                    "rag" => serde_json::json!({"ok": true, "text": rag}),
                    "memory" => serde_json::json!({"ok": true, "text": null}),
                    "session_load" => serde_json::json!({"ok": true, "session": {"conversation_id": "c1", "messages": [], "channel": "dashboard", "turn_count": 0}}),
                    "tool_schemas" => serde_json::json!({"ok": true, "native": native, "external": []}),
                    "execute_tool" => serde_json::json!({"ok": true, "result": {"name": op["call"]["name"], "tool_call_id": "t1", "success": true, "output": "the launch window is Tuesday zircon-4471", "error": null}}),
                    "turn_number" => serde_json::json!({"ok": true, "turn": 1}),
                    _ => serde_json::json!({"ok": true}),
                })
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}")
    }

    /// One turn over the scripted model: (the tool names each model call was
    /// offered, the events the client saw, the saved answer).
    async fn kb_turn(rag: Option<&'static str>, script: fn(usize, &[String], &str) -> Reply) -> (Vec<Vec<String>>, Vec<(String, Value)>, String, Vec<String>) {
        let ops = Arc::new(Mutex::new(Vec::new()));
        let gw = kb_gateway(rag, ops.clone()).await;
        let offered = Arc::new(Mutex::new(Vec::new()));
        let model = scripted_model(offered.clone(), script).await;
        let rt = RemoteRuntime::connect(&gw, "tok-123", reqwest::Client::new()).await.unwrap().pin_backend(openai_at(&model));
        let sink = Recorder::default();
        let result = super::super::run_streaming_on(&sink, &rt, "when is the launch window", "c1", 6, None, Some("alice"), false).await.unwrap();
        let offered = offered.lock().unwrap().clone();
        let ops = ops.lock().unwrap().clone();
        (offered, sink.events(), result.response, ops)
    }

    fn rag_calls(events: &[(String, Value)]) -> Vec<Value> {
        events.iter().filter(|(k, v)| k == "tool_call" && v["name"] == "noo_rag_query").map(|(_, v)| v.clone()).collect()
    }

    // Past the loop's 50-character floor for an answer after a tool result,
    // or the loop nudges it once and makes one more model call.
    const KB_ANSWER: &str = "The launch window is Tuesday, according to the knowledge base (zircon-4471).";

    fn answer_unless_rag_offered(_n: usize, offered: &[String], _last_tool: &str) -> Reply {
        if offered.iter().any(|t| t == "noo_rag_query") {
            Reply::Call("noo_rag_query", serde_json::json!({"query": "launch window"}))
        } else {
            Reply::Say(KB_ANSWER)
        }
    }

    /// (a) This turn's context carries the knowledge-base results: the
    /// first iteration is not offered `noo_rag_query`, answers from the
    /// results, and runs no retrieval.
    #[tokio::test]
    async fn kb_in_frame_first_iteration_is_not_offered_the_retrieval_tool_and_answers() {
        let (offered, events, response, _ops) = kb_turn(Some("the launch window is Tuesday zircon-4471"), answer_unless_rag_offered).await;
        assert_eq!(offered.len(), 1, "the turn ended in the first iteration: {offered:?}");
        assert!(!offered[0].iter().any(|t| t == "noo_rag_query"), "{:?}", offered[0]);
        assert!(rag_calls(&events).is_empty(), "no retrieval ran: {events:?}");
        assert_eq!(response, KB_ANSWER);
    }

    fn other_tool_then_rag(n: usize, offered: &[String], _last_tool: &str) -> Reply {
        match n {
            0 => Reply::Call("noo_memory_search", serde_json::json!({"query": "launch"})),
            1 if offered.iter().any(|t| t == "noo_rag_query") => Reply::Call("noo_rag_query", serde_json::json!({"query": "a different query"})),
            1 => Reply::Say("the retrieval tool was not offered in iteration 2"),
            _ => Reply::Say(KB_ANSWER),
        }
    }

    /// (b) The same turn: iteration 2 offers the tool, and a different
    /// query runs.
    #[tokio::test]
    async fn kb_in_frame_second_iteration_offers_the_retrieval_tool_again() {
        let (offered, events, response, _ops) = kb_turn(Some("the launch window is Tuesday zircon-4471"), other_tool_then_rag).await;
        assert!(offered.len() >= 2, "{offered:?}");
        assert!(!offered[0].iter().any(|t| t == "noo_rag_query"), "{:?}", offered[0]);
        assert!(offered[1].iter().any(|t| t == "noo_rag_query"), "{:?}", offered[1]);
        let calls = rag_calls(&events);
        assert_eq!(calls.len(), 1, "{events:?}");
        assert_eq!(calls[0]["arguments"]["query"], "a different query");
        assert_eq!(response, KB_ANSWER);
    }

    /// (c) A turn with no knowledge-base text is unchanged: the first
    /// iteration is offered the tool, and the model can call it.
    #[tokio::test]
    async fn without_kb_text_the_first_iteration_is_offered_the_retrieval_tool() {
        let (offered, events, response, _ops) = kb_turn(None, |n, offered, _last_tool| {
            if n == 0 && offered.iter().any(|t| t == "noo_rag_query") {
                Reply::Call("noo_rag_query", serde_json::json!({"query": "launch window"}))
            } else {
                Reply::Say(KB_ANSWER)
            }
        })
        .await;
        assert!(offered[0].iter().any(|t| t == "noo_rag_query"), "{:?}", offered[0]);
        assert_eq!(rag_calls(&events).len(), 1, "{events:?}");
        assert_eq!(response, KB_ANSWER);
    }

    /// (d) Only the retrieval tool is withheld: the first iteration's list is
    /// the second's minus `noo_rag_query`, and still has the other tools.
    #[tokio::test]
    async fn kb_in_frame_withholds_only_the_retrieval_tool() {
        let (offered, _events, _response, _ops) = kb_turn(Some("the launch window is Tuesday zircon-4471"), other_tool_then_rag).await;
        assert!(offered.len() >= 2, "{offered:?}");
        assert!(offered[0].iter().any(|t| t == "noo_memory_search"), "{:?}", offered[0]);
        let mut first = offered[0].clone();
        first.push("noo_rag_query".to_string());
        first.sort();
        let mut second = offered[1].clone();
        second.sort();
        assert_eq!(first, second, "iteration 1 = iteration 2 without noo_rag_query");
    }

    fn rag_call_in_first_iteration_anyway(n: usize, _offered: &[String], last_tool: &str) -> Reply {
        match n {
            0 => Reply::Call("noo_rag_query", serde_json::json!({"query": "launch window"})),
            _ if last_tool.contains("already in the context above") => Reply::Say(KB_ANSWER),
            _ => Reply::Say("the fixed tool result did not arrive"),
        }
    }

    /// (e) The model calls the unoffered tool in iteration 1 anyway: the
    /// call is not run (no `tool_call` event, no `execute_tool` on the
    /// gateway), the model gets the fixed result, and iteration 2 answers.
    #[tokio::test]
    async fn an_unoffered_retrieval_call_in_the_first_iteration_is_not_run() {
        let (offered, events, response, ops) = kb_turn(Some("the launch window is Tuesday zircon-4471"), rag_call_in_first_iteration_anyway).await;
        assert!(!offered[0].iter().any(|t| t == "noo_rag_query"), "{:?}", offered[0]);
        assert!(rag_calls(&events).is_empty(), "no tool_call event: {events:?}");
        assert!(!ops.iter().any(|o| o == "execute_tool"), "the tool never ran: {ops:?}");
        assert_eq!(offered.len(), 2, "{offered:?}");
        assert_eq!(response, KB_ANSWER);
    }
}
