# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 PersonifAI LLC

"""Inference and coding tools — prompt execution, agentic runs, coding tasks."""
from __future__ import annotations

from typing import Any, ClassVar, Dict, List, Optional

from pydantic import Field

from ..tool_models import HttpMethod, RiskLevel, ToolDef, register


@register
class PaiInference(ToolDef):
    """Run a prompt through the cluster inference pipeline. Automatically resolves
    a backend (local-first, cloud fallback). Returns the model's response text."""

    name: ClassVar[str] = "noo_inference"
    description: ClassVar[str] = __doc__
    method: ClassVar[HttpMethod] = HttpMethod.POST
    path: ClassVar[str] = "/api/inference"
    tags: ClassVar[List[str]] = ["core", "inference", "external"]
    risk_level: ClassVar[RiskLevel] = RiskLevel.MEDIUM
    # Pin to a single agentic iteration. POST /api/inference goes to Rust's
    # native_inference, which by default runs the FULL agentic loop (tools +
    # iterations). When the *coordinator itself* invokes noo_inference as a
    # tool that re-enters the loop and times out at 120s every time. Forcing
    # max_iterations=1 makes this a single-turn LLM call as the description
    # promises (use noo_agentic_inference if recursive agentic behaviour is
    # actually desired).
    timeout_secs: ClassVar[int] = 120

    prompt: str = Field(description="The prompt to send for inference")
    model: Optional[str] = Field(default=None, description="Model name (auto-selected if omitted)")
    backend: Optional[str] = Field(default=None, description="Backend type: vllm, ollama, llamacpp")
    node: Optional[str] = Field(default=None, description=(
        "Prefer a specific cluster node by id (e.g. 'host9') — sends the "
        "prompt to the model running ON that node first; if it cannot "
        "answer, the mesh does and the result says so. Use when the user "
        "addresses a particular node ('ask host9 ...')."
    ))
    node_strict: bool = Field(default=False, description=(
        "With node: answer from that node ONLY, never another (locality or "
        "privacy). Fails when the node cannot answer."
    ))
    max_tokens: Optional[int] = Field(default=None, description="Maximum tokens to generate")
    temperature: Optional[float] = Field(default=None, description="Sampling temperature (0.0-2.0)")
    context: bool = Field(default=True, description=(
        "Set false for context-free generation — a function, a conversion, a "
        "draft from a spec in the prompt. The prompt goes to the model as the "
        "only message: the user's memory and documents are NOT included, and "
        "no conversation is recorded. Far cheaper (tens of prompt tokens "
        "instead of thousands). Leave true when the answer needs what the "
        "user has stored."
    ))

    def get_body(self) -> Optional[dict]:
        body = super().get_body() or {}
        body.setdefault("max_iterations", 1)
        body.setdefault("channel", "tool_call")
        return body

    def format_response(self, data: Any) -> str:
        if isinstance(data, dict):
            return data.get("response", data.get("text", str(data)))
        return str(data)


@register
class PaiInferenceBatch(ToolDef):
    """Run many chat prompts as one batch and get every answer back in one result.

    One call takes `items` (each with an `id` and a `prompt` or `messages`; its own optional
    `system`, `model`, `max_tokens`, `temperature`) and `defaults` (the same optional fields, plus
    `messages` shared by every item). Items run in parallel across the mesh, at most `concurrency`
    at a time, each under its own limits; one item failing never fails the others. A small batch
    that finishes within `wait` seconds (0-25, default 20) comes back complete in this same call.
    A larger one returns its `batch_id` and the items finished so far: poll it with
    noo_inference_batch_status (it can wait up to 25 seconds per call) until `status` is completed,
    partial, cancelled or expired, and stop it with noo_inference_batch_cancel.

    Each item in the answer has `id`, `state` (queued, running, done, failed or cancelled), `text`,
    `usage` (prompt and completion tokens), `served` (which node and model answered), `elapsed_ms`
    and, when it failed, an `error` with a `code` and `message`. The answer also has `counts`,
    `truncated`, `returned`, `total` and, when more items remain than one page, `next`.

    Many personas over one shared task: put the task in `defaults.messages` (or
    `defaults.system`), then give each item its own `system` (the persona) and `id`.

    Limits: at most 64 items per batch (256 at operator tier), at most 4 live batches per
    account, 60 submits per hour. This door carries at most 256 KiB per call, so a larger batch
    goes through `noo inference batch` or POST /api/inference/batches. The full field set per item
    (`tools`, `response_format`, `reasoning`, `node`) needs operator tier; a user-tier account
    sends text prompts, `system`, `model`, `max_tokens` and `temperature`. This tool takes no
    idempotency key (the door cannot set the request header the route reads it from); to retry a
    submit safely use the CLI or HTTP with an Idempotency-Key."""

    name: ClassVar[str] = "noo_inference_batch"
    description: ClassVar[str] = __doc__
    method: ClassVar[HttpMethod] = HttpMethod.POST
    path: ClassVar[str] = "/api/inference/batches"
    tags: ClassVar[List[str]] = ["inference", "batch", "external"]
    risk_level: ClassVar[RiskLevel] = RiskLevel.MEDIUM
    # The route holds the call up to `wait` (<= 25 s) before it answers; outlast it.
    timeout_secs: ClassVar[int] = 40

    items: List[Dict[str, Any]] = Field(description=(
        "The chat items, 1-64 (256 at operator tier). Each: id (required, unique, 1-128 characters), "
        "prompt (one user message) or messages ([{role, content}]; not both; may be omitted when "
        "defaults.messages is set), and optionally system, model, max_tokens, temperature."
    ))
    defaults: Optional[Dict[str, Any]] = Field(default=None, description=(
        "Fields every item inherits unless it sets its own: model, max_tokens, temperature, system, "
        "messages (a shared conversation the items each add their own system to)."
    ))
    concurrency: Optional[int] = Field(default=None, ge=1, le=16, description="Items running at once (1-16, default 8)")
    deadline_s: Optional[int] = Field(default=None, ge=1, le=7200, description=(
        "Seconds after which items not yet started end failed with code deadline (1-7200, default 1800)"
    ))
    wait: Optional[int] = Field(default=None, ge=0, le=25, description=(
        "Seconds to hold this call for the batch to finish (0-25, default 20); 0 answers at once with the handle"
    ))


@register
class PaiInferenceBatchStatus(ToolDef):
    """Status, counts and items of a chat batch, optionally waiting for progress.

    `wait` (seconds, 0-25, default 0 = answer at once) holds the call until the batch ends or, with
    `after_done`, until more than that many items have ended: pass the `counts.done + counts.failed
    + counts.cancelled` you last saw to be woken by the next one instead of polling in a loop. The
    items come in submit order, one page per call: `limit` (1-200, default 50) and `offset`; when
    `truncated` is true the answer's `next` is the `offset` that fetches the rest, and `returned` and
    `total` count this page and the whole batch. Each item has `id`, `state`, `text`, `usage`,
    `served`, `elapsed_ms` and, when it failed, `error`. Only the account that submitted a batch (or
    an operator) can read it: any other id is "not found". Results are kept for 24 hours."""

    name: ClassVar[str] = "noo_inference_batch_status"
    description: ClassVar[str] = __doc__
    method: ClassVar[HttpMethod] = HttpMethod.GET
    path: ClassVar[str] = "/api/inference/batches/{batch_id}"
    # The route holds the request up to `wait` (<= 25s); outlast it.
    timeout_secs: ClassVar[int] = 40
    tags: ClassVar[List[str]] = ["inference", "batch", "status", "external"]

    batch_id: str = Field(description="The batch id from noo_inference_batch")
    wait: Optional[int] = Field(
        default=None, ge=0, le=25,
        description="Seconds to wait for the batch to end, or for progress past after_done, before answering (0-25, default 0)",
    )
    after_done: Optional[int] = Field(default=None, ge=0, description=(
        "With wait: answer as soon as more than this many items have ended (done, failed or cancelled)"
    ))
    limit: Optional[int] = Field(default=None, ge=1, le=200, description="Items per page (default 50, max 200)")
    offset: Optional[int] = Field(default=None, ge=0, description="Items to skip, from the answer's `next.offset`")


@register
class PaiInferenceBatchCancel(ToolDef):
    """Cancel a chat batch you submitted.

    The running items are stopped, the items not yet started end as cancelled and the results
    already finished are kept. The answer is the batch as noo_inference_batch_status shows it plus
    `cancel` ("requested", or "already_ended" when it had finished). A batch that is not yours is
    "not found"."""

    name: ClassVar[str] = "noo_inference_batch_cancel"
    description: ClassVar[str] = __doc__
    method: ClassVar[HttpMethod] = HttpMethod.DELETE
    path: ClassVar[str] = "/api/inference/batches/{batch_id}"
    tags: ClassVar[List[str]] = ["inference", "batch", "external"]
    risk_level: ClassVar[RiskLevel] = RiskLevel.MEDIUM

    batch_id: str = Field(description="The batch id to cancel")


@register
class PaiDecide(ToolDef):
    """Choose one of your listed options for each of many items, under one rule.

    Use it to sort, label, route or screen: the same short question about up to 64 texts, where
    the answer must be one of a fixed list. For free text use noo_inference; for different prompts
    per item use noo_inference_batch. Each item is judged alone: it does not see the other items.

    `spec` holds the `rule` (what to decide, in plain words) and the `options` (2 to 20, each an
    `id` and, better, a `description` of when it applies). Add an option such as `unclear` when an
    item may fit none: the model has to choose one of the list. An answer is always the `id` of a
    listed option, never other text.

    The answer has `results` in the order sent. Each has `id`, `state` (done or failed), `choice`
    (the option's id, null when failed), `reason` (one short sentence when you asked with
    `reason: true`), `served` and, when failed, an `error` with `code`, `message` and `retry_safe`:
    invalid_choice (the model's reply was not a listed option), context_too_small (send a shorter
    item), deadline (`timeout_s` ran out) or backend_error (no model answered). One item failing
    never fails the others: send the failed ones with `retry_safe` true again. `counts` has total,
    done and failed. `confidence` (0 to 1) is null unless a decision engine answered.

    `served` names the model that answered. `served.fallback` true means another model answered
    than was asked for, usually a general chat model because no decision model is serving. The
    choice is still one of your options; check a sample if it matters which model judged.

    Limits: 1-64 items, 16 KiB of text per item, 8 KiB of rule, 500 characters per option
    description, `timeout_s` 1-60 for the whole call. This door carries at most 256 KiB per call:
    split a larger set into several calls, or send it to the HTTP route. Not available inside an
    agent loop yet: a run started with noo_agentic_inference cannot call it."""

    name: ClassVar[str] = "noo_decide"
    description: ClassVar[str] = __doc__
    method: ClassVar[HttpMethod] = HttpMethod.POST
    path: ClassVar[str] = "/api/inference/decisions"
    tags: ClassVar[List[str]] = ["inference", "decision", "external"]
    risk_level: ClassVar[RiskLevel] = RiskLevel.MEDIUM
    # The route answers within `timeout_s` (<= 60 s); outlast it.
    timeout_secs: ClassVar[int] = 75

    items: List[Dict[str, Any]] = Field(description=(
        "The items to judge, 1-64. Each: id (required, unique, 1-128 characters) and text (required, at most 16 KiB)."
    ))
    spec: Dict[str, Any] = Field(description=(
        "What to decide: rule (required, at most 8 KiB), options (required, 2-20 of {id, description}: id 1-64 "
        "characters and not a single letter, description at most 500 characters) and optionally id, your own label for "
        "this spec, returned as spec_id."
    ))
    model: Optional[str] = Field(default=None, description=(
        "A model class, alias or served model. Leave it out for the mesh's decision model"
    ))
    reason: Optional[bool] = Field(default=None, description="Add one short sentence per answer saying why (default false; slower)")
    timeout_s: Optional[int] = Field(default=None, ge=1, le=60, description="Seconds for the whole call (1-60, default 30)")


@register
class PaiAgenticInference(ToolDef):
    """Run a prompt through the coordinator's agentic loop. The coordinator plans,
    calls tools, and iterates until it has a complete answer. Returns the final
    response and a list of tool calls made during reasoning."""

    name: ClassVar[str] = "noo_agentic_inference"
    description: ClassVar[str] = __doc__
    method: ClassVar[HttpMethod] = HttpMethod.POST
    path: ClassVar[str] = "/api/agent/run"
    tags: ClassVar[List[str]] = ["core", "inference", "agent", "external"]
    risk_level: ClassVar[RiskLevel] = RiskLevel.MEDIUM
    timeout_secs: ClassVar[int] = 180

    prompt: str = Field(description="The prompt for the agentic coordinator")
    model: Optional[str] = Field(default=None, description="Model name (auto-selected if omitted)")
    backend: Optional[str] = Field(default=None, description="Backend type: vllm, ollama, llamacpp")
    max_iterations: Optional[int] = Field(default=None, description="Max agentic loop iterations")
    tools_enabled: bool = Field(default=True, description="Whether tools are available to the agent")

    def format_response(self, data: Any) -> str:
        if not isinstance(data, dict):
            return str(data)
        parts = []
        response = data.get("response", data.get("answer", ""))
        if response:
            parts.append(response)
        tool_calls = data.get("tool_calls", data.get("tools_used", []))
        if tool_calls:
            parts.append("\nTool calls:")
            for tc in tool_calls:
                if isinstance(tc, dict):
                    name = tc.get("name", tc.get("tool", "?"))
                    status = tc.get("status", tc.get("result", ""))
                    parts.append(f"  - {name}: {status}")
                else:
                    parts.append(f"  - {tc}")
        iterations = data.get("iterations")
        if iterations is not None:
            parts.append(f"\n({iterations} iterations)")
        return "\n".join(parts) if parts else str(data)


@register
class PaiCodingTask(ToolDef):
    """Submit a coding task to Claude Code (runs as async subprocess).
    Returns a task_id for tracking.

    `engine` must be "claude" (the default): the real Anthropic API, which
    costs API $. The "local" engine was removed when PR #316 deleted the
    gateway's Anthropic-compat endpoint that it depended on."""

    name: ClassVar[str] = "noo_coding_task"
    description: ClassVar[str] = __doc__
    method: ClassVar[HttpMethod] = HttpMethod.POST
    path: ClassVar[str] = "/api/coding/task"
    # NOT "external": this spawns a Claude Code subprocess on the
    # controller — arbitrary code execution. Internal /mcp only.
    tags: ClassVar[List[str]] = ["core", "coding"]
    risk_level: ClassVar[RiskLevel] = RiskLevel.MEDIUM
    parallelizable: ClassVar[bool] = False
    timeout_secs: ClassVar[int] = 300

    task: Optional[str] = Field(default=None, description="Description of the coding task to perform")
    command: Optional[str] = Field(default=None, description="Alternative field for task description")
    # Named task_description with alias because a field literally named
    # `description` shadows the ClassVar tool metadata in Pydantic v2 —
    # `cls.description` then raises AttributeError and every catalog
    # build (hub list_tools, get_enabled_tools, to_tool_schema) 500s.
    task_description: Optional[str] = Field(
        default=None,
        alias="description",
        description="Alias for 'task' (some models guess this name); use 'task' preferentially",
    )
    context: Optional[str] = Field(default=None, description="Additional context (file paths, constraints)")
    engine: Optional[str] = Field(
        default="claude",
        description=(
            "Which LLM runs the coding loop. Only 'claude' (Anthropic API, "
            "costs money) is valid; any other value is rejected."
        ),
    )

    def model_post_init(self, __context):
        """Accept 'command' or 'description' as alias for 'task'."""
        if not self.task and self.command:
            self.task = self.command
        if not self.task and self.task_description:
            self.task = self.task_description
        if not self.task:
            raise ValueError("Either 'task' or 'command' must be provided")

    def format_response(self, data: Any) -> str:
        if isinstance(data, dict):
            # Surface backend errors directly so the model + user see them.
            # Previously a missing task_id was masked by a "?" default and
            # missing success was not checked at all — empty {} responses
            # came back as "Coding task submitted: task_id=?" looking
            # successful when the gateway had no handler at all.
            err = data.get("error")
            if err or data.get("success") is False:
                return f"Coding task FAILED: {err or 'unknown error'}"
            task_id = data.get("task_id")
            if not task_id:
                return (
                    "Coding task FAILED: gateway returned no task_id "
                    "(backend handler likely missing or misconfigured). "
                    f"Raw response: {data}"
                )
            msg = data.get("message") or "task started"
            return f"Coding task submitted: task_id={task_id} — {msg}"
        return str(data)
