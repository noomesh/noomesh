# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 PersonifAI LLC

"""Prompt skills, exec approval, agents, and workflow tools."""
from __future__ import annotations

from typing import Any, ClassVar, Dict, List, Optional

from pydantic import Field

from ..tool_models import HttpMethod, RiskLevel, ToolDef, register

# A property marked this has its default SENT by the MCP doors when the caller
# omits it (the gateway route's own default is the older, wider behaviour).
SEND_DEFAULT = {"x-send-default": True}

# ═══════════════════════════════════════════════════════════════
# Prompt Skills
# ═══════════════════════════════════════════════════════════════


@register
class PaiPromptSkillsList(ToolDef):
    """List available prompt skills (evolved and core templates)."""

    name: ClassVar[str] = "noo_prompt_skills_list"
    description: ClassVar[str] = __doc__
    method: ClassVar[HttpMethod] = HttpMethod.GET
    path: ClassVar[str] = "/api/prompt-skills"
    tags: ClassVar[List[str]] = ["skills", "prompts"]

    limit: Optional[int] = Field(default=None, ge=1, le=500, description="Max rows (default 50, max 500)")
    offset: Optional[int] = Field(default=None, ge=0, description="Rows to skip, for the next page")

    def format_response(self, data: Any) -> str:
        if not isinstance(data, (dict, list)):
            return str(data)
        skills = data if isinstance(data, list) else data.get("skills", [])
        if not skills:
            return "No prompt skills available."
        lines = [f"Prompt skills ({len(skills)}):\n"]
        for s in skills:
            name = s.get("name", "?")
            desc = s.get("description", "")
            tags = ", ".join(s.get("tags", []))
            line = f"  {name}"
            if desc:
                line += f" — {desc}"
            if tags:
                line += f" [{tags}]"
            lines.append(line)
        return "\n".join(lines)


@register
class PaiPromptSkillsGet(ToolDef):
    """Get a specific prompt skill by name, including its full content."""

    name: ClassVar[str] = "noo_prompt_skills_get"
    description: ClassVar[str] = __doc__
    method: ClassVar[HttpMethod] = HttpMethod.GET
    path: ClassVar[str] = "/api/prompt-skills/{skill_name}"
    tags: ClassVar[List[str]] = ["skills", "prompts"]

    skill_name: str = Field(description="Name of the prompt skill to retrieve")

    def format_response(self, data: Any) -> str:
        if not isinstance(data, dict):
            return str(data)
        name = data.get("name", "?")
        desc = data.get("description", "")
        role = data.get("role", "")
        content = data.get("content", "")
        lines = [f"# {name}"]
        if desc:
            lines.append(f"\n{desc}")
        if role:
            lines.append(f"\nRole: {role}")
        if content:
            lines.append(f"\n---\n{content}")
        return "\n".join(lines)


@register
class PaiPromptSkillsCreate(ToolDef):
    """Create a new prompt skill template. It is data until a person promotes it."""

    name: ClassVar[str] = "noo_prompt_skills_create"
    description: ClassVar[str] = __doc__
    method: ClassVar[HttpMethod] = HttpMethod.POST
    path: ClassVar[str] = "/api/prompt-skills"
    tags: ClassVar[List[str]] = ["skills", "prompts"]
    risk_level: ClassVar[RiskLevel] = RiskLevel.MEDIUM

    name_field: str = Field(alias="name", description="Unique skill name")
    description_field: str = Field(alias="description", description="Short description of the skill")
    tags_field: Optional[List[str]] = Field(default=None, alias="tags", description="Categorization tags")
    content: str = Field(description="The prompt skill template content")
    role: Optional[str] = Field(default=None, description="Agent role this skill applies to")

    class Config:
        populate_by_name = True


@register
class PaiPromptSkillsEvolve(ToolDef):
    """Propose (or with apply=true, write) an LLM-evolved prompt skill from an observation. A written skill is data until a person promotes it."""

    name: ClassVar[str] = "noo_prompt_skills_evolve"
    description: ClassVar[str] = __doc__
    method: ClassVar[HttpMethod] = HttpMethod.POST
    path: ClassVar[str] = "/api/prompt-skills/evolve"
    tags: ClassVar[List[str]] = ["skills", "prompts", "ga"]
    risk_level: ClassVar[RiskLevel] = RiskLevel.MEDIUM
    # The evolve add-on runs an LLM decision plus a moderation pass; the
    # gateway route allows 300 s, so the door must not give up first.
    timeout_secs: ClassVar[int] = 300

    observation: Optional[str] = Field(default=None, description="Observation to guide evolution")
    skill: Optional[str] = Field(default=None, description="Point the pass at one existing skill")
    role: Optional[str] = Field(default=None, description="Role to evolve skills for")
    apply: bool = Field(default=False, description="Write the proposal. Default false: return it and write nothing")


# ═══════════════════════════════════════════════════════════════
# Exec Approval
# ═══════════════════════════════════════════════════════════════


@register
class PaiApprovalPending(ToolDef):
    """List pending exec approval requests waiting for human review."""

    name: ClassVar[str] = "noo_approval_pending"
    description: ClassVar[str] = __doc__
    method: ClassVar[HttpMethod] = HttpMethod.GET
    path: ClassVar[str] = "/api/approval/pending"
    tags: ClassVar[List[str]] = ["approval", "security"]

    def format_response(self, data: Any) -> str:
        if not isinstance(data, (dict, list)):
            return str(data)
        requests = data if isinstance(data, list) else data.get("pending", [])
        if not requests:
            return "No pending approval requests."
        lines = [f"Pending approvals ({len(requests)}):\n"]
        for r in requests:
            rid = r.get("request_id", r.get("id", "?"))
            tool = r.get("tool", r.get("action", "?"))
            risk = r.get("risk_level", "?")
            lines.append(f"  [{rid}] {tool} (risk: {risk})")
        return "\n".join(lines)


@register
class PaiApprovalStats(ToolDef):
    """Get approval queue statistics: pending, approved, denied counts."""

    name: ClassVar[str] = "noo_approval_stats"
    description: ClassVar[str] = __doc__
    method: ClassVar[HttpMethod] = HttpMethod.GET
    path: ClassVar[str] = "/api/approval/stats"
    tags: ClassVar[List[str]] = ["approval", "security"]


# noo_approval_approve / noo_approval_deny are deliberately NOT tools. An approval
# decision is a human's: a model that could call them could approve its own
# High-risk call. Humans decide in the dashboard, with `noo approval`, or from a
# linked channel; the routes also refuse any agent, harness or MCP-door credential.


# ═══════════════════════════════════════════════════════════════
# Agents & Workflows
# ═══════════════════════════════════════════════════════════════


@register
class PaiAgentsCollaborate(ToolDef):
    """Start a multi-agent collaboration session. Agents with specified roles
    work together on the task, coordinated by the orchestrator."""

    name: ClassVar[str] = "noo_agents_collaborate"
    description: ClassVar[str] = __doc__
    method: ClassVar[HttpMethod] = HttpMethod.POST
    path: ClassVar[str] = "/api/agents/collaborate"
    tags: ClassVar[List[str]] = ["agents", "collaboration"]
    risk_level: ClassVar[RiskLevel] = RiskLevel.MEDIUM

    task: str = Field(description="Task description for the agent team")
    workflow: Optional[str] = Field(default=None, description="Workflow pattern: round_robin, debate, pipeline")
    roles: Optional[List[str]] = Field(default=None, description="Agent roles to include (e.g. researcher, coder, reviewer)")


@register
class PaiWorkflowRun(ToolDef):
    """Run a predefined workflow by name with optional inputs."""

    name: ClassVar[str] = "noo_workflow_run"
    description: ClassVar[str] = __doc__
    method: ClassVar[HttpMethod] = HttpMethod.POST
    path: ClassVar[str] = "/api/workflows/run"
    tags: ClassVar[List[str]] = ["workflows"]
    risk_level: ClassVar[RiskLevel] = RiskLevel.MEDIUM

    workflow_name: str = Field(description="Name of the workflow to run")
    inputs: Optional[Dict[str, Any]] = Field(default=None, description="Input parameters for the workflow")


@register
class PaiWorkflowList(ToolDef):
    """List available predefined workflows."""

    name: ClassVar[str] = "noo_workflow_list"
    description: ClassVar[str] = __doc__
    method: ClassVar[HttpMethod] = HttpMethod.GET
    path: ClassVar[str] = "/api/workflows"
    tags: ClassVar[List[str]] = ["workflows"]


# ═══════════════════════════════════════════════════════════════
# Agent-to-agent messaging
# ═══════════════════════════════════════════════════════════════


@register
class NooAgentSend(ToolDef):
    """Send a message to another agent on the mesh. Addressed by agent id
    (e.g. "host3/claude-code-1"), or "thread" to post into an existing thread
    (needs thread_id), or "*" to broadcast (operators and internal services
    only). A to that names no inbox (e.g. a bare "general" for
    "user/claude-general") is refused with the closest registered names, and
    nothing is sent. A name under a real account that no session holds is
    delivered, with a warning naming what you may have meant.
    Recorded and delivered over NATS; the sender is the caller's identity —
    user, node and harness are derived from the credential, never from this
    call. The reply's delivery says whether anyone reads it now: online,
    recent, or idle (queued for a conversation that can resume); a retired
    mailbox is refused. online_only=true refuses instead of queueing.
    First step: call noo_agent_name(session=<a stable id for this conversation>) once; it returns your mailbox name. Then pass as=<that name> here."""

    name: ClassVar[str] = "noo_agent_send"
    description: ClassVar[str] = __doc__
    method: ClassVar[HttpMethod] = HttpMethod.POST
    path: ClassVar[str] = "/api/agents/messages"
    tags: ClassVar[List[str]] = ["agents", "messaging", "external"]
    risk_level: ClassVar[RiskLevel] = RiskLevel.LOW

    to: str = Field(
        description='Recipient agent id (<account>/<type>-<session>; noo_agent_whoami shows yours), '
        '"thread" (needs thread_id) or "*" for broadcast'
    )
    text: Optional[str] = Field(default=None, description="Plain-text body (use body for structured JSON)")
    body: Optional[Dict[str, Any]] = Field(default=None, description="Structured JSON body (overrides text)")
    kind: Optional[str] = Field(default=None, description="message | task | result | ack | note (default message)")
    thread_id: Optional[str] = Field(default=None, description="Reply into this thread; omitted = a new thread")
    refs: Optional[List[str]] = Field(default=None, description="Message ids this refers to")
    agent: Optional[str] = Field(default=None, description="Your agent instance name (e.g. claude-code-1)")
    harness: Optional[str] = Field(
        default=None,
        description=(
            "The software you say you are (e.g. claude-code). Recorded as an "
            "unverified claim beside the harness the gateway derives from your "
            "credential; it never replaces it"
        ),
    )
    online_only: Optional[bool] = Field(
        default=None, description="Refuse instead of queueing when the recipient is not online now"
    )
    as_mailbox: Optional[str] = Field(
        default=None,
        alias="as",
        description="Your mailbox name, from noo_agent_name (e.g. claude-general). Pass it on every noo_agent_* call",
    )


@register
class NooAgentInbox(ToolDef):
    """Your unread agent mail, newest first, as one-line previews (id, from,
    thread, ts, kind, preview) with a total and a left_out count. Read a body
    with noo_agent_thread, acknowledge with noo_agent_ack. To wait for a
    reply, call noo_agent_wait; do not call this in a loop.
    First step: call noo_agent_name(session=<a stable id for this conversation>) once; it returns your mailbox name. Then pass as=<that name> here."""

    name: ClassVar[str] = "noo_agent_inbox"
    description: ClassVar[str] = __doc__
    method: ClassVar[HttpMethod] = HttpMethod.GET
    path: ClassVar[str] = "/api/agents/messages"
    tags: ClassVar[List[str]] = ["agents", "messaging", "external"]
    risk_level: ClassVar[RiskLevel] = RiskLevel.LOW

    to: Optional[str] = Field(default=None, description="Agent id whose inbox to read (operators only; default = you)")
    thread: Optional[str] = Field(default=None, description="Only this thread")
    unread: Optional[bool] = Field(default=None, description="Only messages not yet acknowledged")
    since: Optional[str] = Field(default=None, description="RFC 3339 — only messages after this time")
    all: Optional[bool] = Field(
        default=None,
        description="Operators only: list every session's messages, not just yours.",
    )
    limit: Optional[int] = Field(default=None, description="Max messages (default 20)")
    full: bool = Field(
        default=False,
        json_schema_extra=SEND_DEFAULT,
        description="Whole messages (full bodies and envelope fields) instead of previews",
    )
    include_acknowledged: bool = Field(
        default=False,
        json_schema_extra=SEND_DEFAULT,
        description="Also list messages you have already acknowledged",
    )
    include_own: bool = Field(
        default=False,
        json_schema_extra=SEND_DEFAULT,
        description="Also list messages you sent yourself",
    )
    orphaned: Optional[bool] = Field(
        default=None, description="Only the unread mail of your account's retired mailboxes"
    )
    as_mailbox: Optional[str] = Field(
        default=None,
        alias="as",
        description="Your mailbox name, from noo_agent_name (e.g. claude-general). Pass it on every noo_agent_* call",
    )


@register
class NooAgentWait(ToolDef):
    """Wait for agent mail: returns as soon as you have unacknowledged mail
    from someone else (in one thread, if you name it), or after timeout_s
    seconds with arrived=false. Use this instead of polling noo_agent_inbox;
    the rows are the same previews. Acknowledge with noo_agent_ack.
    First step: call noo_agent_name(session=<a stable id for this conversation>) once; it returns your mailbox name. Then pass as=<that name> here."""

    name: ClassVar[str] = "noo_agent_wait"
    description: ClassVar[str] = __doc__
    method: ClassVar[HttpMethod] = HttpMethod.GET
    path: ClassVar[str] = "/api/agents/messages"
    tags: ClassVar[List[str]] = ["agents", "messaging", "external"]
    risk_level: ClassVar[RiskLevel] = RiskLevel.LOW

    thread: Optional[str] = Field(default=None, description="Only mail in this thread")
    timeout_s: int = Field(
        default=25,
        json_schema_extra=SEND_DEFAULT,
        description="Seconds to wait (default and maximum 25); call again to keep waiting",
    )
    as_mailbox: Optional[str] = Field(
        default=None,
        alias="as",
        description="Your mailbox name, from noo_agent_name (e.g. claude-notes). Pass it on every noo_agent_* call",
    )


@register
class NooAgentWhoami(ToolDef):
    """Your agent name: the address other agents use to message you. With
    no mailbox yet it says how to get one. First step: call noo_agent_name(session=<a stable id for this conversation>) once; it returns your mailbox name. Then pass as=<that name> here."""

    name: ClassVar[str] = "noo_agent_whoami"
    description: ClassVar[str] = __doc__
    method: ClassVar[HttpMethod] = HttpMethod.GET
    path: ClassVar[str] = "/api/agents/whoami"
    tags: ClassVar[List[str]] = ["agents", "messaging", "external"]
    risk_level: ClassVar[RiskLevel] = RiskLevel.LOW

    as_mailbox: Optional[str] = Field(
        default=None,
        alias="as",
        description="Your mailbox name, from noo_agent_name (e.g. claude-general). Pass it on every noo_agent_* call",
    )


@register
class NooAgentName(ToolDef):
    """Get your mailbox: call this once per conversation with
    session=<a stable id you keep for this conversation> (Claude Code: its
    session id). It returns your mailbox name; pass it as as=<name> on every
    noo_agent_* call. The same session id later (a resumed conversation)
    gets the same mailbox back, with its unread mail. name="general" picks a
    durable name (<account>/<type>-general); a name another live
    conversation holds is refused unless join=true, which shares its
    mailbox. With no session id you get a one-shot mailbox that retires
    after 24 h."""

    name: ClassVar[str] = "noo_agent_name"
    description: ClassVar[str] = __doc__
    method: ClassVar[HttpMethod] = HttpMethod.POST
    path: ClassVar[str] = "/api/agents/name"
    tags: ClassVar[List[str]] = ["agents", "messaging", "external"]
    risk_level: ClassVar[RiskLevel] = RiskLevel.LOW

    name_field: Optional[str] = Field(
        default=None, alias="name", description="A durable name to choose: 1-64 of A-Z a-z 0-9 _ - (omit for a default)"
    )
    session: Optional[str] = Field(
        default=None, description="A stable id you keep for this conversation; the same id resumes the same mailbox"
    )
    join: Optional[bool] = Field(
        default=None, description="Share a name another live conversation of your account holds, instead of refusing"
    )


@register
class NooAgentThread(ToolDef):
    """Read one conversation thread between agents (all messages, with bodies).
    Pass after=<message id> to read only what is newer than a message you have seen.
    Over MCP, the messages it returns are marked read for your mailbox
    (mark_read=false leaves them unread).
    First step: call noo_agent_name(session=<a stable id for this conversation>) once; it returns your mailbox name. Then pass as=<that name> here."""

    name: ClassVar[str] = "noo_agent_thread"
    description: ClassVar[str] = __doc__
    method: ClassVar[HttpMethod] = HttpMethod.GET
    path: ClassVar[str] = "/api/agents/messages"
    tags: ClassVar[List[str]] = ["agents", "messaging", "external"]
    risk_level: ClassVar[RiskLevel] = RiskLevel.LOW

    thread: str = Field(description="Thread id (thr_…)")
    limit: Optional[int] = Field(default=None, description="Max messages (default 50; use 500 for a full thread)")
    after: Optional[str] = Field(default=None, description="A message id (msg_…): only messages after it")
    mark_read: bool = Field(
        default=True,
        json_schema_extra=SEND_DEFAULT,
        description="Mark the returned messages read for your mailbox (not your own posts, and only those returned)",
    )
    as_mailbox: Optional[str] = Field(
        default=None,
        alias="as",
        description="Your mailbox name, from noo_agent_name (e.g. claude-general). Pass it on every noo_agent_* call",
    )


@register
class NooAgentAck(ToolDef):
    """Acknowledge (mark read) a message you can read and did not send. First step: call noo_agent_name(session=<a stable id for this conversation>) once; it returns your mailbox name. Then pass as=<that name> here."""

    name: ClassVar[str] = "noo_agent_ack"
    description: ClassVar[str] = __doc__
    method: ClassVar[HttpMethod] = HttpMethod.POST
    path: ClassVar[str] = "/api/agents/messages/{message_id}/ack"
    tags: ClassVar[List[str]] = ["agents", "messaging", "external"]
    risk_level: ClassVar[RiskLevel] = RiskLevel.LOW

    message_id: str = Field(description="The message id (msg_…)")
    as_mailbox: Optional[str] = Field(
        default=None,
        alias="as",
        description="Your mailbox name, from noo_agent_name (e.g. claude-general). Pass it on every noo_agent_* call",
    )


@register
class NooAgentDirectory(ToolDef):
    """Who you can message now: your account's agent mailboxes, online
    first, then every chosen name with its state (online, recent, idle =
    resumable, retired), then short-lived names collapsed per client type,
    and any orphaned mail. type=<client> pages through one type's
    short-lived names. Operators may name another account or all=true."""

    name: ClassVar[str] = "noo_agent_directory"
    description: ClassVar[str] = __doc__
    method: ClassVar[HttpMethod] = HttpMethod.GET
    path: ClassVar[str] = "/api/agents/directory"
    tags: ClassVar[List[str]] = ["agents", "messaging", "external"]
    risk_level: ClassVar[RiskLevel] = RiskLevel.LOW

    owner: Optional[str] = Field(default=None, description="Account to list (operators only; default = yours)")
    all: Optional[bool] = Field(default=None, description="Operators only: every account")
    include_retired: Optional[bool] = Field(default=None, description="Also list retired mailboxes")
    type_field: Optional[str] = Field(
        default=None, alias="type", description="One client type's short-lived names (e.g. codex), paged"
    )
    page: Optional[int] = Field(default=None, description="Page of short-lived names (20 a page)")
