"""Claude Code hook payloads to common-schema events (README M2).

Claude Code runs a command hook with one JSON object on stdin. The fields used
here were checked against the hooks reference
(https://code.claude.com/docs/en/hooks, Claude Code 2.1.335, 2026-12-07):

* every event: ``session_id``, ``cwd``, ``hook_event_name``, and on most
  events ``permission_mode``;
* ``PreToolUse``: ``tool_name``, ``tool_input``, ``tool_use_id``;
* ``PostToolUse``: the same plus ``tool_response`` and ``duration_ms``;
* ``PostToolUseFailure``: ``error``, ``is_interrupt`` and ``duration_ms``
  instead of ``tool_response``;
* ``UserPromptSubmit``: ``prompt``;
* ``SessionStart``: ``source`` (startup, resume, clear, compact, fork) and
  ``model``;
* ``SessionEnd``: ``reason``.

Any other event (``Stop``, ``SubagentStart``, ...) becomes a generic
``agent_session`` event whose action is the event name in snake case, so a
hook registered for more events still logs something useful.

MCP tools appear as ``mcp__<server>__<tool>``; for those the event also gets
an ``mcp`` object naming the server and tool, so hook events and mcp-tap
events can be matched on ``mcp.server`` and ``mcp.tool_name``.

This module is pure: the caller supplies the clock, host facts and lineage in
a :class:`HookContext`. Every string taken from the payload is redacted and
bounded (:mod:`agentwatch.redact`).
"""

import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from agentwatch.redact import DEFAULT_MAX_CHARS, RedactionStats, clean_text, sanitize
from agentwatch.schema import (
    Agent,
    AgentWatchEvent,
    EventCategory,
    EventInfo,
    EventSource,
    Host,
    Mcp,
    Outcome,
    ParentProcess,
    Process,
    Tool,
    User,
)
from agentwatch.selflineage import SelfAttribution
from agentwatch.sources.fields import (
    Record,
    SourceFormatError,
    optional_mapping,
    optional_string,
    string,
)
from agentwatch.telemetry import ProcessImage

AGENT_NAME = "claude_code"
"""Agent signature name used when lineage cannot find the Claude Code process."""

DEFAULT_EXCERPT_CHARS = 2048
"""Default length of ``tool.response_excerpt`` and ``message``."""

_MCP_NAME_PARTS = 3
"""``mcp__<server>__<tool>`` splits into the prefix, the server and the tool."""

_CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


@dataclass(frozen=True, slots=True)
class HookContext:
    """Facts the payload does not carry.

    Attributes:
        timestamp: When the hook ran (payloads have no timestamp).
        host: The ``host`` object.
        user: The ``user`` object (the hook runs as the agent's user).
        lineage: Where the hook process sits below an agent.
        actor: Image for ``process``: the agent root when lineage found it,
            else the hook's parent process; ``None`` if neither is known.
        max_chars: Bound on each string in ``tool.input``.
        excerpt_chars: Bound on ``tool.response_excerpt`` and ``message``.
        stats: Collects what redaction changed.
    """

    timestamp: datetime
    host: Host
    user: User | None
    lineage: SelfAttribution
    actor: ProcessImage | None
    max_chars: int = DEFAULT_MAX_CHARS
    excerpt_chars: int = DEFAULT_EXCERPT_CHARS
    stats: RedactionStats = field(default_factory=RedactionStats)


@dataclass(frozen=True, slots=True)
class _Parts:
    """The event-specific pieces a builder returns."""

    category: EventCategory
    action: str
    outcome: Outcome | None = None
    reason: str | None = None
    tool: Tool | None = None
    mcp: Mcp | None = None
    message: str | None = None
    model: str | None = None


def snake_case(name: str) -> str:
    """Convert a hook event name to an event action.

    Args:
        name: For example ``SubagentStart``.

    Returns:
        For example ``subagent_start``.

    Raises:
        SourceFormatError: If the name has characters other than letters and
            digits, or does not start with a letter.
    """
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9]*", name):
        msg = f"hook_event_name: unexpected value {name!r:.80}"
        raise SourceFormatError(msg)
    return _CAMEL_BOUNDARY.sub("_", name).lower()


def _excerpt(value: Any, ctx: HookContext) -> str | None:
    if value is None:
        return None
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    return clean_text(text, ctx.excerpt_chars, ctx.stats)


def _duration(payload: Record) -> float | None:
    value = payload.get("duration_ms")
    if isinstance(value, bool) or not isinstance(value, int | float) or value < 0:
        return None
    return float(value)


def _mcp(payload: Record, tool_name: str) -> Mcp | None:
    if not tool_name.startswith("mcp__"):
        return None
    parts = tool_name.split("__", 2)
    complete = len(parts) == _MCP_NAME_PARTS
    server = parts[1] if complete and parts[1] else None
    reported = optional_mapping(payload, "mcp_server")
    if reported is not None:
        server = optional_string(reported, "name", "mcp_server.") or server
    return Mcp(
        method="tools/call",
        server=server,
        tool_name=parts[2] if complete and parts[2] else None,
    )


def _tool(payload: Record, ctx: HookContext, response: str | None = None) -> Tool:
    tool_input = optional_mapping(payload, "tool_input")
    return Tool(
        name=string(payload, "tool_name"),
        input=sanitize(dict(tool_input), ctx.max_chars, ctx.stats) if tool_input else None,
        response_excerpt=response,
        use_id=optional_string(payload, "tool_use_id"),
        duration_ms=_duration(payload),
    )


def _pre_tool_use(payload: Record, ctx: HookContext) -> _Parts:
    tool = _tool(payload, ctx)
    return _Parts(EventCategory.AGENT_TOOL, "tool_call", tool=tool, mcp=_mcp(payload, tool.name))


def _post_tool_use(payload: Record, ctx: HookContext) -> _Parts:
    tool = _tool(payload, ctx, _excerpt(payload.get("tool_response"), ctx))
    return _Parts(
        EventCategory.AGENT_TOOL,
        "tool_result",
        outcome=Outcome.SUCCESS,
        tool=tool,
        mcp=_mcp(payload, tool.name),
    )


def _post_tool_use_failure(payload: Record, ctx: HookContext) -> _Parts:
    tool = _tool(payload, ctx, _excerpt(payload.get("error"), ctx))
    return _Parts(
        EventCategory.AGENT_TOOL,
        "tool_result",
        outcome=Outcome.FAILURE,
        reason="interrupted" if payload.get("is_interrupt") is True else None,
        tool=tool,
        mcp=_mcp(payload, tool.name),
    )


def _user_prompt_submit(payload: Record, ctx: HookContext) -> _Parts:
    prompt = optional_string(payload, "prompt")
    return _Parts(EventCategory.AGENT_SESSION, "prompt_submit", message=_excerpt(prompt, ctx))


def _session_start(payload: Record, _ctx: HookContext) -> _Parts:
    return _Parts(
        EventCategory.AGENT_SESSION,
        "session_start",
        reason=optional_string(payload, "source"),
        model=optional_string(payload, "model"),
    )


def _session_end(payload: Record, _ctx: HookContext) -> _Parts:
    return _Parts(
        EventCategory.AGENT_SESSION, "session_end", reason=optional_string(payload, "reason")
    )


_BUILDERS: dict[str, Callable[[Record, HookContext], _Parts]] = {
    "PreToolUse": _pre_tool_use,
    "PostToolUse": _post_tool_use,
    "PostToolUseFailure": _post_tool_use_failure,
    "UserPromptSubmit": _user_prompt_submit,
    "SessionStart": _session_start,
    "SessionEnd": _session_end,
}


def _agent(payload: Record, ctx: HookContext, model: str | None) -> Agent:
    conversation = string(payload, "session_id")
    attribution = ctx.lineage.attribution
    if attribution is not None:
        name, session, root_pid = attribution.name, attribution.session_id, attribution.root_pid
    else:
        # Lineage failed (the Claude Code process could not be read): keep the
        # event, keyed on Claude's own session id, rather than drop it.
        name, session = AGENT_NAME, f"{AGENT_NAME}-{conversation}"
        root_pid = ctx.actor.pid if ctx.actor is not None else 0
    return Agent(
        name=name,
        session_id=session,
        depth=0,
        root_pid=root_pid,
        conversation_id=conversation,
        model=model,
        permission_mode=optional_string(payload, "permission_mode"),
    )


def _process(payload: Record, actor: ProcessImage | None) -> Process | None:
    if actor is None:
        return None
    return Process(
        pid=actor.pid,
        ppid=actor.ppid,
        name=actor.name,
        executable=actor.executable,
        start=actor.start_time,
        working_directory=optional_string(payload, "cwd"),
        parent=ParentProcess(pid=actor.ppid) if actor.ppid is not None else None,
    )


def parse_hook(payload: Record, ctx: HookContext) -> AgentWatchEvent:
    """Build the event for one hook payload.

    Hook events describe what the agent itself did, so ``agent.depth`` is 0
    and ``process`` is the agent root (with the session's ``cwd`` as
    ``process.working_directory``). The root's arguments are left out: the
    sensor events already carry them, and Claude Code's command line is
    kilobytes long (it embeds settings JSON) and would repeat in every event.

    Args:
        payload: The decoded stdin JSON object.
        ctx: Clock, host, lineage and bounds.

    Returns:
        A validated event with ``event.source`` ``claude_hooks``.

    Raises:
        SourceFormatError: If a required field is missing or has the wrong
            type (``hook_event_name``, ``session_id``, and ``tool_name`` for
            tool events).
    """
    event_name = string(payload, "hook_event_name")
    builder = _BUILDERS.get(event_name)
    if builder is not None:
        parts = builder(payload, ctx)
    else:
        parts = _Parts(EventCategory.AGENT_SESSION, snake_case(event_name))
    return AgentWatchEvent(
        timestamp=ctx.timestamp,
        event=EventInfo(
            category=parts.category,
            action=parts.action,
            source=EventSource.CLAUDE_HOOKS,
            outcome=parts.outcome,
            reason=parts.reason,
        ),
        host=ctx.host,
        user=ctx.user,
        process=_process(payload, ctx.actor),
        agent=_agent(payload, ctx, parts.model),
        tool=parts.tool,
        mcp=parts.mcp,
        message=parts.message,
    )
