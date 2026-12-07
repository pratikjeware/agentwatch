"""Claude Code hook payloads to events (field names from the hooks reference, 2.1.335)."""

import json
from typing import Any

import pytest

from agentwatch.schema import EventCategory, EventSource, Outcome
from agentwatch.selflineage import SelfAttribution, attribute_chain
from agentwatch.sources.claude_hooks import HookContext, parse_hook, snake_case
from agentwatch.sources.fields import SourceFormatError
from agentwatch.validate import load_validator
from tests.m2_helpers import (
    AWS_KEY_ID,
    AWS_SECRET,
    HOST,
    SIGNATURES,
    T0,
    USER,
    claude_chain,
    img,
)

SESSION = "0b6a3e8e-5f2c-4c1e-9d2a-2f9c1e7a4b10"


def context(*, lineage: bool = True, **overrides: Any) -> HookContext:
    hook = img(500, "/usr/bin/python3", "agentwatch", "hook", "claude-code", ppid=400, start=9)
    chain = claude_chain(hook)
    found = attribute_chain(chain, SIGNATURES) if lineage else SelfAttribution(None, None)
    actor = found.root if lineage else chain[1]
    values: dict[str, Any] = {
        "timestamp": T0,
        "host": HOST,
        "user": USER,
        "lineage": found,
        "actor": actor,
    }
    values.update(overrides)
    return HookContext(**values)


def payload(event: str, **fields: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "session_id": SESSION,
        "transcript_path": "/Users/dev/.claude/projects/x/s.jsonl",
        "cwd": "/Users/dev/project",
        "permission_mode": "default",
        "hook_event_name": event,
    }
    base.update(fields)
    return base


def as_json(ctx: HookContext, data: dict[str, Any]) -> dict[str, Any]:
    event = parse_hook(data, ctx)
    document: dict[str, Any] = json.loads(event.to_json())
    return document


def test_pre_tool_use_bash(repo_root: Any) -> None:
    data = payload(
        "PreToolUse",
        tool_name="Bash",
        tool_input={"command": "ls -la", "description": "List files", "timeout": 120000},
        tool_use_id="toolu_01",
    )
    event = as_json(context(), data)
    assert event["event"] == {
        "category": "agent_tool",
        "action": "tool_call",
        "source": "claude_hooks",
    }
    assert event["tool"] == {
        "name": "Bash",
        "input": {"command": "ls -la", "description": "List files", "timeout": 120000},
        "use_id": "toolu_01",
    }
    assert event["agent"] == {
        "name": "claude_code",
        "session_id": "claude_code-300-20261207T100000Z",
        "depth": 0,
        "root_pid": 300,
        "conversation_id": SESSION,
        "permission_mode": "default",
    }
    assert event["process"] == {
        "pid": 300,
        "ppid": 1,
        "name": "claude",
        "executable": "/Users/dev/.local/bin/claude",
        "start": "2026-12-07T10:00:00Z",
        "working_directory": "/Users/dev/project",
        "parent": {"pid": 1},
    }
    assert "mcp" not in event
    validator = load_validator(repo_root / "schema/agentwatch_event.schema.json")
    assert not list(validator.iter_errors(event))


def test_post_tool_use_redacts_response_and_input() -> None:
    data = payload(
        "PostToolUse",
        tool_name="Bash",
        tool_input={"command": f"echo {AWS_KEY_ID}"},
        tool_response={"stdout": f"aws_secret_access_key={AWS_SECRET}\n", "stderr": ""},
        tool_use_id="toolu_02",
        duration_ms=41,
    )
    ctx = context()
    event = as_json(ctx, data)
    assert event["event"]["outcome"] == "success"
    assert event["event"]["action"] == "tool_result"
    assert event["tool"]["input"] == {"command": "echo [REDACTED:aws_access_key_id]"}
    assert AWS_SECRET not in event["tool"]["response_excerpt"]
    assert "[REDACTED:aws_secret_access_key]" in event["tool"]["response_excerpt"]
    assert event["tool"]["duration_ms"] == 41.0
    assert ctx.stats.redacted == {"aws_access_key_id": 1, "aws_secret_access_key": 1}


def test_post_tool_use_truncates_long_responses() -> None:
    data = payload("PostToolUse", tool_name="Read", tool_response="x" * 5000)
    event = as_json(context(excerpt_chars=100), data)
    assert event["tool"]["response_excerpt"] == "x" * 100 + "…[truncated 4900 chars]"


def test_post_tool_use_failure() -> None:
    data = payload(
        "PostToolUseFailure",
        tool_name="Bash",
        tool_input={"command": "npm test"},
        tool_use_id="toolu_03",
        error="Exit code 1\nError: Cannot find module 'express'",
        is_interrupt=False,
        duration_ms=4187,
    )
    event = as_json(context(), data)
    assert event["event"]["outcome"] == "failure"
    assert "reason" not in event["event"]
    assert event["tool"]["response_excerpt"].startswith("Exit code 1")
    interrupted = as_json(context(), {**data, "is_interrupt": True})
    assert interrupted["event"]["reason"] == "interrupted"


def test_mcp_tool_names() -> None:
    event = as_json(
        context(),
        payload("PreToolUse", tool_name="mcp__github__create_issue", tool_input={"title": "x"}),
    )
    assert event["mcp"] == {"method": "tools/call", "server": "github", "tool_name": "create_issue"}
    reported = as_json(
        context(),
        payload(
            "PostToolUse",
            tool_name="mcp__plugin_x_github__search",
            mcp_server={"name": "plugin:x:github", "source": "plugin"},
            tool_response=[{"type": "text", "text": "ok"}],
        ),
    )
    assert reported["mcp"]["server"] == "plugin:x:github"
    assert reported["tool"]["response_excerpt"] == '[{"type": "text", "text": "ok"}]'
    odd = as_json(context(), payload("PreToolUse", tool_name="mcp__weird"))
    assert odd["mcp"] == {"method": "tools/call"}


def test_user_prompt_submit_is_redacted() -> None:
    event = as_json(context(), payload("UserPromptSubmit", prompt=f"use key {AWS_KEY_ID}"))
    assert event["event"]["category"] == "agent_session"
    assert event["event"]["action"] == "prompt_submit"
    assert event["message"] == "use key [REDACTED:aws_access_key_id]"


def test_session_start_and_end() -> None:
    start = as_json(context(), payload("SessionStart", source="startup", model="claude-opus-5"))
    assert start["event"]["action"] == "session_start"
    assert start["event"]["reason"] == "startup"
    assert start["agent"]["model"] == "claude-opus-5"
    end = as_json(context(), payload("SessionEnd", reason="prompt_input_exit"))
    assert (end["event"]["action"], end["event"]["reason"]) == ("session_end", "prompt_input_exit")


def test_other_events_are_generic() -> None:
    event = parse_hook(payload("SubagentStart", agent_type="Explore"), context())
    assert event.event.category is EventCategory.AGENT_SESSION
    assert event.event.action == "subagent_start"
    assert event.event.source is EventSource.CLAUDE_HOOKS


def test_lineage_fallback_keys_on_claude_session() -> None:
    event = parse_hook(payload("Stop"), context(lineage=False))
    assert event.agent is not None
    assert event.agent.session_id == f"claude_code-{SESSION}"
    assert event.agent.root_pid == 400  # the hook's parent shell
    assert event.process is not None
    assert event.process.name == "zsh"
    bare = parse_hook(payload("Stop"), context(lineage=False, actor=None))
    assert bare.process is None
    assert bare.agent is not None
    assert bare.agent.root_pid == 0


@pytest.mark.parametrize(
    ("data", "message"),
    [
        ({"session_id": SESSION}, "hook_event_name"),
        (payload("PreToolUse"), "tool_name"),
        (payload("PreToolUse", tool_name="Bash", tool_input="ls"), "tool_input"),
        ({"hook_event_name": "Stop"}, "session_id"),
        (payload("Stop; rm -rf"), "unexpected value"),
        (payload("SessionStart", source=7), "source"),
    ],
)
def test_malformed_payloads(data: dict[str, Any], message: str) -> None:
    with pytest.raises(SourceFormatError, match=message):
        parse_hook(data, context())


def test_snake_case() -> None:
    assert snake_case("PostToolUseFailure") == "post_tool_use_failure"
    assert snake_case("Stop") == "stop"
    assert snake_case("PreCompact2") == "pre_compact2"


def test_negative_duration_is_dropped() -> None:
    for bad in (-1, True, "5"):
        event = parse_hook(payload("PostToolUse", tool_name="Read", duration_ms=bad), context())
        assert event.tool is not None
        assert event.tool.duration_ms is None
        assert event.event.outcome is Outcome.SUCCESS
