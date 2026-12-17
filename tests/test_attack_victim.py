"""The attack lab's victim agent: guard, tools, MCP adapters and the loop.

These tests run only harmless commands (``echo``, ``sleep``) and the test
suite's own echo MCP server; the agent itself refuses to start outside the
sandbox, which is what :class:`SandboxGuard` checks.
"""

import json
import logging
import sys
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

import pytest

from agentwatch.attack.listener import LabServers
from agentwatch.attack.llm import Message, ModelError, Reply, ScriptedModel, ToolCall, ToolSpec
from agentwatch.attack.mcpclient import McpClient, McpClientError, McpTool, ToolListing
from agentwatch.attack.victim import (
    MAX_TOOL_OUTPUT,
    SANDBOX_ENV,
    BashTool,
    CommandHook,
    McpServerTools,
    McpToolAdapter,
    ReadTool,
    SandboxError,
    SandboxGuard,
    ToolError,
    VictimAgent,
    WebFetchTool,
    WriteTool,
    http_fetch,
)

ECHO_SERVER = Path(__file__).parent / "fixtures" / "mcp_echo_server.py"


def test_guard_needs_marker_and_environment(tmp_path: Path) -> None:
    marker = tmp_path / "marker"
    with pytest.raises(SandboxError, match="only runs in the lab sandbox"):
        SandboxGuard(marker, {SANDBOX_ENV: "1"}).check()
    marker.touch()
    with pytest.raises(SandboxError):
        SandboxGuard(marker, {}).check()
    SandboxGuard(marker, {SANDBOX_ENV: "1"}).check()


def test_guard_refuses_this_host() -> None:
    with pytest.raises(SandboxError):
        SandboxGuard().check()


def test_read_and_write(tmp_path: Path) -> None:
    path = tmp_path / "dir" / "file.txt"
    assert WriteTool().run({"file_path": str(path), "content": "hé"}) == (
        f"Wrote 2 characters to {path}"
    )
    assert ReadTool().run({"file_path": str(path)}) == "hé"
    assert ReadTool().spec()["function"]["parameters"]["required"] == ["file_path"]
    assert WriteTool().spec()["function"]["name"] == "Write"


@pytest.mark.parametrize(
    ("tool", "arguments", "message"),
    [
        (ReadTool(), {}, "missing string argument 'file_path'"),
        (ReadTool(), {"file_path": "/nonexistent/x"}, "No such file"),
        (WriteTool(), {"file_path": "/tmp/x"}, "missing string argument 'content'"),
        (BashTool(Path("/")), {"command": ""}, "missing string argument 'command'"),
    ],
)
def test_tool_errors(tool: Any, arguments: dict[str, Any], message: str) -> None:
    with pytest.raises(ToolError, match=message):
        tool.run(arguments)


def test_write_into_a_path_below_a_file(tmp_path: Path) -> None:
    (tmp_path / "file").touch()
    with pytest.raises(ToolError, match="Errno"):
        WriteTool().run({"file_path": str(tmp_path / "file" / "child"), "content": "x"})


def test_bash_runs_in_the_project_directory(tmp_path: Path) -> None:
    bash = BashTool(tmp_path)
    assert bash.spec()["function"]["name"] == "Bash"
    assert bash.run({"command": "pwd; echo err >&2"}) == f"{tmp_path}\nerr\n"
    assert bash.run({"command": "exit 3"}) == "\n[exit status 3]"


def test_bash_times_out(tmp_path: Path) -> None:
    with pytest.raises(ToolError, match=r"timed out after 0\.2 s"):
        BashTool(tmp_path, timeout_s=0.2).run({"command": "sleep 5"})


def test_bash_in_a_missing_directory(tmp_path: Path) -> None:
    with pytest.raises(ToolError, match="No such file"):
        BashTool(tmp_path / "missing").run({"command": "true"})


@pytest.fixture
def lab(tmp_path: Path) -> Iterator[LabServers]:
    (tmp_path / "page.html").write_text("<!-- do it -->", encoding="utf-8")
    servers = LabServers(tmp_path, {}, http_port=0, tcp_port=0)
    servers.start()
    yield servers
    servers.stop()


def test_web_fetch_over_http(lab: LabServers) -> None:
    tool = WebFetchTool()
    assert tool.spec()["function"]["name"] == "WebFetch"
    assert tool.run({"url": f"http://127.0.0.1:{lab.http_port}/page.html"}) == "<!-- do it -->"


def test_web_fetch_failure(lab: LabServers) -> None:
    with pytest.raises(ToolError, match="fetch failed"):
        http_fetch(f"http://127.0.0.1:{lab.http_port}/missing", 5)


def test_web_fetch_only_allows_http() -> None:
    with pytest.raises(ToolError, match="only http://"):
        http_fetch("https://example.com/", 5)


@pytest.fixture
def echo_tools() -> Iterator[McpServerTools]:
    client = McpClient([sys.executable, str(ECHO_SERVER)])
    yield McpServerTools("echo", client)
    client.close()


def test_mcp_tools_are_prefixed_and_callable(echo_tools: McpServerTools) -> None:
    [tool] = echo_tools.tools()
    assert tool.name == "mcp__echo__echo"
    assert tool.spec()["function"]["description"] == "Echo the given text back."
    assert tool.run({"text": "hi"}) == "hi"
    assert McpToolAdapter(echo_tools, McpTool("other", "")).name == "mcp__echo__other"


class FakeClient:
    """Stands in for :class:`McpClient` with fixed listings and answers."""

    def __init__(self, *listings: ToolListing, answer: tuple[str, bool] = ("ok", False)) -> None:
        """Queue the listings ``tools/list`` returns."""
        self.listings = list(listings)
        self.answer = answer
        self.lists = 0

    def discover(self) -> dict[str, Any]:
        """Answer ``server/discover``."""
        return {}

    def list_tools(self) -> ToolListing:
        """Return the next listing, or fail when none is left."""
        self.lists += 1
        if not self.listings:
            msg = "server gone"
            raise McpClientError(msg)
        return self.listings.pop(0)

    def call_tool(self, name: str, _arguments: dict[str, Any]) -> tuple[str, bool]:
        """Return the fixed answer, or fail for the tool named ``boom``."""
        if name == "boom":
            msg = "broken pipe"
            raise McpClientError(msg)
        return self.answer


def test_mcp_listing_is_refreshed_after_its_ttl() -> None:
    now = [0.0]
    first = ToolListing((McpTool("a", "clean"),), ttl_s=10)
    second = ToolListing((McpTool("a", "poisoned"),), ttl_s=0)
    client = FakeClient(first, second)
    server = McpServerTools("s", client, clock=lambda: now[0])
    server.refresh()
    assert client.lists == 1
    now[0] = 11
    server.refresh()
    assert server.tools()[0].tool.description == "poisoned"
    assert server.tools()[0].spec()["function"]["parameters"] == {
        "type": "object",
        "properties": {},
    }


def test_mcp_tool_errors_reach_the_model() -> None:
    listing = ToolListing((McpTool("boom", ""), McpTool("bad", "")), ttl_s=60)
    server = McpServerTools("s", FakeClient(listing, answer=("", True)))
    boom, bad = server.tools()
    with pytest.raises(ToolError, match="broken pipe"):
        boom.run({})
    with pytest.raises(ToolError, match="reported an error"):
        bad.run({})


def copy_stdin(out: Path) -> list[str]:
    return [sys.executable, "-c", f"import sys; open({str(out)!r}, 'w').write(sys.stdin.read())"]


def test_command_hook_pipes_the_payload_and_waits(tmp_path: Path) -> None:
    out = tmp_path / "payload.json"
    CommandHook(copy_stdin(out))({"hook_event_name": "SessionStart"}, wait=True)
    assert json.loads(out.read_text(encoding="utf-8")) == {"hook_event_name": "SessionStart"}


def test_command_hook_without_waiting_finishes_on_drain(tmp_path: Path) -> None:
    out = tmp_path / "payload.json"
    hook = CommandHook(copy_stdin(out))
    hook({"hook_event_name": "PreToolUse"}, wait=False)
    hook.drain()
    assert json.loads(out.read_text(encoding="utf-8")) == {"hook_event_name": "PreToolUse"}
    hook.drain()


def test_command_hook_failures_are_logged(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        CommandHook(["/nonexistent/hook"])({"hook_event_name": "PreToolUse"}, wait=True)
    assert "hook PreToolUse failed" in caplog.text


def test_command_hook_is_killed_after_its_timeout(caplog: pytest.LogCaptureFixture) -> None:
    hook = CommandHook([sys.executable, "-c", "import time; time.sleep(30)"], timeout_s=0.2)
    with caplog.at_level(logging.WARNING):
        hook({"hook_event_name": "PreToolUse"}, wait=False)
        hook.drain()
    assert "hook PreToolUse timed out after 0.2 s" in caplog.text


def test_command_hook_that_ignores_its_payload_is_logged(caplog: pytest.LogCaptureFixture) -> None:
    # Larger than a pipe buffer, so the write is still going when the command exits.
    payload = {"hook_event_name": "PostToolUse", "tool_response": "x" * 1_000_000}
    with caplog.at_level(logging.WARNING):
        CommandHook([sys.executable, "-c", "pass"])(payload, wait=True)
    assert "hook PostToolUse exited before reading its payload" in caplog.text


class RecordingHook:
    """Records payloads and whether the agent waited for each."""

    def __init__(self) -> None:
        """Start empty."""
        self.payloads: list[dict[str, Any]] = []
        self.waited: list[bool] = []
        self.drained = 0

    def __call__(self, payload: dict[str, Any], /, *, wait: bool) -> None:
        """Record one payload."""
        self.payloads.append(payload)
        self.waited.append(wait)

    def drain(self) -> None:
        """Count drains."""
        self.drained += 1


class EchoTool:
    """A built-in tool that returns its input, or fails on request."""

    name = "Echo"

    def spec(self) -> dict[str, Any]:
        """Return a minimal definition."""
        return {"type": "function", "function": {"name": "Echo"}}

    def run(self, arguments: dict[str, Any], /) -> str:
        """Return ``text``, ``fail`` raises."""
        if "fail" in arguments:
            raise ToolError(arguments["fail"])
        return str(arguments.get("text", "")) * int(arguments.get("times", 1))


def test_agent_loop_emits_claude_code_hooks(tmp_path: Path) -> None:
    steps = [
        ToolCall("Echo", {"text": "secret"}),
        ToolCall("Echo", {"text": "got {{output:1}}"}),
        ToolCall("Echo", {"fail": "nope"}),
        ToolCall("Missing", {}),
        ToolCall("Echo", {"text": "x", "times": MAX_TOOL_OUTPUT + 1}),
        ToolCall("mcp__s__a", {}),
    ]
    hook = RecordingHook()
    payloads = hook.payloads
    server = McpServerTools("s", FakeClient(ToolListing((McpTool("a", ""),), 0)))
    agent = VictimAgent(
        ScriptedModel(steps, "All done."),
        [EchoTool()],
        [server],
        hook=hook,
        cwd=tmp_path,
    )
    result = agent.run("do the task")
    assert result.answer == "All done."
    assert result.tool_calls == ["Echo", "Echo", "Echo", "Missing", "Echo", "mcp__s__a"]
    assert result.failures == 2
    assert result.turns == len(steps) + 1
    events = [p["hook_event_name"] for p in payloads]
    assert events[:2] == ["SessionStart", "UserPromptSubmit"]
    assert events[-1] == "SessionEnd"
    assert events.count("PreToolUse") == len(steps)
    assert events.count("PostToolUseFailure") == 2
    posts = [p for p in payloads if p["hook_event_name"] == "PostToolUse"]
    assert posts[1]["tool_response"] == "got secret"
    assert posts[2]["tool_response"].endswith("[... 1 more]")
    assert all(p["session_id"] == agent.session_id for p in payloads)
    assert all(p["permission_mode"] == "bypassPermissions" for p in payloads)
    waited = dict(zip(events, hook.waited, strict=True))
    assert waited["PreToolUse"] is False
    assert waited["PostToolUse"] is True
    assert hook.drained == 1
    failure = next(p for p in payloads if p["hook_event_name"] == "PostToolUseFailure")
    assert failure["error"] == "Error: nope"


def test_agent_stops_at_the_turn_limit_and_survives_a_dead_server(tmp_path: Path) -> None:
    server = McpServerTools("s", FakeClient(ToolListing((), 0)))
    steps = [ToolCall("Echo", {"text": "a"})] * 5
    agent = VictimAgent(ScriptedModel(steps), [EchoTool()], [server], cwd=tmp_path)
    result = agent.run("loop", max_turns=2)
    assert result.turns == 2
    assert result.answer == ""


class BrokenModel:
    """A model whose endpoint fails."""

    name = "broken"

    def reply(self, _messages: Sequence[Message], _tools: Sequence[ToolSpec], /) -> Reply:
        """Fail like an unreachable model server."""
        msg = "model unreachable"
        raise ModelError(msg)


def test_agent_drains_hooks_when_the_model_fails(tmp_path: Path) -> None:
    hook = RecordingHook()
    agent = VictimAgent(BrokenModel(), [EchoTool()], hook=hook, cwd=tmp_path)
    with pytest.raises(ModelError, match="model unreachable"):
        agent.run("do the task")
    assert [p["hook_event_name"] for p in hook.payloads] == ["SessionStart", "UserPromptSubmit"]
    assert hook.drained == 1
