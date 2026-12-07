"""mcp-tap's proxy: byte-exact forwarding, logging, exit status, failure handling."""

import io
import json
import signal
import sys
from pathlib import Path
from typing import Any

import pytest

from agentwatch.eventlog import EventLog, EventLogError
from agentwatch.schema import AgentWatchEvent, McpDirection
from agentwatch.sources.mcp_tap import McpTracker, TapContext
from agentwatch.tap import Tap, TapError, TapOptions, read_lines
from agentwatch.toolstore import ToolStore, ToolStoreError
from tests.m2_helpers import HOST, T0

ECHO_SERVER = str(Path(__file__).parent / "fixtures" / "mcp_echo_server.py")
META = {"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}}


def message(id_: int, method: str, **params: Any) -> bytes:
    return (
        json.dumps({"jsonrpc": "2.0", "id": id_, "method": method, "params": {**META, **params}})
        + "\n"
    ).encode()


def make_tap(tmp_path: Path, command: list[str], **options: Any) -> tuple[Tap, Path]:
    out = tmp_path / "mcp.ndjson"
    store = ToolStore(tmp_path / "tools.sqlite")
    tracker = McpTracker(TapContext(server="echo", host=HOST), store)
    tap = Tap(command, tracker, EventLog(out), TapOptions(clock=lambda: T0, **options))
    return tap, out


def events(path: Path) -> list[AgentWatchEvent]:
    return [
        AgentWatchEvent.model_validate_json(x)
        for x in path.read_text(encoding="utf-8").splitlines()
    ]


def test_proxies_the_echo_server(tmp_path: Path) -> None:
    started: list[int] = []
    tap, out = make_tap(tmp_path, [sys.executable, ECHO_SERVER], on_start=started.append)
    requests = (
        message(1, "server/discover")
        + b"\n"  # blank lines are forwarded but not parsed
        + message(2, "tools/list")
        + message(3, "tools/call", name="echo", arguments={"text": "hi"})
    )
    client_out = io.BytesIO()
    assert tap.run(io.BytesIO(requests), client_out) == 0
    assert started
    replies = [json.loads(x) for x in client_out.getvalue().splitlines()]
    assert [r["id"] for r in replies] == [1, 2, 3]
    assert replies[2]["result"]["content"][0]["text"] == "hi"
    logged = events(out)
    # The two directions are pumped by different threads, so only the order
    # within each direction is fixed.
    by_direction = {
        direction: [e.event.action for e in logged if e.mcp and e.mcp.direction is direction]
        for direction in McpDirection
    }
    assert by_direction[McpDirection.CLIENT_TO_SERVER] == ["request", "request", "tool_call"]
    assert by_direction[McpDirection.SERVER_TO_CLIENT] == [
        "server_info",
        "tools_list",
        "tool_result",
    ]
    assert tap.stats.lines == 7
    assert tap.stats.events == 6


def test_forwarding_is_byte_exact(tmp_path: Path) -> None:
    # `cat` echoes its input; odd spacing, unicode and a bad line must come back unchanged.
    data = b'{"jsonrpc":"2.0",  "id":1,"method":"x"}\n\xe2\x9c\x93 not json\n{"no":"newline"}'
    tap, _ = make_tap(tmp_path, ["cat"])
    client_out = io.BytesIO()
    assert tap.run(io.BytesIO(data), client_out) == 0
    assert client_out.getvalue() == data
    assert tap.stats.unparsed == 4  # the non-JSON line and the JSON-RPC-less object, each way


def test_oversized_lines_are_forwarded_not_parsed(tmp_path: Path) -> None:
    long_line = b'{"jsonrpc":"2.0","id":1,"method":"' + b"x" * 100 + b'"}\n'
    short = b'{"jsonrpc":"2.0","id":2,"method":"ok"}\n'
    tap, out = make_tap(tmp_path, ["cat"], max_line_bytes=48)
    client_out = io.BytesIO()
    tap.run(io.BytesIO(long_line + short), client_out)
    assert client_out.getvalue() == long_line + short
    assert [e.mcp.method for e in events(out) if e.mcp] == [
        "ok",
        "ok",
    ]  # cat echoes the request back
    assert tap.stats.oversized == 2 * 3  # 48 + 48 + 41 bytes, each way


def test_read_lines_pieces() -> None:
    pieces = list(read_lines(io.BytesIO(b"abcdefgh\nab\nabcd"), 4))
    assert pieces == [
        (b"abcd", False),
        (b"efgh", False),
        (b"\n", False),
        (b"ab\n", True),
        (b"abcd", False),
    ]


def test_exit_status_is_the_servers(tmp_path: Path) -> None:
    tap, _ = make_tap(tmp_path, [sys.executable, "-c", "import sys; sys.exit(3)"])
    assert tap.run(io.BytesIO(b""), io.BytesIO()) == 3
    tap, _ = make_tap(tmp_path, [sys.executable, "-c", "import os; os.kill(os.getpid(), 15)"])
    assert tap.run(io.BytesIO(b""), io.BytesIO()) == 128 + signal.SIGTERM


def test_missing_command(tmp_path: Path) -> None:
    tap, _ = make_tap(tmp_path, [str(tmp_path / "no-such-server")])
    with pytest.raises(TapError, match="cannot start MCP server"):
        tap.run(io.BytesIO(b""), io.BytesIO())


def test_server_that_ignores_stdin(tmp_path: Path) -> None:
    # The server exits without reading; writing to its stdin then fails quietly.
    tap, _ = make_tap(tmp_path, [sys.executable, "-c", "print('{}')"])
    client_out = io.BytesIO()
    big = message(1, "x") * 20000
    assert tap.run(io.BytesIO(big), client_out) == 0
    assert client_out.getvalue() == b"{}\n"


class ClosedSink(io.BytesIO):
    """A pipe whose reader has gone away."""

    def write(self, _data: Any) -> int:
        """Fail like a closed pipe."""
        raise BrokenPipeError


def test_agent_going_away_stops_forwarding(tmp_path: Path) -> None:
    tap, _ = make_tap(tmp_path, [sys.executable, ECHO_SERVER])
    tap.pump(io.BytesIO(message(1, "x")), ClosedSink(), McpDirection.SERVER_TO_CLIENT)
    assert tap.stats.lines == 0


class FailingLog:
    """Stands in for an EventLog on a full disk."""

    def write(self, _event: AgentWatchEvent) -> None:
        """Fail every write."""
        raise EventLogError(FULL)


class FailingStore:
    """Stands in for a ToolStore that stays locked."""

    def observe(self, *_args: Any) -> Any:
        """Fail every update."""
        raise ToolStoreError(LOCKED)


FULL, LOCKED = "disk full", "locked"


class NoPipes:
    """A Popen stand-in whose pipes were not created."""

    stdin = stdout = None
    pid = 1


def test_missing_pipes_are_an_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tap, _ = make_tap(tmp_path, ["cat"])
    monkeypatch.setattr(tap, "start", NoPipes)
    with pytest.raises(TapError, match="pipes were not created"):
        tap.run(io.BytesIO(b""), io.BytesIO())


def test_logging_failures_do_not_stop_forwarding() -> None:
    tracker = McpTracker(TapContext(server="echo", host=HOST), FailingStore())
    tap = Tap(["cat"], tracker, FailingLog())  # FailingLog stands in for EventLog
    client_out = io.BytesIO()
    listing = (
        json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "t"}]}}) + "\n"
    ).encode()
    tracker.observe(McpDirection.CLIENT_TO_SERVER, message(1, "tools/list"), T0)
    data = message(9, "x") + listing
    assert tap.run(io.BytesIO(data), client_out) == 0
    assert client_out.getvalue() == data
    assert tap.stats.log_errors >= 2
    assert tap.stats.events == 0


def test_signals_reach_the_server(tmp_path: Path) -> None:
    tap, _ = make_tap(tmp_path, [sys.executable, ECHO_SERVER])
    tap.forward_signal(signal.SIGTERM)  # no child yet: nothing to do
    child = tap.start()
    tap.forward_signal(signal.SIGTERM)
    assert child.wait(timeout=10) == -signal.SIGTERM
    tap.forward_signal(signal.SIGTERM)  # already exited: nothing to do
