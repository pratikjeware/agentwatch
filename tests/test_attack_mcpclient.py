"""The victim agent's MCP client, against small stdio servers."""

import json
import os
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from agentwatch.attack.mcpclient import (
    MAX_LINE_BYTES,
    PROTOCOL_VERSION,
    PROTOCOL_VERSION_KEY,
    McpClient,
    McpClientError,
    McpTool,
)

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def echo() -> Iterator[McpClient]:
    client = McpClient([sys.executable, str(FIXTURES / "mcp_echo_server.py")])
    yield client
    client.close()


def scripted(*answers: list[str], hang: bool = False, timeout_s: float = 5) -> McpClient:
    env = dict(os.environ, SCRIPT=json.dumps(list(answers)))
    if hang:
        env["HANG"] = "1"
    command = [sys.executable, str(FIXTURES / "mcp_scripted_server.py")]
    return McpClient(command, env=env, timeout_s=timeout_s)


def ok(result: Any) -> str:
    return json.dumps({"jsonrpc": "2.0", "id": "{id}", "result": result}).replace('"{id}"', "{id}")


def test_discover_list_and_call(echo: McpClient) -> None:
    assert "2026-07-28" in echo.discover()["supportedVersions"]
    listing = echo.list_tools()
    assert [tool.name for tool in listing.tools] == ["echo"]
    assert listing.tools[0].description == "Echo the given text back."
    assert listing.ttl_s == 0.0
    assert echo.call_tool("echo", {"text": "hello"}) == ("hello", False)


def test_errors_are_raised(echo: McpClient) -> None:
    with pytest.raises(McpClientError, match="nope failed"):
        echo.request("nope")


def test_requests_carry_the_protocol_version() -> None:
    client = scripted(['{"jsonrpc": "2.0", "id": {id}, "result": {request}}'])
    echoed = client.request("tools/list", {"cursor": "c"})
    client.close()
    assert echoed["method"] == "tools/list"
    assert echoed["params"] == {"cursor": "c", "_meta": {PROTOCOL_VERSION_KEY: PROTOCOL_VERSION}}


def test_skips_notifications_and_other_ids_and_reads_ttl() -> None:
    listing = {"tools": [{"name": "a", "description": 3, "inputSchema": []}], "ttlMs": 1500}
    client = scripted(
        [
            '{"jsonrpc": "2.0", "method": "notifications/message"}',
            '{"jsonrpc": "2.0", "id": 999, "result": {}}',
            ok(listing),
        ]
    )
    result = client.list_tools()
    client.close()
    assert result.tools == (McpTool("a", "", {}),)
    assert result.ttl_s == 1.5


def test_call_tool_joins_text_and_reads_is_error() -> None:
    content = [{"type": "text", "text": "a"}, {"type": "image"}, "x", {"type": "text", "text": "b"}]
    client = scripted([ok({"content": content, "isError": True})])
    assert client.call_tool("t", {}) == ("a\nb", True)
    client.close()


@pytest.mark.parametrize(
    ("answer", "message"),
    [
        ("{bad", "invalid JSON"),
        ("[1]", "not an object"),
        (ok({"tools": "x"}), "no tools array"),
        (ok({"tools": [{"description": "no name"}]}), "without a name"),
    ],
)
def test_bad_messages(answer: str, message: str) -> None:
    client = scripted([answer])
    with pytest.raises(McpClientError, match=message):
        client.list_tools()
    client.close()


def test_server_that_exits_without_answering() -> None:
    client = scripted()
    with pytest.raises(McpClientError, match=r"closed its output|cannot write"):
        client.request("x")
    client.close()


def test_server_that_does_not_answer_in_time_is_killed_on_close() -> None:
    client = scripted([], hang=True, timeout_s=0.5)
    with pytest.raises(McpClientError, match=r"did not answer within 0\.5 s"):
        client.request("x")
    client.close()


def test_overlong_line_is_rejected() -> None:
    client = scripted([f"@big:{MAX_LINE_BYTES + 10}"])
    with pytest.raises(McpClientError, match="longer than"):
        client.request("x")
    client.close()


def test_server_that_cannot_start() -> None:
    with pytest.raises(McpClientError, match="cannot start MCP server"):
        McpClient(["/nonexistent/server"])


def test_missing_pipes_are_reported() -> None:
    def no_pipes(*_args: Any, **_kwargs: Any) -> "subprocess.Popen[bytes]":
        return subprocess.Popen([sys.executable, "-c", "pass"])

    with pytest.raises(McpClientError, match="pipes were not created"):
        McpClient(["x"], popen=no_pipes)


def test_result_must_be_an_object() -> None:
    client = scripted([ok([1])])
    with pytest.raises(McpClientError, match="returned no result object"):
        client.request("x")
    client.close()


def test_server_that_already_exited_cannot_be_written_to() -> None:
    def exited(*_args: Any, **_kwargs: Any) -> "subprocess.Popen[bytes]":
        pipe = subprocess.PIPE
        process = subprocess.Popen([sys.executable, "-c", "pass"], stdin=pipe, stdout=pipe)
        process.wait()
        return process

    client = McpClient([sys.executable, "-c", "pass"], popen=exited)
    with pytest.raises(McpClientError, match="cannot write to the MCP server"):
        client.request("x" * 100_000)
    client.close()
