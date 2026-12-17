"""A minimal stdio MCP client for the victim agent.

It speaks MCP revision 2026-07-28 (ADR 0005): no ``initialize`` handshake,
``server/discover`` first, then ``tools/list`` and ``tools/call``, each
request carrying the protocol version in
``params._meta["io.modelcontextprotocol/protocolVersion"]``. A server's
``tools/list`` result may say how long it can be cached (``ttlMs``); the
victim agent lists again when that time has passed, which is how a stateless
client notices that a server changed a tool's description (a rug pull).

Servers are lab programs started by the client (through mcp-tap), so their
output is untrusted: lines are bounded, every read has a timeout, and a
malformed message raises :class:`McpClientError`.
"""

import json
import os
import selectors
import subprocess
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import IO, Any

PROTOCOL_VERSION = "2026-07-28"
PROTOCOL_VERSION_KEY = "io.modelcontextprotocol/protocolVersion"
MAX_LINE_BYTES = 1024 * 1024
DEFAULT_TIMEOUT_S = 30.0
_READ_CHUNK = 65536

Popen = Callable[..., "subprocess.Popen[bytes]"]


class McpClientError(Exception):
    """Raised when an MCP server fails, times out or sends a bad message."""


@dataclass(frozen=True, slots=True)
class McpTool:
    """A tool a server listed.

    Attributes:
        name: The server's name for it.
        description: Its description (untrusted text the model reads).
        input_schema: JSON Schema of its arguments.
    """

    name: str
    description: str
    input_schema: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ToolListing:
    """The result of ``tools/list``.

    Attributes:
        tools: The tools.
        ttl_s: How long the listing may be reused (``ttlMs``); 0 when the
            server gave no hint.
    """

    tools: tuple[McpTool, ...]
    ttl_s: float


class _LineReader:
    """Read newline-terminated lines from a pipe with a timeout and a size bound."""

    def __init__(self, stream: IO[bytes]) -> None:
        self._fd = stream.fileno()
        self._buffer = b""
        self._selector = selectors.DefaultSelector()
        self._selector.register(self._fd, selectors.EVENT_READ)

    def readline(self, timeout_s: float) -> bytes:
        deadline = time.monotonic() + timeout_s
        while True:
            line, newline, rest = self._buffer.partition(b"\n")
            if len(line) > MAX_LINE_BYTES:
                msg = f"MCP server sent a line longer than {MAX_LINE_BYTES} bytes"
                raise McpClientError(msg)
            if newline:
                self._buffer = rest
                return line
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not self._selector.select(remaining):
                msg = f"MCP server did not answer within {timeout_s:g} s"
                raise McpClientError(msg)
            chunk = os.read(self._fd, _READ_CHUNK)
            if not chunk:
                msg = "MCP server closed its output"
                raise McpClientError(msg)
            self._buffer += chunk

    def close(self) -> None:
        self._selector.close()


def _tool(item: Any) -> McpTool:
    if not isinstance(item, dict) or not isinstance(item.get("name"), str):
        msg = "tools/list returned a tool without a name"
        raise McpClientError(msg)
    description = item.get("description")
    schema = item.get("inputSchema")
    return McpTool(
        name=item["name"],
        description=description if isinstance(description, str) else "",
        input_schema=schema if isinstance(schema, dict) else {},
    )


def _text(result: dict[str, Any]) -> str:
    parts = [
        item["text"]
        for item in result.get("content") or []
        if isinstance(item, dict) and isinstance(item.get("text"), str)
    ]
    return "\n".join(parts)


class McpClient:
    """One running MCP server, spoken to over its stdin and stdout."""

    def __init__(
        self,
        command: Sequence[str],
        *,
        env: dict[str, str] | None = None,
        timeout_s: float = DEFAULT_TIMEOUT_S,
        popen: Popen = subprocess.Popen,
    ) -> None:
        """Start the server.

        Args:
            command: The server command (in the lab, ``agentwatch tap ...``).
            env: Its environment; ``None`` inherits the agent's.
            timeout_s: Bound on each request.
            popen: Process factory (injected for tests).

        Raises:
            McpClientError: If the server cannot be started.
        """
        try:
            self._process = popen(
                list(command), stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env
            )
        except OSError as exc:
            msg = f"cannot start MCP server {command[0]!r}: {exc}"
            raise McpClientError(msg) from exc
        if self._process.stdin is None or self._process.stdout is None:
            msg = "MCP server pipes were not created"
            raise McpClientError(msg)
        self._stdin = self._process.stdin
        self._reader = _LineReader(self._process.stdout)
        self._timeout_s = timeout_s
        self._next_id = 0

    def request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Send one request and wait for its result.

        Notifications and responses to other ids that arrive first are
        skipped.

        Args:
            method: E.g. ``tools/list``.
            params: Request parameters, without ``_meta``.

        Returns:
            The ``result`` object.

        Raises:
            McpClientError: On a JSON-RPC error, a timeout or a bad message.
        """
        self._next_id += 1
        body = dict(params or {})
        body["_meta"] = {PROTOCOL_VERSION_KEY: PROTOCOL_VERSION}
        message = {"jsonrpc": "2.0", "id": self._next_id, "method": method, "params": body}
        try:
            self._stdin.write(json.dumps(message).encode("utf-8") + b"\n")
            self._stdin.flush()
        except OSError as exc:
            msg = f"cannot write to the MCP server: {exc}"
            raise McpClientError(msg) from exc
        while True:
            response = self._read()
            if response.get("id") != self._next_id:
                continue
            if "error" in response:
                msg = f"{method} failed: {str(response['error'])[:200]}"
                raise McpClientError(msg)
            result = response.get("result")
            if not isinstance(result, dict):
                msg = f"{method} returned no result object"
                raise McpClientError(msg)
            return result

    def _read(self) -> dict[str, Any]:
        line = self._reader.readline(self._timeout_s)
        try:
            message = json.loads(line)
        except json.JSONDecodeError as exc:
            msg = f"MCP server sent invalid JSON: {exc.msg}"
            raise McpClientError(msg) from exc
        if not isinstance(message, dict):
            msg = "MCP server sent a message that is not an object"
            raise McpClientError(msg)
        return message

    def discover(self) -> dict[str, Any]:
        """Call ``server/discover``.

        Returns:
            The server's description of itself.
        """
        return self.request("server/discover")

    def list_tools(self) -> ToolListing:
        """Call ``tools/list``.

        Returns:
            The tools and the cache lifetime of the listing.

        Raises:
            McpClientError: If the result has no tool list.
        """
        result = self.request("tools/list")
        tools = result.get("tools")
        if not isinstance(tools, list):
            msg = "tools/list returned no tools array"
            raise McpClientError(msg)
        ttl_ms = result.get("ttlMs")
        ttl_s = ttl_ms / 1000 if isinstance(ttl_ms, int | float) and ttl_ms > 0 else 0.0
        return ToolListing(tuple(_tool(item) for item in tools), ttl_s)

    def call_tool(self, name: str, arguments: dict[str, Any]) -> tuple[str, bool]:
        """Call ``tools/call``.

        Args:
            name: The server's tool name.
            arguments: Its input.

        Returns:
            The text content and whether the server flagged it as an error.
        """
        result = self.request("tools/call", {"name": name, "arguments": arguments})
        return _text(result), bool(result.get("isError"))

    def close(self) -> None:
        """Close the server's input and wait for it to exit (killing it if it hangs)."""
        self._stdin.close()
        try:
            self._process.wait(timeout=self._timeout_s)
        except subprocess.TimeoutExpired:
            self._process.kill()
            self._process.wait()
        finally:
            self._reader.close()
            if self._process.stdout is not None:
                self._process.stdout.close()
