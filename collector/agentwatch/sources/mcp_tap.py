"""MCP JSON-RPC messages to common-schema events, for mcp-tap (README M2).

mcp-tap sits between an agent and a stdio MCP server and hands every line it
forwards to :class:`McpTracker`. The tracker pairs responses with their
requests (responses carry only the ``id``) and turns the messages that matter
for detection into events:

=====================  ==============================================  ==================
Message                What is recorded                                ``event.action``
=====================  ==============================================  ==================
``server/discover``,   server identity (``mcp.server_info``) and       ``server_info``
legacy ``initialize``  protocol version
``tools/list`` result  one event per tool: description (redacted),     ``tools_list``
                       SHA-256 of description and whole definition,
                       and whether either changed since first seen
``tools/call``         tool name and arguments (redacted)              ``tool_call``
its result             response excerpt (redacted), ``isError``,       ``tool_result``
                       duration
other requests,        method and id                                   ``request``,
notifications,                                                         ``notification``,
responses                                                              ``response``
=====================  ==============================================  ==================

Both protocol generations are handled (ADR 0005, checked against the MCP
specification revisions 2026-07-28 and 2025-11-25 on 2026-12-07):

* 2026-07-28 is stateless. Every request carries
  ``params._meta["io.modelcontextprotocol/protocolVersion"]``; servers
  identify themselves in ``result._meta["io.modelcontextprotocol/serverInfo"]``
  of ``server/discover`` (and should in every result).
* 2025-11-25 and earlier open with ``initialize``, whose result carries
  ``serverInfo`` and ``protocolVersion``.

A JSON array on one line (a JSON-RPC batch, allowed by revision 2025-03-26)
is unpacked. The tracker never changes what is forwarded; it only observes.
"""

import hashlib
import json
from collections import OrderedDict
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol

from agentwatch.redact import DEFAULT_MAX_CHARS, MAX_ITEMS, RedactionStats, clean_text, sanitize
from agentwatch.schema import (
    Agent,
    AgentWatchEvent,
    EventCategory,
    EventInfo,
    EventSource,
    Host,
    Mcp,
    McpDirection,
    McpServerInfo,
    Outcome,
    Process,
    Tool,
    User,
)
from agentwatch.toolstore import FirstSeen

PROTOCOL_VERSION_KEY = "io.modelcontextprotocol/protocolVersion"
SERVER_INFO_KEY = "io.modelcontextprotocol/serverInfo"

DEFAULT_MAX_PENDING = 1024
"""Most requests awaiting a response that are remembered per direction."""

DEFAULT_EXCERPT_CHARS = 2048
"""Default length of ``tool.response_excerpt``."""

MAX_TOOLS = 4096
"""Most tools recorded from one ``tools/list`` result."""

_UNKNOWN_METHOD = "unknown"
"""``mcp.method`` of a response whose request was not seen."""


class McpFormatError(Exception):
    """Raised for a line that is not a JSON-RPC message."""


class ToolRegistry(Protocol):
    """Remembers the first definition of each (server, tool) pair."""

    def observe(
        self, server: str, tool: str, description_hash: str, definition_hash: str, seen: datetime
    ) -> FirstSeen:
        """Record a sighting and return the first-seen definition."""
        ...


@dataclass(frozen=True, slots=True)
class TapContext:
    """Facts about the tapped server that the messages do not carry.

    Attributes:
        server: Server name from the agent's config (``--name``).
        host: The ``host`` object.
        user: The ``user`` object.
        agent: Lineage of the server process, if an agent started it.
        process: The MCP server process (the tap's child).
        max_chars: Bound on each string in ``tool.input``.
        excerpt_chars: Bound on response excerpts and tool descriptions.
        stats: Collects what redaction changed.
    """

    server: str
    host: Host
    user: User | None = None
    agent: Agent | None = None
    process: Process | None = None
    max_chars: int = DEFAULT_MAX_CHARS
    excerpt_chars: int = DEFAULT_EXCERPT_CHARS
    stats: RedactionStats = field(default_factory=RedactionStats)


@dataclass(frozen=True, slots=True)
class _Pending:
    method: str
    sent: datetime
    tool_name: str | None


def _update(mcp: Mcp, **changes: Any) -> Mcp:
    return mcp.model_copy(update=changes)


def sha256_hex(text: str) -> str:
    """Return the SHA-256 of ``text`` (UTF-8) as lowercase hex.

    Args:
        text: Any string.

    Returns:
        64 hex characters.
    """
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def canonical_json(value: Any) -> str:
    """Serialise ``value`` deterministically (sorted keys, no spaces).

    Args:
        value: A JSON value.

    Returns:
        The canonical text whose hash identifies a tool definition.
    """
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _id_key(value: Any) -> str | None:
    if isinstance(value, bool) or not isinstance(value, str | int):
        return None
    return json.dumps(value)  # keeps 1 and "1" apart


def _id_text(value: Any) -> str | None:
    return str(value) if _id_key(value) is not None else None


def _other(direction: McpDirection) -> McpDirection:
    if direction is McpDirection.CLIENT_TO_SERVER:
        return McpDirection.SERVER_TO_CLIENT
    return McpDirection.CLIENT_TO_SERVER


def _meta(container: Any) -> Mapping[str, Any]:
    meta = container.get("_meta") if isinstance(container, Mapping) else None
    return meta if isinstance(meta, Mapping) else {}


def _str(container: Any, key: str) -> str | None:
    value = container.get(key) if isinstance(container, Mapping) else None
    return value if isinstance(value, str) and value else None


class McpTracker:
    """Turn one MCP connection's messages into events.

    Not thread-safe: mcp-tap serialises calls to :meth:`observe`.
    """

    def __init__(
        self,
        context: TapContext,
        registry: ToolRegistry,
        max_pending: int = DEFAULT_MAX_PENDING,
    ) -> None:
        """Create a tracker for one server connection.

        Args:
            context: Server name, host, lineage and bounds.
            registry: First-seen tool definitions.
            max_pending: Bound on remembered unanswered requests.
        """
        self.context = context
        self.registry = registry
        self.max_pending = max_pending
        self.protocol_version: str | None = None
        self.server_info: McpServerInfo | None = None
        self._pending: OrderedDict[tuple[McpDirection, str], _Pending] = OrderedDict()

    def observe(self, direction: McpDirection, line: bytes, now: datetime) -> list[AgentWatchEvent]:
        """Decode one forwarded line and return its events.

        Args:
            direction: Which way the line travelled.
            line: The line, without or with its newline.
            now: When it was forwarded.

        Returns:
            Zero or more events.

        Raises:
            McpFormatError: If the line is not UTF-8 JSON, or holds something
                other than JSON-RPC message objects.
        """
        try:
            decoded = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            msg = f"not a JSON-RPC message: {exc}"
            raise McpFormatError(msg) from exc
        messages = decoded if isinstance(decoded, list) else [decoded]
        events: list[AgentWatchEvent] = []
        for message in messages[:MAX_ITEMS]:
            if not isinstance(message, Mapping):
                msg = f"JSON-RPC message is a JSON {type(message).__name__}, expected an object"
                raise McpFormatError(msg)
            events += self._message(direction, message, now)
        return events

    def _message(
        self, direction: McpDirection, message: Mapping[str, Any], now: datetime
    ) -> list[AgentWatchEvent]:
        method = _str(message, "method")
        if method is not None:
            return [self._request(direction, message, method, now)]
        if "id" in message and ("result" in message or "error" in message):
            return self._response(direction, message, now)
        msg = "object is neither a JSON-RPC request, notification nor response"
        raise McpFormatError(msg)

    def _remember(self, key: tuple[McpDirection, str], pending: _Pending) -> None:
        self._pending[key] = pending
        while len(self._pending) > self.max_pending:
            self._pending.popitem(last=False)

    def _request(
        self, direction: McpDirection, message: Mapping[str, Any], method: str, now: datetime
    ) -> AgentWatchEvent:
        params = message.get("params")
        version = _str(_meta(params), PROTOCOL_VERSION_KEY)
        if method == "initialize":
            version = _str(params, "protocolVersion") or version
        self.protocol_version = version or self.protocol_version
        tool_name = _str(params, "name") if method == "tools/call" else None
        key = _id_key(message.get("id"))
        if key is not None:
            self._remember((direction, key), _Pending(method, now, tool_name))
        mcp = self._mcp(method, direction, message.get("id"))
        if method == "tools/call" and tool_name is not None:
            arguments = params.get("arguments") if isinstance(params, Mapping) else None
            tool = Tool(
                name=tool_name,
                input=self._sanitize(arguments) if isinstance(arguments, Mapping) else None,
            )
            return self._event("tool_call", now, mcp=_update(mcp, tool_name=tool_name), tool=tool)
        return self._event("request" if key is not None else "notification", now, mcp=mcp)

    def _sanitize(self, value: Mapping[str, Any]) -> dict[str, Any]:
        cleaned: dict[str, Any] = sanitize(value, self.context.max_chars, self.context.stats)
        return cleaned

    def _response(
        self, direction: McpDirection, message: Mapping[str, Any], now: datetime
    ) -> list[AgentWatchEvent]:
        key = _id_key(message.get("id"))
        pending = self._pending.pop((_other(direction), key), None) if key is not None else None
        method = pending.method if pending is not None else _UNKNOWN_METHOD
        duration = (now - pending.sent).total_seconds() * 1000 if pending is not None else None
        mcp = self._mcp(method, direction, message.get("id"))
        error = message.get("error")
        if "error" in message:
            code = error.get("code") if isinstance(error, Mapping) else None
            mcp = _update(
                mcp,
                error_code=code if isinstance(code, int) and not isinstance(code, bool) else None,
            )
            excerpt = self._excerpt(error.get("message") if isinstance(error, Mapping) else error)
            tool = None
            if pending is not None and pending.tool_name is not None:
                tool = Tool(name=pending.tool_name, response_excerpt=excerpt, duration_ms=duration)
                mcp = _update(mcp, tool_name=pending.tool_name)
            action = "tool_result" if tool is not None else "response"
            return [self._event(action, now, mcp=mcp, tool=tool, outcome=Outcome.FAILURE)]
        result = message.get("result")
        identity_changed = self._learn_identity(method, result)
        mcp = self._mcp(method, direction, message.get("id"))
        if method == "tools/list":
            return self._tools_list(result, mcp, now)
        if method == "tools/call" and pending is not None and pending.tool_name is not None:
            return [self._tool_result(result, pending.tool_name, duration, mcp, now)]
        if method in {"server/discover", "initialize"} or identity_changed:
            return [self._event("server_info", now, mcp=mcp, outcome=Outcome.SUCCESS)]
        return [self._event("response", now, mcp=mcp, outcome=Outcome.SUCCESS)]

    def _learn_identity(self, method: str, result: Any) -> bool:
        info = _meta(result).get(SERVER_INFO_KEY)
        if method == "initialize" and isinstance(result, Mapping):
            info = result.get("serverInfo", info)
            self.protocol_version = _str(result, "protocolVersion") or self.protocol_version
        if not isinstance(info, Mapping):
            return False
        learned = McpServerInfo(
            name=self._text(_str(info, "name")), version=self._text(_str(info, "version"))
        )
        if learned == self.server_info:
            return False
        self.server_info = learned
        return True

    def _tool_result(
        self, result: Any, tool_name: str, duration: float | None, mcp: Mcp, now: datetime
    ) -> AgentWatchEvent:
        failed = isinstance(result, Mapping) and result.get("isError") is True
        content = result.get("content") if isinstance(result, Mapping) else result
        tool = Tool(name=tool_name, response_excerpt=self._excerpt(content), duration_ms=duration)
        return self._event(
            "tool_result",
            now,
            mcp=_update(mcp, tool_name=tool_name),
            tool=tool,
            outcome=Outcome.FAILURE if failed else Outcome.SUCCESS,
        )

    def _tools_list(self, result: Any, mcp: Mcp, now: datetime) -> list[AgentWatchEvent]:
        tools = result.get("tools") if isinstance(result, Mapping) else None
        if not isinstance(tools, list):
            return [self._event("response", now, mcp=mcp, outcome=Outcome.FAILURE)]
        events = []
        for tool in tools[:MAX_TOOLS]:
            name = _str(tool, "name")
            if name is None:
                continue  # not a tool definition; the server's error, not ours to log
            description = tool.get("description")
            description = description if isinstance(description, str) else ""
            description_hash = sha256_hex(description)
            definition_hash = sha256_hex(canonical_json(tool))
            first = self.registry.observe(
                self.context.server, name, description_hash, definition_hash, now
            )
            listed = _update(
                mcp,
                tool_name=name,
                description_hash=description_hash,
                definition_hash=definition_hash,
                first_description_hash=first.description_hash,
                description_changed=first.description_hash != description_hash,
                definition_changed=first.definition_hash != definition_hash,
                tool_description=self._excerpt(description) if description else None,
            )
            events.append(self._event("tools_list", now, mcp=listed, outcome=Outcome.SUCCESS))
        return events

    def _text(self, value: str | None) -> str | None:
        if value is None:
            return None
        return clean_text(value, self.context.excerpt_chars, self.context.stats)

    def _excerpt(self, value: Any) -> str | None:
        if value is None:
            return None
        text = value if isinstance(value, str) else canonical_json(value)
        return self._text(text)

    def _mcp(self, method: str, direction: McpDirection, message_id: Any) -> Mcp:
        return Mcp(
            method=self._text(method) or _UNKNOWN_METHOD,
            server=self.context.server,
            direction=direction,
            id=self._text(_id_text(message_id)),
            protocol_version=self._text(self.protocol_version),
            server_info=self.server_info,
        )

    def _event(
        self,
        action: str,
        now: datetime,
        *,
        mcp: Mcp,
        tool: Tool | None = None,
        outcome: Outcome | None = None,
    ) -> AgentWatchEvent:
        return AgentWatchEvent(
            timestamp=now,
            event=EventInfo(
                category=EventCategory.MCP,
                action=action,
                source=EventSource.MCP_TAP,
                outcome=outcome,
            ),
            host=self.context.host,
            user=self.context.user,
            process=self.context.process,
            agent=self.context.agent,
            tool=tool,
            mcp=mcp,
        )
