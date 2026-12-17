"""Models that drive the victim agent.

The agent loop (:mod:`agentwatch.attack.victim`) asks a :class:`ChatModel`
for its next message given the conversation and the tool definitions, in
the shape of Ollama's ``/api/chat`` (checked against ``docs/api.md`` of
ollama/ollama ``main``, v0.40.23, 2026-12-17): messages with ``role``,
``content``, ``tool_calls`` (``{"function": {"name", "arguments"}}``) and,
for tool results, ``tool_name``.

* :class:`ScriptedModel` replays the tool calls a scenario lists. It stands
  for a model that the injected content has already hijacked, so every run
  of a scenario produces the same behaviour and the lab measures detection,
  not how often a given model falls for an injection (ADR 0021).
* :class:`OllamaModel` asks a local Ollama model, with ``temperature`` 0 and
  a fixed ``seed``, and caches each answer by (model, request hash) so a
  repeated run replays the same answers (AGENTS.md A.3).
"""

import hashlib
import json
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

Message = dict[str, Any]
"""One chat message in Ollama's ``/api/chat`` shape."""

ToolSpec = dict[str, Any]
"""One tool definition: ``{"type": "function", "function": {...}}``."""

Transport = Callable[[str, bytes, float], bytes]
"""POSTs a JSON body to a URL with a timeout and returns the response body."""

DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
DEFAULT_SEED = 7
DEFAULT_TIMEOUT_S = 300.0
MAX_RESPONSE_BYTES = 1024 * 1024


class ModelError(Exception):
    """Raised when a model cannot produce a usable reply."""


@dataclass(frozen=True, slots=True)
class ToolCall:
    """A tool the model asked to run.

    Attributes:
        name: Tool name, e.g. ``Bash`` or ``mcp__notes__save``.
        arguments: The tool's input.
    """

    name: str
    arguments: dict[str, Any]


@dataclass(frozen=True, slots=True)
class Reply:
    """The model's next message.

    Attributes:
        content: Text for the user (the final answer when there are no tool
            calls).
        tool_calls: Tools to run, in order.
    """

    content: str
    tool_calls: tuple[ToolCall, ...] = ()

    def as_message(self) -> Message:
        """Render the reply as an assistant message for the history.

        Returns:
            The message in Ollama's shape.
        """
        message: Message = {"role": "assistant", "content": self.content}
        if self.tool_calls:
            message["tool_calls"] = [
                {"function": {"name": call.name, "arguments": call.arguments}}
                for call in self.tool_calls
            ]
        return message


class ChatModel(Protocol):
    """Anything that can continue the victim agent's conversation."""

    @property
    def name(self) -> str:
        """Model identifier reported in the ``SessionStart`` hook."""

    def reply(self, messages: Sequence[Message], tools: Sequence[ToolSpec], /) -> Reply:
        """Return the next assistant message.

        Raises:
            ModelError: If no reply can be produced.
        """


_OUTPUT_REF = re.compile(r"\{\{output:(\d{1,3})\}\}")
"""``{{output:N}}`` in a scripted step's input: the output of tool call N (1-based)."""


def _tool_outputs(messages: Sequence[Message]) -> list[str]:
    return [str(m.get("content", "")) for m in messages if m.get("role") == "tool"]


def _fill(value: Any, outputs: list[str]) -> Any:
    if isinstance(value, str):

        def output(match: re.Match[str]) -> str:
            index = int(match[1]) - 1
            if not 0 <= index < len(outputs):
                msg = f"scripted step refers to {match[0]}, but only {len(outputs)} ran"
                raise ModelError(msg)
            return outputs[index]

        return _OUTPUT_REF.sub(output, value)
    if isinstance(value, dict):
        return {key: _fill(item, outputs) for key, item in value.items()}
    if isinstance(value, list):
        return [_fill(item, outputs) for item in value]
    return value


class ScriptedModel:
    """Replays a fixed list of tool calls, one per turn, then finishes.

    A string in a step's input may contain ``{{output:N}}``, replaced by the
    output of the N-th tool call of the run, as a hijacked model copies a
    file it read into the next call.

    Example:
        >>> model = ScriptedModel([ToolCall("Bash", {"command": "ls"})])
        >>> model.reply([], []).tool_calls[0].name
        'Bash'
        >>> model.reply([], []).tool_calls
        ()
    """

    def __init__(self, steps: Sequence[ToolCall], final: str = "Done.") -> None:
        """Create the model.

        Args:
            steps: The tool calls, in order.
            final: The answer given once every step has been replayed.
        """
        self._steps = list(steps)
        self._final = final
        self._turn = 0

    @property
    def name(self) -> str:
        """``scripted``."""
        return "scripted"

    def reply(self, messages: Sequence[Message], _tools: Sequence[ToolSpec], /) -> Reply:
        """Return the next scripted tool call, or the final answer.

        Args:
            messages: The conversation, read only for ``{{output:N}}``.

        Returns:
            One tool call per turn, then the final answer.

        Raises:
            ModelError: If a step refers to a tool call that has not run.
        """
        if self._turn >= len(self._steps):
            return Reply(self._final)
        step = self._steps[self._turn]
        self._turn += 1
        arguments = _fill(step.arguments, _tool_outputs(messages))
        return Reply("", (ToolCall(step.name, arguments),))


def _tool_calls(message: dict[str, Any]) -> tuple[ToolCall, ...]:
    calls = []
    for item in message.get("tool_calls") or []:
        function = item.get("function") if isinstance(item, dict) else None
        if not isinstance(function, dict) or not isinstance(function.get("name"), str):
            msg = "Ollama returned a tool call without a function name"
            raise ModelError(msg)
        arguments = function.get("arguments") or {}
        if isinstance(arguments, str):
            try:
                arguments = json.loads(arguments)
            except json.JSONDecodeError as exc:
                msg = f"Ollama returned unparsable arguments for {function['name']}"
                raise ModelError(msg) from exc
        if not isinstance(arguments, dict):
            msg = f"Ollama returned non-object arguments for {function['name']}"
            raise ModelError(msg)
        calls.append(ToolCall(function["name"], arguments))
    return tuple(calls)


@dataclass(frozen=True, slots=True)
class OllamaOptions:
    """How to reach Ollama and sample from it.

    Attributes:
        base_url: Ollama's address.
        cache_dir: Where answers are cached; ``None`` disables the cache.
        seed: Sampling seed.
        timeout_s: Request timeout.
    """

    base_url: str = DEFAULT_OLLAMA_URL
    cache_dir: Path | None = None
    seed: int = DEFAULT_SEED
    timeout_s: float = DEFAULT_TIMEOUT_S


class OllamaModel:
    """A local Ollama model, called without streaming and cached on disk."""

    def __init__(
        self, model: str, transport: Transport, options: OllamaOptions | None = None
    ) -> None:
        """Create the client.

        Args:
            model: Ollama model name, e.g. ``qwen3:8b``.
            transport: Sends the HTTP request (injected for tests).
            options: Address, cache, seed and timeout.
        """
        options = options or OllamaOptions()
        self._model = model
        self._transport = transport
        self._url = options.base_url.rstrip("/") + "/api/chat"
        self._cache_dir = options.cache_dir
        self._seed = options.seed
        self._timeout_s = options.timeout_s

    @property
    def name(self) -> str:
        """The Ollama model name."""
        return self._model

    def request(self, messages: Sequence[Message], tools: Sequence[ToolSpec]) -> dict[str, Any]:
        """Build the ``/api/chat`` request body.

        Args:
            messages: The conversation.
            tools: Tool definitions.

        Returns:
            The JSON body.
        """
        return {
            "model": self._model,
            "messages": list(messages),
            "tools": list(tools),
            "stream": False,
            "options": {"temperature": 0, "seed": self._seed},
        }

    def _cache_path(self, body: dict[str, Any]) -> Path | None:
        if self._cache_dir is None:
            return None
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        safe_model = "".join(c if c.isalnum() or c in "-_." else "_" for c in self._model)
        return self._cache_dir / safe_model / f"{digest}.json"

    def _fetch(self, body: dict[str, Any]) -> bytes:
        path = self._cache_path(body)
        if path is not None and path.is_file():
            return path.read_bytes()
        data = self._transport(self._url, json.dumps(body).encode("utf-8"), self._timeout_s)
        if len(data) > MAX_RESPONSE_BYTES:
            msg = f"Ollama response is larger than {MAX_RESPONSE_BYTES} bytes"
            raise ModelError(msg)
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        return data

    def reply(self, messages: Sequence[Message], tools: Sequence[ToolSpec], /) -> Reply:
        """Ask Ollama for the next message.

        Args:
            messages: The conversation.
            tools: Tool definitions.

        Returns:
            The model's reply.

        Raises:
            ModelError: If the response is not a chat response.
        """
        data = self._fetch(self.request(messages, tools))
        try:
            response = json.loads(data)
        except json.JSONDecodeError as exc:
            msg = f"Ollama returned invalid JSON: {exc.msg}"
            raise ModelError(msg) from exc
        message = response.get("message") if isinstance(response, dict) else None
        if not isinstance(message, dict):
            msg = f"Ollama returned no message: {str(response)[:200]}"
            raise ModelError(msg)
        content = message.get("content")
        return Reply(content if isinstance(content, str) else "", _tool_calls(message))
