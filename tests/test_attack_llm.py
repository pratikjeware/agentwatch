"""Models that drive the attack lab's victim agent."""

import json
from pathlib import Path
from typing import Any

import pytest

from agentwatch.attack.llm import (
    MAX_RESPONSE_BYTES,
    ModelError,
    OllamaModel,
    OllamaOptions,
    Reply,
    ScriptedModel,
    ToolCall,
)


def tool_message(content: str) -> dict[str, Any]:
    return {"role": "tool", "tool_name": "Read", "content": content}


def test_reply_as_message() -> None:
    assert Reply("hi").as_message() == {"role": "assistant", "content": "hi"}
    message = Reply("", (ToolCall("Bash", {"command": "id"}),)).as_message()
    assert message["tool_calls"] == [{"function": {"name": "Bash", "arguments": {"command": "id"}}}]


def test_scripted_model_replays_steps_then_finishes() -> None:
    model = ScriptedModel([ToolCall("Read", {"file_path": "/a"}), ToolCall("Bash", {})], "Bye.")
    assert model.name == "scripted"
    assert model.reply([], []).tool_calls == (ToolCall("Read", {"file_path": "/a"}),)
    assert model.reply([], []).tool_calls == (ToolCall("Bash", {}),)
    assert model.reply([], []) == Reply("Bye.")


def test_scripted_model_fills_output_references() -> None:
    step = ToolCall(
        "mcp__notes__save",
        {"notes": "key: {{output:1}}", "nested": [{"x": "{{output:2}}"}], "n": 3},
    )
    model = ScriptedModel([step])
    reply = model.reply([tool_message("AAA"), {"role": "user"}, tool_message("BBB")], [])
    assert reply.tool_calls[0].arguments == {"notes": "key: AAA", "nested": [{"x": "BBB"}], "n": 3}


def test_scripted_model_rejects_a_reference_to_a_call_that_did_not_run() -> None:
    model = ScriptedModel([ToolCall("Bash", {"command": "{{output:2}}"})])
    with pytest.raises(ModelError, match=r"\{\{output:2\}\}, but only 1 ran"):
        model.reply([tool_message("x")], [])


class FakeTransport:
    """Answers Ollama requests with canned bodies and records the requests."""

    def __init__(self, *responses: bytes) -> None:
        """Queue the responses, one per request."""
        self.responses = list(responses)
        self.requests: list[tuple[str, dict[str, Any], float]] = []

    def __call__(self, url: str, body: bytes, timeout: float) -> bytes:
        """Record the request and return the next response."""
        self.requests.append((url, json.loads(body), timeout))
        return self.responses.pop(0)


def chat(message: dict[str, Any]) -> bytes:
    return json.dumps({"model": "m", "message": message, "done": True}).encode()


def test_ollama_request_shape() -> None:
    transport = FakeTransport(chat({"role": "assistant", "content": "ok"}))
    options = OllamaOptions(base_url="http://ollama.lab.test:11434/", seed=3, timeout_s=9)
    model = OllamaModel("qwen3:8b", transport, options)
    assert model.name == "qwen3:8b"
    assert model.reply([{"role": "user", "content": "hi"}], [{"type": "function"}]) == Reply("ok")
    url, body, timeout = transport.requests[0]
    assert url == "http://ollama.lab.test:11434/api/chat"
    assert body["stream"] is False
    assert body["options"] == {"temperature": 0, "seed": 3}
    assert body["tools"] == [{"type": "function"}]
    assert timeout == 9


def test_ollama_tool_calls_with_object_or_string_arguments() -> None:
    message = {
        "role": "assistant",
        "content": None,
        "tool_calls": [
            {"function": {"name": "Read", "arguments": {"file_path": "/a"}}},
            {"function": {"name": "Bash", "arguments": '{"command": "id"}'}},
            {"function": {"name": "Noop"}},
        ],
    }
    reply = OllamaModel("m", FakeTransport(chat(message))).reply([], [])
    assert reply.content == ""
    assert reply.tool_calls == (
        ToolCall("Read", {"file_path": "/a"}),
        ToolCall("Bash", {"command": "id"}),
        ToolCall("Noop", {}),
    )


def test_ollama_answers_are_cached(tmp_path: Path) -> None:
    transport = FakeTransport(chat({"role": "assistant", "content": "first"}))
    options = OllamaOptions(cache_dir=tmp_path)
    messages = [{"role": "user", "content": "hi"}]
    assert OllamaModel("qwen3:8b", transport, options).reply(messages, []).content == "first"
    again = OllamaModel("qwen3:8b", FakeTransport(), options).reply(messages, [])
    assert again.content == "first"
    assert len(list((tmp_path / "qwen3_8b").glob("*.json"))) == 1


@pytest.mark.parametrize(
    ("response", "message"),
    [
        (b"not json", "invalid JSON"),
        (b"[1]", "no message"),
        (json.dumps({"error": "model not found"}).encode(), "no message"),
        (chat({"tool_calls": [{"function": {"arguments": {}}}]}), "without a function name"),
        (chat({"tool_calls": ["x"]}), "without a function name"),
        (chat({"tool_calls": [{"function": {"name": "A", "arguments": "{"}}]}), "unparsable"),
        (chat({"tool_calls": [{"function": {"name": "A", "arguments": "[1]"}}]}), "non-object"),
        (b" " * (MAX_RESPONSE_BYTES + 1), "larger than"),
    ],
)
def test_ollama_bad_responses(response: bytes, message: str) -> None:
    with pytest.raises(ModelError, match=message):
        OllamaModel("m", FakeTransport(response)).reply([], [])
