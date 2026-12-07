"""The hook logger entry point (stdin, lineage, append)."""

import io
import json
import os
from pathlib import Path

import pytest

from agentwatch.hooklog import (
    HookEnvironment,
    HookError,
    build_context,
    current_user,
    host_os,
    log_hook,
    read_payload,
)
from agentwatch.schema import HostOS
from tests.m2_helpers import HOST, SIGNATURES, T0, USER, claude_chain, img


def environment() -> HookEnvironment:
    hook = img(500, "/usr/bin/python3", "agentwatch", "hook", ppid=400, start=9)
    return HookEnvironment(
        signatures=SIGNATURES,
        host=HOST,
        user=USER,
        chain=lambda: claude_chain(hook),
        clock=lambda: T0,
    )


def test_log_hook_appends_one_event(tmp_path: Path) -> None:
    out = tmp_path / "hooks.ndjson"
    data = {"session_id": "s1", "cwd": "/p", "hook_event_name": "SessionStart", "source": "startup"}
    for _ in range(2):
        event = log_hook(io.BytesIO(json.dumps(data).encode()), out, environment())
    assert event.agent is not None
    assert event.agent.session_id == "claude_code-300-20261207T100000Z"
    lines = out.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    assert json.loads(lines[0])["event"]["reason"] == "startup"


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"not json", "not valid UTF-8 JSON"),
        (b"\xff\xfe", "not valid UTF-8 JSON"),
        (b"[1, 2]", "JSON list, expected an object"),
        (b"x" * 11, "exceeds 10 bytes"),
    ],
)
def test_read_payload_rejects(data: bytes, message: str) -> None:
    with pytest.raises(HookError, match=message):
        read_payload(io.BytesIO(data), max_bytes=10)


def test_read_payload_accepts_exact_limit() -> None:
    assert read_payload(io.BytesIO(b'{"a": 1}'), max_bytes=8) == {"a": 1}


def test_build_context_falls_back_to_parent() -> None:
    chain = [img(500, "/usr/bin/python3", ppid=400), img(400, "/bin/sh", ppid=1)]
    ctx = build_context(chain, SIGNATURES, HOST, USER, T0)
    assert ctx.lineage.attribution is None
    assert ctx.actor is not None
    assert ctx.actor.pid == 400
    assert build_context(chain[:1], SIGNATURES, HOST, USER, T0).actor is None


def test_host_os() -> None:
    assert host_os("darwin") is HostOS.MACOS
    assert host_os("linux") is HostOS.LINUX
    with pytest.raises(HookError, match="unsupported platform"):
        host_os("win32")


def test_current_user(monkeypatch: pytest.MonkeyPatch) -> None:
    assert current_user().id == os.geteuid()
    monkeypatch.setattr(os, "geteuid", lambda: 2**31 - 7)
    assert current_user().name is None
