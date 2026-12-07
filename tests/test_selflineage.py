"""Attributing the hook logger and mcp-tap to their agent."""

import os
from typing import Any

import psutil
import pytest

from agentwatch import snapshot
from agentwatch.selflineage import attribute_chain
from agentwatch.snapshot import process_chain
from tests.m2_helpers import SIGNATURES, claude_chain, img


def test_hook_under_claude_shell() -> None:
    hook = img(500, "/usr/bin/python3", "agentwatch", "hook", "claude-code", ppid=400, start=9)
    result = attribute_chain(claude_chain(hook), SIGNATURES)
    assert result.attribution is not None
    assert result.attribution.name == "claude_code"
    assert result.attribution.session_id == "claude_code-300-20261207T100000Z"
    assert result.attribution.depth == 2
    assert result.root is not None
    assert result.root.pid == 300


def test_no_agent_or_empty_chain() -> None:
    lone = [img(500, "/bin/sh", ppid=1), img(1, "/sbin/launchd")]
    assert attribute_chain(lone, SIGNATURES).attribution is None
    assert attribute_chain([], SIGNATURES).root is None


def test_process_chain_reads_live_ancestors() -> None:
    chain = process_chain(os.getpid())
    assert chain[0].pid == os.getpid()
    assert chain[1].pid == os.getppid()
    assert len(process_chain(os.getpid(), max_length=1)) == 1


def test_process_chain_of_missing_pid() -> None:
    assert process_chain(2**22 + 12345) == []


class VanishingProcess:
    """A psutil.Process stand-in that exits while being read."""

    def __init__(self, _pid: int) -> None:
        """Pretend to attach to a process."""

    def as_dict(self, *_args: Any, **_kwargs: Any) -> dict[str, Any]:
        """Fail like a process that just exited."""
        raise psutil.NoSuchProcess(1)


def test_process_chain_stops_at_a_vanished_process(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(snapshot.psutil, "Process", VanishingProcess)
    assert process_chain(1) == []
