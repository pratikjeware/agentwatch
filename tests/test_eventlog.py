"""Append-only event logs."""

import os
import stat
import threading
from pathlib import Path

import pytest

from agentwatch.eventlog import EventLog, EventLogError, default_path
from agentwatch.schema import AgentWatchEvent, EventCategory, EventInfo, EventSource
from tests.m2_helpers import HOST, T0


def event(action: str = "session_start") -> AgentWatchEvent:
    return AgentWatchEvent(
        timestamp=T0,
        event=EventInfo(
            category=EventCategory.AGENT_SESSION, action=action, source=EventSource.CLAUDE_HOOKS
        ),
        host=HOST,
    )


def test_creates_private_directory_and_file(tmp_path: Path) -> None:
    path = tmp_path / "aw" / "hooks.ndjson"
    with EventLog(path) as log:
        log.write(event())
    with EventLog(path) as log:
        log.write(event("session_end"))
    lines = path.read_text(encoding="utf-8").splitlines()
    assert [AgentWatchEvent.model_validate_json(x).event.action for x in lines] == [
        "session_start",
        "session_end",
    ]
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700


def test_concurrent_writers_never_interleave(tmp_path: Path) -> None:
    path = tmp_path / "log.ndjson"
    big = event("x" * 100_000)  # larger than a pipe buffer

    def write() -> None:
        with EventLog(path) as log:
            for _ in range(20):
                log.write(big)

    threads = [threading.Thread(target=write) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    lines = path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 80
    assert all(AgentWatchEvent.model_validate_json(line) == big for line in lines)


def test_refuses_a_symlink(tmp_path: Path) -> None:
    target = tmp_path / "elsewhere"
    target.write_text("", encoding="utf-8")
    link = tmp_path / "hooks.ndjson"
    link.symlink_to(target)
    with pytest.raises(EventLogError, match="cannot open event log"):
        EventLog(link)
    assert target.read_text(encoding="utf-8") == ""


def test_write_failure_is_reported(tmp_path: Path) -> None:
    log = EventLog(tmp_path / "log.ndjson")
    log.close()
    with pytest.raises(EventLogError, match="cannot write event"):
        log.write(event())


def test_short_write_is_reported(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "write", lambda _fd, data: len(data) - 1)
    with EventLog(tmp_path / "log.ndjson") as log, pytest.raises(EventLogError, match="short"):
        log.write(event())


def test_default_path_is_in_home(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    assert default_path("hooks.ndjson") == tmp_path / ".agentwatch" / "hooks.ndjson"
