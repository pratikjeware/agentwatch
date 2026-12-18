"""The ``agentwatch`` entry point: the fast hook path and the full CLI."""

import io
import json
import sys
from pathlib import Path

import pytest

from agentwatch import hookcli

PAYLOAD = {"hook_event_name": "SessionStart", "session_id": "s1", "cwd": "/tmp"}


def forget_full_cli(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make the test see whether ``main`` imports the full CLI."""
    monkeypatch.delitem(sys.modules, "agentwatch.cli", raising=False)


def test_hook_event_takes_the_fast_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    forget_full_cli(monkeypatch)
    out = tmp_path / "hooks.ndjson"
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(sys, "argv", ["agentwatch", "hook", "claude-code", "--out", str(out)])
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(json.dumps(PAYLOAD).encode())))
    with pytest.raises(SystemExit) as done:
        hookcli.main()
    assert done.value.code == 0
    assert "agentwatch.cli" not in sys.modules
    assert json.loads(out.read_text(encoding="utf-8"))["event"]["action"] == "session_start"


def test_hook_help_on_the_fast_path(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["agentwatch", "hook", "claude-code", "--help"])
    with pytest.raises(SystemExit) as done:
        hookcli.main()
    assert done.value.code == 0
    assert "Log one Claude Code hook event" in capsys.readouterr().out


def test_other_commands_load_the_full_cli(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    forget_full_cli(monkeypatch)
    monkeypatch.setattr(sys, "argv", ["agentwatch", "version"])
    with pytest.raises(SystemExit) as done:
        hookcli.main()
    assert done.value.code == 0
    assert "agentwatch.cli" in sys.modules
    assert capsys.readouterr().out == "agentwatch 0.1.0\n"
