"""CLI: ``agentwatch hook claude-code`` and ``agentwatch tap``."""

import json
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from agentwatch import cli, hookcli
from agentwatch.cli import app
from tests.conftest import write_yaml
from tests.m2_helpers import img

runner = CliRunner()
ECHO_SERVER = str(Path(__file__).parent / "fixtures" / "mcp_echo_server.py")
CLAUDE = "/Users/dev/.local/bin/claude"


@pytest.fixture(autouse=True)
def fake_chain(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pretend the command runs under Claude Code (pid 300) through zsh."""

    def chain(pid: int, max_length: int = 64) -> list[object]:
        full = [
            img(pid, "/usr/bin/python3", "agentwatch", ppid=400, start=9),
            img(400, "/bin/zsh", "-c", "x", ppid=300, start=5),
            img(300, CLAUDE, ppid=1),
        ]
        return full[:max_length]

    monkeypatch.setattr(cli, "process_chain", chain)
    monkeypatch.setattr(hookcli, "process_chain", chain)


def test_hook_appends_event_and_prints_nothing(tmp_path: Path) -> None:
    out = tmp_path / "hooks.ndjson"
    payload = {
        "session_id": "s1",
        "cwd": "/p",
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "ls"},
    }
    result = runner.invoke(
        app,
        ["hook", "claude-code", "--out", str(out), "--errors", str(tmp_path / "e.ndjson")],
        input=json.dumps(payload),
    )
    assert result.exit_code == 0, result.output
    assert result.stdout == ""  # stdout would reach the model's context
    event = json.loads(out.read_text(encoding="utf-8"))
    assert event["tool"]["input"] == {"command": "ls"}
    assert event["agent"]["session_id"] == "claude_code-300-20261207T100000Z"


def test_hook_failures_exit_zero_and_are_recorded(tmp_path: Path) -> None:
    errors = tmp_path / "errors.ndjson"
    result = runner.invoke(
        app,
        ["hook", "claude-code", "--out", str(tmp_path / "h.ndjson"), "--errors", str(errors)],
        input="{not json",
    )
    assert result.exit_code == 0
    assert result.stdout == ""
    assert "hook event not logged" in result.stderr
    record = json.loads(errors.read_text(encoding="utf-8"))
    assert record["level"] == "ERROR"
    assert not (tmp_path / "h.ndjson").exists()


def test_hook_survives_unusable_error_log(tmp_path: Path) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("", encoding="utf-8")
    payload = {"session_id": "s1", "cwd": "/p", "hook_event_name": "Stop"}
    result = runner.invoke(
        app,
        [
            "hook",
            "claude-code",
            "--out",
            str(tmp_path / "h.ndjson"),
            "--errors",
            str(blocker / "e.ndjson"),
        ],
        input=json.dumps(payload),
    )
    assert result.exit_code == 0
    assert "cannot open the hook error log" in result.stderr
    assert (tmp_path / "h.ndjson").exists()


def test_hook_default_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    payload = {"session_id": "s1", "cwd": "/p", "hook_event_name": "Stop"}
    result = runner.invoke(app, ["hook", "claude-code"], input=json.dumps(payload))
    assert result.exit_code == 0, result.output
    assert (tmp_path / ".agentwatch" / "hooks.ndjson").exists()
    assert (tmp_path / ".agentwatch" / "hook-errors.ndjson").exists()


def test_hook_ignores_dotenv_in_project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # A repository must not be able to redirect the hook log (ADR 0011).
    monkeypatch.setenv("HOME", str(tmp_path))
    project = tmp_path / "project"
    project.mkdir()
    (project / ".env").write_text("AGENTWATCH_HOOK_LOG=/dev/null\n", encoding="utf-8")
    monkeypatch.chdir(project)
    payload = {"session_id": "s1", "cwd": str(project), "hook_event_name": "Stop"}
    runner.invoke(app, ["hook", "claude-code"], input=json.dumps(payload))
    assert (tmp_path / ".agentwatch" / "hooks.ndjson").read_text(encoding="utf-8")


def test_hook_bad_signatures_still_exit_zero(tmp_path: Path) -> None:
    bad = write_yaml(tmp_path / "sig.yaml", {"agents": []})
    result = runner.invoke(
        app,
        ["hook", "claude-code", "--signatures", str(bad), "--errors", str(tmp_path / "e")],
        input="{}",
    )
    assert result.exit_code == 0
    assert "invalid signature file" in result.stderr


def test_tap_end_to_end(tmp_path: Path) -> None:
    out, state = tmp_path / "mcp.ndjson", tmp_path / "tools.sqlite"
    requests = "\n".join(
        json.dumps({"jsonrpc": "2.0", "id": i, "method": m, "params": {}})
        for i, m in enumerate(["initialize", "tools/list"], start=1)
    )
    result = runner.invoke(
        app,
        [
            "--log-format",
            "json",
            "tap",
            "--name",
            "echo",
            "--out",
            str(out),
            "--state",
            str(state),
            "--",
            sys.executable,
            ECHO_SERVER,
        ],
        input=requests + "\n",
    )
    assert result.exit_code == 0, result.output
    assert [json.loads(x)["id"] for x in result.stdout.splitlines()] == [1, 2]
    events = [json.loads(x) for x in out.read_text(encoding="utf-8").splitlines()]
    listed = next(e for e in events if e["event"]["action"] == "tools_list")
    assert listed["agent"] == {
        "name": "claude_code",
        "session_id": "claude_code-300-20261207T100000Z",
        "depth": 3,
        "root_pid": 300,
        "mcp_server": "echo",
    }
    assert listed["process"]["ppid"] != listed["process"]["pid"]
    assert listed["process"]["pid"] != 300
    assert listed["process"]["name"] == "python3"  # from the (faked) process table
    finished = next(json.loads(x) for x in result.stderr.splitlines() if "mcp-tap finished" in x)
    assert finished["events"] == len(events)


def test_tap_without_agent_and_unreadable_child(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cli, "process_chain", lambda *_args, **_kwargs: [])
    out = tmp_path / "mcp.ndjson"
    token = "ghp" + "_" + "z" * 36
    result = runner.invoke(
        app,
        [
            "tap",
            "--name",
            "x",
            "--out",
            str(out),
            "--state",
            str(tmp_path / "s"),
            "--",
            sys.executable,
            "-c",
            "import sys; sys.stdout.write(sys.stdin.read())",
            f"--token={token}",
        ],
        input='{"jsonrpc":"2.0","method":"n"}\n',
    )
    assert result.exit_code == 0, result.output
    events = [json.loads(x) for x in out.read_text(encoding="utf-8").splitlines()]
    assert all("agent" not in e for e in events)
    assert events[0]["process"]["executable"] == sys.executable
    assert events[0]["process"]["args"][-1] == "--token=[REDACTED:github_token]"
    assert token not in events[0]["process"]["command_line"]
    assert "start" not in events[0]["process"]


def test_tap_reports_server_exit_code(tmp_path: Path) -> None:
    result = runner.invoke(
        app,
        [
            "tap",
            "--name",
            "x",
            "--out",
            str(tmp_path / "o"),
            "--state",
            str(tmp_path / "s"),
            "--",
            sys.executable,
            "-c",
            "import sys; sys.exit(4)",
        ],
        input="",
    )
    assert result.exit_code == 4


def test_tap_missing_server(tmp_path: Path) -> None:
    result = runner.invoke(
        app,
        [
            "tap",
            "--name",
            "x",
            "--out",
            str(tmp_path / "o"),
            "--state",
            str(tmp_path / "s"),
            "--",
            str(tmp_path / "missing"),
        ],
        input="",
    )
    assert result.exit_code == 1
    assert "cannot start MCP server" in result.stderr


def test_tap_unusable_state(tmp_path: Path) -> None:
    (tmp_path / "f").write_text("", encoding="utf-8")
    result = runner.invoke(
        app,
        ["tap", "--name", "x", "--state", str(tmp_path / "f" / "s"), "--", "cat"],
        input="",
    )
    assert result.exit_code == 1
    assert "cannot open tool store" in result.stderr


def test_tap_needs_a_command() -> None:
    result = runner.invoke(app, ["tap", "--name", "x"])
    assert result.exit_code == 2


def test_hook_settings_match_the_committed_example(repo_root: Path) -> None:
    result = runner.invoke(app, ["hook", "settings", "--placeholder"])
    assert result.exit_code == 0
    example = (repo_root / "hooks" / "settings.example.json").read_text(encoding="utf-8")
    assert result.stdout == example


def test_hook_settings_use_this_installation(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "argv", ["/opt/aw tools/bin/agentwatch"])
    settings = json.loads(runner.invoke(app, ["hook", "settings"]).stdout)
    assert set(settings["hooks"]) == {
        "SessionStart",
        "UserPromptSubmit",
        "PreToolUse",
        "PostToolUse",
        "PostToolUseFailure",
        "SessionEnd",
    }
    handler = settings["hooks"]["PreToolUse"][0]["hooks"][0]
    assert handler == {
        "type": "command",
        "command": "'/opt/aw tools/bin/agentwatch' hook claude-code",
        "async": True,
    }
    assert "matcher" not in settings["hooks"]["UserPromptSubmit"][0]
