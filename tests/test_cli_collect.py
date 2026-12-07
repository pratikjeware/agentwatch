"""CLI: ``agentwatch collect`` and ``agentwatch schema``."""

import json
import os
from pathlib import Path

import pytest
from typer.testing import CliRunner

from agentwatch import cli
from agentwatch.cli import app
from agentwatch.telemetry import ProcessImage
from tests.conftest import write_yaml
from tests.sensors import es_open, es_process, es_spawn

runner = CliRunner()
CLAUDE = "/usr/local/bin/claude"


def session_lines() -> str:
    claude = es_process(300, CLAUDE, start=0)
    zsh, records = es_spawn(claude, 400, "/bin/zsh", ["zsh", "-c", "ls"], 1)
    _, more = es_spawn(zsh, 500, "/bin/ls", ["ls"], 2)
    return "\n".join(json.dumps(r) for r in records + more) + "\n"


def test_collect_files(tmp_path: Path, repo_root: Path) -> None:
    source = tmp_path / "es.ndjson"
    source.write_text(session_lines(), encoding="utf-8")
    out = tmp_path / "out" / "events.ndjson"
    result = runner.invoke(
        app, ["collect", "--source", "eslogger", "-i", str(source), "-o", str(out)]
    )
    assert result.exit_code == 0, result.output
    assert f"2 events written to {out}" in result.stderr
    events = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]
    assert events[-1]["agent"]["name"] == "claude_code"
    check = runner.invoke(
        app,
        [
            "schema",
            "validate",
            str(out),
            "--schema",
            str(repo_root / "schema/agentwatch_event.schema.json"),
        ],
    )
    assert check.exit_code == 0, check.output
    assert "2 events, 0 invalid" in check.stdout


def test_collect_stdin_to_stdout_with_options(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    (home / ".cursor").mkdir(parents=True)
    (home / ".cursor" / "mcp.json").write_text(
        json.dumps({"mcpServers": {"x": {"command": "x"}}}), encoding="utf-8"
    )
    monkeypatch.setattr(Path, "home", lambda: home)
    monkeypatch.setenv("AGENTWATCH_HOST_NAME", "lab-host")
    seeded: list[ProcessImage] = []
    monkeypatch.setattr(cli, "take_snapshot", lambda: seeded)
    result = runner.invoke(
        app,
        [
            "--log-format",
            "json",
            "collect",
            "--source",
            "eslogger",
            "--all",
            "--snapshot",
            "--mcp-config",
            "auto",
        ],
        input=session_lines() + "garbage\n",
    )
    assert result.exit_code == 0, result.output
    events = [json.loads(line) for line in result.stdout.splitlines()]
    assert len(events) == 2
    assert events[0]["host"]["name"] == "lab-host"
    logs = [json.loads(line) for line in result.stderr.splitlines()]
    ready = next(r for r in logs if r["message"] == "lineage engine ready")
    assert ready["configured_mcp_servers"] == 1
    finished = next(r for r in logs if r["message"].startswith("collection finished"))
    assert finished["malformed"] == 1
    assert finished["emitted"] == 2
    assert any("1 malformed" in r["message"] for r in logs)


def test_collect_strict_fails() -> None:
    result = runner.invoke(app, ["collect", "--source", "tetragon", "--strict"], input="{bad\n")
    assert result.exit_code == 1
    assert "line 1: invalid JSON" in result.stderr


def test_collect_bad_signatures(tmp_path: Path) -> None:
    bad = write_yaml(tmp_path / "sig.yaml", {"agents": []})
    result = runner.invoke(
        app, ["collect", "--source", "eslogger", "--signatures", str(bad)], input=""
    )
    assert result.exit_code == 1
    assert "invalid signature file" in result.stderr


def test_collect_unreadable_input(tmp_path: Path) -> None:
    result = runner.invoke(app, ["collect", "--source", "eslogger", "-i", str(tmp_path / "nope")])
    assert result.exit_code == 1
    assert "cannot open" in result.stderr


def test_collect_custom_signatures_and_explicit_mcp_config(tmp_path: Path) -> None:
    sig = write_yaml(
        tmp_path / "sig.yaml", {"agents": [{"name": "victim", "match": [{"command": "bash"}]}]}
    )
    config = tmp_path / "mcp.json"
    config.write_text("{}", encoding="utf-8")
    proc = es_process(1, "/bin/bash")
    line = json.dumps(es_open(proc, "/tmp/a", 1)) + "\n"
    result = runner.invoke(
        app,
        ["collect", "--source", "eslogger", "--signatures", str(sig), "--mcp-config", str(config)],
        input=line,
    )
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["agent"]["name"] == "victim"


def test_schema_export_and_check(
    tmp_path: Path, repo_root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = tmp_path / "s.json"
    assert runner.invoke(app, ["schema", "export", "--out", str(out)]).exit_code == 0
    assert runner.invoke(app, ["schema", "export", "--out", str(out), "--check"]).exit_code == 0
    out.write_text("{}", encoding="utf-8")
    assert runner.invoke(app, ["schema", "export", "--out", str(out), "--check"]).exit_code == 1
    monkeypatch.chdir(repo_root)
    assert runner.invoke(app, ["schema", "export", "--check"]).exit_code == 0


def test_schema_validate_failures(
    tmp_path: Path, repo_root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(repo_root)
    bad = tmp_path / "bad.ndjson"
    bad.write_text('{"event": {}}\n', encoding="utf-8")
    result = runner.invoke(app, ["schema", "validate", str(bad)])
    assert result.exit_code == 1
    assert "1 events, 1 invalid" in result.stdout
    missing = runner.invoke(
        app, ["schema", "validate", str(bad), "--schema", str(tmp_path / "x.json")]
    )
    assert missing.exit_code == 1


def test_user_name_lookup() -> None:
    assert cli._user_name(os.getuid())
    assert cli._user_name(2_000_000_000) is None
