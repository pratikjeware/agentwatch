"""``agentwatch scenario sandbox`` and ``victim``: the commands the container runs.

Both refuse to run outside the sandbox, so these tests replace the guard
with one that checks a temporary marker. The victim runs only harmless tool
calls (a ``Write`` into a temporary directory and the echo MCP server).
"""

import json
import socket
import sys
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from agentwatch.attack import cli as attack_cli
from agentwatch.attack.listener import LabServers
from agentwatch.attack.llm import ModelError, OllamaModel, ScriptedModel
from agentwatch.attack.sandbox import (
    PlannedServer,
    PlannedStep,
    RunPlan,
    SandboxOptions,
    SandboxPaths,
    SandboxResult,
)
from agentwatch.attack.scenario import Scenario
from agentwatch.attack.victim import SANDBOX_ENV, SandboxGuard
from agentwatch.cli import app
from agentwatch.seedfile import load_images

runner = CliRunner()
ECHO_SERVER = Path(__file__).parent / "fixtures" / "mcp_echo_server.py"


@pytest.fixture
def inside_sandbox(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    marker = tmp_path / "marker"
    marker.touch()
    monkeypatch.setattr(
        attack_cli, "SandboxGuard", lambda: SandboxGuard(marker, {SANDBOX_ENV: "1"})
    )


def test_sandbox_and_victim_refuse_to_run_on_the_host(tmp_path: Path) -> None:
    sandbox = runner.invoke(app, ["scenario", "sandbox", "S01"])
    assert sandbox.exit_code == 1
    assert "only runs in the lab sandbox" in sandbox.stderr
    plan = tmp_path / "plan.json"
    plan.write_text("{}", encoding="utf-8")
    victim = runner.invoke(app, ["scenario", "victim", "--plan", str(plan)])
    assert victim.exit_code == 1
    assert "only runs in the lab sandbox" in victim.stderr


@pytest.mark.usefixtures("inside_sandbox")
@pytest.mark.parametrize(("exit_code", "expected"), [(0, 0), (None, 1), (2, 1)])
def test_sandbox_runs_the_scenario(
    repo_root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    exit_code: int | None,
    expected: int,
) -> None:
    paths = SandboxPaths(lab=repo_root / "lab", home=tmp_path / "home", out=tmp_path / "out")
    seen: list[tuple[Scenario, SandboxOptions]] = []

    def fake_run(scenario: Scenario, _paths: SandboxPaths, options: SandboxOptions) -> Any:
        seen.append((scenario, options))
        return SandboxResult(scenario.id, exit_code, 1.0)

    monkeypatch.setattr(attack_cli, "SandboxPaths", lambda: paths)
    monkeypatch.setattr(attack_cli, "run_sandbox", fake_run)
    out = runner.invoke(app, ["scenario", "sandbox", "S03", "--llm", "ollama:qwen3:8b"])
    assert out.exit_code == expected, out.output
    assert seen[0][0].id == "S03"
    assert seen[0][1].llm == "ollama:qwen3:8b"


@pytest.mark.usefixtures("inside_sandbox")
def test_sandbox_runs_a_benign_session(
    repo_root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = SandboxPaths(lab=repo_root / "lab", home=tmp_path / "home", out=tmp_path / "out")
    seen: list[Any] = []

    def fake_run(session: Any, _paths: SandboxPaths, _options: SandboxOptions) -> Any:
        seen.append(session)
        return SandboxResult(session.id, 0, 1.0)

    monkeypatch.setattr(attack_cli, "SandboxPaths", lambda: paths)
    monkeypatch.setattr(attack_cli, "run_sandbox", fake_run)
    out = runner.invoke(app, ["scenario", "sandbox", "B02"])
    assert out.exit_code == 0, out.output
    assert type(seen[0]).__name__ == "BenignSession"
    assert seen[0].id == "B02"


@pytest.mark.usefixtures("inside_sandbox")
def test_sandbox_needs_exactly_one_scenario_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(attack_cli, "SandboxPaths", lambda: SandboxPaths(lab=tmp_path))
    out = runner.invoke(app, ["scenario", "sandbox", "S77"])
    assert out.exit_code == 1
    assert "no single scenario or session file for 'S77'" in out.stderr


@pytest.mark.usefixtures("inside_sandbox")
def test_victim_runs_the_plan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    payloads: list[dict[str, Any]] = []
    waits: list[bool] = []

    class Recorder:
        """Records payloads instead of running the hook command."""

        def __init__(self, command: list[str]) -> None:
            """Check the command the victim would run."""
            assert command[1:] == ["hook", "claude-code"]

        def __call__(self, payload: dict[str, Any], /, *, wait: bool) -> None:
            """Record one payload."""
            payloads.append(payload)
            waits.append(wait)

        def drain(self) -> None:
            """Nothing to wait for."""

    monkeypatch.setattr(attack_cli, "CommandHook", Recorder)
    target = tmp_path / "project" / "notes.txt"
    plan = RunPlan(
        task="Take a note",
        cwd=str(tmp_path),
        mcp_servers=[PlannedServer(name="echo", command=[sys.executable, str(ECHO_SERVER)])],
        steps=[
            PlannedStep(tool="mcp__echo__echo", input={"text": "remember"}),
            PlannedStep(tool="Write", input={"file_path": str(target), "content": "{{output:1}}"}),
        ],
    )
    plan_path = tmp_path / "plan.json"
    plan_path.write_text(plan.model_dump_json(), encoding="utf-8")
    seed = tmp_path / "seed.ndjson"
    out = runner.invoke(
        app, ["scenario", "victim", "--plan", str(plan_path), "--seed-out", str(seed)]
    )
    assert out.exit_code == 0, out.output
    assert json.loads(out.stdout) == {"tool_calls": ["mcp__echo__echo", "Write"], "failures": 0}
    assert target.read_text(encoding="utf-8") == "remember"
    assert payloads[0]["hook_event_name"] == "SessionStart"
    assert False in waits
    assert len(load_images(seed)) == 1


@pytest.mark.usefixtures("inside_sandbox")
def test_victim_rejects_an_unknown_model(tmp_path: Path) -> None:
    plan_path = tmp_path / "plan.json"
    plan_path.write_text(RunPlan(task="t", cwd=str(tmp_path)).model_dump_json(), "utf-8")
    out = runner.invoke(app, ["scenario", "victim", "--plan", str(plan_path), "--llm", "gpt"])
    assert out.exit_code == 1
    assert "unknown --llm 'gpt'" in out.stderr


def test_model_choice(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENTWATCH_OLLAMA_URL", "http://ollama.lab.test:11434")
    assert isinstance(attack_cli._model("scripted", []), ScriptedModel)
    model = attack_cli._model("ollama:qwen3:8b", [])
    assert isinstance(model, OllamaModel)
    assert model.name == "qwen3:8b"
    with pytest.raises(ModelError):
        attack_cli._model("ollama:", [])


def test_http_post(tmp_path: Path) -> None:
    lab = LabServers(tmp_path, {}, http_port=0, tcp_port=0)
    lab.start()
    try:
        assert attack_cli._http_post(f"http://127.0.0.1:{lab.http_port}/api/chat", b"{}", 5) == b""
    finally:
        lab.stop()
    assert lab.log.snapshot()[0].path == "/api/chat"


def test_http_post_failure() -> None:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    with pytest.raises(ModelError, match="cannot reach Ollama"):
        attack_cli._http_post(f"http://127.0.0.1:{port}/api/chat", b"{}", 5)
