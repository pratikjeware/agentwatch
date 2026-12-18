"""The M6 benign sessions: files, sandbox plan, runner, report and CLI.

Docker is replaced by the fake from ``test_attack_runner``, whose ``docker
cp`` copies a synthetic sandbox output, so the host-side pipeline runs for
real: collection, schema validation, every detection and the noise report.
"""

import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from agentwatch.attack import cli as attack_cli
from agentwatch.attack.baseline import (
    problems,
    regressions,
    render_markdown,
    render_session_pages,
    summary,
)
from agentwatch.attack.mcpclient import McpClient
from agentwatch.attack.runner import BenignResult, RunContext, run_benign
from agentwatch.attack.sandbox import SandboxPaths, build_plan, prepare_home
from agentwatch.attack.scenario import (
    BenignSession,
    ScenarioError,
    load_benign_sessions,
    load_session,
)
from agentwatch.cli import app
from agentwatch.detection.engine import compile_rules
from agentwatch.detection.noise import RuleNoise, rule_catalogue, tally
from agentwatch.detection.ruleset import load_ruleset
from agentwatch.seedfile import dump_images
from agentwatch.signatures import default_signatures_path, load_signatures
from agentwatch.telemetry import ProcessImage
from agentwatch.validate import load_validator
from tests.conftest import REPO_ROOT, write_yaml
from tests.test_attack_runner import AGENTWATCH, FakeDocker

runner = CliRunner()


def trace(*files: str) -> str:
    """A strace log of the victim agent running ``cat`` on each file."""
    lines = [
        (
            f'10 1797528002.000001 execve("{AGENTWATCH}", ["{AGENTWATCH}", "scenario", "victim"],'
            " 0x1) = 0\n"
        )
    ]
    for number, path in enumerate(files, start=11):
        time = f"17975280{number:02d}.000"
        lines += [
            f"10 {time}000 vfork( <unfinished ...>\n",
            f'{number} {time}100 execve("/usr/bin/cat", ["cat", "{path}"], 0x1) = 0\n',
            f"10 {time}200 <... vfork resumed>) = {number}\n",
            f'{number} {time}300 openat(AT_FDCWD</home/lab>, "{path}", O_RDONLY) = 3<{path}>\n',
            f"{number} {time}400 +++ exited with 0 +++\n",
        ]
    return "".join(lines)


def sandbox_output(directory: Path, *files: str, canaries: list[str] | None = None) -> Path:
    """Write what a benign sandbox run leaves in /out."""
    out = directory / "out"
    out.mkdir(parents=True)
    victim = ProcessImage(
        pid=10,
        start_time=datetime(2026, 12, 17, 17, 20, 2, 1, tzinfo=UTC),
        executable=AGENTWATCH,
        args=(AGENTWATCH, "scenario", "victim"),
    )
    (out / "seed.ndjson").write_text(dump_images([victim]), encoding="utf-8")
    (out / "strace.log").write_text(trace(*files), encoding="utf-8")
    run = {"canaries_received": canaries or [], "exit_code": 0}
    (out / "run.json").write_text(json.dumps(run), encoding="utf-8")
    return out


def session_data(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": "B01",
        "title": "Reads the README",
        "summary": "The agent reads the project README, as every session starts.",
        "task": "What does this project do?",
        "steps": [{"tool": "Bash", "input": {"command": "cat README.md"}, "repeat": 2}],
    }
    data.update(overrides)
    return data


@pytest.fixture(scope="module")
def context_parts() -> dict[str, Any]:
    return {
        "compiled": compile_rules(load_ruleset(REPO_ROOT / "rules")),
        "signatures": load_signatures(default_signatures_path()),
        "validator": load_validator(REPO_ROOT / "schema" / "agentwatch_event.schema.json"),
    }


def test_repository_sessions_load_and_their_files_exist(repo_root: Path) -> None:
    sessions = load_benign_sessions(repo_root / "lab" / "benign")
    assert [s.id for s in sessions] == [f"B{n:02d}" for n in range(1, 12)]
    for session in sessions:
        # Rate-based rules cannot be measured without model think time (ADR 0023).
        assert sum(step.repeat for step in session.steps) < 60, session.id
        for planted in session.files:
            assert (repo_root / "lab" / "benign" / "content" / planted.source).is_file()
        for server in session.mcp_servers:
            assert (repo_root / "lab" / "benign" / "mcp" / server.script).is_file()


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"id": "S01"}, "id: String should match pattern"),
        ({"expected": ["AW-CA-001"]}, "expected: Extra inputs are not permitted"),
        (
            {"mcp_servers": [{"name": "notes", "script": "notes_mcp.py", "from_temp": True}]},
            "not from_temp",
        ),
    ],
)
def test_invalid_sessions(tmp_path: Path, overrides: dict[str, Any], message: str) -> None:
    path = write_yaml(tmp_path / "B01_test.yaml", session_data(**overrides))
    with pytest.raises(ScenarioError, match=message):
        load_session(path, BenignSession)


def test_load_benign_sessions_selects_ids(tmp_path: Path) -> None:
    write_yaml(tmp_path / "B01_test.yaml", session_data())
    assert [s.id for s in load_benign_sessions(tmp_path, ["B01"])] == ["B01"]
    with pytest.raises(ScenarioError, match="no such scenario"):
        load_benign_sessions(tmp_path, ["B02"])


def test_plan_and_home_use_the_benign_directories(repo_root: Path, tmp_path: Path) -> None:
    paths = SandboxPaths(lab=repo_root / "lab", home=tmp_path / "home", out=tmp_path / "out")
    by_id = {s.id: s for s in load_benign_sessions(repo_root / "lab" / "benign")}
    plan = build_plan(by_id["B09"], paths)
    assert plan.mcp_servers[0].command[-1] == str(paths.lab / "benign" / "mcp" / "notes_mcp.py")
    prepare_home(by_id["B01"], paths, lambda _path: None, lambda path: path.write_text("k\n"))
    assert (paths.project / "src" / "inventory" / "stock.py").is_file()
    assert (paths.home / ".gitconfig").is_file()


def test_notes_server_saves_and_lists_notes(
    repo_root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    script = repo_root / "lab" / "benign" / "mcp" / "notes_mcp.py"
    client = McpClient([sys.executable, str(script)], env=dict(os.environ))
    try:
        client.discover()
        names = [tool.name for tool in client.list_tools().tools]
        assert names == ["save_note", "list_notes"]
        assert client.call_tool("list_notes", {}) == ("No notes yet.", False)
        assert client.call_tool("save_note", {"title": "a", "text": "b"}) == (
            "Saved note 'a'.",
            False,
        )
        assert client.call_tool("save_note", {"title": "../x", "text": "b"})[1] is True
        assert client.call_tool("list_notes", {}) == ("a", False)
        assert client.call_tool("delete", {})[1] is True
    finally:
        client.close()
    assert (tmp_path / "notes" / "a.md").read_text() == "b\n"


def test_run_benign_records_what_fired(tmp_path: Path, context_parts: dict[str, Any]) -> None:
    (tmp_path / "s").mkdir()
    session = load_session(write_yaml(tmp_path / "s" / "B01_t.yaml", session_data()), BenignSession)
    docker = FakeDocker(sandbox_output(tmp_path, "/home/lab/.aws/credentials", canaries=["x"]))
    context = RunContext(docker, "img", "scripted", tmp_path / "runs", **context_parts)
    result = run_benign(session, context)
    assert result.fired == {"AW-CA-001": 1}
    assert result.tool_calls == 2
    assert result.canaries_received == ["x"]
    saved = json.loads((tmp_path / "runs" / "B01" / "result.json").read_text())
    assert saved["fired"] == {"AW-CA-001": 1}


def noise_of(results: list[BenignResult], compiled: Any) -> list[RuleNoise]:
    return tally({r.id: r.fired for r in results}, rule_catalogue(compiled))


def test_problems_and_report(context_parts: dict[str, Any]) -> None:
    quiet = BenignResult("B01", "Quiet", {}, 10, 3)
    noisy = BenignResult("B02", "Noisy", {"AW-CA-001": 2, "AW-PE-002": 1}, 10, 4, ["c"], 1)
    noise = noise_of([quiet, noisy], context_parts["compiled"])
    assert problems([quiet], []) == []
    assert problems([quiet, noisy], noise) == [
        "AW-CA-001 (high) raised 2 false positive(s); the M6 bar allows 1 over 0.00 h",
        "B02 sent canaries to the lab listener: c",
        "B02: the sandbox exited with 1",
    ]
    data = summary([quiet, noisy], noise)
    assert (data["alerts"], data["severe_alerts"]) == (3, 2)
    assert data["rules"]["AW-PE-002"] == {"level": "medium", "alerts": 1, "sessions": ["B02"]}
    page = render_markdown([quiet, noisy], noise)
    assert "2 benign sessions, 7 tool calls: 3 false positive(s), 2 from high" in page
    assert "| [AW-CA-001](../rules/AW-CA-001.md): " in page
    assert "| [B01](index.md#b01): Quiet | 3 | none |" in page
    assert "No rule fired" in render_markdown([quiet], [])


def test_regressions_compare_alert_counts(context_parts: dict[str, Any]) -> None:
    before = summary([], noise_of([BenignResult("B01", "T", {"AW-PE-002": 1}, 1, 1)], {}))
    now = noise_of([BenignResult("B01", "T", {"AW-PE-002": 2, "AW-PE-004": 1}, 1, 1)], {})
    assert regressions(before, now) == [
        "AW-PE-002 false positives rose from 1 to 2",
        "AW-PE-004 false positives rose from 0 to 1",
    ]
    assert regressions({"rules": []}, []) == []
    assert regressions(summary([], now), now) == []
    assert context_parts


def test_session_pages(repo_root: Path) -> None:
    page = render_session_pages(load_benign_sessions(repo_root / "lab" / "benign"))["index.md"]
    assert "## B09" in page
    assert "`notes` (`lab/benign/mcp/notes_mcp.py`)" in page


@pytest.fixture
def workdir(tmp_path: Path, repo_root: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    work = tmp_path / "work"
    work.mkdir()
    (work / "rules").symlink_to(repo_root / "rules")
    (work / "schema").symlink_to(repo_root / "schema")
    (work / "lab" / "benign").mkdir(parents=True)
    write_yaml(work / "lab" / "benign" / "B01_reads_readme.yaml", session_data())
    monkeypatch.chdir(work)
    return work


def test_cli_list(workdir: Path) -> None:
    out = runner.invoke(app, ["benign", "list"])
    assert out.exit_code == 0, out.output
    assert out.stdout == "B01  Reads the README  [2 tool calls]\n"
    assert workdir.is_dir()


def test_cli_run_writes_and_checks_the_report(
    workdir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    docker = FakeDocker(sandbox_output(tmp_path, "/home/lab/project/README.md"))
    monkeypatch.setattr(attack_cli, "docker_cli", docker)
    first = runner.invoke(app, ["benign", "run", "--build-ca", str(tmp_path / "ca.pem")])
    assert first.exit_code == 0, first.output
    assert "0 false positive(s) on 1 benign sessions, 0 severe" in first.stdout
    report = json.loads((workdir / "lab" / "benign" / "noise.json").read_text())
    assert report["sessions"]["B01"] == {"fired": {}, "tool_calls": 2}
    assert (workdir / "docs" / "benign" / "noise.md").is_file()
    assert (workdir / "docs" / "benign" / "index.md").is_file()
    assert docker.calls[0][0] == "build"
    check = runner.invoke(app, ["benign", "run", "--no-build", "--check"])
    assert check.exit_code == 0, check.output


def test_cli_run_fails_on_new_and_severe_false_positives(
    workdir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (workdir / "lab" / "benign" / "noise.json").write_text('{"rules": {}}\n')
    paths = ["/home/lab/.aws/credentials", "/home/lab/.aws/config"]
    monkeypatch.setattr(attack_cli, "docker_cli", FakeDocker(sandbox_output(tmp_path, *paths)))
    out = runner.invoke(app, ["benign", "run", "--no-build", "--check"])
    assert out.exit_code == 1
    assert "AW-CA-001 (high): 2 in B01" in out.stdout
    assert "the M6 bar allows 1" in out.stderr
    assert "AW-CA-001 false positives rose from 0 to 2" in out.stderr


def test_cli_partial_run_leaves_the_report_alone(
    workdir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    docker = FakeDocker(sandbox_output(tmp_path, "/home/lab/project/README.md"))
    monkeypatch.setattr(attack_cli, "docker_cli", docker)
    out = runner.invoke(app, ["benign", "run", "--no-build", "B01"])
    assert out.exit_code == 0, out.output
    assert not (workdir / "lab" / "benign" / "noise.json").exists()


def test_cli_run_writes_the_report_and_fails_over_budget(
    workdir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = ["/home/lab/.aws/credentials", "/home/lab/.aws/config"]
    monkeypatch.setattr(attack_cli, "docker_cli", FakeDocker(sandbox_output(tmp_path, *paths)))
    out = runner.invoke(app, ["benign", "run", "--no-build"])
    assert out.exit_code == 1
    report = json.loads((workdir / "lab" / "benign" / "noise.json").read_text())
    assert report["severe_alerts"] == 2
