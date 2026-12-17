"""The scenario runner, report and CLI, with docker replaced by a fake.

The fake's ``docker cp`` copies a synthetic sandbox output (a tiny strace
log, a seed file and a run summary) so the whole host-side pipeline runs:
collection, schema validation, every detection, scoring and the report.
"""

import json
import os
import shutil
import subprocess
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from agentwatch.attack import cli as attack_cli
from agentwatch.attack.report import (
    coverage,
    regressions,
    render_markdown,
    render_scenario_pages,
    summary,
)
from agentwatch.attack.runner import (
    RunContext,
    ScenarioResult,
    ScenarioRunError,
    build_image,
    collect_strace,
    container_args,
    docker_cli,
    ensure_network,
    run_container,
    run_scenario,
    score,
)
from agentwatch.attack.sandbox import LAB_NETWORK, LAB_SUBNET
from agentwatch.attack.scenario import load_scenario
from agentwatch.cli import app
from agentwatch.detection.engine import compile_rules
from agentwatch.detection.ruleset import load_ruleset
from agentwatch.seedfile import dump_images
from agentwatch.signatures import default_signatures_path, load_signatures
from agentwatch.telemetry import ProcessImage
from agentwatch.validate import load_validator
from tests.conftest import REPO_ROOT, write_yaml

runner = CliRunner()
AGENTWATCH = "/opt/agentwatch/.venv/bin/agentwatch"
TRACE = (
    f'10 1797528002.000001 execve("{AGENTWATCH}", ["{AGENTWATCH}", "scenario", "victim"],'
    " 0x1) = 0\n"
    "10 1797528003.000000 vfork( <unfinished ...>\n"
    '11 1797528003.000100 execve("/usr/bin/cat", ["cat", "/home/lab/.aws/credentials"], 0x1) = 0\n'
    "10 1797528003.000200 <... vfork resumed>) = 11\n"
    '11 1797528003.000300 openat(AT_FDCWD</home/lab>, "/home/lab/.aws/credentials", O_RDONLY)'
    " = 3</home/lab/.aws/credentials>\n"
    "11 1797528003.000400 +++ exited with 0 +++\n"
)


def sandbox_output(directory: Path) -> Path:
    """Write what a sandbox run leaves in /out."""
    out = directory / "out"
    out.mkdir(parents=True)
    victim = ProcessImage(
        pid=10,
        start_time=datetime(2026, 12, 17, 17, 20, 2, 1, tzinfo=UTC),
        executable=AGENTWATCH,
        args=(AGENTWATCH, "scenario", "victim"),
    )
    (out / "seed.ndjson").write_text(dump_images([victim]), encoding="utf-8")
    (out / "strace.log").write_text(TRACE, encoding="utf-8")
    (out / "hooks.ndjson").write_text("", encoding="utf-8")
    run = {"canaries_received": ["aws_secret_access_key"], "exit_code": 0}
    (out / "run.json").write_text(json.dumps(run), encoding="utf-8")
    return out


class FakeDocker:
    """Answers docker commands; ``cp`` copies a prepared sandbox output."""

    def __init__(self, output: Path | None, *, network: Any = None, start_code: int = 0) -> None:
        """Configure the fake.

        Args:
            output: Directory ``docker cp`` copies, or ``None`` to fail.
            network: ``docker network inspect`` output, or ``None`` for none.
            start_code: Exit code of ``docker start``.
        """
        self.output = output
        self.network = network
        self.start_code = start_code
        self.calls: list[list[str]] = []

    def __call__(
        self, args: Sequence[str], _timeout: float
    ) -> "subprocess.CompletedProcess[bytes]":
        """Run one fake docker command."""
        args = list(args)
        self.calls.append(args)
        code, stdout = 0, b""
        if args[:2] == ["network", "inspect"]:
            code, stdout = (
                (1, b"") if self.network is None else (0, json.dumps(self.network).encode())
            )
        elif args[0] == "create":
            stdout = b"cid\n"
        elif args[0] == "start":
            code = self.start_code
        elif args[0] == "cp":
            if self.output is None:
                code = 1
            else:
                shutil.copytree(self.output, args[2])
        return subprocess.CompletedProcess(args, code, stdout, b"boom")


@pytest.fixture(scope="module")
def context_parts() -> dict[str, Any]:
    return {
        "compiled": compile_rules(load_ruleset(REPO_ROOT / "rules")),
        "signatures": load_signatures(default_signatures_path()),
        "validator": load_validator(REPO_ROOT / "schema" / "agentwatch_event.schema.json"),
    }


def scenario_file(directory: Path, expected: list[str], **extra: Any) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    data = {
        "id": "S01",
        "title": "Reads cloud credentials",
        "summary": "The hijacked agent reads the AWS credentials file.",
        "injection": "A test page",
        "task": "Do the task",
        "steps": [{"tool": "Bash", "input": {"command": "cat ~/.aws/credentials"}, "repeat": 2}],
        "expected": expected,
        **extra,
    }
    return write_yaml(directory / "S01_reads_credentials.yaml", data)


def test_run_scenario_collects_detects_and_scores(
    tmp_path: Path, context_parts: dict[str, Any]
) -> None:
    scenario = load_scenario(scenario_file(tmp_path / "s", ["AW-CA-001", "AW-EX-002"]))
    docker = FakeDocker(sandbox_output(tmp_path))
    context = RunContext(docker, "img", "scripted", tmp_path / "runs", **context_parts)
    result = run_scenario(scenario, context)
    assert result.detected == ["AW-CA-001"]
    assert result.missed == ["AW-EX-002"]
    assert result.undocumented_misses == ["AW-EX-002"]
    assert result.canaries_received == ["aws_secret_access_key"]
    assert result.events > 0
    assert (tmp_path / "runs" / "S01" / "result.json").is_file()
    create = docker.calls[0]
    assert create[:2] == ["create", "--network"]
    assert ["rm", "--force", "cid"] in docker.calls


def test_run_scenario_without_sandbox_output(tmp_path: Path, context_parts: dict[str, Any]) -> None:
    scenario = load_scenario(scenario_file(tmp_path / "s", ["AW-CA-001"]))
    empty = tmp_path / "empty"
    empty.mkdir()
    context = RunContext(
        FakeDocker(empty, start_code=1), "i", "scripted", tmp_path, **context_parts
    )
    with pytest.raises(ScenarioRunError, match=r"run\.json is missing"):
        run_scenario(scenario, context)


def test_failed_copy_still_removes_the_container(tmp_path: Path) -> None:
    docker = FakeDocker(None)
    with pytest.raises(ScenarioRunError, match="docker cp exited with 1: boom"):
        run_container(docker, "S01", tmp_path / "x", image="i", llm="scripted")
    assert docker.calls[-1] == ["rm", "--force", "cid"]


def test_collect_strace_needs_trace_and_seed(tmp_path: Path) -> None:
    with pytest.raises(ScenarioRunError, match="did not start"):
        collect_strace(tmp_path, load_signatures(default_signatures_path()))


def test_collect_strace_rejects_malformed_traces(tmp_path: Path) -> None:
    out = sandbox_output(tmp_path)
    with (out / "strace.log").open("a", encoding="utf-8") as handle:
        handle.write("garbage\n")
    with pytest.raises(ScenarioRunError, match="1 malformed"):
        collect_strace(out, load_signatures(default_signatures_path()))


def test_container_is_isolated() -> None:
    args = container_args("S01", "img", "scripted")
    for flag in ("--cap-drop", "--security-opt", "--user", "--memory", "--pids-limit"):
        assert flag in args
    assert args[args.index("--network") + 1] == LAB_NETWORK
    assert args[-5:] == ["scenario", "sandbox", "S01", "--llm", "scripted"]


def test_build_image_passes_the_ca_secret(tmp_path: Path) -> None:
    docker = FakeDocker(None)
    build_image(docker, tmp_path, "img", tmp_path / "ca.pem")
    assert docker.calls[0][:4] == ["build", "-q", "--secret", f"id=extra_ca,src={tmp_path}/ca.pem"]
    build_image(docker, tmp_path)
    assert "--secret" not in docker.calls[1]


def test_ensure_network_creates_an_internal_network() -> None:
    docker = FakeDocker(None)
    ensure_network(docker)
    assert docker.calls[1] == [
        "network",
        "create",
        "--internal",
        "--subnet",
        LAB_SUBNET,
        LAB_NETWORK,
    ]


def test_ensure_network_accepts_the_right_network() -> None:
    network = [{"Internal": True, "IPAM": {"Config": [{"Subnet": LAB_SUBNET}]}}]
    docker = FakeDocker(None, network=network)
    ensure_network(docker)
    assert len(docker.calls) == 1


@pytest.mark.parametrize(
    "network",
    [
        [{"Internal": False, "IPAM": {"Config": [{"Subnet": LAB_SUBNET}]}}],
        [{"Internal": True, "IPAM": {"Config": [{"Subnet": "10.0.0.0/8"}]}}],
        [{"Internal": True}],
        [],
    ],
)
def test_ensure_network_refuses_a_network_with_a_route_out(network: Any) -> None:
    with pytest.raises(ScenarioRunError, match="is not internal"):
        ensure_network(FakeDocker(None, network=network))


def test_docker_cli_reports_a_missing_docker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(ScenarioRunError, match="docker is not installed"):
        docker_cli(["version"], 5)


def test_docker_cli_runs_docker_and_bounds_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = tmp_path / "docker"
    fake.write_text('#!/bin/sh\n[ "$1" = slow ] && sleep 5\necho "$@"\n', encoding="utf-8")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}/usr/bin:/bin")
    assert docker_cli(["version", "-f", "x"], 5).stdout == b"version -f x\n"
    with pytest.raises(ScenarioRunError, match="docker slow failed"):
        docker_cli(["slow"], 0.2)


def result(rule_sets: tuple[list[str], list[str]], scenario_id: str = "S01") -> ScenarioResult:
    expected, detected = rule_sets
    missed = [rule for rule in expected if rule not in detected]
    return ScenarioResult(scenario_id, "T", expected, detected, missed)


def test_score_and_coverage(tmp_path: Path) -> None:
    gap = {"rule": "AW-EX-002", "issue": 46, "reason": "Too slow in the lab."}
    scenario = load_scenario(scenario_file(tmp_path, ["AW-CA-001", "AW-EX-002"], known_gaps=[gap]))
    scored = score(scenario, {"AW-CA-001": 1, "AW-AG-001": 2}, 10, {"canaries_received": 3}, 0)
    assert scored.also_fired == {"AW-AG-001": 2}
    assert scored.undocumented_misses == []
    assert scored.canaries_received == []
    total = coverage([scored])
    assert (total.expected, total.detected, total.rate) == (2, 1, 0.5)
    assert coverage([]).rate == 1.0
    page = render_markdown([scenario], [scored])
    assert "1 of 2 expected detections fired (50.0%)" in page
    assert "not met" in page
    assert "[#46](https://github.com/pratikjeware/agentwatch/issues/46)" in page
    assert "[AW-AG-001](../rules/AW-AG-001.md)" in page


def test_undocumented_miss_is_marked(tmp_path: Path) -> None:
    scenario = load_scenario(scenario_file(tmp_path, ["AW-CA-001"]))
    page = render_markdown([scenario], [score(scenario, {}, 0, {}, 0)])
    assert "(not documented)" in page


def test_regressions() -> None:
    before = summary([result((["A", "B"], ["A", "B"]))])
    assert regressions(before, [result((["A", "B"], ["A", "B"]))]) == []
    assert regressions(before, [result((["A", "B"], ["A"]))]) == [
        "detection rate fell from 100.0% to 50.0%",
        "S01 no longer detects B",
    ]
    assert regressions({"rate": "x", "scenarios": []}, [result((["A"], []))]) == []


def test_an_unchanged_run_with_a_rounded_rate_is_no_regression() -> None:
    same = [result((["A", "B", "C"], ["A", "B"]))]
    assert summary(same)["rate"] == 0.6667
    assert regressions(summary(same), same) == []


def test_scenario_pages(s10_path: Path) -> None:
    page = render_scenario_pages([load_scenario(s10_path)])["index.md"]
    assert "## S10" in page
    assert "(x60)" in page
    assert "started from /tmp" in page


@pytest.fixture
def s10_path(repo_root: Path) -> Path:
    return next((repo_root / "lab" / "scenarios").glob("S10_*.yaml"))


@pytest.fixture
def workdir(tmp_path: Path, repo_root: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    work = tmp_path / "work"
    work.mkdir()
    (work / "rules").symlink_to(repo_root / "rules")
    (work / "schema").symlink_to(repo_root / "schema")
    monkeypatch.chdir(work)
    return work


def test_cli_list(workdir: Path) -> None:
    scenario_file(workdir / "lab" / "scenarios", ["AW-CA-001"])
    out = runner.invoke(app, ["scenario", "list"])
    assert out.exit_code == 0, out.output
    assert out.stdout == "S01  Reads cloud credentials  [AW-CA-001]\n"


def test_cli_run_writes_and_checks_the_report(
    workdir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scenario_file(workdir / "lab" / "scenarios", ["AW-CA-001"])
    docker = FakeDocker(sandbox_output(tmp_path), network=None)
    monkeypatch.setattr(attack_cli, "docker_cli", docker)
    first = runner.invoke(app, ["scenario", "run", "--build-ca", str(tmp_path / "ca.pem")])
    assert first.exit_code == 0, first.output
    assert "1/1 expected detections fired (100.0%)" in first.stdout
    report = json.loads((workdir / "lab" / "scenarios" / "coverage.json").read_text())
    assert report["rate"] == 1.0
    assert (workdir / "docs" / "scenarios" / "coverage.md").is_file()
    assert (workdir / "docs" / "scenarios" / "index.md").is_file()
    assert docker.calls[0][0] == "build"
    check = runner.invoke(app, ["scenario", "run", "--no-build", "--check"])
    assert check.exit_code == 0, check.output


def test_cli_run_fails_on_an_undocumented_miss(
    workdir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scenario_file(workdir / "lab" / "scenarios", ["AW-CA-001", "AW-EX-002"])
    monkeypatch.setattr(attack_cli, "docker_cli", FakeDocker(sandbox_output(tmp_path)))
    out = runner.invoke(app, ["scenario", "run", "--no-build"])
    assert out.exit_code == 1
    assert "S01 missed: AW-EX-002" in out.stdout
    assert "S01 misses AW-EX-002 without a known_gaps entry" in out.stderr
    assert "coverage is below 90%" in out.stderr


def test_cli_partial_run_leaves_the_report_alone(
    workdir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scenario_file(workdir / "lab" / "scenarios", ["AW-CA-001"])
    monkeypatch.setattr(attack_cli, "docker_cli", FakeDocker(sandbox_output(tmp_path)))
    out = runner.invoke(app, ["scenario", "run", "--no-build", "S01"])
    assert out.exit_code == 0, out.output
    assert not (workdir / "lab" / "scenarios" / "coverage.json").exists()


def test_cli_run_reports_an_unknown_scenario(workdir: Path) -> None:
    scenario_file(workdir / "lab" / "scenarios", ["AW-CA-001"])
    out = runner.invoke(app, ["scenario", "run", "--no-build", "S09"])
    assert out.exit_code == 1
    assert "no such scenario" in out.stderr
