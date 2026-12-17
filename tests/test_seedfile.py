"""Seed files: ``agentwatch snapshot`` and ``agentwatch collect --seed``."""

import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner

from agentwatch import cli, snapshot
from agentwatch.cli import app
from agentwatch.fileio import FileInputError
from agentwatch.seedfile import SeedFileError, dump_images, load_images
from agentwatch.telemetry import ProcessImage

runner = CliRunner()
START = datetime(2026, 12, 17, 17, 20, 2, 1, tzinfo=UTC)
VICTIM = ProcessImage(
    pid=10,
    start_time=START,
    executable="/opt/agentwatch/.venv/bin/agentwatch",
    ppid=1,
    args=("/opt/agentwatch/.venv/bin/agentwatch", "scenario", "victim"),
    uid=10001,
)


def test_dump_and_load_round_trip(tmp_path: Path) -> None:
    bare = ProcessImage(pid=1, start_time=START, executable="/sbin/init")
    path = tmp_path / "seed.ndjson"
    path.write_text(dump_images([VICTIM, bare]) + "\n", encoding="utf-8")
    assert load_images(path) == [VICTIM, bare]
    assert '"args"' not in path.read_text(encoding="utf-8").splitlines()[1]


@pytest.mark.parametrize(
    "line",
    [
        '{"pid": -1, "start_time": "2026-12-17T00:00:00Z", "executable": "/x"}',
        '{"pid": 1, "start_time": "2026-12-17T00:00:00", "executable": "/x"}',
        '{"pid": 1, "start_time": "2026-12-17T00:00:00Z", "executable": "/x", "extra": 1}',
        "not json",
    ],
)
def test_load_rejects_invalid_lines(tmp_path: Path, line: str) -> None:
    path = tmp_path / "seed.ndjson"
    path.write_text(line + "\n", encoding="utf-8")
    with pytest.raises(SeedFileError, match=r"seed.ndjson:1: not a seed process"):
        load_images(path)


def test_load_is_bounded(tmp_path: Path) -> None:
    path = tmp_path / "seed.ndjson"
    path.write_text(dump_images([VICTIM]), encoding="utf-8")
    with pytest.raises(FileInputError):
        load_images(path, max_bytes=10)


def test_snapshot_command_saves_this_process(tmp_path: Path) -> None:
    out = tmp_path / "me.ndjson"
    result = runner.invoke(app, ["snapshot", "--pid", str(os.getpid()), "--out", str(out)])
    assert result.exit_code == 0, result.output
    images = load_images(out)
    assert images[0].pid == os.getpid()
    assert "saved" in result.stderr


def test_snapshot_command_saves_every_process_to_stdout(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "take_snapshot", lambda: [VICTIM])
    result = runner.invoke(app, ["snapshot"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["pid"] == VICTIM.pid


def test_snapshot_command_fails_for_an_unreadable_pid(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "process_chain", lambda _pid: [])
    result = runner.invoke(app, ["snapshot", "--pid", "999999"])
    assert result.exit_code == 1
    assert "cannot be read" in result.stderr


def test_start_correction_is_zero_off_linux(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "darwin")
    assert snapshot.start_correction() == 0.0


def test_start_correction_is_under_a_second() -> None:
    assert 0.0 <= snapshot.start_correction() < 1.0


def test_collect_strace_with_a_seed_attributes_events_to_the_victim(tmp_path: Path) -> None:
    seed = tmp_path / "seed.ndjson"
    seed.write_text(dump_images([VICTIM]), encoding="utf-8")
    trace = tmp_path / "strace.log"
    trace.write_text(
        '10 1797528002.000001 execve("/opt/agentwatch/.venv/bin/agentwatch", '
        '["/opt/agentwatch/.venv/bin/agentwatch", "scenario", "victim"], 0x1) = 0\n'
        "10 1797528003.000000 vfork( <unfinished ...>\n"
        '11 1797528003.000100 execve("/usr/bin/cat", ["cat", "/home/lab/.aws/credentials"],'
        " 0x1) = 0\n"
        "10 1797528003.000200 <... vfork resumed>) = 11\n"
        '11 1797528003.000300 openat(AT_FDCWD</home/lab>, "/home/lab/.aws/credentials", O_RDONLY)'
        " = 3</home/lab/.aws/credentials>\n",
        encoding="utf-8",
    )
    result = runner.invoke(
        app,
        ["collect", "--source", "strace", "--all", "--seed", str(seed), "-i", str(trace)],
    )
    assert result.exit_code == 0, result.output
    events = [json.loads(line) for line in result.stdout.splitlines()]
    opened = next(e for e in events if e["event"]["action"] == "open")
    assert opened["agent"]["name"] == "agentwatch_victim"
    assert opened["agent"]["session_id"].startswith("agentwatch_victim-10-20261217T172002Z")
    assert opened["event"]["source"] == "strace"


def test_collect_with_an_invalid_seed_fails(tmp_path: Path) -> None:
    seed = tmp_path / "seed.ndjson"
    seed.write_text("{}\n", encoding="utf-8")
    result = runner.invoke(app, ["collect", "--source", "strace", "--seed", str(seed)], input="")
    assert result.exit_code == 1
    assert "not a seed process" in result.stderr
