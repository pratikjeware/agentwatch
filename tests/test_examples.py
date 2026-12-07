"""The sample sensor files in examples/ (used by the docs) produce the documented output."""

import io
import json
from pathlib import Path
from typing import Any

import pytest

from agentwatch.collect import Collector, Source, bounded_lines
from agentwatch.lineage import LineageEngine
from agentwatch.normalize import HostContext
from agentwatch.signatures import default_signatures_path, load_signatures
from agentwatch.validate import load_validator


def collect(path: Path, source: Source) -> list[dict[str, Any]]:
    engine = LineageEngine(load_signatures(default_signatures_path()))
    collector = Collector(source, engine, HostContext("mbp-lab", lambda _uid: "dev"))
    out = io.StringIO()
    with path.open(encoding="utf-8") as stream:
        collector.run(bounded_lines(stream, 1 << 20), out)
    return [json.loads(line) for line in out.getvalue().splitlines()]


@pytest.mark.parametrize(
    ("name", "source", "expected"),
    [
        (
            "eslogger-claude-session.ndjson",
            Source.ESLOGGER,
            [
                ("exec", "zsh", 1),
                ("exec", "ls", 2),
                ("exec", "cat", 2),
                ("open", "cat", 2),
                ("open", "vim", None),
            ],
        ),
        (
            "tetragon-claude-session.ndjson",
            Source.TETRAGON,
            [("exec", "bash", 1), ("exec", "curl", 2), ("open", "curl", 2), ("connect", "curl", 2)],
        ),
    ],
)
def test_example_output(
    repo_root: Path, name: str, source: Source, expected: list[tuple[str, str, int | None]]
) -> None:
    events = collect(repo_root / "examples" / name, source)
    summary = [
        (e["event"]["action"], e["process"]["name"], e.get("agent", {}).get("depth"))
        for e in events
    ]
    assert summary == expected


@pytest.mark.parametrize("name", ["claude-hooks-session.ndjson", "mcp-tap-session.ndjson"])
def test_agent_native_examples_are_valid_events(repo_root: Path, name: str) -> None:
    validator = load_validator(repo_root / "schema/agentwatch_event.schema.json")
    lines = (repo_root / "examples" / name).read_text(encoding="utf-8").splitlines()
    assert lines
    for line in lines:
        assert not list(validator.iter_errors(json.loads(line)))


def test_examples_share_one_agent_session(repo_root: Path) -> None:
    hooks = [json.loads(x) for x in (repo_root / "examples/claude-hooks-session.ndjson").open()]
    taps = [json.loads(x) for x in (repo_root / "examples/mcp-tap-session.ndjson").open()]
    session = hooks[0]["agent"]["session_id"]
    assert {e["agent"]["session_id"] for e in hooks} == {session}
    assert session in {e["agent"]["session_id"] for e in taps}
    changed = [
        e["mcp"]["description_changed"] for e in taps if e["event"]["action"] == "tools_list"
    ]
    assert changed == [False, True]  # the second session's description was swapped (rug pull)
