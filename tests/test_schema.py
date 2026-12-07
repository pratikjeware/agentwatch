"""Event schema export, drift check and file validation."""

import json
from pathlib import Path

import pytest

from agentwatch.schema import SCHEMA_ID, json_schema, render_json_schema
from agentwatch.validate import SchemaFileError, load_validator, validate_file, validate_lines

VALID = {
    "@timestamp": "2026-12-05T10:15:03.120Z",
    "event": {"category": "process", "action": "exec", "source": "eslogger"},
    "host": {"name": "mbp-lab", "os": "macos"},
    "process": {"pid": 4242, "name": "curl", "executable": "/usr/bin/curl"},
    "agent": {"name": "claude_code", "session_id": "s", "depth": 2, "root_pid": 4000},
}


@pytest.fixture
def schema_path(repo_root: Path) -> Path:
    return repo_root / "schema" / "agentwatch_event.schema.json"


def test_committed_schema_is_current(schema_path: Path) -> None:
    assert schema_path.read_text(encoding="utf-8") == render_json_schema()


def test_schema_header() -> None:
    schema = json_schema()
    assert schema["$id"] == SCHEMA_ID
    assert schema["$schema"].endswith("2020-12/schema")
    assert "@timestamp" in schema["required"]


def test_readme_example_shape_validates(schema_path: Path) -> None:
    report = validate_lines([json.dumps(VALID), ""], load_validator(schema_path))
    assert report.ok
    assert report.events == 1


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"event": {"category": "dns", "action": "exec", "source": "eslogger"}}, "event/category"),
        ({"@timestamp": "yesterday"}, "@timestamp"),
        ({"@timestamp": "2026-12-05"}, "@timestamp"),
        ({"@timestamp": "2026-12-05T10:00:00"}, "@timestamp"),
        (
            {"agent": {"name": "claude_code", "session_id": "s", "depth": -1, "root_pid": 1}},
            "agent/depth",
        ),
        ({"surprise": 1}, "<event>"),
        ({"destination": {"port": 70000}}, "destination/port"),
        ({"@timestamp": 5}, "@timestamp"),
    ],
)
def test_invalid_events(schema_path: Path, change: dict[str, object], message: str) -> None:
    report = validate_lines([json.dumps({**VALID, **change})], load_validator(schema_path))
    assert not report.ok
    assert message in report.problems[0]


def test_invalid_json_line(schema_path: Path) -> None:
    report = validate_lines(["{nope"], load_validator(schema_path))
    assert report.problems == [
        "line 1: invalid JSON: Expecting property name enclosed in double quotes"
    ]


def test_validate_file(schema_path: Path, tmp_path: Path) -> None:
    path = tmp_path / "events.ndjson"
    path.write_text(json.dumps(VALID) + "\n", encoding="utf-8")
    assert validate_file(path, load_validator(schema_path)).ok


@pytest.mark.parametrize("content", ["not json", json.dumps({"type": 12})])
def test_unusable_schema(tmp_path: Path, content: str) -> None:
    path = tmp_path / "schema.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(SchemaFileError, match="unusable schema"):
        load_validator(path)
