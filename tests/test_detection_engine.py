"""SQLite rule evaluation and the processing pipelines (detection.engine, detection.pipeline)."""

import json
from pathlib import Path

import pytest
from sigma.backends.elasticsearch import LuceneBackend
from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaTransformationError
from sigma.types import SigmaString

from agentwatch.detection import engine
from agentwatch.detection.engine import (
    CompiledRule,
    EngineError,
    compile_rules,
    evaluate,
    flatten,
    load_events,
)
from agentwatch.detection.pipeline import (
    FLAT_OBJECT_FIELDS,
    agentwatch_pipeline,
    needs_value_and_path,
    opensearch_pipeline,
)
from agentwatch.detection.ruleset import load_ruleset
from agentwatch.lab.mapping import build_mappings, leaf_fields

RULE = """
title: Test rule
id: 0b0d2f52-9a62-4b8e-a43a-0b3a3e2f4c11
name: AW-EXE-999
status: experimental
logsource:
  product: agentwatch
  category: {category}
detection:
  selection:
    process.command_line|contains: 'curl'
  condition: selection
level: high
"""


def _write(root: Path, text: str) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "rule.yml").write_text(text, encoding="utf-8")
    return root


def test_flatten_types() -> None:
    event = {"a": {"b": 1, "c": [2, 1], "d": True, "e": None}, "f": "x", "g": 1.5}
    assert dict(flatten(event)) == {"a.b": 1, "a.c": "[2, 1]", "a.d": "true", "f": "x", "g": 1.5}
    assert dict(flatten({"ok": False})) == {"ok": "false"}


def test_load_events_limits_and_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    connection = load_events([])
    assert connection.execute("SELECT count(*) FROM logs").fetchone() == (0,)
    connection.close()
    monkeypatch.setattr(engine, "MAX_EVENTS", 1)
    with pytest.raises(EngineError, match="exceed"):
        load_events([{}, {}])


def test_quoted_column_names() -> None:
    """A field name holding a double quote cannot break out of the identifier."""
    connection = load_events([{'x"); DROP TABLE logs; --': "v"}])
    assert connection.execute("SELECT count(*) FROM logs").fetchone() == (1,)
    connection.close()


def test_command_line_covers_exec_and_tool_calls(tmp_path: Path) -> None:
    compiled = compile_rules(
        load_ruleset(_write(tmp_path, RULE.format(category="process_creation")))
    )
    events = [
        {"event": {"action": "exec"}, "process": {"command_line": "CURL -s x"}},
        {"event": {"action": "tool_call"}, "tool": {"input": {"command": "curl y"}}},
        {"event": {"action": "open"}, "process": {"command_line": "curl z"}},
    ]
    detections = evaluate(compiled, events)
    assert [d.events for d in detections] == [(0,), (1,)]
    assert evaluate(compiled, [{"event": {"action": "exec"}}]) == []


def test_unknown_rule_and_bad_sql() -> None:
    with pytest.raises(EngineError, match="unknown rule"):
        evaluate({}, [], ["AW-X"])
    broken = {"bad": CompiledRule("bad", "Bad", "high", query="SELEC nonsense")}
    with pytest.raises(EngineError, match="bad: evaluation failed"):
        evaluate(broken, [{"a": 1}])


def test_unsupported_logsource_fails_conversion(tmp_path: Path) -> None:
    ruleset = load_ruleset(_write(tmp_path, RULE.format(category="dns_query")))
    with pytest.raises(EngineError, match="conversion failed"):
        compile_rules(ruleset)


def test_pipeline_rejects_foreign_products() -> None:
    rule = RULE.format(category="process_creation").replace("agentwatch", "windows")
    backend = sqliteBackend(agentwatch_pipeline())
    with pytest.raises(SigmaTransformationError, match="logsource product 'agentwatch'"):
        backend.convert(SigmaCollection.from_yaml(rule))


def test_base_rules_compile_standalone(repo_root: Path) -> None:
    compiled = compile_rules(load_ruleset(repo_root / "rules"))
    base = compiled["aw_base_agent_tool_call"]
    assert base.query is not None
    assert base.plan is None
    assert compiled["AW-AG-004"].plan is not None
    events = [
        {"@timestamp": f"2026-12-01T10:00:{s:02d}Z", "event": {"category": "agent_tool",
         "action": "tool_call"}, "agent": {"session_id": "s1"}}
        for s in range(60)
    ]  # fmt: skip
    (detection,) = evaluate(compiled, events, ["AW-AG-004"])
    assert len(detection.events) == 60
    assert detection.group == {"agent.session_id": "s1"}


def _lucene(rule: str) -> str:
    backend = LuceneBackend(agentwatch_pipeline() + opensearch_pipeline())
    return str(backend.convert(SigmaCollection.from_yaml(rule))[0])


def test_opensearch_pipeline_moves_only_wildcards_to_value_and_path() -> None:
    rule = RULE.format(category="agent_tool").replace(
        "process.command_line|contains: 'curl'",
        "tool.input.command|contains: 'curl'\n    tool.input.file_path: '/etc/hosts'\n"
        "    tool.input.url|exists: true",
    )
    query = _lucene(rule)
    assert r"tool.input._valueAndPath:tool.input.command\=*curl*" in query
    assert r"tool.input.file_path:\/etc\/hosts" in query
    assert "_exists_:tool.input.url" in query


def test_opensearch_pipeline_splits_mixed_values() -> None:
    rule = RULE.format(category="agent_tool").replace(
        "process.command_line|contains: 'curl'",
        "tool.input.command|contains|all: ['a', 'b']\n    tool.input.path: ['exact', '*.env']",
    )
    query = _lucene(rule)
    assert (
        r"tool.input._valueAndPath:tool.input.command\=*a* AND "
        r"tool.input._valueAndPath:tool.input.command\=*b*"
    ) in query
    assert r"(tool.input.path:exact OR tool.input._valueAndPath:tool.input.path\=*.env)" in query


@pytest.mark.parametrize(
    ("value", "expected"),
    [("plain", False), ("prefix*", False), ("*suffix", True), ("a*b", True), ("a?", False)],
)
def test_needs_value_and_path(value: str, expected: bool) -> None:
    assert needs_value_and_path(SigmaString(value)) is expected


def test_flat_object_fields_match_the_lab_mapping(repo_root: Path) -> None:
    schema = json.loads((repo_root / "schema/agentwatch_event.schema.json").read_text())
    flat = {path for path, kind in leaf_fields(build_mappings(schema)) if kind == "flat_object"}
    assert flat == set(FLAT_OBJECT_FIELDS)
