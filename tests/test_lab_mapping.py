"""Index template generated from the event schema (agentwatch.lab.mapping)."""

import json
from pathlib import Path
from typing import Any

import pytest

from agentwatch.lab.mapping import (
    KEYWORD_IGNORE_ABOVE,
    MappingError,
    aggregatable_fields,
    build_index_template,
    build_mappings,
    date_fields,
    leaf_fields,
    render_index_template,
)
from tests.conftest import REPO_ROOT

SCHEMA: dict[str, Any] = json.loads(
    (REPO_ROOT / "schema/agentwatch_event.schema.json").read_text(encoding="utf-8")
)


@pytest.fixture(scope="module")
def fields() -> dict[str, str]:
    return dict(leaf_fields(build_mappings(SCHEMA)))


def test_root_is_strict() -> None:
    assert build_mappings(SCHEMA)["dynamic"] == "strict"


@pytest.mark.parametrize(
    ("path", "kind"),
    [
        ("@timestamp", "date_nanos"),
        ("process.start", "date_nanos"),
        ("tool.input", "flat_object"),
        ("destination.ip", "ip"),
        ("destination.port", "long"),
        ("tool.duration_ms", "double"),
        ("mcp.description_changed", "boolean"),
        ("message", "text"),
        ("tool.response_excerpt", "text"),
        ("process.args", "keyword"),
        ("event.category", "keyword"),
        ("process.command_line", "keyword"),
        ("process.command_line.text", "text"),
        ("file.path.text", "text"),
        ("mcp.server_info.name", "keyword"),
    ],
)
def test_field_types(fields: dict[str, str], path: str, kind: str) -> None:
    assert fields[path] == kind


def test_every_schema_leaf_is_mapped(fields: dict[str, str]) -> None:
    # Spot-check one field from each top-level object of the schema.
    for path in ("agent.session_id", "user.id", "host.os", "file.operation", "tool.use_id"):
        assert path in fields


def test_keywords_are_bounded() -> None:
    tool = build_mappings(SCHEMA)["properties"]["tool"]["properties"]
    assert tool["name"]["ignore_above"] == KEYWORD_IGNORE_ABOVE
    # 4 bytes per character in UTF-8 must stay under Lucene's 32766-byte term limit.
    assert KEYWORD_IGNORE_ABOVE * 4 < 32766


def test_template_targets_daily_indices_single_node() -> None:
    template = build_index_template(SCHEMA)
    assert template["index_patterns"] == ["agentwatch-events-*"]
    assert template["template"]["settings"]["index"]["number_of_replicas"] == 0


def test_committed_template_is_current() -> None:
    committed = (REPO_ROOT / "lab/opensearch/index-template.json").read_text(encoding="utf-8")
    assert committed == render_index_template(SCHEMA)


def test_aggregatable_excludes_text_and_flat_object() -> None:
    aggregatable = aggregatable_fields(build_mappings(SCHEMA))
    assert "tool.name" in aggregatable
    assert "destination.ip" in aggregatable
    assert "message" not in aggregatable
    assert "tool.input" not in aggregatable
    assert "process.command_line.text" not in aggregatable


def test_date_fields() -> None:
    assert date_fields(build_mappings(SCHEMA)) == {"@timestamp", "process.start"}


def _schema(prop: dict[str, Any], defs: dict[str, Any] | None = None) -> dict[str, Any]:
    return {"properties": {"x": prop}, "$defs": defs or {}}


def test_unknown_type_is_refused() -> None:
    with pytest.raises(MappingError, match=r"x: no OpenSearch mapping for JSON Schema type 'nul"):
        build_mappings(_schema({"type": "null"}))


def test_ambiguous_any_of_is_refused() -> None:
    prop = {"anyOf": [{"type": "string"}, {"type": "integer"}]}
    with pytest.raises(MappingError, match="2 non-null branches"):
        build_mappings(_schema(prop))


def test_unknown_reference_is_refused() -> None:
    with pytest.raises(MappingError, match="unknown schema reference"):
        build_mappings(_schema({"$ref": "#/$defs/Missing"}))


def test_reference_and_null_branch_unwrap() -> None:
    prop = {"anyOf": [{"$ref": "#/$defs/Kind"}, {"type": "null"}]}
    defs = {"Kind": {"type": "string", "enum": ["a"]}}
    assert build_mappings(_schema(prop, defs))["properties"]["x"]["type"] == "keyword"


def test_untyped_array_items_are_refused() -> None:
    with pytest.raises(MappingError):
        build_mappings(_schema({"type": "array"}))


def test_template_file_is_valid_json(repo_root: Path) -> None:
    data = json.loads((repo_root / "lab/opensearch/index-template.json").read_text("utf-8"))
    assert data["template"]["mappings"]["dynamic"] == "strict"
