"""Dashboard saved objects (agentwatch.lab.dashboards)."""

import json
from typing import Any

import pytest

from agentwatch.lab import dashboards
from agentwatch.lab.dashboards import (
    DASHBOARD_ID,
    INDEX_PATTERN_ID,
    PANELS,
    SEARCH_ID,
    Agg,
    DashboardError,
    Panel,
    check_fields,
    query_fields,
    render_saved_objects,
    saved_objects,
    visualization,
)
from agentwatch.lab.mapping import aggregatable_fields, build_mappings, leaf_fields
from tests.conftest import REPO_ROOT

SCHEMA: dict[str, Any] = json.loads(
    (REPO_ROOT / "schema/agentwatch_event.schema.json").read_text(encoding="utf-8")
)
MAPPINGS = build_mappings(SCHEMA)
MAPPED = frozenset(path for path, _ in leaf_fields(MAPPINGS))
AGGREGATABLE = aggregatable_fields(MAPPINGS)


def test_committed_saved_objects_are_current() -> None:
    path = REPO_ROOT / "lab/dashboards/agentwatch-dashboards.ndjson"
    assert path.read_text(encoding="utf-8") == render_saved_objects()


def test_every_panel_uses_mapped_aggregatable_fields() -> None:
    check_fields(AGGREGATABLE, MAPPED)


def test_unaggregatable_field_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    bad = Panel("bad", "Bad", "table", "nope.field:1", Agg("count"), (Agg("terms", "message"),))
    monkeypatch.setattr(dashboards, "PANELS", (bad,))
    with pytest.raises(DashboardError) as info:
        check_fields(AGGREGATABLE, MAPPED)
    assert "bad: message is not aggregatable" in str(info.value)
    assert "bad: query field nope.field is not mapped" in str(info.value)


def test_unmapped_search_column_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(dashboards, "SEARCH_COLUMNS", ("no.such",))
    with pytest.raises(DashboardError, match=f"{SEARCH_ID}: column no.such is not mapped"):
        check_fields(AGGREGATABLE, MAPPED)


def test_query_fields() -> None:
    query = "event.category:mcp and mcp.server:echo or @timestamp:>now-1h"
    assert list(query_fields(query)) == ["event.category", "mcp.server", "@timestamp"]
    assert list(query_fields("")) == []


def test_objects_order_and_references() -> None:
    objects = saved_objects()
    assert objects[0]["type"] == "index-pattern"
    assert objects[0]["attributes"]["timeFieldName"] == "@timestamp"
    assert objects[-1]["id"] == DASHBOARD_ID
    ids = {obj["id"] for obj in objects}
    referenced = {ref["id"] for ref in objects[-1]["references"]}
    assert referenced == {panel.id for panel in PANELS} | {SEARCH_ID}
    assert referenced <= ids
    for obj in objects[1:-1]:
        assert obj["references"][0]["id"] == INDEX_PATTERN_ID


def test_ids_are_unique() -> None:
    ids = [obj["id"] for obj in saved_objects()]
    assert len(ids) == len(set(ids))


def test_dashboard_layout_fits_grid() -> None:
    panels = json.loads(saved_objects()[-1]["attributes"]["panelsJSON"])
    for panel in panels:
        grid = panel["gridData"]
        assert grid["x"] + grid["w"] <= 48
        assert panel["version"] == dashboards.DASHBOARDS_VERSION
    # The three metric tiles share the first row; the histogram wraps below them.
    assert [p["gridData"]["y"] for p in panels[:4]] == [0, 0, 0, 8]


def test_histogram_buckets_use_segment_then_group() -> None:
    histogram = next(p for p in PANELS if p.kind == "histogram")
    state = json.loads(visualization(histogram)["attributes"]["visState"])
    assert [agg["schema"] for agg in state["aggs"]] == ["metric", "segment", "group"]
    assert state["aggs"][1]["params"]["interval"] == "auto"


def test_missing_bucket_and_labels() -> None:
    egress = next(p for p in PANELS if p.id == "aw-egress")
    state = json.loads(visualization(egress)["attributes"]["visState"])
    domain = state["aggs"][1]["params"]
    assert domain["missingBucket"] is True
    assert domain["missingBucketLabel"] == "(no domain)"
    assert state["aggs"][0]["params"]["customLabel"] == "Connections"


def test_queries_are_kuery() -> None:
    for obj in saved_objects()[1:-1]:
        source = json.loads(obj["attributes"]["kibanaSavedObjectMeta"]["searchSourceJSON"])
        assert source["query"]["language"] == "kuery"


def test_sensitive_query_lists_every_pattern() -> None:
    for pattern in dashboards.SENSITIVE_PATH_PATTERNS:
        assert pattern in dashboards.SENSITIVE_FILES_QUERY
