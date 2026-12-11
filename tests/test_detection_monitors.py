"""OpenSearch Alerting monitors from Sigma correlations (agentwatch.detection.monitors)."""

from typing import Any

import pytest
from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule
from sigma.rule import SigmaRule

from agentwatch.detection.monitors import (
    MonitorError,
    build_monitor,
    build_monitors,
    lucene_queries,
    render_monitor,
)
from agentwatch.detection.ruleset import load_ruleset
from tests.conftest import REPO_ROOT

BASE = """
title: Base {n}
id: {uuid}
name: aw_base_{n}
status: experimental
logsource:
  product: agentwatch
  category: agent_tool
detection:
  selection:
    tool.name: '{n}'
  condition: selection
level: informational
"""
UUIDS = [
    "1c7d7b0e-2f4b-4d43-9a3d-3a9c8b8b1f01",
    "1c7d7b0e-2f4b-4d43-9a3d-3a9c8b8b1f02",
    "1c7d7b0e-2f4b-4d43-9a3d-3a9c8b8b1f03",
]
CORRELATION = """
title: Correlation
id: 1c7d7b0e-2f4b-4d43-9a3d-3a9c8b8b1f99
name: AW-AG-999
correlation:
  type: {type}
  rules: [{rules}]
  group-by: [agent.session_id]
  timespan: 5m
  condition: {condition}
level: high
"""


def _correlation(kind: str, rules: str = "aw_base_a, aw_base_b", condition: str = "{gte: 2}",
                 group_by: bool = True) -> tuple[SigmaCorrelationRule, dict[str, str]]:  # fmt: skip
    names = [name.strip().removeprefix("aw_base_") for name in rules.split(",")]
    bases = [BASE.format(n=n, uuid=UUIDS[i]) for i, n in enumerate(names)]
    text = CORRELATION.format(type=kind, rules=rules, condition=condition)
    if not group_by:
        text = text.replace("  group-by: [agent.session_id]\n", "")
    collection = SigmaCollection.from_yaml("---\n".join([*bases, text]))
    rule = collection.rules[-1]
    assert isinstance(rule, SigmaCorrelationRule)
    queries = lucene_queries([r for r in collection.rules if isinstance(r, SigmaRule)])
    return rule, queries


def _trigger(monitor: dict[str, Any]) -> dict[str, Any]:
    trigger: dict[str, Any] = monitor["triggers"][0]["bucket_level_trigger"]
    return trigger


def test_repository_monitors_match_committed_files() -> None:
    monitors = build_monitors(load_ruleset(REPO_ROOT / "rules"))
    assert set(monitors) == {"AW-AG-001", "AW-AG-004", "AW-CA-005", "AW-EX-006", "AW-MCP-003"}
    for name, monitor in monitors.items():
        committed = (REPO_ROOT / "lab/monitors" / f"{name}.json").read_text(encoding="utf-8")
        assert render_monitor(monitor) == committed


def test_event_count_monitor() -> None:
    rule, queries = _correlation("event_count", rules="aw_base_a")
    monitor = build_monitor(rule, queries)
    trigger = _trigger(monitor)
    assert trigger["condition"]["script"]["source"] == "params.count >= 2"
    assert trigger["severity"] == "2"
    search = monitor["inputs"][0]["search"]["query"]
    assert search["query"]["bool"]["filter"][0]["range"]["@timestamp"]["gte"] == (
        "{{period_end}}||-360s"
    )
    sources = search["aggregations"]["composite_agg"]["composite"]["sources"]
    assert sources == [{"agent.session_id": {"terms": {"field": "agent.session_id"}}}]


def test_value_count_monitor() -> None:
    rule, queries = _correlation("value_count", condition="{gte: 2, field: tool.name}")
    trigger = _trigger(build_monitor(rule, queries))
    assert trigger["condition"]["buckets_path"] == {"distinct": "distinct"}


def test_temporal_ordered_monitor_checks_order() -> None:
    rule, queries = _correlation("temporal_ordered")
    trigger = _trigger(build_monitor(rule, queries))
    source = trigger["condition"]["script"]["source"]
    assert source.endswith("params.rule_0_first < params.rule_1_last")
    assert trigger["condition"]["buckets_path"]["rule_1_last"] == "rule_1>last_seen"


def test_temporal_monitor_needs_every_rule() -> None:
    rule, queries = _correlation("temporal", rules="aw_base_a, aw_base_b, aw_base_c")
    source = _trigger(build_monitor(rule, queries))["condition"]["script"]["source"]
    assert source == " && ".join(f"params.rule_{i}_count > 0" for i in range(3))


def test_unsupported_shapes() -> None:
    rule, queries = _correlation("temporal_ordered", rules="aw_base_a, aw_base_b, aw_base_c")
    with pytest.raises(MonitorError, match="exactly two"):
        build_monitor(rule, queries)
    rule, queries = _correlation("event_count", group_by=False)
    with pytest.raises(MonitorError, match="needs group-by"):
        build_monitor(rule, queries)
    rule, _ = _correlation("event_count")
    with pytest.raises(MonitorError, match="missing"):
        build_monitor(rule, {})
    rule, queries = _correlation("value_count", condition="{gte: 2, field: tool.name}")
    object.__setattr__(rule.condition, "fieldref", ["tool.name", "tool.id"])
    with pytest.raises(MonitorError, match="exactly one condition field"):
        build_monitor(rule, queries)


def test_extended_condition_is_rejected() -> None:
    rule, queries = _correlation("event_count", condition="{gte: 2}")
    object.__setattr__(rule, "condition", object())
    with pytest.raises(MonitorError, match="extended correlation conditions"):
        build_monitor(rule, queries)


def test_lucene_conversion_failure() -> None:
    text = BASE.format(n="a", uuid=UUIDS[0]).replace("agent_tool", "dns_query")
    rule = SigmaCollection.from_yaml(text).rules[0]
    assert isinstance(rule, SigmaRule)
    with pytest.raises(MonitorError, match="Lucene conversion failed"):
        lucene_queries([rule])


def test_unsupported_correlation_type() -> None:
    rule, queries = _correlation("value_sum", condition="{gte: 2, field: tool.duration_ms}")
    with pytest.raises(MonitorError, match="has no monitor equivalent"):
        build_monitor(rule, queries)
