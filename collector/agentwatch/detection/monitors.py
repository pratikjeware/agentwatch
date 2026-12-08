"""OpenSearch Alerting monitors for the Sigma correlation rules.

No pySigma backend for OpenSearch converts every correlation type
(``temporal_ordered`` in particular), so README M4 asks for equivalent
OpenSearch Alerting monitors. This module generates one bucket-level monitor
per correlation rule from the rule itself (ADR 0019):

* the base rules are converted to Lucene query strings with pySigma's
  Lucene backend and the AgentWatch pipeline, so the monitor and the Sigma
  rule share one definition;
* a composite aggregation buckets events by the rule's ``group-by`` fields;
* the trigger condition implements the correlation type:

  ``event_count``
      the bucket's document count meets the condition;
  ``value_count``
      a ``cardinality`` of the condition field meets the condition;
  ``temporal`` / ``temporal_ordered``
      every base rule matched in the bucket; for ``temporal_ordered`` (two
      base rules) the first rule's earliest match also precedes the second
      rule's latest match.

Monitors run every minute and look back over the rule's timespan plus one
period, so a sequence that straddles two runs is still seen; the price is
that a pair up to one minute longer than the timespan can fire.
"""

import json
from collections.abc import Mapping, Sequence
from typing import Any

from sigma.backends.elasticsearch.elasticsearch_lucene import LuceneBackend
from sigma.collection import SigmaCollection
from sigma.correlations import (
    SigmaCorrelationCondition,
    SigmaCorrelationConditionOperator,
    SigmaCorrelationRule,
    SigmaCorrelationType,
)
from sigma.exceptions import SigmaError
from sigma.rule import SigmaRule

from agentwatch.detection.pipeline import agentwatch_pipeline, opensearch_pipeline
from agentwatch.detection.ruleset import RuleSet
from agentwatch.lab.mapping import INDEX_PATTERN

PERIOD_SECONDS = 60
BUCKETS = 500
"""Composite buckets read per run; groups beyond this are not evaluated (ADR 0019)."""

SEVERITY = {"critical": "1", "high": "2", "medium": "3", "low": "4", "informational": "5"}
OPERATORS = {
    SigmaCorrelationConditionOperator.GT: ">",
    SigmaCorrelationConditionOperator.GTE: ">=",
    SigmaCorrelationConditionOperator.LT: "<",
    SigmaCorrelationConditionOperator.LTE: "<=",
    SigmaCorrelationConditionOperator.EQ: "==",
    SigmaCorrelationConditionOperator.NEQ: "!=",
}
SEQUENCE_TYPES = frozenset({SigmaCorrelationType.TEMPORAL, SigmaCorrelationType.TEMPORAL_ORDERED})


class MonitorError(Exception):
    """Raised when a correlation rule cannot be expressed as a monitor."""


def lucene_queries(rules: Sequence[SigmaRule]) -> dict[str, str]:
    """Convert single-event rules to Lucene query strings.

    Args:
        rules: Base rules (converted from fresh copies, so references and
            ``generate: false`` do not suppress them).

    Returns:
        One query string per rule name.

    Raises:
        MonitorError: If a rule does not convert to exactly one query.
    """
    backend = LuceneBackend(agentwatch_pipeline() + opensearch_pipeline())
    queries: dict[str, str] = {}
    for rule in rules:
        try:
            converted = backend.convert(SigmaCollection([SigmaRule.from_dict(rule.to_dict())]))
        except SigmaError as exc:
            msg = f"{rule.name}: Lucene conversion failed: {exc}"
            raise MonitorError(msg) from exc
        if len(converted) != 1:
            msg = f"{rule.name}: expected one Lucene query, got {len(converted)}"
            raise MonitorError(msg)
        queries[str(rule.name)] = str(converted[0])
    return queries


def build_monitors(ruleset: RuleSet) -> dict[str, dict[str, Any]]:
    """Build a monitor for every correlation rule in ``ruleset``.

    Args:
        ruleset: Parsed rules.

    Returns:
        Monitor documents by rule name, in rule order.

    Raises:
        MonitorError: If a rule cannot be expressed.
    """
    correlations = [r for r in ruleset.rules if isinstance(r, SigmaCorrelationRule)]
    queries = lucene_queries(ruleset.base_rules())
    return {str(rule.name): build_monitor(rule, queries) for rule in correlations}


def build_monitor(rule: SigmaCorrelationRule, queries: Mapping[str, str]) -> dict[str, Any]:
    """Build the bucket-level monitor for one correlation rule.

    Args:
        rule: The correlation rule.
        queries: Lucene query string of each base rule, by name.

    Returns:
        The monitor document for ``POST _plugins/_alerting/monitors``.

    Raises:
        MonitorError: If the rule has no group-by, references a rule without
            a query, or is a type this generator does not handle.
    """
    names = [str(ref.rule.name) for ref in rule.rules or [] if isinstance(ref.rule, SigmaRule)]
    missing = [name for name in names if name not in queries]
    if not rule.group_by or missing or not names:
        msg = f"{rule.name}: needs group-by and base rules with queries (missing: {missing})"
        raise MonitorError(msg)
    lookback = int(rule.timespan.seconds) + PERIOD_SECONDS
    query_clauses = [{"query_string": {"query": queries[name]}} for name in names]
    sub_aggs, buckets_path, script = _trigger_parts(rule, query_clauses)
    search = {
        "size": 0,
        "query": {
            "bool": {
                "filter": [
                    {
                        "range": {
                            "@timestamp": {
                                "gte": f"{{{{period_end}}}}||-{lookback}s",
                                "lte": "{{period_end}}",
                                "format": "epoch_millis",
                            }
                        }
                    },
                    {"bool": {"should": query_clauses, "minimum_should_match": 1}},
                ]
            }
        },
        "aggregations": {
            "composite_agg": {
                "composite": {
                    "size": BUCKETS,
                    "sources": [{field: {"terms": {"field": field}}} for field in rule.group_by],
                },
                "aggs": sub_aggs,
            }
        },
    }
    return {
        "type": "monitor",
        "monitor_type": "bucket_level_monitor",
        "name": f"{rule.name} {rule.title}",
        "enabled": True,
        "schedule": {"period": {"interval": PERIOD_SECONDS // 60, "unit": "MINUTES"}},
        "inputs": [{"search": {"indices": [INDEX_PATTERN], "query": search}}],
        "triggers": [
            {
                "bucket_level_trigger": {
                    "name": f"{rule.name} fired",
                    "severity": SEVERITY[rule.level.name.lower() if rule.level else "medium"],
                    "condition": {
                        "buckets_path": buckets_path,
                        "parent_bucket_path": "composite_agg",
                        "script": {"source": script, "lang": "painless"},
                    },
                    "actions": [],
                }
            }
        ],
    }


def _trigger_parts(
    rule: SigmaCorrelationRule, clauses: list[dict[str, Any]]
) -> tuple[dict[str, Any], dict[str, str], str]:
    if rule.type is SigmaCorrelationType.EVENT_COUNT:
        return {}, {"count": "_count"}, f"params.count {_condition(rule)}"
    if rule.type is SigmaCorrelationType.VALUE_COUNT:
        field = _condition_field(rule)
        aggs = {"distinct": {"cardinality": {"field": field}}}
        return aggs, {"distinct": "distinct"}, f"params.distinct {_condition(rule)}"
    if rule.type in SEQUENCE_TYPES:
        return _sequence_parts(rule, clauses)
    msg = f"{rule.name}: correlation type {rule.type} has no monitor equivalent"
    raise MonitorError(msg)


def _sequence_parts(
    rule: SigmaCorrelationRule, clauses: list[dict[str, Any]]
) -> tuple[dict[str, Any], dict[str, str], str]:
    ordered = rule.type is SigmaCorrelationType.TEMPORAL_ORDERED
    if ordered and len(clauses) != 2:  # noqa: PLR2004 (a sequence of exactly two rules)
        msg = f"{rule.name}: temporal_ordered monitors support exactly two base rules"
        raise MonitorError(msg)
    aggs: dict[str, Any] = {}
    paths: dict[str, str] = {}
    tests = []
    for index, clause in enumerate(clauses):
        aggs[f"rule_{index}"] = {
            "filter": clause,
            "aggs": {
                "first_seen": {"min": {"field": "@timestamp"}},
                "last_seen": {"max": {"field": "@timestamp"}},
            },
        }
        paths[f"rule_{index}_count"] = f"rule_{index}._count"
        tests.append(f"params.rule_{index}_count > 0")
    if ordered:
        paths["rule_0_first"] = "rule_0>first_seen"
        paths["rule_1_last"] = "rule_1>last_seen"
        tests.append("params.rule_0_first < params.rule_1_last")
    return aggs, paths, " && ".join(tests)


def _condition(rule: SigmaCorrelationRule) -> str:
    condition = rule.condition
    if not isinstance(condition, SigmaCorrelationCondition):
        msg = f"{rule.name}: extended correlation conditions have no monitor equivalent"
        raise MonitorError(msg)
    return f"{OPERATORS[condition.op]} {condition.count}"


def _condition_field(rule: SigmaCorrelationRule) -> str:
    fieldref = getattr(rule.condition, "fieldref", None)
    if not isinstance(fieldref, str):
        msg = f"{rule.name}: value_count needs exactly one condition field"
        raise MonitorError(msg)
    return fieldref


def render_monitor(monitor: Mapping[str, Any]) -> str:
    """Serialise a monitor the way it is committed under ``lab/monitors/``.

    Args:
        monitor: A monitor document.

    Returns:
        Indented JSON with a trailing newline.
    """
    return json.dumps(monitor, indent=2, sort_keys=True) + "\n"
