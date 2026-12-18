"""Evaluate Sigma rules against AgentWatch events with the pySigma SQLite backend.

This is the engine behind the rule test harness (``tests/test_rules.py``,
``agentwatch rules test``) and ``agentwatch rules scan``. Events are
flattened into one in-memory SQLite table, one column per dotted field, and
every rule is converted once with the AgentWatch pipeline into the backend's
structured ("zircolite") output:

* a single-event rule becomes a ``SELECT`` over that table;
* a correlation rule becomes a correlation plan that the backend's own
  runtime (:func:`sigma.backends.sqlite.runtime.execute_plan`) executes.

Using the backend, rather than a matcher of our own, means the tests exercise
the same pySigma conversion that ``scripts/convert_all.sh`` uses for the SIEM
backends (ADR 0018). SQLite compares text case-insensitively here
(``COLLATE NOCASE``), as the Sigma specification requires.
"""

import json
import sqlite3
from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import closing
from dataclasses import dataclass, field
from typing import Any

from sigma.backends.sqlite.runtime import ensure_fields, execute_plan
from sigma.backends.sqlite.sqlite import sqliteBackend
from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule
from sigma.exceptions import SigmaError
from sigma.filters import SigmaFilter
from sigma.rule import SigmaRule

from agentwatch.detection.pipeline import agentwatch_pipeline
from agentwatch.detection.ruleset import RuleSet

TABLE = "logs"
ROW_ID = "aw_row"
TIMESTAMP_FIELD = "@timestamp"
MAX_EVENTS = 100_000
"""Largest number of events one evaluation accepts (AGENTS.md A.6 bounds)."""

Scalar = str | int | float


class EngineError(Exception):
    """Raised when rules do not convert or events cannot be evaluated."""


@dataclass(frozen=True)
class CompiledRule:
    """One rule converted for SQLite.

    Attributes:
        name: The rule's ``name`` (``AW-CA-001`` or ``aw_base_...``).
        title: The rule title.
        level: Sigma level.
        query: SQL ``SELECT`` for a single-event rule, else ``None``.
        required_fields: Columns the query reads.
        plan: Correlation plan for a correlation rule, else ``None``.
    """

    name: str
    title: str
    level: str
    query: str | None = None
    required_fields: tuple[str, ...] = ()
    plan: Mapping[str, Any] | None = None


@dataclass(frozen=True)
class Detection:
    """One alert: a matching event, or a correlation group that met its condition.

    Attributes:
        rule: Name of the rule that fired.
        events: Indexes, in the evaluated sequence, of the events involved.
        group: Correlation group-by values; empty for a single-event rule.
    """

    rule: str
    events: tuple[int, ...]
    group: Mapping[str, Any] = field(default_factory=dict)


def _backend() -> sqliteBackend:
    return sqliteBackend(agentwatch_pipeline(), timestamp_field=TIMESTAMP_FIELD)


def compile_rules(ruleset: RuleSet) -> dict[str, CompiledRule]:
    """Convert every rule, base rules included, for SQLite evaluation.

    Base rules are referenced by correlations with ``generate: false``, so
    pySigma does not emit them with the collection; they are converted again
    on their own so that their test logs can be checked too.

    Args:
        ruleset: Parsed rules.

    Returns:
        Compiled rules by name.

    Raises:
        EngineError: If a rule fails to convert.
    """
    names = {str(rule.id): rule.name or rule.title for rule in ruleset.rules}
    compiled: dict[str, CompiledRule] = {}
    for entry in _convert(ruleset.collection):
        name = names[entry["id"]]
        compiled[name] = _compiled(name, entry)
    standalone: list[SigmaRule | SigmaCorrelationRule | SigmaFilter] = [
        SigmaRule.from_dict(rule.to_dict())
        for rule in ruleset.rules
        if isinstance(rule, SigmaRule) and (rule.name or rule.title) not in compiled
    ]
    if standalone:
        for entry in _convert(SigmaCollection(standalone)):
            name = names[entry["id"]]
            compiled[name] = _compiled(name, entry)
    return compiled


def _convert(collection: SigmaCollection) -> list[dict[str, Any]]:
    try:
        output = _backend().convert(collection, "zircolite")
    except SigmaError as exc:
        msg = f"rule conversion failed: {exc}"
        raise EngineError(msg) from exc
    entries: list[dict[str, Any]] = json.loads(output) if isinstance(output, str) else output
    return entries


def _compiled(name: str, entry: Mapping[str, Any]) -> CompiledRule:
    plan = entry.get("correlation_plan")
    return CompiledRule(
        name=name,
        title=str(entry["title"]),
        level=str(entry["level"]),
        query=None if plan else str(entry["rule"][0]),
        required_fields=tuple(entry.get("required_fields", ())),
        plan=plan,
    )


def flatten(event: Mapping[str, Any], prefix: str = "") -> Iterator[tuple[str, Scalar]]:
    """Yield ``(dotted field, value)`` for every leaf of an event.

    Lists are stored as JSON text and booleans as ``'true'``/``'false'``,
    the form the SQLite backend compares Sigma values against; ``None`` is
    left out, like a field the event does not have.

    Args:
        event: A decoded event.
        prefix: Dotted path of ``event`` itself; empty at the root.

    Yields:
        Leaf fields and their values.
    """
    for key, value in event.items():
        path = f"{prefix}{key}"
        if isinstance(value, Mapping):
            yield from flatten(value, f"{path}.")
        elif isinstance(value, bool):
            yield path, "true" if value else "false"
        elif isinstance(value, list):
            yield path, json.dumps(value, sort_keys=True)
        elif isinstance(value, str | int | float):
            yield path, value


def _quote(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def load_events(events: Sequence[Mapping[str, Any]]) -> sqlite3.Connection:
    """Create an in-memory table holding ``events``, one column per field.

    Args:
        events: Decoded events; row ``i`` gets id ``i``.

    Returns:
        An open connection; the caller closes it.

    Raises:
        EngineError: If there are more than :data:`MAX_EVENTS` events.
    """
    if len(events) > MAX_EVENTS:
        msg = f"{len(events)} events exceed the {MAX_EVENTS}-event limit of one evaluation"
        raise EngineError(msg)
    rows = [dict(flatten(event)) for event in events]
    columns = sorted({column for row in rows for column in row})
    connection = sqlite3.connect(":memory:")
    # No declared type keeps numbers numeric; NOCASE gives Sigma's case-insensitive equality.
    definitions = ", ".join(f"{_quote(c)} COLLATE NOCASE" for c in columns)
    connection.execute(
        f"CREATE TABLE {TABLE} ({_quote(ROW_ID)} INTEGER PRIMARY KEY"  # nosec B608 (quoted names, bound values; issue #42)
        + (f", {definitions})" if definitions else ")")
    )
    for index, row in enumerate(rows):
        names = [ROW_ID, *row]
        placeholders = ", ".join("?" for _ in names)
        connection.execute(
            f"INSERT INTO {TABLE} ({', '.join(map(_quote, names))}) VALUES ({placeholders})",  # noqa: S608  # nosec B608 (issue #42)
            [index, *row.values()],
        )
    return connection


def evaluate(
    compiled: Mapping[str, CompiledRule],
    events: Sequence[Mapping[str, Any]],
    rules: Sequence[str] | None = None,
) -> list[Detection]:
    """Run rules over a sequence of events.

    Args:
        compiled: From :func:`compile_rules`.
        events: Decoded events, in time order.
        rules: Names of the rules to run; ``None`` runs every compiled rule.

    Returns:
        Detections, grouped by rule in the order of ``rules`` (or ``compiled``).

    Raises:
        EngineError: If a rule name is unknown or SQLite rejects a query.
    """
    selected = list(compiled) if rules is None else list(rules)
    unknown = [name for name in selected if name not in compiled]
    if unknown:
        msg = f"unknown rule(s): {', '.join(unknown)}"
        raise EngineError(msg)
    with closing(load_events(events)) as connection:
        detections: list[Detection] = []
        for name in selected:
            detections.extend(_run(connection, compiled[name]))
        return detections


def _run(connection: sqlite3.Connection, rule: CompiledRule) -> list[Detection]:
    try:
        if rule.plan is not None:
            alerts, _ = execute_plan(connection, rule.plan, include_events=False)
            return _distinct(
                Detection(
                    rule.name,
                    tuple(sorted(int(i.split(":", 1)[1]) for i in alert["event_ids"])),
                    dict(alert["group_keys"]),
                )
                for alert in alerts
            )
        ensure_fields(connection, {TABLE: rule.required_fields})
        query = f"SELECT {_quote(ROW_ID)} FROM ({rule.query})"  # noqa: S608  # nosec B608 (backend SQL; issue #42)
        return [Detection(rule.name, (int(row[0]),)) for row in connection.execute(query)]
    except (sqlite3.Error, ValueError, RuntimeError) as exc:
        msg = f"{rule.name}: evaluation failed: {exc}"
        raise EngineError(msg) from exc


def _distinct(detections: Iterable[Detection]) -> list[Detection]:
    """Drop repeats of a correlation alert over the same events.

    The backend's ``temporal_ordered`` runtime emits an alert each time a
    later event completes the sequence again, but reports the same first
    events for each, so one web fetch followed by six sensitive commands gave
    six identical AW-AG-001 alerts. An analyst sees one incident; so does the
    M6 false-positive count (ADR 0023).
    """
    seen: set[tuple[tuple[int, ...], tuple[tuple[str, str], ...]]] = set()
    unique = []
    for detection in detections:
        key = (detection.events, tuple(sorted((k, str(v)) for k, v in detection.group.items())))
        if key not in seen:
            seen.add(key)
            unique.append(detection)
    return unique
