"""Discover and run the rule test logs under ``tests/logs/``.

Layout (README M4, ADR 0018)::

    tests/logs/<rule name>/positive_<what>.ndjson   # the rule must fire
    tests/logs/<rule name>/negative_<what>.ndjson   # the rule must not fire

``<rule name>`` is the rule's ``name``: a backlog identifier (``AW-CA-001``),
a correlation base rule (``aw_base_outbound_connection``) or a scheduled
analytic (``AW-EX-003``). Each file holds one or more events, one JSON object
per line, in time order; every event must be valid against the event schema.

A scheduled analytic's file is evaluated with its detection window ending at
the file's newest event and the default window and baseline lengths.
"""

import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

from agentwatch.detection.analytics import (
    ANALYTICS,
    DEFAULT_BASELINE,
    DEFAULT_WINDOW,
    AnalyticsError,
    Windows,
    event_time,
    run_first_seen,
)
from agentwatch.detection.engine import CompiledRule, EngineError, evaluate
from agentwatch.fileio import FileInputError, read_text_bounded
from agentwatch.validate import validate_lines

MAX_LOG_BYTES = 1024 * 1024
"""Largest test log; test logs are a few lines."""
MAX_EVENT_FILE_BYTES = 256 * 1024 * 1024
"""Largest event file for ``rules scan`` and ``analytics run``, as for ``lab replay``."""


class Expectation(StrEnum):
    """Whether the rule must fire on a test log."""

    POSITIVE = "positive"
    NEGATIVE = "negative"


@dataclass(frozen=True)
class TestCase:
    """One test log.

    Attributes:
        rule: Name of the rule under test (the directory name).
        expectation: Positive or negative.
        path: The NDJSON file.
    """

    __test__ = False  # a data class, not a pytest test class, despite its name

    rule: str
    expectation: Expectation
    path: Path


@dataclass(frozen=True)
class CaseResult:
    """Outcome of one test log.

    Attributes:
        case: The test log.
        hits: Number of detections (or findings) the rule produced.
        error: Why the case could not be evaluated, if it could not.
    """

    case: TestCase
    hits: int = 0
    error: str | None = None

    @property
    def passed(self) -> bool:
        """True when the rule fired on a positive log and stayed silent on a negative one."""
        if self.error is not None:
            return False
        return (self.hits > 0) == (self.case.expectation is Expectation.POSITIVE)


@dataclass
class Report:
    """Outcome of a whole test run.

    Attributes:
        results: One per test log.
        missing: Problems with coverage (a rule without positive or negative logs,
            a log directory without a rule, a misnamed file).
    """

    results: list[CaseResult] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        """True when every case passed and coverage is complete."""
        return not self.missing and all(result.passed for result in self.results)


def discover(logs_root: Path) -> tuple[list[TestCase], list[str]]:
    """Find every test log under ``logs_root``.

    Args:
        logs_root: The ``tests/logs`` directory.

    Returns:
        The test cases, and problems with file names.
    """
    cases: list[TestCase] = []
    problems: list[str] = []
    for path in sorted(logs_root.glob("*/*")):
        prefix = path.name.split("_", 1)[0]
        if path.suffix != ".ndjson" or prefix not in Expectation.__members__.values():
            problems.append(
                f"{path}: name must be positive_<what>.ndjson or negative_<what>.ndjson"
            )
            continue
        cases.append(TestCase(path.parent.name, Expectation(prefix), path))
    return cases, problems


def coverage_problems(cases: Iterable[TestCase], rules: Iterable[str]) -> list[str]:
    """Return rules lacking a positive or a negative log, and logs without a rule.

    Args:
        cases: Discovered test logs.
        rules: Names of every rule and analytic that needs tests.

    Returns:
        Problem descriptions.
    """
    have: dict[str, set[Expectation]] = {}
    for case in cases:
        have.setdefault(case.rule, set()).add(case.expectation)
    names = set(rules)
    problems = [
        f"{name}: no {expectation} test log in tests/logs/{name}/"
        for name in sorted(names)
        for expectation in Expectation
        if expectation not in have.get(name, set())
    ]
    problems += [
        f"tests/logs/{name}/: no rule or analytic named {name}"
        for name in sorted(set(have) - names)
    ]
    return problems


def load_case_events(
    path: Path, validator: Draft202012Validator, max_bytes: int = MAX_LOG_BYTES
) -> list[dict[str, Any]]:
    """Read an event file, failing unless every line is a schema-valid event.

    Args:
        path: The NDJSON file.
        validator: From :func:`agentwatch.validate.load_validator`.
        max_bytes: Largest file accepted; the default suits test logs.

    Returns:
        The decoded events.

    Raises:
        FileInputError: If the file is unreadable, empty or holds an invalid event.
    """
    lines = read_text_bounded(path, max_bytes).splitlines()
    report = validate_lines(lines, validator)
    if not report.ok:
        msg = f"{path}: " + "; ".join(report.problems)
        raise FileInputError(msg)
    events = [json.loads(line) for line in lines if line.strip()]
    if not events:
        msg = f"{path}: no events"
        raise FileInputError(msg)
    return events


def run_case(
    case: TestCase,
    compiled: Mapping[str, CompiledRule],
    validator: Draft202012Validator,
) -> CaseResult:
    """Evaluate one test log against its rule or analytic.

    Args:
        case: The test log.
        compiled: Compiled Sigma rules by name.
        validator: Event schema validator.

    Returns:
        The result; evaluation problems are reported in ``error``, not raised.
    """
    try:
        events = load_case_events(case.path, validator)
        return CaseResult(case, _hits(case.rule, events, compiled))
    except (FileInputError, EngineError, AnalyticsError) as exc:
        return CaseResult(case, error=str(exc))


def _hits(
    rule: str, events: Sequence[Mapping[str, Any]], compiled: Mapping[str, CompiledRule]
) -> int:
    spec = ANALYTICS.get(rule)
    if spec is None:
        return len(evaluate(compiled, events, [rule]))
    end = max(event_time(event) for event in events)
    windows = Windows.ending_at(end, DEFAULT_WINDOW, DEFAULT_BASELINE)
    return len(run_first_seen(spec, events, windows))


def run_all(
    logs_root: Path,
    compiled: Mapping[str, CompiledRule],
    validator: Draft202012Validator,
) -> Report:
    """Discover and run every test log, and check coverage of every rule and analytic.

    Args:
        logs_root: The ``tests/logs`` directory.
        compiled: Compiled Sigma rules by name.
        validator: Event schema validator.

    Returns:
        The report.
    """
    cases, problems = discover(logs_root)
    problems += coverage_problems(cases, [*compiled, *ANALYTICS])
    return Report([run_case(case, compiled, validator) for case in cases], problems)
