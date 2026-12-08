"""The detection rule test harness (README M4, AGENTS.md project-specific gates).

Every file in ``tests/logs/<rule>/`` is run through its rule with the pySigma
SQLite backend (or through its scheduled analytic): positive logs must raise
at least one alert and negative logs none. CI also fails when a rule lacks a
positive or a negative log, or when rule metadata is wrong (UUID, name,
level, tags, log source, directory, unknown fields): see ADR 0018.
"""

from functools import cache

import pytest
from jsonschema import Draft202012Validator

from agentwatch.backlog import load_backlog
from agentwatch.catalog import Catalog
from agentwatch.detection.analytics import ANALYTICS
from agentwatch.detection.cli import schema_fields
from agentwatch.detection.engine import CompiledRule, compile_rules, evaluate
from agentwatch.detection.ruleset import CheckContext, RuleSet, check_ruleset, load_ruleset
from agentwatch.detection.testcases import (
    Expectation,
    TestCase,
    coverage_problems,
    discover,
    load_case_events,
    run_case,
)
from agentwatch.validate import load_validator
from tests.conftest import REPO_ROOT

RULES = REPO_ROOT / "rules"
LOGS = REPO_ROOT / "tests" / "logs"
SCHEMA = REPO_ROOT / "schema" / "agentwatch_event.schema.json"
CASES, NAME_PROBLEMS = discover(LOGS)


@cache
def _ruleset() -> RuleSet:
    return load_ruleset(RULES)


@cache
def _compiled() -> dict[str, CompiledRule]:
    return compile_rules(_ruleset())


@cache
def _validator() -> Draft202012Validator:
    return load_validator(SCHEMA)


def _case_id(case: TestCase) -> str:
    return f"{case.rule}/{case.path.name}"


@pytest.mark.parametrize("case", CASES, ids=_case_id)
def test_rule_on_test_log(case: TestCase) -> None:
    result = run_case(case, _compiled(), _validator())
    assert result.error is None, result.error
    if case.expectation is Expectation.POSITIVE:
        assert result.hits > 0, f"{case.rule} did not fire on {case.path.name}"
    else:
        assert result.hits == 0, f"{case.rule} fired {result.hits} time(s) on {case.path.name}"


def test_every_rule_and_analytic_has_positive_and_negative_logs() -> None:
    assert NAME_PROBLEMS == []
    assert coverage_problems(CASES, [*_compiled(), *ANALYTICS]) == []


def test_rule_metadata() -> None:
    catalog = Catalog.from_directory(REPO_ROOT / "mappings")
    backlog = {rule.id: rule for rule in load_backlog(REPO_ROOT / "backlog/rules.yaml", catalog)}
    context = CheckContext(backlog, catalog, schema_fields(SCHEMA), frozenset(ANALYTICS))
    assert check_ruleset(_ruleset(), context) == []


def test_milestone_rule_count() -> None:
    """README M4 asks for at least 30 rules from the Section 8 backlog."""
    implemented = {rule.name for rule in _ruleset().detections()} | set(ANALYTICS)
    assert len(implemented) >= 30


@pytest.mark.parametrize("rule", ["AW-CA-001", "AW-CA-002", "AW-CA-004", "AW-CA-006"])
def test_credential_reads_feed_the_sequence_base_rule(rule: str) -> None:
    """AW-CA-005 and AW-EX-006 build on aw_base_credential_file_read.

    Every credential file a single-event rule watches must also count as the
    first step of those sequences, or an attacker could pick the file that
    alerts on its own but never correlates.
    """
    for path in sorted((LOGS / rule).glob("positive_*.ndjson")):
        events = load_case_events(path, _validator())
        hits = evaluate(_compiled(), events, ["aw_base_credential_file_read"])
        assert hits, f"{path.relative_to(REPO_ROOT)} does not match the base rule"
