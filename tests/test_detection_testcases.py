"""Test-log discovery, coverage and evaluation (agentwatch.detection.testcases)."""

import json
import shutil
from pathlib import Path

import pytest

from agentwatch.detection.engine import CompiledRule, compile_rules
from agentwatch.detection.ruleset import load_ruleset
from agentwatch.detection.testcases import (
    CaseResult,
    Expectation,
    Report,
    TestCase,
    coverage_problems,
    discover,
    load_case_events,
    run_all,
    run_case,
)
from agentwatch.fileio import FileInputError
from agentwatch.validate import load_validator
from tests.conftest import REPO_ROOT

VALIDATOR = load_validator(REPO_ROOT / "schema/agentwatch_event.schema.json")


@pytest.fixture(scope="module")
def compiled() -> dict[str, CompiledRule]:
    return compile_rules(load_ruleset(REPO_ROOT / "rules"))


def test_discover_reports_misnamed_files(tmp_path: Path) -> None:
    (tmp_path / "AW-X-001").mkdir()
    for name in ("positive_a.ndjson", "negative_b.ndjson", "maybe_c.ndjson", "positive_d.json"):
        (tmp_path / "AW-X-001" / name).write_text("", encoding="utf-8")
    cases, problems = discover(tmp_path)
    assert [(c.rule, c.expectation) for c in cases] == [
        ("AW-X-001", Expectation.NEGATIVE),
        ("AW-X-001", Expectation.POSITIVE),
    ]
    assert len(problems) == 2


def test_coverage_problems() -> None:
    cases = [
        TestCase("AW-A-001", Expectation.POSITIVE, Path("p")),
        TestCase("AW-Z-009", Expectation.NEGATIVE, Path("n")),
    ]
    assert coverage_problems(cases, ["AW-A-001"]) == [
        "AW-A-001: no negative test log in tests/logs/AW-A-001/",
        "tests/logs/AW-Z-009/: no rule or analytic named AW-Z-009",
    ]


def test_case_result_and_report() -> None:
    positive = TestCase("r", Expectation.POSITIVE, Path("p"))
    negative = TestCase("r", Expectation.NEGATIVE, Path("n"))
    assert CaseResult(positive, hits=1).passed
    assert not CaseResult(positive).passed
    assert CaseResult(negative).passed
    assert not CaseResult(negative, error="boom").passed
    assert Report([CaseResult(negative)]).ok
    assert not Report([CaseResult(negative)], ["missing"]).ok


def test_load_case_events_rejects_bad_logs(tmp_path: Path) -> None:
    empty = tmp_path / "positive_empty.ndjson"
    empty.write_text("\n", encoding="utf-8")
    with pytest.raises(FileInputError, match="no events"):
        load_case_events(empty, VALIDATOR)
    invalid = tmp_path / "positive_invalid.ndjson"
    invalid.write_text(json.dumps({"not": "an event"}) + "\n", encoding="utf-8")
    with pytest.raises(FileInputError, match=str(invalid)):
        load_case_events(invalid, VALIDATOR)


def test_run_case_reports_errors(tmp_path: Path, compiled: dict[str, CompiledRule]) -> None:
    bad = tmp_path / "positive_bad.ndjson"
    bad.write_text("{}\n", encoding="utf-8")
    result = run_case(TestCase("AW-CA-001", Expectation.POSITIVE, bad), compiled, VALIDATOR)
    assert result.error is not None
    assert not result.passed


def test_run_case_analytic(compiled: dict[str, CompiledRule]) -> None:
    positive = sorted((REPO_ROOT / "tests/logs/AW-MCP-001").glob("positive_*"))[0]
    result = run_case(TestCase("AW-MCP-001", Expectation.POSITIVE, positive), compiled, VALIDATOR)
    assert result.passed


def test_run_all_on_a_subset(tmp_path: Path, compiled: dict[str, CompiledRule]) -> None:
    shutil.copytree(REPO_ROOT / "tests/logs/AW-CA-001", tmp_path / "AW-CA-001")
    shutil.copytree(REPO_ROOT / "tests/logs/AW-EX-003", tmp_path / "AW-EX-003")
    report = run_all(tmp_path, {"AW-CA-001": compiled["AW-CA-001"]}, VALIDATOR)
    assert all(result.passed for result in report.results)
    assert report.missing == [
        "AW-MCP-001: no positive test log in tests/logs/AW-MCP-001/",
        "AW-MCP-001: no negative test log in tests/logs/AW-MCP-001/",
    ]
    assert not report.ok
