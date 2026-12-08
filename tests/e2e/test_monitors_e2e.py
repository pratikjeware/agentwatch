"""The rules give the same answers in a real OpenSearch (README M4, ADRs 0017 and 0019).

The SQLite harness (``tests/test_rules.py``) proves the Sigma logic; this
proves that what runs in OpenSearch agrees with it. Each test log is rebased
to now and indexed into an index of its own (several logs share a session id,
so indexing them together would merge their groups). Then:

* single-event rules: the Lucene query (``agentwatch`` plus
  ``agentwatch_opensearch`` pipelines) must count at least one event in a
  positive log and none in a negative one;
* correlation rules: the generated Alerting monitor, executed as a dry run
  against the index, must trigger at least one bucket on a positive log and
  none on a negative one.

Needs a running lab with ``agentwatch lab setup`` done::

    AGENTWATCH_LOG_DIR=/tmp/aw-logs make lab-up
    uv run agentwatch lab setup
    uv run pytest tests/e2e/test_monitors_e2e.py
"""

import json
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sigma.rule import SigmaRule

from agentwatch.detection.monitors import lucene_queries
from agentwatch.detection.ruleset import load_ruleset
from agentwatch.detection.testcases import Expectation, TestCase, discover
from agentwatch.lab.client import ApiClient, http_transport, tls_context
from agentwatch.lab.init import LabPaths
from agentwatch.lab.mapping import build_mappings, date_fields
from agentwatch.lab.replay import Document, document_id, rebase, replay
from agentwatch.lab.settings import load_lab_settings

REPO_ROOT = Path(__file__).resolve().parents[2]
PATHS = LabPaths(REPO_ROOT / "lab")
MONITORS = REPO_ROOT / "lab" / "monitors"
SCHEMA = REPO_ROOT / "schema" / "agentwatch_event.schema.json"
INDEX_PREFIX = "agentwatch-events-e2e-"
RULESET = load_ruleset(REPO_ROOT / "rules")
QUERIES = lucene_queries([rule for rule in RULESET.rules if isinstance(rule, SigmaRule)])
ALL_CASES = discover(REPO_ROOT / "tests" / "logs")[0]
MONITOR_CASES = [case for case in ALL_CASES if (MONITORS / f"{case.rule}.json").exists()]
QUERY_CASES = [case for case in ALL_CASES if case.rule in QUERIES]


@pytest.fixture(scope="module")
def admin() -> ApiClient:
    settings = load_lab_settings(PATHS.env_file)
    transport = http_transport(tls_context(PATHS.ca_cert))
    return ApiClient(
        "https://localhost:9200", "admin", settings.opensearch_admin_password, transport
    )


def _index_name(case: TestCase) -> str:
    stem = case.path.stem.replace("_", "-")
    return f"{INDEX_PREFIX}{case.rule.lower()}-{stem}"


@pytest.fixture
def indexed(admin: ApiClient, request: pytest.FixtureRequest) -> Iterator[str]:
    case: TestCase = request.param
    index = _index_name(case)
    lines = [line for line in case.path.read_text(encoding="utf-8").splitlines() if line.strip()]
    paths = date_fields(build_mappings(json.loads(SCHEMA.read_text(encoding="utf-8"))))
    shifted = rebase(lines, paths, datetime.now(UTC) - timedelta(seconds=5))
    report = replay([Document(index, document_id(line), line) for line in shifted], admin)
    assert report.failed == 0, report.errors
    try:
        yield index
    finally:
        admin.request("DELETE", f"/{index}", content_type=None)


def _triggered_buckets(admin: ApiClient, monitor: dict[str, Any], index: str) -> int:
    monitor["inputs"][0]["search"]["indices"] = [index]
    result = admin.json_request(
        "POST", "/_plugins/_alerting/monitors/_execute?dryrun=true", monitor
    )
    assert result.get("input_results", {}).get("error") is None, result
    triggers = result["trigger_results"].values()
    for trigger in triggers:
        assert trigger.get("error") is None, trigger
    return sum(len(trigger.get("agg_result_buckets", {})) for trigger in triggers)


def _cases(cases: list[TestCase]) -> Any:
    return pytest.mark.parametrize(
        ("indexed", "case"),
        [(case, case) for case in cases],
        ids=[f"{case.rule}/{case.path.name}" for case in cases],
        indirect=["indexed"],
    )


@_cases(QUERY_CASES)
def test_lucene_query_on_test_log(admin: ApiClient, indexed: str, case: TestCase) -> None:
    body = {"query": {"query_string": {"query": QUERIES[case.rule]}}}
    count = int(admin.json_request("POST", f"/{indexed}/_count", body)["count"])
    if case.expectation is Expectation.POSITIVE:
        assert count > 0, f"{case.rule} query matched nothing in {case.path.name}"
    else:
        assert count == 0, f"{case.rule} query matched {count} event(s) in {case.path.name}"


@_cases(MONITOR_CASES)
def test_monitor_on_test_log(admin: ApiClient, indexed: str, case: TestCase) -> None:
    monitor = json.loads((MONITORS / f"{case.rule}.json").read_text(encoding="utf-8"))
    buckets = _triggered_buckets(admin, monitor, indexed)
    if case.expectation is Expectation.POSITIVE:
        assert buckets > 0, f"{case.rule} monitor did not fire on {case.path.name}"
    else:
        assert buckets == 0, f"{case.rule} monitor fired on {case.path.name}"


def test_lab_setup_installed_the_monitors(admin: ApiClient) -> None:
    found = admin.json_request(
        "POST",
        "/_plugins/_alerting/monitors/_search",
        {"size": 100, "query": {"prefix": {"monitor.name.keyword": "AW-"}}},
    )
    names = {hit["_source"]["name"].split(" ", 1)[0] for hit in found["hits"]["hits"]}
    assert names == {path.stem for path in MONITORS.glob("*.json")}
