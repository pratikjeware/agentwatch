"""`agentwatch rules` and `agentwatch analytics` through Typer's test runner."""

import json
import shutil
from collections.abc import Mapping
from datetime import timedelta
from pathlib import Path

import pytest
import typer
from pydantic import SecretStr
from typer.testing import CliRunner

from agentwatch.cli import app
from agentwatch.detection import cli as rules_cli
from agentwatch.detection.cli import parse_duration, schema_fields
from agentwatch.detection.docs import (
    NAV_BEGIN,
    NAV_END,
    README_BEGIN,
    README_END,
    DocsError,
    update_nav,
    update_readme,
)
from agentwatch.lab.client import ApiClient, Response
from agentwatch.validate import SchemaFileError
from tests.conftest import REPO_ROOT

runner = CliRunner()
LOGS = REPO_ROOT / "tests" / "logs"


@pytest.fixture(autouse=True)
def _in_repo(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(REPO_ROOT)


def test_rules_validate() -> None:
    result = runner.invoke(app, ["rules", "validate"])
    assert result.exit_code == 0, result.output
    assert "32 detections" in result.stdout
    assert "2 analytics" in result.stdout


def test_rules_validate_reports_problems(tmp_path: Path) -> None:
    rules = tmp_path / "rules"
    shutil.copytree(REPO_ROOT / "rules", rules)
    path = rules / "credential_access" / "aw_ca_001_agent_reads_cloud_credentials.yml"
    path.write_text(path.read_text(encoding="utf-8").replace("level: high", "level: low"))
    result = runner.invoke(app, ["rules", "validate", "--rules", str(rules)])
    assert result.exit_code == 1
    assert "level must be high" in result.output


def test_rules_test_passes() -> None:
    result = runner.invoke(app, ["rules", "test"])
    assert result.exit_code == 0, result.output
    assert "test logs passed for" in result.stdout


def test_rules_test_fails_on_a_wrong_log(tmp_path: Path) -> None:
    logs = tmp_path / "logs"
    shutil.copytree(LOGS / "AW-CA-001", logs / "AW-CA-001")
    negative = sorted((logs / "AW-CA-001").glob("negative_*"))[0]
    shutil.copy(sorted((logs / "AW-CA-001").glob("positive_*"))[0], negative)
    result = runner.invoke(app, ["rules", "test", "--logs", str(logs)])
    assert result.exit_code == 1
    assert "FAIL" in result.output
    assert "no positive test log" in result.output  # every other rule lacks logs here


def test_rules_scan_finds_the_rug_pull() -> None:
    result = runner.invoke(app, ["rules", "scan", "examples/mcp-tap-session.ndjson"])
    assert result.exit_code == 0, result.output
    alerts = [json.loads(line) for line in result.stdout.splitlines()]
    assert {alert["rule"] for alert in alerts} == {"AW-MCP-002"}
    assert all(alert["events"] for alert in alerts)


def test_rules_scan_rejects_invalid_events(tmp_path: Path) -> None:
    bad = tmp_path / "bad.ndjson"
    bad.write_text("{}\n", encoding="utf-8")
    result = runner.invoke(app, ["rules", "scan", str(bad)])
    assert result.exit_code == 1


def test_rules_monitors_writes_checks_and_prunes(tmp_path: Path) -> None:
    out = tmp_path / "monitors"
    out.mkdir()
    (out / "AW-OLD-001.json").write_text("{}", encoding="utf-8")
    assert runner.invoke(app, ["rules", "monitors", "--out", str(out), "--check"]).exit_code == 1
    result = runner.invoke(app, ["rules", "monitors", "--out", str(out)])
    assert result.exit_code == 0, result.output
    assert sorted(p.name for p in out.iterdir()) == sorted(
        p.name for p in (REPO_ROOT / "lab/monitors").iterdir()
    )
    assert runner.invoke(app, ["rules", "monitors", "--out", str(out), "--check"]).exit_code == 0
    assert runner.invoke(app, ["rules", "monitors", "--check"]).exit_code == 0


def test_rules_docs_writes_and_checks(tmp_path: Path) -> None:
    out = tmp_path / "rules"
    mkdocs = tmp_path / "mkdocs.yml"
    shutil.copy(REPO_ROOT / "mkdocs.yml", mkdocs)
    readme = tmp_path / "README.md"
    shutil.copy(REPO_ROOT / "README.md", readme)
    args = ["rules", "docs", "--out", str(out), "--mkdocs", str(mkdocs), "--readme", str(readme)]
    assert runner.invoke(app, [*args, "--check"]).exit_code == 1
    assert runner.invoke(app, args).exit_code == 0
    assert (out / "index.md").read_text() == (REPO_ROOT / "docs/rules/index.md").read_text()
    assert mkdocs.read_text() == (REPO_ROOT / "mkdocs.yml").read_text()
    assert readme.read_text() == (REPO_ROOT / "README.md").read_text()
    assert runner.invoke(app, [*args, "--check"]).exit_code == 0
    assert runner.invoke(app, ["rules", "docs", "--check"]).exit_code == 0


def test_rule_pages_cover_every_status() -> None:
    pages = REPO_ROOT / "docs" / "rules"
    assert "## Analytic" in (pages / "AW-EX-003.md").read_text()
    assert "## Status" in (pages / "AW-EX-005.md").read_text()
    assert "lab/monitors/AW-AG-004.json" in (pages / "AW-AG-004.md").read_text()
    assert "## False positives" in (pages / "AW-CA-001.md").read_text()


def test_update_nav() -> None:
    text = f"nav:\n  - Rules:\n      {NAV_BEGIN}\n      - old: rules/old.md\n      {NAV_END}\n"
    updated = update_nav(text, ["index.md", "AW-CA-001.md"])
    assert updated == (
        f"nav:\n  - Rules:\n      {NAV_BEGIN}\n      - Overview: rules/index.md\n"
        f"      - AW-CA-001: rules/AW-CA-001.md\n      {NAV_END}\n"
    )
    with pytest.raises(DocsError, match="needs the lines"):
        update_nav("nav: []\n", ["index.md"])


def test_analytics_run_on_files() -> None:
    positive = sorted((LOGS / "AW-EX-003").glob("positive_*"))[0]
    result = runner.invoke(app, ["analytics", "run", "--rule", "AW-EX-003", str(positive)])
    assert result.exit_code == 0, result.output
    findings = [json.loads(line) for line in result.stdout.splitlines()]
    assert findings
    assert {f["rule"] for f in findings} == {"AW-EX-003"}


def test_analytics_run_with_explicit_end_finds_nothing_later() -> None:
    positive = sorted((LOGS / "AW-EX-003").glob("positive_*"))[0]
    result = runner.invoke(
        app, ["analytics", "run", "--end", "2030-01-01T00:00:00", "--window", "1h", str(positive)]
    )
    assert result.exit_code == 0, result.output
    assert result.stdout == ""


def test_analytics_run_unknown_rule_and_bad_duration() -> None:
    result = runner.invoke(app, ["analytics", "run", "--rule", "AW-NOPE-001", "x.ndjson"])
    assert result.exit_code == 1
    assert "unknown analytic" in result.output
    positive = sorted((LOGS / "AW-EX-003").glob("positive_*"))[0]
    result = runner.invoke(app, ["analytics", "run", "--window", "0h", str(positive)])
    assert result.exit_code != 0


def test_analytics_run_against_the_lab(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str] = []

    def transport(
        _method: str, url: str, _body: bytes | None, _headers: Mapping[str, str]
    ) -> Response:
        seen.append(url)
        return Response(200, json.dumps({"hits": {"hits": []}}).encode())

    client = ApiClient("https://os:9200", "admin", SecretStr("p"), transport)
    monkeypatch.setattr(rules_cli, "admin_client", lambda _lab_dir: client)
    result = runner.invoke(app, ["analytics", "run"])
    assert result.exit_code == 0, result.output
    assert len(seen) == 2  # one empty page per analytic


def test_parse_duration() -> None:
    assert parse_duration(" 15m ") == timedelta(minutes=15)
    assert parse_duration("30d") == timedelta(days=30)
    for bad in ("0s", "1w", "m", "-1h"):
        with pytest.raises(typer.BadParameter):
            parse_duration(bad)


def test_schema_fields(tmp_path: Path) -> None:
    fields = schema_fields(REPO_ROOT / "schema/agentwatch_event.schema.json")
    assert {"process.command_line", "file.path", "@timestamp"} <= fields
    bad = tmp_path / "schema.json"
    bad.write_text("{", encoding="utf-8")
    with pytest.raises(SchemaFileError, match="not JSON"):
        schema_fields(bad)


def test_readme_table_replaces_only_the_marked_block() -> None:
    text = f"intro\n{README_BEGIN}\nold\n{README_END}\noutro\n"
    assert update_readme(text, ["| a |"]) == f"intro\n{README_BEGIN}\n| a |\n{README_END}\noutro\n"


@pytest.mark.parametrize("text", ["no markers", f"{README_END}\n{README_BEGIN}"])
def test_readme_without_markers_is_an_error(text: str) -> None:
    with pytest.raises(DocsError, match=r"README\.md needs"):
        update_readme(text, [])


def test_readme_table_links_rules_and_identifiers() -> None:
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "| [`AW-EX-005`](docs/rules/AW-EX-005.md) |" in readme
    assert "[T1552.001](https://attack.mitre.org/techniques/T1552/001)" in readme
    assert "| Deferred |" in readme
