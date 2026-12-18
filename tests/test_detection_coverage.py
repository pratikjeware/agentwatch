"""Framework coverage: Navigator layer, coverage page and the CLI command."""

import json
import re
from pathlib import Path

import pytest
from typer.testing import CliRunner

from agentwatch.backlog import Rule
from agentwatch.catalog import Catalog, Framework
from agentwatch.cli import app
from agentwatch.detection.coverage import (
    ATLAS_LAYER_FILE,
    LAYER_FILE,
    PLANNED_COLOR,
    CoverageError,
    atlas_layer,
    attack_layer,
    build_coverage,
    load_scenario_hits,
    render_layer,
    render_page,
)
from agentwatch.fileio import FileInputError
from tests.conftest import REPO_ROOT, mini_rule

runner = CliRunner()
TECHNIQUE_ID = re.compile(r"^T\d{4}(\.\d{3})?$")


def _rule(**overrides: object) -> Rule:
    return Rule.model_validate(mini_rule(**overrides))


def _summary(path: Path, scenarios: object) -> Path:
    path.write_text(json.dumps({"scenarios": scenarios}), encoding="utf-8")
    return path


def test_scenario_hits_group_rules_by_scenario(tmp_path: Path) -> None:
    path = _summary(
        tmp_path / "c.json",
        {"S02": {"detected": ["AW-CA-001"]}, "S01": {"detected": ["AW-CA-001", "AW-EX-001"]}},
    )
    assert load_scenario_hits(path) == {"AW-CA-001": ("S01", "S02"), "AW-EX-001": ("S01",)}


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("not json", "not JSON"),
        ("[]", "'scenarios' object"),
        ('{"scenarios": []}', "'scenarios' object"),
        ('{"scenarios": {"S01": {"detected": "AW-CA-001"}}}', "S01: 'detected'"),
        ('{"scenarios": {"S01": {"detected": [1]}}}', "S01: 'detected'"),
        ('{"scenarios": {"S01": []}}', "S01: 'detected'"),
    ],
)
def test_malformed_scenario_summary_is_rejected(tmp_path: Path, content: str, message: str) -> None:
    path = tmp_path / "c.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(CoverageError, match=message):
        load_scenario_hits(path)


def test_missing_scenario_summary_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(FileInputError):
        load_scenario_hits(tmp_path / "missing.json")


def test_coverage_groups_rules_per_framework(mini_catalog: Catalog) -> None:
    backlog = [_rule(), _rule(id="AW-CA-002")]
    statuses = {"AW-CA-001": "Sigma", "AW-CA-002": "Deferred"}
    coverage = build_coverage(backlog, statuses, {"AW-CA-001": ("S01",)}, mini_catalog)
    assert set(coverage) == {Framework.ATTACK, Framework.ATLAS, Framework.OWASP_ASI}
    (technique,) = coverage[Framework.ATTACK]
    assert [r.id for r in technique.rules] == ["AW-CA-001", "AW-CA-002"]
    assert [r.id for r in technique.implemented] == ["AW-CA-001"]
    assert technique.scenarios == ("S01",)


def test_identifiers_sort_numerically(repo_catalog: Catalog) -> None:
    backlog = [_rule(attack=["T1552.004", "T1059", "T1552.001"], atlas=["AML.T0055"], owasp=[])]
    coverage = build_coverage(backlog, {"AW-CA-001": "Sigma"}, {}, repo_catalog)
    assert [c.identifier for c in coverage[Framework.ATTACK]] == ["T1059", "T1552.001", "T1552.004"]


def test_layer_scores_implemented_rules_and_greys_planned(mini_catalog: Catalog) -> None:
    backlog = [_rule(), _rule(id="AW-CA-002", attack=["T1000"])]
    statuses = {"AW-CA-001": "Sigma", "AW-CA-002": "Sigma correlation"}
    coverage = build_coverage(backlog, statuses, {}, mini_catalog)
    layer = attack_layer(coverage[Framework.ATTACK], mini_catalog)
    (technique,) = layer["techniques"]
    assert technique["score"] == 2
    assert "color" not in technique
    assert technique["metadata"][1] == {"name": "Fired in scenarios", "value": "none"}
    assert layer["gradient"]["maxValue"] == 2

    planned = build_coverage([_rule()], {"AW-CA-001": "Deferred"}, {}, mini_catalog)
    layer = attack_layer(planned[Framework.ATTACK], mini_catalog)
    (technique,) = layer["techniques"]
    assert technique["color"] == PLANNED_COLOR
    assert "score" not in technique
    assert layer["gradient"]["maxValue"] == 1


def test_atlas_layer_targets_the_atlas_navigator(mini_catalog: Catalog) -> None:
    coverage = build_coverage([_rule()], {"AW-CA-001": "Sigma"}, {}, mini_catalog)
    layer = attack_layer(coverage[Framework.ATTACK], mini_catalog)
    atlas = atlas_layer(coverage[Framework.ATLAS], mini_catalog)
    assert atlas["domain"] == "atlas-atlas"
    assert atlas["metadata"] == [{"name": "atlas_data_version", "value": "1"}]
    assert "filters" not in atlas
    assert "attack" not in atlas["versions"]
    assert [t["techniqueID"] for t in atlas["techniques"]] == ["AML.T0001"]
    assert layer["domain"] == "enterprise-attack"
    assert layer["versions"]["attack"] == "1"


def test_layer_is_empty_without_attack_techniques(mini_catalog: Catalog) -> None:
    layer = attack_layer([], mini_catalog)
    assert layer["techniques"] == []
    assert layer["gradient"]["maxValue"] == 1


def test_page_lists_deferred_rules_without_counting_them(mini_catalog: Catalog) -> None:
    backlog = [_rule(), _rule(id="AW-CA-002")]
    statuses = {"AW-CA-001": "Deferred", "AW-CA-002": "Sigma"}
    page = render_page(build_coverage(backlog, statuses, {}, mini_catalog), mini_catalog)
    assert "[`AW-CA-001`](../rules/AW-CA-001.md) (deferred)" in page
    assert "- **ATT&CK techniques:** 1 covered by implemented rules." in page
    assert "| `AML.T0001` | Atlas One |" in page  # no URL: plain name
    assert "[Attack One](https://a.example/1)" in page
    assert page.endswith("\n")
    assert not page.endswith("\n\n")


def test_page_counts_planned_only_identifiers(mini_catalog: Catalog) -> None:
    page = render_page(
        build_coverage([_rule()], {"AW-CA-001": "Deferred"}, {}, mini_catalog), mini_catalog
    )
    assert "0 covered by implemented rules, 1 more planned" in page


# --- the committed files ------------------------------------------------------


def test_committed_layer_follows_the_navigator_format(repo_catalog: Catalog) -> None:
    layer = json.loads((REPO_ROOT / "docs/coverage" / LAYER_FILE).read_text(encoding="utf-8"))
    # Required properties of layer format 4.5 (attack-navigator layers/spec/v4.5).
    assert {"name", "domain", "versions"} <= set(layer)
    assert layer["domain"] == "enterprise-attack"
    assert layer["versions"]["layer"] == "4.5"
    assert (
        layer["versions"]["attack"] == repo_catalog.sources[Framework.ATTACK].version.split(".")[0]
    )
    assert layer["gradient"]["maxValue"] > layer["gradient"]["minValue"]
    for technique in layer["techniques"]:
        assert TECHNIQUE_ID.match(technique["techniqueID"])
        assert technique["techniqueID"] in repo_catalog
        assert ("score" in technique) != ("color" in technique)
        for link in technique["links"]:
            assert link["url"].startswith("https://")


def test_committed_atlas_layer_uses_catalogued_techniques(repo_catalog: Catalog) -> None:
    path = REPO_ROOT / "docs/coverage" / ATLAS_LAYER_FILE
    layer = json.loads(path.read_text(encoding="utf-8"))
    assert layer["domain"] == "atlas-atlas"
    assert layer["versions"]["layer"] == "4.5"
    assert len(layer["techniques"]) >= 8  # README section 11
    for technique in layer["techniques"]:
        assert repo_catalog.get(technique["techniqueID"]).framework == Framework.ATLAS


def test_committed_page_meets_the_atlas_target() -> None:
    page = (REPO_ROOT / "docs/coverage/index.md").read_text(encoding="utf-8")
    match = re.search(r"\*\*ATLAS techniques:\*\* (\d+) covered", page)
    assert match
    assert int(match.group(1)) >= 8  # README section 11


# --- CLI ------------------------------------------------------------------------


@pytest.fixture
def _in_repo(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(REPO_ROOT)


@pytest.mark.usefixtures("_in_repo")
def test_cli_check_passes_on_committed_files() -> None:
    result = runner.invoke(app, ["rules", "coverage", "--check"])
    assert result.exit_code == 0, result.output


@pytest.mark.usefixtures("_in_repo")
def test_cli_writes_then_detects_drift(tmp_path: Path) -> None:
    out = tmp_path / "coverage"
    result = runner.invoke(app, ["rules", "coverage", "--out", str(out)])
    assert result.exit_code == 0, result.output
    assert (
        render_layer(json.loads((out / LAYER_FILE).read_text())) == (out / LAYER_FILE).read_text()
    )
    (out / "index.md").write_text("stale\n", encoding="utf-8")
    result = runner.invoke(app, ["rules", "coverage", "--out", str(out), "--check"])
    assert result.exit_code == 1


@pytest.mark.usefixtures("_in_repo")
def test_cli_fails_on_a_bad_scenario_summary(tmp_path: Path) -> None:
    summary = tmp_path / "coverage.json"
    summary.write_text('{"scenarios": 1}', encoding="utf-8")
    result = runner.invoke(
        app, ["rules", "coverage", "--scenarios", str(summary), "--out", str(tmp_path / "o")]
    )
    assert result.exit_code == 1
    assert "'scenarios' object" in result.output


def test_page_lists_only_frameworks_with_rules(mini_catalog: Catalog) -> None:
    coverage = build_coverage([_rule(owasp=[])], {"AW-CA-001": "Sigma"}, {}, mini_catalog)
    page = render_page(coverage, mini_catalog)
    assert "- ATT&CK 1 (x): <https://a.example>" in page
    assert "ASI 1" not in page
