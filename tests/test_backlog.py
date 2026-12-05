"""Backlog schema, cross-field and catalogue validation."""

from pathlib import Path
from typing import Any

import pytest

from agentwatch.backlog import (
    CATEGORY_PREFIX,
    BacklogError,
    Category,
    load_backlog,
    parse_backlog_file,
)
from agentwatch.catalog import Catalog
from tests.conftest import mini_rule, write_yaml


def _backlog(tmp_path: Path, *rules: dict[str, Any]) -> Path:
    return write_yaml(tmp_path / "rules.yaml", {"rules": list(rules)})


def test_repo_backlog_is_valid(repo_root: Path, repo_catalog: Catalog) -> None:
    rules = load_backlog(repo_root / "backlog/rules.yaml", repo_catalog)
    ids = [rule.id for rule in rules]
    assert len(ids) == len(set(ids))
    # README section 8 plans 35 rules; the target is at least 30.
    assert len(rules) == 35
    assert {rule.category for rule in rules} == set(Category)


def test_repo_backlog_covers_at_least_eight_atlas_techniques(
    repo_root: Path, repo_catalog: Catalog
) -> None:
    rules = load_backlog(repo_root / "backlog/rules.yaml", repo_catalog)
    assert len({atlas for rule in rules for atlas in rule.atlas}) >= 8


def test_every_category_has_a_prefix() -> None:
    assert set(CATEGORY_PREFIX) == set(Category)


def test_minimal_valid_backlog(tmp_path: Path, mini_catalog: Catalog) -> None:
    rules = load_backlog(_backlog(tmp_path, mini_rule()), mini_catalog)
    assert rules[0].id == "AW-CA-001"


def test_owasp_is_optional(tmp_path: Path, mini_catalog: Catalog) -> None:
    rule = mini_rule()
    del rule["owasp"]
    assert load_backlog(_backlog(tmp_path, rule), mini_catalog)[0].owasp == ()


def test_duplicate_rule_id(tmp_path: Path, mini_catalog: Catalog) -> None:
    with pytest.raises(BacklogError, match="AW-CA-001: duplicate rule id"):
        load_backlog(_backlog(tmp_path, mini_rule(), mini_rule()), mini_catalog)


def test_prefix_must_match_category(tmp_path: Path, mini_catalog: Catalog) -> None:
    with pytest.raises(BacklogError, match="requires the AW-MCP- prefix"):
        load_backlog(_backlog(tmp_path, mini_rule(category="mcp")), mini_catalog)


def test_uncatalogued_identifier(tmp_path: Path, mini_catalog: Catalog) -> None:
    with pytest.raises(BacklogError, match="attack identifier T9999 is not catalogued"):
        load_backlog(_backlog(tmp_path, mini_rule(attack=["T9999"])), mini_catalog)


def test_identifier_from_wrong_framework(tmp_path: Path, mini_catalog: Catalog) -> None:
    with pytest.raises(BacklogError, match=r"AML\.T0001 is not a valid attack identifier"):
        load_backlog(_backlog(tmp_path, mini_rule(attack=["AML.T0001"])), mini_catalog)


def test_duplicate_identifier_within_field(tmp_path: Path, mini_catalog: Catalog) -> None:
    with pytest.raises(BacklogError, match="duplicate identifier in atlas"):
        load_backlog(_backlog(tmp_path, mini_rule(atlas=["AML.T0001", "AML.T0001"])), mini_catalog)


def test_all_problems_are_reported_together(tmp_path: Path, mini_catalog: Catalog) -> None:
    bad = mini_rule(attack=["T9999"], atlas=["AML.T9999"])
    with pytest.raises(BacklogError, match="2 problem") as info:
        load_backlog(_backlog(tmp_path, bad), mini_catalog)
    assert "AML.T9999" in str(info.value)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("atlas", []),
        ("attack", []),
        ("data_sources", []),
        ("id", "AW-CA-1"),
        ("id", "aw-ca-001"),
        ("title", "   "),
        ("level", "informational"),
        ("kind", "realtime"),
        ("category", "discovery"),
    ],
)
def test_schema_violations(tmp_path: Path, field: str, value: Any) -> None:
    with pytest.raises(BacklogError, match="invalid backlog file"):
        parse_backlog_file(_backlog(tmp_path, mini_rule(**{field: value})))


def test_unknown_rule_field_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(BacklogError, match="invalid backlog file"):
        parse_backlog_file(_backlog(tmp_path, mini_rule(severity="high")))


def test_empty_backlog_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(BacklogError, match="invalid backlog file"):
        parse_backlog_file(_backlog(tmp_path))
