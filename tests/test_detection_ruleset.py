"""Rule loading and metadata checks (agentwatch.detection.ruleset).

Each negative test copies the real ``rules/`` tree, breaks one thing, and
checks that the problem is reported against the right rule.
"""

import shutil
from dataclasses import replace
from pathlib import Path

import pytest

from agentwatch.backlog import RuleKind, load_backlog
from agentwatch.catalog import Catalog, Framework
from agentwatch.detection.analytics import ANALYTICS
from agentwatch.detection.cli import schema_fields
from agentwatch.detection.ruleset import (
    CheckContext,
    RuleSetError,
    check_ruleset,
    identifier_tag,
    load_ruleset,
    rule_fields,
    rule_files,
)
from tests.conftest import REPO_ROOT

CA001 = "credential_access/aw_ca_001_agent_reads_cloud_credentials.yml"
AG004 = "correlation/threshold/aw_ag_004_burst_of_agent_tool_calls.yml"
MCP003 = "correlation/threshold/aw_mcp_003_mcp_tool_name_shadowing.yml"
BASE_TOOL_CALL = "correlation/threshold/aw_base_agent_tool_call.yml"


@pytest.fixture(scope="module")
def context() -> CheckContext:
    catalog = Catalog.from_directory(REPO_ROOT / "mappings")
    backlog = {rule.id: rule for rule in load_backlog(REPO_ROOT / "backlog/rules.yaml", catalog)}
    schema = REPO_ROOT / "schema/agentwatch_event.schema.json"
    return CheckContext(backlog, catalog, schema_fields(schema), frozenset(ANALYTICS))


@pytest.fixture
def rules(tmp_path: Path) -> Path:
    root = tmp_path / "rules"
    shutil.copytree(REPO_ROOT / "rules", root)
    return root


def _edit(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    assert old in text, f"{old!r} not in {path}"
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


def _problems(rules: Path, context: CheckContext) -> list[str]:
    return check_ruleset(load_ruleset(rules), context)


def test_repository_rules_pass(rules: Path, context: CheckContext) -> None:
    ruleset = load_ruleset(rules)
    assert check_ruleset(ruleset, context) == []
    assert "AW-CA-001" in ruleset.by_name()
    assert all(rule.name and rule.name.startswith("aw_base_") for rule in ruleset.base_rules())
    assert ruleset.path_of(ruleset.by_name()["AW-CA-001"]) == rules / CA001


def test_rule_files_errors(tmp_path: Path) -> None:
    with pytest.raises(RuleSetError, match="not found"):
        rule_files(tmp_path / "missing")
    with pytest.raises(RuleSetError, match=r"no \*\.yml"):
        rule_files(tmp_path)


def test_invalid_yaml_names_the_file(rules: Path) -> None:
    (rules / "execution" / "broken.yml").write_text("title: [unclosed\n", encoding="utf-8")
    with pytest.raises(RuleSetError, match=r"broken\.yml"):
        load_ruleset(rules)


def test_unresolved_correlation_reference(rules: Path) -> None:
    _edit(rules / AG004, "- aw_base_agent_tool_call", "- aw_base_no_such_rule")
    with pytest.raises(RuleSetError, match="aw_base_no_such_rule"):
        load_ruleset(rules)


def test_oversized_rule_file(rules: Path) -> None:
    (rules / "execution" / "huge.yml").write_text("#" * (300 * 1024), encoding="utf-8")
    with pytest.raises(RuleSetError, match=r"huge\.yml"):
        load_ruleset(rules)


def test_identity_problems(rules: Path, context: CheckContext) -> None:
    ca001 = (rules / CA001).read_text(encoding="utf-8")
    copy = rules / "credential_access" / "copy.yml"
    copy.write_text(ca001, encoding="utf-8")
    problems = _problems(rules, context)
    assert any("also used in" in p for p in problems)
    assert any("duplicate name AW-CA-001" in p for p in problems)


def test_missing_name_and_attributes(rules: Path, context: CheckContext) -> None:
    path = rules / CA001
    _edit(path, "name: AW-CA-001\n", "")
    _edit(path, "author: Pratik Jeware\n", "")
    problems = _problems(rules, context)
    assert any(p.endswith("has no name") for p in problems)
    assert any("missing author" in p for p in problems)
    assert any("neither a backlog identifier" in p for p in problems)
    assert any("AW-CA-001: no rule or analytic implements it" in p for p in problems)


def test_wrong_level_logsource_and_tags(rules: Path, context: CheckContext) -> None:
    path = rules / CA001
    _edit(path, "level: high", "level: low")
    _edit(path, "category: file_event", "category: process_creation")
    _edit(path, "'attack.t1552.001'", "'attack.t1003'")
    problems = [p for p in _problems(rules, context) if p.startswith("AW-CA-001")]
    assert any("level must be high" in p for p in problems)
    assert any("logsource category must be file_event" in p for p in problems)
    assert any("missing tag attack.t1552.001" in p for p in problems)
    assert any("tag attack.t1003 is not in the backlog mapping" in p for p in problems)


def test_unsupported_logsource(rules: Path, context: CheckContext) -> None:
    _edit(rules / CA001, "product: agentwatch", "product: windows")
    problems = _problems(rules, context)
    assert any("logsource must be product agentwatch" in p for p in problems)


def test_unknown_field(rules: Path, context: CheckContext) -> None:
    _edit(rules / CA001, "file.path|", "file.pth|")
    problems = _problems(rules, context)
    assert any("unknown field 'file.pth'" in p for p in problems)


def test_wrong_directory(rules: Path, context: CheckContext) -> None:
    (rules / CA001).rename(rules / "execution" / "ca001.yml")
    problems = _problems(rules, context)
    assert any("belongs in" in p and "credential_access" in p for p in problems)


def test_base_rule_must_follow_its_correlation(rules: Path, context: CheckContext) -> None:
    (rules / BASE_TOOL_CALL).rename(rules / "correlation" / "sequence" / "base.yml")
    problems = _problems(rules, context)
    assert any("aw_base_agent_tool_call: belongs in" in p for p in problems)


def test_correlation_kind_and_generate(rules: Path, context: CheckContext) -> None:
    _edit(rules / AG004, "correlation:\n", "correlation:\n  generate: true\n")
    backlog = dict(context.backlog)
    backlog["AW-AG-004"] = backlog["AW-AG-004"].model_copy(update={"kind": RuleKind.SINGLE_EVENT})
    problems = _problems(rules, replace(context, backlog=backlog))
    assert any("set generate: false" in p for p in problems)
    assert any("backlog kind is single_event" in p for p in problems)


def test_base_rule_problems(rules: Path, context: CheckContext) -> None:
    _edit(rules / BASE_TOOL_CALL, "level: informational", "level: low")
    _edit(rules / AG004, "- aw_base_agent_tool_call", "- aw_base_mcp_tool_listed")
    problems = _problems(rules, context)
    assert any("must have level informational" in p for p in problems)
    assert any("not referenced by any correlation" in p for p in problems)


def test_backlog_coverage(context: CheckContext, rules: Path) -> None:
    backlog = dict(context.backlog)
    backlog["AW-CA-001"] = backlog["AW-CA-001"].model_copy(update={"deferred": "not yet"})
    deferred = backlog["AW-EX-005"]
    backlog["AW-EX-005"] = deferred.model_copy(update={"deferred": None})
    analytics = context.analytics | {"AW-CA-002"}
    problems = _problems(rules, replace(context, backlog=backlog, analytics=analytics))
    assert "AW-CA-001: implemented, so remove `deferred` from the backlog" in problems
    assert any(p.startswith("AW-EX-005: no rule or analytic") for p in problems)
    assert "AW-CA-002: an analytic implements it, so its kind is scheduled" in problems


def test_rule_fields(rules: Path) -> None:
    by_name = load_ruleset(rules).by_name()
    assert rule_fields(by_name["AW-MCP-003"]) == {"agent.session_id", "mcp.tool_name", "mcp.server"}
    assert rule_fields(by_name["AW-AG-004"]) == {"agent.session_id"}
    assert "file.path" in rule_fields(by_name["AW-CA-001"])


@pytest.mark.parametrize(
    ("identifier", "framework", "tag"),
    [
        ("T1552.001", Framework.ATTACK, "attack.t1552.001"),
        ("AML.T0051.001", Framework.ATLAS, "atlas.aml.t0051.001"),
        ("LLM01:2026", Framework.OWASP_LLM, "owasp.llm01-2026"),
        ("ASI02:2026", Framework.OWASP_ASI, "owasp.asi02-2026"),
    ],
)
def test_identifier_tag(identifier: str, framework: Framework, tag: str) -> None:
    assert identifier_tag(identifier, framework) == tag
