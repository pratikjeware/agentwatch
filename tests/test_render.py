"""Issue payload and docs page rendering."""

from pathlib import Path

from agentwatch.backlog import Rule, load_backlog
from agentwatch.catalog import Catalog
from agentwatch.render import (
    ISSUE_MARKER_PREFIX,
    issue_labels,
    render_backlog_page,
    render_issue,
)
from tests.conftest import mini_rule


def _rule(**overrides: object) -> Rule:
    return Rule.model_validate(mini_rule(**overrides))


def test_issue_has_marker_title_labels_and_mapping(mini_catalog: Catalog) -> None:
    payload = render_issue(_rule(), mini_catalog)
    assert payload.title == "[AW-CA-001] Agent reads a thing"
    assert payload.labels == ("detection-rule", "credential_access", "M4")
    assert payload.body.startswith(f"{ISSUE_MARKER_PREFIX}AW-CA-001 -->")
    assert "| MITRE ATT&CK | [T1000](https://a.example/1) | Attack One |" in payload.body
    assert "| MITRE ATLAS | [AML.T0001](https://b.example) | Atlas One |" in payload.body
    assert "| OWASP Agentic Top 10 | [ASI01:2026]" in payload.body
    assert "Identifiers verified against: ATT&CK 1; ATLAS 1; ASI 1." in payload.body


def test_single_event_acceptance_items(mini_catalog: Catalog) -> None:
    body = render_issue(_rule(), mini_catalog).body
    assert "- [ ] Sigma rule in `rules/credential_access/`" in body
    assert "tests/logs/AW-CA-001/" in body
    assert "scripts/convert_all.sh" in body
    assert "correlation rule" not in body


def test_correlation_acceptance_items(mini_catalog: Catalog) -> None:
    body = render_issue(_rule(kind="correlation"), mini_catalog).body
    assert "Sigma correlation rule in `rules/correlation/`" in body
    assert "Equivalent OpenSearch Alerting monitor in `lab/monitors/`" in body
    assert "Sigma rule in `rules/" not in body


def test_scheduled_acceptance_items(mini_catalog: Catalog) -> None:
    body = render_issue(_rule(kind="scheduled"), mini_catalog).body
    assert "Scheduled analytic implemented over OpenSearch" in body
    assert "Sigma rule in" not in body
    assert "convert_all.sh" not in body


def test_labels_cover_every_category_once(repo_root: Path, repo_catalog: Catalog) -> None:
    rules = load_backlog(repo_root / "backlog/rules.yaml", repo_catalog)
    labels = issue_labels(rules)
    assert labels == sorted(set(labels))
    assert {"detection-rule", "M4", "mcp", "credential_access"} <= set(labels)


def test_every_repo_issue_title_fits_github_limit(repo_root: Path, repo_catalog: Catalog) -> None:
    rules = load_backlog(repo_root / "backlog/rules.yaml", repo_catalog)
    for rule in rules:
        payload = render_issue(rule, repo_catalog)
        assert len(payload.title) <= 256
        assert set(payload.labels) <= set(issue_labels(rules))


def test_page_lists_rules_and_summary(mini_catalog: Catalog) -> None:
    page = render_backlog_page((_rule(), _rule(id="AW-CA-002", owasp=[])), mini_catalog)
    assert page.startswith("# Detection backlog\n")
    assert "- **Planned rules:** 2" in page
    assert "- **Distinct ATLAS techniques:** 1 (README target: at least 8)" in page
    assert (
        "| `AW-CA-002` | Agent reads a thing | high | single event | T1000 | AML.T0001 | — |"
        in page
    )
    assert "## Credential access" in page
    assert "## Persistence" not in page
    assert "| MITRE ATT&CK | 1 | x | <https://a.example> |" in page


def test_committed_backlog_page_is_current(repo_root: Path, repo_catalog: Catalog) -> None:
    rules = load_backlog(repo_root / "backlog/rules.yaml", repo_catalog)
    committed = (repo_root / "docs/reference/backlog.md").read_text(encoding="utf-8")
    assert committed == render_backlog_page(rules, repo_catalog), (
        "docs/reference/backlog.md is stale; run `uv run agentwatch backlog docs`"
    )
