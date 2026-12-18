"""False-positive accounting (M6): the noise table, the budget and ``rules noise``."""

import json
import shutil
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from agentwatch.cli import app
from agentwatch.detection.engine import compile_rules, evaluate
from agentwatch.detection.noise import (
    RuleInfo,
    budget,
    event_hours,
    fired_rules,
    over_budget,
    per_eight_hours,
    render_table,
    rule_catalogue,
    tally,
)
from agentwatch.detection.ruleset import load_ruleset
from tests.conftest import REPO_ROOT

runner = CliRunner()
CATALOGUE = {
    "AW-HI-001": RuleInfo("High one", "high"),
    "AW-LO-001": RuleInfo("Low one", "low"),
    "AW-CR-001": RuleInfo("Critical one", "critical"),
}


@pytest.fixture(scope="module")
def compiled() -> Any:
    return compile_rules(load_ruleset(REPO_ROOT / "rules"))


def events_of(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_tally_orders_by_alerts_then_severity() -> None:
    fired = {"s1": {"AW-LO-001": 2, "AW-HI-001": 1}, "s2": {"AW-HI-001": 1, "AW-CR-001": 2}}
    noise = tally(fired, CATALOGUE)
    assert [(n.rule, n.alerts, n.sessions) for n in noise] == [
        ("AW-CR-001", 2, ("s2",)),
        ("AW-HI-001", 2, ("s1", "s2")),
        ("AW-LO-001", 2, ("s1",)),
    ]
    assert [n.severe for n in noise] == [True, True, False]
    unknown = tally({"s": {"AW-XX-001": 1}}, CATALOGUE)[0]
    assert (unknown.level, unknown.title) == ("unknown", "(not in the rule set)")


def test_budget_is_one_per_eight_hours_and_at_least_one() -> None:
    assert budget(0) == 1
    assert budget(8) == 1
    assert budget(24) == 3
    noise = tally({"s": {"AW-HI-001": 2, "AW-LO-001": 9}}, CATALOGUE)
    assert over_budget(noise, 1.0) == [
        "AW-HI-001 (high) raised 2 false positive(s); the M6 bar allows 1 over 1.00 h"
    ]
    assert over_budget(noise, 16.0) == []


def test_rates_and_table() -> None:
    assert per_eight_hours(3, 0.5) == "n/a"
    assert per_eight_hours(3, 24) == "1.00"
    table = render_table(tally({"s": {"AW-HI-001": 3}}, CATALOGUE), 24).splitlines()
    assert table[0].split() == ["RULE", "LEVEL", "ALERTS", "PER", "8", "H", "TITLE"]
    assert table[1].split() == ["AW-HI-001", "high", "3", "1.00", "High", "one"]


def test_event_hours() -> None:
    assert event_hours([]) == 0
    events = [{"@timestamp": "2026-12-18T10:00:00Z"}, {"@timestamp": "2026-12-18T12:30:00Z"}]
    assert event_hours(events) == 2.5


def test_catalogue_has_detections_and_analytics_but_no_base_rules(compiled: Any) -> None:
    catalogue = rule_catalogue(compiled)
    assert catalogue["AW-AG-001"].level == "high"
    assert "AW-MCP-001" in catalogue
    assert not any(name.startswith("aw_base_") for name in catalogue)


def test_fired_rules_runs_detections_and_analytics(compiled: Any) -> None:
    rug_pull = events_of(REPO_ROOT / "examples" / "mcp-tap-session.ndjson")
    assert "AW-MCP-001" in fired_rules(compiled, rug_pull)
    assert fired_rules(compiled, []) == {}


def test_a_repeated_sequence_is_one_alert(compiled: Any) -> None:
    # The backend reports one alert per later matching event, all with the same events.
    case = REPO_ROOT / "tests" / "logs" / "AW-AG-001" / "positive_webfetch_then_cat_ssh_key.ndjson"
    events = events_of(case)
    again = [
        dict(events[-1], **{"@timestamp": f"2026-12-08T10:01:{s:02d}.000000Z"}) for s in (1, 2)
    ]
    detections = evaluate(compiled, events + again, ["AW-AG-001"])
    assert len(detections) == 1


def test_rules_noise_cli(tmp_path: Path) -> None:
    day = tmp_path / "day1"
    day.mkdir()
    shutil.copy(REPO_ROOT / "examples" / "claude-hooks-session.ndjson", day / "hooks.ndjson")
    (day / "mcp.ndjson").write_text("", encoding="utf-8")
    quiet = runner.invoke(app, ["rules", "noise", str(day)])
    assert quiet.exit_code == 0, quiet.output
    assert quiet.stdout.startswith("RULE")


def test_rules_noise_fails_over_budget(tmp_path: Path) -> None:
    case = REPO_ROOT / "tests" / "logs" / "AW-CA-001"
    files = [str(path) for path in sorted(case.glob("positive_*.ndjson"))]
    out = runner.invoke(app, ["rules", "noise", *files])
    assert out.exit_code == 1, out.output
    assert "AW-CA-001" in out.stdout
    assert "the M6 bar allows 1" in out.stderr
    empty = tmp_path / "empty"
    empty.mkdir()
    missing = runner.invoke(app, ["rules", "noise", str(empty)])
    assert missing.exit_code == 1
    assert "no *.ndjson event files" in missing.stderr
