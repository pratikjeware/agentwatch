"""False-positive accounting on benign telemetry (milestone M6, ADR 0023).

Benign telemetry is agent activity nobody would want an alert for, so every
alert it raises is a false positive. This module runs every detection and
analytic over benign events, tallies the alerts per rule into a noise table
(noisiest first) and checks the README M6 bar: each ``high`` or ``critical``
rule raises at most one false positive per eight hours of benign sessions.

It is pure: callers load the events (``agentwatch rules noise`` from files,
``agentwatch benign run`` from sandbox runs) and render the table.
"""

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from agentwatch.detection.analytics import ANALYTICS, Windows, event_time, run_first_seen
from agentwatch.detection.engine import CompiledRule, evaluate
from agentwatch.detection.ruleset import DETECTION_NAME

ANALYTIC_WINDOW = timedelta(hours=1)
ANALYTIC_BASELINE = timedelta(days=30)

SEVERE_LEVELS = ("high", "critical")
"""Levels the M6 bar applies to."""

BUDGET_HOURS = 8.0
"""README M6: at most one false positive per eight hours of benign sessions."""

_LEVEL_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}


def fired_rules(
    compiled: Mapping[str, CompiledRule], events: list[dict[str, Any]]
) -> dict[str, int]:
    """Run every detection and first-seen analytic over events.

    Args:
        compiled: Compiled rules.
        events: Events in time order.

    Returns:
        Rule id to number of alerts, for the rules that fired.
    """
    counts: dict[str, int] = {}
    names = [name for name in compiled if DETECTION_NAME.match(name)]
    for detection in evaluate(dict(compiled), events, names):
        counts[detection.rule] = counts.get(detection.rule, 0) + 1
    if events:
        windows = Windows.ending_at(event_time(events[-1]), ANALYTIC_WINDOW, ANALYTIC_BASELINE)
        for name, spec in ANALYTICS.items():
            findings = run_first_seen(spec, events, windows)
            if findings:
                counts[name] = len(findings)
    return counts


def event_hours(events: Sequence[Mapping[str, Any]]) -> float:
    """Hours between the first and last event (events in time order).

    Args:
        events: Events in time order.

    Returns:
        The span in hours; 0 without events.
    """
    if not events:
        return 0.0
    return (event_time(events[-1]) - event_time(events[0])).total_seconds() / 3600


@dataclass(frozen=True)
class RuleInfo:
    """What the noise table shows about a rule.

    Attributes:
        title: The rule or analytic title.
        level: Its Sigma level.
    """

    title: str
    level: str


def rule_catalogue(compiled: Mapping[str, CompiledRule]) -> dict[str, RuleInfo]:
    """Title and level of every detection and analytic.

    Args:
        compiled: Compiled rules (base rules are left out).

    Returns:
        Rule id to its title and level.
    """
    catalogue = {
        name: RuleInfo(rule.title, rule.level)
        for name, rule in compiled.items()
        if DETECTION_NAME.match(name)
    }
    catalogue.update({name: RuleInfo(spec.title, spec.level) for name, spec in ANALYTICS.items()})
    return catalogue


@dataclass(frozen=True)
class RuleNoise:
    """False positives of one rule over a benign corpus.

    Attributes:
        rule: Rule id.
        title: Rule title.
        level: Rule level.
        alerts: Alerts over all sessions.
        sessions: Sessions it fired in, in corpus order.
    """

    rule: str
    title: str
    level: str
    alerts: int
    sessions: tuple[str, ...]

    @property
    def severe(self) -> bool:
        """Whether the M6 bar applies (``high`` or ``critical``)."""
        return self.level in SEVERE_LEVELS


def tally(
    fired: Mapping[str, Mapping[str, int]], catalogue: Mapping[str, RuleInfo]
) -> list[RuleNoise]:
    """Sum alerts per rule over sessions, noisiest first.

    Args:
        fired: Session id to (rule id to alert count), in corpus order.
        catalogue: Rule titles and levels; a rule missing from it is shown
            with level ``unknown`` rather than dropped.

    Returns:
        One entry per rule that fired, ordered by alerts, then level
        (most severe first), then rule id.
    """
    alerts: dict[str, int] = {}
    sessions: dict[str, list[str]] = {}
    for session, counts in fired.items():
        for rule, count in counts.items():
            alerts[rule] = alerts.get(rule, 0) + count
            sessions.setdefault(rule, []).append(session)
    unknown = RuleInfo("(not in the rule set)", "unknown")
    noise = [
        RuleNoise(
            rule=rule,
            title=catalogue.get(rule, unknown).title,
            level=catalogue.get(rule, unknown).level,
            alerts=count,
            sessions=tuple(sessions[rule]),
        )
        for rule, count in alerts.items()
    ]
    return sorted(
        noise, key=lambda item: (-item.alerts, -_LEVEL_RANK.get(item.level, 0), item.rule)
    )


def budget(hours: float) -> float:
    """Alerts a severe rule may raise over ``hours`` of benign sessions.

    One per eight hours, and at least one: a corpus shorter than eight hours
    is part of one eight-hour session, which may raise one.

    Args:
        hours: Benign session time covered.

    Returns:
        The allowed alerts per rule.
    """
    return max(1.0, hours / BUDGET_HOURS)


def over_budget(noise: Iterable[RuleNoise], hours: float) -> list[str]:
    """List severe rules that raise more false positives than the M6 bar allows.

    Args:
        noise: The noise table.
        hours: Benign session time covered.

    Returns:
        One message per rule over budget.
    """
    allowed = budget(hours)
    return [
        f"{item.rule} ({item.level}) raised {item.alerts} false positive(s); "
        f"the M6 bar allows {allowed:g} over {hours:.2f} h"
        for item in noise
        if item.severe and item.alerts > allowed
    ]


def per_eight_hours(alerts: int, hours: float) -> str:
    """Alerts per eight hours, or ``n/a`` when the data covers under an hour.

    Args:
        alerts: Alert count.
        hours: Time covered.

    Returns:
        The rate, formatted.
    """
    if hours < 1:
        return "n/a"
    return f"{alerts * BUDGET_HOURS / hours:.2f}"


def render_table(noise: Sequence[RuleNoise], hours: float) -> str:
    """Render the noise table as aligned text for the terminal.

    Args:
        noise: The noise table.
        hours: Time covered by the events.

    Returns:
        The table, one rule per line, with a header.
    """
    rows = [("RULE", "LEVEL", "ALERTS", "PER 8 H", "TITLE")]
    rows += [
        (item.rule, item.level, str(item.alerts), per_eight_hours(item.alerts, hours), item.title)
        for item in noise
    ]
    widths = [max(len(row[col]) for row in rows) for col in range(4)]
    return "\n".join(
        "  ".join(cell.ljust(width) for cell, width in zip(row[:4], widths, strict=True))
        + "  "
        + row[4]
        for row in rows
    )
