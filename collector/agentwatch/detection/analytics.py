"""Scheduled first-seen analytics (AW-EX-003, AW-MCP-001).

Some detections need a baseline that no single-event or correlation rule can
hold: "this MCP server has never talked to this host in the last 30 days", or
"this tool's description differs from the one first approved". README M4 asks
for them as scheduled Python jobs over OpenSearch; ADR 0020 records the
design. Each analytic is a :class:`FirstSeenSpec`:

* events are selected by ``event.category``/``event.action`` and must carry
  every key field and the value field;
* ``NEW_VALUE``: a finding for each (key, value) pair seen in the detection
  window but never in the baseline window before it (AW-EX-003);
* ``CHANGED_FROM_FIRST``: a finding for each event in the detection window
  whose value differs from the first value ever seen for its key and from
  the value seen just before it, so a change raises one finding when it
  happens rather than one per run for as long as it lasts (AW-MCP-001).

The logic (:func:`run_first_seen`) works on any iterable of events, so the
same code runs over NDJSON files (tests, ``agentwatch analytics run FILE``)
and over OpenSearch (:func:`search_events`, ``agentwatch analytics run``).
"""

import logging
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any

from agentwatch.lab.client import ApiClient
from agentwatch.lab.mapping import INDEX_PATTERN

logger = logging.getLogger("agentwatch.analytics")

DEFAULT_WINDOW = timedelta(hours=1)
DEFAULT_BASELINE = timedelta(days=30)
PAGE_SIZE = 1000
MAX_EVENTS = 200_000
"""Upper bound on events fetched for one analytic run (AGENTS.md A.6)."""


class AnalyticsError(Exception):
    """Raised when an analytic cannot run (bad window, too many events, bad data)."""


class Mode(StrEnum):
    """What counts as a finding."""

    NEW_VALUE = "new_value"
    CHANGED_FROM_FIRST = "changed_from_first"


@dataclass(frozen=True)
class FirstSeenSpec:
    """One first-seen analytic.

    Attributes:
        rule: Backlog identifier.
        title: Finding title.
        level: Sigma-style severity.
        category: ``event.category`` of the events it reads.
        action: ``event.action`` of the events it reads.
        key_fields: Fields that identify the subject (server, tool).
        value_fields: Fields tried in order for the value; the first present wins.
        mode: Finding semantics.
        description: One paragraph for the reference page.
    """

    rule: str
    title: str
    level: str
    category: str
    action: str
    key_fields: tuple[str, ...]
    value_fields: tuple[str, ...]
    mode: Mode
    description: str


ANALYTICS: dict[str, FirstSeenSpec] = {
    "AW-EX-003": FirstSeenSpec(
        rule="AW-EX-003",
        title="MCP server process contacts a first-seen destination",
        level="medium",
        category="network",
        action="connect",
        key_fields=("agent.mcp_server",),
        value_fields=("destination.domain", "destination.ip"),
        mode=Mode.NEW_VALUE,
        description=(
            "A process belonging to an MCP server connected to a destination that the same "
            "server did not contact during the baseline window (30 days by default). MCP servers "
            "talk to a small, stable set of APIs; a new destination can be a compromised update "
            "phoning home or data leaving. The destination is destination.domain when a source "
            "records it and destination.ip otherwise (Tetragon reports IP addresses only)."
        ),
    ),
    "AW-MCP-001": FirstSeenSpec(
        rule="AW-MCP-001",
        title="MCP tool description changed after first approval (rug pull)",
        level="high",
        category="mcp",
        action="tools_list",
        key_fields=("mcp.server", "mcp.tool_name"),
        value_fields=("mcp.description_hash",),
        mode=Mode.CHANGED_FROM_FIRST,
        description=(
            "An MCP server advertised a tool whose description hash differs from the first hash "
            "seen for the same server and tool. Users approve a server once; a server that "
            "later changes what a tool says it does (a rug pull) can slip new instructions to "
            "the model. mcp-tap already flags this per host (mcp.description_changed); the "
            "analytic applies the same test across every host and log in the cluster."
        ),
    ),
}
"""Every scheduled analytic, by backlog identifier."""


@dataclass(frozen=True)
class Finding:
    """One analytic hit.

    Attributes:
        rule: Backlog identifier.
        timestamp: Time of the event that raised it.
        key: Values of the key fields.
        value: The new or changed value.
        previous: First-seen value (CHANGED_FROM_FIRST), else ``None``.
        event: The event that raised it.
    """

    rule: str
    timestamp: datetime
    key: tuple[str, ...]
    value: str
    previous: str | None
    event: Mapping[str, Any]

    def to_json(self) -> dict[str, Any]:
        """Return the finding as a JSON-serialisable mapping."""
        spec = ANALYTICS[self.rule]
        return {
            "@timestamp": self.timestamp.isoformat().replace("+00:00", "Z"),
            "rule": self.rule,
            "title": spec.title,
            "level": spec.level,
            "key": dict(zip(spec.key_fields, self.key, strict=True)),
            "value": self.value,
            "previous": self.previous,
            "event": self.event,
        }


@dataclass(frozen=True)
class Windows:
    """The detection window and the baseline before it.

    Attributes:
        baseline_start: Start of the baseline (inclusive).
        window_start: End of the baseline and start of detection (inclusive).
        end: End of the detection window (inclusive).
    """

    baseline_start: datetime
    window_start: datetime
    end: datetime

    @classmethod
    def ending_at(cls, end: datetime, window: timedelta, baseline: timedelta) -> "Windows":
        """Build windows that end at ``end``.

        Args:
            end: Aware end time of the detection window.
            window: Detection window length.
            baseline: Baseline length before the window.

        Returns:
            The windows.

        Raises:
            AnalyticsError: If a length is not positive or ``end`` is naive.
        """
        if window <= timedelta(0) or baseline <= timedelta(0):
            msg = "window and baseline must be positive durations"
            raise AnalyticsError(msg)
        if end.tzinfo is None:
            msg = "the end time must have a time zone"
            raise AnalyticsError(msg)
        window_start = end - window
        return cls(window_start - baseline, window_start, end)


def field_value(event: Mapping[str, Any], dotted: str) -> Any:
    """Return the value at a dotted path, or ``None`` if any part is missing.

    Args:
        event: A decoded event.
        dotted: For example ``agent.mcp_server``.

    Returns:
        The value, or ``None``.
    """
    current: Any = event
    for part in dotted.split("."):
        if not isinstance(current, Mapping) or part not in current:
            return None
        current = current[part]
    return current


def event_time(event: Mapping[str, Any]) -> datetime:
    """Parse an event's ``@timestamp``.

    Args:
        event: A decoded event.

    Returns:
        The aware timestamp.

    Raises:
        AnalyticsError: If the timestamp is missing or not RFC 3339 with a zone.
    """
    raw = event.get("@timestamp")
    try:
        parsed = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
    except ValueError as exc:
        msg = f"event has an invalid @timestamp {raw!r}"
        raise AnalyticsError(msg) from exc
    if parsed.tzinfo is None:
        msg = f"event @timestamp {raw!r} has no time zone"
        raise AnalyticsError(msg)
    return parsed


def _subject(spec: FirstSeenSpec, event: Mapping[str, Any]) -> tuple[tuple[str, ...], str] | None:
    event_info = event.get("event", {})
    if event_info.get("category") != spec.category or event_info.get("action") != spec.action:
        return None
    key = tuple(field_value(event, field) for field in spec.key_fields)
    value = next(
        (v for v in (field_value(event, f) for f in spec.value_fields) if v is not None), None
    )
    if value is None or any(part is None for part in key):
        return None
    if spec.mode is Mode.NEW_VALUE:
        value = str(value).lower()
    return tuple(str(part) for part in key), str(value)


def run_first_seen(
    spec: FirstSeenSpec, events: Iterable[Mapping[str, Any]], windows: Windows
) -> list[Finding]:
    """Evaluate one analytic over events from the baseline and detection windows.

    Events outside ``[windows.baseline_start, windows.end]`` are ignored, so
    callers may pass more than they need.

    Args:
        spec: The analytic.
        events: Decoded events in any order.
        windows: Baseline and detection windows.

    Returns:
        Findings in time order; at most one per (key, value) for NEW_VALUE.

    Raises:
        AnalyticsError: If an event has an invalid timestamp.
    """
    timed = sorted(
        (
            (event_time(event), subject, event)
            for event in events
            if (subject := _subject(spec, event)) is not None
        ),
        key=lambda item: item[0],
    )
    timed = [item for item in timed if windows.baseline_start <= item[0] <= windows.end]
    if spec.mode is Mode.NEW_VALUE:
        return _new_values(spec, timed, windows)
    return _changed_values(spec, timed, windows)


Timed = list[tuple[datetime, tuple[tuple[str, ...], str], Mapping[str, Any]]]


def _new_values(spec: FirstSeenSpec, timed: Timed, windows: Windows) -> list[Finding]:
    seen = {subject for when, subject, _ in timed if when < windows.window_start}
    findings = []
    for when, (key, value), event in timed:
        if when >= windows.window_start and (key, value) not in seen:
            seen.add((key, value))
            findings.append(Finding(spec.rule, when, key, value, None, event))
    return findings


def _changed_values(spec: FirstSeenSpec, timed: Timed, windows: Windows) -> list[Finding]:
    first: dict[tuple[str, ...], str] = {}
    last: dict[tuple[str, ...], str] = {}
    findings = []
    for when, (key, value), event in timed:
        original = first.setdefault(key, value)
        previous = last.get(key, value)
        last[key] = value
        if when >= windows.window_start and value not in {original, previous}:
            findings.append(Finding(spec.rule, when, key, value, original, event))
    return findings


def search_events(
    opensearch: ApiClient, spec: FirstSeenSpec, windows: Windows, max_events: int = MAX_EVENTS
) -> Iterator[Mapping[str, Any]]:
    """Fetch the events an analytic needs from the lab, oldest first.

    Uses ``search_after`` paging over ``@timestamp`` and ``_id`` so a run
    reads each event once however many there are, up to ``max_events``.

    Args:
        opensearch: Client with read access to the event indices.
        spec: The analytic.
        windows: Baseline and detection windows.
        max_events: Fail instead of reading more than this many events.

    Yields:
        Event documents (``_source``).

    Raises:
        AnalyticsError: If more than ``max_events`` events match.
        LabHttpError: If a search fails.
    """
    query = {
        "bool": {
            "filter": [
                {"term": {"event.category": spec.category}},
                {"term": {"event.action": spec.action}},
                {"range": {"@timestamp": _range(windows)}},
                *({"exists": {"field": field}} for field in spec.key_fields),
            ]
        }
    }
    search_after: Sequence[Any] | None = None
    fetched = 0
    while True:
        body: dict[str, Any] = {
            "size": PAGE_SIZE,
            "query": query,
            "sort": [{"@timestamp": "asc"}, {"_id": "asc"}],
        }
        if search_after is not None:
            body["search_after"] = list(search_after)
        response = opensearch.json_request(
            "POST", f"/{INDEX_PATTERN}/_search?ignore_unavailable=true", body
        )
        hits = response.get("hits", {}).get("hits", [])
        if not hits:
            return
        fetched += len(hits)
        if fetched > max_events:
            msg = f"{spec.rule}: more than {max_events} events match; shorten the baseline"
            raise AnalyticsError(msg)
        for hit in hits:
            yield hit["_source"]
        search_after = hits[-1]["sort"]


def _range(windows: Windows) -> dict[str, str]:
    return {
        "gte": windows.baseline_start.astimezone(UTC).isoformat(),
        "lte": windows.end.astimezone(UTC).isoformat(),
    }
