"""Scheduled first-seen analytics (agentwatch.detection.analytics)."""

import json
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from pydantic import SecretStr

from agentwatch.detection.analytics import (
    ANALYTICS,
    AnalyticsError,
    Finding,
    Windows,
    event_time,
    field_value,
    run_first_seen,
    search_events,
)
from agentwatch.lab.client import ApiClient, Response

END = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
WINDOWS = Windows.ending_at(END, timedelta(hours=1), timedelta(days=30))
EX003 = ANALYTICS["AW-EX-003"]
MCP001 = ANALYTICS["AW-MCP-001"]


def _connect(when: datetime, server: str = "fs", domain: str | None = "api.example.com",
             ip: str = "203.0.113.5") -> dict[str, Any]:  # fmt: skip
    destination: dict[str, Any] = {"ip": ip}
    if domain is not None:
        destination["domain"] = domain
    return {
        "@timestamp": when.isoformat().replace("+00:00", "Z"),
        "event": {"category": "network", "action": "connect"},
        "agent": {"mcp_server": server},
        "destination": destination,
    }


def _listed(when: datetime, digest: str, tool: str = "read") -> dict[str, Any]:
    return {
        "@timestamp": when.isoformat(),
        "event": {"category": "mcp", "action": "tools_list"},
        "mcp": {"server": "fs", "tool_name": tool, "description_hash": digest},
    }


def test_windows_validation() -> None:
    assert WINDOWS.window_start == END - timedelta(hours=1)
    assert WINDOWS.baseline_start == END - timedelta(hours=1, days=30)
    with pytest.raises(AnalyticsError, match="positive"):
        Windows.ending_at(END, timedelta(0), timedelta(days=1))
    with pytest.raises(AnalyticsError, match="time zone"):
        Windows.ending_at(END.replace(tzinfo=None), timedelta(hours=1), timedelta(days=1))


def test_event_time_and_field_value() -> None:
    assert event_time({"@timestamp": "2026-12-01T12:00:00Z"}) == END
    with pytest.raises(AnalyticsError, match="invalid"):
        event_time({})
    with pytest.raises(AnalyticsError, match="no time zone"):
        event_time({"@timestamp": "2026-12-01T12:00:00"})
    assert field_value({"a": {"b": 1}}, "a.b") == 1
    assert field_value({"a": 1}, "a.b") is None
    assert field_value({"a": {}}, "a.b") is None


def test_new_destination_raises_one_finding() -> None:
    events = [
        _connect(END - timedelta(days=2)),
        _connect(END - timedelta(minutes=30), domain="API.example.com"),
        _connect(END - timedelta(minutes=20), domain="evil.example.net"),
        _connect(END - timedelta(minutes=10), domain="evil.example.net"),
        _connect(END - timedelta(minutes=5), domain=None, ip="198.51.100.9"),
        _connect(END + timedelta(minutes=5), domain="later.example.org"),
        _connect(END - timedelta(days=60), domain="old.example.org"),
    ]
    findings = run_first_seen(EX003, events, WINDOWS)
    assert [(f.key, f.value) for f in findings] == [
        (("fs",), "evil.example.net"),
        (("fs",), "198.51.100.9"),
    ]


def test_events_without_subject_are_ignored() -> None:
    no_server = _connect(END - timedelta(minutes=5))
    del no_server["agent"]
    other = _connect(END - timedelta(minutes=5)) | {"event": {"category": "file"}}
    assert run_first_seen(EX003, [no_server, other], WINDOWS) == []


def test_description_change_fires_once_when_it_happens() -> None:
    events = [
        _listed(END - timedelta(days=3), "aaa"),
        _listed(END - timedelta(minutes=40), "aaa"),
        _listed(END - timedelta(minutes=30), "bbb"),
        _listed(END - timedelta(minutes=20), "bbb"),
        _listed(END - timedelta(minutes=10), "aaa", tool="write"),
    ]
    (finding,) = run_first_seen(MCP001, events, WINDOWS)
    assert finding.value == "bbb"
    assert finding.previous == "aaa"
    as_json = finding.to_json()
    assert as_json["key"] == {"mcp.server": "fs", "mcp.tool_name": "read"}
    assert as_json["@timestamp"] == "2026-12-01T11:30:00Z"
    assert as_json["level"] == "high"


def test_change_back_to_original_is_not_a_finding() -> None:
    events = [
        _listed(END - timedelta(days=3), "aaa"),
        _listed(END - timedelta(days=2), "bbb"),
        _listed(END - timedelta(minutes=10), "aaa"),
    ]
    assert run_first_seen(MCP001, events, WINDOWS) == []


class FakeSearch:
    """Serves pages of hits and records the request bodies."""

    def __init__(self, pages: list[list[dict[str, Any]]]) -> None:
        """Serve ``pages`` in order, then empty pages."""
        self.pages = pages
        self.bodies: list[dict[str, Any]] = []

    def __call__(
        self, method: str, url: str, body: bytes | None, _headers: Mapping[str, str]
    ) -> Response:
        """Answer one search."""
        assert method == "POST"
        assert url.endswith("/agentwatch-events-*/_search?ignore_unavailable=true")
        self.bodies.append(json.loads(body or b"{}"))
        hits = self.pages.pop(0) if self.pages else []
        return Response(200, json.dumps({"hits": {"hits": hits}}).encode())


def _hits(count: int, start: int = 0) -> list[dict[str, Any]]:
    return [{"_source": {"n": start + i}, "sort": [start + i, str(i)]} for i in range(count)]


def test_search_events_pages_with_search_after() -> None:
    fake = FakeSearch([_hits(2), _hits(1, start=2)])
    client = ApiClient("https://os:9200", "admin", SecretStr("p"), fake)
    events = list(search_events(client, EX003, WINDOWS))
    assert [e["n"] for e in events] == [0, 1, 2]
    assert "search_after" not in fake.bodies[0]
    assert fake.bodies[1]["search_after"] == [1, "1"]
    filters = fake.bodies[0]["query"]["bool"]["filter"]
    assert {"term": {"event.action": "connect"}} in filters
    assert {"exists": {"field": "agent.mcp_server"}} in filters
    assert filters[2]["range"]["@timestamp"]["lte"] == END.isoformat()


def test_search_events_bounds_the_result() -> None:
    fake = FakeSearch([_hits(3)])
    client = ApiClient("https://os:9200", "admin", SecretStr("p"), fake)
    with pytest.raises(AnalyticsError, match="more than 2 events"):
        list(search_events(client, EX003, WINDOWS, max_events=2))


def test_finding_is_a_value() -> None:
    finding = Finding("AW-EX-003", END, ("fs",), "x", None, {})
    assert finding.to_json()["previous"] is None
