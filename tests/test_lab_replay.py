"""Replay of event files into OpenSearch (agentwatch.lab.replay)."""

import hashlib
import json
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import SecretStr

from agentwatch.lab import replay as replay_module
from agentwatch.lab.client import ApiClient, Response
from agentwatch.lab.replay import (
    Document,
    ReplayError,
    ReplayReport,
    bulk_batches,
    bulk_body,
    document_id,
    format_timestamp,
    index_for,
    load_files,
    parse_timestamp,
    rebase,
    record_bulk_response,
    replay,
    to_documents,
)
from agentwatch.validate import load_validator
from tests.conftest import REPO_ROOT

VALIDATOR = load_validator(REPO_ROOT / "schema/agentwatch_event.schema.json")
HOOKS = REPO_ROOT / "examples/claude-hooks-session.ndjson"
DATES = {"@timestamp", "process.start"}


def test_index_for_uses_utc_date() -> None:
    assert index_for("2026-12-07T23:30:00Z") == "agentwatch-events-2026.12.07"
    assert index_for("2026-12-08T01:00:00+05:30") == "agentwatch-events-2026.12.07"


def test_document_id_is_sha256_of_line() -> None:
    line = '{"a":"é"}'
    assert document_id(line) == hashlib.sha256(line.encode()).hexdigest()


def test_parse_timestamp_errors() -> None:
    with pytest.raises(ReplayError, match="not an RFC 3339"):
        parse_timestamp("yesterday")
    with pytest.raises(ReplayError, match="without a timezone"):
        parse_timestamp("2026-12-07T10:00:00")


def test_format_timestamp_matches_collector_style() -> None:
    moment = datetime(2026, 12, 7, 12, 0, 0, 5, tzinfo=UTC)
    assert format_timestamp(moment) == "2026-12-07T12:00:00.000005Z"


def test_load_files_keeps_files_apart(tmp_path: Path) -> None:
    copy = tmp_path / "copy.ndjson"
    copy.write_text(HOOKS.read_text(encoding="utf-8").replace("\n", "\r\n") + "\n\n", "utf-8")
    groups = load_files([HOOKS, copy], VALIDATOR)
    assert len(groups) == 2
    assert groups[0] == groups[1]
    assert len(groups[0]) == 9


def test_load_files_refuses_invalid_lines(tmp_path: Path) -> None:
    bad = tmp_path / "bad.ndjson"
    bad.write_text('not json\n{"@timestamp": "x"}\n', encoding="utf-8")
    with pytest.raises(ReplayError, match=r"2 invalid event line\(s\), nothing was sent"):
        load_files([HOOKS, bad], VALIDATOR)


def test_rebase_moves_newest_to_now_and_keeps_gaps() -> None:
    lines = load_files([HOOKS], VALIDATOR)[0]
    now = datetime(2030, 1, 1, tzinfo=UTC)
    shifted = rebase(lines, DATES, now)
    before = [parse_timestamp(json.loads(line)["@timestamp"]) for line in lines]
    after = [parse_timestamp(json.loads(line)["@timestamp"]) for line in shifted]
    assert max(after) == now
    assert [b - before[0] for b in before] == [a - after[0] for a in after]
    first = json.loads(shifted[0])
    original = json.loads(lines[0])
    start_delta = parse_timestamp(first["process"]["start"]) - parse_timestamp(
        original["process"]["start"]
    )
    assert start_delta == now - max(before)
    assert list(first) == list(original)  # key order kept


def test_rebase_ignores_missing_and_non_string_dates() -> None:
    line = json.dumps({"@timestamp": "2026-01-01T00:00:00Z", "process": None})
    now = datetime(2026, 1, 2, tzinfo=UTC)
    assert json.loads(rebase([line], DATES, now)[0])["@timestamp"] == "2026-01-02T00:00:00.000000Z"
    assert rebase([], DATES, now) == []


def test_to_documents() -> None:
    line = json.dumps({"@timestamp": "2026-12-07T12:00:00Z"})
    (document,) = to_documents([line])
    assert document == Document("agentwatch-events-2026.12.07", document_id(line), line)


def _docs(count: int, size: int = 10) -> list[Document]:
    return [Document("i", str(n), "x" * size) for n in range(count)]


def test_bulk_batches_by_count(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(replay_module, "MAX_BULK_DOCS", 2)
    assert [len(b) for b in bulk_batches(_docs(5))] == [2, 2, 1]


def test_bulk_batches_by_size(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(replay_module, "MAX_BULK_BYTES", 500)
    assert [len(b) for b in bulk_batches(_docs(3, size=200))] == [1, 1, 1]
    assert list(bulk_batches([])) == []


def test_bulk_body_format() -> None:
    body = bulk_body([Document("idx", "abc", '{"a":1}')]).decode()
    assert body == '{"index":{"_index":"idx","_id":"abc"}}\n{"a":1}\n'


def test_record_bulk_response_counts_and_limits_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(replay_module, "MAX_REPORTED_ERRORS", 1)
    report = ReplayReport()
    record_bulk_response(
        {
            "items": [
                {"index": {"_index": "i", "_id": "1", "status": 201}},
                {"index": {"_index": "i", "_id": "2", "error": {"reason": "strict mapping"}}},
                {"index": {"_index": "i", "_id": "3", "error": "plain"}},
            ]
        },
        report,
    )
    assert (report.indexed, report.failed) == (1, 2)
    assert report.errors == ["i/2: strict mapping"]


class BulkTransport:
    """Accepts every document of a _bulk request."""

    def __init__(self) -> None:
        """Start with no requests."""
        self.urls: list[str] = []

    def __call__(
        self, method: str, url: str, body: bytes | None, headers: Mapping[str, str]
    ) -> Response:
        """Answer one _bulk request."""
        assert method == "POST"
        assert headers["Content-Type"] == "application/x-ndjson"
        self.urls.append(url)
        lines = (body or b"").decode().splitlines()
        items = [{"index": json.loads(action)["index"]} for action in lines[::2]]
        return Response(200, json.dumps({"errors": False, "items": items}).encode())


def test_replay_sends_waits_and_reports() -> None:
    transport = BulkTransport()
    client = ApiClient("https://localhost:9200", "w", SecretStr("p"), transport)
    lines = load_files([HOOKS], VALIDATOR)[0]
    report = replay(to_documents(lines), client)
    assert (report.sent, report.indexed, report.failed) == (9, 9, 0)
    assert report.indices == {"agentwatch-events-2026.12.07"}
    assert transport.urls == ["https://localhost:9200/_bulk?refresh=wait_for"]
