"""Replay AgentWatch event files into the lab's OpenSearch.

Replay is for demos and tests: it loads finished event files (collector,
hook logger or mcp-tap output) in bulk, with the same index naming and
document ids as the Vector pipeline, so a file that is both replayed and
tailed by Vector is stored once:

* index ``agentwatch-events-YYYY.MM.DD`` from the event's ``@timestamp`` (UTC);
* ``_id`` = SHA-256 of the line as indexed.

Every line is validated against the event JSON Schema before anything is
sent; one invalid line fails the whole replay (nothing half-loaded). With
``rebase``, each file's date fields are shifted by one amount so that its
newest event lands at "now", keeping the gaps between its events; this puts
old example sessions, recorded on different days, inside the dashboards'
default time range together.
"""

import hashlib
import json
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

from agentwatch.fileio import read_text_bounded
from agentwatch.lab.client import ApiClient
from agentwatch.validate import MAX_EVENT_FILE_BYTES, validate_lines

INDEX_PREFIX = "agentwatch-events-"
"""Daily index prefix, shared with ``lab/vector/vector.yaml``."""

MAX_BULK_DOCS = 500
MAX_BULK_BYTES = 5 * 1024 * 1024
"""Bounds on one ``_bulk`` request."""

MAX_REPORTED_ERRORS = 20
"""Per-document errors kept in a :class:`ReplayReport`."""


class ReplayError(Exception):
    """Raised when event files are invalid or OpenSearch rejects documents."""


@dataclass(frozen=True)
class Document:
    """One event ready to index.

    Attributes:
        index: Target index name.
        doc_id: Document ``_id``.
        source: The JSON line sent as the document.
    """

    index: str
    doc_id: str
    source: str


@dataclass
class ReplayReport:
    """Outcome of a replay.

    Attributes:
        sent: Documents sent.
        indexed: Documents OpenSearch accepted.
        errors: First per-document errors, ``"<index>/<id>: <reason>"``.
        failed: Count of rejected documents.
        indices: Index names written to.
    """

    sent: int = 0
    indexed: int = 0
    failed: int = 0
    errors: list[str] = field(default_factory=list)
    indices: set[str] = field(default_factory=set)


def parse_timestamp(value: str) -> datetime:
    """Parse an RFC 3339 timestamp (``Z`` or offset) to an aware datetime.

    Args:
        value: For example ``2026-12-07T12:38:55.002959Z``.

    Returns:
        The moment, in UTC.

    Raises:
        ReplayError: If it is not a timestamp with a timezone.
    """
    try:
        moment = datetime.fromisoformat(value)
    except ValueError as exc:
        msg = f"not an RFC 3339 timestamp: {value!r}"
        raise ReplayError(msg) from exc
    if moment.tzinfo is None:
        msg = f"timestamp without a timezone: {value!r}"
        raise ReplayError(msg)
    return moment.astimezone(UTC)


def format_timestamp(moment: datetime) -> str:
    """Format a datetime the way the collector does: UTC, microseconds, ``Z``.

    Args:
        moment: An aware datetime.

    Returns:
        For example ``2026-12-07T12:38:55.002959Z``.
    """
    return moment.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def index_for(timestamp: str) -> str:
    """Return the daily index for an event timestamp.

    Args:
        timestamp: The event's ``@timestamp``.

    Returns:
        ``agentwatch-events-YYYY.MM.DD`` (UTC date).
    """
    return f"{INDEX_PREFIX}{parse_timestamp(timestamp):%Y.%m.%d}"


def document_id(line: str) -> str:
    """Return the document id for an event line: its SHA-256, hex.

    Matches ``sha2(.message, variant: "SHA-256")`` in the Vector pipeline.

    Args:
        line: The event line without its newline.

    Returns:
        64 lowercase hex characters.
    """
    return hashlib.sha256(line.encode("utf-8")).hexdigest()


def load_files(paths: Sequence[Path], validator: Draft202012Validator) -> list[list[str]]:
    """Read and validate event files; return each file's non-blank lines.

    Args:
        paths: NDJSON event files.
        validator: From :func:`agentwatch.validate.load_validator`.

    Returns:
        One list per file, in order, of event lines without line endings.

    Raises:
        ReplayError: If any line is not a valid event (all problems listed).
        FileInputError: If a file is missing, too large or not UTF-8.
    """
    files: list[list[str]] = []
    problems: list[str] = []
    for path in paths:
        file_lines = [
            line.rstrip("\r")
            for line in read_text_bounded(path, MAX_EVENT_FILE_BYTES).splitlines()
            if line.strip()
        ]
        report = validate_lines(file_lines, validator)
        problems += [f"{path}: {problem}" for problem in report.problems]
        files.append(file_lines)
    if problems:
        shown = "; ".join(problems[:MAX_REPORTED_ERRORS])
        msg = f"{len(problems)} invalid event line(s), nothing was sent: {shown}"
        raise ReplayError(msg)
    return files


def _get_path(event: dict[str, Any], dotted: str) -> tuple[dict[str, Any], str] | None:
    node: Any = event
    *parents, leaf = dotted.split(".")
    for part in parents:
        node = node.get(part) if isinstance(node, dict) else None
    if isinstance(node, dict) and isinstance(node.get(leaf), str):
        return node, leaf
    return None


def rebase(lines: Sequence[str], date_paths: Iterable[str], now: datetime) -> list[str]:
    """Shift every date field so the newest ``@timestamp`` equals ``now``.

    Args:
        lines: Valid event lines.
        date_paths: Dotted paths of date fields (``@timestamp``, ``process.start``).
        now: Target time for the newest event.

    Returns:
        Re-serialised event lines (compact JSON, key order kept).
    """
    events = [json.loads(line) for line in lines]
    if not events:
        return []
    newest = max(parse_timestamp(event["@timestamp"]) for event in events)
    delta: timedelta = now - newest
    paths = sorted(date_paths)
    shifted: list[str] = []
    for event in events:
        for dotted in paths:
            found = _get_path(event, dotted)
            if found is not None:
                parent, leaf = found
                parent[leaf] = format_timestamp(parse_timestamp(parent[leaf]) + delta)
        shifted.append(json.dumps(event, separators=(",", ":"), ensure_ascii=False))
    return shifted


def to_documents(lines: Iterable[str]) -> Iterator[Document]:
    """Turn valid event lines into documents.

    Args:
        lines: Valid event lines.

    Yields:
        One :class:`Document` per line.
    """
    for line in lines:
        timestamp = json.loads(line)["@timestamp"]
        yield Document(index_for(timestamp), document_id(line), line)


def bulk_batches(documents: Iterable[Document]) -> Iterator[list[Document]]:
    """Group documents into ``_bulk`` requests within the count and size bounds.

    Args:
        documents: Documents to send.

    Yields:
        Non-empty batches.
    """
    batch: list[Document] = []
    size = 0
    for document in documents:
        doc_size = len(document.source.encode("utf-8")) + 200
        if batch and (len(batch) >= MAX_BULK_DOCS or size + doc_size > MAX_BULK_BYTES):
            yield batch
            batch, size = [], 0
        batch.append(document)
        size += doc_size
    if batch:
        yield batch


def bulk_body(batch: Sequence[Document]) -> bytes:
    """Encode a batch as a ``_bulk`` NDJSON body (``index`` actions).

    Args:
        batch: Documents.

    Returns:
        The request body, ending with a newline as the API requires.
    """
    parts: list[str] = []
    for document in batch:
        action = {"index": {"_index": document.index, "_id": document.doc_id}}
        parts += [json.dumps(action, separators=(",", ":")), document.source]
    return ("\n".join(parts) + "\n").encode("utf-8")


def record_bulk_response(response: dict[str, Any], report: ReplayReport) -> None:
    """Count accepted and rejected documents from a ``_bulk`` response.

    Args:
        response: Decoded ``_bulk`` response.
        report: Updated in place.
    """
    for item in response.get("items", []):
        result = item.get("index", {})
        error = result.get("error")
        if error is None:
            report.indexed += 1
            continue
        report.failed += 1
        if len(report.errors) < MAX_REPORTED_ERRORS:
            reason = error.get("reason", error) if isinstance(error, dict) else error
            report.errors.append(f"{result.get('_index')}/{result.get('_id')}: {reason}")


def replay(documents: Iterable[Document], client: ApiClient) -> ReplayReport:
    """Send documents with ``_bulk``; each request waits until they are searchable.

    Args:
        documents: From :func:`to_documents`.
        client: OpenSearch client authenticated as ``agentwatch_writer``.

    Returns:
        The report; check ``failed``.

    Raises:
        LabHttpError: If a request fails as a whole.
    """
    report = ReplayReport()
    for batch in bulk_batches(documents):
        report.sent += len(batch)
        report.indices.update(document.index for document in batch)
        response = client.request(
            "POST", "/_bulk?refresh=wait_for", bulk_body(batch), "application/x-ndjson"
        )
        record_bulk_response(response.json(), report)
    return report
