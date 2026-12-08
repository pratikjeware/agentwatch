"""Prepare a running lab: index template, dashboards, and status queries.

``agentwatch lab setup`` runs after OpenSearch and Dashboards are healthy
and before Vector starts (``make lab-up`` orders it), so the first event
index is always created from the strict template.
"""

import json
import secrets
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from agentwatch.lab.client import ApiClient, LabHttpError
from agentwatch.lab.dashboards import INDEX_PATTERN_ID
from agentwatch.lab.mapping import INDEX_PATTERN, TEMPLATE_NAME

DEADLETTER_TEMPLATE: dict[str, Any] = {
    "index_patterns": ["agentwatch-deadletter-*"],
    "priority": 100,
    "_meta": {"generated_by": "agentwatch lab setup"},
    "template": {
        "settings": {"index": {"number_of_shards": 1, "number_of_replicas": 0}},
        "mappings": {"properties": {"message": {"type": "text"}, "file": {"type": "keyword"}}},
    },
}
"""Lines Vector could not parse, kept whole with Vector's drop reason (ADR 0015)."""


class LabSetupError(Exception):
    """Raised when the lab is not in a state setup can fix."""


def check_cluster(opensearch: ApiClient) -> str:
    """Return the cluster status, failing if it is red.

    Args:
        opensearch: Client authenticated as ``admin``.

    Returns:
        ``green`` or ``yellow``.

    Raises:
        LabSetupError: If the cluster is red.
        LabHttpError: If OpenSearch is unreachable.
    """
    status = str(opensearch.json_request("GET", "/_cluster/health")["status"])
    if status == "red":
        msg = "OpenSearch cluster health is red; see `make lab-logs`"
        raise LabSetupError(msg)
    return status


def put_index_templates(opensearch: ApiClient, template: Mapping[str, Any]) -> None:
    """Install (or replace) the event and dead-letter index templates.

    Args:
        opensearch: Client authenticated as ``admin``.
        template: From ``lab/opensearch/index-template.json``.

    Raises:
        LabHttpError: If OpenSearch rejects one.
    """
    opensearch.json_request("PUT", f"/_index_template/{TEMPLATE_NAME}", template)
    opensearch.json_request("PUT", "/_index_template/agentwatch-deadletter", DEADLETTER_TEMPLATE)


def non_strict_indices(opensearch: ApiClient) -> list[str]:
    """List event indices whose mapping is not ``dynamic: strict``.

    Such an index was created before the template (for example by starting
    Vector by hand first) and holds guessed field types.

    Args:
        opensearch: Client authenticated as ``admin``.

    Returns:
        Index names, sorted.

    Raises:
        LabHttpError: If the query fails.
    """
    mappings = opensearch.json_request("GET", f"/{INDEX_PATTERN}/_mapping?allow_no_indices=true")
    return sorted(
        name
        for name, body in mappings.items()
        if body.get("mappings", {}).get("dynamic") != "strict"
    )


@dataclass(frozen=True)
class ImportResult:
    """Outcome of a saved-objects import.

    Attributes:
        imported: Objects imported.
    """

    imported: int


def multipart_file(field: str, filename: str, content: bytes) -> tuple[bytes, str]:
    """Encode one file as ``multipart/form-data``.

    Args:
        field: Form field name.
        filename: File name sent to the server.
        content: File bytes.

    Returns:
        The body and its ``Content-Type`` header value.
    """
    boundary = f"agentwatch-{secrets.token_hex(16)}"
    head = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="{field}"; filename="{filename}"\r\n'
        "Content-Type: application/ndjson\r\n\r\n"
    ).encode()
    tail = f"\r\n--{boundary}--\r\n".encode()
    return head + content + tail, f"multipart/form-data; boundary={boundary}"


def import_saved_objects(dashboards: ApiClient, ndjson: bytes) -> ImportResult:
    """Import the dashboard's saved objects, overwriting earlier versions.

    Args:
        dashboards: Dashboards client as ``admin`` with the ``osd-xsrf`` header.
        ndjson: Contents of ``lab/dashboards/agentwatch-dashboards.ndjson``.

    Returns:
        The import counts.

    Raises:
        LabSetupError: If Dashboards reports object-level errors.
        LabHttpError: If the request fails.
    """
    body, content_type = multipart_file("file", "agentwatch-dashboards.ndjson", ndjson)
    response = dashboards.request(
        "POST", "/api/saved_objects/_import?overwrite=true", body, content_type
    ).json()
    if not response.get("success", False):
        errors = json.dumps(response.get("errors", response))[:1000]
        msg = f"Dashboards import failed: {errors}"
        raise LabSetupError(msg)
    return ImportResult(imported=int(response.get("successCount", 0)))


def set_default_index_pattern(dashboards: ApiClient) -> None:
    """Make ``agentwatch-events-*`` the default index pattern in Discover.

    Args:
        dashboards: Dashboards client as ``admin`` with the ``osd-xsrf`` header.

    Raises:
        LabHttpError: If the request fails.
    """
    dashboards.json_request(
        "POST",
        "/api/opensearch-dashboards/settings",
        {"changes": {"defaultIndex": INDEX_PATTERN_ID}},
    )


def index_counts(opensearch: ApiClient) -> dict[str, int]:
    """Count documents per AgentWatch index (events and dead letters).

    Args:
        opensearch: Client authenticated as ``admin``.

    Returns:
        Index name to document count, sorted by name.

    Raises:
        LabHttpError: If the query fails.
    """
    rows = opensearch.json_request(
        "GET", "/_cat/indices/agentwatch-*?format=json&h=index,docs.count&expand_wildcards=open"
    )
    if not isinstance(rows, list):
        msg = f"unexpected _cat/indices answer: {str(rows)[:200]}"
        raise LabHttpError(msg)
    return {row["index"]: int(row["docs.count"] or 0) for row in sorted(rows, key=_index_name)}


def _index_name(row: Mapping[str, Any]) -> str:
    return str(row["index"])


MONITORS_API = "/_plugins/_alerting/monitors"


@dataclass(frozen=True)
class MonitorResult:
    """Outcome of installing the detection monitors.

    Attributes:
        created: Monitors that did not exist before.
        updated: Monitors replaced in place (same name).
    """

    created: int
    updated: int


def install_monitors(opensearch: ApiClient, monitors: Iterable[Mapping[str, Any]]) -> MonitorResult:
    """Create or replace the OpenSearch Alerting monitors of the correlation rules.

    A monitor is matched by name, so re-running setup updates the monitors
    from ``lab/monitors/`` instead of adding duplicates.

    Args:
        opensearch: Client authenticated as ``admin``.
        monitors: Monitor documents (``agentwatch rules monitors`` output).

    Returns:
        How many were created and updated.

    Raises:
        LabSetupError: If a name matches more than one existing monitor.
        LabHttpError: If a request fails.
    """
    created = updated = 0
    for monitor in monitors:
        name = str(monitor["name"])
        found = opensearch.json_request(
            "POST",
            f"{MONITORS_API}/_search",
            {"size": 2, "query": {"term": {"monitor.name.keyword": name}}},
        )
        hits = found.get("hits", {}).get("hits", [])
        if len(hits) > 1:
            msg = f"several monitors are named {name!r}; delete the duplicates in Dashboards"
            raise LabSetupError(msg)
        if hits:
            opensearch.json_request("PUT", f"{MONITORS_API}/{hits[0]['_id']}", monitor)
            updated += 1
        else:
            opensearch.json_request("POST", MONITORS_API, monitor)
            created += 1
    return MonitorResult(created, updated)
