"""End-to-end checks against a running lab (``make lab-up``), run in CI.

Not part of the unit suite (``norecursedirs`` skips ``tests/e2e``): it needs
Docker and a started lab. Run it with::

    AGENTWATCH_LOG_DIR=/tmp/aw-logs make lab-up
    cp examples/claude-hooks-session.ndjson /tmp/aw-logs/hooks.ndjson
    uv run pytest tests/e2e

It proves the M3 acceptance criterion (events searchable, dashboards
populated) and the lab's security properties: TLS verified with the lab CA,
demo credentials refused, the ingest user write-only, mappings strict.
"""

import json
import os
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from pydantic import SecretStr

from agentwatch.lab.client import ApiClient, LabHttpError, http_transport, tls_context
from agentwatch.lab.init import LabPaths
from agentwatch.lab.replay import document_id, index_for, to_documents
from agentwatch.lab.settings import LabSettings, load_lab_settings

REPO_ROOT = Path(__file__).resolve().parents[2]
PATHS = LabPaths(REPO_ROOT / "lab")
HOOKS = REPO_ROOT / "examples/claude-hooks-session.ndjson"
HOOKS_INDEX = "agentwatch-events-2026.12.07"
HOOKS_QUERY = "event.source:claude_hooks"
VECTOR_DEADLINE_S = 90.0
"""How long Vector may take to ship a file it has just been given."""


@pytest.fixture(scope="module")
def settings() -> LabSettings:
    return load_lab_settings(PATHS.env_file)


def _opensearch(user: str, password: SecretStr) -> ApiClient:
    transport = http_transport(tls_context(PATHS.ca_cert))
    return ApiClient("https://localhost:9200", user, password, transport)


@pytest.fixture(scope="module")
def admin(settings: LabSettings) -> ApiClient:
    return _opensearch("admin", settings.opensearch_admin_password)


@pytest.fixture(scope="module")
def writer(settings: LabSettings) -> ApiClient:
    return _opensearch("agentwatch_writer", settings.agentwatch_writer_password)


def _count(admin: ApiClient, index: str, query: str | None = None) -> int:
    path = f"/{index}/_count?allow_no_indices=true"
    if query is not None:
        path += "&q=" + query
    admin.request("POST", f"/{index}/_refresh?allow_no_indices=true", content_type=None)
    return int(admin.json_request("GET", path)["count"])


def _wait_for(condition: Callable[[], bool]) -> None:
    """Poll an asynchronous pipeline result until a bounded deadline."""
    deadline = time.monotonic() + VECTOR_DEADLINE_S
    while not condition():
        if time.monotonic() > deadline:
            pytest.fail(f"Vector did not deliver within {VECTOR_DEADLINE_S} s")
        time.sleep(2)


def test_vector_ships_the_hook_log(admin: ApiClient) -> None:
    _wait_for(lambda: _count(admin, HOOKS_INDEX, HOOKS_QUERY) >= 9)
    assert _count(admin, HOOKS_INDEX, HOOKS_QUERY) == 9


def test_tool_calls_are_searchable(admin: ApiClient) -> None:
    query = "tool.input.command:%22ls%20docs%2Fmilestones%22%20AND%20event.action:tool_call"
    hits = admin.json_request("GET", f"/{HOOKS_INDEX}/_search?q={query}")["hits"]["hits"]
    assert len(hits) == 1
    source = hits[0]["_source"]
    assert source["tool"]["name"] == "Bash"
    assert source["agent"]["session_id"] == "claude_code-17675-20261207T123854Z"


def test_replay_and_vector_store_each_event_once(writer: ApiClient, admin: ApiClient) -> None:
    lines = [line for line in HOOKS.read_text(encoding="utf-8").splitlines() if line.strip()]
    first = next(iter(to_documents(lines)))
    body = json.dumps({"index": {"_index": first.index, "_id": first.doc_id}}) + "\n"
    writer.request("POST", "/_bulk?refresh=wait_for", (body + first.source + "\n").encode(),
                   "application/x-ndjson")  # fmt: skip
    assert first.doc_id == document_id(lines[0])
    assert first.index == index_for(json.loads(lines[0])["@timestamp"]) == HOOKS_INDEX
    assert _count(admin, HOOKS_INDEX, HOOKS_QUERY) == 9


def test_bad_lines_go_to_the_dead_letter_index(admin: ApiClient) -> None:
    log_dir = Path(os.environ["AGENTWATCH_LOG_DIR"])
    bad = log_dir / "e2e-bad.ndjson"
    bad.write_text('not json at all\n{"no": "timestamp"}\n', encoding="utf-8")
    _wait_for(
        lambda: _count(admin, "agentwatch-deadletter-*", "file:%22/data/e2e-bad.ndjson%22") >= 2
    )


def test_strict_mapping_rejects_unknown_fields(writer: ApiClient) -> None:
    action = json.dumps({"index": {"_index": "agentwatch-events-2026.01.01"}})
    doc = json.dumps({"@timestamp": "2026-01-01T00:00:00Z", "bogus": 1})
    answer: dict[str, Any] = writer.request(
        "POST", "/_bulk", f"{action}\n{doc}\n".encode(), "application/x-ndjson"
    ).json()
    assert answer["errors"] is True
    assert "strict_dynamic_mapping_exception" in json.dumps(answer["items"][0])


def test_writer_cannot_read_or_write_elsewhere(writer: ApiClient) -> None:
    with pytest.raises(LabHttpError, match="HTTP 403"):
        writer.json_request("GET", "/agentwatch-events-*/_search")
    with pytest.raises(LabHttpError, match="HTTP 403"):
        writer.json_request("PUT", "/not-agentwatch/_doc/1", {"x": 1})


@pytest.mark.parametrize(
    ("user", "password"), [("admin", "admin"), ("kibanaserver", "kibanaserver")]
)
def test_demo_credentials_are_refused(user: str, password: str) -> None:
    with pytest.raises(LabHttpError, match="HTTP 401"):
        _opensearch(user, SecretStr(password)).json_request("GET", "/")


def test_dashboard_is_installed(settings: LabSettings) -> None:
    dashboards = ApiClient(
        "http://localhost:5601", "admin", settings.opensearch_admin_password, http_transport(None)
    )
    found = dashboards.json_request("GET", "/api/saved_objects/dashboard/agentwatch-agent-activity")
    assert found["attributes"]["title"] == "Agent activity overview"
    assert len(found["references"]) == 11
