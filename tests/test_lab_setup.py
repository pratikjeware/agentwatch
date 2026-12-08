"""Lab setup calls against a fake OpenSearch and Dashboards (agentwatch.lab.setup)."""

import json
from collections.abc import Callable, Mapping

import pytest
from pydantic import SecretStr

from agentwatch.lab.client import ApiClient, LabHttpError, Response
from agentwatch.lab.setup import (
    DEADLETTER_TEMPLATE,
    LabSetupError,
    check_cluster,
    import_saved_objects,
    index_counts,
    multipart_file,
    non_strict_indices,
    put_index_templates,
    set_default_index_pattern,
)

Route = Callable[[bytes | None, Mapping[str, str]], Response]


class Router:
    """Answers requests from a (method, path) table."""

    def __init__(self, routes: dict[tuple[str, str], Route | object]) -> None:
        """Use ``routes``: a handler or a JSON answer per (method, path)."""
        self.routes = routes
        self.seen: list[tuple[str, str, bytes | None]] = []

    def __call__(
        self, method: str, url: str, body: bytes | None, headers: Mapping[str, str]
    ) -> Response:
        """Route one request."""
        path = url.removeprefix("https://os:9200").removeprefix("http://localhost:5601")
        self.seen.append((method, path, body))
        handler = self.routes[(method, path)]
        if callable(handler):
            return handler(body, headers)
        return Response(200, json.dumps(handler).encode())


def _client(router: Router, base: str = "https://os:9200") -> ApiClient:
    return ApiClient(base, "admin", SecretStr("p"), router, {"osd-xsrf": "true"})


def test_check_cluster() -> None:
    assert check_cluster(_client(Router({("GET", "/_cluster/health"): {"status": "green"}})))
    red = Router({("GET", "/_cluster/health"): {"status": "red"}})
    with pytest.raises(LabSetupError, match="red"):
        check_cluster(_client(red))


def test_put_index_templates() -> None:
    router = Router({
        ("PUT", "/_index_template/agentwatch-events"): {"acknowledged": True},
        ("PUT", "/_index_template/agentwatch-deadletter"): {"acknowledged": True},
    })  # fmt: skip
    put_index_templates(_client(router), {"index_patterns": ["agentwatch-events-*"]})
    assert json.loads(router.seen[1][2] or b"") == DEADLETTER_TEMPLATE


def test_non_strict_indices() -> None:
    path = "/agentwatch-events-*/_mapping?allow_no_indices=true"
    router = Router({
        ("GET", path): {
            "agentwatch-events-2026.12.08": {"mappings": {"dynamic": "strict"}},
            "agentwatch-events-2026.12.01": {"mappings": {"properties": {}}},
        }
    })  # fmt: skip
    assert non_strict_indices(_client(router)) == ["agentwatch-events-2026.12.01"]


def test_multipart_file() -> None:
    body, content_type = multipart_file("file", "a.ndjson", b"{}\n")
    boundary = content_type.split("boundary=")[1]
    assert body.startswith(f"--{boundary}\r\n".encode())
    assert body.endswith(f"\r\n--{boundary}--\r\n".encode())
    assert b'name="file"; filename="a.ndjson"' in body
    assert b"\r\n\r\n{}\n\r\n" in body


def _import_route(answer: dict[str, object]) -> Route:
    def handle(body: bytes | None, headers: Mapping[str, str]) -> Response:
        assert headers["osd-xsrf"] == "true"
        assert headers["Content-Type"].startswith("multipart/form-data; boundary=")
        assert body is not None
        assert b"objects" in body
        return Response(200, json.dumps(answer).encode())

    return handle


def test_import_saved_objects() -> None:
    key = ("POST", "/api/saved_objects/_import?overwrite=true")
    router = Router({key: _import_route({"success": True, "successCount": 13})})
    result = import_saved_objects(_client(router, "http://localhost:5601"), b"objects")
    assert result.imported == 13
    failing = Router({key: _import_route({"success": False, "errors": [{"id": "x"}]})})
    with pytest.raises(LabSetupError, match="import failed"):
        import_saved_objects(_client(failing, "http://localhost:5601"), b"objects")


def test_set_default_index_pattern() -> None:
    router = Router({("POST", "/api/opensearch-dashboards/settings"): {"settings": {}}})
    set_default_index_pattern(_client(router, "http://localhost:5601"))
    assert json.loads(router.seen[0][2] or b"") == {
        "changes": {"defaultIndex": "agentwatch-events"}
    }


def test_index_counts() -> None:
    path = "/_cat/indices/agentwatch-*?format=json&h=index,docs.count&expand_wildcards=open"
    rows = [{"index": "b", "docs.count": "2"}, {"index": "a", "docs.count": None}]
    assert index_counts(_client(Router({("GET", path): rows}))) == {"a": 0, "b": 2}
    with pytest.raises(LabHttpError, match="unexpected"):
        index_counts(_client(Router({("GET", path): {"error": "x"}})))
