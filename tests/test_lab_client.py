"""HTTP client for the lab (agentwatch.lab.client), including real TLS checks.

The TLS tests make a real lab CA and node certificate with ``openssl`` (the
same code path as ``agentwatch lab init``) and connect to a local TLS server,
so they prove the chain, the key usages and the host names verify.
"""

import base64
import http.server
import json
import ssl
import threading
from collections.abc import Iterator, Mapping
from pathlib import Path

import pytest
from pydantic import SecretStr

from agentwatch.lab import client as client_module
from agentwatch.lab.client import (
    ApiClient,
    LabHttpError,
    Response,
    http_transport,
    is_success,
    tls_context,
)
from agentwatch.lab.init import LabPaths, ensure_certificates


class FakeTransport:
    """Returns canned responses and records requests."""

    def __init__(self, *responses: Response) -> None:
        """Queue ``responses``."""
        self.responses = list(responses)
        self.requests: list[tuple[str, str, bytes | None, dict[str, str]]] = []

    def __call__(
        self, method: str, url: str, body: bytes | None, headers: Mapping[str, str]
    ) -> Response:
        """Record the request and return the next response."""
        self.requests.append((method, url, body, dict(headers)))
        return self.responses.pop(0)


def _client(transport: FakeTransport, **extra: str) -> ApiClient:
    return ApiClient("https://localhost:9200/", "u", SecretStr("p"), transport, extra or None)


def test_basic_auth_json_and_extra_headers() -> None:
    transport = FakeTransport(Response(200, b'{"ok": true}'))
    result = _client(transport, **{"osd-xsrf": "true"}).json_request("PUT", "/x", {"a": 1})
    assert result == {"ok": True}
    method, url, body, headers = transport.requests[0]
    assert (method, url, body) == ("PUT", "https://localhost:9200/x", b'{"a": 1}')
    assert headers["Authorization"] == "Basic " + base64.b64encode(b"u:p").decode()
    assert headers["osd-xsrf"] == "true"
    assert headers["Content-Type"] == "application/json"


def test_error_status_raises_with_excerpt() -> None:
    transport = FakeTransport(Response(403, b"no permissions for [indices:data/write]"))
    with pytest.raises(LabHttpError, match="GET /y: HTTP 403: no permissions"):
        _client(transport).request("GET", "/y", content_type=None)


def test_custom_ok_and_non_json() -> None:
    transport = FakeTransport(Response(404, b"<html>"))
    response = _client(transport).request("GET", "/z", ok=lambda status: status == 404)
    with pytest.raises(LabHttpError, match="not JSON"):
        response.json()


def test_is_success() -> None:
    assert is_success(201)
    assert not is_success(301)
    assert not is_success(199)


@pytest.mark.parametrize(
    "url",
    ["http://example.com/", "ftp://localhost/", "https:///nohost"],
)
def test_refused_urls(url: str) -> None:
    with pytest.raises(LabHttpError):
        http_transport(None)("GET", url, None, {})


def test_missing_ca_file(tmp_path: Path) -> None:
    with pytest.raises(LabHttpError, match="run `agentwatch lab init`"):
        tls_context(tmp_path / "none.pem")


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = json.dumps({"path": self.path}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002 (stdlib signature)
        """Keep test output quiet."""


def _serve(context: ssl.SSLContext | None) -> Iterator[int]:
    server = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    if context is not None:
        server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture(scope="module")
def lab_certs(tmp_path_factory: pytest.TempPathFactory) -> LabPaths:
    paths = LabPaths(tmp_path_factory.mktemp("lab"))
    assert ensure_certificates(paths)
    return paths


@pytest.fixture
def tls_port(lab_certs: LabPaths) -> Iterator[int]:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    certs = lab_certs.certs_dir
    context.load_cert_chain(certs / "node.pem", certs / "node-key.pem")
    yield from _serve(context)


@pytest.mark.parametrize("host", ["localhost", "127.0.0.1"])
def test_https_verifies_lab_ca_and_host_name(lab_certs: LabPaths, tls_port: int, host: str) -> None:
    send = http_transport(tls_context(lab_certs.ca_cert))
    response = send("GET", f"https://{host}:{tls_port}/_cluster/health?x=1", None, {})
    assert response.status == 200
    assert response.json() == {"path": "/_cluster/health?x=1"}


def test_https_rejects_other_ca(tls_port: int, tmp_path: Path) -> None:
    other = LabPaths(tmp_path)
    ensure_certificates(other)
    send = http_transport(tls_context(other.ca_cert))
    with pytest.raises(LabHttpError, match="CERTIFICATE_VERIFY_FAILED"):
        send("GET", f"https://localhost:{tls_port}/", None, {})


@pytest.fixture
def http_port() -> Iterator[int]:
    yield from _serve(None)


def test_plain_http_to_loopback(http_port: int) -> None:
    response = http_transport(None)("GET", f"http://localhost:{http_port}/api/status", None, {})
    assert response.json() == {"path": "/api/status"}


def test_response_size_bound(http_port: int, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(client_module, "MAX_RESPONSE_BYTES", 4)
    with pytest.raises(LabHttpError, match="larger than 4 bytes"):
        http_transport(None)("GET", f"http://localhost:{http_port}/", None, {})


def test_connection_refused() -> None:
    with pytest.raises(LabHttpError, match="GET http://localhost:9/"):
        http_transport(None, timeout=2)("GET", "http://localhost:9/", None, {})
