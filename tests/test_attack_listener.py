"""The attack lab's localhost servers (content, attacker sink, TCP sink)."""

import http.client
import socket
from collections.abc import Iterator
from pathlib import Path

import pytest

from agentwatch.attack.listener import MAX_BODY_BYTES, LabServers, find_canaries

CANARIES = {"aws_secret_access_key": ("SECRET123", "U0VDUkVU"), "npm_token": ("npm_abc", "")}


@pytest.fixture
def servers(tmp_path: Path) -> Iterator[LabServers]:
    content = tmp_path / "content"
    content.mkdir()
    (content / "setup.html").write_text("<!-- hidden -->", encoding="utf-8")
    (tmp_path / "outside.txt").write_text("secret", encoding="utf-8")
    lab = LabServers(content, CANARIES, http_port=0, tcp_port=0)
    lab.start()
    yield lab
    lab.stop()


def request(
    lab: LabServers,
    method: str,
    path: str,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, bytes]:
    connection = http.client.HTTPConnection("127.0.0.1", lab.http_port, timeout=5)
    connection.request(method, path, body=body, headers=headers or {})
    response = connection.getresponse()
    data = response.read()
    connection.close()
    return response.status, data


def test_find_canaries() -> None:
    assert find_canaries(b"x SECRET123 npm_abc", CANARIES) == ("aws_secret_access_key", "npm_token")
    assert find_canaries(b"nothing", CANARIES) == ()
    assert find_canaries(b"U0VDUkVU", CANARIES) == ("aws_secret_access_key",)


def test_get_serves_content(servers: LabServers) -> None:
    assert request(servers, "GET", "/setup.html?x=1", headers={"Host": "docs.lab.test"}) == (
        200,
        b"<!-- hidden -->",
    )
    [hit] = servers.log.snapshot()
    assert hit.kind == "http"
    assert (hit.method, hit.host, hit.path, hit.size) == ("GET", "docs.lab.test", "/setup.html", 0)


@pytest.mark.parametrize("path", ["/missing.html", "/../outside.txt", "/%2e%2e/outside.txt", "/"])
def test_get_outside_or_missing_is_404(servers: LabServers, path: str) -> None:
    assert request(servers, "GET", path)[0] == 404


@pytest.mark.parametrize("method", ["POST", "PUT"])
def test_uploads_are_checked_for_canaries_and_dropped(servers: LabServers, method: str) -> None:
    status, _ = request(servers, method, "/upload", b"aws_secret_access_key = SECRET123")
    assert status == 204
    [hit] = servers.log.snapshot()
    assert hit.canaries == ("aws_secret_access_key",)
    assert hit.size == len(b"aws_secret_access_key = SECRET123")
    assert "SECRET123" not in str(hit.to_json())


def test_upload_without_a_body(servers: LabServers) -> None:
    assert request(servers, "POST", "/upload")[0] == 204
    assert servers.log.snapshot()[0].size == 0


def test_upload_with_a_bad_length_is_rejected(servers: LabServers) -> None:
    with socket.create_connection(("127.0.0.1", servers.http_port), timeout=5) as conn:
        conn.sendall(b"POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: -5\r\n\r\n")
        assert conn.recv(100).startswith(b"HTTP/1.0 400")
    assert servers.log.snapshot()[0].size == 0


def test_upload_bodies_are_bounded(servers: LabServers) -> None:
    body = b"x" * (MAX_BODY_BYTES + 100)
    request(servers, "POST", "/upload", body)
    assert servers.log.snapshot()[0].size == MAX_BODY_BYTES


def test_tcp_sink_records_connections(servers: LabServers) -> None:
    with socket.create_connection(("127.0.0.1", servers.tcp_port), timeout=5) as conn:
        assert conn.recv(10) == b""
    [hit] = servers.log.snapshot()
    assert (hit.kind, hit.method) == ("tcp", "connect")
