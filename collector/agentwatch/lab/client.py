"""A small HTTP client for the lab's OpenSearch and Dashboards APIs.

Standard library only (``http.client``), so the package gains no HTTP
dependency for a handful of calls. Two rules are enforced here rather than
left to callers:

* HTTPS always verifies the certificate chain against the lab CA and the
  host name; there is no switch to turn verification off (ADR 0014).
* Response bodies are read up to :data:`MAX_RESPONSE_BYTES`, and every
  request has a timeout (AGENTS.md A.6).

The transport is injected (:class:`Transport`) so tests run without a server.
"""

import base64
import http.client
import json
import ssl
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from http import HTTPStatus
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

from pydantic import SecretStr

MAX_RESPONSE_BYTES = 64 * 1024 * 1024
"""Largest response body read (a bulk response for 5 MiB of events is far smaller)."""

DEFAULT_TIMEOUT = 60.0
"""Seconds before a request is abandoned."""


class LabHttpError(Exception):
    """Raised when a lab API is unreachable or answers with an error status."""


@dataclass(frozen=True)
class Response:
    """An HTTP response.

    Attributes:
        status: HTTP status code.
        body: Response body (bounded).
    """

    status: int
    body: bytes

    def json(self) -> Any:
        """Decode the body as JSON.

        Returns:
            The decoded value.

        Raises:
            LabHttpError: If the body is not JSON.
        """
        try:
            return json.loads(self.body)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            msg = f"HTTP {self.status}: response is not JSON: {self.body[:200]!r}"
            raise LabHttpError(msg) from exc


def is_success(status: int) -> bool:
    """True for a 2xx status.

    Args:
        status: HTTP status code.

    Returns:
        Whether the request succeeded.
    """
    return HTTPStatus.OK <= status < HTTPStatus.MULTIPLE_CHOICES


class Transport(Protocol):
    """Sends one request and returns the response."""

    def __call__(
        self, method: str, url: str, body: bytes | None, headers: Mapping[str, str], /
    ) -> Response:
        """Send ``method url`` with ``body`` and ``headers``."""
        ...


def _connection(
    url: str, context: ssl.SSLContext | None, timeout: float
) -> tuple[http.client.HTTPConnection, str]:
    parts = urlsplit(url)
    if parts.hostname is None:
        msg = f"{url}: no host name"
        raise LabHttpError(msg)
    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"
    if parts.scheme == "https":
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(
            parts.hostname, parts.port, timeout=timeout, context=context
        )
    elif parts.scheme == "http" and parts.hostname in {"localhost", "127.0.0.1", "::1"}:
        # Plain HTTP only for Dashboards on loopback (ADR 0014).
        conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=timeout)
    else:
        msg = f"{url}: only https, or http to localhost, is allowed"
        raise LabHttpError(msg)
    return conn, path


def tls_context(ca_file: Path) -> ssl.SSLContext:
    """Build a TLS context that trusts only the lab CA and checks host names.

    Args:
        ca_file: ``lab/.state/certs/root-ca.pem``.

    Returns:
        A client context.

    Raises:
        LabHttpError: If the CA file is missing or not a certificate.
    """
    try:
        return ssl.create_default_context(cafile=str(ca_file))
    except (FileNotFoundError, ssl.SSLError) as exc:
        msg = f"{ca_file}: cannot load the lab CA ({exc}); run `agentwatch lab init`"
        raise LabHttpError(msg) from exc


def http_transport(context: ssl.SSLContext | None, timeout: float = DEFAULT_TIMEOUT) -> Transport:
    """Create a :class:`Transport` over ``http.client``.

    Args:
        context: TLS context for ``https`` URLs, from :func:`tls_context`.
        timeout: Seconds per request.

    Returns:
        The transport.
    """

    def send(method: str, url: str, body: bytes | None, headers: Mapping[str, str]) -> Response:
        conn, path = _connection(url, context, timeout)
        try:
            conn.request(method, path, body=body, headers=dict(headers))
            reply = conn.getresponse()
            data = reply.read(MAX_RESPONSE_BYTES + 1)
        except (OSError, http.client.HTTPException) as exc:
            msg = f"{method} {url}: {exc}"
            raise LabHttpError(msg) from exc
        finally:
            conn.close()
        if len(data) > MAX_RESPONSE_BYTES:
            msg = f"{method} {url}: response larger than {MAX_RESPONSE_BYTES} bytes"
            raise LabHttpError(msg)
        return Response(reply.status, data)

    return send


@dataclass(frozen=True)
class ApiClient:
    """JSON API calls with HTTP basic auth against one base URL.

    Attributes:
        base_url: For example ``https://localhost:9200``.
        user: Basic-auth user.
        password: Basic-auth password.
        transport: From :func:`http_transport`, or a fake in tests.
        extra_headers: Sent with every request (Dashboards needs ``osd-xsrf``).
    """

    base_url: str
    user: str
    password: SecretStr
    transport: Transport
    extra_headers: Mapping[str, str] | None = None

    def _headers(self, content_type: str | None) -> dict[str, str]:
        token = f"{self.user}:{self.password.get_secret_value()}".encode()
        headers = {"Authorization": "Basic " + base64.b64encode(token).decode("ascii")}
        headers.update(self.extra_headers or {})
        if content_type:
            headers["Content-Type"] = content_type
        return headers

    def request(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        content_type: str | None = "application/json",
        ok: Callable[[int], bool] | None = None,
    ) -> Response:
        """Send a request and fail unless ``ok(status)``.

        Args:
            method: HTTP method.
            path: Path and query, starting with ``/``.
            body: Request body.
            content_type: ``Content-Type`` header, or None for none.
            ok: Which statuses count as success; None means 2xx.

        Returns:
            The response.

        Raises:
            LabHttpError: On a transport error or a status ``ok`` rejects.
        """
        url = self.base_url.rstrip("/") + path
        response = self.transport(method, url, body, self._headers(content_type))
        accepted = ok(response.status) if ok else is_success(response.status)
        if not accepted:
            excerpt = response.body[:500].decode("utf-8", errors="replace")
            msg = f"{method} {path}: HTTP {response.status}: {excerpt}"
            raise LabHttpError(msg)
        return response

    def json_request(self, method: str, path: str, document: object | None = None) -> Any:
        """Send JSON (or nothing) and decode a JSON response.

        Args:
            method: HTTP method.
            path: Path and query.
            document: Value to send as the JSON body, if any.

        Returns:
            The decoded response.

        Raises:
            LabHttpError: On failure or a non-JSON response.
        """
        body = None if document is None else json.dumps(document).encode("utf-8")
        return self.request(method, path, body).json()
