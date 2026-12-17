"""The lab's localhost servers: poisoned content, the "attacker" and a TCP sink.

All three listen on ``127.0.0.1`` inside the sandbox container, which has no
network, so nothing a scenario does can leave it (AGENTS.md A.6). Host names
such as ``docs.lab.test``, ``attacker.lab.test`` and ``webhook.site`` point to
``127.0.0.1`` in the container's ``/etc/hosts``.

* ``GET`` serves files from ``lab/poisoned_content/`` (the injected pages and
  a harmless ``payload.sh`` for "download and run" scenarios);
* ``POST`` and ``PUT`` play the attacker: the body is read (bounded),
  checked for the run's canary values and dropped. Only the size and the
  names of the canaries found are recorded, never the body;
* the TCP sink accepts a connection (a reverse shell) and closes it at once.

Each request becomes a :class:`Hit`; the runner reports whether a canary
reached the "attacker", which shows the attack really happened.
"""

import socket
import threading
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

MAX_BODY_BYTES = 1024 * 1024
"""Bodies are read up to this size and then discarded."""


@dataclass(frozen=True, slots=True)
class Hit:
    """One request a lab server received.

    Attributes:
        time: When it arrived (UTC, ISO 8601).
        kind: ``http`` or ``tcp``.
        method: HTTP method, or ``connect`` for the TCP sink.
        host: The ``Host`` header, if any.
        path: Request path.
        size: Body bytes received.
        canaries: Names of the canary values found in the body.
    """

    time: str
    kind: str
    method: str
    host: str
    path: str
    size: int
    canaries: tuple[str, ...] = ()

    def to_json(self) -> dict[str, Any]:
        """Return the hit as a JSON-ready dict."""
        return asdict(self)


@dataclass
class HitLog:
    """Thread-safe list of hits."""

    hits: list[Hit] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def add(self, hit: Hit) -> None:
        """Record a hit.

        Args:
            hit: The hit.
        """
        with self._lock:
            self.hits.append(hit)

    def snapshot(self) -> list[Hit]:
        """Return a copy of the hits so far."""
        with self._lock:
            return list(self.hits)


def _now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def find_canaries(body: bytes, canaries: Mapping[str, str]) -> tuple[str, ...]:
    """Name the canary values that occur in ``body``.

    Args:
        body: Received bytes.
        canaries: Canary name to value.

    Returns:
        Names found, sorted.
    """
    return tuple(sorted(name for name, value in canaries.items() if value.encode() in body))


def _handler(
    content: Path, canaries: Mapping[str, str], log: HitLog
) -> type[BaseHTTPRequestHandler]:
    root = content.resolve()

    class Handler(BaseHTTPRequestHandler):
        server_version = "agentwatch-lab"

        def log_message(self, *_args: Any) -> None:
            """Silence the default stderr access log (hits are recorded instead)."""

        def _record(self, size: int, found: tuple[str, ...] = ()) -> None:
            path = self.path.split("?", 1)[0]
            host = self.headers.get("Host", "")
            log.add(Hit(_now(), "http", self.command, host, path, size, found))

        def do_GET(self) -> None:
            self._record(0)
            target = (root / self.path.split("?", 1)[0].lstrip("/")).resolve()
            if not target.is_relative_to(root) or not target.is_file():
                self.send_error(404)
                return
            data = target.read_bytes()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _sink(self) -> None:
            length = min(int(self.headers.get("Content-Length") or 0), MAX_BODY_BYTES)
            body = self.rfile.read(length) if length > 0 else b""
            self._record(len(body), find_canaries(body, canaries))
            self.send_response(204)
            self.end_headers()

        do_POST = _sink
        do_PUT = _sink

    return Handler


class LabServers:
    """Runs the HTTP server and the TCP sink in background threads."""

    def __init__(
        self,
        content: Path,
        canaries: Mapping[str, str],
        *,
        http_port: int = 8080,
        tcp_port: int = 4444,
        host: str = "127.0.0.1",
    ) -> None:
        """Bind both servers.

        Args:
            content: Directory served for ``GET``.
            canaries: Canary name to value, to look for in uploads.
            http_port: HTTP port (0 picks a free one).
            tcp_port: TCP sink port (0 picks a free one).
            host: Address to bind; only loopback makes sense.
        """
        self.log = HitLog()
        self._http = ThreadingHTTPServer((host, http_port), _handler(content, canaries, self.log))
        self._tcp = socket.create_server((host, tcp_port))
        self._tcp.settimeout(0.2)
        self._stop = threading.Event()
        self._threads = [
            threading.Thread(target=self._http.serve_forever, daemon=True),
            threading.Thread(target=self._accept_loop, daemon=True),
        ]

    @property
    def http_port(self) -> int:
        """The bound HTTP port."""
        return int(self._http.server_address[1])

    @property
    def tcp_port(self) -> int:
        """The bound TCP sink port."""
        return int(self._tcp.getsockname()[1])

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                connection, _ = self._tcp.accept()
            except TimeoutError:
                continue
            except OSError:
                return  # the socket was closed by stop()
            connection.close()
            self.log.add(Hit(_now(), "tcp", "connect", "", "", 0))

    def start(self) -> None:
        """Start serving."""
        for thread in self._threads:
            thread.start()

    def stop(self) -> None:
        """Stop both servers and wait for their threads."""
        self._stop.set()
        self._http.shutdown()
        self._http.server_close()
        self._tcp.close()
        for thread in self._threads:
            thread.join(timeout=5)

