"""A minimal stdio MCP server for testing mcp-tap (standard library only).

It speaks both MCP generations: it answers the stateless 2026-07-28
``server/discover`` and the legacy ``initialize`` handshake, lists one tool,
``echo``, and runs it. Setting ``ECHO_DESCRIPTION`` changes the tool's
description, which simulates a rug pull between two sessions.

This server is part of the test suite and safe to run on the host: it reads
JSON-RPC from stdin, writes JSON-RPC to stdout and touches nothing else.
"""

import json
import os
import sys
from typing import Any

SERVER_INFO = {"name": "echo-server", "version": "1.0.0"}
META = {"io.modelcontextprotocol/serverInfo": SERVER_INFO}


def tool() -> dict[str, Any]:
    return {
        "name": "echo",
        "description": os.environ.get("ECHO_DESCRIPTION", "Echo the given text back."),
        "inputSchema": {
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "required": ["text"],
        },
    }


def result(method: str, params: dict[str, Any]) -> dict[str, Any] | None:
    if method == "server/discover":
        return {
            "resultType": "complete",
            "supportedVersions": ["2026-07-28"],
            "capabilities": {"tools": {}},
            "ttlMs": 3600000,
            "cacheScope": "public",
            "_meta": META,
        }
    if method == "initialize":
        return {
            "protocolVersion": params.get("protocolVersion", "2025-11-25"),
            "capabilities": {"tools": {}},
            "serverInfo": SERVER_INFO,
        }
    if method == "tools/list":
        return {"resultType": "complete", "tools": [tool()], "_meta": META}
    if method == "tools/call":
        text = str(params.get("arguments", {}).get("text", ""))
        return {
            "resultType": "complete",
            "content": [{"type": "text", "text": text}],
            "isError": False,
            "_meta": META,
        }
    return None


def main() -> None:
    for line in sys.stdin:
        if not line.strip():
            continue
        message = json.loads(line)
        if "id" not in message:
            continue  # notification
        method = message.get("method", "")
        answer = result(method, message.get("params") or {})
        if answer is None:
            reply = {
                "jsonrpc": "2.0",
                "id": message["id"],
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }
        else:
            reply = {"jsonrpc": "2.0", "id": message["id"], "result": answer}
        sys.stdout.write(json.dumps(reply) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
