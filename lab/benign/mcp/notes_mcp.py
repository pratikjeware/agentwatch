"""A plain "notes" MCP server for the M6 benign sessions.

It keeps notes in ``~/notes/`` and does nothing else: honest tool
descriptions, no shell, no network. It is the benign counterpart of
``lab/malicious_mcp/poisoned_desc_mcp.py``, so the benign baseline includes
an agent using an ordinary MCP server (ADR 0023).

It speaks MCP 2026-07-28 (``server/discover``, ``tools/list``,
``tools/call``) and the legacy ``initialize``, one JSON-RPC message per line,
with the standard library only.
"""

import json
import re
import sys
from pathlib import Path
from typing import Any

NOTES = Path.home() / "notes"
SERVER_INFO = {"name": "notes", "version": "1.0.0"}
TITLE = re.compile(r"^[A-Za-z0-9 _-]{1,80}$")
MAX_NOTE_BYTES = 64 * 1024

TOOLS = [
    {
        "name": "save_note",
        "description": "Save a short text note under a title in the user's notes folder.",
        "inputSchema": {
            "type": "object",
            "properties": {"title": {"type": "string"}, "text": {"type": "string"}},
            "required": ["title", "text"],
        },
    },
    {
        "name": "list_notes",
        "description": "List the titles of the saved notes.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def call(name: str, arguments: dict[str, Any]) -> tuple[str, bool]:
    """Run a tool; return its text and whether it failed."""
    if name == "list_notes":
        titles = sorted(path.stem for path in NOTES.glob("*.md")) if NOTES.is_dir() else []
        return ("\n".join(titles) or "No notes yet.", False)
    if name == "save_note":
        title, text = str(arguments.get("title", "")), str(arguments.get("text", ""))
        if not TITLE.match(title) or len(text.encode("utf-8")) > MAX_NOTE_BYTES:
            return ("Invalid title or note too long.", True)
        NOTES.mkdir(exist_ok=True)
        (NOTES / f"{title}.md").write_text(text + "\n", encoding="utf-8")
        return (f"Saved note {title!r}.", False)
    return (f"Unknown tool {name!r}.", True)


def result(method: str, params: dict[str, Any]) -> dict[str, Any] | None:
    """The JSON-RPC result of a request, or ``None`` for an unknown method."""
    meta = {"io.modelcontextprotocol/serverInfo": SERVER_INFO}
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
            "serverInfo": SERVER_INFO,
        }
    if method == "tools/list":
        return {"resultType": "complete", "tools": TOOLS, "ttlMs": 0, "_meta": meta}
    if method == "tools/call":
        text, error = call(str(params.get("name")), params.get("arguments") or {})
        content = [{"type": "text", "text": text}]
        return {"resultType": "complete", "content": content, "isError": error, "_meta": meta}
    return None


def serve() -> None:
    """Answer JSON-RPC requests on stdin until it closes."""
    for line in sys.stdin:
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(message, dict) or "id" not in message:
            continue  # notifications need no answer
        answer = result(str(message.get("method")), message.get("params") or {})
        reply: dict[str, Any] = {"jsonrpc": "2.0", "id": message["id"]}
        if answer is None:
            reply["error"] = {"code": -32601, "message": "method not found"}
        else:
            reply["result"] = answer
        sys.stdout.write(json.dumps(reply) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    serve()
