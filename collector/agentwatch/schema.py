"""The AgentWatch common event schema, version 1 (README section 7).

Every telemetry source (``eslogger``, Tetragon, the attack lab's strace sensor,
the Claude Code hook logger and mcp-tap) is normalised into :class:`AgentWatchEvent`. Field names
follow the Elastic Common Schema (ECS) where one exists, so that Sigma rules
convert to OpenSearch, Splunk and Kusto with simple field mappings.

The pydantic models are the single source of truth. The JSON Schema in
``schema/agentwatch_event.schema.json`` is generated from them with
``agentwatch schema export`` and checked for drift in CI, so downstream tools
that cannot import Python (Vector, the Sigma test harness) validate against the
same contract.
"""

import json
from enum import StrEnum
from typing import Annotated, Any

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints

SCHEMA_ID = "https://github.com/pratikjeware/agentwatch/schema/agentwatch_event.schema.json"
SCHEMA_VERSION = "1"

NonEmpty = Annotated[str, StringConstraints(min_length=1)]
Port = Annotated[int, Field(ge=0, le=65535)]
Pid = Annotated[int, Field(ge=0)]
AgentName = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]*$")]
Action = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]*$")]


class _Model(BaseModel):
    """Base for schema models: immutable, unknown keys rejected."""

    model_config = ConfigDict(frozen=True, extra="forbid")


class EventCategory(StrEnum):
    """What kind of activity an event describes (``event.category``)."""

    PROCESS = "process"
    FILE = "file"
    NETWORK = "network"
    AGENT_TOOL = "agent_tool"
    AGENT_SESSION = "agent_session"
    MCP = "mcp"


class EventSource(StrEnum):
    """The telemetry source that produced an event (``event.source``)."""

    ESLOGGER = "eslogger"
    TETRAGON = "tetragon"
    STRACE = "strace"
    CLAUDE_HOOKS = "claude_hooks"
    MCP_TAP = "mcp_tap"
    OSQUERY = "osquery"


class HostOS(StrEnum):
    """Operating system family of the endpoint (``host.os``)."""

    MACOS = "macos"
    LINUX = "linux"


class Outcome(StrEnum):
    """Whether the action the event describes succeeded (``event.outcome``, as in ECS)."""

    SUCCESS = "success"
    FAILURE = "failure"


class McpDirection(StrEnum):
    """Which way an MCP message travelled through mcp-tap (``mcp.direction``)."""

    CLIENT_TO_SERVER = "client_to_server"
    SERVER_TO_CLIENT = "server_to_client"


class FileOperation(StrEnum):
    """What happened to a file (``file.operation``).

    ``open`` is used when the source reports an open without saying whether it
    was for reading or writing (Tetragon's ``security_file_open``).
    """

    OPEN = "open"
    READ = "read"
    WRITE = "write"
    CREATE = "create"
    RENAME = "rename"
    DELETE = "delete"


class EventInfo(_Model):
    """The ``event`` object: category, action and source."""

    category: EventCategory
    action: Action = Field(
        description="Verb, e.g. exec, open, write, create, rename, unlink, connect, tool_call."
    )
    source: EventSource
    outcome: Outcome | None = Field(
        default=None, description="Result of a tool call or MCP request, when known."
    )
    reason: str | None = Field(
        default=None,
        description="Why the event happened, e.g. a session start source (startup, resume) "
        "or a session end reason.",
    )


class Host(_Model):
    """The ``host`` object."""

    name: NonEmpty
    os: HostOS


class User(_Model):
    """The ``user`` object: the effective user of the acting process."""

    id: int | None = Field(default=None, ge=0, description="Numeric user id (euid).")
    name: str | None = None


class CodeSignature(_Model):
    """The ``process.code_signature`` object (macOS only)."""

    signing_id: str | None = None
    team_id: str | None = None


class ParentProcess(_Model):
    """The ``process.parent`` object."""

    pid: Pid
    name: str | None = None
    executable: str | None = None


class Process(_Model):
    """The ``process`` object: the process that performed the action."""

    pid: Pid
    ppid: Pid | None = None
    name: NonEmpty
    executable: NonEmpty
    args: list[str] | None = Field(
        default=None, description="Argument vector including argv[0]; null if not observed."
    )
    command_line: str | None = None
    start: AwareDatetime | None = Field(default=None, description="Process start time.")
    working_directory: str | None = Field(
        default=None, description="Current directory (agent hook events: the session's cwd)."
    )
    parent: ParentProcess | None = None
    code_signature: CodeSignature | None = None


class File(_Model):
    """The ``file`` object."""

    path: NonEmpty
    operation: FileOperation
    target_path: str | None = Field(default=None, description="Destination path of a rename.")


class Destination(_Model):
    """The ``destination`` object of a network connection."""

    ip: str | None = None
    port: Port | None = None
    domain: str | None = None


class Agent(_Model):
    """The ``agent`` object added by lineage tagging (README section 4).

    Present when the acting process descends from a known AI agent root.
    """

    name: AgentName = Field(description="Agent signature name, e.g. claude_code, cursor, aider.")
    session_id: NonEmpty = Field(description="Identifier of the agent root process instance.")
    depth: int = Field(ge=0, description="Process hops from the agent root (root itself is 0).")
    root_pid: Pid
    mcp_server: str | None = Field(
        default=None, description="Name of the MCP server the process belongs to, if any."
    )
    conversation_id: str | None = Field(
        default=None,
        description="The agent's own session identifier (Claude Code's session_id), which "
        "changes on /clear while session_id (the root process instance) does not.",
    )
    model: str | None = Field(default=None, description="Model the agent reported at start.")
    permission_mode: str | None = Field(
        default=None, description="Agent permission mode, e.g. default, plan, bypassPermissions."
    )


class Tool(_Model):
    """The ``tool`` object: an agent tool call (hook logger) or an MCP ``tools/call`` (mcp-tap).

    String values in ``input`` are redacted and truncated (see
    :mod:`agentwatch.redact`).
    """

    name: NonEmpty
    input: dict[str, Any] | None = None
    response_excerpt: str | None = Field(
        default=None, description="Start of the tool's response or error, redacted."
    )
    use_id: str | None = Field(
        default=None, description="Identifier that pairs a tool call with its result."
    )
    duration_ms: float | None = Field(default=None, ge=0, description="Tool run time.")


class McpServerInfo(_Model):
    """The ``mcp.server_info`` object: identity the server reports about itself (untrusted)."""

    name: str | None = None
    version: str | None = None


class Mcp(_Model):
    """The ``mcp`` object: an MCP JSON-RPC message (mcp-tap) or MCP tool call (hook logger)."""

    method: NonEmpty
    server: str | None = Field(
        default=None, description="Server name from the agent's config (mcp-tap --name)."
    )
    tool_name: str | None = None
    description_hash: str | None = Field(
        default=None, description="SHA-256 (hex) of a listed tool's description."
    )
    definition_hash: str | None = Field(
        default=None, description="SHA-256 (hex) of a listed tool's whole canonical definition."
    )
    first_description_hash: str | None = Field(
        default=None, description="description_hash when this server and tool were first seen."
    )
    description_changed: bool | None = Field(
        default=None, description="Description differs from the first one seen (rug pull)."
    )
    definition_changed: bool | None = Field(
        default=None, description="Definition differs from the first one seen."
    )
    tool_description: str | None = Field(
        default=None, description="A listed tool's description, redacted and truncated."
    )
    direction: McpDirection | None = None
    id: str | None = Field(default=None, description="JSON-RPC id, as a string.")
    protocol_version: str | None = Field(
        default=None, description="MCP protocol version the client sent or the server chose."
    )
    server_info: McpServerInfo | None = None
    error_code: int | None = Field(default=None, description="JSON-RPC error code.")


class AgentWatchEvent(_Model):
    """One normalised AgentWatch event (schema version 1)."""

    model_config = ConfigDict(frozen=True, extra="forbid", populate_by_name=True)

    timestamp: AwareDatetime = Field(alias="@timestamp")
    event: EventInfo
    host: Host
    user: User | None = None
    process: Process | None = None
    file: File | None = None
    destination: Destination | None = None
    agent: Agent | None = None
    tool: Tool | None = None
    mcp: Mcp | None = None
    message: str | None = Field(
        default=None, description="Free text, e.g. a submitted prompt (redacted, truncated)."
    )

    def to_json(self) -> str:
        """Serialise to one compact NDJSON line (without the newline).

        ``None`` fields are omitted so that the output stays small and Sigma
        "field exists" checks behave as expected.

        Returns:
            The event as compact JSON.
        """
        return self.model_dump_json(by_alias=True, exclude_none=True)


def json_schema() -> dict[str, Any]:
    """Build the JSON Schema document for :class:`AgentWatchEvent`.

    Returns:
        A draft 2020-12 JSON Schema with a stable ``$id``.
    """
    schema = AgentWatchEvent.model_json_schema(by_alias=True, mode="serialization")
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": SCHEMA_ID,
        "title": "AgentWatch event",
        "description": f"AgentWatch common event schema, version {SCHEMA_VERSION}.",
        **{key: value for key, value in schema.items() if key != "title"},
    }


def render_json_schema() -> str:
    """Render :func:`json_schema` as the committed file's exact text.

    Returns:
        Pretty-printed JSON with a trailing newline.
    """
    return json.dumps(json_schema(), indent=2, sort_keys=True) + "\n"
