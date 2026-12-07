"""Agent-root and MCP-server signatures, loaded from YAML.

The lineage engine needs to answer two questions about a process: *is this an
AI agent's root process?* and *is this an MCP server launched by an agent?*
Both are answered by signatures in a YAML file (default:
``agentwatch/data/lineage.yaml``) so a new agent or launcher needs no code
change.

Matching works on **command layers** rather than on the raw executable,
because agents and MCP servers are usually scripts run by an interpreter. For
``/usr/bin/env node /opt/homebrew/bin/npx -y @scope/server-x`` the kernel
reports the executable as ``env``, yet what matters is ``npx`` and its
arguments. :func:`command_layers` peels interpreters off the front of the
argument vector and yields one layer per command name:

====== ========================================
name   args
====== ========================================
env    node /opt/homebrew/bin/npx -y @scope/server-x
node   /opt/homebrew/bin/npx -y @scope/server-x
npx    -y @scope/server-x
====== ========================================

A signature rule matches when one layer satisfies all of its conditions.
"""

import re
from dataclasses import dataclass
from enum import StrEnum
from functools import cached_property
from importlib.resources import files
from pathlib import Path, PurePosixPath
from typing import Annotated, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    field_validator,
    model_validator,
)

from agentwatch.fileio import FileInputError, load_yaml_mapping
from agentwatch.telemetry import ProcessImage

MAX_LAYERS = 8
"""Most interpreter layers peeled off one argument vector (bounds hostile argv)."""

HOME_DIRECTORY_REGEX = r"(?:/Users/[^/]+|/home/[^/]+|/root|/var/root)"
"""What a leading ``~`` in a sensitive-path pattern matches (macOS and Linux homes)."""

NonEmptyPattern = Annotated[str, StringConstraints(min_length=1)]

SignatureName = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]*$")]


class SignatureError(Exception):
    """Raised when a signature file is missing, malformed or has a bad regex."""


def default_signatures_path() -> Path:
    """Return the path of the signature file shipped inside the package.

    Returns:
        Path to ``agentwatch/data/lineage.yaml``.
    """
    return Path(str(files("agentwatch") / "data" / "lineage.yaml"))


def _check_regex(value: str) -> str:
    try:
        re.compile(value)
    except re.error as exc:
        msg = f"invalid regular expression {value!r}: {exc}"
        raise ValueError(msg) from exc
    return value


def glob_to_regex(pattern: str) -> str:
    """Translate a sensitive-path glob into a regular expression.

    ``*`` matches any run of characters including ``/``, ``?`` matches one
    character, and a leading ``~/`` matches any user's home directory on macOS
    or Linux (:data:`HOME_DIRECTORY_REGEX`). Everything else is literal.

    Args:
        pattern: For example ``~/.aws/credentials`` or ``*/.env``.

    Returns:
        A regex intended for :meth:`re.Pattern.fullmatch`.

    Example:
        >>> bool(re.fullmatch(glob_to_regex("~/.ssh/*"), "/Users/a/.ssh/id_ed25519"))
        True
    """
    prefix = ""
    if pattern.startswith("~/"):
        prefix, pattern = HOME_DIRECTORY_REGEX, pattern[1:]
    body = "".join(
        ".*" if char == "*" else "." if char == "?" else re.escape(char) for char in pattern
    )
    return f"(?:{prefix}{body})"


def _compile(pattern: str | None) -> re.Pattern[str] | None:
    return None if pattern is None else re.compile(pattern)


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class Matcher(_Model):
    """Conditions on one command layer; every condition given must hold.

    Attributes:
        command: Exact base name of the layer's command, e.g. ``claude``.
        command_regex: Regex that must fully match the layer's command name.
        arg_regex: Regex searched in each of the layer's arguments; one hit
            is enough.
        executable_regex: Regex searched in the process's executable path.
    """

    command: str | None = None
    command_regex: str | None = None
    arg_regex: str | None = None
    executable_regex: str | None = None

    @field_validator("command_regex", "arg_regex", "executable_regex")
    @classmethod
    def _valid_regex(cls, value: str | None) -> str | None:
        return None if value is None else _check_regex(value)

    @model_validator(mode="after")
    def _not_empty(self) -> Self:
        if not any((self.command, self.command_regex, self.arg_regex, self.executable_regex)):
            msg = "a matcher needs at least one condition"
            raise ValueError(msg)
        return self

    @cached_property
    def _patterns(self) -> tuple[re.Pattern[str] | None, ...]:
        return (
            _compile(self.command_regex),
            _compile(self.arg_regex),
            _compile(self.executable_regex),
        )

    def match(self, image: ProcessImage, layers: list["CommandLayer"]) -> "CommandLayer | None":
        """Return the first layer of ``image`` that satisfies every condition.

        Args:
            image: The process being tested.
            layers: Its command layers, from :func:`command_layers`.

        Returns:
            The matching layer, or ``None``.
        """
        command_re, arg_re, executable_re = self._patterns
        if executable_re is not None and not executable_re.search(image.executable):
            return None
        for layer in layers:
            if self.command is not None and layer.name != self.command:
                continue
            if command_re is not None and not command_re.fullmatch(layer.name):
                continue
            if arg_re is not None and not any(arg_re.search(arg) for arg in layer.args):
                continue
            return layer
        return None


class AgentSignature(_Model):
    """How to recognise one agent's root process."""

    name: SignatureName
    description: str = ""
    match: list[Matcher] = Field(min_length=1)


class McpNameFrom(StrEnum):
    """Where an MCP server's name comes from once its launcher matched."""

    FIRST_ARG = "first_arg"
    """The first non-option argument after the command, e.g. the npx package."""
    COMMAND = "command"
    """The command name itself, e.g. ``github-mcp-server``."""
    OPTION = "option"
    """The value of the option named by ``option``, e.g. mcp-tap's ``--name``."""


class McpSignature(_Model):
    """How to recognise an MCP server started under an agent.

    Attributes:
        description: Free text for the docs.
        match: Which processes are MCP servers.
        name_from: Where the server's name comes from.
        option: The option whose value names the server; required when
            ``name_from`` is ``option`` and not allowed otherwise.
    """

    description: str = ""
    match: Matcher
    name_from: McpNameFrom = McpNameFrom.FIRST_ARG
    option: str | None = Field(default=None, pattern=r"^--?[A-Za-z0-9][A-Za-z0-9-]*$")

    @model_validator(mode="after")
    def _option_matches_name_from(self) -> Self:
        if (self.name_from is McpNameFrom.OPTION) != (self.option is not None):
            msg = "'option' is required with name_from: option and not allowed otherwise"
            raise ValueError(msg)
        return self


class Signatures(_Model):
    """The whole signature file.

    Attributes:
        interpreters: Regexes (full match) for commands that run another
            command named by their first non-option argument.
        agents: Agent root signatures; the first match wins.
        mcp_servers: MCP server signatures; the first match wins.
        quiet_processes: Processes whose own events are dropped unless they
            touch a sensitive path (their descendants are unaffected).
        sensitive_paths: Glob patterns (see :func:`glob_to_regex`) for files
            whose events are kept even without an agent.
    """

    interpreters: list[str] = Field(default_factory=list)
    agents: list[AgentSignature] = Field(min_length=1)
    mcp_servers: list[McpSignature] = Field(default_factory=list)
    quiet_processes: list[Matcher] = Field(default_factory=list)
    sensitive_paths: list[NonEmptyPattern] = Field(default_factory=list)

    @field_validator("interpreters")
    @classmethod
    def _valid_interpreters(cls, value: list[str]) -> list[str]:
        return [_check_regex(pattern) for pattern in value]

    @model_validator(mode="after")
    def _unique_agents(self) -> Self:
        names = [agent.name for agent in self.agents]
        duplicates = sorted({name for name in names if names.count(name) > 1})
        if duplicates:
            msg = f"duplicate agent signature names: {', '.join(duplicates)}"
            raise ValueError(msg)
        return self

    @cached_property
    def _interpreter_re(self) -> re.Pattern[str] | None:
        if not self.interpreters:
            return None
        return re.compile("|".join(f"(?:{pattern})" for pattern in self.interpreters))

    @cached_property
    def _sensitive_re(self) -> re.Pattern[str] | None:
        if not self.sensitive_paths:
            return None
        return re.compile("|".join(glob_to_regex(p) for p in self.sensitive_paths))

    def is_sensitive(self, path: str) -> bool:
        """Whether ``path`` matches one of the ``sensitive_paths`` patterns.

        Args:
            path: Absolute file path.

        Returns:
            True on a match.
        """
        pattern = self._sensitive_re
        return pattern is not None and pattern.fullmatch(path) is not None

    def is_interpreter(self, name: str) -> bool:
        """Whether ``name`` is an interpreter whose first argument names a command.

        Args:
            name: A command base name such as ``node`` or ``python3.12``.

        Returns:
            True if one of the ``interpreters`` patterns fully matches.
        """
        pattern = self._interpreter_re
        return pattern is not None and pattern.fullmatch(name) is not None


@dataclass(frozen=True, slots=True)
class CommandLayer:
    """One command and the arguments that follow it in the argument vector."""

    name: str
    args: tuple[str, ...]

    def first_operand(self) -> str | None:
        """Return the first argument that is not an option (``-x``) or ``VAR=value``."""
        return next((arg for arg in self.args if not _is_option(arg)), None)


_ENV_ASSIGNMENT = re.compile(r"[A-Za-z_]\w*=(?!=)")


def _is_option(arg: str) -> bool:
    """An option (``-x``, ``--flag``) or an ``env`` assignment (``NAME=value``)."""
    return arg.startswith("-") or _ENV_ASSIGNMENT.match(arg) is not None


def _basename(value: str) -> str:
    return PurePosixPath(value).name or value


def command_layers(image: ProcessImage, signatures: Signatures) -> list[CommandLayer]:
    """Split a process's argument vector into command layers.

    The first layer is the executable itself with ``argv[1:]``. While the
    current layer is an interpreter, its first non-option argument becomes the
    next layer, up to :data:`MAX_LAYERS`. ``argv[0]`` is also offered as a
    layer when its base name differs from the executable's, because a program
    started through a symlink (``claude`` pointing at a versioned binary)
    keeps the name it was invoked by there.

    Args:
        image: The process.
        signatures: Supplies the interpreter list.

    Returns:
        At least one layer.
    """
    args = image.args or (image.executable,)
    layers = [CommandLayer(image.name, args[1:])]
    argv0 = _basename(args[0])
    if argv0 != image.name:
        layers.append(CommandLayer(argv0, args[1:]))
    peel = any(signatures.is_interpreter(layer.name) for layer in layers)
    rest = args[1:]
    while peel and len(layers) < MAX_LAYERS:
        index = next((i for i, arg in enumerate(rest) if not _is_option(arg)), None)
        if index is None:
            break
        name = _basename(rest[index])
        rest = rest[index + 1 :]
        layers.append(CommandLayer(name, rest))
        peel = signatures.is_interpreter(name)
    return layers


def mcp_server_name(layer: CommandLayer, signature: McpSignature) -> str | None:
    """Derive an MCP server's display name from the layer its signature matched.

    Package specifiers lose a trailing version: ``@scope/pkg@1.2.3`` becomes
    ``@scope/pkg`` and ``pkg==1.0`` becomes ``pkg``.

    Args:
        layer: The matching command layer.
        signature: The signature that matched.

    Returns:
        The name, or ``None`` if the launcher has no operand to name it by.
    """
    if signature.name_from is McpNameFrom.COMMAND:
        return layer.name
    if signature.option is not None:
        return option_value(layer.args, signature.option)
    operand = layer.first_operand()
    if operand is None:
        return None
    return _strip_version(operand)


def option_value(args: tuple[str, ...], option: str) -> str | None:
    """Return the value of ``option`` in ``args`` (``--name x`` or ``--name=x``).

    Scanning stops at ``--``, after which arguments belong to another command.

    Args:
        args: A layer's arguments.
        option: The option, e.g. ``--name``.

    Returns:
        The first value given, or ``None``.
    """
    for index, arg in enumerate(args):
        if arg == "--":
            return None
        if arg == option and index + 1 < len(args):
            return args[index + 1] or None
        if arg.startswith(option + "="):
            return arg[len(option) + 1 :] or None
    return None


def _strip_version(spec: str) -> str:
    spec = spec.split("==", 1)[0]
    at = spec.rfind("@")
    return spec[:at] if at > 0 else spec


def load_signatures(path: Path) -> Signatures:
    """Load and validate a signature file.

    Args:
        path: YAML file (see ``agentwatch/data/lineage.yaml`` for the format).

    Returns:
        The validated signatures.

    Raises:
        SignatureError: If the file cannot be read or fails validation.
    """
    try:
        data = load_yaml_mapping(path)
        return Signatures.model_validate(data)
    except FileInputError as exc:
        raise SignatureError(str(exc)) from exc
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(str(p) for p in err['loc']) or '<root>'}: {err['msg']}"
            for err in exc.errors()
        )
        msg = f"{path}: invalid signature file: {problems}"
        raise SignatureError(msg) from exc
