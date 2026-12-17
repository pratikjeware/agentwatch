"""The ``agentwatch hook`` commands and a fast entry point for the hook logger.

Claude Code runs ``agentwatch hook claude-code`` for every hook event, so
its start-up time is paid on every tool call. The full command line imports
every command group, including the Sigma toolchain and the attack lab
(about 0.45 s); the hook needs a fraction of that. :func:`main` is the
``agentwatch`` console script: for ``agentwatch hook claude-code ...`` it
runs :data:`hook_only_app`, which holds only the global options and the
``hook`` group, and for anything else it loads the full
:data:`agentwatch.cli.app`. Both apps share the same command objects, so
the command and its options are defined once.
"""

import json
import logging
import os
import socket
import sys
from pathlib import Path
from typing import Annotated

import typer

from agentwatch.eventlog import EventLogError, default_path
from agentwatch.fileio import FileInputError
from agentwatch.hooklog import (
    SETTINGS_PLACEHOLDER,
    HookEnvironment,
    HookError,
    current_user,
    hook_settings,
    host_os,
    log_hook,
)
from agentwatch.logconfig import JsonFormatter, LogFormat, configure_logging
from agentwatch.schema import Host
from agentwatch.signatures import SignatureError, default_signatures_path, load_signatures
from agentwatch.snapshot import process_chain
from agentwatch.sources.fields import SourceFormatError

logger = logging.getLogger("agentwatch.cli")

HOOK_ARGV = ("hook", "claude-code")
"""Arguments that select the fast path (exactly these first, no global options before them)."""


def global_options(
    log_format: Annotated[
        LogFormat, typer.Option("--log-format", help="Diagnostic log format.")
    ] = LogFormat.TEXT,
    verbose: Annotated[bool, typer.Option("--verbose", "-v", help="Log debug detail.")] = False,
) -> None:
    """Configure logging for every sub-command.

    Example:
        agentwatch --log-format json backlog validate
    """
    configure_logging(log_format, logging.DEBUG if verbose else logging.INFO, sys.stderr)


hook_app = typer.Typer(help="Log agent hook events (run by the agent).", no_args_is_help=True)

SignaturesOption = Annotated[
    Path | None,
    typer.Option(
        "--signatures", help="Lineage signature YAML (default: built-in).", dir_okay=False
    ),
]


def current_host() -> Host:
    """This machine as the event ``host`` object."""
    return Host(name=socket.gethostname(), os=host_os())


def add_error_log(path: Path) -> None:
    """Also write agentwatch log records to ``path`` as JSON lines (created ``0600``)."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600))
    handler = logging.FileHandler(path, encoding="utf-8")
    handler.setFormatter(JsonFormatter())
    handler.setLevel(logging.WARNING)
    logging.getLogger("agentwatch").addHandler(handler)


@hook_app.command("claude-code")
def hook_claude_code(
    out: Annotated[
        Path | None,
        typer.Option(
            "--out", help="Hook log to append to.", show_default="~/.agentwatch/hooks.ndjson"
        ),
    ] = None,
    errors: Annotated[
        Path | None,
        typer.Option(
            "--errors",
            help="Where to also record failures, since Claude Code may not show them.",
            show_default="~/.agentwatch/hook-errors.ndjson",
        ),
    ] = None,
    signatures: SignaturesOption = None,
) -> None:
    """Log one Claude Code hook event (stdin) as an AgentWatch event.

    Claude Code runs this for each hook in hooks/settings.example.json. It
    never blocks the agent: failures are logged (stderr and --errors) and
    the exit code stays 0. It reads no .env file or AGENTWATCH_* variable,
    so a repository cannot redirect its log.

    Example:
        echo '{"hook_event_name":"SessionStart","session_id":"s1","cwd":"/tmp"}' \
            | agentwatch hook claude-code --out /tmp/hooks.ndjson
    """
    out = out or default_path("hooks.ndjson")
    try:
        add_error_log(errors or default_path("hook-errors.ndjson"))
    except OSError as exc:
        logger.warning("cannot open the hook error log: %s", exc.strerror)
    try:
        environment = HookEnvironment(
            signatures=load_signatures(signatures or default_signatures_path()),
            host=current_host(),
            user=current_user(),
            chain=lambda: process_chain(os.getpid()),
        )
        event = log_hook(sys.stdin.buffer, out, environment)
    except (HookError, SourceFormatError, EventLogError, SignatureError, FileInputError) as exc:
        # Exit 0 on purpose: a detector must never block the agent (README M2, ADR 0011).
        logger.error("hook event not logged: %s", exc)
        return
    logger.debug("hook event logged", extra={"action": event.event.action})


@hook_app.command("settings")
def hook_settings_command(
    placeholder: Annotated[
        bool,
        typer.Option(
            "--placeholder",
            help=f"Use {SETTINGS_PLACEHOLDER} instead of this installation's path.",
        ),
    ] = False,
) -> None:
    """Print the Claude Code settings that register the hook logger.

    Merge the printed "hooks" object into ~/.claude/settings.json (all
    projects) or a project's .claude/settings.json. The command path is this
    installation's agentwatch executable.

    Example:
        agentwatch hook settings > /tmp/agentwatch-hooks.json
    """
    executable = SETTINGS_PLACEHOLDER if placeholder else str(Path(sys.argv[0]).resolve())
    typer.echo(json.dumps(hook_settings(executable), indent=2))


hook_only_app = typer.Typer(no_args_is_help=True, add_completion=False)
"""The global options and the ``hook`` group only (see the module docstring)."""
hook_only_app.callback()(global_options)
hook_only_app.add_typer(hook_app, name="hook")


def main() -> None:
    """Run ``agentwatch``: the hook-only app for a hook event, else the full CLI."""
    if tuple(sys.argv[1:3]) == HOOK_ARGV:
        hook_only_app(prog_name="agentwatch")
    else:
        # Deferred on purpose: importing the full CLI is what the hook path avoids.
        from agentwatch.cli import app  # noqa: PLC0415 -- see the module docstring (issue #45)

        app(prog_name="agentwatch")
