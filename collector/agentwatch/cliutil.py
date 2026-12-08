"""Helpers shared by the command groups of the CLI.

:mod:`agentwatch.cli` and :mod:`agentwatch.lab.cli` both use the ``--check``
option for generated files and turn expected domain errors into one log line
and exit code 1.
"""

import logging
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated

import typer

logger = logging.getLogger("agentwatch.cli")

CheckOption = Annotated[
    bool,
    typer.Option("--check", help="Fail if the output file differs instead of writing it."),
]


@contextmanager
def fail_on(errors: tuple[type[Exception], ...]) -> Iterator[None]:
    """Turn the given domain errors into a logged message and exit code 1.

    Args:
        errors: Exception types that carry an actionable message.

    Yields:
        Nothing; wraps the command body.

    Raises:
        typer.Exit: With code 1 when one of ``errors`` is raised.
    """
    try:
        yield
    except errors as exc:
        # Semgrep's logging-error-without-handling misreads typer.Exit as propagation;
        # exiting is the handling here. Suppression tracked in issue #1.
        logger.error("%s", exc)  # nosemgrep
        raise typer.Exit(code=1) from exc


def write_or_check(path: Path, content: str, *, check: bool, regenerate: str) -> None:
    """Write a generated file, or with ``check`` fail if it is out of date.

    Args:
        path: Output file.
        content: Expected contents.
        check: Compare instead of writing.
        regenerate: Command to suggest when the file is stale.

    Raises:
        typer.Exit: With code 1 when ``check`` finds a difference.
    """
    if check:
        current = path.read_text(encoding="utf-8") if path.exists() else None
        if current != content:
            logger.error("%s is out of date; run `%s`", path, regenerate)
            raise typer.Exit(code=1)
        logger.info("%s is up to date", path)
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    logger.info("wrote %s", path)
