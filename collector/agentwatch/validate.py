"""Validate NDJSON event files against the committed JSON Schema.

The collector's own output is valid by construction (it is built from the
pydantic models), so this checker exists for everything else that claims to
produce AgentWatch events: hand-written rule test logs (M4), the M2 hook
logger and mcp-tap, and files from other machines. It uses ``jsonschema``
against ``schema/agentwatch_event.schema.json``, independently of the models,
so drift between the two is caught too.
"""

import json
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker
from jsonschema.exceptions import SchemaError, best_match

from agentwatch.fileio import FileInputError, read_text_bounded

MAX_EVENT_FILE_BYTES = 256 * 1024 * 1024
"""Largest event file accepted for validation."""


class SchemaFileError(Exception):
    """Raised when the schema file is missing, unreadable or not a valid schema."""


@dataclass
class ValidationReport:
    """Outcome of validating one event file.

    Attributes:
        events: Non-blank lines checked.
        problems: ``"line N: message"`` strings, one per failing line.
    """

    events: int = 0
    problems: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        """True when every line is a valid event."""
        return not self.problems


def _is_rfc3339(instance: object) -> bool:
    """Check ``date-time`` values: an ISO 8601 timestamp with a timezone.

    ``jsonschema`` checks this format only when an optional third-party
    package is installed; doing it here keeps the check unconditional.
    """
    if not isinstance(instance, str):
        return True  # format only constrains strings; "type" handles the rest
    try:
        moment = datetime.fromisoformat(instance)
    except ValueError:
        return False
    return "T" in instance and moment.tzinfo is not None


def _format_checker() -> FormatChecker:
    checker = FormatChecker()
    checker.checks("date-time")(_is_rfc3339)
    return checker


def load_validator(schema_path: Path) -> Draft202012Validator:
    """Load a JSON Schema file and build a validator with format checking.

    Args:
        schema_path: Path to ``agentwatch_event.schema.json``.

    Returns:
        A draft 2020-12 validator.

    Raises:
        SchemaFileError: If the file cannot be read or is not a valid schema.
    """
    try:
        schema: Any = json.loads(read_text_bounded(schema_path))
        Draft202012Validator.check_schema(schema)
    except (FileInputError, json.JSONDecodeError, SchemaError) as exc:
        msg = f"{schema_path}: unusable schema: {exc}"
        raise SchemaFileError(msg) from exc
    return Draft202012Validator(schema, format_checker=_format_checker())


def validate_lines(lines: Iterable[str], validator: Draft202012Validator) -> ValidationReport:
    """Validate NDJSON lines, collecting one problem per bad line.

    Args:
        lines: Event lines; blank lines are skipped.
        validator: From :func:`load_validator`.

    Returns:
        The report.
    """
    report = ValidationReport()
    for number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        report.events += 1
        try:
            instance = json.loads(line)
        except json.JSONDecodeError as exc:
            report.problems.append(f"line {number}: invalid JSON: {exc.msg}")
            continue
        error = best_match(validator.iter_errors(instance))
        if error is not None:
            where = "/".join(str(part) for part in error.absolute_path) or "<event>"
            report.problems.append(f"line {number}: {where}: {error.message}")
    return report


def validate_file(path: Path, validator: Draft202012Validator) -> ValidationReport:
    """Validate one NDJSON file.

    Args:
        path: Event file.
        validator: From :func:`load_validator`.

    Returns:
        The report.

    Raises:
        FileInputError: If the file is missing, too large or not UTF-8.
    """
    return validate_lines(read_text_bounded(path, MAX_EVENT_FILE_BYTES).splitlines(), validator)
