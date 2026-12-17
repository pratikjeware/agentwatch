"""Process snapshots saved to a file, to seed lineage when collecting later.

``agentwatch collect --snapshot`` reads the running processes, which only
works when collection is live. When a sensor capture is collected later (the
attack lab traces a sandbox, then collects the trace outside it), the
processes that were running are gone, so the snapshot is saved with
``agentwatch snapshot --out FILE`` at capture time and loaded with
``agentwatch collect --seed FILE``.

The file is JSON Lines, one process per line::

    {"pid": 7, "ppid": 1, "start_time": "2026-12-17T10:00:00.123456Z",
     "executable": "/usr/bin/python3", "args": ["python3", "agent.py"], "uid": 1000}

Seeding with the snapshot also fixes each process's start time, since the
lineage engine keeps the first start time it learns for a process
(``agent.session_id`` is derived from it): a seeded agent root gets the same
session id in the sensor events as in the hook and mcp-tap events, which
read the same ``/proc`` values.
"""

from collections.abc import Iterable
from datetime import datetime
from pathlib import Path

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, ValidationError

from agentwatch.fileio import DEFAULT_MAX_BYTES, read_text_bounded
from agentwatch.telemetry import ProcessImage


class SeedFileError(Exception):
    """Raised when a seed file cannot be read or holds an invalid line."""


class _SeedProcess(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    pid: int = Field(ge=0)
    ppid: int | None = Field(default=None, ge=0)
    start_time: AwareDatetime
    executable: str = Field(min_length=1)
    args: list[str] | None = None
    uid: int | None = Field(default=None, ge=0)


def dump_images(images: Iterable[ProcessImage]) -> str:
    """Render process images as seed-file text.

    Args:
        images: The processes.

    Returns:
        One JSON object per line, with a trailing newline per line.
    """
    lines = []
    for image in images:
        model = _SeedProcess(
            pid=image.pid,
            ppid=image.ppid,
            start_time=image.start_time,
            executable=image.executable,
            args=list(image.args) if image.args is not None else None,
            uid=image.uid,
        )
        lines.append(model.model_dump_json(exclude_none=True) + "\n")
    return "".join(lines)


def _image(model: _SeedProcess) -> ProcessImage:
    start: datetime = model.start_time
    return ProcessImage(
        pid=model.pid,
        start_time=start,
        executable=model.executable,
        ppid=model.ppid,
        args=tuple(model.args) if model.args is not None else None,
        uid=model.uid,
    )


def load_images(path: Path, max_bytes: int = DEFAULT_MAX_BYTES) -> list[ProcessImage]:
    """Read a seed file.

    Args:
        path: The file.
        max_bytes: Size limit.

    Returns:
        The processes, in file order.

    Raises:
        SeedFileError: If a line is not a valid process.
        agentwatch.fileio.FileInputError: If the file cannot be read or is
            too large.
    """
    images = []
    for number, line in enumerate(read_text_bounded(path, max_bytes).splitlines(), start=1):
        if not line.strip():
            continue
        try:
            images.append(_image(_SeedProcess.model_validate_json(line)))
        except ValidationError as exc:
            msg = f"{path}:{number}: not a seed process: {exc.errors()[0]['msg']}"
            raise SeedFileError(msg) from exc
    return images
