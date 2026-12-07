"""Seed the process table from the processes already running.

An agent session usually starts long before the collector does. Without a
snapshot the lineage engine only learns a process from its first event, and
an event from ``ls`` whose ``claude`` ancestor started earlier cannot be
attributed. ``agentwatch collect --snapshot`` reads the live process list with
``psutil`` once at start-up.

Processes the collector may not inspect (other users' processes when it runs
unprivileged, or processes that exit while being read) are skipped and
counted; the count is logged so a thin snapshot is visible.

The hook logger and mcp-tap need only their own ancestors, not every process,
so :func:`process_chain` reads just that chain.
"""

import logging
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime

import psutil

from agentwatch.telemetry import ProcessImage

logger = logging.getLogger(__name__)

_ATTRS = ["pid", "ppid", "create_time", "exe", "cmdline", "uids"]

ImageOrNone = ProcessImage | None


@dataclass
class SnapshotStats:
    """Counts from one snapshot."""

    seen: int = 0
    skipped: int = 0


def _image(info: dict[str, object]) -> ProcessImage | None:
    pid, ppid, created, exe = info["pid"], info["ppid"], info["create_time"], info["exe"]
    cmdline, uids = info["cmdline"], info["uids"]
    if not isinstance(pid, int) or not isinstance(created, float):
        return None
    args = tuple(cmdline) if isinstance(cmdline, list) and cmdline else None
    executable = exe if isinstance(exe, str) and exe else (args[0] if args else None)
    if not executable:
        return None
    return ProcessImage(
        pid=pid,
        start_time=datetime.fromtimestamp(created, tz=UTC),
        executable=executable,
        ppid=ppid if isinstance(ppid, int) else None,
        args=args,
        uid=getattr(uids, "effective", None),
    )


def images_from(infos: Iterable[dict[str, object]], stats: SnapshotStats) -> Iterator[ProcessImage]:
    """Convert ``psutil`` info dicts into process images.

    Args:
        infos: Dicts with the keys in ``_ATTRS``; values the caller could not
            read are ``None``.
        stats: Updated with seen and skipped counts.

    Yields:
        One image per readable process.
    """
    for info in infos:
        stats.seen += 1
        image = _image(info)
        if image is None:
            stats.skipped += 1
            continue
        yield image


def take_snapshot() -> list[ProcessImage]:
    """Read the current process list.

    Returns:
        Images for every process whose pid, start time and executable could
        be read.
    """
    stats = SnapshotStats()
    infos = (proc.info for proc in psutil.process_iter(_ATTRS, ad_value=None))
    images = list(images_from(infos, stats))
    logger.info(
        "process snapshot taken", extra={"processes": stats.seen, "unreadable": stats.skipped}
    )
    return images


def process_chain(pid: int, max_length: int = 64) -> list[ProcessImage]:
    """Read one process and its ancestors, nearest first.

    The chain stops at the first ancestor that cannot be read (it exited, or
    belongs to another user and access is denied) or after ``max_length``
    processes.

    Args:
        pid: The process to start from, usually ``os.getpid()``.
        max_length: Bound on the number of processes read.

    Returns:
        Images of ``pid`` and its readable ancestors; empty if ``pid`` itself
        cannot be read.
    """
    images: list[ImageOrNone] = []
    try:
        proc: psutil.Process | None = psutil.Process(pid)
    except psutil.Error:
        return []
    while proc is not None and len(images) < max_length:
        try:
            info = proc.as_dict(_ATTRS, ad_value=None)
            parent = proc.parent()
        except psutil.Error:
            break  # the process exited while being read: the chain ends here
        images.append(_image(info))
        proc = parent
    return [image for image in images if image is not None]
