"""Seed the process table from the processes already running.

An agent session usually starts long before the collector does. Without a
snapshot the lineage engine only learns a process from its first event, and
an event from ``ls`` whose ``claude`` ancestor started earlier cannot be
attributed. ``agentwatch collect --snapshot`` reads the live process list with
``psutil`` once at start-up.

Processes the collector may not inspect (other users' processes when it runs
unprivileged, or processes that exit while being read) are skipped and
counted; the count is logged so a thin snapshot is visible.
"""

import logging
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime

import psutil

from agentwatch.telemetry import ProcessImage

logger = logging.getLogger(__name__)

_ATTRS = ["pid", "ppid", "create_time", "exe", "cmdline", "uids"]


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
