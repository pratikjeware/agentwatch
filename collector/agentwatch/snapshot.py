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

**Start times on Linux.** psutil adds a process's start (clock ticks since
boot, from ``/proc/<pid>/stat``) to the boot time in ``/proc/stat``, which is
a whole number of seconds. Its start times are therefore up to a second
early, by an amount fixed per boot, so they disagree with a sensor that
timestamps the fork itself (Tetragon, the lab's strace) by more than the
lineage engine's tolerance, and the two sides derive different
``agent.session_id`` values for one agent. :func:`start_correction` measures
the boot time to the microsecond (``CLOCK_REALTIME`` minus
``CLOCK_BOOTTIME``) and the snapshot adds the difference (ADR 0021).
"""

import logging
import sys
import time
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


def start_correction() -> float:
    """Seconds to add to a psutil start time to make it precise.

    Returns:
        On Linux, the precise boot time minus psutil's whole-second boot time
        (between 0 and 1); elsewhere 0, since macOS reports start times in
        microseconds.
    """
    if sys.platform != "linux":
        return 0.0
    precise_boot = time.time() - time.clock_gettime(time.CLOCK_BOOTTIME)
    return precise_boot - psutil.boot_time()


def _image(info: dict[str, object], correction: float = 0.0) -> ProcessImage | None:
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
        start_time=datetime.fromtimestamp(created + correction, tz=UTC),
        executable=executable,
        ppid=ppid if isinstance(ppid, int) else None,
        args=args,
        uid=getattr(uids, "effective", None),
    )


def images_from(
    infos: Iterable[dict[str, object]], stats: SnapshotStats, correction: float = 0.0
) -> Iterator[ProcessImage]:
    """Convert ``psutil`` info dicts into process images.

    Args:
        infos: Dicts with the keys in ``_ATTRS``; values the caller could not
            read are ``None``.
        stats: Updated with seen and skipped counts.
        correction: Seconds added to each start time (:func:`start_correction`).

    Yields:
        One image per readable process.
    """
    for info in infos:
        stats.seen += 1
        image = _image(info, correction)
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
    images = list(images_from(infos, stats, start_correction()))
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
    correction = start_correction()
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
        images.append(_image(info, correction))
        proc = parent
    return [image for image in images if image is not None]
