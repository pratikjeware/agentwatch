"""Process snapshot conversion (psutil output is injected, not read live)."""

from collections import namedtuple

from agentwatch.snapshot import SnapshotStats, images_from, take_snapshot

Uids = namedtuple("Uids", "real effective saved")


def info(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "pid": 300,
        "ppid": 200,
        "create_time": 1796479482.25,
        "exe": "/usr/local/bin/claude",
        "cmdline": ["claude", "-p"],
        "uids": Uids(501, 501, 501),
    }
    base.update(overrides)
    return base


def test_images_from_infos() -> None:
    stats = SnapshotStats()
    infos = [
        info(),
        info(pid=301, exe=None, cmdline=["/bin/zsh"]),
        info(pid=302, exe=None, cmdline=None),  # nothing to name it by
        info(pid=None),  # unreadable
        info(pid=303, ppid=None, uids=None, cmdline=[]),
    ]
    images = list(images_from(infos, stats))
    assert [i.pid for i in images] == [300, 301, 303]
    assert images[0].args == ("claude", "-p")
    assert images[0].uid == 501
    assert images[0].start_time.timestamp() == 1796479482.25
    assert images[1].executable == "/bin/zsh"
    assert images[2].ppid is None
    assert images[2].uid is None
    assert images[2].args is None
    assert (stats.seen, stats.skipped) == (5, 2)


def test_take_snapshot_reads_live_processes() -> None:
    images = take_snapshot()
    assert images  # at least the test runner itself
    assert all(image.start_time.tzinfo is not None for image in images)
