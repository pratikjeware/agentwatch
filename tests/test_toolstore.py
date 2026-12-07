"""First-seen MCP tool definitions."""

import stat
import threading
from datetime import timedelta
from pathlib import Path

import pytest

from agentwatch.toolstore import FirstSeen, ToolStore, ToolStoreError
from tests.m2_helpers import T0


def test_first_definition_is_kept(tmp_path: Path) -> None:
    path = tmp_path / "state" / "tools.sqlite"
    with ToolStore(path) as store:
        first = store.observe("github", "create_issue", "d1", "f1", T0)
        assert first == FirstSeen("d1", "f1", T0.isoformat())
        later = store.observe("github", "create_issue", "d2", "f2", T0 + timedelta(days=1))
        assert later == first
        assert store.observe("other", "create_issue", "d3", "f3", T0).description_hash == "d3"
    with ToolStore(path) as store:  # survives a restart
        assert store.observe("github", "create_issue", "d4", "f4", T0).description_hash == "d1"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_concurrent_taps(tmp_path: Path) -> None:
    path = tmp_path / "tools.sqlite"
    ToolStore(path).close()
    seen: list[str] = []

    def observe(index: int) -> None:
        with ToolStore(path) as store:
            seen.append(store.observe("s", "t", f"d{index}", "f", T0).description_hash)

    threads = [threading.Thread(target=observe, args=(i,)) for i in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(set(seen)) == 1  # every tap agrees on the first definition


def test_unopenable_store(tmp_path: Path) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("", encoding="utf-8")
    with pytest.raises(ToolStoreError, match="cannot open tool store"):
        ToolStore(blocker / "tools.sqlite")


def test_not_a_database(tmp_path: Path) -> None:
    path = tmp_path / "tools.sqlite"
    path.write_bytes(b"this is not sqlite" * 100)
    with pytest.raises(ToolStoreError, match="cannot open tool store"):
        ToolStore(path)


def test_update_failure(tmp_path: Path) -> None:
    store = ToolStore(tmp_path / "tools.sqlite")
    store.close()
    with pytest.raises(ToolStoreError, match="cannot update tool store"):
        store.observe("s", "t", "d", "f", T0)
