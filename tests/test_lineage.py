"""Lineage engine on synthetic process trees."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from agentwatch.lineage import (
    MAX_WALK,
    Attribution,
    ConfiguredServer,
    LineageEngine,
    ProcessTable,
    command_basename,
)
from agentwatch.schema import EventCategory, EventSource, HostOS
from agentwatch.signatures import Signatures, default_signatures_path, load_signatures
from agentwatch.telemetry import Lifecycle, Observation, ProcessImage

T0 = datetime(2026, 12, 5, 10, 0, 0, tzinfo=UTC)

CLAUDE_APP = (
    "/Users/dev/Library/Application Support/Claude/claude-code/2.1.335/x/claude.app"
    "/Contents/MacOS/claude"
)


@pytest.fixture(scope="module")
def signatures() -> Signatures:
    return load_signatures(default_signatures_path())


@pytest.fixture
def engine(signatures: Signatures) -> LineageEngine:
    return LineageEngine(signatures)


def img(
    pid: int, exe: str, *args: str, ppid: int | None = None, start: float = 0.0
) -> ProcessImage:
    return ProcessImage(
        pid=pid,
        start_time=T0 + timedelta(seconds=start),
        executable=exe,
        ppid=ppid,
        args=(exe, *args) if args or exe else None,
    )


def obs(
    process: ProcessImage, lifecycle: Lifecycle = Lifecycle.NONE, parent: ProcessImage | None = None
) -> Observation:
    return Observation(
        timestamp=process.start_time,
        source=EventSource.ESLOGGER,
        host_os=HostOS.MACOS,
        category=EventCategory.PROCESS,
        action=lifecycle.value,
        process=process,
        lifecycle=lifecycle,
        parent=parent,
    )


def spawn(engine: LineageEngine, parent: ProcessImage, child: ProcessImage) -> ProcessImage:
    """Fork ``parent`` into ``child.pid`` then exec ``child``."""
    forked = replace(parent, pid=child.pid, ppid=parent.pid, start_time=child.start_time, args=None)
    engine.observe(obs(forked, Lifecycle.FORK, parent))
    engine.observe(obs(child, Lifecycle.EXEC))
    return child


def build_desktop_tree(engine: LineageEngine) -> dict[str, ProcessImage]:
    """The real tree seen on the maintainer's Mac: Claude.app > disclaimer > claude > zsh > ls."""
    app = img(100, "/Applications/Claude.app/Contents/MacOS/Claude", ppid=1)
    engine.observe(obs(app))
    disclaimer = spawn(
        engine,
        app,
        img(
            200,
            "/Applications/Claude.app/Contents/Helpers/disclaimer",
            "--",
            CLAUDE_APP,
            ppid=100,
            start=1,
        ),
    )
    claude = spawn(
        engine,
        disclaimer,
        img(300, CLAUDE_APP, "--output-format", "stream-json", ppid=200, start=2),
    )
    zsh = spawn(engine, claude, img(400, "/bin/zsh", "-c", "ls", ppid=300, start=3))
    ls = spawn(engine, zsh, img(500, "/bin/ls", "-la", ppid=400, start=4))
    return {"app": app, "disclaimer": disclaimer, "claude": claude, "zsh": zsh, "ls": ls}


def attribution_of(engine: LineageEngine, image: ProcessImage) -> Attribution | None:
    record = engine.table.get(image.pid, image.start_time)
    assert record is not None
    return engine.attribute(record)


def test_ls_under_claude_code_is_tagged(engine: LineageEngine) -> None:
    tree = build_desktop_tree(engine)
    result = attribution_of(engine, tree["ls"])
    assert result is not None
    assert result.name == "claude_code"
    assert result.depth == 2
    assert result.root_pid == 300
    assert result.session_id == "claude_code-300-20261205T100002Z"
    assert result.mcp_server is None


def test_nearest_agent_root_wins(engine: LineageEngine) -> None:
    tree = build_desktop_tree(engine)
    claude = attribution_of(engine, tree["claude"])
    assert claude is not None
    assert (claude.name, claude.depth) == ("claude_code", 0)
    disclaimer = attribution_of(engine, tree["disclaimer"])
    assert disclaimer is not None
    assert (disclaimer.name, disclaimer.depth) == ("claude_desktop", 1)


def test_unrelated_process_is_not_tagged(engine: LineageEngine) -> None:
    terminal = img(10, "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal")
    engine.observe(obs(terminal))
    ls = spawn(engine, terminal, img(11, "/bin/ls", ppid=10, start=1))
    assert attribution_of(engine, ls) is None


def test_node_npm_claude_code_and_mcp_server_via_npx(engine: LineageEngine) -> None:
    claude = img(
        20,
        "/opt/homebrew/bin/node",
        "/opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/cli.js",
        ppid=1,
    )
    engine.observe(obs(claude))
    npx = spawn(
        engine,
        claude,
        img(
            21,
            "/usr/bin/env",
            "node",
            "/opt/homebrew/bin/npx",
            "-y",
            "@modelcontextprotocol/server-filesystem@2026.1.0",
            "/tmp",
            ppid=20,
            start=1,
        ),
    )
    server = spawn(
        engine,
        npx,
        img(
            22,
            "/opt/homebrew/bin/node",
            "/Users/dev/.npm/_npx/1/node_modules/.bin/mcp-server-filesystem",
            "/tmp",
            ppid=21,
            start=2,
        ),
    )
    cat = spawn(engine, server, img(23, "/bin/cat", "/etc/hosts", ppid=22, start=3))
    result = attribution_of(engine, cat)
    assert result is not None
    assert result.name == "claude_code"
    assert result.depth == 3
    # The match nearest the agent root (npx) names the server, not the inner binary.
    assert result.mcp_server == "@modelcontextprotocol/server-filesystem"
    root = attribution_of(engine, claude)
    assert root is not None
    assert root.mcp_server is None


def test_mcp_server_by_command_name(engine: LineageEngine) -> None:
    gemini = img(30, "/usr/local/bin/gemini", ppid=1)
    engine.observe(obs(gemini))
    server = spawn(
        engine, gemini, img(31, "/usr/local/bin/github-mcp-server", "stdio", ppid=30, start=1)
    )
    result = attribution_of(engine, server)
    assert result is not None
    assert (result.name, result.mcp_server) == ("gemini_cli", "github-mcp-server")


def test_uvx_without_mcp_is_not_a_server(engine: LineageEngine) -> None:
    aider = img(40, "/usr/bin/python3", "-m", "aider", ppid=1)
    engine.observe(obs(aider))
    ruff = spawn(engine, aider, img(41, "/opt/homebrew/bin/uvx", "ruff", "check", ppid=40, start=1))
    result = attribution_of(engine, ruff)
    assert result is not None
    assert (result.name, result.mcp_server) == ("aider", None)


def test_configured_server_matches_before_generic_signatures(signatures: Signatures) -> None:
    server = ConfiguredServer(name="notes", command="uvx", args=("--from", "x", "notes-srv"))
    engine = LineageEngine(signatures, [server])
    codex = img(50, "/opt/homebrew/bin/codex", ppid=1)
    engine.observe(obs(codex))
    child = spawn(
        engine,
        codex,
        img(51, "/opt/homebrew/bin/uvx", "--from", "x", "notes-srv", ppid=50, start=1),
    )
    result = attribution_of(engine, child)
    assert result is not None
    assert (result.name, result.mcp_server) == ("codex", "notes")


def test_pid_reuse_does_not_inherit_agent(engine: LineageEngine) -> None:
    claude = img(60, "/usr/local/bin/claude", ppid=1)
    engine.observe(obs(claude))
    engine.observe(obs(claude, Lifecycle.EXIT))
    # pid 60 is reused by an unrelated shell; its child must not be tagged.
    shell = img(60, "/bin/bash", ppid=1, start=100)
    engine.observe(obs(shell))
    child = spawn(engine, shell, img(61, "/bin/ls", ppid=60, start=101))
    assert attribution_of(engine, child) is None


def test_stale_image_for_reused_pid_is_ignored(engine: LineageEngine) -> None:
    new = img(70, "/bin/bash", ppid=1, start=100)
    engine.observe(obs(new))
    old = img(70, "/usr/local/bin/claude", ppid=1, start=5)
    record = engine.observe(obs(old))
    assert record.image.executable == "/bin/bash"


def test_parent_started_after_child_is_not_linked(engine: LineageEngine) -> None:
    claude = img(80, "/usr/local/bin/claude", ppid=1, start=50)
    engine.observe(obs(claude))
    orphan = img(81, "/bin/ls", ppid=80, start=10)  # learned lazily, older than "parent"
    record = engine.observe(obs(orphan))
    assert record.parent is None
    assert engine.attribute(record) is None


def test_child_keeps_attribution_after_agent_exits(engine: LineageEngine) -> None:
    claude = img(90, "/usr/local/bin/claude", ppid=1)
    engine.observe(obs(claude))
    sleeper = spawn(engine, claude, img(91, "/bin/sleep", "100", ppid=90, start=1))
    engine.observe(obs(claude, Lifecycle.EXIT))
    # The OS reparents the child to launchd; later events report ppid 1.
    engine.observe(obs(replace(sleeper, ppid=1)))
    result = attribution_of(engine, sleeper)
    assert result is not None
    assert result.root_pid == 90
    engine.observe(obs(sleeper, Lifecycle.EXIT))
    assert len(engine.table) == 0


def test_exit_of_unknown_process_is_harmless(engine: LineageEngine) -> None:
    engine.table.exit(img(999, "/bin/true"))
    assert len(engine.table) == 0


def test_exec_keeps_args_when_later_event_lacks_them(engine: LineageEngine) -> None:
    claude = img(95, "/usr/local/bin/node", "/x/@anthropic-ai/claude-code/cli.js", ppid=1)
    engine.observe(obs(claude))
    record = engine.observe(obs(replace(claude, args=None)))
    assert record.image.args is not None
    assert engine.attribute(record) is not None


def test_snapshot_seed_links_existing_processes(engine: LineageEngine) -> None:
    claude = img(110, "/usr/local/bin/claude", ppid=1, start=0)
    zsh = img(111, "/bin/zsh", ppid=110, start=1)
    assert engine.seed([zsh, claude]) == 2
    ls = img(112, "/bin/ls", ppid=111, start=2)
    record = engine.observe(obs(ls))
    result = engine.attribute(record)
    assert result is not None
    assert result.depth == 2


def test_start_time_tolerance_matches_snapshot_precision(engine: LineageEngine) -> None:
    claude = img(120, "/usr/local/bin/claude", ppid=1)
    engine.seed([claude])
    same = replace(claude, start_time=claude.start_time + timedelta(milliseconds=40))
    record = engine.observe(obs(same))
    assert record.image.start_time == claude.start_time  # the first-known start is kept
    assert len(engine.table) == 1


def test_session_id_is_stable_when_a_later_source_measures_the_start_differently(
    engine: LineageEngine,
) -> None:
    # A /proc snapshot (10 ms ticks) and strace (time of the fork call) can put
    # the same start on either side of a second; the first one must win.
    claude = img(121, "/usr/local/bin/claude", ppid=1)
    claude = replace(claude, start_time=claude.start_time.replace(microsecond=990_000))
    engine.seed([claude])
    first = engine.attribute(engine.observe(obs(claude)))
    later = replace(claude, start_time=claude.start_time + timedelta(milliseconds=20))
    second = engine.attribute(engine.observe(obs(later)))
    assert first is not None
    assert second is not None
    assert first.session_id == second.session_id


def test_table_bound_evicts_exited_first() -> None:
    table = ProcessTable(max_processes=3)
    a, b, c = img(1, "/a", start=0), img(2, "/b", start=1), img(3, "/c", start=2)
    for image in (a, b, c):
        table.upsert(image)
    second = table.get(2)
    assert second is not None
    second.exited = True
    table.upsert(img(4, "/d", start=3))
    assert table.get(2) is None
    assert table.get(1) is not None
    table.upsert(img(5, "/e", start=4))
    assert table.get(1) is None  # no exited record left: oldest live goes
    assert table.evictions == 2
    assert len(table) == 3


def test_ancestry_is_bounded_and_cycle_safe(engine: LineageEngine) -> None:
    table = engine.table
    previous = table.upsert(img(1000, "/bin/sh"))
    for pid in range(1001, 1001 + MAX_WALK + 10):
        previous = table.upsert(img(pid, "/bin/sh", ppid=previous.image.pid, start=pid - 1000))
    assert len(table.ancestry(previous)) == MAX_WALK
    # Force a cycle: 1000's parent is the deepest process.
    root = table.get(1000)
    assert root is not None
    root.parent = previous.key
    assert len(table.ancestry(root)) == MAX_WALK


def test_fork_relinks_existing_child(engine: LineageEngine) -> None:
    engine.observe(obs(img(1, "/sbin/launchd", ppid=0)))
    first = img(130, "/bin/zsh", ppid=1)
    engine.observe(obs(first))
    child = img(131, "/bin/zsh", ppid=1, start=1)
    engine.observe(obs(child))  # learned lazily with the wrong parent (launchd)
    engine.observe(obs(child, Lifecycle.FORK, first))
    record = engine.table.get(131)
    launchd = engine.table.get(1)
    assert record is not None
    assert record.parent == first_key(first)
    assert launchd is not None
    assert launchd.children == 1


def first_key(image: ProcessImage) -> tuple[int, datetime]:
    return (image.pid, image.start_time)


def test_quiet_processes(engine: LineageEngine) -> None:
    helper = img(140, "/Applications/Cursor.app/Contents/Frameworks/Cursor Helper (Renderer)")
    assert engine.is_quiet(helper)
    assert not engine.is_quiet(img(141, "/bin/ls"))


def test_command_basename() -> None:
    assert command_basename("/usr/local/bin/npx") == "npx"
    assert command_basename("npx") == "npx"


def test_newer_process_replaces_live_record_on_missed_exit(engine: LineageEngine) -> None:
    claude = img(150, "/usr/local/bin/claude", ppid=1)
    engine.observe(obs(claude))
    child = spawn(engine, claude, img(151, "/bin/zsh", ppid=150, start=1))
    # The exit of 150 was never seen (e.g. dropped by the sensor); pid 150 is reused.
    engine.observe(obs(img(150, "/usr/bin/vim", ppid=1, start=500)))
    assert attribution_of(engine, child) is None
    record = engine.table.get(150)
    assert record is not None
    assert record.image.executable == "/usr/bin/vim"


def test_fork_with_dangling_parent_link(engine: LineageEngine) -> None:
    parent = img(160, "/usr/local/bin/claude", ppid=1)
    engine.observe(obs(parent))
    child = img(161, "/bin/zsh", ppid=1, start=1)
    record = engine.observe(obs(child))
    record.parent = (999, child.start_time)  # points at a process no longer in the table
    engine.observe(obs(child, Lifecycle.FORK, parent))
    result = attribution_of(engine, child)
    assert result is not None
    assert result.root_pid == 160


def test_mcp_signature_without_name_falls_through(engine: LineageEngine) -> None:
    claude = img(170, "/usr/local/bin/claude", ppid=1)
    engine.observe(obs(claude))
    # npx with only options matches the npx rule but yields no name; the
    # command-name rule then names it.
    odd = spawn(engine, claude, img(171, "/usr/local/bin/mcp-npx", ppid=170, start=1))
    assert engine.mcp_server(replace(odd, args=("npx", "--mcp"))) == "mcp-npx"


def test_full_table_evicts_in_batches() -> None:
    table = ProcessTable(max_processes=32)
    for pid in range(1, 34):
        table.upsert(img(pid, "/bin/sh", start=pid))
    assert len(table) == 30  # 32 - 32 // 16
    assert table.evictions == 3
    assert table.get(1) is None
    assert table.get(33) is not None


def test_signature_cache_is_bounded(signatures: Signatures) -> None:
    engine = LineageEngine(signatures, max_processes=128)
    for pid in range(300):
        engine.agent_name(img(pid, "/usr/local/bin/claude" if pid % 2 else "/bin/sh"))
    assert len(engine._agent_cache) <= 128
    assert engine.agent_name(img(7, "/usr/local/bin/claude")) == "claude_code"
