"""Shared builders for the M2 (hook logger and mcp-tap) tests.

Secrets are assembled at run time from harmless pieces so that the source
files never contain a string that secret scanners (gitleaks,
detect-private-key) would flag.
"""

from datetime import UTC, datetime, timedelta

from agentwatch.schema import Host, HostOS, User
from agentwatch.signatures import Signatures, default_signatures_path, load_signatures
from agentwatch.telemetry import ProcessImage

T0 = datetime(2026, 12, 7, 10, 0, 0, tzinfo=UTC)
HOST = Host(name="mbp-lab", os=HostOS.MACOS)
USER = User(id=501, name="dev")
CLAUDE = "/Users/dev/.local/bin/claude"
SIGNATURES: Signatures = load_signatures(default_signatures_path())

AWS_KEY_ID = "AKIA" + "Q" * 16
AWS_SECRET = "abcdefghij" * 4
GITHUB_TOKEN = "ghp" + "_" + "a1B2" * 9
PEM_BEGIN = "-----BEGIN " + "RSA PRIVATE KEY-----"
PEM_END = "-----END " + "RSA PRIVATE KEY-----"


def img(pid: int, exe: str, *args: str, ppid: int | None = None, start: float = 0) -> ProcessImage:
    return ProcessImage(
        pid=pid,
        start_time=T0 + timedelta(seconds=start),
        executable=exe,
        ppid=ppid,
        args=(exe, *args),
    )


def claude_chain(*below: ProcessImage) -> list[ProcessImage]:
    """``below`` (nearest first) under ``zsh -c`` under Claude Code (pid 300)."""
    return [*below, img(400, "/bin/zsh", "-c", "x", ppid=300, start=5), img(300, CLAUDE, ppid=1)]
