"""Lab secrets: passwords, certificates, users (agentwatch.lab.init)."""

import stat
import subprocess
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest
import yaml

from agentwatch.lab.init import (
    HASH_TOOL,
    PASSWORD_VARIABLES,
    LabInitError,
    LabPaths,
    ensure_certificates,
    ensure_env_file,
    hash_password,
    initialise,
    parse_env_file,
    parse_hash_output,
    render_internal_users,
    run_command,
)

IMAGE = "opensearchproject/opensearch@sha256:abc"
FAKE_HASH = "$2y$12$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234"


class FakeRunner:
    """Records commands; creates the files openssl would write; answers hash.sh."""

    def __init__(self) -> None:
        """Start with no calls."""
        self.calls: list[tuple[list[str], Mapping[str, str] | None]] = []

    def __call__(self, args: Sequence[str], env: Mapping[str, str] | None = None) -> str:
        """Record and fake one command."""
        self.calls.append((list(args), env))
        if args[0] == "openssl":
            Path(args[list(args).index("-out") + 1]).write_text("pem", encoding="utf-8")
            return ""
        return f"WARNING: something\n{FAKE_HASH}\n"


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def test_env_file_created_with_random_private_passwords(tmp_path: Path) -> None:
    paths = LabPaths(tmp_path / "lab")
    passwords = ensure_env_file(paths)
    assert list(passwords) == list(PASSWORD_VARIABLES)
    assert len(set(passwords.values())) == 3
    assert all(len(value) >= 32 for value in passwords.values())
    assert _mode(paths.env_file) == 0o600
    assert ensure_env_file(paths) == passwords  # existing file is reused


def test_env_file_missing_variable(tmp_path: Path) -> None:
    paths = LabPaths(tmp_path)
    paths.env_file.write_text("OPENSEARCH_ADMIN_PASSWORD=x\n", encoding="utf-8")
    with pytest.raises(LabInitError, match="missing OPENSEARCH_KIBANASERVER_PASSWORD"):
        ensure_env_file(paths)


def test_users_without_env_is_refused(tmp_path: Path) -> None:
    paths = LabPaths(tmp_path)
    paths.users_file.parent.mkdir(parents=True)
    paths.users_file.write_text("x", encoding="utf-8")
    with pytest.raises(LabInitError, match="make lab-reset"):
        ensure_env_file(paths)


def test_parse_env_file() -> None:
    assert parse_env_file("# c\n\nA = 1\nB=x=y\n") == {"A": "1", "B": "x=y"}
    with pytest.raises(LabInitError, match="line 2: expected KEY=value"):
        parse_env_file("A=1\nbroken\n")


def test_certificates_commands_and_permissions(tmp_path: Path) -> None:
    paths = LabPaths(tmp_path)
    runner = FakeRunner()
    assert ensure_certificates(paths, runner)
    programs = [call[0][1] for call in runner.calls]
    assert programs == ["genrsa", "req", "genrsa", "pkcs8", "req", "x509"]
    assert _mode(paths.certs_dir) == 0o700
    assert _mode(paths.certs_dir / "root-ca-key.pem") == 0o600
    assert _mode(paths.certs_dir / "node-key.pem") == 0o644
    assert not (paths.certs_dir / "node-tmp.pem").exists()
    assert not ensure_certificates(paths, runner)  # second run is a no-op
    assert len(runner.calls) == 6


def test_parse_hash_output() -> None:
    assert parse_hash_output(f"warn\n$2y$old\n{FAKE_HASH}\n") == FAKE_HASH
    with pytest.raises(LabInitError, match="no bcrypt hash"):
        parse_hash_output("error\n")


def test_hash_password_keeps_password_off_the_command_line() -> None:
    runner = FakeRunner()
    assert hash_password(IMAGE, "s3cret", runner) == FAKE_HASH
    args, env = runner.calls[0]
    assert "s3cret" not in " ".join(args)
    assert env == {"AW_PASSWORD": "s3cret"}
    assert args[:3] == ["docker", "run", "--rm"]
    assert "--network" in args
    assert HASH_TOOL in args
    assert IMAGE in args


def test_render_internal_users() -> None:
    hashes = {"admin": "h1", "kibanaserver": "h2", "agentwatch_writer": "h3"}
    document = yaml.safe_load(render_internal_users(hashes))
    assert document["_meta"] == {"type": "internalusers", "config_version": 2}
    assert document["admin"]["hash"] == "h1"
    assert document["admin"]["reserved"] is True
    assert document["agentwatch_writer"]["reserved"] is False


def test_initialise_end_to_end_with_fakes(tmp_path: Path) -> None:
    paths = LabPaths(tmp_path / "lab")
    runner = FakeRunner()
    notes = initialise(paths, IMAGE, runner)
    assert len(notes) == 5
    users = yaml.safe_load(paths.users_file.read_text(encoding="utf-8"))
    assert {"admin", "kibanaserver", "agentwatch_writer"} <= set(users)
    passwords = parse_env_file(paths.env_file.read_text(encoding="utf-8"))
    secret = paths.vector_secret.read_text(encoding="utf-8")
    assert secret == passwords["AGENTWATCH_WRITER_PASSWORD"]
    assert _mode(paths.vector_secret) == 0o600
    assert paths.vector_dir.is_dir()
    assert initialise(paths, IMAGE, runner) == []


def test_run_command_success_and_failures(tmp_path: Path) -> None:
    out = run_command([sys.executable, "-c", "import os; print(os.environ['AW_X'])"], {"AW_X": "1"})
    assert out == "1\n"
    with pytest.raises(LabInitError, match="exited 3: boom"):
        run_command([sys.executable, "-c", "import sys; sys.stderr.write('boom'); sys.exit(3)"])
    with pytest.raises(LabInitError, match="command not found"):
        run_command([str(tmp_path / "missing-program")])


def test_run_command_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    def slow(*_args: object, **_kwargs: object) -> None:
        raise subprocess.TimeoutExpired(cmd="docker", timeout=600)

    monkeypatch.setattr(subprocess, "run", slow)
    with pytest.raises(LabInitError, match="docker: timed out after 600 s"):
        run_command(["docker", "run"])
