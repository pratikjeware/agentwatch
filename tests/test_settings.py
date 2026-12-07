"""Typed settings from the environment and .env."""

from pathlib import Path

import pytest
from pydantic import ValidationError

from agentwatch.settings import Settings


def test_defaults(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.chdir(tmp_path)
    settings = Settings()
    assert settings.signatures is None
    assert settings.host_name is None
    assert settings.max_processes == 65_536


def test_environment_and_dotenv(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text("AGENTWATCH_HOST_NAME=from-dotenv\n", encoding="utf-8")
    monkeypatch.setenv("AGENTWATCH_MAX_PROCESSES", "1000")
    monkeypatch.setenv("AGENTWATCH_SIGNATURES", "/etc/agentwatch/lineage.yaml")
    settings = Settings()
    assert settings.host_name == "from-dotenv"
    assert settings.max_processes == 1000
    assert settings.signatures == Path("/etc/agentwatch/lineage.yaml")


def test_bounds_are_enforced(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("AGENTWATCH_MAX_LINE_CHARS", "10")
    with pytest.raises(ValidationError, match="max_line_chars"):
        Settings()
