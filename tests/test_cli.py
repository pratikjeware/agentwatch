"""End-to-end CLI behaviour through Typer's test runner."""

import json
import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

from agentwatch import __version__
from agentwatch.cli import app
from tests.conftest import mini_rule, write_yaml

runner = CliRunner()


@pytest.fixture
def mini_backlog(tmp_path: Path) -> Path:
    return write_yaml(tmp_path / "rules.yaml", {"rules": [mini_rule()]})


def _args(backlog: Path, mappings: Path) -> list[str]:
    return ["--backlog", str(backlog), "--mappings", str(mappings)]


def test_version() -> None:
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert result.stdout == f"agentwatch {__version__}\n"


def test_no_arguments_shows_help() -> None:
    result = runner.invoke(app, [])
    assert result.exit_code != 0
    assert "backlog" in result.output


def test_validate_repo_backlog(repo_root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(repo_root)
    result = runner.invoke(app, ["backlog", "validate"])
    assert result.exit_code == 0, result.output
    assert "OK: 35 rules, all mappings verified" in result.stdout


def test_validate_failure_exits_non_zero(tmp_path: Path, mini_mappings: Path) -> None:
    bad = write_yaml(tmp_path / "bad.yaml", {"rules": [mini_rule(attack=["T9999"])]})
    result = runner.invoke(
        app, ["--log-format", "json", "backlog", "validate", *_args(bad, mini_mappings)]
    )
    assert result.exit_code == 1
    record = json.loads(result.stderr.strip().splitlines()[-1])
    assert record["level"] == "ERROR"
    assert "T9999 is not catalogued" in record["message"]


def test_validate_requires_catalogue_files(mini_backlog: Path, tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    result = runner.invoke(app, ["backlog", "validate", *_args(mini_backlog, empty)])
    assert result.exit_code == 1
    assert "no catalogue files" in result.stderr


def test_validate_missing_backlog(tmp_path: Path, mini_mappings: Path) -> None:
    result = runner.invoke(
        app, ["backlog", "validate", *_args(tmp_path / "nope.yaml", mini_mappings)]
    )
    assert result.exit_code == 1
    assert "file not found" in result.stderr


def test_docs_write_then_check(mini_backlog: Path, mini_mappings: Path, tmp_path: Path) -> None:
    out = tmp_path / "site" / "backlog.md"
    args = ["backlog", "docs", *_args(mini_backlog, mini_mappings), "--out", str(out)]
    assert runner.invoke(app, ["-v", *args]).exit_code == 0
    assert out.read_text(encoding="utf-8").startswith("# Detection backlog")
    assert runner.invoke(app, [*args, "--check"]).exit_code == 0
    out.write_text("stale", encoding="utf-8")
    result = runner.invoke(app, [*args, "--check"])
    assert result.exit_code == 1
    assert "out of date" in result.stderr


def test_docs_check_with_missing_file_fails(
    mini_backlog: Path, mini_mappings: Path, tmp_path: Path
) -> None:
    out = tmp_path / "missing.md"
    result = runner.invoke(
        app, ["backlog", "docs", *_args(mini_backlog, mini_mappings), "--out", str(out), "--check"]
    )
    assert result.exit_code == 1
    assert not out.exists()


def test_docs_invalid_backlog_fails(tmp_path: Path, mini_mappings: Path) -> None:
    bad = write_yaml(tmp_path / "bad.yaml", {"rules": []})
    result = runner.invoke(
        app, ["backlog", "docs", *_args(bad, mini_mappings), "--out", str(tmp_path / "o.md")]
    )
    assert result.exit_code == 1


def test_issues_to_stdout(mini_backlog: Path, mini_mappings: Path) -> None:
    result = runner.invoke(app, ["backlog", "issues", *_args(mini_backlog, mini_mappings)])
    assert result.exit_code == 0
    document = json.loads(result.stdout)
    assert document["labels"] == ["M4", "credential_access", "detection-rule"]
    assert document["issues"][0]["rule_id"] == "AW-CA-001"


def test_issues_to_file(mini_backlog: Path, mini_mappings: Path, tmp_path: Path) -> None:
    out = tmp_path / "build" / "issues.json"
    result = runner.invoke(
        app, ["backlog", "issues", *_args(mini_backlog, mini_mappings), "--out", str(out)]
    )
    assert result.exit_code == 0
    assert json.loads(out.read_text(encoding="utf-8"))["issues"][0]["title"].startswith(
        "[AW-CA-001]"
    )


def test_issues_invalid_backlog_fails(tmp_path: Path, mini_mappings: Path) -> None:
    bad = write_yaml(tmp_path / "bad.yaml", {"rules": [mini_rule(id="nope")]})
    assert runner.invoke(app, ["backlog", "issues", *_args(bad, mini_mappings)]).exit_code == 1


def test_refresh_write_and_check(
    mini_backlog: Path, stix_bundle: Path, atlas_release: Path, tmp_path: Path
) -> None:
    out = tmp_path / "techniques.yaml"
    args = [
        "mappings",
        "refresh",
        "--attack",
        str(stix_bundle),
        "--atlas",
        str(atlas_release),
        "--backlog",
        str(mini_backlog),
        "--out",
        str(out),
    ]
    assert runner.invoke(app, args).exit_code == 0
    assert "Attack One" in out.read_text(encoding="utf-8")
    assert runner.invoke(app, [*args, "--check"]).exit_code == 0


def test_refresh_rejects_revoked_id(tmp_path: Path, stix_bundle: Path, atlas_release: Path) -> None:
    backlog = write_yaml(tmp_path / "rules.yaml", {"rules": [mini_rule(attack=["T2000"])]})
    result = runner.invoke(
        app,
        [
            "mappings",
            "refresh",
            "--attack",
            str(stix_bundle),
            "--atlas",
            str(atlas_release),
            "--backlog",
            str(backlog),
            "--out",
            str(tmp_path / "t.yaml"),
        ],
    )
    assert result.exit_code == 1
    assert "replaced by T3000" in result.stderr


def test_committed_files_pass_check_mode(
    repo_root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    shutil.copytree(repo_root / "backlog", tmp_path / "backlog")
    shutil.copytree(repo_root / "mappings", tmp_path / "mappings")
    shutil.copytree(repo_root / "docs" / "reference", tmp_path / "docs" / "reference")
    monkeypatch.chdir(tmp_path)
    assert runner.invoke(app, ["backlog", "docs", "--check"]).exit_code == 0
