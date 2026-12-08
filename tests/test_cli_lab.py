"""``agentwatch lab`` commands through Typer's test runner, with a fake lab."""

import json
import shutil
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from agentwatch.cli import app
from agentwatch.lab import cli as lab_cli
from agentwatch.lab.client import Response
from agentwatch.lab.init import LabPaths
from tests.conftest import REPO_ROOT

runner = CliRunner()
HOOKS = REPO_ROOT / "examples/claude-hooks-session.ndjson"
ENV = (
    "OPENSEARCH_ADMIN_PASSWORD=a\nOPENSEARCH_KIBANASERVER_PASSWORD=k\n"
    "AGENTWATCH_WRITER_PASSWORD=w\nOPENSEARCH_URL=https://os:9200\n"
)


class FakeLab:
    """Answers the OpenSearch and Dashboards calls the commands make."""

    def __init__(self) -> None:
        """Start with no indices and no bulk errors."""
        self.mappings: dict[str, Any] = {}
        self.bulk_error: str | None = None
        self.monitor_hits: list[dict[str, Any]] = []
        self.calls: list[tuple[str, str]] = []

    def __call__(
        self, method: str, url: str, body: bytes | None, _headers: Mapping[str, str]
    ) -> Response:
        """Answer one request by path."""
        self.calls.append((method, url))
        path = url.split("//", 1)[1].split("/", 1)[1]
        answer: Any = {"acknowledged": True}
        if path.startswith("_cluster/health"):
            answer = {"status": "green"}
        elif path.startswith("agentwatch-events-*/_mapping"):
            answer = self.mappings
        elif path.startswith("api/saved_objects/_import"):
            answer = {"success": True, "successCount": 13}
        elif path.startswith("_plugins/_alerting/monitors/_search"):
            answer = {"hits": {"hits": self.monitor_hits}}
        elif path.startswith("_cat/indices"):
            answer = [{"index": "agentwatch-events-2026.12.07", "docs.count": "9"}]
        elif path.startswith("_bulk"):
            actions = (body or b"").decode().splitlines()[::2]
            items = []
            for action in actions:
                result = json.loads(action)["index"]
                if self.bulk_error:
                    result["error"] = {"reason": self.bulk_error}
                items.append({"index": result})
            answer = {"items": items}
        return Response(200, json.dumps(answer).encode())


@pytest.fixture
def lab(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, FakeLab]:
    lab_dir = tmp_path / "lab"
    for name in ("opensearch/index-template.json", "dashboards/agentwatch-dashboards.ndjson",
                 "docker-compose.yml"):  # fmt: skip
        (lab_dir / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(REPO_ROOT / "lab" / name, lab_dir / name)
    shutil.copytree(REPO_ROOT / "lab/monitors", lab_dir / "monitors")
    (lab_dir / ".env").write_text(ENV, encoding="utf-8")
    fake = FakeLab()
    monkeypatch.setattr(lab_cli, "http_transport", lambda *_args, **_kw: fake)
    monkeypatch.setattr(lab_cli, "tls_context", lambda _ca: None)
    monkeypatch.chdir(REPO_ROOT)
    for name in ("OPENSEARCH_URL", "DASHBOARDS_URL", *ENV.split("=")[:1]):
        monkeypatch.delenv(name, raising=False)
    return lab_dir, fake


def _lab(*args: str, lab_dir: Path) -> Any:
    return runner.invoke(app, ["lab", *args, "--lab-dir", str(lab_dir)])


def test_setup(lab: tuple[Path, FakeLab]) -> None:
    lab_dir, fake = lab
    result = _lab("setup", lab_dir=lab_dir)
    assert result.exit_code == 0, result.output
    assert "cluster green, template installed, 13 objects, 5 monitors" in result.stdout
    created = [
        c for c in fake.calls if c == ("POST", "https://os:9200/_plugins/_alerting/monitors")
    ]
    assert len(created) == 5
    assert ("PUT", "https://os:9200/_index_template/agentwatch-events") in fake.calls
    assert ("POST", "http://localhost:5601/api/opensearch-dashboards/settings") in fake.calls


def test_setup_updates_existing_monitors(lab: tuple[Path, FakeLab]) -> None:
    lab_dir, fake = lab
    fake.monitor_hits = [{"_id": "m1"}]
    result = _lab("setup", lab_dir=lab_dir)
    assert result.exit_code == 0, result.output
    updates = [
        c for c in fake.calls if c == ("PUT", "https://os:9200/_plugins/_alerting/monitors/m1")
    ]
    assert len(updates) == 5


def test_setup_refuses_duplicate_monitor_names(lab: tuple[Path, FakeLab]) -> None:
    lab_dir, fake = lab
    fake.monitor_hits = [{"_id": "m1"}, {"_id": "m2"}]
    result = _lab("setup", lab_dir=lab_dir)
    assert result.exit_code == 1
    assert "several monitors are named" in result.output


def test_setup_rejects_a_broken_monitor_file(lab: tuple[Path, FakeLab]) -> None:
    lab_dir, _ = lab
    (lab_dir / "monitors" / "AW-AG-001.json").write_text("{", encoding="utf-8")
    result = _lab("setup", lab_dir=lab_dir)
    assert result.exit_code == 1
    assert "run `agentwatch rules monitors`" in result.output


def test_setup_refuses_indices_made_before_template(lab: tuple[Path, FakeLab]) -> None:
    lab_dir, fake = lab
    fake.mappings = {"agentwatch-events-2026.12.01": {"mappings": {}}}
    result = _lab("setup", lab_dir=lab_dir)
    assert result.exit_code == 1
    assert "agentwatch-events-2026.12.01" in result.output


def test_replay_and_rebase(lab: tuple[Path, FakeLab]) -> None:
    lab_dir, _fake = lab
    result = runner.invoke(app, ["lab", "replay", str(HOOKS), "--lab-dir", str(lab_dir)])
    assert result.exit_code == 0, result.output
    assert "replayed 9 events into 1 index(es): 9 indexed, 0 rejected" in result.stdout
    rebased = runner.invoke(
        app, ["lab", "replay", "--rebase-time", str(HOOKS), "--lab-dir", str(lab_dir)]
    )
    assert rebased.exit_code == 0, rebased.output


def test_replay_rejections_exit_1(lab: tuple[Path, FakeLab]) -> None:
    lab_dir, fake = lab
    fake.bulk_error = "strict_dynamic_mapping_exception"
    result = runner.invoke(app, ["lab", "replay", str(HOOKS), "--lab-dir", str(lab_dir)])
    assert result.exit_code == 1
    assert "9 rejected" in result.stdout
    assert "strict_dynamic_mapping_exception" in result.output


def test_replay_invalid_file_sends_nothing(lab: tuple[Path, FakeLab], tmp_path: Path) -> None:
    lab_dir, fake = lab
    bad = tmp_path / "bad.ndjson"
    bad.write_text("{}\n", encoding="utf-8")
    result = runner.invoke(app, ["lab", "replay", str(bad), "--lab-dir", str(lab_dir)])
    assert result.exit_code == 1
    assert "nothing was sent" in result.output
    assert fake.calls == []


def test_status(lab: tuple[Path, FakeLab]) -> None:
    lab_dir, _fake = lab
    result = _lab("status", lab_dir=lab_dir)
    assert result.exit_code == 0
    assert result.stdout == "cluster: green\nagentwatch-events-2026.12.07: 9 documents\n"


def test_status_without_indices(lab: tuple[Path, FakeLab], monkeypatch: pytest.MonkeyPatch) -> None:
    lab_dir, fake = lab
    original = fake.__call__

    def empty(method: str, url: str, body: bytes | None, headers: Mapping[str, str]) -> Response:
        if "_cat/indices" in url:
            return Response(200, b"[]")
        return original(method, url, body, headers)

    monkeypatch.setattr(lab_cli, "http_transport", lambda *_a, **_k: empty)
    result = _lab("status", lab_dir=lab_dir)
    assert "no AgentWatch indices yet" in result.stdout


def test_missing_password_points_to_init(lab: tuple[Path, FakeLab]) -> None:
    lab_dir, _fake = lab
    (lab_dir / ".env").write_text("OPENSEARCH_ADMIN_PASSWORD=a\n", encoding="utf-8")
    result = _lab("status", lab_dir=lab_dir)
    assert result.exit_code == 1
    assert "missing AGENTWATCH_WRITER_PASSWORD; run `agentwatch lab init`" in result.output


def test_init_reads_image_from_compose(
    lab: tuple[Path, FakeLab], monkeypatch: pytest.MonkeyPatch
) -> None:
    lab_dir, _fake = lab
    seen: list[str] = []

    def fake_initialise(_paths: LabPaths, image: str) -> list[str]:
        seen.append(image)
        return ["wrote something"] if len(seen) == 1 else []

    monkeypatch.setattr(lab_cli, "initialise", fake_initialise)
    assert "lab init: done" in _lab("init", lab_dir=lab_dir).stdout
    assert "already initialised" in _lab("init", lab_dir=lab_dir).stdout
    assert seen[0].startswith("opensearchproject/opensearch@sha256:")


def test_init_without_opensearch_service(lab: tuple[Path, FakeLab]) -> None:
    lab_dir, _fake = lab
    (lab_dir / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
    result = _lab("init", lab_dir=lab_dir)
    assert result.exit_code == 1
    assert "no image for service 'opensearch'" in result.output


@pytest.mark.parametrize("command", ["template", "dashboards"])
def test_generated_files_check_and_write(lab: tuple[Path, FakeLab], command: str) -> None:
    lab_dir, _fake = lab
    assert _lab(command, "--check", lab_dir=lab_dir).exit_code == 0
    target: Sequence[Path] = list((lab_dir / "opensearch").glob("*.json")) + list(
        (lab_dir / "dashboards").glob("*.ndjson")
    )
    for path in target:
        path.write_text("stale", encoding="utf-8")
    assert _lab(command, "--check", lab_dir=lab_dir).exit_code == 1
    assert _lab(command, lab_dir=lab_dir).exit_code == 0
    assert _lab(command, "--check", lab_dir=lab_dir).exit_code == 0


def test_template_with_bad_schema(lab: tuple[Path, FakeLab], tmp_path: Path) -> None:
    lab_dir, _fake = lab
    schema = tmp_path / "schema.json"
    schema.write_text("{not json", encoding="utf-8")
    result = _lab("template", "--schema", str(schema), lab_dir=lab_dir)
    assert result.exit_code == 1
    assert "not JSON" in result.output
