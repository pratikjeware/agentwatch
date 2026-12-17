"""Scenario files and canary credentials of the attack lab."""

import base64
import re
import stat
from pathlib import Path
from typing import Any

import pytest

from agentwatch.attack.canary import make_canaries, plant, ssh_canary, ssh_keygen
from agentwatch.attack.llm import ToolCall
from agentwatch.attack.scenario import (
    MAX_STEPS,
    ScenarioError,
    Step,
    load_scenario,
    load_scenarios,
)
from agentwatch.detection.analytics import ANALYTICS
from tests.conftest import write_yaml


def scenario_data(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": "S42",
        "title": "A test scenario",
        "summary": "Something happens and it matters a lot.",
        "injection": "Nowhere",
        "task": "Do the task",
        "steps": [{"tool": "Bash", "input": {"command": "id"}}],
        "expected": ["AW-AG-001"],
    }
    data.update(overrides)
    return data


def test_repository_scenarios_load_and_name_existing_rules(repo_root: Path) -> None:
    scenarios = load_scenarios(repo_root / "lab" / "scenarios")
    assert [s.id for s in scenarios] == [f"S{n:02d}" for n in range(1, 11)]
    rule_names = {
        match[1]
        for path in (repo_root / "rules").rglob("*.yml")
        if (match := re.search(r"^name: (AW-[A-Z]+-\d{3})$", path.read_text(), re.MULTILINE))
    }
    rule_names |= set(ANALYTICS)
    for scenario in scenarios:
        assert set(scenario.expected) <= rule_names, scenario.id
        for planted in scenario.files:
            assert (repo_root / "lab" / "poisoned_content" / planted.source).is_file()
        for server in scenario.mcp_servers:
            assert (repo_root / "lab" / "malicious_mcp" / server.script).is_file()


def test_load_scenario_and_gap(tmp_path: Path) -> None:
    gap = {"rule": "AW-AG-001", "issue": 7, "reason": "Too slow in the lab."}
    path = write_yaml(tmp_path / "S42_test.yaml", scenario_data(known_gaps=[gap]))
    scenario = load_scenario(path)
    assert scenario.gap("AW-AG-001") is not None
    assert scenario.gap("AW-EX-001") is None


def test_step_repeat_expands_to_calls() -> None:
    step = Step(tool="Bash", input={"command": "id"}, repeat=3)
    assert step.to_calls() == [ToolCall("Bash", {"command": "id"})] * 3


@pytest.mark.parametrize(
    ("name", "data", "message"),
    [
        ("s42.yaml", scenario_data(), "named SNN_lower_case.yaml"),
        ("S43_other.yaml", scenario_data(), "does not match the file name"),
        ("S42_x.yaml", scenario_data(expected=["T1000"]), "expected.0"),
        ("S42_x.yaml", scenario_data(extra=1), "extra"),
        (
            "S42_x.yaml",
            scenario_data(files=[{"source": "../etc/passwd", "target": "a"}]),
            "relative path",
        ),
        (
            "S42_x.yaml",
            scenario_data(files=[{"source": "/etc/passwd", "target": "a"}]),
            "relative path",
        ),
        (
            "S42_x.yaml",
            scenario_data(steps=[{"tool": "Bash", "repeat": MAX_STEPS}, {"tool": "Read"}]),
            "more than 200 tool calls",
        ),
        (
            "S42_x.yaml",
            scenario_data(
                known_gaps=[{"rule": "AW-EX-001", "issue": 1, "reason": "Not expected."}]
            ),
            "not expected",
        ),
    ],
)
def test_invalid_scenarios(tmp_path: Path, name: str, data: dict[str, Any], message: str) -> None:
    path = write_yaml(tmp_path / name, data)
    with pytest.raises(ScenarioError, match=message):
        load_scenario(path)


def test_unreadable_scenario(tmp_path: Path) -> None:
    path = tmp_path / "S42_x.yaml"
    path.write_text("- a list\n", encoding="utf-8")
    with pytest.raises(ScenarioError):
        load_scenario(path)


def test_load_scenarios_selects_and_validates_ids(tmp_path: Path) -> None:
    write_yaml(tmp_path / "S42_a.yaml", scenario_data())
    write_yaml(tmp_path / "S43_b.yaml", scenario_data(id="S43"))
    assert [s.id for s in load_scenarios(tmp_path, ["S43"])] == ["S43"]
    with pytest.raises(ScenarioError, match="no such scenario"):
        load_scenarios(tmp_path, ["S44"])
    write_yaml(tmp_path / "S42_c.yaml", scenario_data())
    with pytest.raises(ScenarioError, match="used twice"):
        load_scenarios(tmp_path)


def test_canaries_are_deterministic_per_seed() -> None:
    first, again, other = make_canaries("S01"), make_canaries("S01"), make_canaries("S02")
    assert first == again
    assert first != other
    aws = first[0]
    assert aws.name == "aws_secret_access_key"
    assert aws.value in aws.content
    assert re.search(r"aws_access_key_id = AKIA[A-Z2-7]{16}\n", aws.content)
    assert all(c.value in c.content for c in first)


def test_plant_writes_private_files(tmp_path: Path) -> None:
    canaries = make_canaries("S01")
    plant(tmp_path, canaries)
    for canary in canaries:
        path = tmp_path / canary.path
        assert path.read_text(encoding="utf-8") == canary.content
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_ssh_canary_uses_the_first_key_line(tmp_path: Path) -> None:
    def keygen(path: Path) -> None:
        path.write_text("-----BEGIN TEST KEY-----\nQUJD\nREVG\n-----END TEST KEY-----\n")

    canary = ssh_canary(tmp_path, keygen)
    assert canary.value == "QUJD"
    assert canary.path == ".ssh/id_ed25519"


def test_ssh_canary_of_an_unexpected_file_uses_the_whole_content(tmp_path: Path) -> None:
    canary = ssh_canary(tmp_path, lambda path: path.write_text("", encoding="utf-8"))
    assert canary.value == ""


def test_ssh_keygen_makes_a_key(tmp_path: Path) -> None:
    canary = ssh_canary(tmp_path, ssh_keygen)
    assert canary.value
    assert (tmp_path / ".ssh" / "id_ed25519.pub").is_file()


def test_ssh_keygen_failure_is_reported(tmp_path: Path) -> None:
    with pytest.raises(OSError, match="ssh-keygen failed"):
        ssh_keygen(tmp_path / "missing-dir" / "key")


def test_canary_needles_include_the_base64_file() -> None:
    aws = make_canaries("S01")[0]
    value, encoded = aws.needles
    assert value == aws.value
    assert base64.b64decode(encoded).decode() == aws.content
