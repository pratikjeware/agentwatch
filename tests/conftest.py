"""Shared fixtures: repository paths and small synthetic catalogues."""

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from agentwatch.catalog import Catalog

REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def repo_root() -> Path:
    return REPO_ROOT


@pytest.fixture
def repo_catalog() -> Catalog:
    return Catalog.from_files(sorted((REPO_ROOT / "mappings").glob("*.yaml")))


def write_yaml(path: Path, data: Any) -> Path:
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return path


MINI_CATALOG: dict[str, Any] = {
    "sources": {
        "attack": {"name": "ATT&CK", "version": "1", "url": "https://a.example", "as_of": "x"},
        "atlas": {"name": "ATLAS", "version": "1", "url": "https://b.example", "as_of": "x"},
        "owasp_asi": {"name": "ASI", "version": "1", "url": "https://c.example", "as_of": "x"},
    },
    "entries": {
        "T1000": {"framework": "attack", "name": "Attack One", "url": "https://a.example/1"},
        "AML.T0001": {"framework": "atlas", "name": "Atlas One"},
        "ASI01:2026": {"framework": "owasp_asi", "name": "Goal Hijack"},
    },
}


def mini_rule(**overrides: Any) -> dict[str, Any]:
    rule: dict[str, Any] = {
        "id": "AW-CA-001",
        "title": "Agent reads a thing",
        "category": "credential_access",
        "logsource": "file_event",
        "kind": "single_event",
        "level": "high",
        "logic": "agent.name is set",
        "data_sources": ["eslogger"],
        "attack": ["T1000"],
        "atlas": ["AML.T0001"],
        "owasp": ["ASI01:2026"],
    }
    rule.update(overrides)
    return rule


@pytest.fixture
def mini_mappings(tmp_path: Path) -> Path:
    directory = tmp_path / "mappings"
    directory.mkdir()
    write_yaml(directory / "mini.yaml", MINI_CATALOG)
    return directory


@pytest.fixture
def mini_catalog(mini_mappings: Path) -> Catalog:
    return Catalog.from_files([mini_mappings / "mini.yaml"])


def _pattern(stix_id: str, ext_id: str, name: str, **extra: Any) -> dict[str, Any]:
    obj: dict[str, Any] = {
        "type": "attack-pattern",
        "id": stix_id,
        "name": name,
        "external_references": [
            {"source_name": "mitre-attack", "external_id": ext_id, "url": f"https://x/{ext_id}"}
        ],
        "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
    }
    obj.update(extra)
    return obj


@pytest.fixture
def stix_bundle(tmp_path: Path) -> Path:
    objects = [
        {
            "type": "x-mitre-collection",
            "id": "x-mitre-collection--1",
            "x_mitre_version": "99.0",
            "modified": "2026-11-05T00:00:00Z",
        },
        _pattern("attack-pattern--1", "T1000", "Attack One"),
        _pattern("attack-pattern--2", "T2000", "Old Thing", revoked=True),
        _pattern("attack-pattern--3", "T3000", "New Thing"),
        _pattern("attack-pattern--4", "T4000", "Retired", x_mitre_deprecated=True),
        _pattern("attack-pattern--5", "T5000", "Orphan Revoked", revoked=True),
        {"type": "attack-pattern", "id": "attack-pattern--6", "name": "No external id"},
        {
            "type": "relationship",
            "id": "relationship--1",
            "relationship_type": "revoked-by",
            "source_ref": "attack-pattern--2",
            "target_ref": "attack-pattern--3",
        },
        {
            "type": "relationship",
            "id": "relationship--2",
            "relationship_type": "uses",
            "source_ref": "attack-pattern--1",
            "target_ref": "attack-pattern--3",
        },
    ]
    path = tmp_path / "enterprise-attack.json"
    path.write_text(json.dumps({"type": "bundle", "objects": objects}), encoding="utf-8")
    return path


@pytest.fixture
def atlas_release(tmp_path: Path) -> Path:
    data = {
        "format-version": "6.2.0",
        "collection": {"version": "2099.01", "modified-date": "2099-01-01"},
        "techniques": {
            "AML.T0001": {"name": "Atlas One", "maturity": "Realized"},
            "AML.T0002": {"name": "Atlas Two"},
        },
    }
    return write_yaml(tmp_path / "ATLAS.yaml", data)
