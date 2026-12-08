"""Static checks on the lab's Docker Compose, Vector and Dashboards files.

These guard the security and consistency properties ADRs 0014 and 0015 rely
on, without starting containers (the CI lab job does that).
"""

from pathlib import Path
from typing import Any

import pytest
import yaml

from agentwatch.lab.replay import INDEX_PREFIX
from tests.conftest import REPO_ROOT

LAB = REPO_ROOT / "lab"


def _yaml(path: Path) -> Any:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


COMPOSE = _yaml(LAB / "docker-compose.yml")
VECTOR = _yaml(LAB / "vector/vector.yaml")


@pytest.mark.parametrize("service", ["opensearch", "opensearch-dashboards", "vector"])
def test_images_pinned_by_digest(service: str) -> None:
    image = COMPOSE["services"][service]["image"]
    name, _, digest = image.partition("@sha256:")
    assert name
    assert len(digest) == 64


@pytest.mark.parametrize("service", ["opensearch", "opensearch-dashboards"])
def test_ports_bound_to_loopback_only(service: str) -> None:
    for port in COMPOSE["services"][service]["ports"]:
        assert port.startswith("127.0.0.1:")


def test_vector_has_no_published_port_and_least_privilege() -> None:
    vector = COMPOSE["services"]["vector"]
    assert "ports" not in vector
    assert vector["read_only"] is True
    assert vector["cap_drop"] == ["ALL"]
    assert vector["profiles"] == ["ingest"]
    assert any(volume.endswith(":/data:ro") for volume in vector["volumes"])


def test_every_service_forbids_privilege_escalation() -> None:
    for service in COMPOSE["services"].values():
        assert "no-new-privileges:true" in service["security_opt"]


def test_demo_security_configuration_disabled() -> None:
    env = COMPOSE["services"]["opensearch"]["environment"]
    assert env["DISABLE_INSTALL_DEMO_CONFIG"] == "true"
    assert "OPENSEARCH_INITIAL_ADMIN_PASSWORD" not in env


def test_security_files_all_mounted() -> None:
    mounted = {
        Path(volume.split(":")[0]).name
        for volume in COMPOSE["services"]["opensearch"]["volumes"]
        if "opensearch-security" in volume
    }
    shipped = {path.name for path in (LAB / "opensearch/security").glob("*.yml")}
    assert mounted == shipped | {"internal_users.yml"}


def test_vector_index_and_ids_match_replay() -> None:
    sink = VECTOR["sinks"]["opensearch_events"]
    assert sink["bulk"]["index"].startswith(INDEX_PREFIX)
    assert sink["id_key"] == "agentwatch_doc_id"
    assert set(sink["encoding"]["except_fields"]) == {"agentwatch_doc_id", "agentwatch_day"}
    source = VECTOR["transforms"]["parse"]["source"]
    assert 'sha2(raw, variant: "SHA-256")' in source


@pytest.mark.parametrize("sink", ["opensearch_events", "opensearch_deadletter"])
def test_vector_sinks_verify_tls_and_ack(sink: str) -> None:
    config = VECTOR["sinks"][sink]
    assert config["tls"]["verify_certificate"] is True
    assert config["tls"]["verify_hostname"] is True
    assert config["acknowledgements"]["enabled"] is True
    assert config["auth"]["password"].startswith("SECRET[lab.")


def test_dashboards_verify_opensearch_certificate() -> None:
    config = _yaml(LAB / "dashboards/opensearch_dashboards.yml")
    assert config["opensearch.ssl.verificationMode"] == "full"
    assert config["opensearch.hosts"] == ["https://opensearch:9200"]
