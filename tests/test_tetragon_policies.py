"""The Tetragon TracingPolicies in lab/tetragon/ stay consistent with the collector."""

from pathlib import Path
from typing import Any

import pytest

from agentwatch.fileio import load_yaml_mapping
from agentwatch.signatures import default_signatures_path, load_signatures
from agentwatch.sources.tetragon import FILE_FUNCTIONS, NETWORK_FUNCTIONS


def policies(repo_root: Path) -> list[dict[str, Any]]:
    return [load_yaml_mapping(p) for p in sorted((repo_root / "lab" / "tetragon").glob("*.yaml"))]


def test_policies_hook_only_functions_the_parser_understands(repo_root: Path) -> None:
    calls = {probe["call"] for doc in policies(repo_root) for probe in doc["spec"]["kprobes"]}
    assert calls
    assert calls <= set(FILE_FUNCTIONS) | set(NETWORK_FUNCTIONS)
    for doc in policies(repo_root):
        assert doc["kind"] == "TracingPolicy"
        assert doc["apiVersion"] == "cilium.io/v1alpha1"


@pytest.mark.parametrize("home", ["/home/dev", "/root"])
def test_file_policy_paths_are_collector_sensitive_paths(repo_root: Path, home: str) -> None:
    sigs = load_signatures(default_signatures_path())
    (doc,) = [d for d in policies(repo_root) if d["metadata"]["name"] == "agentwatch-file-open"]
    for selector in doc["spec"]["kprobes"][0]["selectors"]:
        (match,) = selector["matchArgs"]
        for value in match["values"]:
            if match["operator"] == "Postfix":
                path = home + value
            else:
                path = value + (
                    "id_ed25519"
                    if value.endswith(".ssh/")
                    else "credentials"
                    if value.endswith(".aws/")
                    else ""
                )
            assert sigs.is_sensitive(path), path
