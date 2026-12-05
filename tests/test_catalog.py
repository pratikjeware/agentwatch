"""Catalogue loading, merging and lookups."""

import copy
from pathlib import Path

import pytest

from agentwatch.catalog import Catalog, CatalogError, Entry, Framework, Source
from tests.conftest import MINI_CATALOG, write_yaml


def test_repo_catalogue_loads_and_resolves_known_ids(repo_catalog: Catalog) -> None:
    assert repo_catalog.get("T1552.001").name == "Credentials In Files"
    assert repo_catalog.get("AML.T0051.001").name == "Indirect"
    assert repo_catalog.get("ASI01:2026").framework is Framework.OWASP_ASI
    assert set(repo_catalog.sources) == set(Framework)


def test_repo_catalogue_excludes_revoked_attack_ids(repo_catalog: Catalog) -> None:
    # T1562.001 is revoked in ATT&CK v20.1 (replaced by T1685); it must never come back.
    assert "T1562.001" not in repo_catalog
    assert repo_catalog.get("T1685").name == "Disable or Modify Tools"


def test_unknown_identifier_raises(mini_catalog: Catalog) -> None:
    with pytest.raises(CatalogError, match="'T9999' is not in the catalogue"):
        mini_catalog.get("T9999")


def test_url_prefers_entry_url_then_source(mini_catalog: Catalog) -> None:
    assert mini_catalog.url_for("T1000") == "https://a.example/1"
    assert mini_catalog.url_for("AML.T0001") == "https://b.example"


def test_contains_handles_non_string(mini_catalog: Catalog) -> None:
    assert "T1000" in mini_catalog
    assert 42 not in mini_catalog


def test_sources_view_is_a_copy(mini_catalog: Catalog) -> None:
    view = dict(mini_catalog.sources)
    view.clear()
    assert mini_catalog.sources


def test_duplicate_identifier_across_files_is_rejected(tmp_path: Path) -> None:
    first = write_yaml(tmp_path / "a.yaml", MINI_CATALOG)
    second_data = {"sources": {}, "entries": {"T1000": MINI_CATALOG["entries"]["T1000"]}}
    second = write_yaml(tmp_path / "b.yaml", second_data)
    with pytest.raises(CatalogError, match="duplicate identifier already defined elsewhere: T1000"):
        Catalog.from_files([first, second])


def test_duplicate_source_across_files_is_rejected(tmp_path: Path) -> None:
    first = write_yaml(tmp_path / "a.yaml", MINI_CATALOG)
    second = write_yaml(
        tmp_path / "b.yaml",
        {"sources": {"attack": MINI_CATALOG["sources"]["attack"]}, "entries": {}},
    )
    with pytest.raises(CatalogError, match="duplicate framework source"):
        Catalog.from_files([first, second])


def test_entry_without_source_is_rejected() -> None:
    entry = Entry(framework=Framework.ATLAS, name="x")
    source = Source(name="a", version="1", url="u", as_of="d")
    with pytest.raises(CatalogError, match="frameworks without a source: atlas"):
        Catalog({Framework.ATTACK: source}, {"AML.T0001": entry})


def test_unknown_field_is_rejected(tmp_path: Path) -> None:
    data = copy.deepcopy(MINI_CATALOG)
    data["entries"]["T1000"]["colour"] = "red"
    path = write_yaml(tmp_path / "bad.yaml", data)
    with pytest.raises(CatalogError, match="invalid catalogue file"):
        Catalog.from_files([path])


def test_unknown_framework_is_rejected(tmp_path: Path) -> None:
    data = copy.deepcopy(MINI_CATALOG)
    data["entries"]["T1000"]["framework"] = "d3fend"
    path = write_yaml(tmp_path / "bad.yaml", data)
    with pytest.raises(CatalogError, match="invalid catalogue file"):
        Catalog.from_files([path])
