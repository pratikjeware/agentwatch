"""Pinned catalogue of framework identifiers that rules may reference.

Detection rules carry MITRE ATT&CK, MITRE ATLAS and OWASP identifiers. Those
identifiers change between releases (ATT&CK v20.1 lists ``T1562`` as revoked in favour of
``T1685``, for example), so AgentWatch never trusts an identifier typed by
hand. Instead, every identifier must appear in a catalogue file under
``mappings/``:

* ``mappings/techniques.yaml`` is generated from upstream MITRE data by
  :mod:`agentwatch.refresh` and records the exact release it came from.
* ``mappings/owasp.yaml`` is maintained by hand because OWASP publishes its
  lists only as web pages.

A catalogue file has two keys: ``sources`` (one :class:`Source` per framework)
and ``entries`` (identifier to :class:`Entry`).
"""

from collections.abc import Iterable, Mapping
from enum import StrEnum
from pathlib import Path
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from agentwatch.fileio import load_yaml_mapping


class CatalogError(Exception):
    """Raised when a catalogue file is malformed or catalogues conflict."""


class Framework(StrEnum):
    """Frameworks whose identifiers AgentWatch maps rules to."""

    ATTACK = "attack"
    ATLAS = "atlas"
    OWASP_LLM = "owasp_llm"
    OWASP_ASI = "owasp_asi"


NonEmptyStr = Annotated[str, Field(min_length=1)]


class Source(BaseModel):
    """Provenance of one framework's identifiers.

    Attributes:
        name: Human-readable framework name.
        version: Release the identifiers were taken from.
        url: Where the release can be downloaded or read.
        as_of: Release date (MITRE data) or date last checked (OWASP pages), ISO format.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: NonEmptyStr
    version: NonEmptyStr
    url: NonEmptyStr
    as_of: NonEmptyStr


class Entry(BaseModel):
    """One identifier in a framework.

    Attributes:
        framework: Framework the identifier belongs to.
        name: Official name in the pinned release.
        url: Reference page for the identifier, when the framework has one.
        tactics: ATT&CK tactic short names; empty for other frameworks.
        maturity: ATLAS maturity level; ``None`` for other frameworks.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    framework: Framework
    name: NonEmptyStr
    url: str | None = None
    tactics: tuple[str, ...] = ()
    maturity: str | None = None


class CatalogFile(BaseModel):
    """Schema of one catalogue file on disk."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    sources: dict[Framework, Source]
    entries: dict[str, Entry]


class Catalog:
    """Merged, read-only view over one or more catalogue files.

    Example:
        >>> catalog = Catalog.from_files([Path("mappings/techniques.yaml")])
        >>> catalog.get("T1552.001").name
        'Credentials In Files'
    """

    def __init__(self, sources: Mapping[Framework, Source], entries: Mapping[str, Entry]) -> None:
        """Create a catalogue from already-validated parts.

        Args:
            sources: Provenance per framework.
            entries: Identifier to entry.

        Raises:
            CatalogError: If an entry's framework has no source.
        """
        missing = {e.framework for e in entries.values()} - set(sources)
        if missing:
            names = ", ".join(sorted(missing))
            msg = f"entries reference frameworks without a source: {names}"
            raise CatalogError(msg)
        self._sources = dict(sources)
        self._entries = dict(entries)

    @classmethod
    def from_files(cls, paths: Iterable[Path]) -> "Catalog":
        """Load and merge catalogue files.

        Args:
            paths: Catalogue YAML files to merge.

        Returns:
            The merged catalogue.

        Raises:
            CatalogError: If a file is malformed or two files define the same
                framework source or identifier.
        """
        sources: dict[Framework, Source] = {}
        entries: dict[str, Entry] = {}
        for path in paths:
            parsed = _parse_file(path)
            _merge_unique(sources, parsed.sources, path, "framework source")
            _merge_unique(entries, parsed.entries, path, "identifier")
        return cls(sources, entries)

    @classmethod
    def from_directory(cls, directory: Path) -> "Catalog":
        """Load every ``*.yaml`` catalogue file in ``directory``.

        Args:
            directory: Usually ``mappings/``.

        Returns:
            The merged catalogue.

        Raises:
            CatalogError: If the directory has no catalogue files, or as
                :meth:`from_files`.
        """
        paths = sorted(directory.glob("*.yaml"))
        if not paths:
            msg = f"{directory}: no catalogue files (*.yaml) found"
            raise CatalogError(msg)
        return cls.from_files(paths)

    @property
    def sources(self) -> Mapping[Framework, Source]:
        """Provenance per framework."""
        return dict(self._sources)

    def __contains__(self, identifier: object) -> bool:
        """Return whether ``identifier`` is catalogued."""
        return identifier in self._entries

    def get(self, identifier: str) -> Entry:
        """Return the entry for ``identifier``.

        Args:
            identifier: A catalogued identifier such as ``AML.T0051.001``.

        Returns:
            The matching entry.

        Raises:
            CatalogError: If the identifier is not catalogued.
        """
        try:
            return self._entries[identifier]
        except KeyError as exc:
            msg = f"identifier {identifier!r} is not in the catalogue"
            raise CatalogError(msg) from exc

    def url_for(self, identifier: str) -> str:
        """Return the best reference URL for ``identifier``.

        Falls back to the framework source URL when the entry has none.

        Args:
            identifier: A catalogued identifier.

        Returns:
            A URL string.
        """
        entry = self.get(identifier)
        return entry.url or self._sources[entry.framework].url


def _parse_file(path: Path) -> CatalogFile:
    try:
        return CatalogFile.model_validate(load_yaml_mapping(path))
    except ValidationError as exc:
        msg = f"{path}: invalid catalogue file:\n{exc}"
        raise CatalogError(msg) from exc


def _merge_unique[K, V](target: dict[K, V], new: Mapping[K, V], path: Path, what: str) -> None:
    duplicates = sorted(str(key) for key in new if key in target)
    if duplicates:
        msg = f"{path}: duplicate {what} already defined elsewhere: {', '.join(duplicates)}"
        raise CatalogError(msg)
    target.update(new)
