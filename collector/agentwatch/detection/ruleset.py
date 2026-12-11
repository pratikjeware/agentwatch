"""Load the Sigma rules under ``rules/`` and check their metadata.

``sigma check`` validates Sigma syntax. This module checks what AgentWatch
adds on top (AGENTS.md, project-specific gates; ADR 0018):

* every rule document has a ``name``: the backlog identifier (``AW-CA-001``)
  for a detection, or ``aw_base_<words>`` for a correlation base rule;
* a detection matches its backlog entry: kind, level, log source category,
  directory, and exactly the backlog's ATT&CK, ATLAS and OWASP identifiers as
  tags, each of which must exist in the pinned catalogue;
* base rules are ``informational``, referenced by a correlation, and not
  generated on their own;
* every field a rule tests exists in the event schema (a misspelt field makes
  a rule silently never match);
* every backlog entry is implemented, by a Sigma rule or a scheduled
  analytic, or is marked ``deferred`` with a reason.

Test-log coverage is checked by :mod:`agentwatch.detection.testcases`.
"""

import re
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path

import yaml
from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule, SigmaCorrelationType
from sigma.exceptions import SigmaError, SigmaRuleLocation
from sigma.rule import SigmaDetection, SigmaDetectionItem, SigmaLevel, SigmaRule

from agentwatch.backlog import Rule as BacklogRule
from agentwatch.backlog import RuleKind
from agentwatch.catalog import Catalog, Framework
from agentwatch.detection.pipeline import CATEGORY_CONDITIONS, PRODUCT
from agentwatch.fileio import FileInputError, read_text_bounded

AnyRule = SigmaRule | SigmaCorrelationRule

BASE_NAME = re.compile(r"^aw_base_[a-z0-9_]+$")
DETECTION_NAME = re.compile(r"^AW-[A-Z]+-\d{3}$")
CORRELATION_DIR = "correlation"
SEQUENCE_DIR = "sequence"
THRESHOLD_DIR = "threshold"
FREE_FORM_PREFIXES = ("tool.input.",)
"""Fields whose keys depend on the tool; any sub-key is accepted."""

SEQUENCE_TYPES = frozenset({SigmaCorrelationType.TEMPORAL, SigmaCorrelationType.TEMPORAL_ORDERED})
MAX_RULE_FILE_BYTES = 256 * 1024


class RuleSetError(Exception):
    """Raised when ``rules/`` cannot be parsed or its rules fail the checks."""


@dataclass(frozen=True)
class RuleSet:
    """The parsed rules and the files they came from.

    Attributes:
        root: The ``rules/`` directory.
        collection: All rules, with correlation references resolved.
    """

    root: Path
    collection: SigmaCollection

    @property
    def rules(self) -> list[AnyRule]:
        """Every rule document, in file order."""
        return list(self.collection.rules)

    def by_name(self) -> dict[str, AnyRule]:
        """Map each rule's ``name`` to the rule (names are checked to be unique)."""
        return {rule.name: rule for rule in self.rules if rule.name}

    def detections(self) -> list[AnyRule]:
        """Rules named after a backlog entry (the ones that raise alerts)."""
        return [r for r in self.rules if r.name and DETECTION_NAME.match(r.name)]

    def base_rules(self) -> list[SigmaRule]:
        """Correlation base rules."""
        return [r for r in self.rules if isinstance(r, SigmaRule) and _is_base(r)]

    def path_of(self, rule: AnyRule) -> Path:
        """The file a rule was loaded from, relative to the repository."""
        if rule.source is None:
            msg = f"rule {rule.name or rule.title!r} has no source file"
            raise RuleSetError(msg)
        return rule.source.path


def _is_base(rule: AnyRule) -> bool:
    return bool(rule.name and BASE_NAME.match(rule.name))


def rule_files(root: Path) -> list[Path]:
    """Every ``*.yml`` file under ``root``, sorted.

    Args:
        root: The rules directory.

    Returns:
        Sorted rule file paths.

    Raises:
        RuleSetError: If ``root`` is not a directory or holds no rules.
    """
    if not root.is_dir():
        msg = f"{root}: rules directory not found"
        raise RuleSetError(msg)
    files = sorted(root.rglob("*.yml"))
    if not files:
        msg = f"{root}: no *.yml rule files"
        raise RuleSetError(msg)
    return files


def load_ruleset(root: Path) -> RuleSet:
    """Parse every rule file under ``root`` and resolve correlation references.

    Args:
        root: The rules directory.

    Returns:
        The parsed rule set.

    Raises:
        RuleSetError: If a file is unreadable or not valid Sigma.

    Example:
        >>> ruleset = load_ruleset(Path("rules"))
        >>> ruleset.by_name()["AW-CA-001"].title
        'AI Agent Reads Cloud Credential Files'
    """
    collections = []
    for path in rule_files(root):
        try:
            text = read_text_bounded(path, MAX_RULE_FILE_BYTES)
            collections.append(
                SigmaCollection.from_yaml(
                    text, source=SigmaRuleLocation(path), resolve_references=False
                )
            )
        except (FileInputError, SigmaError, yaml.YAMLError) as exc:
            msg = f"{path}: {exc}"
            raise RuleSetError(msg) from exc
    try:
        collection = SigmaCollection.merge(collections, resolve_references=True)
    except SigmaError as exc:
        msg = f"{root}: {exc}"
        raise RuleSetError(msg) from exc
    return RuleSet(root, collection)


def identifier_tag(identifier: str, framework: Framework) -> str:
    """Return the Sigma tag for a catalogue identifier.

    Args:
        identifier: For example ``T1552.001``, ``AML.T0051.001`` or ``LLM01:2026``.
        framework: The identifier's framework.

    Returns:
        ``attack.t1552.001``, ``atlas.aml.t0051.001`` or ``owasp.llm01-2026``.
    """
    namespace = {
        Framework.ATTACK: "attack",
        Framework.ATLAS: "atlas",
        Framework.OWASP_LLM: "owasp",
        Framework.OWASP_ASI: "owasp",
    }[framework]
    return f"{namespace}.{identifier.lower().replace(':', '-')}"


@dataclass(frozen=True)
class CheckContext:
    """What rules are checked against.

    Attributes:
        backlog: Backlog entries by identifier.
        catalog: Pinned framework identifiers.
        schema_fields: Dotted leaf fields of the event schema.
        analytics: Backlog identifiers implemented as scheduled analytics.
    """

    backlog: Mapping[str, BacklogRule]
    catalog: Catalog
    schema_fields: frozenset[str]
    analytics: frozenset[str]


def check_ruleset(ruleset: RuleSet, context: CheckContext) -> list[str]:
    """Return every metadata problem in ``ruleset``.

    Args:
        ruleset: Parsed rules.
        context: Backlog, catalogue, schema fields and analytics.

    Returns:
        Problem descriptions, each starting with the rule or file at fault;
        empty when the rules pass.
    """
    problems = _check_identity(ruleset)
    referenced = {
        ref.rule.name
        for rule in ruleset.rules
        if isinstance(rule, SigmaCorrelationRule)
        for ref in rule.rules or []
        if isinstance(ref.rule, SigmaRule | SigmaCorrelationRule)
    }
    for rule in ruleset.rules:
        label = rule.name or str(ruleset.path_of(rule))
        found = _check_common(rule)
        if _is_base(rule):
            found += _check_base(rule, referenced)
        elif rule.name and rule.name in context.backlog:
            found += _check_detection(rule, context.backlog[rule.name], context)
        else:
            found.append("name is neither a backlog identifier nor aw_base_<words>")
        entry = context.backlog.get(rule.name or "")
        found += _check_location(ruleset, rule, entry.category if entry else None)
        found += [f"unknown field {f!r}" for f in _unknown_fields(rule, context.schema_fields)]
        problems += [f"{label}: {problem}" for problem in found]
    return problems + _check_backlog_coverage(ruleset, context)


def _check_identity(ruleset: RuleSet) -> list[str]:
    problems = []
    seen_ids: dict[str, str] = {}
    seen_names: set[str] = set()
    for rule in ruleset.rules:
        label = str(ruleset.path_of(rule))
        if rule.id is None:
            problems.append(f"{label}: rule {rule.title!r} has no id")
        elif str(rule.id) in seen_ids:
            problems.append(f"{label}: id {rule.id} also used in {seen_ids[str(rule.id)]}")
        else:
            seen_ids[str(rule.id)] = label
        if not rule.name:
            problems.append(f"{label}: rule {rule.title!r} has no name")
        elif rule.name in seen_names:
            problems.append(f"{label}: duplicate name {rule.name}")
        seen_names.add(rule.name or "")
    return problems


def _check_common(rule: AnyRule) -> list[str]:
    missing = [
        attribute
        for attribute, value in (
            ("title", rule.title),
            ("status", rule.status),
            ("description", rule.description),
            ("author", rule.author),
            ("date", rule.date),
            ("level", rule.level),
            ("falsepositives", rule.falsepositives),
        )
        if not value
    ]
    problems = [f"missing {attribute}" for attribute in missing]
    if isinstance(rule, SigmaRule):
        logsource = rule.logsource
        if logsource.product != PRODUCT or logsource.category not in CATEGORY_CONDITIONS:
            problems.append(
                f"logsource must be product {PRODUCT} with a category in "
                f"{', '.join(CATEGORY_CONDITIONS)}"
            )
    return problems


def _check_base(rule: AnyRule, referenced: set[str | None]) -> list[str]:
    problems = []
    if not isinstance(rule, SigmaRule):
        problems.append("a base rule must be a single-event rule")
    if rule.level != SigmaLevel.INFORMATIONAL:
        problems.append("a base rule must have level informational")
    if rule.name not in referenced:
        problems.append("base rule is not referenced by any correlation rule")
    return problems


def _check_detection(rule: AnyRule, entry: BacklogRule, context: CheckContext) -> list[str]:
    problems = []
    expected_kind = (
        RuleKind.CORRELATION if isinstance(rule, SigmaCorrelationRule) else RuleKind.SINGLE_EVENT
    )
    if entry.kind != expected_kind:
        problems.append(f"backlog kind is {entry.kind}, the rule is {expected_kind}")
    if rule.level is None or rule.level.name.lower() != entry.level:
        problems.append(f"level must be {entry.level} as in the backlog")
    if isinstance(rule, SigmaRule) and rule.logsource.category != entry.logsource:
        problems.append(f"logsource category must be {entry.logsource} as in the backlog")
    if isinstance(rule, SigmaCorrelationRule) and rule.generate:
        problems.append("set generate: false so the base rules do not alert on their own")
    return problems + _check_tags(rule, entry, context.catalog)


def _check_tags(rule: AnyRule, entry: BacklogRule, catalog: Catalog) -> list[str]:
    tags = {str(tag) for tag in rule.tags}
    expected: dict[str, str] = {}
    tactics: set[str] = set()
    for identifier in (*entry.attack, *entry.atlas, *entry.owasp):
        if identifier not in catalog:
            continue  # reported by `agentwatch backlog validate`
        catalog_entry = catalog.get(identifier)
        expected[identifier_tag(identifier, catalog_entry.framework)] = identifier
        tactics.update(f"attack.{tactic}" for tactic in catalog_entry.tactics)
    problems = [
        f"missing tag {tag} ({identifier} in the backlog)"
        for tag, identifier in sorted(expected.items())
        if tag not in tags
    ]
    problems += [
        f"tag {tag} is not in the backlog mapping" for tag in sorted(tags - set(expected) - tactics)
    ]
    return problems


def _check_location(ruleset: RuleSet, rule: AnyRule, category: str | None) -> list[str]:
    path = ruleset.path_of(rule)
    try:
        parts = path.relative_to(ruleset.root).parts[:-1]
    except ValueError:
        return [f"{path} is outside {ruleset.root}"]
    expected = [_expected_dir(r, category) for r in _users(ruleset, rule)]
    wrong = sorted({e for e in expected if e != parts})
    return [f"belongs in {ruleset.root.joinpath(*e)}/, found in {path.parent}/" for e in wrong]


def _users(ruleset: RuleSet, rule: AnyRule) -> list[AnyRule]:
    """The rule itself, or for a base rule every correlation that references it.

    A base rule lives next to its correlations so that ``scripts/convert_all.sh``
    can convert one directory per correlation group.
    """
    if not _is_base(rule):
        return [rule]
    return [
        other
        for other in ruleset.rules
        if isinstance(other, SigmaCorrelationRule)
        and any(ref.rule is rule for ref in other.rules or [])
    ]


def _expected_dir(rule: AnyRule, category: str | None) -> tuple[str, ...]:
    if isinstance(rule, SigmaCorrelationRule):
        kind = SEQUENCE_DIR if rule.type in SEQUENCE_TYPES else THRESHOLD_DIR
        return (CORRELATION_DIR, kind)
    return (category or "",)


def _check_backlog_coverage(ruleset: RuleSet, context: CheckContext) -> list[str]:
    names = set(ruleset.by_name())
    problems = []
    for identifier, entry in context.backlog.items():
        implemented = identifier in names or identifier in context.analytics
        if implemented and entry.deferred:
            problems.append(f"{identifier}: implemented, so remove `deferred` from the backlog")
        elif not implemented and not entry.deferred:
            problems.append(
                f"{identifier}: no rule or analytic implements it and the backlog does not "
                "mark it deferred"
            )
        if identifier in context.analytics and entry.kind != RuleKind.SCHEDULED:
            problems.append(f"{identifier}: an analytic implements it, so its kind is scheduled")
    return problems


def detection_items(detection: SigmaDetection) -> Iterator[SigmaDetectionItem]:
    """Yield the detection items of a detection, depth first.

    Args:
        detection: One named detection of a rule.

    Yields:
        Every leaf detection item.
    """
    for item in detection.detection_items:
        if isinstance(item, SigmaDetection):
            yield from detection_items(item)
        else:
            yield item


def rule_fields(rule: AnyRule) -> set[str]:
    """Return the event fields a rule tests (or groups or counts by).

    Args:
        rule: A single-event or correlation rule.

    Returns:
        Dotted field names as written in the rule.
    """
    if isinstance(rule, SigmaCorrelationRule):
        fields = set(rule.group_by or [])
        fieldref = getattr(rule.condition, "fieldref", None)
        if isinstance(fieldref, str):
            fields.add(fieldref)
        elif isinstance(fieldref, list):
            fields.update(fieldref)
        return fields
    return {
        item.field
        for detection in rule.detection.detections.values()
        for item in detection_items(detection)
        if item.field is not None
    }


def _unknown_fields(rule: AnyRule, schema_fields: Iterable[str]) -> list[str]:
    known = frozenset(schema_fields)
    return sorted(
        field
        for field in rule_fields(rule)
        if field not in known and not field.startswith(FREE_FORM_PREFIXES)
    )
