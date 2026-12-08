"""Load and validate the detection-rule backlog (``backlog/rules.yaml``).

The backlog is the single source of truth for the rules planned in README
section 8. Milestone M0's acceptance criterion is that *every planned rule has
an issue with ATT&CK/ATLAS mapping*; this module enforces the "with mapping"
half mechanically:

* rule identifiers follow ``AW-<CATEGORY>-NNN`` and are unique;
* every rule has at least one ATT&CK and one ATLAS identifier;
* every ATT&CK, ATLAS and OWASP identifier exists in the pinned
  :class:`~agentwatch.catalog.Catalog` and belongs to the expected framework.
"""

import re
from enum import StrEnum
from pathlib import Path
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError

from agentwatch.catalog import Catalog, Framework
from agentwatch.fileio import load_yaml_mapping

RULE_ID_PATTERN = re.compile(r"^AW-(?P<prefix>[A-Z]+)-(?P<number>\d{3})$")


class BacklogError(Exception):
    """Raised when the backlog file is malformed or fails validation."""


class Category(StrEnum):
    """Rule category; also the GitHub label and the ``rules/`` sub-directory."""

    CREDENTIAL_ACCESS = "credential_access"
    EXFILTRATION = "exfiltration"
    EXECUTION = "execution"
    PERSISTENCE = "persistence"
    DEFENSE_EVASION = "defense_evasion"
    MCP = "mcp"
    AGENT_BEHAVIOR = "agent_behavior"


CATEGORY_PREFIX: dict[Category, str] = {
    Category.CREDENTIAL_ACCESS: "CA",
    Category.EXFILTRATION: "EX",
    Category.EXECUTION: "EXE",
    Category.PERSISTENCE: "PE",
    Category.DEFENSE_EVASION: "DE",
    Category.MCP: "MCP",
    Category.AGENT_BEHAVIOR: "AG",
}
"""Rule-ID prefix required for each category (README section 8)."""


class LogSource(StrEnum):
    """Planned Sigma ``logsource.category`` for the rule."""

    PROCESS_CREATION = "process_creation"
    FILE_EVENT = "file_event"
    NETWORK_CONNECTION = "network_connection"
    DNS_QUERY = "dns_query"
    AGENT_TOOL = "agent_tool"
    MCP = "mcp"


class RuleKind(StrEnum):
    """How the detection is evaluated."""

    SINGLE_EVENT = "single_event"
    CORRELATION = "correlation"
    SCHEDULED = "scheduled"


class Level(StrEnum):
    """Planned Sigma severity level."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class DataSource(StrEnum):
    """Telemetry source that can feed the rule."""

    ESLOGGER = "eslogger"
    TETRAGON = "tetragon"
    CLAUDE_HOOKS = "claude_hooks"
    MCP_TAP = "mcp_tap"


Text = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]


class Rule(BaseModel):
    """One planned detection rule.

    Attributes:
        id: Stable rule identifier, e.g. ``AW-CA-001``.
        title: One-line rule title.
        category: Rule category (see :class:`Category`).
        logsource: Planned Sigma log source category.
        kind: Evaluation style.
        level: Planned severity.
        logic: Plain-language detection logic.
        data_sources: Telemetry sources that can feed the rule.
        attack: MITRE ATT&CK technique identifiers.
        atlas: MITRE ATLAS technique identifiers.
        owasp: OWASP LLM / Agentic identifiers.
        deferred: Why the rule is not implemented yet, for a rule that waits
            on telemetry or a later milestone; ``None`` once it is planned for
            the current one. ``agentwatch rules validate`` requires every
            entry without it to have a rule or analytic.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: Annotated[str, StringConstraints(pattern=RULE_ID_PATTERN.pattern)]
    title: Annotated[Text, StringConstraints(max_length=100)]
    category: Category
    logsource: LogSource
    kind: RuleKind
    level: Level
    logic: Text
    data_sources: Annotated[tuple[DataSource, ...], Field(min_length=1)]
    attack: Annotated[tuple[str, ...], Field(min_length=1)]
    atlas: Annotated[tuple[str, ...], Field(min_length=1)]
    owasp: tuple[str, ...] = ()
    deferred: Text | None = None


class BacklogFile(BaseModel):
    """Schema of ``backlog/rules.yaml``."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    rules: Annotated[tuple[Rule, ...], Field(min_length=1)]


def load_backlog(path: Path, catalog: Catalog) -> tuple[Rule, ...]:
    """Load ``path`` and validate every rule against ``catalog``.

    Args:
        path: Backlog YAML file.
        catalog: Pinned identifier catalogue.

    Returns:
        The rules in file order.

    Raises:
        BacklogError: If the file does not match the schema or any rule fails
            validation. The message lists every problem found, not just the
            first.

    Example:
        >>> rules = load_backlog(Path("backlog/rules.yaml"), catalog)
        >>> rules[0].id
        'AW-CA-001'
    """
    rules = parse_backlog_file(path)
    problems = validate_rules(rules, catalog)
    if problems:
        msg = f"{path}: {len(problems)} problem(s):\n" + "\n".join(f"- {p}" for p in problems)
        raise BacklogError(msg)
    return rules


def parse_backlog_file(path: Path) -> tuple[Rule, ...]:
    """Parse ``path`` against the backlog schema without catalogue checks.

    :mod:`agentwatch.refresh` uses this to learn which identifiers to pull
    from upstream before a catalogue exists.

    Args:
        path: Backlog YAML file.

    Returns:
        The schema-valid rules in file order.

    Raises:
        BacklogError: If the file does not match the schema.
    """
    try:
        return BacklogFile.model_validate(load_yaml_mapping(path)).rules
    except ValidationError as exc:
        msg = f"{path}: invalid backlog file:\n{exc}"
        raise BacklogError(msg) from exc


def validate_rules(rules: tuple[Rule, ...], catalog: Catalog) -> list[str]:
    """Return every cross-field and catalogue problem in ``rules``.

    Args:
        rules: Schema-valid rules.
        catalog: Pinned identifier catalogue.

    Returns:
        Human-readable problem descriptions; empty when the backlog is valid.
    """
    problems: list[str] = []
    seen: set[str] = set()
    for rule in rules:
        if rule.id in seen:
            problems.append(f"{rule.id}: duplicate rule id")
        seen.add(rule.id)
        problems.extend(_check_prefix(rule))
        problems.extend(_check_mappings(rule, catalog))
    return problems


def _check_prefix(rule: Rule) -> list[str]:
    match = RULE_ID_PATTERN.match(rule.id)
    expected = CATEGORY_PREFIX[rule.category]
    if match is None or match["prefix"] != expected:
        return [f"{rule.id}: category {rule.category} requires the AW-{expected}- prefix"]
    return []


def _check_mappings(rule: Rule, catalog: Catalog) -> list[str]:
    expected: list[tuple[str, tuple[str, ...], set[Framework]]] = [
        ("attack", rule.attack, {Framework.ATTACK}),
        ("atlas", rule.atlas, {Framework.ATLAS}),
        ("owasp", rule.owasp, {Framework.OWASP_LLM, Framework.OWASP_ASI}),
    ]
    problems: list[str] = []
    for field, identifiers, frameworks in expected:
        if len(set(identifiers)) != len(identifiers):
            problems.append(f"{rule.id}: duplicate identifier in {field}")
        for identifier in identifiers:
            if identifier not in catalog:
                problems.append(f"{rule.id}: {field} identifier {identifier} is not catalogued")
            elif catalog.get(identifier).framework not in frameworks:
                problems.append(f"{rule.id}: {identifier} is not a valid {field} identifier")
    return problems
