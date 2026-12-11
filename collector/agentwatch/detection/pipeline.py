"""The AgentWatch pySigma processing pipeline (Sigma ``product: agentwatch``).

AgentWatch rules name schema fields directly (``file.path``,
``agent.session_id``), so the pipeline does not rename fields. What it adds is
the meaning of each Sigma log source category in terms of the event schema
(``docs/schema.md``), so that one rule converts to the same logic on every
backend:

========================  ==================================================
Sigma category            Events it selects
========================  ==================================================
``process_creation``      ``event.action`` is ``exec`` (sensor) or
                          ``tool_call`` (agent or MCP tool call)
``file_event``            ``event.category`` is ``file``
``network_connection``    ``event.category`` is ``network``
``agent_tool``            ``event.category`` is ``agent_tool``
``mcp``                   ``event.category`` is ``mcp``
========================  ==================================================

In ``process_creation`` rules, ``process.command_line`` also matches
``tool.input.command``: a shell command an agent runs through its Bash tool
(or an MCP tool that takes a ``command`` argument) is the same string the
sensor records when the shell starts. One rule therefore covers hosts that
run only the hook logger, only a sensor, or both (ADR 0017).

A rule with another product or category fails conversion with a message
instead of silently matching every event.

The pipeline is also installed as the pySigma plugin ``agentwatch`` (see
``collector/sigma/pipelines/agentwatch``), so ``sigma convert -p agentwatch``
uses this exact object.

A second pipeline, ``agentwatch_opensearch``, is stacked on top of it for
Lucene queries that run in OpenSearch (the lab and its monitors). The lab maps
tool-specific objects such as ``tool.input`` as ``flat_object``, and
OpenSearch 3.x matches a wildcard on a ``flat_object`` sub-field only as a
prefix (``tool.input.command:cat*`` matches, ``tool.input.command:*ssh*``
never does). The same test against the object's ``_valueAndPath`` sub-field,
whose terms are ``<path>=<value>``, matches those patterns, so the pipeline
rewrites ``tool.input.command|contains: x`` into
``tool.input._valueAndPath: "tool.input.command=*x*"``. Exact values and
prefixes stay on the sub-field, the only place OpenSearch matches them
(ADR 0017).
"""

from dataclasses import dataclass

from sigma.processing.conditions import LogsourceCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import (
    AddConditionTransformation,
    FieldMappingTransformation,
    RuleFailureTransformation,
)
from sigma.processing.transformations.base import DetectionItemTransformation
from sigma.rule import SigmaDetection, SigmaDetectionItem
from sigma.types import SigmaString, SpecialChars

PRODUCT = "agentwatch"
"""Sigma ``logsource.product`` of every AgentWatch rule."""

PIPELINE_NAME = "agentwatch"
"""Name of the pipeline, also its pySigma plugin identifier."""

CATEGORY_CONDITIONS: dict[str, dict[str, str | list[str]]] = {
    "process_creation": {"event.action": ["exec", "tool_call"]},
    "file_event": {"event.category": "file"},
    "network_connection": {"event.category": "network"},
    "agent_tool": {"event.category": "agent_tool"},
    "mcp": {"event.category": "mcp"},
}
"""Event-schema condition added to rules of each supported category."""

COMMAND_LINE_FIELDS: list[str] = ["process.command_line", "tool.input.command"]
"""Fields that ``process.command_line`` expands to in ``process_creation`` rules."""

OPENSEARCH_PIPELINE_NAME = "agentwatch_opensearch"
"""Name of the OpenSearch add-on pipeline, also its pySigma plugin identifier."""

FLAT_OBJECT_FIELDS: tuple[str, ...] = ("tool.input",)
"""Event fields the lab maps as ``flat_object`` (checked against the mapping in tests)."""


def agentwatch_pipeline() -> ProcessingPipeline:
    """Build the AgentWatch processing pipeline.

    Returns:
        A pipeline that adds the event conditions of each log source category,
        widens ``process.command_line`` to agent tool commands, and rejects
        rules it cannot express.

    Example:
        >>> from sigma.backends.sqlite import sqliteBackend
        >>> backend = sqliteBackend(agentwatch_pipeline())
    """
    supported = [LogsourceCondition(category=c, product=PRODUCT) for c in CATEGORY_CONDITIONS]
    items = [
        ProcessingItem(
            identifier="agentwatch_unsupported_logsource",
            transformation=RuleFailureTransformation(
                "AgentWatch rules need logsource product 'agentwatch' and one of the "
                f"categories {', '.join(CATEGORY_CONDITIONS)}"
            ),
            rule_conditions=list(supported),
            rule_condition_linking=any,
            rule_condition_negation=True,
        ),
        ProcessingItem(
            identifier="agentwatch_command_line",
            transformation=FieldMappingTransformation(
                {"process.command_line": list(COMMAND_LINE_FIELDS)}
            ),
            rule_conditions=[LogsourceCondition(category="process_creation", product=PRODUCT)],
        ),
    ]
    items.extend(
        ProcessingItem(
            identifier=f"agentwatch_{category}",
            transformation=AddConditionTransformation(dict(conditions)),
            rule_conditions=[LogsourceCondition(category=category, product=PRODUCT)],
        )
        for category, conditions in CATEGORY_CONDITIONS.items()
    )
    return ProcessingPipeline(name=PIPELINE_NAME, priority=20, items=items)


def needs_value_and_path(value: SigmaString) -> bool:
    """Return True if OpenSearch cannot match ``value`` on a ``flat_object`` sub-field.

    Exact values and prefixes (wildcards only at the end) work on the
    sub-field; any other wildcard needs ``_valueAndPath``.

    Args:
        value: A Sigma string with modifiers applied.

    Returns:
        Whether a wildcard appears anywhere but at the end.
    """
    parts = list(value.s)
    while parts and isinstance(parts[-1], SpecialChars):
        parts.pop()
    return any(isinstance(part, SpecialChars) for part in parts)


@dataclass
class FlatObjectPathTransformation(DetectionItemTransformation):
    """Move wildcard tests on a ``flat_object`` sub-field to its ``_valueAndPath`` field.

    ``tool.input.command`` with value ``*ssh*`` becomes ``tool.input._valueAndPath``
    with value ``tool.input.command=*ssh*``, which OpenSearch runs as a wildcard
    query over ``<path>=<value>`` terms. Exact and prefix values stay on the
    sub-field: OpenSearch 3.10.1 matches those there, and rewrites term and
    prefix queries on ``_valueAndPath`` so that they never match. An item
    with both kinds of value is split, keeping its AND/OR value linking.
    Items without string values (``|exists``) are left alone.

    Attributes:
        root: The ``flat_object`` field, for example ``tool.input``.
    """

    root: str

    def apply_detection_item(
        self, detection_item: SigmaDetectionItem
    ) -> SigmaDetection | SigmaDetectionItem | None:
        """Rewrite one detection item if it tests a sub-field of ``root`` with wildcards.

        Args:
            detection_item: The item.

        Returns:
            A detection replacing a split item, else ``None`` (changed in place
            or left alone).
        """
        field = detection_item.field
        values = detection_item.value
        if field is None or not field.startswith(f"{self.root}."):
            return None
        strings = [value for value in values if isinstance(value, SigmaString)]
        if len(strings) != len(values):
            return None
        moved = [SigmaString(f"{field}=") + v for v in strings if needs_value_and_path(v)]
        kept = [v for v in strings if not needs_value_and_path(v)]
        if not moved:
            return None
        path_field = f"{self.root}._valueAndPath"
        if not kept:
            detection_item.field = path_field
            detection_item.value = list(moved)
            self.processing_item_applied(detection_item)
            return None
        linking = detection_item.value_linking
        return SigmaDetection(
            [
                SigmaDetectionItem(field, [], list(kept), linking, auto_modifiers=False),
                SigmaDetectionItem(path_field, [], list(moved), linking, auto_modifiers=False),
            ],
            item_linking=linking,
        )


def opensearch_pipeline() -> ProcessingPipeline:
    """Build the add-on pipeline for Lucene queries that run in OpenSearch.

    Use it after :func:`agentwatch_pipeline` (it has a higher priority, so
    pySigma orders it last when both are given).

    Returns:
        A pipeline that moves string tests on ``flat_object`` sub-fields to
        ``_valueAndPath``.

    Example:
        >>> from sigma.backends.elasticsearch import LuceneBackend
        >>> backend = LuceneBackend(agentwatch_pipeline() + opensearch_pipeline())
    """
    items = [
        ProcessingItem(
            identifier=f"agentwatch_flat_object_{root.replace('.', '_')}",
            transformation=FlatObjectPathTransformation(root),
        )
        for root in FLAT_OBJECT_FIELDS
    ]
    return ProcessingPipeline(name=OPENSEARCH_PIPELINE_NAME, priority=30, items=items)
