"""Build the OpenSearch index template from the event JSON Schema.

The template is generated rather than hand-written so that a schema change
cannot silently leave a field unmapped (ADR 0016). It uses ``dynamic:
strict``: a document with a field the schema does not define is rejected by
OpenSearch and reported, instead of being indexed under a guessed type.

Type rules, from the JSON Schema of each leaf:

* ``string`` → ``keyword`` (exact match, aggregations), except the fields in
  :data:`TEXT_FIELDS` (free text) and :data:`IP_FIELDS`;
  ``format: date-time`` → ``date_nanos``, because events from one process can
  share a millisecond and their order matters.
* ``integer`` → ``long``, ``number`` → ``double``, ``boolean`` → ``boolean``.
* An object with no fixed properties (``tool.input``, whose keys depend on
  the tool) → ``flat_object``, so ``tool.input.command`` is still searchable
  without one mapping per key.
* Arrays map to their item type; ``$ref`` and ``anyOf [..., null]`` unwrap.
"""

import json
from collections.abc import Iterator, Mapping
from typing import Any

INDEX_PATTERN = "agentwatch-events-*"
"""Daily event indices, ``agentwatch-events-YYYY.MM.DD`` (UTC)."""

TEMPLATE_NAME = "agentwatch-events"
"""Name of the composable index template in OpenSearch."""

KEYWORD_IGNORE_ABOVE = 8191
"""Longest keyword value indexed, in characters.

Lucene refuses terms over 32766 bytes; 8191 characters is the most that is
always under that limit in UTF-8 (4 bytes per character). Longer values stay
in ``_source`` but are not searchable as keywords.
"""

TEXT_FIELDS = frozenset({"message", "tool.response_excerpt", "mcp.tool_description"})
"""Free text: analysed for full-text search, not aggregatable."""

KEYWORD_AND_TEXT_FIELDS = frozenset({"process.command_line", "file.path", "file.target_path"})
"""Keywords that also get a ``.text`` sub-field for word search."""

IP_FIELDS = frozenset({"destination.ip"})
"""Strings that are always IP addresses (CIDR queries)."""


class MappingError(Exception):
    """Raised when the schema has a construct the template builder cannot map."""


def _resolve(node: Mapping[str, Any], defs: Mapping[str, Any]) -> Mapping[str, Any]:
    """Follow ``$ref`` and drop the ``null`` branch of ``anyOf``."""
    if "$ref" in node:
        name = str(node["$ref"]).removeprefix("#/$defs/")
        if name not in defs:
            msg = f"unknown schema reference {node['$ref']}"
            raise MappingError(msg)
        return _resolve(defs[name], defs)
    if "anyOf" in node:
        branches = [b for b in node["anyOf"] if b.get("type") != "null"]
        if len(branches) != 1:
            msg = f"anyOf with {len(branches)} non-null branches is not mappable"
            raise MappingError(msg)
        return _resolve(branches[0], defs)
    return node


def _string_mapping(path: str, node: Mapping[str, Any]) -> dict[str, Any]:
    if node.get("format") == "date-time":
        return {"type": "date_nanos", "format": "strict_date_optional_time_nanos"}
    if path in TEXT_FIELDS:
        return {"type": "text"}
    if path in IP_FIELDS:
        return {"type": "ip"}
    keyword: dict[str, Any] = {"type": "keyword", "ignore_above": KEYWORD_IGNORE_ABOVE}
    if path in KEYWORD_AND_TEXT_FIELDS:
        keyword["fields"] = {"text": {"type": "text"}}
    return keyword


_SCALARS = {"integer": "long", "number": "double", "boolean": "boolean"}


def _field_mapping(path: str, node: Mapping[str, Any], defs: Mapping[str, Any]) -> dict[str, Any]:
    node = _resolve(node, defs)
    kind = node.get("type")
    if kind == "array":
        return _field_mapping(path, node.get("items", {}), defs)
    if kind == "object" and "properties" in node:
        return {"properties": _properties(path, node, defs)}
    if kind == "object":
        return {"type": "flat_object"}
    if kind == "string":
        return _string_mapping(path, node)
    if isinstance(kind, str) and kind in _SCALARS:
        return {"type": _SCALARS[kind]}
    msg = f"{path}: no OpenSearch mapping for JSON Schema type {kind!r}"
    raise MappingError(msg)


def _properties(prefix: str, node: Mapping[str, Any], defs: Mapping[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for name, child in sorted(node["properties"].items()):
        path = f"{prefix}.{name}" if prefix else name
        result[name] = _field_mapping(path, child, defs)
    return result


def build_mappings(schema: Mapping[str, Any]) -> dict[str, Any]:
    """Build the ``mappings`` object for event indices.

    Args:
        schema: The event JSON Schema (``schema/agentwatch_event.schema.json``).

    Returns:
        An OpenSearch mappings object with ``dynamic: strict``.

    Raises:
        MappingError: If a schema construct has no mapping rule.

    Example:
        >>> build_mappings(schema)["properties"]["tool"]["properties"]["input"]
        {'type': 'flat_object'}
    """
    defs = schema.get("$defs", {})
    return {"dynamic": "strict", "properties": _properties("", schema, defs)}


def build_index_template(schema: Mapping[str, Any]) -> dict[str, Any]:
    """Build the composable index template for ``agentwatch-events-*``.

    One shard and no replicas: the lab is a single node, and a replica could
    never be assigned (the cluster would stay yellow).

    Args:
        schema: The event JSON Schema.

    Returns:
        The body for ``PUT _index_template/agentwatch-events``.

    Raises:
        MappingError: If a schema construct has no mapping rule.
    """
    return {
        "index_patterns": [INDEX_PATTERN],
        "priority": 100,
        "_meta": {"generated_by": "agentwatch lab template", "source": "schema/"},
        "template": {
            "settings": {"index": {"number_of_shards": 1, "number_of_replicas": 0}},
            "mappings": build_mappings(schema),
        },
    }


def render_index_template(schema: Mapping[str, Any]) -> str:
    """Serialise :func:`build_index_template` as stable, reviewable JSON.

    Args:
        schema: The event JSON Schema.

    Returns:
        Indented JSON with a trailing newline.
    """
    return json.dumps(build_index_template(schema), indent=2, sort_keys=True) + "\n"


def leaf_fields(mappings: Mapping[str, Any], prefix: str = "") -> Iterator[tuple[str, str]]:
    """Yield ``(dotted path, type)`` for every leaf and sub-field of a mapping.

    Args:
        mappings: A mappings (or ``properties`` parent) object.
        prefix: Path of ``mappings`` itself; empty at the root.

    Yields:
        Pairs such as ``("tool.name", "keyword")`` and
        ``("file.path.text", "text")``.
    """
    for name, field in mappings.get("properties", {}).items():
        path = f"{prefix}.{name}" if prefix else name
        if "properties" in field:
            yield from leaf_fields(field, path)
            continue
        yield path, field["type"]
        for sub, sub_field in field.get("fields", {}).items():
            yield f"{path}.{sub}", sub_field["type"]


AGGREGATABLE_TYPES = frozenset({"keyword", "long", "double", "boolean", "date_nanos", "ip"})
"""Field types a Dashboards terms, histogram or metric aggregation can use."""


def aggregatable_fields(mappings: Mapping[str, Any]) -> frozenset[str]:
    """Return the dotted paths a dashboard may aggregate on.

    Args:
        mappings: From :func:`build_mappings`.

    Returns:
        Paths whose type is in :data:`AGGREGATABLE_TYPES`.
    """
    return frozenset(path for path, kind in leaf_fields(mappings) if kind in AGGREGATABLE_TYPES)


def date_fields(mappings: Mapping[str, Any]) -> frozenset[str]:
    """Return the dotted paths mapped as dates (shifted by ``replay --rebase-time``).

    Args:
        mappings: From :func:`build_mappings`.

    Returns:
        Paths whose type is ``date_nanos``.
    """
    return frozenset(path for path, kind in leaf_fields(mappings) if kind == "date_nanos")
