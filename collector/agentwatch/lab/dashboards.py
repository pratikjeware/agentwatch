"""The "Agent activity overview" dashboard as OpenSearch Dashboards saved objects.

Saved objects nest JSON inside JSON strings (``visState``, ``panelsJSON``),
which is unreadable to review by hand. The dashboard is therefore declared
here as plain data (:data:`PANELS`) and rendered to
``lab/dashboards/agentwatch-dashboards.ndjson``, the file ``agentwatch lab
setup`` imports. ``agentwatch lab dashboards --check`` fails CI when the
committed file is stale, and :func:`check_fields` fails when a panel uses a
field the index template does not map as aggregatable (ADR 0016).

The panels are views for exploring telemetry, not detections; the Sigma
rules arrive in M4.
"""

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any, Literal

INDEX_PATTERN_ID = "agentwatch-events"
DASHBOARD_ID = "agentwatch-agent-activity"
SEARCH_ID = "agentwatch-latest-events"
TIME_FIELD = "@timestamp"
DASHBOARDS_VERSION = "3.10.0"
"""Dashboards release the panels are written for (``lab/docker-compose.yml``)."""

SENSITIVE_PATH_PATTERNS = (
    "*/.ssh/*",
    "*/.aws/*",
    "*/.config/gcloud/*",
    "*/.azure/*",
    "*/.kube/config",
    "*/.docker/config.json",
    "*/.netrc",
    "*/.git-credentials",
    "*/Library/Keychains/*",
    "*/.claude/settings*.json",
    "*/.cursor/mcp.json",
)
"""Credential stores and agent settings (threat model, section 3: assets)."""

SENSITIVE_FILES_QUERY = "file.path:(" + " or ".join(SENSITIVE_PATH_PATTERNS) + ")"

Kind = Literal["metric", "table", "histogram"]


@dataclass(frozen=True)
class Agg:
    """One aggregation of a visualization.

    Attributes:
        type: ``count``, ``cardinality``, ``terms`` or ``date_histogram``.
        field: Field the aggregation reads (none for ``count``).
        size: Buckets for ``terms``.
        label: Column or series label.
        missing_label: For ``terms``, show documents without the field
            under this label instead of dropping them.
    """

    type: Literal["count", "cardinality", "terms", "date_histogram"]
    field: str | None = None
    size: int = 10
    label: str | None = None
    missing_label: str | None = None


@dataclass(frozen=True)
class Panel:
    """One visualization on the dashboard.

    Attributes:
        id: Saved object id (stable, so re-imports overwrite).
        title: Panel title.
        kind: Visualization type.
        query: KQL filter, empty for all events.
        metric: The metric aggregation.
        buckets: Bucket aggregations: table rows, or the x axis then the
            series split for a histogram.
        width: Grid width (the grid is 48 columns).
        height: Grid height.
        description: Shown in the panel's info tooltip.
    """

    id: str
    title: str
    kind: Kind
    query: str
    metric: Agg
    buckets: tuple[Agg, ...] = ()
    width: int = 24
    height: int = 15
    description: str = ""


TOOL_CALLS = "event.category:agent_tool and event.action:tool_call"

PANELS: tuple[Panel, ...] = (
    Panel("aw-metric-tool-calls", "Tool calls", "metric", TOOL_CALLS,
          Agg("count", label="Tool calls"), width=16, height=8,
          description="Tool calls reported by agent hooks (PreToolUse)."),
    Panel("aw-metric-sessions", "Agent sessions", "metric", "",
          Agg("cardinality", "agent.session_id", label="Agent sessions"), width=16, height=8,
          description="Distinct agent.session_id values across every source."),
    Panel("aw-metric-definition-changes", "MCP tool definition changes", "metric",
          "mcp.definition_changed:true", Agg("count", label="Definition changes"),
          width=16, height=8,
          description="tools/list answers whose tool definition differs from the "
                      "first one seen (possible rug pull)."),
    Panel("aw-events-over-time", "Events over time by source", "histogram", "",
          Agg("count", label="Events"),
          (Agg("date_histogram", TIME_FIELD), Agg("terms", "event.source", size=6)),
          width=48, height=12),
    Panel("aw-tool-calls-per-session", "Tool calls per session", "table", TOOL_CALLS,
          Agg("count", label="Tool calls"),
          (Agg("terms", "agent.name", size=10, label="Agent"),
           Agg("terms", "agent.session_id", size=20, label="Session"))),
    Panel("aw-top-tools", "Top tools", "table", TOOL_CALLS, Agg("count", label="Calls"),
          (Agg("terms", "tool.name", size=15, label="Tool"),)),
    Panel("aw-top-commands", "Top commands", "table", "event.category:process",
          Agg("count", label="Runs"),
          (Agg("terms", "process.command_line", size=15, label="Command line"),),
          description="Process executions seen by the endpoint sensor in an agent's "
                      "process tree. Shell commands from hooks are in tool.input.command "
                      "(search it in Discover)."),
    Panel("aw-sensitive-files", "Sensitive file touches", "table", SENSITIVE_FILES_QUERY,
          Agg("count", label="Events"),
          (Agg("terms", "file.path", size=20, label="Path"),
           Agg("terms", "process.name", size=5, label="Process")),
          description="Credential stores and agent settings files: "
                      + ", ".join(SENSITIVE_PATH_PATTERNS)),
    Panel("aw-egress", "Egress destinations", "table", "event.category:network",
          Agg("count", label="Connections"),
          (Agg("terms", "destination.domain", size=15, label="Domain",
               missing_label="(no domain)"),
           Agg("terms", "destination.ip", size=15, label="IP"),
           Agg("terms", "destination.port", size=5, label="Port"))),
    Panel("aw-mcp-traffic", "MCP traffic by server and method", "table", "event.category:mcp",
          Agg("count", label="Messages"),
          (Agg("terms", "mcp.server", size=10, label="Server"),
           Agg("terms", "mcp.method", size=10, label="Method"))),
)  # fmt: skip
"""Panels in dashboard order (left to right, top to bottom)."""

SEARCH_COLUMNS = (
    "event.source",
    "event.action",
    "agent.name",
    "agent.session_id",
    "process.name",
    "tool.name",
    "mcp.method",
    "file.path",
)
"""Columns of the "Latest agent events" saved search."""


class DashboardError(Exception):
    """Raised when a panel refers to a field the index template cannot aggregate."""


@dataclass
class _Layout:
    """Places panels left to right on the 48-column grid, wrapping rows."""

    x: int = 0
    y: int = 0
    row_height: int = 0
    placed: list[dict[str, int]] = field(default_factory=list)

    def place(self, width: int, height: int) -> dict[str, int]:
        if self.x + width > 48:  # noqa: PLR2004 (Dashboards grid width)
            self.x, self.y, self.row_height = 0, self.y + self.row_height, 0
        cell = {"x": self.x, "y": self.y, "w": width, "h": height}
        self.x += width
        self.row_height = max(self.row_height, height)
        return cell


def _agg_state(agg_id: int, agg: Agg, schema: str) -> dict[str, Any]:
    params: dict[str, Any] = {}
    if agg.field is not None:
        params["field"] = agg.field
    if agg.type == "terms":
        params |= {"size": agg.size, "order": "desc", "orderBy": "1"}
        if agg.missing_label is not None:
            params |= {"missingBucket": True, "missingBucketLabel": agg.missing_label}
    if agg.type == "date_histogram":
        params |= {"interval": "auto", "min_doc_count": 1, "extended_bounds": {}}
    if agg.label is not None:
        params["customLabel"] = agg.label
    return {"id": str(agg_id), "enabled": True, "type": agg.type, "schema": schema,
            "params": params}  # fmt: skip


_METRIC_PARAMS: dict[str, Any] = {
    "addTooltip": True,
    "addLegend": False,
    "type": "metric",
    "metric": {
        "percentageMode": False,
        "useRanges": False,
        "colorSchema": "Green to Red",
        "metricColorMode": "None",
        "colorsRange": [{"from": 0, "to": 10000}],
        "labels": {"show": True},
        "invertColors": False,
        "style": {"bgFill": "#000", "bgColor": False, "labelColor": False, "subText": "",
                  "fontSize": 48},
    },
}  # fmt: skip

_TABLE_PARAMS: dict[str, Any] = {
    "perPage": 10,
    "showPartialRows": False,
    "showMetricsAtAllLevels": False,
    "showTotal": False,
    "totalFunc": "sum",
    "percentageCol": "",
}

_HISTOGRAM_PARAMS: dict[str, Any] = {
    "type": "histogram",
    "grid": {"categoryLines": False},
    "categoryAxes": [{"id": "CategoryAxis-1", "type": "category", "position": "bottom",
                      "show": True, "style": {}, "scale": {"type": "linear"},
                      "labels": {"show": True, "filter": True, "truncate": 100},
                      "title": {}}],
    "valueAxes": [{"id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value",
                   "position": "left", "show": True, "style": {},
                   "scale": {"type": "linear", "mode": "normal"},
                   "labels": {"show": True, "rotate": 0, "filter": False, "truncate": 100},
                   "title": {"text": "Events"}}],
    "seriesParams": [{"show": True, "type": "histogram", "mode": "stacked",
                      "data": {"label": "Events", "id": "1"}, "valueAxis": "ValueAxis-1",
                      "drawLinesBetweenPoints": True, "lineWidth": 2, "showCircles": True}],
    "addTooltip": True,
    "addLegend": True,
    "legendPosition": "right",
    "times": [],
    "addTimeMarker": False,
    "labels": {"show": False},
    "thresholdLine": {"show": False, "value": 10, "width": 1, "style": "full",
                      "color": "#E7664C"},
}  # fmt: skip

_PARAMS: dict[Kind, dict[str, Any]] = {
    "metric": _METRIC_PARAMS,
    "table": _TABLE_PARAMS,
    "histogram": _HISTOGRAM_PARAMS,
}


def _bucket_schemas(panel: Panel) -> list[str]:
    if panel.kind == "histogram":
        return ["segment", "group"][: len(panel.buckets)]
    return ["bucket"] * len(panel.buckets)


def _search_source(query: str, *, with_index: bool = True) -> str:
    source: dict[str, Any] = {"query": {"query": query, "language": "kuery"}, "filter": []}
    if with_index:
        source["indexRefName"] = "kibanaSavedObjectMeta.searchSourceJSON.index"
    return json.dumps(source, sort_keys=True)


_INDEX_REFERENCE = {
    "name": "kibanaSavedObjectMeta.searchSourceJSON.index",
    "type": "index-pattern",
    "id": INDEX_PATTERN_ID,
}


def visualization(panel: Panel) -> dict[str, Any]:
    """Build the saved object for one panel.

    Args:
        panel: The panel.

    Returns:
        A ``visualization`` saved object.
    """
    aggs = [_agg_state(1, panel.metric, "metric")]
    for number, (agg, schema) in enumerate(
        zip(panel.buckets, _bucket_schemas(panel), strict=True), start=2
    ):
        aggs.append(_agg_state(number, agg, schema))
    vis_state = {"title": panel.title, "type": panel.kind, "params": _PARAMS[panel.kind],
                 "aggs": aggs}  # fmt: skip
    return {
        "type": "visualization",
        "id": panel.id,
        "attributes": {
            "title": panel.title,
            "description": panel.description,
            "visState": json.dumps(vis_state, sort_keys=True),
            "uiStateJSON": "{}",
            "version": 1,
            "kibanaSavedObjectMeta": {"searchSourceJSON": _search_source(panel.query)},
        },
        "references": [_INDEX_REFERENCE],
    }


def index_pattern() -> dict[str, Any]:
    """Build the ``agentwatch-events-*`` index pattern.

    Returns:
        An ``index-pattern`` saved object with ``@timestamp`` as time field.
    """
    return {
        "type": "index-pattern",
        "id": INDEX_PATTERN_ID,
        "attributes": {"title": "agentwatch-events-*", "timeFieldName": TIME_FIELD},
        "references": [],
    }


def saved_search() -> dict[str, Any]:
    """Build the "Latest agent events" saved search (Discover and the dashboard).

    Returns:
        A ``search`` saved object, newest first.
    """
    return {
        "type": "search",
        "id": SEARCH_ID,
        "attributes": {
            "title": "Latest agent events",
            "description": "Every AgentWatch event, newest first.",
            "columns": list(SEARCH_COLUMNS),
            "sort": [[TIME_FIELD, "desc"]],
            "version": 1,
            "kibanaSavedObjectMeta": {"searchSourceJSON": _search_source("")},
        },
        "references": [_INDEX_REFERENCE],
    }


def dashboard() -> dict[str, Any]:
    """Build the dashboard that lays out every panel and the saved search.

    Returns:
        A ``dashboard`` saved object (last 24 hours, refresh every 30 s).
    """
    layout = _Layout()
    panels: list[dict[str, Any]] = []
    references: list[dict[str, str]] = []
    items = [(p.id, "visualization", p.width, p.height) for p in PANELS]
    items.append((SEARCH_ID, "search", 48, 15))
    for number, (object_id, object_type, width, height) in enumerate(items):
        grid = layout.place(width, height) | {"i": str(number)}
        panels.append({"panelIndex": str(number), "gridData": grid, "embeddableConfig": {},
                       "panelRefName": f"panel_{number}",
                       "version": DASHBOARDS_VERSION})  # fmt: skip
        references.append({"name": f"panel_{number}", "type": object_type, "id": object_id})
    return {
        "type": "dashboard",
        "id": DASHBOARD_ID,
        "attributes": {
            "title": "Agent activity overview",
            "description": "What AI agents and their MCP servers did: tool calls, "
            "commands, sensitive files, egress and MCP traffic.",
            "panelsJSON": json.dumps(panels, sort_keys=True),
            "optionsJSON": json.dumps({"hidePanelTitles": False, "useMargins": True}),
            "timeRestore": True,
            "timeFrom": "now-24h",
            "timeTo": "now",
            "refreshInterval": {"pause": False, "value": 30000},
            "version": 1,
            "kibanaSavedObjectMeta": {"searchSourceJSON": _search_source("", with_index=False)},
        },
        "references": references,
    }


def saved_objects() -> list[dict[str, Any]]:
    """Every saved object, in import order (index pattern first).

    Returns:
        The objects.
    """
    return [index_pattern(), saved_search(), *map(visualization, PANELS), dashboard()]


def render_saved_objects() -> str:
    """Serialise :func:`saved_objects` as the NDJSON the import API takes.

    Returns:
        One object per line, keys sorted, trailing newline.
    """
    return "".join(json.dumps(obj, sort_keys=True) + "\n" for obj in saved_objects())


_QUERY_FIELD = re.compile(r"([A-Za-z@][\w.@]*):")


def query_fields(query: str) -> Iterator[str]:
    """Yield the field names a KQL query filters on.

    Args:
        query: For example ``event.category:mcp and mcp.server:echo``.

    Yields:
        ``event.category``, ``mcp.server``.
    """
    for match in _QUERY_FIELD.finditer(query):
        yield match.group(1)


def check_fields(aggregatable: frozenset[str], mapped: frozenset[str]) -> None:
    """Fail if a panel aggregates on, filters on or lists an unmapped field.

    Args:
        aggregatable: From :func:`agentwatch.lab.mapping.aggregatable_fields`.
        mapped: Every mapped leaf path.

    Raises:
        DashboardError: Listing each bad reference.
    """
    problems: list[str] = []
    for panel in PANELS:
        for agg in (panel.metric, *panel.buckets):
            if agg.field is not None and agg.field not in aggregatable:
                problems.append(f"{panel.id}: {agg.field} is not aggregatable")
        problems += [
            f"{panel.id}: query field {name} is not mapped"
            for name in query_fields(panel.query)
            if name not in mapped
        ]
    problems += [
        f"{SEARCH_ID}: column {c} is not mapped" for c in SEARCH_COLUMNS if c not in mapped
    ]
    if problems:
        raise DashboardError("; ".join(problems))
