"""AgentWatch: detection-as-code for AI coding agents and MCP servers.

The package grows milestone by milestone (see README section 9).

Milestone M1 adds telemetry collection with agent lineage:

* :mod:`agentwatch.sources` parses ``eslogger`` (macOS) and Tetragon (Linux)
  records into :mod:`agentwatch.telemetry` observations.
* :mod:`agentwatch.lineage` keeps the process table and attributes each
  process to the AI agent that caused it, using the signatures loaded by
  :mod:`agentwatch.signatures`.
* :mod:`agentwatch.normalize` builds :mod:`agentwatch.schema` events, and
  :mod:`agentwatch.collect` runs the whole pipeline.

Milestone M0 ships the tooling that keeps the detection backlog honest:

* :mod:`agentwatch.catalog` loads the pinned ATT&CK, ATLAS and OWASP
  identifiers that rules may reference.
* :mod:`agentwatch.backlog` loads and validates ``backlog/rules.yaml``.
* :mod:`agentwatch.render` turns the backlog into GitHub issue payloads and a
  documentation page.
* :mod:`agentwatch.refresh` rebuilds the pinned catalogue from upstream MITRE
  data files.
"""

__version__ = "0.1.0"
