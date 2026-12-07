"""Attribute the running AgentWatch process to the agent that started it.

The hook logger is run by Claude Code (through a shell) for every hook event,
and mcp-tap is started by an agent in place of an MCP server. Both read their
own ancestor chain (:func:`agentwatch.snapshot.process_chain`) and run it
through the same :class:`~agentwatch.lineage.LineageEngine` the collector
uses. The result carries the same ``agent.session_id``
(``<agent>-<root pid>-<root start>``) as the sensor events from ``eslogger``
or Tetragon, so a hook event for a ``Bash`` call joins the ``exec`` events of
the commands it ran (README M1 "Next steps").
"""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from agentwatch.lineage import Attribution, ConfiguredServer, LineageEngine
from agentwatch.signatures import Signatures
from agentwatch.telemetry import ProcessImage

_TABLE_SIZE = 128
"""The chain is at most 64 processes; the engine's minimum table is plenty."""


@dataclass(frozen=True, slots=True)
class SelfAttribution:
    """Where the running process sits below an agent.

    Attributes:
        attribution: Lineage result for the running process, or ``None`` if
            no ancestor matches an agent signature.
        root: Image of the agent root process, if found.
    """

    attribution: Attribution | None
    root: ProcessImage | None


def attribute_chain(
    chain: Sequence[ProcessImage],
    signatures: Signatures,
    configured_servers: Iterable[ConfiguredServer] = (),
) -> SelfAttribution:
    """Attribute the first process of ``chain`` using its ancestors.

    Args:
        chain: The running process followed by its ancestors, nearest first,
            as returned by :func:`~agentwatch.snapshot.process_chain`.
        signatures: Agent and MCP signatures.
        configured_servers: MCP servers from agent config files.

    Returns:
        The attribution and the root's image; both ``None`` when the chain is
        empty or holds no agent.
    """
    if not chain:
        return SelfAttribution(None, None)
    engine = LineageEngine(signatures, configured_servers, max_processes=_TABLE_SIZE)
    engine.seed(chain)
    attribution = engine.attribute(engine.table.upsert(chain[0]))
    if attribution is None:
        return SelfAttribution(None, None)
    root = next(image for image in chain if image.pid == attribution.root_pid)
    return SelfAttribution(attribution, root)
