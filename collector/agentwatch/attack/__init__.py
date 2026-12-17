"""The M5 attack lab: a victim agent, scripted attack scenarios and their coverage.

Each scenario runs in a disposable sandbox container (``lab/attack/``) on an
internal network with no route out: the victim agent works on a task, meets
poisoned content or a malicious MCP server, and acts on it against canary credentials, while
strace records what its processes do and the hook logger and mcp-tap record
its tool calls and MCP traffic. The runner then collects that telemetry,
runs every detection over it and compares what fired with what the scenario
expects (README M5, ADR 0021).

* :mod:`agentwatch.attack.llm`: the models that drive the victim agent, a
  scripted "hijacked model" for reproducible runs and Ollama for live ones.
* :mod:`agentwatch.attack.mcpclient`: a minimal stdio MCP client.
* :mod:`agentwatch.attack.victim`: the victim agent and its tools.
* :mod:`agentwatch.attack.scenario`: scenario files (``lab/scenarios/``).
* :mod:`agentwatch.attack.sandbox`: what runs inside the container: canaries,
  localhost listeners, strace around the victim agent.
* :mod:`agentwatch.attack.runner`: what runs on the host: the container,
  collection, detection and the coverage report.
"""
