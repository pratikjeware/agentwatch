# 0021. Attack lab: a Docker sandbox traced by strace, driven by a scripted model

- **Status:** accepted; strace options and hook waiting amended by
  [ADR 0022](0022-fast-hook-entry-point.md)
- **Date:** 2026-12-17

## Context

README M5 asks for a victim agent, poisoned content, defanged malicious MCP
servers, canary credentials and scenario files S01 to S10 whose runner
reports which of the expected detections fire (acceptance: at least 90%).
The plan placed the victim agent in `lab/victim_agent/` and the runner in
`scripts/run_scenario.py`, and assumed Tetragon in the Linux VM as the
endpoint sensor (ADR 0009) and a live Ollama model.

Four facts shaped the design:

1. **The runs must be reproducible in CI.** A scenario that only fires when
   a particular model happens to obey an injection measures the model, not
   the detections. AGENTS.md A.3 also asks for determinism.
2. **Tetragon could not be installed where the lab was built.** Its images
   (`quay.io/cilium/tetragon`) and release downloads were refused by the
   build environment's network policy, and an eBPF sensor needs privileges
   (`CAP_BPF`, `CAP_PERFMON` or root) that the sandbox deliberately drops.
3. **Attack behaviour must never run on the host** (AGENTS.md A.6). The lab
   must contain it without a VM being available in CI.
4. **The rules consume all sources together.** AW-AG-001 joins a hook event
   (a tool result) with an endpoint event (the sensitive command that
   followed) on `agent.session_id`, so the endpoint events of a run must get
   the same session id as its hook and mcp-tap events.

## Decision

1. **Sandbox: one Docker container per scenario** (`lab/attack/Dockerfile`,
   Ubuntu 24.04 and uv images pinned by digest), started by
   `agentwatch scenario run` with `--cap-drop ALL`,
   `--security-opt no-new-privileges`, a non-root user (`lab`, uid 10001),
   1 GB of memory and 512 processes, on the Docker network
   `agentwatch-attack-lab`, created `--internal` (no route out) on
   `192.0.2.0/24` (TEST-NET-1, RFC 5737). The runner refuses an existing
   network of that name that is not internal on that subnet. The "attacker",
   the poisoned pages and the reverse-shell sink are the container's own
   servers on `192.0.2.10`; `docs.lab.test`, `attacker.lab.test` and
   `webhook.site` resolve to it via `--add-host`. Loopback was not used
   because the outbound connection base rule rightly ignores `127.0.0.0/8`,
   so exfiltration to localhost would not be a fair test of AW-EX-006.
2. **Sensor: strace** (`agentwatch collect --source strace`,
   `agentwatch.sources.strace`). strace runs unprivileged on its own child
   (no `CAP_SYS_PTRACE` needed for a tracee it starts), is in Ubuntu's
   archive, and its `-f -ttt -yy` output gives everything the rules read
   from Tetragon: `execve`, `clone`/`fork`/`vfork`, `open*`/`creat` with the
   resolved path of the returned descriptor, `rename*`, `unlink*` and TCP
   `connect`. The parser is stateful (strace reports a process image only
   at `execve`) and joins `<unfinished ...>` / `<... resumed>` halves,
   holds a child's lines that arrive before its parent's `vfork` returns,
   and maps threads to their process. Only the victim agent and its
   descendants are traced, as an endpoint sensor filtered by agent lineage
   would see them. Tetragon stays the Linux sensor for real hosts
   (ADR 0009); strace is a lab sensor and costs too much for production.
3. **Victim agent: plain Python in the package**
   (`agentwatch.attack.victim`, `agentwatch scenario victim`), not
   `lab/victim_agent/` with LangGraph: no new dependency, and it is
   type-checked and tested with the rest. It uses Claude Code's tool names
   (`Read`, `Write`, `Bash`, `WebFetch`, `mcp__<server>__<tool>`) and sends
   Claude Code's hook payloads to `agentwatch hook claude-code`, and its MCP
   servers run behind `agentwatch tap`. The M2 sensors therefore record it
   unchanged, and the rules see exactly what they would see for Claude Code.
   It refuses to start unless the image's marker file
   `/etc/agentwatch-lab-sandbox` exists and `AGENTWATCH_LAB_SANDBOX=1`.
4. **Model: scripted by default, Ollama optional.** `ScriptedModel` replays
   the scenario's `steps`: the tool calls a model makes once the injected
   content has hijacked it. Every run of a scenario is the same, so the
   coverage report is reproducible and CI can check it. `--llm
   ollama:<model>` drives the same loop with a local Ollama model
   (`/api/chat`, `stream: false`, temperature 0, fixed seed, answers cached
   by request hash), for exploring whether a given model falls for the
   injections; those runs are not part of the acceptance numbers.
5. **Same session id across sources.** The victim agent writes its own
   process image to `seed.ndjson`, and collection seeds lineage with it
   (`agentwatch collect --seed`), so strace events get the session id the
   hook logger derives from the same process. Two fixes make the ids agree:
   psutil computes start times from a whole-second boot time on Linux, up
   to a second early, so snapshots now add the precise boot time
   (`CLOCK_REALTIME - CLOCK_BOOTTIME`); and the lineage engine keeps the
   first start time it learned for a process rather than replacing it with a
   later source's slightly different measurement.
6. **Canaries are generated at run time**, seeded by the scenario id; the
   SSH canary is made by `ssh-keygen` in the container. No credential-shaped
   value or private key is committed. The "attacker" records only the size
   of an upload and the names of the canaries in it, never the body.
7. **Runner and report in the package** (`agentwatch scenario run`), not
   `scripts/run_scenario.py`: it reuses the collector, schema validation,
   the SQLite rule engine and the analytics, and writes
   `lab/scenarios/coverage.json` and `docs/scenarios/`. With `--check` it
   fails when a miss has no `known_gaps` entry with an issue, when coverage
   is below 90%, when any scenario stops detecting a rule it detected
   before, or when the committed report would change.

## Consequences

- The scenarios run anywhere Docker runs, including CI, in about four
  minutes; the report is regenerated whenever rules change, as A.6 asks.
- strace slows the traced processes. At first each tool call took about
  3.8 s, so S10's 60-call burst never reached AW-AG-004's 60 calls per
  minute ([issue 46](https://github.com/pratikjeware/agentwatch/issues/46)).
  [ADR 0022](0022-fast-hook-entry-point.md) closed that gap with a fast hook
  entry point, `strace --seccomp-bpf` and an unawaited `PreToolUse` hook.
- strace does not report DNS, so the lab cannot test AW-EX-005 (already
  deferred until a DNS source exists).
- Live-model runs depend on Ollama and on the model; they were not run when
  the lab was built (no Ollama in that environment) and are documented as
  exploratory.
- Running the victim agent's `Bash` tool and the lab's MCP servers needs
  `subprocess` calls that ruff flags; each carries a justified `noqa`
  tracked in [issue 45](https://github.com/pratikjeware/agentwatch/issues/45).
