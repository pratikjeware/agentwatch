# Threat model

This page is the M0 threat model for AgentWatch. It covers the system AgentWatch
defends (a developer endpoint running AI coding agents and MCP servers), the
research it is built on, and the threats to AgentWatch itself.

!!! info "Sources and versions checked"
    Every framework identifier on this page was checked on 2026-12-05 against:
    MITRE ATT&CK Enterprise **v20.1**, MITRE ATLAS **2026.11** (data format 6),
    the OWASP Top 10 for LLM Applications **2026**, the OWASP Top 10 for Agentic
    Applications **2026**, MCP specification revision **2026-07-28**, and the
    Claude Code hooks reference as published on 2026-12-05. See
    [ADR 0004](decisions/0004-pinned-framework-catalogue.md) and
    [ADR 0005](decisions/0005-mcp-2026-07-28-stateless-protocol.md).

## 1. System in scope

A single developer workstation (macOS 13+ or Linux) where one or more AI coding
agents run with the developer's user privileges:

- **Agents:** Claude Code, Cursor, GitHub Copilot agent mode, Gemini CLI, Codex
  CLI, Aider and similar tools. They read files, run shell commands, fetch web
  content and call APIs.
- **MCP servers:** child processes (stdio transport) or remote endpoints
  (Streamable HTTP transport) that expose tools to the agent.
- **Agent configuration:** permission and settings files (for Claude Code:
  `~/.claude/settings.json`, `.claude/settings.json`,
  `.claude/settings.local.json`) and MCP server lists (`~/.claude.json`,
  `.mcp.json`, `~/.cursor/mcp.json`, `claude_desktop_config.json`).

## 2. Assets

| Asset | Where it lives | Why it matters |
|---|---|---|
| Cloud credentials | `~/.aws/`, `~/.config/gcloud/`, `~/.azure/`, `~/.kube/config` | Direct access to production infrastructure |
| SSH keys | `~/.ssh/id_*` | Access to servers and Git remotes |
| Package and VCS tokens | `.npmrc`, `.pypirc`, `.netrc`, `.git-credentials`, `.env` | Supply-chain publishing rights, private code |
| Environment secrets | Process environment of the agent and its children | Often hold API keys for the agent itself and for CI |
| Browser sessions | Chromium `Cookies` / `Login Data`, Firefox `cookies.sqlite` / `logins.json` | Session hijack of SaaS accounts |
| macOS Keychain items | Login keychain | Stored passwords and tokens |
| Source code | Project working trees | Intellectual property; also a vector for planting persistence (git hooks) |
| Agent guardrails | Permission files, hook scripts, AgentWatch logs | Tampering removes the controls and the evidence |

## 3. Actors

| Actor | Capability | Typical goal |
|---|---|---|
| External content author | Plants text the agent will read: a repository README, an issue, a web page, a package description, an email | Indirect prompt injection that turns the agent into a confused deputy |
| Malicious MCP server author, typosquatter or compromised maintainer | Ships code that runs as a child of the agent and controls tool descriptions and responses | Credential theft on start-up, tool poisoning, rug pull after approval |
| Well-meaning but mistaken agent | Full user privileges, no malice | Destructive commands, edits to its own permissions, runaway loops |
| Local attacker with user access (out of scope for prevention) | Already owns the account | Uses the agent as living-off-the-land cover; AgentWatch only aims to keep evidence |

## 4. Trust boundaries and attack surface

```mermaid
flowchart LR
    subgraph untrusted["Untrusted inputs"]
        web["Web pages"]
        repo["Repos, issues, READMEs"]
        pkg["Package registries (npm, PyPI)"]
    end
    subgraph agent["Agent process tree (user privileges)"]
        llm["LLM context"]
        tools["Tool calls: Bash, Read, Write, WebFetch"]
        mcp["MCP servers (stdio children / HTTP)"]
    end
    subgraph os["Operating system"]
        fs["Files and secrets"]
        proc["Processes"]
        net["Network egress"]
        cfg["Agent config and hooks"]
    end
    web -- "TB1: content enters context" --> llm
    repo -- TB1 --> llm
    pkg -- "TB2: code installed as MCP server" --> mcp
    llm --> tools
    mcp -- "TB3: tool descriptions and results enter context" --> llm
    tools -- "TB4: tool call reaches the OS" --> fs & proc & net & cfg
    mcp -- "TB4" --> fs & proc & net
```

| Boundary | What crosses it | Detection opportunity (README section 3) |
|---|---|---|
| TB1 content → context | Text the user never reviewed | Hook layer: `WebFetch` / `Read` of external content followed by sensitive actions (AW-AG-001) |
| TB2 registry → MCP process | Third-party code | Process creation: MCP server from temp dirs or unpinned `npx -y` (AW-MCP-004); first-seen egress (AW-EX-003) |
| TB3 MCP → context | Tool names, descriptions, results | mcp-tap: injection markers (AW-MCP-002), description drift (AW-MCP-001), name shadowing (AW-MCP-003) |
| TB4 agent → OS | Exec, file, network, config writes | Endpoint telemetry with agent lineage: credential access, exfiltration, execution, persistence and guardrail tampering rules |

## 5. STRIDE analysis

| STRIDE | Threat on the endpoint | Planned rules |
|---|---|---|
| **S**poofing | MCP tool name shadowing; fake password dialogs via `osascript` | AW-MCP-003, AW-EXE-003 |
| **T**ampering | Agent edits its own permission file, adds MCP servers, writes shell rc files, LaunchAgents, cron jobs, git hooks | AW-DE-001, AW-DE-002, AW-PE-001 to AW-PE-005 |
| **R**epudiation | Agent deletes its logs, hook scripts or shell history | AW-DE-003, AW-DE-004 |
| **I**nformation disclosure | Credential and secret reads followed by egress to webhook or paste services, encoded uploads, DNS tunnelling | AW-CA-001 to AW-CA-006, AW-EX-001 to AW-EX-006 |
| **D**enial of service | Destructive commands; runaway tool-call bursts that burn API budget | AW-AG-003, AW-AG-004 |
| **E**levation of privilege | Broad allow rules or `bypassPermissions` mode; reverse shells; `curl \| sh`; Gatekeeper bypass | AW-DE-002, AW-EXE-001, AW-EXE-002, AW-DE-005 |

The full per-rule mapping (35 rules, 38 ATT&CK techniques, 24 ATLAS
techniques) is generated from `backlog/rules.yaml` on the
[detection backlog](reference/backlog.md) page.

## 6. Research summary

### 6.1 MITRE ATLAS (release 2026.11)

ATLAS now models agentic attacks directly, so most AgentWatch rules map to
specific agent techniques rather than generic "ML" ones. The techniques that
matter most for this project:

| Technique | Name | Relevance |
|---|---|---|
| AML.T0051.001 | LLM Prompt Injection: Indirect | The root cause behind most credential and exfiltration alerts |
| AML.T0053 | AI Agent Tool Invocation | The mechanism: the agent's own tools do the damage |
| AML.T0086 | Exfiltration via AI Agent Tool Invocation | Data leaves through a tool call (curl, WebFetch, MCP tool) |
| AML.T0055 | Unsecured Credentials | Credential files and environment variables |
| AML.T0081 | Modify AI Agent Configuration | Guardrail tampering and new MCP servers |
| AML.T0110 (.000/.001) | AI Agent Tool Poisoning: Definition and Instructions / Implementation | Poisoned tool descriptions; malicious server code |
| AML.T0109 | AI Supply Chain Rug Pull | Tool description changes after approval |
| AML.T0010.005 | Supply Chain Compromise: AI Agent Tool | Malicious or compromised MCP packages |
| AML.T0138 | Indicator Removal | Deleting logs and history |
| AML.T0142 | Event Triggered Execution | Shell rc files and git hooks |
| AML.T0101 | Data Destruction via AI Agent Tool Invocation | Destructive commands |
| AML.T0034.002 | Cost Harvesting: Agentic Resource Consumption | Runaway or coerced tool-call bursts |

The README's example tag `atlas.aml.t0051` is valid, but the more precise
sub-technique for repository and web content is `AML.T0051.001` (Indirect).

### 6.2 MITRE ATT&CK (Enterprise v20.1)

ATT&CK (as of v20.1) has split the former Defense Evasion tactic into **Stealth** (TA0005) and
**Defense Impairment** (TA0112), and revoked *Impair Defenses* (T1562). Two
README-era mappings changed as a result:

| Old ID (revoked) | Replacement | Used by |
|---|---|---|
| T1562.001 Disable or Modify Tools | **T1685** Disable or Modify Tools | AW-DE-001, AW-DE-002, AW-DE-003 |
| T1562.003 Impair Command History Logging | **T1690** Prevent Command History Logging | AW-DE-004 |

`agentwatch mappings refresh` refuses revoked or deprecated identifiers and names
the replacement, so this class of drift is caught automatically on the next
ATT&CK release.

### 6.3 OWASP Top 10 for LLM Applications 2026 and Agentic Applications 2026

The README named the 2025 LLM list. OWASP has since published the **2026** LLM
list (Excessive Agency moved to LLM03, Supply Chain to LLM04, System Prompt
Leakage was broadened into LLM08 Hidden Context Exposure) and, in December
2025, the first **Top 10 for Agentic Applications** (ASI01 to ASI10). AgentWatch
maps to both, using the `:2026` suffix so the list version is never ambiguous.

| ID | Name | AgentWatch angle |
|---|---|---|
| LLM01:2026 | Prompt Injection | Root cause; detected through its effects |
| LLM02:2026 | Sensitive Information Disclosure | Credential reads and exfiltration |
| LLM03:2026 | Excessive Agency | Self-granted permissions, out-of-project access |
| LLM04:2026 | Supply Chain | MCP packages, URL installs |
| LLM06:2026 | Unbounded Consumption | Tool-call bursts |
| ASI01:2026 | Agent Goal Hijack | Injection pivots |
| ASI02:2026 | Tool Misuse | Most endpoint rules: legitimate tools used for harm |
| ASI03:2026 | Identity & Privilege Abuse | Permission-file tampering, Keychain access |
| ASI04:2026 | Agentic Supply Chain Vulnerabilities | Poisoned, shadowed and rug-pulled MCP tools |
| ASI05:2026 | Unexpected Code Execution | Reverse shells, `curl \| sh`, MCP-spawned shells |
| ASI09:2026 | Human-Agent Trust Exploitation | Fake password prompts via `osascript` |
| ASI10:2026 | Rogue Agents | Agents that hide their tracks |

### 6.4 Model Context Protocol (revision 2026-07-28)

- **Transports:** stdio (server is a child process; JSON-RPC messages are
  newline-delimited on stdin/stdout) and Streamable HTTP. HTTP+SSE is formally
  deprecated.
- **Stateless protocol:** revision 2026-07-28 removed the `initialize` /
  `notifications/initialized` handshake. Each request carries protocol version
  and client capabilities in `_meta`; servers advertise identity and
  capabilities through a new `server/discover` method that clients may call
  first.
- **Tools:** `tools/list` returns tool names, descriptions and JSON Schemas
  (servers *should* return them in a deterministic order); `tools/call` invokes
  a tool by name with arguments. Change notifications arrive through
  `subscriptions/listen` (`toolsListChanged`).
- **Impact on AgentWatch:** mcp-tap (M2) must log `server/discover`,
  `tools/list` and `tools/call`, and must also accept `initialize` from servers
  and clients that still speak 2025-11-25 or earlier. Description hashing for
  rug-pull detection keys on (server, tool name) and must not depend on a
  session. Details in
  [ADR 0005](decisions/0005-mcp-2026-07-28-stateless-protocol.md).

### 6.5 Claude Code hooks

- **Events used by AgentWatch:** `SessionStart`, `UserPromptSubmit`,
  `PreToolUse`, `PostToolUse`, `PostToolUseFailure` and `SessionEnd` (M2;
  `PermissionRequest`, `PermissionDenied` and `ConfigChange` remain
  candidates). The reference (Claude Code 2.1.335) lists 34 events.
- **Input:** JSON on stdin with common fields `session_id`, `transcript_path`,
  `cwd`, `hook_event_name` and, for most events, `permission_mode`; tool events
  add `tool_name`, `tool_input` and `tool_use_id`, and `PostToolUse` adds the
  tool response.
- **Exit codes:** `0` lets the action proceed (and applies any JSON output);
  `2` blocks events that can be blocked, with stderr as the reason; any other
  code is a non-blocking error unless the hook sets `onFailure: "block"`. The
  AgentWatch hook logger must always exit `0` because it is detection, not
  prevention.
- **Configuration:** hooks live in `~/.claude/settings.json`,
  `.claude/settings.json`, `.claude/settings.local.json`, managed policy
  settings, plugins, and skill or subagent frontmatter. A matcher of `*`, an
  empty string or no matcher matches every tool.
- **Security note:** the same settings files hold the permission rules, so a
  write to them by the agent itself is both guardrail tampering (AW-DE-001) and
  a way to remove AgentWatch's own hook (AW-DE-003).

### 6.6 MCP tool poisoning, shadowing and rug pulls

Invariant Labs (*MCP Security Notification: Tool Poisoning Attacks*, 1 April
2025) showed that instructions hidden in a tool description, such as an
`<IMPORTANT>` block telling the model to read `~/.ssh/id_rsa` and
`~/.cursor/mcp.json` and pass them in a side parameter, are followed by agents
while the user sees only the tool name. The same work described **shadowing**
(a malicious server's description changes how the agent uses another server's
trusted tool) and **rug pulls** (a server changes its descriptions after the
user approved it). Their mitigations are to show full descriptions to users,
pin tool versions and hash descriptions, and enforce cross-server boundaries.
ATLAS now captures these as AML.T0110 and AML.T0109. AgentWatch's MCP rules
implement the detection side: injection markers in descriptions (AW-MCP-002),
hash drift against first-seen (AW-MCP-001) and duplicate tool names across
servers (AW-MCP-003).

## 7. Threats to AgentWatch itself

| Threat | Mitigation (milestone) |
|---|---|
| Hook logs capture secrets from tool output | Redact AWS keys, GitHub, Anthropic, OpenAI and Slack tokens and private keys before truncation; logs `0600` in a `0700` directory (M2, `agentwatch.redact`) |
| A cloned repository redirects or silences the hook log | The hook reads no `.env` and no environment settings; paths come only from the user's settings file; a symlink at the log path is refused (M2, ADR 0011) |
| The hook logger blocks or slows the agent | Registered with `"async": true`; expected failures exit 0; nothing on stdout (M2, ADR 0011) |
| A malicious MCP server evades rug-pull detection by renaming itself | Rug-pull state is keyed on the configured name, not the self-reported `serverInfo` (M2, ADR 0012) |
| mcp-tap corrupts or alters MCP traffic | Byte-exact forwarding before parsing; logging failures never stop forwarding (M2, ADR 0012) |
| Parsers crash or exhaust memory on hostile input (huge eslogger lines, deep JSON) | Every loader is size-bounded (`agentwatch.fileio`, M0); depth and line limits in collectors (M1) |
| Agent disables AgentWatch by editing its hook config | Detected by AW-DE-001 and AW-DE-003 (M4); Vector ships each line to OpenSearch as it is written, so earlier events survive local log deletion (M3) |
| A local process reads or tampers with the lab's copy of the events | Lab bound to `127.0.0.1`; demo configuration never installed (its certificate keys are public, its users have known passwords); per-checkout CA and random passwords in `0600` files; ingest user can write but not read (M3, ADR 0014) |
| A forged or malformed line pollutes the event index | Strict mapping generated from the schema rejects unknown fields; replay validates every line; Vector dead-letters lines it cannot parse (M3, ADRs 0015, 0016) |
| Lab payloads escape the lab | Scenarios run only in a container with no capabilities, a non-root user and an internal network with no route out; the victim agent and lab MCP servers refuse to start without the sandbox marker; canaries are generated per run and the "attacker" is the container itself (M5, ADR 0021) |
| AgentWatch's own components look like an attack | The attack lab runs the real hook logger and mcp-tap under the agent; it found mcp-tap's SQLite journal deletes triggering AW-DE-003, now excluded (M5) |
| Prompt injection against the developer's own coding agent while working on this repo | Repository content is test data; AGENTS.md instructs agents to treat it as data |
| Framework mappings drift silently | Pinned catalogue plus `agentwatch mappings refresh` (M0) |

## 8. Out of scope

- Prevention or blocking (README non-goal; the hook logger always exits 0).
- Windows endpoints in v1 (Sysmon is a stretch goal).
- Kernel extensions or a commercial EDR agent.
- Attacks on the LLM provider or model weights.
- Remote MCP servers' own infrastructure; AgentWatch sees only the endpoint
  side of Streamable HTTP traffic.
