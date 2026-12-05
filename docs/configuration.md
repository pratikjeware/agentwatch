# Configuration

M0 has no runtime settings and reads no environment variables, so there is no
`.env` file yet. Typed settings (`pydantic-settings`, with a `.env.example`)
arrive with the collector in M1, when the first runtime setting exists.

Behaviour is configured through CLI options (see [usage](usage.md)) and the
files below.

## `backlog/rules.yaml`

Top-level key `rules`: a non-empty list of rules. Unknown keys are rejected.

| Field | Type | Required | Allowed values / rule |
|---|---|---|---|
| `id` | string | yes | `AW-<PREFIX>-NNN`; prefix must match `category` (CA, EX, EXE, PE, DE, MCP, AG); unique |
| `title` | string | yes | 1 to 100 characters |
| `category` | enum | yes | `credential_access`, `exfiltration`, `execution`, `persistence`, `defense_evasion`, `mcp`, `agent_behavior` |
| `logsource` | enum | yes | `process_creation`, `file_event`, `network_connection`, `dns_query`, `agent_tool`, `mcp` |
| `kind` | enum | yes | `single_event`, `correlation`, `scheduled` |
| `level` | enum | yes | `low`, `medium`, `high`, `critical` |
| `logic` | string | yes | Plain-language detection logic |
| `data_sources` | list of enum | yes, non-empty | `eslogger`, `tetragon`, `claude_hooks`, `mcp_tap` |
| `attack` | list of string | yes, non-empty | ATT&CK IDs present in the catalogue |
| `atlas` | list of string | yes, non-empty | ATLAS IDs present in the catalogue |
| `owasp` | list of string | no (default empty) | `LLMnn:2026` or `ASInn:2026` IDs present in the catalogue |

## `mappings/*.yaml` (catalogue files)

Every `*.yaml` file in the mappings directory is merged; a framework or
identifier defined twice is an error.

| Key | Type | Meaning |
|---|---|---|
| `sources.<framework>` | object | `name`, `version`, `url`, `as_of` (release date for MITRE, last-checked date for OWASP) |
| `entries.<id>.framework` | enum | `attack`, `atlas`, `owasp_llm`, `owasp_asi` |
| `entries.<id>.name` | string | Official name in the pinned release |
| `entries.<id>.url` | string | Optional; falls back to the source URL |
| `entries.<id>.tactics` | list | ATT&CK tactic short names |
| `entries.<id>.maturity` | string | ATLAS maturity (Feasible, Demonstrated, Realized) |

`mappings/techniques.yaml` is generated; do not edit it by hand.
`mappings/owasp.yaml` is maintained by hand.

## Input limits

| Input | Limit | Why |
|---|---|---|
| Backlog and catalogue YAML | 5 MiB | Hand-written files; anything larger is a mistake or hostile |
| Upstream MITRE files (`mappings refresh`) | 256 MiB | The ATT&CK bundle is about 55 MB |

YAML is always parsed with the safe loader, so tags such as
`!!python/object` are rejected.
