# Usage

All commands run from the repository root (`uv run agentwatch ...`). Every
command has `--help`. Commands exit `0` on success and `1` on any validation or
input error, with the reason logged to stderr; results go to stdout.

## Global options

| Option | Default | Effect |
|---|---|---|
| `--log-format text\|json` | `text` | Diagnostic log format on stderr. `json` emits one object per line with `time`, `level`, `logger`, `message` and any extra fields |
| `--verbose`, `-v` | off | Log at DEBUG instead of INFO |

Global options go before the command group:
`uv run agentwatch --log-format json backlog validate`.

## `agentwatch version`

```console
$ uv run agentwatch version
agentwatch 0.1.0
```

## `agentwatch backlog validate`

Checks `backlog/rules.yaml` against its schema and every ATT&CK, ATLAS and OWASP
identifier against the catalogue in `mappings/`.

| Option | Default |
|---|---|
| `--backlog FILE` | `backlog/rules.yaml` |
| `--mappings DIR` | `mappings` (every `*.yaml` in it is merged) |

```console
$ uv run agentwatch backlog validate
INFO agentwatch.cli: backlog valid
OK: 35 rules, all mappings verified
```

All problems are reported at once:

```console
$ uv run agentwatch backlog validate --backlog broken.yaml
ERROR agentwatch.cli: broken.yaml: 2 problem(s):
- AW-CA-001: attack identifier T1562.001 is not catalogued
- AW-MCP-009: category credential_access requires the AW-CA- prefix
$ echo $?
1
```

## `agentwatch backlog docs`

Renders the [detection backlog](reference/backlog.md) page.

| Option | Default | Effect |
|---|---|---|
| `--backlog FILE` | `backlog/rules.yaml` | |
| `--mappings DIR` | `mappings` | |
| `--out FILE` | `docs/reference/backlog.md` | Page to write |
| `--check` | off | Do not write; exit 1 if the file differs from what would be written |

```console
$ uv run agentwatch backlog docs --check
INFO agentwatch.cli: docs/reference/backlog.md is up to date
```

## `agentwatch backlog issues`

Renders GitHub issue payloads as JSON: `labels` (every label needed) and
`issues` (one object per rule with `rule_id`, `title`, `body`, `labels`).

| Option | Default | Effect |
|---|---|---|
| `--backlog FILE` | `backlog/rules.yaml` | |
| `--mappings DIR` | `mappings` | |
| `--out FILE` | stdout | Write JSON to a file instead |

```console
$ uv run agentwatch backlog issues | jq -r '.issues[0].title'
[AW-CA-001] Agent reads cloud credential files
```

## `agentwatch mappings refresh`

Rebuilds `mappings/techniques.yaml` from local copies of the upstream MITRE
releases, keeping only the identifiers the backlog references.

| Option | Default | Effect |
|---|---|---|
| `--attack FILE` | required | ATT&CK Enterprise STIX 2.1 bundle (`enterprise-attack.json`) |
| `--atlas FILE` | required | ATLAS release YAML, format 6 (`ATLAS-2026.11.yaml`) |
| `--backlog FILE` | `backlog/rules.yaml` | Which identifiers to include |
| `--out FILE` | `mappings/techniques.yaml` | Catalogue to write |
| `--check` | off | Do not write; exit 1 if the file differs |

```console
$ uv run agentwatch mappings refresh --attack upstream/enterprise-attack.json \
    --atlas upstream/ATLAS-2026.11.yaml
INFO agentwatch.cli: wrote mappings/techniques.yaml
```

A revoked identifier fails with its replacement:

```console
ERROR agentwatch.cli: unusable identifiers:
- T1562.001: revoked in ATT&CK 20.1 (replaced by T1685)
```

See [development](development.md#refreshing-the-framework-mappings) for the
download commands.

## `scripts/file_backlog_issues.sh`

Files one issue per rule that does not have one yet, creating the labels and the
M4 milestone first. Safe to re-run.

```console
$ scripts/file_backlog_issues.sh pratikjeware/agentwatch --dry-run
create label: detection-rule
...
done: 35 to create, 0 already filed (dry run: true)
```
