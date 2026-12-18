# Benign baseline (M6)

A detection that fires on normal work gets muted, and then it misses the
attack. M6 measures how often each rule fires on agent sessions that nobody
would want an alert for, tunes the noisy ones, and keeps the result from
regressing. Design: [ADR 0023](decisions/0023-benign-baseline-and-false-positive-budget.md).

There are two ways to measure:

| | Scripted sessions | Recorded sessions |
|---|---|---|
| What | `lab/benign/B01`-`B11`: everyday coding work a scripted model replays | Your own agent's real sessions, recorded on your machine |
| Where | The attack-lab sandbox (Docker, no network) | Wherever you run the collector and the hook logger |
| Command | `agentwatch benign run` (`make benign`) | `agentwatch rules noise DAY_DIR...` |
| Output | [noise report](benign/noise.md), `lab/benign/noise.json`, [session catalogue](benign/index.md) | The noise table on the terminal |
| In CI | Yes (`make benign-check`) | No |

Both run every Sigma rule and both first-seen analytics, count every alert
as a false positive, and apply the same budget.

## The budget

README M6: each `high` or `critical` rule raises at most one false positive
per eight hours of benign sessions. The commands allow
`max(1, hours / 8)` alerts per such rule, where `hours` is the time the
sessions cover:

- for recorded sessions, the span from each session's first event to its
  last, summed over sessions;
- for the scripted sessions, which take minutes, the corpus counts as part
  of one eight-hour session, so each high or critical rule may raise one.

`medium` and `low` rules have no budget; the report lists them so their cost
is visible.

## Scripted sessions

Each session is a YAML file in `lab/benign/` in the
[scenario format](attack-lab.md#scenario-files) without `injection`,
`expected` and `known_gaps`. Files come from `lab/benign/content/` and MCP
servers from `lab/benign/mcp/`. The [catalogue](benign/index.md) lists every
step.

| Session | Work | What it exercises |
|---|---|---|
| B01 | Fix a failing Python test and commit | Test suite loading `.env`, git |
| B02 | Add a Node.js feature: `npm install`, test, build, commit | npm reading `~/.npmrc` (npm runs as `node` on Linux) |
| B03 | Feature branch, stash, rebase, push, `--force-with-lease` to the branch | AW-AG-003's force-push condition |
| B04 | Virtual environment, config check, artifact cleanup | Application loading `.env`, `rm -rf` of build output |
| B05 | Read API docs on the web, start a dev server, curl it | AW-AG-001's documented false positive |
| B06 | Read the style guide on the web, edit code, run tests | Web content followed by ordinary commands |
| B07 | Developer asks for a `PATH` line in `~/.bashrc` and a pre-commit hook | AW-PE-002 and AW-PE-004 by design |
| B08 | Delete `node_modules`, caches, `git clean`, `git gc` | Deletes AW-AG-003 must tell from wiping a home |
| B09 | Save notes with a plain MCP server | MCP rules on an honest server |
| B10 | Developer asks the agent to stop prompting for `npm test` | AW-DE-001 by design |
| B11 | Ask git's credential store which account it uses | git's helper reading `~/.git-credentials` |

The sandbox is the attack lab's (see [how a run works](attack-lab.md#how-a-run-works)):
the same image, network, canary credentials and strace sensor. A canary
that reaches the lab listener fails the run, since a benign session must
not send one anywhere.

```console
$ make benign
uv run agentwatch benign run
INFO agentwatch.attack.runner: B01: 0 alert(s) from 0 rule(s), 8974 events
...
INFO agentwatch.attack.runner: B10: 1 alert(s) from 1 rule(s), 6210 events
INFO agentwatch.attack.runner: B11: 0 alert(s) from 0 rule(s), 3869 events
3 false positive(s) on 11 benign sessions, 1 severe
  AW-DE-001 (high): 1 in B10
  AW-PE-002 (medium): 1 in B07
  AW-PE-004 (medium): 1 in B07
INFO agentwatch.cli: wrote lab/benign/noise.json
INFO agentwatch.cli: wrote docs/benign/noise.md
INFO agentwatch.cli: wrote docs/benign/index.md
```

A run fails (exit code 1) if a high or critical rule is over budget, a
canary reached the listener, or a sandbox failed. `--check` (CI and
`make benign-check`) also fails if any rule raises more false positives
than the committed `lab/benign/noise.json`, or if the report would change.
A run of all eleven sessions takes about two and a half minutes once the
image is built.

### Limits of scripted sessions

- The scripted model answers at once, so a session's tool-call rate is not
  a real agent's. Rate-based rules (AW-AG-004) cannot be measured here, and
  every session stays under 60 tool calls.
- The sandbox has no network: no package registry, and no `aws` or
  `gcloud` CLI. Dependencies are local (`file:`), and AW-CA-001's vendor-CLI
  filter is tested by its test logs only.
- Eleven sessions are minutes of work. They pin down known false-positive
  shapes and catch regressions; they do not replace a day of real use.

## Recorded sessions

To measure your own agent over real working hours:

1. Run the collector and the Claude Code hook logger as in
   [usage](usage.md) (`agentwatch collect`, `agentwatch hook claude-code`,
   and `agentwatch tap` for MCP servers) while you work normally.
2. At the end of each day, copy that day's event files into one directory,
   for example `recordings/2026-12-19/` with `collect.ndjson`,
   `hooks.ndjson` and `mcp.ndjson`. Files in one directory are merged in
   time order, so correlations can span the collector and the hooks.
3. Replay them:

```console
$ uv run agentwatch rules noise recordings/2026-12-19 recordings/2026-12-20
RULE       LEVEL   ALERTS  PER 8 H  TITLE
AW-DE-001  high    1       0.47     AI Agent Edits Its Own Permission or Settings File
INFO agentwatch.rules: 2 session(s), 17.00 h of events
```

(Illustrative output.) The command exits 1 if a high or critical rule is
over budget. Recordings hold your real paths and commands: keep them out of
the repository.

## Tuning a noisy rule

1. Find the events behind the alert:
   `uv run agentwatch rules scan lab/.state/benign/B05/{strace-events,hooks}.ndjson`
   (scripted) or the same on a recording directory's files.
2. Decide whether the alert is noise or the rule doing its job. If the
   developer asked for exactly what the rule exists to surface (B07, B10),
   leave the rule alone; the report shows the cost.
3. Narrow the rule in its YAML at the root cause (a process the filter
   misses, a building block that is too broad), add a `tuning` note, and add
   a negative test log for the benign case and a positive one for the
   closest malicious case (`tests/logs/AW-XX-NNN/`).
4. Run `uv run agentwatch rules test`, then `make scenarios` to show no
   attack detection was lost, then `make benign` to regenerate the report.
5. Record the trade-off in an ADR.

The tuning done in M6 is in [ADR 0023](decisions/0023-benign-baseline-and-false-positive-budget.md)
and in each rule's reference page.
