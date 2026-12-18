# 0024. Claude Code's own keychain read and config saves

- **Status:** accepted
- **Date:** 2026-12-18
- **Amends:** [ADR 0019](0019-correlations-monitors-and-rule-scope.md)
  (AW-PE-005's agent-root exclusion), AW-CA-003

## Context

The first recorded benign session on macOS (M6, eslogger collector and the
Claude Code hook logger, about 40 minutes) raised two alerts, both high and
both within one second of a Claude Code session starting:

- **AW-CA-003** on `security find-generic-password ... -s 'Claude Code-credentials' -w`.
  Claude Code on macOS keeps its login token in the login keychain and reads
  it by running `/usr/bin/security` directly, as a child of the agent root
  process.
- **AW-PE-005** on a rename of `~/.claude.json.tmp.<pid>.<hash>` to
  `~/.claude.json` by the agent root. Claude Code saves its state file
  atomically. The rule already excluded the agent root writing
  `~/.claude.json` (ADR 0019), but it matched `file.path`, which for a
  rename is the temporary file, so the exclusion never applied to renames.

Both happen in every Claude Code session, so either alone would exceed the
M6 budget of one high false positive per eight hours.

## Decision

1. **AW-CA-003 excludes Claude Code's own token read** only when all of
   these hold: `agent.depth` is 1 (a direct child of the agent root),
   `process.executable` is `/usr/bin/security`, and the command line holds
   both `find-generic-password` and `Claude Code-credentials`.
   The exclusion keys on depth rather than on the parent's name, because the
   native installer can run Claude Code from a versioned binary
   (`~/.local/share/claude/versions/<version>`), so the parent's name is not
   a stable `claude`.
2. **AW-PE-005's agent-root exclusion also matches `file.target_path`**,
   so a rename over `~/.claude.json` by the agent root is treated like an
   in-place write by it. Renames over `~/.claude.json` by any other process
   in the lineage still alert.

## Consequences

- An injected agent reading Claude Code's token still alerts. The Bash tool
  runs commands through a shell, so its children are at depth 2 or deeper
  (positive test log `positive_bash_tool_reads_claude_code_token`). A
  direct child of the agent root that reads any other keychain item also
  alerts (`positive_depth_one_reads_other_item`).
- A compromised Claude Code binary reading its own token is not detected
  by AW-CA-003. That is outside this rule's threat model: the rule watches
  what the agent is made to do, and a replaced agent binary is a supply
  chain compromise of the endpoint.
- A server entry that Claude Code's own root process writes into
  `~/.claude.json` was already out of AW-PE-005's scope for in-place
  writes, and now is for renames too. `claude mcp add` run through the
  Bash tool is a new process below the shell, not the root, and still
  alerts. The configuration diff in AW-PE-005's tuning notes remains the
  way to see changes made by the root process.
- Replaying the stored S01-S10 attack-lab events fires the same rules as
  before the change, and the scripted benign corpus is unchanged (three
  false positives).
