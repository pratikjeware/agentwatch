# 0022. Fast entry point for the hook logger, and faster attack-lab tracing

- **Status:** accepted
- **Date:** 2026-12-18
- **Amends:** [ADR 0011](0011-claude-code-hook-logger.md) (how the hook command starts),
  [ADR 0021](0021-attack-lab-sandbox-and-strace-sensor.md) (strace options, when the
  victim agent waits for hooks)

## Context

Claude Code runs `agentwatch hook claude-code` for every hook event, at
least twice per tool call. The `agentwatch` console script loaded the whole
command line before running the hook, including the Sigma toolchain, the
OpenSearch lab client and the attack lab: about 0.45 s of the 0.66 s a hook
run took, of which the hook itself needs under 30 ms.

In the attack lab this made the S10 runaway-loop scenario miss AW-AG-004
(60 or more tool calls per minute, [issue 46](https://github.com/pratikjeware/agentwatch/issues/46)).
Under strace a hook run took about 1.4 s, the victim agent waited for both
hooks of each call, and 60 calls took about four minutes. The gap was in
the lab, not the rule: a real agent in a loop calls faster.

## Decision

1. **The console script is `agentwatch.hookcli:main`.** When the arguments
   start with exactly `hook claude-code`, it runs an app with only the
   global options and the `hook` group; otherwise it imports and runs the
   full CLI (`agentwatch.cli:app`). Both apps register the same command
   objects from `agentwatch.hookcli`, so the hook command and its options
   are defined once and the command users register in
   `~/.claude/settings.json` does not change. A hook run drops from about
   0.66 s to 0.28 s. The deferred import carries a justified `noqa: PLC0415`
   (issue 45).
2. **The lab runs strace with `--seccomp-bpf`.** strace then stops the
   tracee only for the traced system calls instead of every one; the trace
   output is the same. The filter needs `no-new-privileges`, which the
   sandbox already sets.
3. **The victim agent does not wait for `PreToolUse`.** The hook logger is
   registered with `"async": true` (ADR 0011), so Claude Code waits for no
   hook. The victim agent now matches that for `PreToolUse` and still waits
   for the other events. That wait stands in for the seconds a real model
   takes before its next step: the scripted model answers at once, and
   without it a `PostToolUse` event could be logged after the command that
   follows it, which would break the order AW-AG-001 relies on. Hooks that
   were not waited for are collected before the agent exits.

## Consequences

- S10 makes its 61 tool calls in about 34 s and AW-AG-004 fires; all 42
  expected detections fire and the scenario suite runs faster.
- Real Claude Code sessions spend less CPU and time on hooks.
- A global option before the command (`agentwatch -v hook claude-code`)
  takes the full path: slower, same behaviour.
- A command added to the `hook` group must be defined in
  `agentwatch.hookcli`, not `agentwatch.cli`.
