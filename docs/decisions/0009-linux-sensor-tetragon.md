# 0009. Tetragon (not Falco) as the Linux sensor

- **Status:** accepted
- **Date:** 2026-12-07

## Context

README M1 allows Tetragon or Falco (eBPF), with auditd as a fallback, and asks
for process exec, opens of sensitive paths and `tcp_connect`.

## Decision

Use Cilium Tetragon (checked against release v1.8.0 and `tetragon.proto`
from the `cilium/tetragon` main branch on 2026-12-07):

- Process execution and exit are built in (`process_exec`, `process_exit`), with
  the parent process in every event, so no `sys_execve` policy is needed.
- TracingPolicies hook `security_file_open` (file argument, `Prefix` and
  `Postfix` selectors on sensitive paths) and `tcp_connect` (sock argument).
  They live in `lab/tetragon/`; a test checks that every path they select is a
  collector sensitive path and that they only hook functions the parser maps.
- The parser also accepts `security_file_permission` events (Tetragon's own
  file-monitoring example), using the `MAY_WRITE` bit for the operation.
- `Process.arguments` is a single string. It is split on whitespace for
  `process.args` and kept verbatim in `process.command_line`.

Falco was not chosen because its rules engine duplicates what Sigma does in
this project and its output is pre-formatted alerts rather than raw
process-context events.

## Consequences

- Tetragon needs a kernel with BTF (Ubuntu 24.04 in the lab VM).
- Arguments containing spaces are split in `process.args`; rules needing exact
  arguments match `process.command_line`.
