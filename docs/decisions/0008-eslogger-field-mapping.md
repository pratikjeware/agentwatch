# 0008. eslogger as the macOS sensor, and its field mapping

- **Status:** accepted
- **Date:** 2026-12-07

## Context

README section 5 picks `eslogger` (macOS 13+) for macOS telemetry because it
gives Endpoint Security events as JSON without writing a system extension.
`eslogger(1)` warns that its output "is NOT API" and may change between
releases, and that the JSON "is modelled after `es_message_t`" with field names
matching the C structures. No sample output is published.

## Decision

- Map fields from the SDK headers, not from blog posts. Checked against
  `EndpointSecurity/ESMessage.h` and `ESMessageCore.h` in the macOS 27.2 SDK
  (Command Line Tools, `MacOSX27.2.sdk`) on 2026-12-07:
  - `es_message_t`: `time`, `process`, `event` (`event.<short name>`);
  - `es_process_t`: `audit_token` (pid, euid), `ppid`, `original_ppid`,
    `signing_id`, `team_id`, `executable.path`, `start_time` (message version
    3 and later);
  - `es_event_exec_t.target`, plus eslogger's `args` array;
    `es_event_fork_t.child`; `es_event_exit_t.stat`;
    `es_event_open_t.fflag` and `.file`; `es_event_write_t.target`;
    `es_event_create_t` and `es_event_rename_t` `destination`
    (`existing_file` or `new_path.dir` + `filename`);
    `es_event_unlink_t.target`.
- Dispatch on the `event.<short name>` key, not the numeric `event_type`.
- Open mode: `fflag & FWRITE (0x2)` gives `file.operation: write`, otherwise
  `read`.
- Never emit the exec environment (`event.exec.env`): it holds secrets.
- Subscribe to `exec fork exit open write create rename unlink`; fork and exit
  only maintain the process table and are not emitted.
- Treat a structural surprise as a malformed line (counted and logged, or fatal
  with `--strict`) so a schema change shows up instead of silently dropping
  data.

## Consequences

- The parser is verified against a live capture before each milestone report
  (the M1 report records the macOS version and result). If Apple changes the
  JSON, the malformed counter and the parser's field-path errors point at the
  change.
- `open` is very noisy; the collector filters early (agent lineage or
  sensitive path) as README M1 requires.
