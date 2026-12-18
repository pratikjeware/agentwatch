# 0025. The GitHub CLI's own keychain read

- **Status:** accepted
- **Date:** 2026-12-18
- **Amends:** AW-CA-003, after [ADR 0024](0024-claude-code-own-token-and-config-saves.md)

## Context

The second replay of the macOS recording (M6) raised AW-CA-003 twice when
the agent ran `gh pr view`. The GitHub CLI keeps its token in the login
keychain and reads it on every API call by running
`/usr/bin/security find-generic-password -s gh:github.com -wa <login>` as
its own child process. Coding agents use `gh` all day, so the rule would
fire on most `gh` commands and exceed the M6 budget of one high false
positive per eight hours.

The same replay showed three more AW-CA-003 alerts from Bash tool calls
whose text contained `find-generic-password` because they wrote this
rule's test data. They come from editing detection content, are rare in
other work, and stay: the rule matches the hook event so that it sees the
command before it runs.

## Decision

1. **AW-CA-003 excludes gh's own token read**: `process.parent.name` is
   `gh`, `process.executable` is `/usr/bin/security`, and the command line
   holds `find-generic-password` and ` -s gh:` (the CLI's service prefix,
   `gh:<host>`).
2. **AW-CA-003 also matches `gh auth token`**, which prints the stored
   token. The exclusion hides the keychain read behind that command, so
   the command is matched by itself (from its exec event or from the Bash
   tool call that runs it).

## Consequences

- The same keychain item read by `security` from a shell or a script
  still alerts (`positive_shell_reads_gh_token`), and so does
  `gh auth token` (`positive_gh_auth_token`).
- A program named `gh` that is not the GitHub CLI can read a `gh:` item
  without AW-CA-003. Matching on the parent's executable path would be
  stricter, but Homebrew (`/opt/homebrew/bin`, `/usr/local/bin`), MacPorts
  and manual installs all differ, so the name is used and the item prefix
  narrows it.
- `GH_TOKEN=$(gh auth token) ...` in a build script the user asked for now
  raises a high alert. That is a credential read by the agent and is
  listed under `falsepositives`.
- Replaying the stored S01-S10 attack-lab events fires the same rules as
  before, and the scripted benign corpus is unchanged (three false
  positives).
