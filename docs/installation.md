# Installation

## Prerequisites

| Tool | Version checked | Needed for | Notes |
|---|---|---|---|
| Python | 3.12 | Everything | `uv` can install it for you |
| uv | 0.11 or later | Environment and lockfile | <https://docs.astral.sh/uv/getting-started/installation/> |
| git | any recent | Cloning, pre-commit | |
| gh (GitHub CLI) | any recent | Filing backlog issues only | Must be authenticated |
| jq | 1.6 or later | Filing backlog issues only | |

Later milestones add Docker Desktop or Colima (M3 lab), osquery (M1), Ollama
(M5 victim agent) and UTM, VirtualBox or Multipass for the Linux VM (M1, M5).
Each milestone's report lists the exact versions it was tested with.

## Install

```bash
git clone https://github.com/pratikjeware/agentwatch.git
cd agentwatch
uv sync                          # creates .venv with Python 3.12 and all dev tools
uv run agentwatch version        # agentwatch 0.1.0
uv run pre-commit install        # run the quality gates on every commit
```

## macOS notes

- Install uv with Homebrew (`brew install uv`) or the official installer.
- From M1, `eslogger` needs macOS 13 or later and a terminal with Full Disk
  Access (System Settings, Privacy & Security, Full Disk Access).

## Linux notes

- Any distribution with glibc works for M0. From M1, Tetragon or Falco need a
  kernel with BTF (most kernels 5.8 and later); the lab uses Ubuntu 24.04 in a
  VM.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `uv sync` picks the wrong Python | Run `uv python install 3.12`, then `uv sync` again; `.python-version` pins 3.12 |
| `error: Failed to fetch` behind a TLS-intercepting proxy | Set `UV_SYSTEM_CERTS=1` so uv trusts the system certificate store |
| pre-commit's gitleaks hook fails to build | It needs Go to build the hook; install Go or run `gitleaks` from its release binary |
| `agentwatch: command not found` | Use `uv run agentwatch`, or activate `.venv` |
