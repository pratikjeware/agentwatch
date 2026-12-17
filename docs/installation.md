# Installation

## Prerequisites

| Tool | Version checked | Needed for | Notes |
|---|---|---|---|
| Python | 3.12 | Everything | `uv` can install it for you |
| uv | 0.11 or later | Environment and lockfile | <https://docs.astral.sh/uv/getting-started/installation/> |
| git | any recent | Cloning, pre-commit | |
| gh (GitHub CLI) | any recent | Filing backlog issues only | Must be authenticated |
| jq | 1.6 or later | Filing backlog issues only | |
| eslogger | built into macOS 13+ (tested on macOS 27.2.1) | macOS telemetry (M1) | Needs `sudo` and Full Disk Access |
| Tetragon | v1.8.0 | Linux telemetry (M1) | In the Ubuntu lab VM |
| Claude Code | 2.1.335 (CLI, or bundled in the Claude desktop app) | Hook logger (M2) | Hooks need no extra install |
| Docker Engine + Compose v2 | Engine 29.9, Compose 5.7 (Docker Desktop or Colima on macOS) | Search lab (M3) | 6 GB of memory for the Docker VM |
| OpenSSL or LibreSSL | any recent (`openssl` command) | Search lab (M3) | Built into macOS |
| make | GNU make 3.81 or later | Search lab (M3), attack lab (M5) | Xcode Command Line Tools on macOS |
| Docker Engine | 29.x (Buildx with BuildKit) | Attack lab (M5) | strace, git and ssh-keygen run inside the image, not on the host |
| Ollama | optional | Attack lab live-model runs (M5) | Not needed for the scripted scenarios or CI |

Later milestones add osquery (inventory snapshots) and UTM, VirtualBox or Multipass for the
Linux VM. Each milestone's report lists the exact versions it was tested with.

## Install

```bash
git clone https://github.com/pratikjeware/agentwatch.git
cd agentwatch
uv sync                          # creates .venv with Python 3.12 and all dev tools
uv run agentwatch version        # agentwatch 0.1.0
uv run pre-commit install        # run the quality gates on every commit
```

## Agent-native telemetry (M2)

Nothing extra to install, and no `sudo`: the hook logger and mcp-tap run as
your user from the same `.venv`.

1. Print the hook settings for this checkout and merge the `"hooks"` object
   into `~/.claude/settings.json` ([usage](usage.md#registering-the-hooks)):

    ```bash
    uv run agentwatch hook settings
    ```

2. Optionally put MCP servers behind mcp-tap by editing their entries in the
   agent's MCP config ([usage](usage.md#putting-a-server-behind-the-tap)).
3. Start a new Claude Code session and check that
   `~/.agentwatch/hooks.ndjson` grows.

The settings use the absolute path of `.venv/bin/agentwatch`, so moving the
checkout or deleting `.venv` breaks the hooks until you register them again.

## Search lab (M3)

The lab runs in Docker ([search lab](lab.md)). On macOS, either Docker
Desktop (Settings → Resources → Memory: 6 GB) or Colima:

```bash
brew install colima docker docker-compose
colima start --cpu 4 --memory 6
docker info            # should print a Server section
make lab-up            # first run downloads about 1.5 GB of images
```

On Linux, install Docker Engine with the Compose plugin and add yourself to
the `docker` group. OpenSearch runs in single-node mode, so the
`vm.max_map_count` bootstrap check does not apply.

## Attack lab (M5)

The attack lab needs only Docker ([attack lab](attack-lab.md)). The first
`make scenarios` builds the sandbox image (Ubuntu 24.04 with strace, git and
openssh-client, about 460 MB) and creates the internal Docker network
`agentwatch-attack-lab`:

```bash
docker info                 # should print a Server section
make scenarios              # about 4 minutes for S01-S10
```

Behind a TLS-intercepting proxy, pass its CA bundle to the image build:
`uv run agentwatch scenario run --build-ca /path/to/ca.pem`.

## macOS notes

- Install uv with Homebrew (`brew install uv`) or the official installer.

### macOS: eslogger

`eslogger` ships with macOS 13 and later. Like every Endpoint Security client
it must run as root, and the app it runs from needs Full Disk Access:

1. System Settings > Privacy & Security > Full Disk Access: enable your
   terminal app (Terminal, iTerm2, ...). Restart the terminal.
2. Check it works (Ctrl+C to stop):

   ```bash
   sudo eslogger exec | head -c 300
   ```

3. Collect: see [usage](usage.md#live-on-macos).

`eslogger` output includes every process's environment variables on exec. The
collector never copies them into events, but keep raw captures private.

## Linux notes

- Any distribution with glibc runs the collector. Tetragon needs a kernel with
  BTF (most kernels 5.8 and later); the lab uses Ubuntu 24.04 in a VM.

### Linux: Tetragon

Follow the upstream install guide for your distribution
(<https://tetragon.io/docs/installation/>), then load AgentWatch's two
TracingPolicies (process execution needs none; it is built in):

```bash
sudo tetra tracingpolicy add lab/tetragon/agentwatch-file-open.yaml
sudo tetra tracingpolicy add lab/tetragon/agentwatch-tcp-connect.yaml
sudo tetra tracingpolicy list
```

Then collect: see [usage](usage.md#live-on-linux-tetragon).

## Troubleshooting

| Symptom | Fix |
|---|---|
| `uv sync` picks the wrong Python | Run `uv python install 3.12`, then `uv sync` again; `.python-version` pins 3.12 |
| `error: Failed to fetch` behind a TLS-intercepting proxy | Set `UV_SYSTEM_CERTS=1` so uv trusts the system certificate store |
| pre-commit's gitleaks hook fails to build | It needs Go to build the hook; install Go or run `gitleaks` from its release binary |
| `agentwatch: command not found` | Use `uv run agentwatch`, or activate `.venv` |
| `eslogger` fails with an error naming `NOT_PERMITTED` (`ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED` in the SDK) | The terminal lacks Full Disk Access; grant it and restart the terminal |
| `eslogger` fails with an error naming `NOT_PRIVILEGED` | Run it with `sudo` |
| `collect` writes no events | Run with `--all` to see everything the sensor sends; add `--snapshot` if the agent started before the collector |
| `~/.agentwatch/hooks.ndjson` stays empty | Check `~/.agentwatch/hook-errors.ndjson`; run `/hooks` in Claude Code to see whether the hooks are registered; start a new session after editing settings |
| An MCP server stops working behind the tap | Read the server's log in the agent (stderr passes through); `agentwatch tap` prints `cannot start MCP server` if the command after `--` is wrong |
| `make lab-up` fails or OpenSearch stays unhealthy | See the [search lab troubleshooting](lab.md#troubleshooting) table |
| Many `skipping malformed line` warnings | The sensor's JSON changed (eslogger is not a stable API, [ADR 0008](decisions/0008-eslogger-field-mapping.md)); the warning names the field at fault |
