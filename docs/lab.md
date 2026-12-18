# Search lab (M3)

The lab is a local OpenSearch stack for searching AgentWatch events and
looking at them on a dashboard. It runs three containers on your machine:

| Service | Image (pinned by digest) | Listens on | Job |
|---|---|---|---|
| OpenSearch | `opensearchproject/opensearch:3.10.1` | `https://127.0.0.1:9200` | Stores and searches events |
| OpenSearch Dashboards | `opensearchproject/opensearch-dashboards:3.10.0` | `http://127.0.0.1:5601` | Discover, the "Agent activity overview" dashboard |
| Vector | `timberio/vector:0.63.0-distroless-libc` | nothing | Tails `~/.agentwatch/*.ndjson` into OpenSearch |

```mermaid
flowchart LR
    subgraph host[Your machine]
        logs["~/.agentwatch/*.ndjson<br/>(hooks, mcp-tap, collector)"]
        files["example or captured<br/>event files"]
        replay["agentwatch lab replay"]
    end
    subgraph lab[Docker: agentwatch-lab]
        vector[Vector]
        os[(OpenSearch<br/>agentwatch-events-*)]
        dl[(agentwatch-deadletter-*)]
        osd[Dashboards]
    end
    logs -- read-only mount --> vector
    vector -- "TLS, agentwatch_writer" --> os
    vector -- unparseable lines --> dl
    files --> replay -- "TLS, agentwatch_writer" --> os
    osd -- "TLS, kibanaserver" --> os
    browser([Browser]) -- "127.0.0.1:5601, admin" --> osd
```

## Start it

You need Docker (Docker Desktop, or Colima on macOS with at least 6 GB of
memory: `colima start --memory 6`), `openssl` and `make`
([installation](installation.md#search-lab-m3)). From the repository root:

```console
$ make lab-up
uv run agentwatch lab init
lab init: done
docker compose -f lab/docker-compose.yml up -d --wait opensearch opensearch-dashboards
 ✔ Container agentwatch-lab-opensearch-1             Healthy
 ✔ Container agentwatch-lab-opensearch-dashboards-1  Healthy
uv run agentwatch lab setup
lab setup: cluster green, template installed, 13 objects
docker compose -f lab/docker-compose.yml --profile ingest up -d vector
Dashboards: http://localhost:5601 (user admin, password OPENSEARCH_ADMIN_PASSWORD in lab/.env)
```

The first run downloads about 1.5 GB of images; after that `make lab-up`
takes under a minute. What each step does:

1. **`agentwatch lab init`** (only creates what is missing): random
   passwords in `lab/.env`, a lab CA and node certificate in
   `lab/.state/certs/`, the security plugin's user file and Vector's password
   file in `lab/.state/`. Nothing here is committed ([ADR 0014](decisions/0014-opensearch-lab-security.md)).
2. **OpenSearch and Dashboards start** and Compose waits until both are healthy.
3. **`agentwatch lab setup`** installs the index templates and imports the
   index pattern, the saved search, ten visualizations and the dashboard.
4. **Vector starts last**, so no event index is ever created before its
   template ([ADR 0015](decisions/0015-vector-ingest-pipeline.md)).

## Put events in

**From your own agent sessions.** Vector reads every `*.ndjson` file in
`~/.agentwatch` (the M2 hook logger's `hooks.ndjson` and mcp-tap's
`mcp.ndjson` land there) and keeps following them. Point it somewhere else
with `AGENTWATCH_LOG_DIR=/path make lab-up`. Collector output can go there
too: `agentwatch collect ... --out ~/.agentwatch/endpoint.ndjson`.

**From the examples (demo).** `make lab-demo` collects the `eslogger` and
Tetragon examples and replays them with the hook and mcp-tap examples,
shifted so each file's newest event is "now":

```console
$ make lab-demo
...
replayed 30 events into 1 index(es): 30 indexed, 0 rejected
$ make lab-status
cluster: green
agentwatch-events-2026.12.08: 30 documents
```

**From an attack scenario.** `make lab-scenario` runs scenario S01 in the
attack lab's sandbox ([attack lab](attack-lab.md); the first run builds the
sandbox image) and replays its sensor, hook and mcp-tap events, shifted to
now. `SCENARIO=S04` picks another one. Within about a minute the
correlation monitors raise alerts under **Alerting > Alerts**; the
scenario's `result.json` lists every rule that fired, single-event rules
included:

```console
$ make lab-scenario
uv run agentwatch scenario run "S01"
INFO agentwatch.attack.runner: S01: 4/4 expected detections, 3778 events
4/4 expected detections fired (100.0%)
...
replayed 3778 events into 1 index(es): 3778 indexed, 0 rejected
Correlation alerts appear in Dashboards > Alerting > Alerts within about a minute.
Expected and detected rules: lab/.state/scenarios/S01/result.json
```

Only correlations run as monitors in the lab
([ADR 0019](decisions/0019-correlations-monitors-and-rule-scope.md));
`uv run agentwatch rules scan FILE...` prints the single-event alerts.

**Any event file.** `uv run agentwatch lab replay FILE...` validates every
line against the event schema first and sends nothing if one is invalid
([usage](usage.md#agentwatch-lab-replay)).

Replay and Vector give each event the same document id (the SHA-256 of its
line), so loading a file twice, or both replaying it and letting Vector read
it, stores each event once.

## Look at events

Open <http://localhost:5601>, log in as `admin` with
`OPENSEARCH_ADMIN_PASSWORD` from `lab/.env`, then open **Dashboards → Agent
activity overview**:

![Agent activity overview with the example sessions](milestones/img/M3-dashboard.png)

| Panel | Shows | Source events |
|---|---|---|
| Tool calls, Agent sessions, MCP tool definition changes | Totals for the time range | hooks, all, mcp-tap |
| Events over time by source | Volume per sensor | all |
| Tool calls per session | Calls per `agent.session_id` | hooks |
| Top tools | `tool.name` counts | hooks |
| Top commands | `process.command_line` counts | eslogger, Tetragon |
| Sensitive file touches | Credential stores and agent settings by path and process | eslogger, Tetragon |
| Egress destinations | Domain, IP and port of outbound connections | Tetragon |
| MCP traffic by server and method | `mcp.server`, `mcp.method` | mcp-tap |
| Latest agent events | Every event, newest first | all |

The panels are views for exploring, not detections; Sigma rules come in M4.
In **Discover**, the `agentwatch-events-*` index pattern is the default.
Example queries (DQL):

| Question | Query |
|---|---|
| Shell commands an agent ran through its Bash tool | `tool.name:Bash and event.action:tool_call` |
| A specific command | `tool.input.command:"ls docs/milestones"` |
| Everything one session did, from every source | `agent.session_id:"claude_code-17675-20261207T123854Z"` |
| Credential files read by anything | `file.path:*/.aws/*` |
| Possible MCP rug pulls | `mcp.definition_changed:true` |
| Lines Vector could not parse | switch the index pattern to `agentwatch-deadletter-*` (create it once in Dashboards Management) |

## Stop, reset, inspect

| Command | Effect |
|---|---|
| `make lab-status` | Cluster health and documents per index |
| `make lab-logs` | Follow the containers' logs |
| `make lab-down` | Stop the containers; data stays in the `opensearch-data` volume |
| `make lab-reset` | Stop and delete data, certificates and users (keeps `lab/.env`) |

Run `make help` for the list.

## Security notes

- Ports are bound to `127.0.0.1` only. Nothing in the lab is reachable from
  your network.
- The demo security configuration is never installed: its certificate keys
  are public and it adds users with known passwords
  ([ADR 0014](decisions/0014-opensearch-lab-security.md)). The CI end-to-end
  tests check that `admin:admin` and `kibanaserver:kibanaserver` are refused.
- Vector and `agentwatch lab replay` log in as `agentwatch_writer`, which can
  write to `agentwatch-*` indices and read nothing.
- Hook and tap events are redacted before they are written (M2), so the
  lab never sees the secrets they mask. Prompts are stored as written.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `lab init` fails with `openssl: command not found` | Install OpenSSL (`brew install openssl` or the distribution package); macOS's built-in LibreSSL also works |
| OpenSearch never becomes healthy; logs show `OutOfMemoryError` or the container exits 137 | The Docker VM has too little memory. OpenSearch uses a 1 GB heap; give Docker 6 GB (`colima start --memory 6`) |
| `lab setup` says `indices created before the template` | Vector was started by hand before `lab setup`. Run `make lab-reset` then `make lab-up` |
| Logins fail after editing `lab/.env` | Users are stored in OpenSearch at first start. Run `make lab-reset` and `make lab-up` |
| `lab init` says the user file exists but `lab/.env` does not | `lab/.env` was deleted, so the passwords are lost. Run `make lab-reset` |
| Vector logs `Permission denied` on `/data/...` | Run through `make`, which sets `LAB_UID`/`LAB_GID` to your user so Vector can read the `0600` logs |
| `docker compose` alone says `required variable LAB_UID is missing` | Use the `make lab-*` targets, or export `LAB_UID`, `LAB_GID` and `AGENTWATCH_LOG_DIR` yourself |
| Dashboard is empty | Widen the time range (top right), or run `make lab-demo`; replayed files keep their original dates unless you pass `--rebase-time` |

## Updating the images

Images are pinned by their multi-arch index digest, so `amd64` (CI) and
`arm64` (Apple silicon) resolve to the same release. To move to a newer
release:

1. Pick matching OpenSearch and Dashboards versions (same major.minor) and a
   Vector release; read their release notes.
2. Get each digest: `docker buildx imagetools inspect opensearchproject/opensearch:X.Y.Z`
   (the `Digest:` line).
3. Update the image and the comment above it in `lab/docker-compose.yml`, and
   `DASHBOARDS_VERSION` in `agentwatch/lab/dashboards.py`; regenerate with
   `uv run agentwatch lab dashboards`.
4. `make lab-reset lab-up lab-demo` and `uv run pytest tests/e2e`, and note
   the versions in the milestone report or changelog.
