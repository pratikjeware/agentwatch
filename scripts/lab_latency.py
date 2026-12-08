"""Measure the lab's ingest latency: event written to a log until searchable.

Appends probe events (copies of a hook event with a fresh timestamp and a
unique ``message``) to ``$AGENTWATCH_LOG_DIR/latency-probe.ndjson`` and times
how long each takes to become searchable in OpenSearch through Vector. This
is the ingest part of README metric "mean time to alert" (docs/evaluation.md).

Usage, with the lab running (``make lab-up``)::

    uv run python scripts/lab_latency.py [PROBES]
"""

import json
import os
import statistics
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote

from agentwatch.lab.client import ApiClient, http_transport, tls_context
from agentwatch.lab.init import LabPaths
from agentwatch.lab.replay import format_timestamp, index_for
from agentwatch.lab.settings import load_lab_settings

TIMEOUT_S = 60.0
"""Longest wait for one probe before the measurement fails."""


def _probe_event(template: dict[str, object], number: int) -> dict[str, object]:
    event = dict(template)
    event["@timestamp"] = format_timestamp(datetime.now(UTC))
    event["message"] = f"latency-probe-{number}-{time.time_ns()}"
    return event


def _measure(client: ApiClient, log: Path, event: dict[str, object]) -> float:
    query = quote(f'message:"{event["message"]}"')
    index = index_for(str(event["@timestamp"]))
    start = time.monotonic()
    with log.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(event) + "\n")
    while time.monotonic() - start < TIMEOUT_S:
        path = f"/{index}/_count?q={query}&allow_no_indices=true"
        if client.json_request("GET", path)["count"]:
            return time.monotonic() - start
        time.sleep(0.1)
    msg = f"probe not searchable within {TIMEOUT_S} s; is Vector running?"
    raise SystemExit(msg)


def main() -> None:
    """Run the probes and print each latency and the median, in seconds."""
    probes = int(sys.argv[1]) if len(sys.argv) > 1 else 5
    paths = LabPaths(Path("lab"))
    settings = load_lab_settings(paths.env_file)
    client = ApiClient(
        settings.opensearch_url,
        "admin",
        settings.opensearch_admin_password,
        http_transport(tls_context(paths.ca_cert)),
    )
    log_dir = Path(os.environ.get("AGENTWATCH_LOG_DIR", Path.home() / ".agentwatch"))
    hooks = Path("examples/claude-hooks-session.ndjson").read_text(encoding="utf-8")
    template = json.loads(hooks.splitlines()[2])
    latencies = [
        _measure(client, log_dir / "latency-probe.ndjson", _probe_event(template, n))
        for n in range(probes)
    ]
    sys.stdout.write(
        " ".join(f"{value:.2f}" for value in latencies)
        + f"\nmedian {statistics.median(latencies):.2f} s over {probes} probes\n"
    )


if __name__ == "__main__":
    main()
