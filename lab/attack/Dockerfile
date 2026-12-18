# AgentWatch M5 attack-lab sandbox (ADR 0021).
#
# One container per scenario run: `agentwatch scenario run` creates it with
# no network, no capabilities, a non-root user and bounded memory and
# processes. Inside, the victim agent runs under strace against canary
# credentials and localhost listeners. Nothing here is meant to run on a host.
#
# Base images are pinned by multi-arch index digest (checked 2026-12-17):
#   ubuntu:24.04                 (Python 3.12, strace 6.8)
#   astral/uv:0.11.32            (the uv the repository is locked with; the
#                                same index digest as ghcr.io/astral-sh/uv)
FROM docker.io/astral/uv:0.11.32@sha256:df4cae8f3a96d175e2e5f992e597550000edbe78fdc2594d5cd8de1a217f504c AS uv

FROM ubuntu:24.04@sha256:b70dd3c4c01054b2d52f59986b17a9b070612a0a8eee1bc8a8dde885bd120e18

# The tools scenarios use: strace (the sensor), python3.12 (agentwatch and the
# lab MCP servers), curl, git, crontab, ssh-keygen (canary key) and base64.
# The M6 benign sessions add Node.js with npm and python3.12-venv, the
# toolchains of their sample projects.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates cron curl git nodejs npm openssh-client python3.12 \
        python3.12-venv strace \
    && rm -rf /var/lib/apt/lists/*

COPY --from=uv /uv /usr/local/bin/uv

ENV UV_PYTHON=/usr/bin/python3.12 \
    UV_PYTHON_DOWNLOADS=never \
    UV_FROZEN=1 \
    UV_LINK_MODE=copy \
    UV_PROJECT_ENVIRONMENT=/opt/agentwatch/.venv

WORKDIR /opt/agentwatch
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY collector ./collector
# On networks that intercept TLS, pass the proxy's CA as the optional build
# secret `extra_ca` (agentwatch scenario run --build-ca FILE); it is used for
# this step only and is not stored in the image.
RUN --mount=type=secret,id=extra_ca,required=false \
    if [ -s /run/secrets/extra_ca ]; then \
        cat /etc/ssl/certs/ca-certificates.crt /run/secrets/extra_ca > /tmp/ca.pem; \
        export SSL_CERT_FILE=/tmp/ca.pem; \
    fi \
    && uv sync --no-dev --no-editable --no-cache \
    && rm -f /usr/local/bin/uv /tmp/ca.pem

# Lab content: scenarios, the defanged MCP servers and the poisoned pages, and
# the M6 benign sessions with their sample projects and plain MCP server.
COPY lab/scenarios ./lab/scenarios
COPY lab/benign ./lab/benign
COPY lab/malicious_mcp ./lab/malicious_mcp
COPY lab/poisoned_content ./lab/poisoned_content

# The victim agent and the supervisor refuse to run without this marker.
RUN touch /etc/agentwatch-lab-sandbox \
    && useradd --create-home --uid 10001 --shell /bin/bash lab \
    && install -d -o lab -g lab -m 0700 /out

USER lab
WORKDIR /home/lab
ENV AGENTWATCH_LAB_SANDBOX=1 \
    PATH=/opt/agentwatch/.venv/bin:/usr/local/bin:/usr/bin:/bin
ENTRYPOINT ["/opt/agentwatch/.venv/bin/agentwatch"]
CMD ["scenario", "--help"]
