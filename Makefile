# AgentWatch developer shortcuts. Run `make help` for the list.
#
# The attack lab targets run `agentwatch scenario run` (docs/attack-lab.md) and
# `agentwatch benign run` (docs/benign.md).
# The lab targets wrap `docker compose -f lab/docker-compose.yml` and the
# `agentwatch lab` commands in the order the lab needs (docs/lab.md).

SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := help

# Event logs Vector tails (read-only). The M2 hook logger and mcp-tap write here.
AGENTWATCH_LOG_DIR ?= $(HOME)/.agentwatch
# Where `make lab-demo` writes the collected example events.
LAB_DEMO_DIR ?= lab/.state/demo
# The attack scenario `make lab-scenario` runs and loads into the lab.
SCENARIO ?= S01
SCENARIO_DIR := lab/.state/scenarios/$(SCENARIO)

export AGENTWATCH_LOG_DIR
export LAB_UID := $(shell id -u)
export LAB_GID := $(shell id -g)

COMPOSE := docker compose -f lab/docker-compose.yml
AW := uv run agentwatch

.PHONY: help lab-init lab-up lab-demo lab-scenario lab-status lab-logs lab-down lab-reset scenarios scenarios-check benign benign-check

help: ## Show this help
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-16s %s\n", $$1, $$2}'

lab-init: ## Create lab passwords, TLS certificates and users (once)
	$(AW) lab init

lab-up: lab-init ## Start OpenSearch, Dashboards and Vector, then install template and dashboards
	mkdir -p -m 700 "$(AGENTWATCH_LOG_DIR)"
	$(COMPOSE) up -d --wait opensearch opensearch-dashboards
	$(AW) lab setup
	$(COMPOSE) --profile ingest up -d vector
	@echo "Dashboards: http://localhost:5601 (user admin, password OPENSEARCH_ADMIN_PASSWORD in lab/.env)"

lab-demo: ## Load the example sessions from examples/, shifted to now
	mkdir -p -m 700 "$(LAB_DEMO_DIR)"
	$(AW) collect --source eslogger --strict -i examples/eslogger-claude-session.ndjson -o "$(LAB_DEMO_DIR)/eslogger.ndjson"
	$(AW) collect --source tetragon --strict -i examples/tetragon-claude-session.ndjson -o "$(LAB_DEMO_DIR)/tetragon.ndjson"
	$(AW) lab replay --rebase-time "$(LAB_DEMO_DIR)/eslogger.ndjson" "$(LAB_DEMO_DIR)/tetragon.ndjson" \
	  examples/claude-hooks-session.ndjson examples/mcp-tap-session.ndjson

lab-scenario: ## Run one attack scenario (SCENARIO=S01) in the sandbox and load its events into the lab
	$(AW) scenario run "$(SCENARIO)"
	find "$(SCENARIO_DIR)" -maxdepth 1 \( -name strace-events.ndjson -o -name hooks.ndjson -o -name mcp.ndjson \) -print0 \
	  | xargs -0 $(AW) lab replay --rebase-time
	@echo "Correlation alerts appear in Dashboards > Alerting > Alerts within about a minute."
	@echo "Expected and detected rules: $(SCENARIO_DIR)/result.json"

lab-status: ## Show cluster health and event counts per index
	$(AW) lab status

lab-logs: ## Follow the lab containers' logs
	$(COMPOSE) --profile ingest logs -f --tail 50

lab-down: ## Stop the lab, keeping its data
	$(COMPOSE) --profile ingest down

lab-reset: ## Stop the lab and delete its data, certificates and users (keeps lab/.env)
	$(COMPOSE) --profile ingest down --volumes
	rm -rf lab/.state

scenarios: ## Attack lab: build the sandbox, run S01-S10 and write the coverage report
	$(AW) scenario run

scenarios-check: ## Attack lab: run S01-S10 and fail on a regression or a stale report
	$(AW) scenario run --check

benign: ## Benign baseline: run B01-B11 in the sandbox and write the noise report
	$(AW) benign run

benign-check: ## Benign baseline: run B01-B11 and fail on new or severe false positives or a stale report
	$(AW) benign run --check
