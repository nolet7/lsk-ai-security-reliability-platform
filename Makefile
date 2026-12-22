# Run `make help` for a summary. Local commands never touch a cloud; gcp-* commands need ENV=dev|staging|production.
SHELL := /bin/bash
PY := .venv/bin/python
BIN := .stack/bin
PORTAL := apps/security-portal
COMPOSE := docker compose -f deploy/compose/compose.yaml
export PATH := $(CURDIR)/.venv/bin:$(CURDIR)/$(BIN):$(PATH)

.DEFAULT_GOAL := help
.PHONY: help setup dev dev-docker down reset status lint format generate check-generated test test-policies test-integration \
	test-e2e test-resilience security build demo benchmark clean lock gcp-bootstrap gcp-plan gcp-apply gcp-images gcp-deploy gcp-destroy

help: ## Show this help
	@grep -hE '^[a-z0-9-]+:.*## ' $(MAKEFILE_LIST) | sed -E 's/:.*## /\t/' | expand -t 20

setup: ## Create the Python environment, install the portal and fetch pinned tools
	command -v uv >/dev/null || { echo "install uv first: https://docs.astral.sh/uv/"; exit 1; }
	test -d .venv || uv venv -p 3.13 .venv
	VIRTUAL_ENV=.venv uv pip install -q --require-hashes -r requirements/base.txt -r requirements/dev.txt
	VIRTUAL_ENV=.venv uv pip install -q --no-deps -e .
	cd $(PORTAL) && npm ci --ignore-scripts
	$(PY) scripts/stack.py fetch

dev: ## Start the whole platform as local processes (no Docker)
	$(PY) scripts/stack.py up
	@echo "Portal: make portal, then http://127.0.0.1:8080 (password: jq -r .KC_DEMO_USER_PASSWORD .stack/env.json)"

.PHONY: portal
portal: ## Serve the built portal on http://127.0.0.1:8080
	cd $(PORTAL) && npm run build && npm run preview

dev-docker: ## Start the platform with Docker Compose instead
	$(PY) scripts/compose_config.py
	$(COMPOSE) up --build --detach --wait --wait-timeout 420

down: ## Stop the local processes
	$(PY) scripts/stack.py down

reset: ## Stop the local processes and delete their data
	$(PY) scripts/stack.py reset

status: ## Show local component status
	$(PY) scripts/stack.py status

generate: ## Regenerate the realm, SLO rules, dashboards, tool digests, chart files and reports
	$(PY) scripts/generate_realm.py
	$(PY) scripts/generate_slo_rules.py
	$(PY) scripts/generate_dashboards.py
	$(PY) scripts/pin_tools.py
	$(PY) scripts/sync_chart_files.py
	$(PY) scripts/generate_reports.py

check-generated: ## Fail if a generated file is stale
	$(PY) scripts/generate_slo_rules.py --check
	$(PY) scripts/generate_dashboards.py --check
	$(PY) scripts/pin_tools.py --check
	$(PY) scripts/sync_chart_files.py --check

format: ## Format code and policies
	ruff format .
	ruff check --fix .
	opa fmt -w security/policies/lsk security/policies/tests

lint: check-generated ## Check formatting, types, policies, rules and workflows
	ruff format --check .
	ruff check .
	mypy
	opa fmt --fail -l security/policies/lsk security/policies/tests
	opa check --strict -b security/policies
	promtool check rules observability/prometheus/alerts.yaml observability/prometheus/slo-rules.yaml
	actionlint
	cd $(PORTAL) && npm run typecheck

test-policies: ## Run policy tests (100% rule coverage required) and alert rule tests
	opa test -b security/policies
	opa test -b security/policies --coverage --threshold 100 >/dev/null
	promtool test rules observability/prometheus/rules_test.yaml

test: test-policies ## Run unit tests; needs no running services
	$(PY) -m pytest -q
	cd $(PORTAL) && npm test

test-integration: ## Run integration tests against the running stack (make dev)
	$(PY) -m pytest -q tests/integration

test-e2e: ## Run scenarios A to G and the browser tests against the running stack and portal
	$(PY) -m pytest -q tests/e2e

test-resilience: ## Break the local stack on purpose and record what happens
	LSK_ALLOW_DISRUPTION=local LSK_RESILIENCE_REPORT=docs/evidence/resilience-results.json $(PY) -m pytest -q resilience-tests

security: ## Scan code, dependencies and history
	$(PY) scripts/check_exceptions.py
	semgrep scan --metrics=off --disable-version-check --config security/semgrep.yaml --error -q services agents tools packages $(PORTAL)/src
	pip-audit --require-hashes --disable-pip -r requirements/base.txt
	cd $(PORTAL) && npm audit --audit-level=high
	gitleaks git --no-banner --redact

build: ## Build all container images
	docker build -f deploy/docker/services.Dockerfile -t lsk-services:dev .
	docker build -f services/policy-engine/Dockerfile -t lsk-policy-engine:dev .
	docker build -f $(PORTAL)/Dockerfile -t lsk-portal:dev .

demo: ## Run scenarios A to G and record the observed results
	$(PY) scripts/demo.py --report docs/evidence/demo-report.json

benchmark: ## Measure latency on this machine
	$(PY) scripts/benchmark.py --report docs/evidence/benchmark.json

lock: ## Re-resolve hash-pinned Python requirements
	cd requirements && uv pip compile base.in -p 3.13 -q --generate-hashes -o base.txt && uv pip compile dev.in -p 3.13 -q --generate-hashes -o dev.txt

clean: down ## Stop services and remove build output and caches
	rm -rf .pytest_cache .mypy_cache .ruff_cache $(PORTAL)/dist

gcp-bootstrap gcp-plan gcp-apply gcp-images gcp-deploy gcp-destroy:
	@test -n "$(ENV)" || { echo "set ENV=dev, staging or production"; exit 2; }
	@scripts/gcp.sh $(@:gcp-%=%) $(ENV)
