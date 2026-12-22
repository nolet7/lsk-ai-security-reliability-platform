# LSK AI Security and Reliability Platform

[![ci](https://github.com/nolet7/lsk-ai-security-reliability-platform/actions/workflows/ci.yaml/badge.svg)](https://github.com/nolet7/lsk-ai-security-reliability-platform/actions/workflows/ci.yaml)

A control plane that sits between enterprise AI applications, agents and model providers. It decides who may use what, checks what goes in and out, keeps agents within approved limits, measures quality and reliability, and records evidence.

- **Gateway:** OIDC identity, policy decisions, PII redaction, budgets, failover and checked streaming
- **Agents:** MCP tools through a governed gateway, with human approval bound to the exact action
- **Quality:** evaluation gate before a model version can be promoted
- **Reliability:** SLOs, burn-rate alerts, incidents, and an investigation assistant that acts only after approval
- **Evidence:** tamper-evident audit log, control matrix and a role-aware portal

> **What is real and what is not.** Keycloak, OPA, PostgreSQL, Redis, MCP, LangGraph, Prometheus, Loki and Tempo are the real software, and tests run against them. Model providers, business systems and customer data are synthetic and labelled as such. Nothing has been deployed to Google Cloud yet. This is a portfolio project, [not a production-ready product](docs/operations/production-readiness.md).

## Try it

Linux x86-64 with Python 3.13, Node 22, Java 21, Redis, PostgreSQL 16 with pgvector, and [uv](https://docs.astral.sh/uv/). No cloud account or API key.

```bash
make setup     # pinned dependencies and tools
make dev       # start 17 components as local processes
make demo      # run scenarios A to G and record what happened
make portal    # http://127.0.0.1:8080
```

With Docker instead: `make dev-docker`.

## Commands

| Command | Purpose |
| --- | --- |
| `make lint` `make test` | Static checks; unit, policy and alert-rule tests |
| `make test-integration` `make test-e2e` | Tests against the running stack |
| `make test-resilience` | Break components on purpose and measure |
| `make security` `make build` | Scans; container images |
| `make gcp-plan ENV=dev` | Preview Google Cloud resources. Changes nothing |
| `make clean` | Stop everything |

## Recorded results

- [Scenarios A to G](docs/evidence/scenario-report.md)
- [Failure experiments](docs/reliability/failure-experiments.md)
- [Performance](docs/reliability/performance.md)
- [Test execution report](docs/evidence/test-report.md)

## Documentation

| Topic | Documents |
| --- | --- |
| Start here | [Business case](docs/business-case.md), [plan and status](docs/implementation-plan.md), [architecture](docs/architecture.md), [decisions](docs/adr/README.md) |
| Security | [Threat model](docs/security/threat-model.md), [data protection](docs/security/data-protection.md), [supply chain](docs/security/supply-chain.md), [policies](security/policies) |
| Governance | [Framework](docs/governance/ai-governance.md), [control matrix](docs/governance/control-matrix.md) |
| Quality and reliability | [Evaluation](docs/evaluation/guide.md), [SLOs](docs/reliability/slo-guide.md) |
| Operations | [Deployment](docs/operations/deployment.md), [costs](docs/operations/cloud-costs.md), [runbooks](docs/runbooks), [knowledge base](docs/operations/knowledge-base.md), [disaster recovery](docs/operations/disaster-recovery.md), [readiness](docs/operations/production-readiness.md) |
| Presenting it | [Live demo](docs/live-demo.md), [interview guide](docs/interview-guide.md) |

## Repository

```
apps/        portal (React)            security/        policies, controls, fixtures
services/    gateway, mcp-gateway, …   observability/   SLOs, alerts, dashboards, pipelines
agents/      incident investigator     deploy/          Compose, Helm, Argo CD, Keycloak
tools/       synthetic integrations    infra/terraform/ Google Cloud
packages/    shared library            tests/, resilience-tests/
```
