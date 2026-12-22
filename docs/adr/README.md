# Architecture decisions

Each entry gives the decision, the reason, and what would change it.

## ADR-001: Google Cloud instead of AWS

The brief specifies AWS; the owner asked for Google Cloud. GKE Autopilot, Cloud SQL, Memorystore, Secret Manager and Artifact Registry map directly. Only `infra/terraform`, the ingress templates and the secret volume are cloud-specific.

## ADR-002: One Python image for all services

Services differ in trust and scaling, not in dependencies. One image means one build, one scan and one signature. The cost is a larger image for small services, and a vulnerable library affects all of them at once. Split it if one service needs a conflicting or risky dependency.

## ADR-003: OPA without a wrapper service

`services/policy-engine` is OPA with the policies built into its image. A custom service in front would add a hop and a failure mode. Policy releases are image releases: tested in the build, signed, promoted by digest and rolled back through Git. OPA's own bundle signing was not added, because the image signature already covers the same bytes.

## ADR-004: Exact vector search in PostgreSQL

pgvector keeps documents, permissions and vectors in one transaction, so row-level security applies to retrieval. There is deliberately no approximate index: it filters after the scan, so a small tenant can lose results. Exact search is fast at this size ([measurements](../reliability/performance.md)). Reconsider at roughly 100,000 chunks per tenant, with pgvector 0.8 iterative scans or partitions.

The default embedder hashes words. It is real and local but does not understand synonyms. `Embedder` is the place to plug in a semantic model, and doing so requires re-embedding.

## ADR-005: Deterministic guardrails instead of NeMo Guardrails

The brief allows a justified alternative. NeMo Guardrails relies on model calls for most of its value, which adds cost, latency and a second non-deterministic component on the security path. Here authorization contains the damage, and pattern screening adds cheap detection. Patterns are easy to evade, and a test documents one bypass. A classifier could be added as another signal, never as the authorization decision.

## ADR-006: Own scorers instead of Ragas or DeepEval

A release gate should be reproducible and explainable. Ragas and DeepEval score mainly with a model as judge, which needs a paid provider and gives results that vary. The scorers here are lexical, free and deterministic, and they are weaker at judging paraphrases. Human review measures their agreement. A model judge can be added as a non-blocking metric once it has been validated against human labels.

## ADR-007: LiteLLM as a library

LiteLLM provides provider adapters inside the gateway. Its proxy server was not used: it would duplicate authentication, budgets and routing that this gateway must own. LiteLLM had [a supply-chain incident in March 2026](https://docs.litellm.ai/blog/security-update-march-2026) affecting versions 1.82.7 and 1.82.8, which is why every package is pinned by hash and updates wait.

## ADR-008: Vault supported, Secret Manager by default on Google Cloud

The secret backend is a setting: files or Vault. On GKE, Secret Manager with Workload Identity needs no cluster to operate, unseal and back up. Choose Vault for several clouds, dynamic database credentials or an existing Vault team. The Vault client is tested against OpenBao, the API-compatible open-source fork, because HashiCorp's downloads were not reachable during the build.

## ADR-009: Kubernetes admission policies instead of Kyverno or Gatekeeper

`ValidatingAdmissionPolicy` is built in and covers the baseline: non-root, no capabilities, memory limits, images from the platform registry by digest. It cannot verify signatures. The release workflow verifies them before a digest is proposed. Add Binary Authorization or Kyverno if someone other than the pipeline can write to the registry.

## ADR-010: Langfuse as an optional exporter

Self-hosting Langfuse adds ClickHouse, object storage and more. Traces already carry model, version, token and cost attributes in OpenTelemetry form, and Tempo stores them. `observability/otel/collector-langfuse.yaml` forwards the same spans to Langfuse. This overlay has not been tested against a Langfuse server.

## ADR-011: Audit log in PostgreSQL with a hash chain

An insert-only role, append-only triggers, a hash chain and signed checkpoints detect changes by anyone who lacks the signing key. This is tamper-evident, not tamper-proof. Exports to a bucket with a retention policy cover an attacker who holds both the database and the key. Writes are serialised to keep the chain linear, which limits throughput; shard by tenant if that becomes the bottleneck.

## ADR-012: Rate limits fail closed

If Redis is down, requests are refused. Many systems choose the opposite. Here an unlimited spend and an unprotected provider were judged worse than a short outage of a tier-1 dependency. This makes Redis availability part of gateway availability.

## Dependencies and why each is needed

| Dependency | Reason |
| --- | --- |
| FastAPI, Pydantic, Uvicorn | HTTP APIs with validated contracts |
| LangGraph with the PostgreSQL checkpointer | Durable pause for human approval |
| MCP SDK | Standard protocol for agents and tool servers |
| LiteLLM | Provider adapters, including Vertex AI |
| Presidio and spaCy | Person names, which patterns cannot find |
| asyncpg, psycopg | asyncpg for services; psycopg because LangGraph requires it |
| Redis client | Atomic limits, budgets and the audit spool |
| PyJWT with cryptography | Token verification and short-lived tool credentials |
| OpenTelemetry, prometheus-client | Traces, logs, metrics |
| React, oidc-client-ts | Portal and sign-in with PKCE. No component or chart library |
