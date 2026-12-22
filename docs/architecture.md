# Architecture

## Components

```mermaid
flowchart TB
  subgraph callers[Callers]
    apps[AI applications and RAG clients]
    agents[Agents]
    people[Staff in the portal]
  end
  kc[Keycloak]
  subgraph control[Control plane]
    gw[Security gateway]
    mcp[MCP gateway]
    opa[Policy engine: OPA]
    appr[Approval]
    ev[Evaluation]
    aud[Audit]
    inc[Incident manager]
    inv[Investigator: LangGraph]
  end
  subgraph data[Data]
    pg[(PostgreSQL and pgvector)]
    rd[(Redis)]
  end
  providers[Model providers]
  tools[Tool servers]
  obs[Prometheus, Loki, Tempo, Grafana]
  am[Alertmanager]

  callers -->|sign in| kc
  apps --> gw
  agents --> mcp
  agents --> gw
  people --> gw & appr & aud & ev & inc
  gw & mcp & appr & aud & ev & inc & inv -->|every protected action| opa
  gw --> providers
  mcp --> tools
  mcp --> appr
  ev -->|same path as any application| gw
  gw & mcp & appr & ev & inc --> aud
  control --> data
  control --> obs
  obs --> am --> inc --> inv --> mcp
```

There are seven services because each has a different trust level or failure mode, not because of size. For example, only the audit service holds a database role that can write audit records, and only the MCP gateway may consume approvals. They share one container image (ADR-002).

## Trust boundaries

1. **Caller to gateway.** Nothing in a request body is trusted for identity. Tenant, application and roles come from the verified token.
2. **Gateway to model provider.** Leaves the enterprise boundary for external providers. Policy limits which classification may cross, and content is redacted first.
3. **Retrieved documents and tool results to model.** Untrusted data. Screened, isolated as sources, and never able to grant anything.
4. **Agent to tool server.** The agent never holds a tool credential. The gateway mints one that names one server, one tool and one tenant and lasts 30 seconds.
5. **Application role to audit log.** Services can append through the audit service. They cannot read, change or delete.

## Request path through the gateway

```mermaid
sequenceDiagram
  participant A as Application
  participant G as Gateway
  participant O as OPA
  participant R as Redis
  participant D as PostgreSQL
  participant P as Provider
  A->>G: chat request and token
  G->>G: size limit, signature, schema
  G->>G: detect PII and credentials, raise classification
  G->>O: may this subject use this model at this classification?
  O-->>G: allow, eligible providers, limits, stream mode
  G->>R: rate limit
  G->>G: screen for prompt injection
  G->>O: may this subject read these collections?
  G->>D: vector search in a transaction bound to the tenant
  G->>R: reserve tokens for the worst case
  G->>P: redacted prompt, first healthy route
  P-->>G: answer
  G->>G: redact, neutralise markup, verify citations or schema
  G->>R: settle to actual tokens
  G->>D: usage record
  G-->>A: answer, sources, decision metadata
```

Any dependency that a decision needs and that cannot answer ends the request with 503. There is no degraded mode that skips a control.

### Streaming

The response header `X-LSK-Output-Check` states which mode applied.

| Mode | Release | Strength | Used when |
| --- | --- | --- | --- |
| `buffered` | After the whole answer is checked | Every output control applies before release. Time to first token equals total latency | Confidential and restricted content, always |
| `incremental` | Sentence by sentence, holding back the last 96 characters | Catches values split across chunks. Citation checks are reported after release | Tenant setting for lower classifications |

## Tool call path through the MCP gateway

Order: registry status, argument schema, pause state, policy, idempotent replay, approval request or budget charge, approval consumption, execution record, audit of intent (required for writes), credential, call with timeout, result screening, audit of outcome.

Two details matter. Replay is checked before the approval is consumed, so a retry after a lost response returns the stored result instead of failing or acting twice. A write that times out is recorded as `unknown` and is never repeated automatically, because it may have happened.

## Investigation workflow

```mermaid
flowchart LR
  a[Alert] --> b[Gather metrics, logs, traces, deployments] --> c[Find runbooks] --> d[Correlate by rules] --> e[Summarise with a model]
  e --> f{Safe predefined action?}
  f -- no --> z[Escalate to a person]
  f -- yes --> g[Dry run and request approval] --> h{Human decision}
  h -- rejected or expired --> z
  h -- approved --> i[Execute that action once] --> j{Verified independently?}
  j -- yes --> k[Complete]
  j -- no --> z
```

The model writes a summary sentence. It cannot add a hypothesis, choose the action or change a parameter, and the workflow continues without it, since a provider outage is exactly when it may be missing. The paused run is stored in PostgreSQL and survives a restart.

## Data

| Schema | Holds | Written by |
| --- | --- | --- |
| `gateway` | Model routes, usage, rate overrides | gateway |
| `knowledge` | Documents and vectors, under row-level security | seed job, knowledge tool |
| `mcp` | Tool registry, executions, paused agents | MCP gateway |
| `approval` | Approval requests with immutable bindings | approval |
| `evaluation` | Runs, samples, promotions | evaluation |
| `incident` | Incidents, alerts, timeline, investigations | incident manager, investigator |
| `audit` | Hash-chained events, signed checkpoints | audit only |
| `synthetic` | Mock tickets, orders, workloads | synthetic integrations |

## Correlation

Each request gets an `X-Request-ID`, which appears in logs, usage records, tool executions and audit events as the correlation id. OpenTelemetry trace ids link spans across services and are stored with usage and audit records. Tenant, user and request ids never become metric labels; a unit test enforces the label allow-list.
