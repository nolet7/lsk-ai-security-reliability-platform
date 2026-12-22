# Implementation plan and status

## Starting point

The repository was empty: no code, instructions or dependencies to preserve.

One requirement was changed on request: section 19 of the brief asks for Terraform on AWS, and the owner asked for Google Cloud. Everything cloud-specific targets Google Cloud (ADR-001).

## Phases and acceptance criteria

Status values: **done** means every criterion was checked by running it. **Partly verified** means the work exists but something could not be run; the last column says what.

| Phase | Acceptance criteria | Status | Not verified |
| --- | --- | --- | --- |
| 1. Architecture, threat model, scaffolding | Decisions, threat model and repository layout reviewed; dependencies pinned by hash | done | |
| 2. Identity, gateway, policies | Real Keycloak tokens; deny by default; every policy rule covered by a test; missing context denies | done | |
| 3. PII and agent governance | Approval cannot be replayed, altered or self-approved; tenant isolation holds without a WHERE clause; budgets enforced | done | |
| 4. Evaluation and gates | A regressed version fails its gate and cannot be promoted; a passing run cannot be borrowed | done | |
| 5. Observability, SLOs | Metrics, logs and traces share a trace id; burn-rate alerts proven with rule tests; every dashboard query runs | done | |
| 6. Incidents | Alert becomes one incident; duplicates and groups handled; escalation and transitions tested | done | Jira, Slack and PagerDuty were tested against stubbed HTTP only |
| 7. Investigation and remediation | Read-only until a human approves; exactly one approved action; effect verified independently | done | |
| 8. Dashboard and evidence | Role-aware pages tested in a browser; audit chain detects tampering; signed export | done | |
| 9. Infrastructure and automation | Images build and pass scans; chart installs on Kubernetes; Terraform validates | partly verified ([CI](https://github.com/nolet7/lsk-ai-security-reliability-platform/actions)) | Nothing was deployed to Google Cloud: no credentials were available and spending needs approval |
| 10. Failure tests and documentation | Every experiment in section 15 executed with measurements; documents generated from evidence where they state numbers | done | |

## Implementation checklist against the brief

| Section | Where |
| --- | --- |
| 4 Gateway | `services/security-gateway` |
| 5 Policy as code | `security/policies`, `services/policy-engine` |
| 6 Threat model | `docs/security/threat-model.md`, fixtures in `security/test-fixtures` |
| 7 Agent and MCP security | `services/mcp-gateway`, `services/approval` |
| 8 Data security | `packages/shared/lsk_shared/{pii,retrieval,config}.py`, `docs/security/data-protection.md` |
| 9 Evaluation | `services/evaluation`, `evaluation/datasets` |
| 10 SLOs | `observability/slo`, `packages/shared/lsk_shared/slo.py` |
| 11 Observability | `observability` |
| 12 Incidents | `services/incident-manager` |
| 13 Investigation | `agents/incident-investigator` |
| 14 Remediation | `tools/synthetic-integrations/lsk_synthetic/ops.py` |
| 15 Resilience | `resilience-tests` |
| 16 Supply chain | `.github/workflows`, `security/exceptions.yaml`, `docs/security/supply-chain.md` |
| 17 Governance | `services/audit`, `security/controls.yaml` |
| 18 Dashboard | `apps/security-portal` |
| 19 Infrastructure | `deploy`, `infra/terraform` |
| 21 Tests | `tests`, `security/policies/tests`, `observability/prometheus/rules_test.yaml` |

## Defects found by testing during the build

Listed because they are the best argument for the tests that found them.

| Found by | Defect | Fix |
| --- | --- | --- |
| Policy tests that remove one input field at a time | Several deny rules did not fire when a field was missing, because Rego comparisons with missing values are undefined rather than false. Access would have been allowed | Conditions rewritten as positive rules and negated; the invariant is now tested for every policy |
| Scenario E, repeated | An idle route kept its circuit gauge at "open", so the alert never cleared | Alert requires recent attempts; proven in a rule test |
| Investigating a slow detection | An alert that outlived its resolved incident was treated as a duplicate | It now opens a new incident |
| Comparing portal figures with SLOs | Counters born at 1 hid the first failure from `rate()` | Series start at zero |
| Database interruption experiment | Gateway returned 500, and the agent's checkpoint pool reused dead connections | Infrastructure errors map to 503; connections are checked before use |
| Evaluation metrics | When retrieval found nothing, the model was not told and answered freely | The gateway states that no source matched |
| Benchmark repeated on fresh data | Without table statistics the planner compared every chunk with every document: 3.6 s against 10 ms at 3,000 chunks | Nested loops are disabled for that query |
| Image scans in CI | OPA and the identity and telemetry components were a year old, OPA with known vulnerabilities; `pip` in the base image carried vulnerable libraries | Components upgraded; `pip` removed from the runtime image |
| First CI run | `make setup` missed runtime dependencies on a clean machine | Both lock files are installed |

## Credentials, hardware and cost

| Need | For | Required? |
| --- | --- | --- |
| None | Local stack, tests, demo | |
| 8 GB RAM, 2 CPUs, 5 GB disk, Linux x86-64 | Local stack | yes, for local use |
| Google Cloud project with billing, `gcloud` login with owner or equivalent roles | Any cloud environment | only for cloud |
| Domain name | Staging and production certificates | only for those |
| Vertex AI access | Optional live provider | no |
| Slack, PagerDuty, Jira credentials | Optional notifications | no |

Cost estimates are in [cloud-costs.md](operations/cloud-costs.md).
