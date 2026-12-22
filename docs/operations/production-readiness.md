# Operational and production readiness

**Assessment: not ready for production.** The design and controls are implemented and tested locally. The items marked open are real gaps.

| Area | Item | State |
| --- | --- | --- |
| Security | Authentication, authorization, tenant isolation tested | done |
| Security | Threat model written | done, needs an independent review |
| Security | Penetration test | open |
| Security | Encryption between pods | open, needs a mesh |
| Security | Base images pinned by digest | open |
| Security | Signature check in the cluster | open (ADR-009) |
| Data | Automated export of audit evidence to the bucket | open: export is manual |
| Data | Backup restore rehearsed | open |
| Data | Legal basis, provider terms, retention agreed | open, not an engineering task |
| Reliability | Failure experiments pass locally | done |
| Reliability | Load test at expected traffic with a real provider | open |
| Reliability | External availability probe | open |
| Reliability | Loki and Tempo on object storage with replicas | open |
| Operations | Runbook for every alert | done |
| Operations | On-call rota and a real paging channel | open |
| Operations | First deployment to Google Cloud | open |
| Quality | Datasets from real tasks, reviewed by experts | open |
| Quality | Semantic embeddings and a real model evaluated | open |
| Release | Release workflow run end to end | open |

## Before each release

- [ ] CI is green on the commit
- [ ] Migrations are compatible with the running version
- [ ] Policy changes reviewed by security engineering
- [ ] Error budget is not spent
- [ ] Rollback digest noted
- [ ] Someone watches the dashboards for an hour

## Outstanding limitations

- Agent budgets trust the run id sent by the agent service.
- Circuit breaker state is per replica.
- Audit writes are serialised, which caps their rate.
- The evaluation service runs synchronously and suits datasets of tens of cases.
- Remediation restarts and rollbacks are simulated. Route, rate-limit and pause actions are real within the platform.
- Live provider calls (Vertex AI, OpenAI), Slack, PagerDuty, Jira and Langfuse have not been tested against the real services.
