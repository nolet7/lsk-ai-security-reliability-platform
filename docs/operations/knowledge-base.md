# Operator knowledge base

## Find out what happened to a request

Every response carries `X-Request-ID`. On the Evidence page, or with `GET /v1/events?correlation_id=<id>` on the audit service, you see each decision. The usage record has the trace id for Tempo. Loki: `{service_name="security-gateway"} |= "<id>"`.

## Answers by symptom

| Symptom | Likely cause | Do |
| --- | --- | --- |
| 401 | Token expired, wrong audience, or no `tenant_id` claim | Check the client's mappers in Keycloak |
| 403 with `application_not_registered` | Not in the catalog | Pull request to `data.json` |
| 403 with `no_eligible_provider` | Data too sensitive for the model's providers | Correct by design; use an internal model |
| 403 with `daily_tokens_exceeded` | Tenant budget spent | Find the consumer on the Applications page before raising it |
| 400 `content_blocked` | Injection pattern or credential | Read the rule names; report false positives as a test case |
| 422 `invalid_model_output` | Answer broke the requested schema | Check the latest evaluation of that version |
| 429 | Rate or token limit | Honour `Retry-After` |
| 503 on everything | OPA, Redis or PostgreSQL is down | Matching runbook |
| Retrieval finds nothing | Request classification is lower than the document's | Send `lsk.classification` |
| Tool is `quarantined` | Definition changed | Compare, then update the digest by pull request |
| Tool call returns `conflict` | Approval spent, or an earlier attempt has unknown outcome | Check the target system, then start a new action |
| Alert keeps firing after an incident closed | The cause remains | A new incident opens by itself |

## Routine tasks

| Task | How |
| --- | --- |
| Register an application | Add it to `applications` in `data.json` and create its Keycloak client |
| Add a tool | Implement it, add it to `tools` and to an agent's grant, `make generate`, review the digest |
| Change an SLO | Edit `slos.yaml`, `make generate`, `make test-policies` |
| Verify the audit log | Evidence page, "Verify integrity" |
| Pause an agent | `PUT /v1/agents/{name}/pause` as platform administrator, or the approved tool |

## Development users

All share the password in `.stack/env.json` (`KC_DEMO_USER_PASSWORD`). `alice` analyst and `dana` approver and auditor at acme-health; `bob` analyst and `gina` approver at globex-bank; `sam` SRE, `priya` administrator, `grace` auditor and `rita` release manager at platform.
