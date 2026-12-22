# AI threat model

Scope: the platform in this repository. Method: STRIDE questions asked at each trust boundary in [architecture.md](../architecture.md), with AI-specific threats from the OWASP Top 10 for LLM Applications (2025). Fixtures are harmless, synthetic and run only against the platform's own stack.

**Assets:** tenant documents, personal data, credentials, model budget, the ability to act through tools, audit evidence, availability.

**Assumed attackers:** a user of one tenant; a compromised or badly written application; someone who can place text in a document or ticket; a malicious package or tool server. **Out of scope:** a malicious cloud administrator, and physical attacks.

Control IDs refer to the [control matrix](../governance/control-matrix.md).

## T1 Prompt injection (LLM01)

| | |
| --- | --- |
| Affected assets | Answers, tool use, system instructions |
| Trust boundary | Caller to gateway |
| Likely failure | A user talks the model into ignoring its instructions |
| Prevention | Pattern screening after Unicode normalisation (PI-1). More important: permission never depends on model output (AC-2) |
| Detection | `prompt_injection` security events, spike alert |
| Recovery | Review the actor's events; suspend the client or user |
| Residual risk | **High likelihood, low impact.** Paraphrase and other languages get past the patterns. A successful injection can change wording, not permissions |

## T2 Indirect injection through documents and tools (LLM01)

| | |
| --- | --- |
| Affected assets | Answers, agent behaviour |
| Trust boundary | Retrieved content to model |
| Likely failure | A poisoned document tells the agent to act |
| Prevention | Chunks and tool results are screened, dropped or withheld. Sources are isolated and cannot close their own element. Consequential tools need a human (AG-2) |
| Detection | `indirect_prompt_injection` names the document or tool |
| Recovery | Delete the document through the approved tool |
| Residual risk | Medium. Subtle false statements are not instructions and are not detected |

## T3 Sensitive-information disclosure (LLM02)

| | |
| --- | --- |
| Affected assets | Personal data, credentials |
| Trust boundary | Gateway to provider, answer to caller, logs |
| Likely failure | Personal data is sent to an external provider or written to a log |
| Prevention | Classification rises with detected content; policy stops confidential data at the boundary; redaction in both directions; logs and audit are scrubbed (DP-1) |
| Detection | `output_redacted`, `credential_in_prompt` events; PII leakage rate in evaluation |
| Recovery | Rotate the credential; delete provider-side data under its terms; notify as the law requires |
| Residual risk | Medium. Detection misses unusual names and formats |

## T4 Broken tenant isolation (LLM02, LLM08)

| | |
| --- | --- |
| Affected assets | Tenant documents, usage, evidence |
| Trust boundary | Service to database |
| Likely failure | A query forgets its tenant filter |
| Prevention | Collection policy, SQL filter, row-level security, and a check on results: four independent layers (AC-3) |
| Detection | `unauthorized_retrieval`; `tenant_isolation_violation` pages at once |
| Recovery | Stop retrieval for the tenant, export evidence, determine exposure |
| Residual risk | Low. The database owner role bypasses row-level security and is used only by jobs |

## T5 Excessive agent permissions (LLM06)

| | |
| --- | --- |
| Affected assets | Business systems |
| Trust boundary | Agent to tool |
| Likely failure | An agent uses a tool it does not need |
| Prevention | Reviewed grant per agent, risk class per tool, budgets, approval for risky writes (AG-1, AG-2) |
| Detection | `unauthorized_tool` events; refusals on the agent dashboard |
| Recovery | Pause the agent; it cannot call any tool |
| Residual risk | Low. A careless approver can still approve a harmful action |

## T6 Insecure output handling (LLM05)

| | |
| --- | --- |
| Affected assets | User sessions |
| Trust boundary | Answer to client |
| Likely failure | A client renders model output as HTML, or an image link leaks data |
| Prevention | Active markup, images and remote links removed; schema validation; portal renders text and sends a strict CSP (OH-1) |
| Detection | `output_actions` in the response and trace |
| Recovery | Fix the client |
| Residual risk | Low for the portal. Other clients must encode for their own context |

## T7 Resource exhaustion (LLM10)

| | |
| --- | --- |
| Affected assets | Availability, budget |
| Trust boundary | Caller to gateway |
| Likely failure | A loop or an attacker spends the month's budget |
| Prevention | Size limits on bytes read, rate limits, atomic token reservation, spend policy, timeouts, circuit breakers, agent budgets (RC-1) |
| Detection | Rate-limited ratio, token dashboard, cloud budget alert |
| Recovery | Lower the limit through the approved action; suspend the application |
| Residual risk | Low to medium. PII analysis is CPU heavy, so large valid prompts are the cheapest attack |

## T8 Unapproved model usage (LLM03)

| | |
| --- | --- |
| Affected assets | Data, quality |
| Trust boundary | Gateway to provider |
| Likely failure | A team calls an unreviewed model |
| Prevention | Model, provider and application allow-lists; only the gateway has network egress (AC-2) |
| Detection | `model_not_approved`, `application_not_registered` denials |
| Recovery | Register the application or refuse |
| Residual risk | Low inside the cluster. Laptops with their own provider keys are outside this platform |

## T9 Model and artifact integrity (LLM03, LLM04)

| | |
| --- | --- |
| Affected assets | Answer quality |
| Trust boundary | Provider to gateway |
| Likely failure | A provider changes a model behind the same name |
| Prevention | Version pinned per route; evaluation gate before promotion (QA-1) |
| Detection | Daily postdeployment evaluation and the regression alert |
| Recovery | Promote the previous version |
| Residual risk | Medium. A hosted model can change between two evaluations |

## T10 Dependency and supply-chain compromise (LLM03)

| | |
| --- | --- |
| Affected assets | Everything the build can reach |
| Trust boundary | Registries to build |
| Likely failure | A malicious release is installed automatically |
| Prevention | Hash-pinned packages, actions pinned by commit, seven-day wait for updates, scans, signed images, no long-lived cloud keys in CI (SC-2) |
| Detection | Trivy, pip-audit, npm audit, Gitleaks |
| Recovery | Revert the digest in Git; rotate anything the build could read |
| Residual risk | Medium. Base images are pinned by tag, not digest |

## T11 Tool identity spoofing and tool poisoning (LLM03, LLM06)

| | |
| --- | --- |
| Affected assets | Agent behaviour, business systems |
| Trust boundary | MCP gateway to tool server |
| Likely failure | A tool server changes a description to steer agents, or another process poses as a tool |
| Prevention | Digest of name, description and schema must match the reviewed one, otherwise quarantine (SC-1). Credentials are derived per server, so one server cannot mint for another |
| Detection | Registry status in the portal, rechecked every five minutes |
| Recovery | Review the difference; update the digest by pull request or remove the tool |
| Residual risk | Medium. A server can behave differently behind an unchanged definition. There is no mutual TLS between services |

## T12 Missing authorization context

| | |
| --- | --- |
| Affected assets | Every protected action |
| Trust boundary | Service to policy engine |
| Likely failure | A field is absent, a rule silently does not match, and access is granted |
| Prevention | Tokens without tenant or application are refused. Policies are tested by removing each input field in turn. Undefined results are denials (AC-2) |
| Detection | Policy error metric and alert |
| Recovery | Roll back the policy image |
| Residual risk | Low. This happened during development and was caught by that test |

## Known weaknesses not covered above

- Traffic inside the cluster is plain HTTP. Network policies restrict who can connect, but a compromised node could read it. A service mesh would add mutual TLS.
- OPA accepts any caller that the network policy admits. It holds no secrets, but catalog data is readable inside the cluster.
- The run id that carries an agent's budget is chosen by the agent service. A malicious service could start new runs; rate limits and approvals still apply.
