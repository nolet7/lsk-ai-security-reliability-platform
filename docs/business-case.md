# Business case and operational requirements

**Scenario (fictional).** A regulated enterprise runs several AI applications for healthcare benefits and banking operations. Each team connected to model providers on its own. Nobody can say which applications send what data where, who approved an agent's action, or what it all costs.

| Problem | What the platform does | How to see it |
| --- | --- | --- |
| Unauthorized access, tenant leaks | One policy decision per action, four isolation layers | Scenario B |
| Prompt injection | Screening, plus permissions that do not depend on the model | Security page |
| Agents acting on their own | Granted tools only; people approve risky actions | Scenario C |
| Personal data exposure | Detection, classification, redaction, provider boundary | `lsk` block in each response |
| Hallucination | Grounded answers with verified citations; refusal when nothing matches | Quality page |
| Unapproved models | Allow-lists; one workload with egress | Applications page |
| Provider outages | Failover, circuit breakers, assisted remediation | Scenarios E and F |
| Spending | Token budgets, spend policy, cost per application | Applications page |
| No audit trail | Tamper-evident log and signed export | Evidence page |
| Regressions | Evaluation gate before promotion, daily check after | Scenario D |
| Ad hoc incidents | One incident per problem, escalation, runbooks, postmortem draft | Incidents page |

## Operational requirements

- Deny by default. If a control cannot be evaluated, refuse.
- No consequential agent action without an independent person.
- Every decision traceable from one correlation id.
- Targets are in `observability/slo/slos.yaml`. They are engineering targets, not promises.
- A new engineer can run everything locally without a cloud account or a paid API.

This project claims no savings, no incident-time improvement and no regulatory compliance: none of these has been measured or assessed.
