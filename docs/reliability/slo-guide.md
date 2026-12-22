# SLO and error-budget guide

Definitions: `observability/slo/slos.yaml`. Rules are generated with `make generate`.

## Exactly what is counted

| Objective | Good | Not counted |
| --- | --- | --- |
| Gateway availability, 99.9% | Chat request answered without a 5xx. A refusal (4xx) is good: the gateway did its job | Requests that never reached the gateway |
| Inference success, 99% | Completed with valid output. A stream that breaks after the headers is bad here, although its HTTP status was 200 | Denied, blocked, limited; evaluation traffic |
| Latency, 95% within 3 s | End to end | Failed requests |
| Time to first token, 95% within 1 s | First *checked* text released | Failed requests |
| Retrieval success, 99.5% | No error. An empty result is good | |
| Retrieval latency, 95% within 500 ms | Database search | |
| Agent execution, 99% | Ends in completion, escalation or rejection | Runs still waiting for a person |
| Tool reliability, 99% | The tool completed an authorized call | Denied and invalid calls |
| Evaluation quality, 95% of time | Every promoted model passes its latest gate | Candidates |

Availability is measured at the gateway. It does not see DNS or load balancer failures; an external probe would.

## Error budget

Budget = 1 − objective. For 99.9% over 30 days that is about 43 minutes of full outage. Share used = error ratio ÷ budget.

| Alert | Windows | Burn rate | Budget used when it fires | Action |
| --- | --- | --- | --- | --- |
| Page | 1 h and 5 min | 14.4 | 2% | Respond now |
| Page | 6 h and 30 min | 6 | 5% | Respond now |
| Ticket | 3 d and 6 h | 1 | 10% | Fix this week |

The thresholds are those of the [Google SRE Workbook](https://sre.google/workbook/alerting-on-slos/). Both windows must exceed the threshold, so the alert stops soon after recovery. `rules_test.yaml` proves this.

**When the budget is spent:** only reliability and security changes ship until it recovers, unless the service owner records an exception.

No traffic shows as "no data", never as 100%. On a new stack every window covers the same short history, so slow alerts can fire early.
