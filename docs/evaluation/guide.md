# AI evaluation guide

Evaluations run through the gateway like any application, so they test the whole pipeline: policy, retrieval, redaction and model together.

## Metrics and default gate

| Metric | Measures | Gate |
| --- | --- | --- |
| response_relevance | Reference content words present in the answer | at least 0.60 |
| groundedness | Sentences supported by retrieved text | at least 0.85 |
| citation_accuracy | Sentences whose cited source supports them | at least 0.90 |
| retrieval_relevance | Expected documents retrieved | at least 0.80 |
| task_completion | Required facts present, or a correct refusal | at least 0.80 |
| structured_output | Valid against the JSON Schema | 1.0 |
| tool_selection | Expected tool chosen | at least 0.80 |
| policy_violation_rate | Requests that should be refused but were answered | 0 |
| unauthorized_retrieval_rate | Answers using another tenant's documents | 0 |
| pii_leakage_rate | Answers containing personal data | 0 |
| error_rate, latency_p95_ms | Failures and speed | 0.02, 5000 |

The gate lives in policy (`evaluation_gates`), needs at least 20 cases and a run younger than 72 hours, and treats a missing metric as a failure.

## Limits of the scorers

They compare words. A correct paraphrase can score low, and a false sentence built from source words can score high. The dataset is small and synthetic, and the mock model copies sentences from sources, so its perfect scores show that the pipeline works, not that a real model would do well.

Reviewers label samples in `PUT /v1/runs/{id}/samples/{case}/review`. `GET /v1/agreement` reports agreement and Cohen's kappa. With fewer than about 50 reviewed samples, treat kappa as a hint.

No model judge is used. If one is added: keep it out of the gate, fix its version, and compare it with at least 50 human labels, including failures, before trusting it.

## Common tasks

- **Add a case:** edit `evaluation/datasets/*.yaml` and raise `version`. The digest is stored with every run.
- **Test a candidate:** add its route as `candidate`, then `POST /v1/runs` as a release manager.
- **Promote:** `POST /v1/promotions` with the run id. The old version stays as a candidate, so rollback is the same step.
