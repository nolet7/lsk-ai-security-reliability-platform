# Document retrieval degradation

Applies to RetrievalFailing and SloBurnRateHigh for retrieval. Requests that ask for retrieval are refused with HTTP 503 rather than answered without sources.

Check PostgreSQL availability, connections and slow queries on knowledge.chunks. Retrieval has a two second query timeout.

Mitigate: fail over the database, or stop the workload that is exhausting connections.

Verify: retrieval_error_ratio is zero and p95 retrieval latency is below 500 milliseconds.

There is no automated remediation for this condition.
