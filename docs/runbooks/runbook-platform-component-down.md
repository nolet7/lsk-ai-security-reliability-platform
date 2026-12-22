# Platform component down

Applies to ComponentDown. Prometheus cannot scrape a component.

Check pod status, recent deployments and events. Compare the readiness endpoint, which names the failing dependency type.

Mitigate: roll back the last release through GitOps if it coincides with the failure.

Verify: the component is ready and its alerts resolve.
