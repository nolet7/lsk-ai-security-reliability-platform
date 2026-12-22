# Policy engine outage

Applies to PolicyEngineUnavailable. Every protected request is refused with HTTP 503 while OPA is down. This is the intended fail-closed behaviour.

Do not bypass the policy engine. There is no switch for it.

Check OPA pods, their bundle status at /health?bundles, and recent policy releases. A bundle with an invalid signature is rejected at startup.

Mitigate: roll back to the previous policy image digest through GitOps, or restart OPA pods.

Verify: policy_error_rate returns to zero and gateway readiness recovers.
