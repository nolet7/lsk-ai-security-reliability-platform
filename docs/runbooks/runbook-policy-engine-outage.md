# Policy engine outage

Applies to PolicyEngineUnavailable. Every protected request is refused with HTTP 503 while OPA is down. This is the intended fail-closed behaviour.

Do not bypass the policy engine. There is no switch for it.

Check OPA pods, their bundle status at /health?bundles, and recent policy releases. Policies are tested while the image is built, so a bundle that does not compile never reaches the cluster.

Mitigate: roll back to the previous policy image digest through GitOps, or restart OPA pods.

Verify: policy_error_rate returns to zero and gateway readiness recovers.
