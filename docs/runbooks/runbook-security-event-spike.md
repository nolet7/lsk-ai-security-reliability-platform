# Security event spike

Applies to SecurityEventSpike and TenantIsolationViolation. Blocked attacks, unauthorized retrieval, rejected approvals or refused tools are above their normal rate.

The controls already refused these requests. The question is who is trying, and whether anything similar succeeded.

Find the actor: open the audit summary and look at suspicious actors, then search events by application, tenant and correlation id.

One application failing repeatedly after a release is usually a misconfiguration. One identity probing many actions is more likely misuse or a stolen credential.

Mitigate: pause the agent, or disable the client or user in Keycloak. Tokens already issued expire within five minutes.

TenantIsolationViolation is always critical. Stop retrieval for the affected tenant and preserve evidence with an audit export before changing anything.

Verify: event rate returns to normal and the audit chain verifies.
