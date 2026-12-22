# Data protection

## Classification

`public < internal < confidential < restricted`. A caller declares a label; detection can raise it, never lower it. Contact details make a request confidential. Social security, medical record and card numbers make it restricted.

## What happens to detected data

| Where | Behaviour |
| --- | --- |
| Credentials in a prompt | Request refused, so the owner learns to rotate them |
| Prompt to an external provider | Redacted. Confidential and restricted content is refused before this point |
| Prompt to an internal provider | Redacted below confidential; passed at confidential and above, where redaction would defeat the task |
| Answers and tool results | Always redacted |
| Logs, incident text, audit detail | Always redacted before leaving the process |

## Limits of automated detection

Detection will miss things: names in unusual forms, non-US identifiers, other languages, values split across messages, and facts that identify someone without naming them. The small spaCy model also raises false alarms. Treat detection as one layer. These controls do not depend on it: collection permissions, provider boundary policy, row-level security, no prompts in traces, and short retention.

## Retention

| Data | Period | Mechanism |
| --- | --- | --- |
| Documents | Per document (`expires_at`) | Hidden at expiry, deleted by the daily job |
| Tool results | 30 days | Cleared; the execution record stays |
| Evaluation answers | 180 days | Cleared; scores stay |
| Usage records | 400 days | Deleted |
| Audit events | Kept in the database; exports kept 400 days | Bucket retention policy |
| Database backups | 7 days, 30 in production | Cloud SQL. Deleted rows persist in backups until then |

## Encryption and secrets

- In transit: TLS at the load balancer, to Cloud SQL and to Memorystore. Traffic between pods is plain HTTP inside the network policy boundary.
- At rest: Google-managed keys for storage; a customer-managed key for Kubernetes secrets.
- Secrets come from Secret Manager or Vault. Each workload can read only its own. The chart refuses plain Kubernetes secrets outside development.
- Terraform generates passwords, so its state contains them. The state bucket is private and versioned; limit who can read it.

## Rotation

Client secret: change it in Keycloak, add a secret version, restart that workload. Tool credential key: add a version and restart the MCP gateway and tool servers together. Audit signing key: verify and export first, because checkpoints signed with the old key will no longer verify.
