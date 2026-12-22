# Disaster recovery

> Procedures only. No restore has been rehearsed on Google Cloud. Rehearse before relying on the targets.

| Data | Protection | Target loss (RPO) | Target recovery (RTO) |
| --- | --- | --- | --- |
| PostgreSQL | Daily backups, point-in-time recovery for 7 days, regional HA in production | 5 minutes | 2 hours |
| Redis | None needed: budgets are rebuilt from PostgreSQL. Spooled audit events can be lost | spool contents | 30 minutes |
| Configuration, policies | Git | none | 1 hour |
| Secrets | Secret Manager versions | none | 1 hour |
| Audit evidence | Exports in a retained bucket | since last export | n/a |

## Restore the database

1. Declare a sev1 incident. Stop writers: scale the services to zero.
2. Clone to a new instance: `gcloud sql instances clone lsk-production lsk-restore --point-in-time <UTC time>`
3. Add new versions of the three database URL secrets with the new address, and update `keycloak.databaseUrl`.
4. Start `audit` first and call `GET /v1/verify`. A checkpoint newer than the restored data is reported as a mismatch. Record the gap; do not edit the log.
5. Start the rest. Look at `mcp.executions` with status `running` or `unknown` and check each target system by hand.
6. Review approvals decided after the restore point: they are gone and must be requested again.

## Lose the region

Apply Terraform in another region with a new state prefix, restore a backup there, let Argo CD sync, and move DNS. Backups are regional by default; enable a second backup location if this matters.

## Rehearsal

Each quarter: restore to a scratch instance, verify the audit chain, run `make demo` against it, record the times.
