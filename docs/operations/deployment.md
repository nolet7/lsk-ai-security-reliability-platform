# Deployment

> Nothing here has been run against Google Cloud. Terraform validates, the chart installs on kind in CI, and every step below still needs its first real run.

## Local

| Goal | Command |
| --- | --- |
| Processes, no Docker | `make setup && make dev && make demo` |
| Containers | `make dev-docker` |
| Portal | `make portal`, then http://127.0.0.1:8080 |

The process stack needs Linux x86-64, PostgreSQL 16 with pgvector, Redis and Java 21. On Ubuntu 24.04: `sudo apt install postgresql-16 postgresql-16-pgvector redis-server openjdk-21-jre-headless`.

## Google Cloud development

Tools: `gcloud`, `terraform`, `docker`, `kubectl` with the GKE auth plugin, `helm`. Read [cloud-costs.md](cloud-costs.md) first.

1. `gcloud auth login && gcloud auth application-default login`
2. `cp infra/terraform/environments/dev.example.tfvars infra/terraform/environments/dev.tfvars`, then set the project and your own IP address.
3. `make gcp-bootstrap ENV=dev` creates the state bucket.
4. `make gcp-plan ENV=dev` changes nothing. Read the plan.
5. `make gcp-apply ENV=dev` starts billing.
6. `make gcp-images ENV=dev && make gcp-deploy ENV=dev`
7. Development is not public. Forward the portal and Keycloak:
   `kubectl -n lsk port-forward svc/portal 8080 & kubectl -n lsk port-forward svc/keycloak 8180`
   and add `127.0.0.1 keycloak` to your hosts file, because the token issuer is `http://keycloak:8180`.
8. Finish with `make gcp-destroy ENV=dev`.

Each of apply, deploy and destroy asks you to type the environment name.

## Staging and production

1. Plan and apply as above with `ENV=staging`.
2. Point both DNS names at `terraform output ingress_ip`.
3. Set the repository variables `GCP_WORKLOAD_IDENTITY_PROVIDER`, `GCP_SERVICE_ACCOUNT` and `GCP_REGISTRY` from `terraform output`.
4. Replace `PROJECT`, `example.com` and `DATABASE_IP` in `values-staging.yaml`. The database address is in `terraform output keycloak_database_url`.
5. Install Argo CD, then `kubectl apply -f deploy/argocd/project.yaml -f deploy/argocd/monitoring.yaml -f deploy/argocd/environments/staging.yaml`.
6. In the `monitoring` namespace, create the secret `lsk-alert-webhook` with key `token` from Secret Manager.
7. Create the `lsk` realm in Keycloak with the clients, roles and three mappers in `scripts/generate_realm.py`. Leave out the demo users, `lsk-cli` and all password grants. Set each client secret to its Secret Manager value. `tenant_id` must stay editable by administrators only.
8. Push a tag `v0.1.0`. The release workflow builds, signs and verifies images and opens a pull request with digests. Merge it, and Argo CD deploys.
9. For production, copy the digests to `images-production.yaml` in a pull request and start the sync by hand inside the window.

## Rollback

| What | How |
| --- | --- |
| Services or policies | Revert the digest commit |
| Model version | Promote the previous version |
| Model route | Approved action `ops.set_model_route` |
| Schema | Migrations only move forward. Write a new one; keep each release compatible with the previous schema |

## Teardown

Staging and production are protected on purpose. Export evidence, set `deletion_protection` to false for the cluster and database in a reviewed change, apply it, then destroy. A locked evidence bucket cannot be deleted until its objects expire.
