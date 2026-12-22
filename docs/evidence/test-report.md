# Verified test execution report

Runs of 21 and 22 December 2026 (UTC), on the final component versions. Two environments:

- **Local:** 2-CPU x86-64 Linux, processes started by `make dev`
- **CI:** GitHub-hosted Ubuntu 24.04 runners, [workflow runs](https://github.com/nolet7/lsk-ai-security-reliability-platform/actions/workflows/ci.yaml)

| Suite | Command | Result | Local | CI |
| --- | --- | --- | --- | --- |
| Formatting, lint, types, generated files | `make lint` | passed, mypy strict on 53 files | yes | yes |
| Policy tests | `make test-policies` | 49 passed, 100% rule coverage | yes | yes |
| Alert and burn-rate rule tests | `make test-policies` | 4 cases passed | yes | yes |
| Unit tests | `make test` | 84 passed | yes | yes |
| Portal component tests | `make test` | 6 passed | yes | yes |
| Integration tests | `make test-integration` | 50 passed | yes | yes |
| Browser tests | `make test-e2e` | 4 passed | yes | yes |
| Scenarios A to G | `make demo` | 7 passed | yes | yes, as processes and in Compose |
| Failure experiments | `make test-resilience` | 14 passed | yes | yes |
| Chart tests | helm-unittest | 12 passed | yes | yes |
| Terraform format and validate, kubeconform, upstream charts | CI only | passed | no | yes |
| Image builds, vulnerability scans, SBOM | CI only | passed, no fixable high or critical findings | no | yes |
| Install on Kubernetes (kind) and smoke test | CI only | passed | no | yes |
| Code, dependency and secret scans | `make security` | no findings | yes | yes |

## Not executed

- Anything on Google Cloud: plan, apply, GKE, Cloud SQL, Memorystore, load balancer, Secret Manager
- The release workflow: image push, signing and verification
- Argo CD synchronisation
- Calls to real model providers, Slack, PagerDuty, Jira or Langfuse
- HashiCorp Vault itself; the client was tested against OpenBao

"Passed" means the listed checks passed in those runs. It is not evidence of security or fitness for production.
