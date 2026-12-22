# Supply-chain and deployment security

| Control | Implementation |
| --- | --- |
| Pinning | Python by hash, npm by lock file, GitHub Actions by commit, tools by SHA-256 |
| Dependency scanning | pip-audit, npm audit, Trivy on images |
| Static analysis | Ruff security rules, mypy strict, Semgrep project and public rules |
| Secrets | Gitleaks over the full history |
| Infrastructure | `terraform validate`, Trivy config scan, kubeconform, chart tests |
| Images | Non-root, read-only filesystem, no capabilities, SBOM |
| Signing | Keyless cosign in the release workflow, verified before a digest is proposed |
| Cloud access from CI | Workload Identity Federation limited to this repository's main branch and tags |

## Severity policy

| Finding | Action |
| --- | --- |
| Critical or high with a fix | Build fails |
| Critical or high without a fix | Reported; review weekly |
| Medium or low | Handled with regular updates |
| Any secret in Git | Build fails; rotate first, then clean up |

## Exceptions

Add an entry to `security/exceptions.yaml` in a pull request approved by security engineering. It needs a reason, a compensating control, an approver and an expiry of at most 90 days. CI fails when an entry is incomplete or expired.

## Known gaps

Base images are pinned by tag. The cluster checks registry and digest but not signatures (ADR-009). The release workflow has not been run, because it needs a Google Cloud project.
