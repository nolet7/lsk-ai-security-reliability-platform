# Google Cloud cost estimate

Estimates for us-central1 at list price, December 2026, 730 hours per month. No environment has been run, so these are calculations, not bills. Check them in the [pricing calculator](https://cloud.google.com/products/calculator).

Prices used: Autopilot vCPU $0.0445 per hour, memory $0.0049225 per GiB-hour, cluster fee $0.10 per hour, and a free tier of $74.40 per month per billing account that covers one Autopilot cluster ([GKE pricing](https://cloud.google.com/kubernetes-engine/pricing)). Cloud SQL Enterprise vCPU $0.0413 per hour and memory $0.007 per GiB-hour, doubled for high availability ([Cloud SQL pricing](https://cloud.google.com/sql/pricing)).

| Item | dev | staging | production |
| --- | --- | --- | --- |
| Pod requests at minimum replicas | about 2.9 vCPU, 5.3 GiB: $113 | about 6.6 vCPU, 12 GiB: $258 | about 10 vCPU, 20 GiB: $397 |
| Cluster fee | $73, covered once by the free tier | $73 | $73 |
| Cloud SQL compute | none | 1 vCPU, 3.75 GiB: $49 | 4 vCPU, 15 GiB, HA: $395 |
| **Subtotal from the prices above** | **about $113** | **about $380** | **about $865** |
| Not priced here: Memorystore, disks, NAT, load balancer, Cloud Armor, logs, traffic | small | allow $80 to $150 | allow $300 or more |

Model usage is extra and depends on traffic. Mock providers cost nothing.

To limit spending: destroy dev when idle, set `billing_account` for budget alerts (they notify, they do not stop anything), and keep the tenant budgets in policy.
