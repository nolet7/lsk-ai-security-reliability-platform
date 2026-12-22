# Copy to dev.tfvars (ignored by Git) and fill in.
project_id                 = "YOUR-PROJECT-dev"
region                     = "us-central1"
environment                = "dev"
managed_services           = false
github_repository          = "nolet7/lsk-ai-security-reliability-platform"
master_authorized_networks = { office = "203.0.113.10/32" } # your address, not this documentation example
database                   = { tier = "db-custom-1-3840", high_availability = false, disk_gb = 20 }
redis                      = { memory_gb = 1, high_availability = false }
billing_account            = "" # e.g. 000000-000000-000000, for a budget alert
monthly_budget_usd         = 100
enable_vertex_ai           = false
