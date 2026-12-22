# Copy to production.tfvars (ignored by Git) and fill in.
project_id                 = "YOUR-PROJECT-production"
region                     = "us-central1"
environment                = "production"
managed_services           = true
github_repository          = "nolet7/lsk-ai-security-reliability-platform"
master_authorized_networks = { office = "203.0.113.10/32" } # your address, not this documentation example
database                   = { tier = "db-custom-4-15360", high_availability = true, disk_gb = 100 }
redis                      = { memory_gb = 5, high_availability = true }
billing_account            = "" # e.g. 000000-000000-000000, for a budget alert
monthly_budget_usd         = 1500
enable_vertex_ai           = false
