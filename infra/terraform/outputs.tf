output "cluster" {
  value = { name = google_container_cluster.this.name, region = var.region }
}

output "image_registry" {
  value = "${var.region}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.this.repository_id}"
}

output "github_actions" {
  description = "Set these as repository variables GCP_WORKLOAD_IDENTITY_PROVIDER, GCP_SERVICE_ACCOUNT and GCP_REGISTRY."
  value = {
    provider        = google_iam_workload_identity_pool_provider.github.name
    service_account = google_service_account.releaser.email
  }
}

output "ingress_ip" {
  value = one(google_compute_global_address.ingress[*].address)
}

output "keycloak_database_url" {
  value = var.managed_services ? "jdbc:postgresql://${google_sql_database_instance.this[0].private_ip_address}:5432/keycloak?sslmode=require" : null
}

output "evidence_bucket" {
  value = one(google_storage_bucket.evidence[*].name)
}
