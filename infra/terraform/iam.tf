# Vertex AI access exists only for the gateway's identity.
resource "google_service_account" "gateway" {
  count        = var.enable_vertex_ai ? 1 : 0
  account_id   = "${local.name}-gateway"
  display_name = "LSK security gateway"
}

resource "google_project_iam_member" "vertex" {
  count   = var.enable_vertex_ai ? 1 : 0
  project = var.project_id
  role    = "roles/aiplatform.user"
  member  = google_service_account.gateway[0].member
}

resource "google_service_account_iam_member" "gateway" {
  count              = var.enable_vertex_ai ? 1 : 0
  service_account_id = google_service_account.gateway[0].name
  role               = "roles/iam.workloadIdentityUser"
  member             = "serviceAccount:${var.project_id}.svc.id.goog[${var.namespace}/security-gateway]"
  depends_on         = [google_container_cluster.this]
}

# GitHub Actions pushes images with short-lived federated credentials.
resource "google_iam_workload_identity_pool" "github" {
  workload_identity_pool_id = "${local.name}-github"
  depends_on                = [google_project_service.this]
}

resource "google_iam_workload_identity_pool_provider" "github" {
  workload_identity_pool_id          = google_iam_workload_identity_pool.github.workload_identity_pool_id
  workload_identity_pool_provider_id = "github"
  attribute_mapping = {
    "google.subject"       = "assertion.sub"
    "attribute.repository" = "assertion.repository"
    "attribute.ref"        = "assertion.ref"
  }
  # Only release tags and main of this one repository; pull requests and forks get nothing.
  attribute_condition = "assertion.repository == '${var.github_repository}' && (assertion.ref == 'refs/heads/main' || assertion.ref.startsWith('refs/tags/v'))"
  oidc {
    issuer_uri = "https://token.actions.githubusercontent.com"
  }
}

resource "google_service_account" "releaser" {
  account_id   = "${local.name}-releaser"
  display_name = "LSK image releases from GitHub Actions"
}

resource "google_service_account_iam_member" "releaser" {
  service_account_id = google_service_account.releaser.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.github.name}/attribute.repository/${var.github_repository}"
}

resource "google_artifact_registry_repository_iam_member" "releaser" {
  repository = google_artifact_registry_repository.this.name
  location   = var.region
  role       = "roles/artifactregistry.writer"
  member     = google_service_account.releaser.member
}
