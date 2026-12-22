locals {
  generated_secrets = var.managed_services ? toset(concat(
    ["tool_credential_key", "alert_webhook_token", "synthetic_admin_token", "audit_signing_key", "keycloak_admin_password"],
    [for client in [
      "evaluation-service", "incident-investigator", "svc-gateway", "svc-mcp-gateway", "svc-approval", "svc-audit",
      "svc-evaluation", "svc-incidents", "svc-synthetic",
    ] : "client_secret_${client}"],
  )) : []

  dsn = var.managed_services ? "postgresql://%s:%s@${google_sql_database_instance.this[0].private_ip_address}:5432/lsk?sslmode=require" : ""

  secret_values = var.managed_services ? merge(
    { for name in local.generated_secrets : name => random_password.secret[name].result },
    {
      admin_database_url    = format(local.dsn, "lsk_owner", random_password.database["owner"].result)
      database_url          = format(local.dsn, "lsk_app", random_password.database["app"].result)
      audit_database_url    = format(local.dsn, "lsk_audit", random_password.database["audit"].result)
      app_db_password       = random_password.database["app"].result
      audit_db_password     = random_password.database["audit"].result
      keycloak_db_password  = random_password.database["keycloak"].result
      evaluation_app_secret = random_password.secret["client_secret_evaluation-service"].result
      redis_ca              = google_redis_instance.this[0].server_ca_certs[0].cert
      redis_url = format("rediss://:%s@%s:%d/0?ssl_ca_certs=/var/run/secrets/lsk/redis_ca",
      google_redis_instance.this[0].auth_string, google_redis_instance.this[0].host, google_redis_instance.this[0].port)
    },
  ) : {}

  # Must match "lsk.secretsFor" in the Helm chart: each workload may read only these.
  workload_secrets = {
    security-gateway       = ["database_url", "redis_url", "redis_ca", "client_secret_svc-gateway"]
    mcp-gateway            = ["database_url", "redis_url", "redis_ca", "tool_credential_key", "client_secret_svc-mcp-gateway"]
    approval               = ["database_url", "redis_url", "redis_ca", "client_secret_svc-approval"]
    audit                  = ["audit_database_url", "redis_url", "redis_ca", "audit_signing_key", "client_secret_svc-audit"]
    evaluation             = ["database_url", "redis_url", "redis_ca", "evaluation_app_secret", "client_secret_svc-evaluation"]
    incident-manager       = ["database_url", "redis_url", "redis_ca", "alert_webhook_token", "client_secret_svc-incidents"]
    incident-investigator  = ["database_url", "redis_url", "redis_ca", "client_secret_incident-investigator"]
    synthetic-integrations = ["database_url", "redis_url", "redis_ca", "tool_credential_key", "synthetic_admin_token", "client_secret_svc-synthetic"]
    admin-jobs             = ["admin_database_url", "app_db_password", "audit_db_password", "database_url"]
    keycloak               = ["keycloak_db_password", "keycloak_admin_password"]
  }
  grants = var.managed_services ? merge([
    for workload, names in local.workload_secrets : {
      for name in names : "${workload}/${name}" => { workload = workload, secret = name }
      if workload != "synthetic-integrations" || var.environment != "production"
    }
  ]...) : {}

  workload_principal = "principal://iam.googleapis.com/projects/${data.google_project.this.number}/locations/global/workloadIdentityPools/${var.project_id}.svc.id.goog/subject/ns/${var.namespace}/sa"
}

resource "random_password" "secret" {
  for_each = local.generated_secrets
  length   = 48
  special  = false
}

resource "google_secret_manager_secret" "this" {
  for_each  = nonsensitive(toset(keys(local.secret_values)))
  secret_id = "${local.name}-${replace(each.value, "_", "-")}"
  replication {
    auto {}
  }
  depends_on = [google_project_service.this]
}

resource "google_secret_manager_secret_version" "this" {
  for_each    = google_secret_manager_secret.this
  secret      = each.value.id
  secret_data = local.secret_values[each.key]
}

# Granted to one Kubernetes service account per secret, through Workload Identity. No service-account keys exist.
resource "google_secret_manager_secret_iam_member" "this" {
  for_each   = local.grants
  secret_id  = google_secret_manager_secret.this[each.value.secret].id
  role       = "roles/secretmanager.secretAccessor"
  member     = "${local.workload_principal}/${each.value.workload}"
  depends_on = [google_container_cluster.this]
}
