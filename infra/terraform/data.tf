resource "random_password" "database" {
  for_each = var.managed_services ? toset(["owner", "app", "audit", "keycloak"]) : []
  length   = 40
  special  = false
}

resource "google_sql_database_instance" "this" {
  count               = var.managed_services ? 1 : 0
  name                = local.name
  database_version    = "POSTGRES_16"
  region              = var.region
  deletion_protection = var.environment != "dev"

  settings {
    edition                     = "ENTERPRISE"
    tier                        = var.database.tier
    availability_type           = var.database.high_availability ? "REGIONAL" : "ZONAL"
    disk_size                   = var.database.disk_gb
    disk_type                   = "PD_SSD"
    disk_autoresize             = true
    deletion_protection_enabled = var.environment != "dev"

    ip_configuration {
      ipv4_enabled    = false
      private_network = google_compute_network.this.id
      ssl_mode        = "ENCRYPTED_ONLY"
    }
    backup_configuration {
      enabled                        = true
      point_in_time_recovery_enabled = true
      transaction_log_retention_days = 7
      start_time                     = "04:00"
      backup_retention_settings {
        retained_backups = var.environment == "production" ? 30 : 7
      }
    }
    insights_config {
      query_insights_enabled  = true
      record_application_tags = true
      record_client_address   = false
    }
    dynamic "database_flags" {
      for_each = { log_connections = "on", log_disconnections = "on", log_lock_waits = "on", log_min_duration_statement = "-1" }
      content {
        name  = database_flags.key
        value = database_flags.value
      }
    }
  }
  depends_on = [google_service_networking_connection.this]
}

resource "google_sql_database" "this" {
  for_each = var.managed_services ? toset(["lsk", "keycloak"]) : []
  name     = each.value
  instance = google_sql_database_instance.this[0].name
}

# lsk_app and lsk_audit are created by the migration, which gives them only the grants they need.
resource "google_sql_user" "this" {
  for_each = var.managed_services ? { lsk_owner = "owner", keycloak = "keycloak" } : {}
  name     = each.key
  instance = google_sql_database_instance.this[0].name
  password = random_password.database[each.value].result
}

resource "google_redis_instance" "this" {
  count                   = var.managed_services ? 1 : 0
  name                    = local.name
  region                  = var.region
  tier                    = var.redis.high_availability ? "STANDARD_HA" : "BASIC"
  memory_size_gb          = var.redis.memory_gb
  redis_version           = "REDIS_7_2"
  authorized_network      = google_compute_network.this.id
  connect_mode            = "PRIVATE_SERVICE_ACCESS"
  auth_enabled            = true
  transit_encryption_mode = "SERVER_AUTHENTICATION"
  # Budgets and the audit spool must fail loudly rather than be evicted.
  redis_configs = { maxmemory-policy = "noeviction" }
  depends_on    = [google_service_networking_connection.this]
}

# Evidence exports. Retention makes objects undeletable for the period, even by administrators once locked.
resource "google_storage_bucket" "evidence" {
  count                       = var.managed_services ? 1 : 0
  name                        = "${var.project_id}-${local.name}-evidence"
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  retention_policy {
    retention_period = var.audit_retention_days * 86400
    is_locked        = var.lock_audit_retention
  }
}
