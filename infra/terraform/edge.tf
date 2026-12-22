resource "google_compute_global_address" "ingress" {
  count = var.managed_services ? 1 : 0
  name  = local.name
}

resource "google_compute_security_policy" "this" {
  count = var.managed_services ? 1 : 0
  name  = local.name

  # Preconfigured OWASP rules, in preview first: prompts legitimately contain text that looks like SQL or script.
  dynamic "rule" {
    for_each = { 1000 = "sqli-v33-stable", 1001 = "xss-v33-stable", 1002 = "lfi-v33-stable", 1003 = "scannerdetection-v33-stable" }
    content {
      priority    = rule.key
      action      = "deny(403)"
      preview     = true
      description = rule.value
      match {
        expr {
          expression = "evaluatePreconfiguredWaf('${rule.value}', {'sensitivity': 1})"
        }
      }
    }
  }
  rule {
    priority    = 2000
    action      = "throttle"
    description = "Per-address ceiling in front of the per-application limits"
    match {
      versioned_expr = "SRC_IPS_V1"
      config {
        src_ip_ranges = ["*"]
      }
    }
    rate_limit_options {
      conform_action = "allow"
      exceed_action  = "deny(429)"
      enforce_on_key = "IP"
      rate_limit_threshold {
        count        = 600
        interval_sec = 60
      }
    }
  }
  rule {
    priority = 2147483647
    action   = "allow"
    match {
      versioned_expr = "SRC_IPS_V1"
      config {
        src_ip_ranges = ["*"]
      }
    }
  }
}

resource "google_billing_budget" "this" {
  count           = var.billing_account == "" ? 0 : 1
  billing_account = var.billing_account
  display_name    = local.name
  budget_filter {
    projects = ["projects/${data.google_project.this.number}"]
  }
  amount {
    specified_amount {
      currency_code = "USD"
      units         = tostring(var.monthly_budget_usd)
    }
  }
  # Budgets notify; they do not stop spending.
  dynamic "threshold_rules" {
    for_each = [0.5, 0.8, 1.0]
    content {
      threshold_percent = threshold_rules.value
    }
  }
}
