variable "project_id" {
  type        = string
  description = "Google Cloud project. Use a separate project per environment."
}

variable "region" {
  type    = string
  default = "us-central1"
}

variable "environment" {
  type = string
  validation {
    condition     = contains(["dev", "staging", "production"], var.environment)
    error_message = "environment must be dev, staging or production."
  }
}

variable "managed_services" {
  type        = bool
  description = "Create Cloud SQL, Memorystore, Secret Manager entries and the public edge. Off in dev, which uses in-cluster data stores."
}

variable "namespace" {
  type    = string
  default = "lsk"
}

variable "master_authorized_networks" {
  type        = map(string)
  description = "CIDR ranges allowed to reach the Kubernetes API, by name. Never 0.0.0.0/0."
  validation {
    condition     = !contains(values(var.master_authorized_networks), "0.0.0.0/0")
    error_message = "The Kubernetes API must not be open to the internet."
  }
}

variable "database" {
  type = object({
    tier              = string
    high_availability = bool
    disk_gb           = number
  })
  default = { tier = "db-custom-1-3840", high_availability = false, disk_gb = 20 }
}

variable "redis" {
  type = object({
    memory_gb         = number
    high_availability = bool
  })
  default = { memory_gb = 1, high_availability = false }
}

variable "audit_retention_days" {
  type        = number
  description = "Minimum retention of exported audit evidence."
  default     = 400
}

variable "lock_audit_retention" {
  type        = bool
  description = "Lock the evidence bucket policy. IRREVERSIBLE: neither the policy nor the bucket can be removed until every object ages out."
  default     = false
}

variable "enable_vertex_ai" {
  type    = bool
  default = false
}

variable "github_repository" {
  type        = string
  description = "owner/name allowed to push images through Workload Identity Federation."
}

variable "billing_account" {
  type        = string
  description = "Billing account for the budget alert. Leave empty to skip."
  default     = ""
}

variable "monthly_budget_usd" {
  type    = number
  default = 300
}
