terraform {
  required_version = ">= 1.9"
  required_providers {
    google = { source = "hashicorp/google", version = "~> 7.0" }
    random = { source = "hashicorp/random", version = "~> 3.7" }
  }
  # State holds generated passwords. The bucket must be private, versioned and encrypted (scripts/gcp.sh bootstrap).
  backend "gcs" {}
}

provider "google" {
  project = var.project_id
  region  = var.region
  default_labels = {
    app         = "lsk"
    environment = var.environment
    managed_by  = "terraform"
  }
}
