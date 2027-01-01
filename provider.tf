terraform {
  required_version = ">= 1.10.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.27.0, < 7.0"
    }
    google = {
      source  = "hashicorp/google"
      version = ">= 6.40, < 8.13"
    }
    archive = {
      source  = "hashicorp/archive"
      version = ">= 2.4, < 3.0"
    }
  }

  # Partial backend: bucket, region, encrypt and use_lockfile come from environments/<env>/backend.hcl,
  # the key is passed by scripts/tf.sh: one state per environment.
  backend "s3" {}
}

# Primary Region (af-south-1): detection routing, workflow, containment, evidence.
provider "aws" {
  region = var.primary_region

  default_tags {
    tags = local.tags
  }
}

# DR Region (eu-west-1): evidence replica and the off-cloud copy function.
provider "aws" {
  alias  = "dr"
  region = var.dr_region

  default_tags {
    tags = local.tags
  }
}

# Global Region (us-east-1): the Landing Zone security topic and CloudTrail log bucket live here.
provider "aws" {
  alias  = "global"
  region = var.global_region

  default_tags {
    tags = local.tags
  }
}

# The project comes from the GCP Landing Zone remote state.
# Local runs can impersonate the Landing Zone Terraform service account; CI uses Workload Identity Federation.
provider "google" {
  region                      = var.gcp_primary_region
  impersonate_service_account = var.gcp_impersonate_service_account
}
