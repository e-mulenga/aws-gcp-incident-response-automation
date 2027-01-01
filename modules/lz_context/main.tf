# Read-only view of both Landing Zones and the trust federation. Creates nothing.
# Both Landing Zones publish one object named "Outputs"; the sections used here are:
#   AWS Landing Zone: regions, security_hub, detection, monitoring (topics, alarm catalogue), logging_buckets, kms
#   GCP Landing Zone: landing_zone (project_id, regions, labels), monitoring (alert catalogue), security

data "terraform_remote_state" "aws_lz" {
  backend = "s3"

  config = {
    bucket  = var.aws_state.bucket
    key     = var.aws_state.key
    region  = var.aws_state.region
    encrypt = true
  }
}

data "terraform_remote_state" "gcp_lz" {
  backend = "gcs"

  config = {
    bucket = var.gcp_state.bucket
    prefix = var.gcp_state.prefix
  }
}

data "terraform_remote_state" "trust" {
  backend = "s3"

  config = {
    bucket  = var.trust_state.bucket
    key     = var.trust_state.key
    region  = var.trust_state.region
    encrypt = true
  }
}

locals {
  trust = data.terraform_remote_state.trust.outputs.Outputs
  aws   = data.terraform_remote_state.aws_lz.outputs.Outputs
  gcp   = data.terraform_remote_state.gcp_lz.outputs.Outputs
}

resource "terraform_data" "contract" {
  lifecycle {
    precondition {
      condition     = local.aws.landing_zone.contract_schema_version == var.expected_aws_contract_version
      error_message = "AWS Landing Zone contract_schema_version is '${local.aws.landing_zone.contract_schema_version}', expected '${var.expected_aws_contract_version}'."
    }
    precondition {
      condition     = local.aws.regions.primary == var.primary_region && local.aws.regions.dr == var.dr_region
      error_message = "AWS Landing Zone regions (primary/dr) do not match the approved af-south-1 / eu-west-1."
    }
    precondition {
      condition     = try(local.aws.security_hub.enabled, false)
      error_message = "The AWS Landing Zone must have Security Hub enabled: its findings are this system's main input."
    }
    precondition {
      condition     = try(local.aws.detection.guardduty_detector_id, "") != ""
      error_message = "The AWS Landing Zone must export detection.guardduty_detector_id."
    }
    precondition {
      condition     = try(local.aws.monitoring.topic_arn, "") != "" && try(local.aws.monitoring.security_topic_arn, "") != ""
      error_message = "The AWS Landing Zone must export monitoring.topic_arn and monitoring.security_topic_arn."
    }
    precondition {
      condition     = try(local.aws.logging_buckets.log_buckets["cloudtrail"].name, "") != ""
      error_message = "The AWS Landing Zone must export logging_buckets.log_buckets.cloudtrail."
    }
    precondition {
      condition     = local.trust.contract_schema_version == var.expected_trust_contract_version
      error_message = "Trust federation contract_schema_version is '${local.trust.contract_schema_version}', expected '${var.expected_trust_contract_version}'."
    }
    precondition {
      condition = alltrue([
        contains(keys(local.trust.aws.aws_caller_roles), "lambda-writer"),
        contains(keys(local.trust.gcp.aws_caller_service_accounts), "lambda-writer"),
        contains(keys(local.trust.gcp.aws_caller_credential_configs), "lambda-writer"),
      ])
      error_message = "The trust federation must export the 'lambda-writer' AWS caller (role, service account and credential configuration)."
    }
    precondition {
      condition     = local.trust.gcp.project_id == local.gcp.landing_zone.project_id
      error_message = "The trust federation and the GCP Landing Zone point at different GCP projects."
    }
    precondition {
      condition     = local.gcp.landing_zone.schema_version == var.expected_gcp_schema_version
      error_message = "GCP Landing Zone schema_version is '${local.gcp.landing_zone.schema_version}', expected '${var.expected_gcp_schema_version}'."
    }
    precondition {
      condition     = local.gcp.landing_zone.regions.primary == var.gcp_primary_region && local.gcp.landing_zone.regions.dr == var.gcp_dr_region
      error_message = "GCP Landing Zone regions (primary/dr) do not match the approved africa-south1 / europe-west1."
    }
    precondition {
      condition     = try(local.gcp.landing_zone.project_id, "") != ""
      error_message = "The GCP Landing Zone must export landing_zone.project_id."
    }
  }
}
