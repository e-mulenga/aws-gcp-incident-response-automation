# Everything this repository consumes from the two Landing Zones and the trust federation
# is read here and checked in one place. Nothing they own is created here.
module "lz_context" {
  source = "./modules/lz_context"

  aws_state = {
    bucket = var.landing_zone_state_bucket
    key    = var.landing_zone_state_key
    region = var.landing_zone_state_region
  }
  gcp_state = {
    bucket = var.gcp_landing_zone_state_bucket
    prefix = var.gcp_landing_zone_state_prefix
  }
  trust_state = {
    bucket = var.landing_zone_state_bucket
    key    = var.trust_state_key
    region = var.landing_zone_state_region
  }
  expected_aws_contract_version   = var.expected_landing_zone_contract_version
  expected_gcp_schema_version     = var.expected_gcp_landing_zone_schema_version
  expected_trust_contract_version = var.expected_trust_contract_version
  primary_region                  = var.primary_region
  dr_region                       = var.dr_region
  gcp_primary_region              = var.gcp_primary_region
  gcp_dr_region                   = var.gcp_dr_region
}

data "aws_caller_identity" "current" {}

locals {
  lz         = module.lz_context.aws
  gcp        = module.lz_context.gcp
  trust      = module.lz_context.trust
  account_id = data.aws_caller_identity.current.account_id
  name       = "${var.project_name}-${var.environment}"

  # Keys follow the Landing Zone key_strategy: null ARNs mean AWS-managed encryption. No key is created here.
  key_strategy  = try(local.lz.kms.key_strategy, "unknown")
  s3_key_arn    = try(local.lz.kms.key.shared_keys["s3"].arn, null)
  dr_s3_key_arn = try(local.lz.kms.key_arn.dr_replica["s3"], null)

  notify_topic_arn   = local.lz.monitoring.topic_arn
  security_topic_arn = local.lz.monitoring.security_topic_arn
  cloudtrail_bucket  = local.lz.logging_buckets.log_buckets["cloudtrail"].name

  # Alarms and alerts are owned by the Landing Zones. Their notifications start investigations here.
  alarm_catalogue = try(local.lz.monitoring.alarm_catalogue, {})
  missing_alarms  = [for k in concat(var.investigated_alarms, ["lambda-errors"]) : k if !contains(keys(local.alarm_catalogue), k)]
  watched_alarms  = { for k in var.investigated_alarms : local.alarm_catalogue[k].name => k if contains(keys(local.alarm_catalogue), k) }
  misrouted_alarms = [
    for k in var.investigated_alarms : k
    if try(local.alarm_catalogue[k].topic_arn, local.security_topic_arn) != local.security_topic_arn
  ]

  alert_catalogue = try(local.gcp.monitoring.alert_catalogue, {})
  missing_alerts  = [for k in var.investigated_gcp_alerts : k if !contains(keys(local.alert_catalogue), k)]

  # Trust federation identity used for keyless access from AWS to GCP
  trust_role_name  = local.trust.aws.aws_caller_roles["lambda-writer"].name
  trust_role_arn   = local.trust.aws.aws_caller_roles["lambda-writer"].arn
  trust_sa         = local.trust.gcp.aws_caller_service_accounts["lambda-writer"]
  trust_gcp_config = local.trust.gcp.aws_caller_credential_configs["lambda-writer"]
  gcp_project_id   = local.gcp.landing_zone.project_id
  gcp_cmek_enabled = try(local.gcp.security.cmek_enabled, false)

  # Roles that automated containment must never touch
  protected_role_names = distinct(concat(
    ["OrganizationAccountAccessRole", local.trust_role_name],
    [for r in values(local.trust.aws.aws_caller_roles) : r.name],
    [for a in values(try(local.lz.shared_services.github_oidc.role_arns, {})) : element(split("/", a), length(split("/", a)) - 1)],
    var.protected_role_names,
  ))

  tags = {
    Project     = var.project_name
    Environment = var.environment
    Owner       = var.owner
    CostCenter  = var.cost_center
    ManagedBy   = "terraform"
  }
}

# Plan-time checks that need both the Landing Zone outputs and the inputs
resource "terraform_data" "landing_zone_fit" {
  lifecycle {
    precondition {
      condition     = contains(["aws-managed", "customer-managed"], local.key_strategy)
      error_message = "Unknown Landing Zone key_strategy '${local.key_strategy}'."
    }
    precondition {
      condition     = local.key_strategy != "customer-managed" || (local.s3_key_arn != null && local.dr_s3_key_arn != null)
      error_message = "customer-managed key_strategy: the Landing Zone must publish the s3 key ARN and its DR replica."
    }
    precondition {
      condition     = !var.enable_investigation_queries || try(local.lz.logging_buckets.log_buckets["cloudtrail"].region, var.global_region) == var.global_region
      error_message = "The CloudTrail bucket is not in global_region: set global_region to its Region or disable enable_investigation_queries."
    }
    precondition {
      condition     = length(local.missing_alarms) == 0
      error_message = "The AWS Landing Zone alarm catalogue lacks: ${join(", ", local.missing_alarms)}. Enable them in the Landing Zone. This repository never creates alarms."
    }
    precondition {
      condition     = length(local.misrouted_alarms) == 0
      error_message = "These alarms do not notify the Landing Zone security topic: ${join(", ", local.misrouted_alarms)}."
    }
    precondition {
      condition     = !var.enable_gcp_signals || length(local.missing_alerts) == 0
      error_message = "The GCP Landing Zone alert catalogue lacks: ${join(", ", local.missing_alerts)}."
    }
    precondition {
      condition     = !var.enable_gcp_evidence_copy || !local.gcp_cmek_enabled || var.gcs_kms_key_name != null
      error_message = "The GCP Landing Zone has CMEK enabled: set gcs_kms_key_name to a key in ${var.gcp_dr_region} (this repository creates no keys)."
    }
    precondition {
      condition     = !var.enable_gcp_signals || !local.gcp_cmek_enabled || var.pubsub_kms_key_name != null
      error_message = "The GCP Landing Zone has CMEK enabled: set pubsub_kms_key_name (this repository creates no keys)."
    }
  }
}
