# Incident response automation: signals -> triage -> evidence -> human approval -> containment -> record.

module "evidence" {
  source = "./modules/evidence"

  providers = {
    aws    = aws
    aws.dr = aws.dr
  }

  name                = local.name
  account_id          = local.account_id
  kms_key_arn         = local.s3_key_arn
  dr_kms_key_arn      = local.dr_s3_key_arn
  retention_days      = var.evidence_retention_days
  force_destroy       = var.force_destroy
  deletion_protection = var.deletion_protection
}

module "containment" {
  source = "./modules/containment"

  name                 = local.name
  account_id           = local.account_id
  region               = var.primary_region
  source_dir           = "${path.module}/lambdas"
  table_name           = module.evidence.table_name
  table_arn            = module.evidence.table_arn
  protected_role_names = local.protected_role_names
  protected_user_names = var.protected_user_names
  protected_buckets    = var.protected_bucket_names
  log_retention_days   = var.log_retention_days
}

module "workflow" {
  source = "./modules/incident_workflow"

  name                  = local.name
  account_id            = local.account_id
  region                = var.primary_region
  source_dir            = "${path.module}/lambdas"
  table_name            = module.evidence.table_name
  table_arn             = module.evidence.table_arn
  evidence_bucket       = module.evidence.bucket_name
  evidence_bucket_arn   = module.evidence.bucket_arn
  evidence_kms_key_arn  = local.s3_key_arn
  topic_arn             = local.notify_topic_arn
  containment_functions = module.containment.function_arns
  auto_contain_actions  = var.auto_contain_actions
  approval_timeout      = var.approval_timeout_seconds
  log_retention_days    = var.log_retention_days

  depends_on = [terraform_data.landing_zone_fit]
}

module "signals" {
  source = "./modules/signals"

  providers = {
    aws        = aws
    aws.global = aws.global
  }

  name                = local.name
  environment         = var.environment
  account_id          = local.account_id
  region              = var.primary_region
  source_dir          = "${path.module}/lambdas"
  enable_security_hub = var.enable_security_hub
  state_machine_arn   = module.workflow.state_machine_arn
  severity_labels     = var.finding_severity_labels
  security_topic_arn  = local.security_topic_arn
  watched_alarms      = local.watched_alarms
  log_retention_days  = var.log_retention_days
}

module "gcp_signals" {
  source = "./modules/gcp_signals"
  count  = var.enable_gcp_signals ? 1 : 0

  providers = {
    aws    = aws
    google = google
  }

  name               = local.name
  project_id         = local.gcp_project_id
  allowed_regions    = [var.gcp_primary_region, var.gcp_dr_region]
  labels             = try(local.gcp.landing_zone.labels, {})
  alerts             = var.investigated_gcp_alerts
  kms_key_name       = var.pubsub_kms_key_name
  reader_sa_email    = local.trust_sa
  role_name          = local.trust_role_name
  role_arn           = local.trust_role_arn
  credential_config  = local.trust_gcp_config
  state_machine_arn  = module.workflow.state_machine_arn
  package_path       = "${path.module}/build/gcp_poller.zip"
  poll_minutes       = var.gcp_poll_minutes
  log_retention_days = var.log_retention_days
}

module "gcp_evidence" {
  source = "./modules/gcp_evidence"
  count  = var.enable_gcp_evidence_copy ? 1 : 0

  providers = {
    aws    = aws.dr
    google = google
  }

  name               = local.name
  project_id         = local.gcp_project_id
  location           = var.gcp_dr_region
  bucket_name        = var.gcp_evidence_bucket_name
  labels             = try(local.gcp.landing_zone.labels, {})
  environment        = var.environment
  kms_key_name       = var.gcs_kms_key_name
  retention_days     = var.gcp_evidence_retention_days
  force_destroy      = var.force_destroy
  writer_sa_email    = local.trust_sa
  role_name          = local.trust_role_name
  role_arn           = local.trust_role_arn
  credential_config  = local.trust_gcp_config
  source_bucket      = module.evidence.replica_bucket_name
  source_bucket_arn  = module.evidence.replica_bucket_arn
  source_kms_key_arn = local.dr_s3_key_arn
  package_path       = "${path.module}/build/evidence_copy.zip"
  schedule_minutes   = var.evidence_copy_minutes
  log_retention_days = var.log_retention_days
}

module "investigation" {
  source = "./modules/investigation"
  count  = var.enable_investigation_queries ? 1 : 0

  providers = {
    aws = aws.global
  }

  name              = local.name
  account_id        = local.account_id
  cloudtrail_bucket = local.cloudtrail_bucket
  organization_id   = var.cloudtrail_is_organization_trail ? local.lz.organisation.organization_id : ""
  trail_regions     = [var.primary_region, var.dr_region, var.global_region]
  force_destroy     = var.force_destroy
}

module "access" {
  source = "./modules/access"

  name                = local.name
  table_arn           = module.evidence.table_arn
  evidence_bucket_arn = module.evidence.bucket_arn
  state_machine_arn   = module.workflow.state_machine_arn

  containment_function_arns = values(module.containment.function_arns)
  evidence_kms_key_arn      = local.s3_key_arn
  investigation             = one(module.investigation[*].analyst_access)
}
