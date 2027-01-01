variable "environment" {
  description = "Environment name"
  type        = string

  validation {
    condition     = contains(["dev", "test", "prod"], var.environment)
    error_message = "environment must be dev, test or prod."
  }
}

variable "project_name" {
  description = "Short prefix for resource names"
  type        = string
  default     = "ira"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,11}$", var.project_name))
    error_message = "project_name must be 2-12 lower-case letters, digits or hyphens."
  }
}

variable "owner" {
  description = "Owner tag"
  type        = string
}

variable "cost_center" {
  description = "CostCenter tag"
  type        = string
}

variable "primary_region" {
  description = "AWS primary Region"
  type        = string
  default     = "af-south-1"
}

variable "dr_region" {
  description = "AWS DR Region"
  type        = string
  default     = "eu-west-1"
}

variable "global_region" {
  description = "AWS Region of the Landing Zone security topic and log buckets"
  type        = string
  default     = "us-east-1"
}

variable "gcp_primary_region" {
  description = "GCP primary region"
  type        = string
  default     = "africa-south1"
}

variable "gcp_dr_region" {
  description = "GCP DR region, holds the evidence copy"
  type        = string
  default     = "europe-west1"
}

variable "landing_zone_state_bucket" {
  description = "S3 bucket holding the AWS Landing Zone and trust federation state"
  type        = string
}

variable "landing_zone_state_region" {
  description = "Region of that bucket"
  type        = string
}

variable "landing_zone_state_key" {
  description = "Object key of the AWS Landing Zone state for this environment"
  type        = string
}

variable "trust_state_key" {
  description = "Object key of the trust federation state for this environment"
  type        = string
}

variable "gcp_landing_zone_state_bucket" {
  description = "GCS bucket holding the GCP Landing Zone state"
  type        = string
}

variable "gcp_landing_zone_state_prefix" {
  description = "GCS prefix of the GCP Landing Zone state for this environment"
  type        = string
}

variable "expected_landing_zone_contract_version" {
  description = "AWS Landing Zone contract_schema_version this code was written against"
  type        = string
  default     = "3"
}

variable "expected_gcp_landing_zone_schema_version" {
  description = "GCP Landing Zone schema_version this code was written against"
  type        = string
  default     = "1"
}

variable "expected_trust_contract_version" {
  description = "Trust federation contract_schema_version this code was written against"
  type        = string
  default     = "1"
}

variable "gcp_impersonate_service_account" {
  description = "Service account to impersonate for local runs, null in CI"
  type        = string
  default     = null
}

variable "finding_severity_labels" {
  description = "Security Hub severities that open an incident"
  type        = list(string)
  default     = ["CRITICAL", "HIGH"]

  validation {
    condition     = length(var.finding_severity_labels) > 0 && length(setsubtract(var.finding_severity_labels, ["CRITICAL", "HIGH", "MEDIUM", "LOW"])) == 0
    error_message = "Use CRITICAL, HIGH, MEDIUM or LOW."
  }
}

variable "auto_contain_actions" {
  description = "Containment actions that run without approval (empty = every action needs a person)"
  type        = list(string)
  default     = []

  validation {
    condition     = length(setsubtract(var.auto_contain_actions, ["s3_block_public_access"])) == 0
    error_message = "Only s3_block_public_access may run without approval."
  }
}

variable "approval_timeout_seconds" {
  description = "How long the workflow waits for a decision"
  type        = number
  default     = 14400

  validation {
    condition     = var.approval_timeout_seconds >= 300 && var.approval_timeout_seconds <= 86400
    error_message = "Between 300 and 86400 seconds."
  }
}

variable "investigated_alarms" {
  description = "Landing Zone alarm catalogue keys that open an investigation (they must notify the security topic)"
  type        = list(string)
  default = [
    "root-login", "console-signin-without-mfa", "cloudtrail-config-changes", "iam-policy-changes",
    "kms-key-deletion", "web-identity-failed", "web-identity-foreign-role",
  ]
}

variable "protected_role_names" {
  description = "Extra IAM roles that containment must never touch"
  type        = list(string)
  default     = []
}

variable "protected_user_names" {
  description = "IAM users that containment must never touch, for example break-glass"
  type        = list(string)
  default     = []
}

variable "protected_bucket_names" {
  description = "S3 buckets whose public access settings containment must not change"
  type        = list(string)
  default     = []
}

variable "enable_gcp_signals" {
  description = "Feed GCP audit events into the workflow"
  type        = bool
  default     = true
}

variable "investigated_gcp_alerts" {
  description = "GCP Landing Zone alert catalogue keys that open an investigation"
  type        = list(string)
  default     = ["sa-key-created", "kms-key-destroy", "firewall-change", "impersonation-denied"]

  validation {
    condition     = length(setsubtract(var.investigated_gcp_alerts, ["sa-key-created", "kms-key-destroy", "firewall-change", "impersonation-denied"])) == 0
    error_message = "Supported: sa-key-created, kms-key-destroy, firewall-change, impersonation-denied."
  }
}

variable "gcp_poll_minutes" {
  description = "How often GCP events are collected"
  type        = number
  default     = 5

  validation {
    condition     = var.gcp_poll_minutes >= 2
    error_message = "At least 2 minutes."
  }
}

variable "pubsub_kms_key_name" {
  description = "CMEK key for the Pub/Sub topic, null = Google-managed"
  type        = string
  default     = null
}

variable "enable_gcp_evidence_copy" {
  description = "Keep a third copy of evidence in Cloud Storage"
  type        = bool
  default     = true
}

variable "gcp_evidence_bucket_name" {
  description = "Evidence bucket name in Cloud Storage, null = derived"
  type        = string
  default     = null
}

variable "gcs_kms_key_name" {
  description = "CMEK key in the GCP DR region, null = Google-managed"
  type        = string
  default     = null
}

variable "gcp_evidence_retention_days" {
  description = "Unlocked retention policy on the Cloud Storage copy, 0 = none"
  type        = number
  default     = 0
}

variable "evidence_copy_minutes" {
  description = "How often evidence is copied to Cloud Storage"
  type        = number
  default     = 60

  validation {
    condition     = var.evidence_copy_minutes >= 15
    error_message = "At least 15 minutes."
  }
}

variable "evidence_retention_days" {
  description = "S3 Object Lock default retention in governance mode, 0 = no default retention"
  type        = number
  default     = 0
}

variable "enable_investigation_queries" {
  description = "Athena table and saved queries over the Landing Zone CloudTrail bucket"
  type        = bool
  default     = true
}

variable "cloudtrail_is_organization_trail" {
  description = "True when the Landing Zone trail is an organisation trail (changes the S3 prefix)"
  type        = bool
  default     = false
}

variable "log_retention_days" {
  description = "CloudWatch log retention"
  type        = number
  default     = 90
}

variable "deletion_protection" {
  description = "Protect the incident table from deletion"
  type        = bool
  default     = true
}

variable "force_destroy" {
  description = "Allow buckets with objects to be destroyed"
  type        = bool
  default     = false
}

variable "enable_security_hub" {
  description = "Enable Security Hub CSPM findings and custom actions"
  type        = bool
  default     = false
}
