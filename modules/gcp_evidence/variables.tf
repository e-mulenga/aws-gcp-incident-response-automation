variable "name" {
  description = "Resource name prefix"
  type        = string
}

variable "project_id" {
  description = "Landing Zone project"
  type        = string
}

variable "location" {
  description = "Bucket region"
  type        = string
}

variable "bucket_name" {
  description = "Bucket name, null = derived"
  type        = string
}

variable "labels" {
  description = "Landing Zone labels"
  type        = map(string)
}

variable "environment" {
  description = "Environment"
  type        = string
}

variable "kms_key_name" {
  description = "CMEK key in the bucket region, null = Google-managed"
  type        = string
}

variable "retention_days" {
  description = "Unlocked retention policy, 0 = none"
  type        = number
}

variable "force_destroy" {
  description = "Destroy a bucket that holds objects"
  type        = bool
}

variable "writer_sa_email" {
  description = "Service account of the trust federation lambda-writer"
  type        = string
}

variable "role_name" {
  description = "lambda-writer role name"
  type        = string
}

variable "role_arn" {
  description = "lambda-writer role ARN"
  type        = string
}

variable "credential_config" {
  description = "Keyless external_account configuration"
  type        = string
}

variable "source_bucket" {
  description = "Evidence replica bucket"
  type        = string
}

variable "source_bucket_arn" {
  description = "Evidence replica bucket ARN"
  type        = string
}

variable "source_kms_key_arn" {
  description = "CMK of the replica bucket, null = SSE-S3"
  type        = string
}

variable "package_path" {
  description = "Deployment package built by scripts/build_artifacts.sh"
  type        = string
}

variable "schedule_minutes" {
  description = "Copy interval"
  type        = number
}

variable "log_retention_days" {
  description = "Log retention"
  type        = number
}
