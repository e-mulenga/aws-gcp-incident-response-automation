variable "name" {
  description = "Resource name prefix"
  type        = string
}

variable "account_id" {
  description = "AWS account"
  type        = string
}

variable "region" {
  description = "Primary Region"
  type        = string
}

variable "source_dir" {
  description = "Lambda source directory"
  type        = string
}

variable "table_name" {
  description = "Incident table"
  type        = string
}

variable "table_arn" {
  description = "Incident table ARN"
  type        = string
}

variable "evidence_bucket" {
  description = "Evidence bucket"
  type        = string
}

variable "evidence_bucket_arn" {
  description = "Evidence bucket ARN"
  type        = string
}

variable "evidence_kms_key_arn" {
  description = "Evidence key, null = SSE-S3"
  type        = string
}

variable "topic_arn" {
  description = "Landing Zone notification topic"
  type        = string
}

variable "containment_functions" {
  description = "Containment function ARN per family"
  type        = map(string)
}

variable "auto_contain_actions" {
  description = "Actions that need no approval"
  type        = list(string)
}

variable "approval_timeout" {
  description = "Seconds to wait for a decision"
  type        = number
}

variable "log_retention_days" {
  description = "Log retention"
  type        = number
}
