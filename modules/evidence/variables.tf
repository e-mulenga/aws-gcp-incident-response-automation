variable "name" {
  description = "Resource name prefix"
  type        = string
}

variable "account_id" {
  description = "AWS account"
  type        = string
}

variable "kms_key_arn" {
  description = "Landing Zone s3 key, null = SSE-S3"
  type        = string
}

variable "dr_kms_key_arn" {
  description = "DR replica of that key, null = SSE-S3"
  type        = string
}

variable "retention_days" {
  description = "Governance retention, 0 = none"
  type        = number
}

variable "force_destroy" {
  description = "Destroy buckets with objects"
  type        = bool
}

variable "deletion_protection" {
  description = "Protect the table"
  type        = bool
}
