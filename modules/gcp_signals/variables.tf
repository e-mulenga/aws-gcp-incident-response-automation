variable "name" {
  description = "Resource name prefix"
  type        = string
}

variable "project_id" {
  description = "Landing Zone project"
  type        = string
}

variable "allowed_regions" {
  description = "Message storage regions"
  type        = list(string)
}

variable "labels" {
  description = "Landing Zone labels"
  type        = map(string)
}

variable "alerts" {
  description = "Alert catalogue keys to collect"
  type        = list(string)
}

variable "kms_key_name" {
  description = "CMEK for Pub/Sub, null = Google-managed"
  type        = string
}

variable "reader_sa_email" {
  description = "Trust federation service account"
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

variable "state_machine_arn" {
  description = "Incident workflow"
  type        = string
}

variable "package_path" {
  description = "Poller package"
  type        = string
}

variable "poll_minutes" {
  description = "Collection interval"
  type        = number
}

variable "log_retention_days" {
  description = "Log retention"
  type        = number
}
