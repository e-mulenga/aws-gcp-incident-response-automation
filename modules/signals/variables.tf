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

variable "state_machine_arn" {
  description = "Incident workflow"
  type        = string
}

variable "severity_labels" {
  description = "Severities that open an incident"
  type        = list(string)
}

variable "security_topic_arn" {
  description = "Landing Zone security topic (us-east-1)"
  type        = string
}

variable "watched_alarms" {
  description = "Alarm name to catalogue key"
  type        = map(string)
}

variable "log_retention_days" {
  description = "Log retention"
  type        = number
}

variable "environment" {
  description = "Environment name"
  type        = string
}

variable "enable_security_hub" {
  description = "Enable Security Hub CSPM integration"
  type        = bool
  default     = false
}
