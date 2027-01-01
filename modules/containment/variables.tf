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

variable "protected_role_names" {
  description = "Roles never touched"
  type        = list(string)
}

variable "protected_user_names" {
  description = "Users never touched"
  type        = list(string)
}

variable "protected_buckets" {
  description = "Buckets never touched"
  type        = list(string)
}

variable "log_retention_days" {
  description = "Log retention"
  type        = number
}
