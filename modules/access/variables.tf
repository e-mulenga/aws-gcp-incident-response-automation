variable "name" {
  description = "Resource name prefix"
  type        = string
}

variable "table_arn" {
  description = "Incident table ARN"
  type        = string
}

variable "evidence_bucket_arn" {
  description = "Evidence bucket ARN"
  type        = string
}

variable "state_machine_arn" {
  description = "Incident workflow"
  type        = string
}

variable "containment_function_arns" {
  description = "Containment functions, for release"
  type        = list(string)
}

variable "evidence_kms_key_arn" {
  description = "Evidence key, null = SSE-S3"
  type        = string
}

variable "investigation" {
  description = "Athena resources the analyst uses, null when disabled"
  type = object({
    workgroup_arn       = string
    glue_arns           = list(string)
    bucket_arns         = list(string)
    results_objects_arn = string
  })
}
