variable "name" {
  description = "Resource name prefix"
  type        = string
}

variable "account_id" {
  description = "AWS account"
  type        = string
}

variable "cloudtrail_bucket" {
  description = "Landing Zone CloudTrail bucket"
  type        = string
}

variable "organization_id" {
  description = "Organisation id for an organisation trail, empty otherwise"
  type        = string
}

variable "trail_regions" {
  description = "Regions to query"
  type        = list(string)
}

variable "force_destroy" {
  description = "Destroy the results bucket with objects"
  type        = bool
}
