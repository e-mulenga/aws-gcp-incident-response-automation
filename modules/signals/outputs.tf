output "custom_action_arn" {
  description = "Security Hub custom action ARN, or null when disabled"
  value       = try(aws_securityhub_action_target.send[0].arn, null)
}
