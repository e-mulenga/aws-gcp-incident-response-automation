output "approver_policy_arn" {
  description = "Approver policy"
  value       = aws_iam_policy.approver.arn
}

output "analyst_policy_arn" {
  description = "Analyst policy"
  value       = aws_iam_policy.analyst.arn
}
