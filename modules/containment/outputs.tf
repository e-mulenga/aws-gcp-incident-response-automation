output "function_arns" {
  description = "Function ARN per family"
  value       = { for k, f in aws_lambda_function.containment : k => f.arn }
}

output "function_names" {
  description = "Function name per family"
  value       = { for k, f in aws_lambda_function.containment : k => f.function_name }
}
