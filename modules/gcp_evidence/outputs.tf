output "bucket_name" {
  description = "Off-site bucket"
  value       = google_storage_bucket.offsite.name
}

output "function_name" {
  description = "Copy function"
  value       = aws_lambda_function.copy.function_name
}
