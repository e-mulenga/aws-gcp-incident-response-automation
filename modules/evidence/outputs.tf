output "table_name" {
  description = "Incident table"
  value       = aws_dynamodb_table.incidents.name
}

output "table_arn" {
  description = "Incident table ARN"
  value       = aws_dynamodb_table.incidents.arn
}

output "bucket_name" {
  description = "Evidence bucket"
  value       = aws_s3_bucket.evidence.id
}

output "bucket_arn" {
  description = "Evidence bucket ARN"
  value       = aws_s3_bucket.evidence.arn
}

output "replica_bucket_name" {
  description = "Replica bucket"
  value       = aws_s3_bucket.replica.id
}

output "replica_bucket_arn" {
  description = "Replica bucket ARN"
  value       = aws_s3_bucket.replica.arn
}
