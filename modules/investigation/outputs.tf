output "workgroup" {
  description = "Athena workgroup"
  value       = aws_athena_workgroup.ir.name
}

data "aws_region" "current" {}

output "analyst_access" {
  description = "ARNs an analyst needs to run the saved queries"
  value = {
    workgroup_arn = aws_athena_workgroup.ir.arn
    glue_arns = [
      "arn:aws:glue:${data.aws_region.current.region}:${var.account_id}:catalog",
      aws_glue_catalog_database.ir.arn,
      aws_glue_catalog_table.cloudtrail.arn,
    ]
    bucket_arns = [
      aws_s3_bucket.results.arn, "${aws_s3_bucket.results.arn}/*",
      "arn:aws:s3:::${var.cloudtrail_bucket}", "arn:aws:s3:::${var.cloudtrail_bucket}/*",
    ]
    results_objects_arn = "${aws_s3_bucket.results.arn}/results/*"
  }
}
