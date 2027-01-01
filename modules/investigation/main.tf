terraform {
  required_providers {
    aws = {
      source = "hashicorp/aws"
    }
  }
}

# Athena over the Landing Zone CloudTrail bucket, in that bucket's Region. The trail itself is not touched.

locals {
  db     = replace("${var.name}_ir", "-", "_")
  prefix = var.organization_id == "" ? "AWSLogs/${var.account_id}" : "AWSLogs/${var.organization_id}/${var.account_id}"
  root   = "s3://${var.cloudtrail_bucket}/${local.prefix}/CloudTrail"

  columns = {
    eventversion       = "string"
    useridentity       = "struct<type:string,principalid:string,arn:string,accountid:string,accesskeyid:string,username:string,sessioncontext:struct<sessionissuer:struct<type:string,arn:string,username:string>>>"
    eventtime          = "string"
    eventsource        = "string"
    eventname          = "string"
    awsregion          = "string"
    sourceipaddress    = "string"
    useragent          = "string"
    errorcode          = "string"
    errormessage       = "string"
    requestparameters  = "string"
    responseelements   = "string"
    resources          = "array<struct<arn:string,accountid:string,type:string>>"
    recipientaccountid = "string"
  }

  queries = {
    "activity-by-access-key" = "SELECT eventtime, eventsource, eventname, awsregion, sourceipaddress, errorcode FROM cloudtrail WHERE day >= date_format(current_date - interval '7' day, '%Y/%m/%d') AND region = 'af-south-1' AND useridentity.accesskeyid = 'REPLACE_KEY_ID' ORDER BY eventtime DESC LIMIT 500"
    "activity-by-role"       = "SELECT eventtime, eventsource, eventname, sourceipaddress, errorcode FROM cloudtrail WHERE day >= date_format(current_date - interval '7' day, '%Y/%m/%d') AND region = 'af-south-1' AND useridentity.sessioncontext.sessionissuer.username = 'REPLACE_ROLE' ORDER BY eventtime DESC LIMIT 500"
    "denied-calls"           = "SELECT useridentity.arn, eventsource, eventname, count(*) AS attempts FROM cloudtrail WHERE day >= date_format(current_date - interval '1' day, '%Y/%m/%d') AND region = 'af-south-1' AND errorcode LIKE '%Denied%' GROUP BY 1, 2, 3 ORDER BY attempts DESC LIMIT 100"
    "root-activity"          = "SELECT eventtime, eventname, sourceipaddress, useragent FROM cloudtrail WHERE day >= date_format(current_date - interval '30' day, '%Y/%m/%d') AND region = 'us-east-1' AND useridentity.type = 'Root' ORDER BY eventtime DESC LIMIT 200"
  }
}

resource "aws_glue_catalog_database" "ir" {
  name = local.db
}

resource "aws_glue_catalog_table" "cloudtrail" {
  name          = "cloudtrail"
  database_name = aws_glue_catalog_database.ir.name
  table_type    = "EXTERNAL_TABLE"

  parameters = {
    "projection.enabled"           = "true"
    "projection.region.type"       = "enum"
    "projection.region.values"     = join(",", var.trail_regions)
    "projection.day.type"          = "date"
    "projection.day.format"        = "yyyy/MM/dd"
    "projection.day.range"         = "2026/01/01,NOW"
    "projection.day.interval"      = "1"
    "projection.day.interval.unit" = "DAYS"
    "storage.location.template"    = "${local.root}/$${region}/$${day}"
  }

  partition_keys {
    name = "region"
    type = "string"
  }
  partition_keys {
    name = "day"
    type = "string"
  }

  storage_descriptor {
    location      = local.root
    input_format  = "com.amazon.emr.cloudtrail.CloudTrailInputFormat"
    output_format = "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat"

    ser_de_info {
      serialization_library = "org.apache.hive.hcatalog.data.JsonSerDe"
    }

    dynamic "columns" {
      for_each = local.columns
      content {
        name = columns.key
        type = columns.value
      }
    }
  }
}

resource "aws_s3_bucket" "results" {
  #checkov:skip=CKV_AWS_18:Query results are short lived working data
  #checkov:skip=CKV_AWS_21:Query results can be recreated
  #checkov:skip=CKV_AWS_144:Query results can be recreated
  #checkov:skip=CKV2_AWS_62:No consumer for object notifications
  #checkov:skip=CKV_AWS_145:SSE-S3 by design, results expire after 30 days
  bucket        = "${var.name}-athena-${var.account_id}"
  force_destroy = var.force_destroy
}

resource "aws_s3_bucket_public_access_block" "results" {
  bucket                  = aws_s3_bucket.results.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "results" {
  bucket = aws_s3_bucket.results.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "results" {
  bucket = aws_s3_bucket.results.id
  rule {
    id     = "expire"
    status = "Enabled"
    filter {}
    expiration {
      days = 30
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }
}

resource "aws_athena_workgroup" "ir" {
  name          = "${var.name}-investigation"
  force_destroy = var.force_destroy

  configuration {
    enforce_workgroup_configuration    = true
    publish_cloudwatch_metrics_enabled = true
    bytes_scanned_cutoff_per_query     = 10737418240

    result_configuration {
      output_location = "s3://${aws_s3_bucket.results.id}/results/"
      encryption_configuration {
        encryption_option = "SSE_S3"
      }
    }
  }
}

resource "aws_athena_named_query" "ir" {
  for_each  = local.queries
  name      = each.key
  workgroup = aws_athena_workgroup.ir.id
  database  = aws_glue_catalog_database.ir.name
  query     = each.value
}
