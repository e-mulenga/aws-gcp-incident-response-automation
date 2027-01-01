terraform {
  required_providers {
    aws = {
      source = "hashicorp/aws"
    }
    google = {
      source = "hashicorp/google"
    }
  }
}

# Third copy of incident evidence outside AWS. Identity comes from the trust federation; this module adds
# only what the workload needs: one bucket, one object-creator binding and one policy on the federated role.

locals {
  function_name = "${var.name}-evidence-copy"
  bucket_name   = coalesce(var.bucket_name, "${var.project_id}-${var.name}-evidence")
}

resource "google_storage_bucket" "offsite" {
  #checkov:skip=CKV_GCP_62:Usage logging needs a log bucket the Landing Zone does not publish for this purpose
  project                     = var.project_id
  name                        = local.bucket_name
  location                    = upper(var.location)
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = var.force_destroy
  labels                      = merge(var.labels, { environment = var.environment, purpose = "ir-evidence" })

  versioning {
    enabled = true
  }

  soft_delete_policy {
    retention_duration_seconds = 604800
  }

  dynamic "retention_policy" {
    for_each = var.retention_days > 0 ? [var.retention_days] : []

    content {
      retention_period = retention_policy.value * 86400
    }
  }

  dynamic "encryption" {
    for_each = var.kms_key_name == null ? [] : [var.kms_key_name]

    content {
      default_kms_key_name = encryption.value
    }
  }

  lifecycle_rule {
    condition {
      age = 90
    }
    action {
      type          = "SetStorageClass"
      storage_class = "NEARLINE"
    }
  }
}

resource "google_storage_bucket_iam_member" "writer" {
  bucket = google_storage_bucket.offsite.name
  role   = "roles/storage.objectCreator"
  member = "serviceAccount:${var.writer_sa_email}"
}

resource "aws_cloudwatch_log_group" "copy" {
  #checkov:skip=CKV_AWS_158:CloudWatch Logs default encryption, a CMK only where the Landing Zone requires it
  #checkov:skip=CKV_AWS_338:Retention is set per environment, incident evidence itself is kept in S3
  name              = "/aws/lambda/${local.function_name}"
  retention_in_days = var.log_retention_days
}

# Attached to the trust federation role; its permissions boundary caps what this can grant
data "aws_iam_policy_document" "copy" {
  statement {
    sid       = "ListSource"
    actions   = ["s3:ListBucket"]
    resources = [var.source_bucket_arn]
  }

  statement {
    sid       = "ReadSource"
    actions   = ["s3:GetObject"]
    resources = ["${var.source_bucket_arn}/*"]
  }

  statement {
    sid       = "Logs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.copy.arn}:*"]
  }

  dynamic "statement" {
    for_each = var.source_kms_key_arn == null ? [] : [var.source_kms_key_arn]

    content {
      sid       = "DecryptSource"
      actions   = ["kms:Decrypt"]
      resources = [statement.value]
    }
  }
}

resource "aws_iam_role_policy" "copy" {
  name   = local.function_name
  role   = var.role_name
  policy = data.aws_iam_policy_document.copy.json
}

resource "aws_lambda_function" "copy" {
  #checkov:skip=CKV_AWS_115:Overlapping runs are harmless because uploads are create-only, so no concurrency is reserved
  #checkov:skip=CKV_AWS_117:Not in a VPC: it calls public IAM-authenticated endpoints and the Landing Zone has no NAT
  #checkov:skip=CKV_AWS_116:A schedule repeats the work and a daily full sweep covers missed runs
  #checkov:skip=CKV_AWS_50:Tracing adds nothing to a batch copy
  #checkov:skip=CKV_AWS_272:Code signing is on the roadmap
  #checkov:skip=CKV_AWS_173:Environment variables hold identifiers only, the credential configuration has no secret
  function_name    = local.function_name
  role             = var.role_arn
  runtime          = "python3.13"
  architectures    = ["x86_64"]
  handler          = "handler.handler"
  filename         = var.package_path
  source_code_hash = filebase64sha256(var.package_path)
  timeout          = 900
  memory_size      = 512

  ephemeral_storage {
    size = 1024
  }

  environment {
    variables = {
      SOURCE_BUCKET         = var.source_bucket
      TARGET_BUCKET         = google_storage_bucket.offsite.name
      GCP_CREDENTIAL_CONFIG = var.credential_config
      LOOKBACK_MINUTES      = max(var.schedule_minutes * 3, 180)
      MAX_OBJECT_BYTES      = 900 * 1024 * 1024
    }
  }

  depends_on = [aws_cloudwatch_log_group.copy, aws_iam_role_policy.copy, google_storage_bucket_iam_member.writer]
}

resource "aws_cloudwatch_event_rule" "copy" {
  for_each = {
    recent = { schedule = "rate(${var.schedule_minutes} minutes)", full = false }
    full   = { schedule = "cron(30 2 * * ? *)", full = true }
  }

  name                = "${local.function_name}-${each.key}"
  schedule_expression = each.value.schedule
}

resource "aws_cloudwatch_event_target" "copy" {
  for_each = aws_cloudwatch_event_rule.copy

  rule  = each.value.name
  arn   = aws_lambda_function.copy.arn
  input = jsonencode({ full = each.key == "full" })
}

resource "aws_lambda_permission" "copy" {
  for_each = aws_cloudwatch_event_rule.copy

  statement_id  = "AllowSchedule-${each.key}"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.copy.function_name
  principal     = "events.amazonaws.com"
  source_arn    = each.value.arn
}
