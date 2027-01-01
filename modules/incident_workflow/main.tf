terraform {
  required_providers {
    aws = {
      source = "hashicorp/aws"
    }
    archive = {
      source = "hashicorp/archive"
    }
  }
}

locals {
  function_name = "${var.name}-incident"
}

data "archive_file" "incident" {
  type        = "zip"
  source_file = "${var.source_dir}/incident/handler.py"
  output_path = "${var.source_dir}/../build/incident.zip"
}

data "aws_iam_policy_document" "assume" {
  for_each = toset(["lambda.amazonaws.com", "states.amazonaws.com"])

  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = [each.key]
    }
  }
}

resource "aws_cloudwatch_log_group" "incident" {
  #checkov:skip=CKV_AWS_158:CloudWatch Logs default encryption, a CMK only where the Landing Zone requires it
  #checkov:skip=CKV_AWS_338:Retention is set per environment, incident evidence itself is kept in S3
  name              = "/aws/lambda/${local.function_name}"
  retention_in_days = var.log_retention_days
}

resource "aws_iam_role" "incident" {
  name               = local.function_name
  assume_role_policy = data.aws_iam_policy_document.assume["lambda.amazonaws.com"].json
}

data "aws_iam_policy_document" "incident" {
  #checkov:skip=CKV_AWS_356:cloudtrail:LookupEvents does not support resource-level permissions
  statement {
    sid       = "IncidentRecord"
    actions   = ["dynamodb:PutItem", "dynamodb:UpdateItem"]
    resources = [var.table_arn]
  }

  statement {
    sid       = "WriteEvidence"
    actions   = ["s3:PutObject"]
    resources = ["${var.evidence_bucket_arn}/incidents/*"]
  }

  dynamic "statement" {
    for_each = var.evidence_kms_key_arn == null ? [] : [var.evidence_kms_key_arn]
    content {
      sid       = "EncryptEvidence"
      actions   = ["kms:GenerateDataKey"]
      resources = [statement.value]
    }
  }

  statement {
    sid       = "ReadTrail"
    actions   = ["cloudtrail:LookupEvents"]
    resources = ["*"]
  }

  statement {
    sid       = "Notify"
    actions   = ["sns:Publish"]
    resources = [var.topic_arn]
  }

  statement {
    sid       = "MarkFinding"
    actions   = ["securityhub:BatchUpdateFindings"]
    resources = ["arn:aws:securityhub:${var.region}:${var.account_id}:hub/default"]
  }

  statement {
    sid       = "Logs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.incident.arn}:*"]
  }
}

resource "aws_iam_role_policy" "incident" {
  name   = "incident"
  role   = aws_iam_role.incident.id
  policy = data.aws_iam_policy_document.incident.json
}

resource "aws_lambda_function" "incident" {
  #checkov:skip=CKV_AWS_115:Volume is bounded by finding volume, no concurrency is reserved
  #checkov:skip=CKV_AWS_116:Invoked synchronously by the state machine, which catches errors
  #checkov:skip=CKV_AWS_117:Calls AWS APIs only and the Landing Zone has no NAT or interface endpoints
  #checkov:skip=CKV_AWS_50:The workflow history already records each call
  #checkov:skip=CKV_AWS_272:Code signing is on the roadmap
  #checkov:skip=CKV_AWS_173:Environment variables hold identifiers only
  function_name    = local.function_name
  role             = aws_iam_role.incident.arn
  runtime          = "python3.13"
  handler          = "handler.handler"
  filename         = data.archive_file.incident.output_path
  source_code_hash = data.archive_file.incident.output_base64sha256
  timeout          = 120
  memory_size      = 256

  environment {
    variables = {
      ACCOUNT_ID            = var.account_id
      TABLE_NAME            = var.table_name
      EVIDENCE_BUCKET       = var.evidence_bucket
      TOPIC_ARN             = var.topic_arn
      CONTAINMENT_FUNCTIONS = jsonencode(var.containment_functions)
      AUTO_ACTIONS          = jsonencode(var.auto_contain_actions)
      APPROVAL_TIMEOUT      = var.approval_timeout
    }
  }

  depends_on = [aws_cloudwatch_log_group.incident, aws_iam_role_policy.incident]
}

resource "aws_cloudwatch_log_group" "workflow" {
  #checkov:skip=CKV_AWS_158:CloudWatch Logs default encryption, a CMK only where the Landing Zone requires it
  #checkov:skip=CKV_AWS_338:Retention is set per environment, incident evidence itself is kept in S3
  name              = "/aws/vendedlogs/states/${var.name}-incident"
  retention_in_days = var.log_retention_days
}

resource "aws_iam_role" "workflow" {
  name               = "${var.name}-incident-workflow"
  assume_role_policy = data.aws_iam_policy_document.assume["states.amazonaws.com"].json
}

data "aws_iam_policy_document" "workflow" {
  #checkov:skip=CKV_AWS_356:Log delivery and X-Ray APIs do not support resource-level permissions
  #checkov:skip=CKV_AWS_111:Log delivery APIs do not support resource-level permissions
  statement {
    sid       = "Invoke"
    actions   = ["lambda:InvokeFunction"]
    resources = concat([aws_lambda_function.incident.arn], values(var.containment_functions))
  }

  statement {
    sid       = "ReportFailure"
    actions   = ["sns:Publish"]
    resources = [var.topic_arn]
  }

  statement {
    sid = "Delivery"
    actions = [
      "logs:CreateLogDelivery", "logs:GetLogDelivery", "logs:UpdateLogDelivery", "logs:DeleteLogDelivery",
      "logs:ListLogDeliveries", "logs:PutResourcePolicy", "logs:DescribeResourcePolicies", "logs:DescribeLogGroups",
      "xray:PutTraceSegments", "xray:PutTelemetryRecords", "xray:GetSamplingRules", "xray:GetSamplingTargets",
    ]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "workflow" {
  name   = "workflow"
  role   = aws_iam_role.workflow.id
  policy = data.aws_iam_policy_document.workflow.json
}

resource "aws_sfn_state_machine" "incident" {
  #checkov:skip=CKV_AWS_285:All states are logged, payloads are left out on purpose because they hold finding detail
  name     = "${var.name}-incident"
  role_arn = aws_iam_role.workflow.arn

  definition = templatefile("${path.module}/incident.asl.json.tftpl", {
    incident_function = aws_lambda_function.incident.arn
    topic_arn         = var.topic_arn
    approval_timeout  = var.approval_timeout
  })

  logging_configuration {
    log_destination        = "${aws_cloudwatch_log_group.workflow.arn}:*"
    include_execution_data = false
    level                  = "ALL"
  }

  tracing_configuration {
    enabled = true
  }

  depends_on = [aws_iam_role_policy.workflow]
}
