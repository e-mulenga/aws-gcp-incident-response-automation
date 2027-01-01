terraform {
  required_providers {
    aws = {
      source                = "hashicorp/aws"
      configuration_aliases = [aws.global]
    }
    archive = {
      source = "hashicorp/archive"
    }
  }
}

# Two ways in from AWS: Security Hub findings, and Landing Zone alarm notifications (us-east-1 SNS topic).

locals {
  intake = "${var.name}-intake"
}

resource "aws_cloudwatch_event_rule" "findings" {
  name        = "${var.name}-findings"
  description = "New Security Hub findings that open an incident"
  count       = var.enable_security_hub ? 1 : 0

  event_pattern = jsonencode({
    source      = ["aws.securityhub"]
    detail-type = ["Security Hub Findings - Imported"]
    detail = {
      findings = {
        Severity    = { Label = var.severity_labels }
        Workflow    = { Status = ["NEW"] }
        RecordState = ["ACTIVE"]
      }
    }
  })
}

resource "aws_sqs_queue" "dlq" {
  name                      = "${var.name}-signals-dlq"
  message_retention_seconds = 1209600
  sqs_managed_sse_enabled   = true
}

data "aws_iam_policy_document" "dlq" {
  count = var.enable_security_hub ? 1 : 0
  statement {
    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.dlq.arn]
    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }
    condition {
      test     = "ArnEquals"
      variable = "aws:SourceArn"
      values   = [aws_cloudwatch_event_rule.findings[0].arn]
    }
  }
}

resource "aws_sqs_queue_policy" "dlq" {
  count     = var.enable_security_hub ? 1 : 0
  queue_url = aws_sqs_queue.dlq.id
  policy    = data.aws_iam_policy_document.dlq[count.index].json
}

data "aws_iam_policy_document" "assume" {
  for_each = toset(["events.amazonaws.com", "lambda.amazonaws.com"])

  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = [each.key]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [var.account_id]
    }
  }
}

data "aws_iam_policy_document" "lambda_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "events" {
  name               = "${var.name}-events-start"
  assume_role_policy = data.aws_iam_policy_document.assume["events.amazonaws.com"].json
}

data "aws_iam_policy_document" "start" {
  statement {
    actions   = ["states:StartExecution"]
    resources = [var.state_machine_arn]
  }
}

resource "aws_iam_role_policy" "events" {
  name   = "start"
  role   = aws_iam_role.events.id
  policy = data.aws_iam_policy_document.start.json
}

resource "aws_cloudwatch_event_target" "findings" {
  count    = var.enable_security_hub ? 1 : 0
  rule     = aws_cloudwatch_event_rule.findings[count.index].name
  arn      = var.state_machine_arn
  role_arn = aws_iam_role.events.arn

  dead_letter_config {
    arn = aws_sqs_queue.dlq.arn
  }

  depends_on = [aws_iam_role_policy.events, aws_sqs_queue_policy.dlq]
}

# ---- Intake function: alarm notifications and the analyst's custom action ----
data "archive_file" "intake" {
  type        = "zip"
  source_file = "${var.source_dir}/intake_alarm/handler.py"
  output_path = "${var.source_dir}/../build/intake_alarm.zip"
}

resource "aws_cloudwatch_log_group" "intake" {
  #checkov:skip=CKV_AWS_158:CloudWatch Logs default encryption, a CMK only where the Landing Zone requires it
  #checkov:skip=CKV_AWS_338:Retention is set per environment, incident evidence itself is kept in S3
  name              = "/aws/lambda/${local.intake}"
  retention_in_days = var.log_retention_days
}

resource "aws_iam_role" "intake" {
  name               = local.intake
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "intake" {
  source_policy_documents = [data.aws_iam_policy_document.start.json]

  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.intake.arn}:*"]
  }
}

resource "aws_iam_role_policy" "intake" {
  name   = "intake"
  role   = aws_iam_role.intake.id
  policy = data.aws_iam_policy_document.intake.json
}

resource "aws_lambda_function" "intake" {
  #checkov:skip=CKV_AWS_115:Low volume, no concurrency is reserved
  #checkov:skip=CKV_AWS_116:SNS and EventBridge retry, and the Landing Zone alarm still notifies people
  #checkov:skip=CKV_AWS_117:Calls AWS APIs only and the Landing Zone has no NAT or interface endpoints
  #checkov:skip=CKV_AWS_50:Tracing adds nothing to a forwarder
  #checkov:skip=CKV_AWS_272:Code signing is on the roadmap
  #checkov:skip=CKV_AWS_173:Environment variables hold identifiers only
  function_name    = local.intake
  role             = aws_iam_role.intake.arn
  runtime          = "python3.13"
  handler          = "handler.handler"
  filename         = data.archive_file.intake.output_path
  source_code_hash = data.archive_file.intake.output_base64sha256
  timeout          = 60

  environment {
    variables = {
      STATE_MACHINE_ARN = var.state_machine_arn
      WATCHED_ALARMS    = jsonencode(var.watched_alarms)
    }
  }

  depends_on = [aws_cloudwatch_log_group.intake, aws_iam_role_policy.intake]
}

# Opt-in Region subscriber: the service principal carries the function's Region
resource "aws_lambda_permission" "alarms" {
  statement_id  = "AllowSecurityTopic"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.intake.function_name
  principal     = "sns.${var.region}.amazonaws.com"
  source_arn    = var.security_topic_arn
}

resource "aws_sns_topic_subscription" "alarms" {
  provider  = aws.global
  topic_arn = var.security_topic_arn
  protocol  = "lambda"
  endpoint  = aws_lambda_function.intake.arn

  depends_on = [aws_lambda_permission.alarms]
}

resource "aws_securityhub_action_target" "send" {
  name        = "Send to IR ${var.environment}"
  identifier  = "SendToIR${title(var.environment)}"
  count       = var.enable_security_hub ? 1 : 0
  description = "Open an incident for the selected findings"
}

resource "aws_cloudwatch_event_rule" "custom" {
  count = var.enable_security_hub ? 1 : 0
  name  = "${var.name}-send-to-ir"

  event_pattern = jsonencode({
    source      = ["aws.securityhub"]
    detail-type = ["Security Hub Findings - Custom Action"]
    resources   = [aws_securityhub_action_target.send[0].arn]
  })
}

resource "aws_cloudwatch_event_target" "custom" {
  count = var.enable_security_hub ? 1 : 0
  rule  = aws_cloudwatch_event_rule.custom[count.index].name
  arn   = aws_lambda_function.intake.arn
}

resource "aws_lambda_permission" "custom" {
  count         = var.enable_security_hub ? 1 : 0
  statement_id  = "AllowCustomAction"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.intake.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.custom[count.index].arn
}
