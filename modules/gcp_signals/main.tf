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

# GCP audit events -> log sink -> Pub/Sub -> pulled from AWS with the trust federation identity.
# No alert policy or log-based metric is created: those belong to the GCP Landing Zone.

locals {
  function_name = "${var.name}-gcp-poller"

  filters = {
    "sa-key-created"       = "protoPayload.methodName=\"google.iam.admin.v1.CreateServiceAccountKey\""
    "kms-key-destroy"      = "protoPayload.methodName:\"DestroyCryptoKeyVersion\""
    "firewall-change"      = "resource.type=\"gce_firewall_rule\" AND protoPayload.methodName=~\"compute\\.firewalls\\.(insert|patch|update|delete)$\""
    "impersonation-denied" = "protoPayload.serviceName=\"iamcredentials.googleapis.com\" AND protoPayload.status.code=7"
  }

  sink_filter = join(" OR ", [for a in var.alerts : "(${local.filters[a]})"])
}

# The Landing Zone does not enable Pub/Sub; it stays enabled after destroy
resource "google_project_service" "pubsub" {
  project            = var.project_id
  service            = "pubsub.googleapis.com"
  disable_on_destroy = false
}

resource "google_pubsub_topic" "events" {
  #checkov:skip=CKV_GCP_83:Google-managed keys unless the Landing Zone requires CMEK, then pubsub_kms_key_name is set
  project      = var.project_id
  name         = "${var.name}-audit-events"
  labels       = var.labels
  kms_key_name = var.kms_key_name

  message_storage_policy {
    allowed_persistence_regions = var.allowed_regions
  }

  depends_on = [google_project_service.pubsub]
}

resource "google_pubsub_subscription" "events" {
  project                    = var.project_id
  name                       = "${var.name}-audit-events"
  topic                      = google_pubsub_topic.events.id
  labels                     = var.labels
  ack_deadline_seconds       = 120
  message_retention_duration = "604800s"

  expiration_policy {
    ttl = ""
  }
}

resource "google_logging_project_sink" "events" {
  project                = var.project_id
  name                   = "${var.name}-audit-events"
  destination            = "pubsub.googleapis.com/${google_pubsub_topic.events.id}"
  filter                 = local.sink_filter
  unique_writer_identity = true
}

resource "google_pubsub_topic_iam_member" "sink" {
  project = var.project_id
  topic   = google_pubsub_topic.events.name
  role    = "roles/pubsub.publisher"
  member  = google_logging_project_sink.events.writer_identity
}

resource "google_pubsub_subscription_iam_member" "reader" {
  project      = var.project_id
  subscription = google_pubsub_subscription.events.name
  role         = "roles/pubsub.subscriber"
  member       = "serviceAccount:${var.reader_sa_email}"
}

resource "aws_cloudwatch_log_group" "poller" {
  #checkov:skip=CKV_AWS_158:CloudWatch Logs default encryption, a CMK only where the Landing Zone requires it
  #checkov:skip=CKV_AWS_338:Retention is set per environment, incident evidence itself is kept in S3
  name              = "/aws/lambda/${local.function_name}"
  retention_in_days = var.log_retention_days
}

# Added to the trust federation role; its permissions boundary caps what this can grant
data "aws_iam_policy_document" "logs" {
  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.poller.arn}:*"]
  }
}

resource "aws_iam_role_policy" "logs" {
  name   = local.function_name
  role   = var.role_name
  policy = data.aws_iam_policy_document.logs.json
}

resource "aws_lambda_function" "poller" {
  #checkov:skip=CKV_AWS_115:One scheduled caller, no concurrency is reserved
  #checkov:skip=CKV_AWS_116:Messages stay in Pub/Sub until acknowledged
  #checkov:skip=CKV_AWS_117:Calls public IAM-authenticated endpoints and the Landing Zone has no NAT
  #checkov:skip=CKV_AWS_50:Tracing adds nothing to a poller
  #checkov:skip=CKV_AWS_272:Code signing is on the roadmap
  #checkov:skip=CKV_AWS_173:Environment variables hold identifiers only, the credential configuration has no secret
  function_name    = local.function_name
  role             = var.role_arn
  runtime          = "python3.13"
  architectures    = ["x86_64"]
  handler          = "handler.handler"
  filename         = var.package_path
  source_code_hash = filebase64sha256(var.package_path)
  timeout          = 60
  memory_size      = 256

  environment {
    variables = {
      SUBSCRIPTION          = google_pubsub_subscription.events.id
      GCP_CREDENTIAL_CONFIG = var.credential_config
    }
  }

  depends_on = [aws_cloudwatch_log_group.poller, aws_iam_role_policy.logs, google_pubsub_subscription_iam_member.reader]
}

data "aws_iam_policy_document" "assume" {
  for_each = toset(["states.amazonaws.com", "events.amazonaws.com"])

  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = [each.key]
    }
  }
}

resource "aws_iam_role" "states" {
  name               = "${var.name}-gcp-collect"
  assume_role_policy = data.aws_iam_policy_document.assume["states.amazonaws.com"].json
}

data "aws_iam_policy_document" "states" {
  statement {
    actions   = ["lambda:InvokeFunction"]
    resources = [aws_lambda_function.poller.arn]
  }
  statement {
    actions   = ["states:StartExecution"]
    resources = [var.state_machine_arn]
  }
}

resource "aws_iam_role_policy" "states" {
  name   = "collect"
  role   = aws_iam_role.states.id
  policy = data.aws_iam_policy_document.states.json
}

resource "aws_sfn_state_machine" "collect" {
  #checkov:skip=CKV_AWS_284:Tracing adds nothing to a three step collector
  #checkov:skip=CKV_AWS_285:Execution history is enough for a collector, incident executions are logged
  name     = "${var.name}-gcp-collect"
  role_arn = aws_iam_role.states.arn

  definition = templatefile("${path.module}/collect.asl.json.tftpl", {
    poller_function   = aws_lambda_function.poller.arn
    state_machine_arn = var.state_machine_arn
  })

  depends_on = [aws_iam_role_policy.states]
}

resource "aws_iam_role" "schedule" {
  name               = "${var.name}-gcp-schedule"
  assume_role_policy = data.aws_iam_policy_document.assume["events.amazonaws.com"].json
}

data "aws_iam_policy_document" "schedule" {
  statement {
    actions   = ["states:StartExecution"]
    resources = [aws_sfn_state_machine.collect.arn]
  }
}

resource "aws_iam_role_policy" "schedule" {
  name   = "schedule"
  role   = aws_iam_role.schedule.id
  policy = data.aws_iam_policy_document.schedule.json
}

resource "aws_cloudwatch_event_rule" "schedule" {
  name                = "${var.name}-gcp-collect"
  schedule_expression = "rate(${var.poll_minutes} minutes)"
}

resource "aws_cloudwatch_event_target" "schedule" {
  rule     = aws_cloudwatch_event_rule.schedule.name
  arn      = aws_sfn_state_machine.collect.arn
  role_arn = aws_iam_role.schedule.arn

  depends_on = [aws_iam_role_policy.schedule]
}
