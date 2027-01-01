terraform {
  required_providers {
    aws = {
      source = "hashicorp/aws"
    }
  }
}

# Two policies to attach to people or permission sets. No roles or users are created.

data "aws_iam_policy_document" "approver" {
  #checkov:skip=CKV_AWS_356:SendTaskSuccess and SendTaskFailure do not support resource-level permissions
  #checkov:skip=CKV_AWS_111:SendTaskSuccess and SendTaskFailure do not support resource-level permissions
  statement {
    sid       = "ReadIncident"
    actions   = ["dynamodb:GetItem"]
    resources = [var.table_arn]
  }

  statement {
    sid       = "Decide"
    actions   = ["states:SendTaskSuccess", "states:SendTaskFailure"]
    resources = ["*"]
  }

  statement {
    sid       = "Release"
    actions   = ["lambda:InvokeFunction"]
    resources = var.containment_function_arns
  }
}

data "aws_iam_policy_document" "analyst" {
  #checkov:skip=CKV_AWS_356:Read APIs of the security services do not support resource-level permissions
  statement {
    sid = "ReadSecurityServices"
    actions = [
      "securityhub:Get*", "securityhub:List*", "securityhub:Describe*",
      "guardduty:Get*", "guardduty:List*",
      "access-analyzer:Get*", "access-analyzer:List*",
      "cloudtrail:LookupEvents",
    ]
    resources = ["*"]
  }

  statement {
    sid       = "ReadEvidence"
    actions   = ["s3:GetObject", "s3:ListBucket"]
    resources = [var.evidence_bucket_arn, "${var.evidence_bucket_arn}/*"]
  }

  dynamic "statement" {
    for_each = var.evidence_kms_key_arn == null ? [] : [var.evidence_kms_key_arn]
    content {
      sid       = "DecryptEvidence"
      actions   = ["kms:Decrypt"]
      resources = [statement.value]
    }
  }

  dynamic "statement" {
    for_each = var.investigation == null ? [] : [var.investigation]
    content {
      sid = "RunSavedQueries"
      actions = [
        "athena:GetWorkGroup", "athena:StartQueryExecution", "athena:StopQueryExecution", "athena:GetQueryExecution",
        "athena:GetQueryResults", "athena:ListQueryExecutions", "athena:ListNamedQueries", "athena:GetNamedQuery",
        "athena:BatchGetNamedQuery",
      ]
      resources = [statement.value.workgroup_arn]
    }
  }

  dynamic "statement" {
    for_each = var.investigation == null ? [] : [var.investigation]
    content {
      sid       = "ReadCatalogue"
      actions   = ["glue:GetDatabase", "glue:GetTable", "glue:GetPartitions"]
      resources = statement.value.glue_arns
    }
  }

  dynamic "statement" {
    for_each = var.investigation == null ? [] : [var.investigation]
    content {
      sid       = "ReadTrailAndResults"
      actions   = ["s3:GetBucketLocation", "s3:ListBucket", "s3:GetObject"]
      resources = statement.value.bucket_arns
    }
  }

  dynamic "statement" {
    for_each = var.investigation == null ? [] : [var.investigation]
    content {
      sid       = "WriteQueryResults"
      actions   = ["s3:PutObject", "s3:AbortMultipartUpload"]
      resources = [statement.value.results_objects_arn]
    }
  }

  statement {
    sid       = "ReadWorkflow"
    actions   = ["states:DescribeStateMachine", "states:ListExecutions"]
    resources = [var.state_machine_arn]
  }

  statement {
    sid       = "NeverChangeEvidence"
    effect    = "Deny"
    actions   = ["s3:PutObject", "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:BypassGovernanceRetention"]
    resources = ["${var.evidence_bucket_arn}/*"]
  }
}

resource "aws_iam_policy" "approver" {
  name   = "${var.name}-approver"
  policy = data.aws_iam_policy_document.approver.json
}

resource "aws_iam_policy" "analyst" {
  name   = "${var.name}-analyst"
  policy = data.aws_iam_policy_document.analyst.json
}
