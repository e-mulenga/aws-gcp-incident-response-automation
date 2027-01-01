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

# One handler, three functions: each role can do only its own family of reversible actions.

locals {
  families = toset(["ec2", "iam", "s3"])
  ec2_arn  = "arn:aws:ec2:${var.region}:${var.account_id}"

  protected_role_arns = [for r in var.protected_role_names : "arn:aws:iam::${var.account_id}:role/${r}"]
}

data "archive_file" "containment" {
  type        = "zip"
  source_file = "${var.source_dir}/containment/handler.py"
  output_path = "${var.source_dir}/../build/containment.zip"
}

data "aws_iam_policy_document" "assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_cloudwatch_log_group" "containment" {
  #checkov:skip=CKV_AWS_158:CloudWatch Logs default encryption, a CMK only where the Landing Zone requires it
  #checkov:skip=CKV_AWS_338:Retention is set per environment, incident evidence itself is kept in S3
  for_each          = local.families
  name              = "/aws/lambda/${var.name}-contain-${each.key}"
  retention_in_days = var.log_retention_days
}

resource "aws_iam_role" "containment" {
  for_each           = local.families
  name               = "${var.name}-contain-${each.key}"
  assume_role_policy = data.aws_iam_policy_document.assume.json
}

data "aws_iam_policy_document" "base" {
  for_each = local.families

  statement {
    sid       = "IncidentRecord"
    actions   = ["dynamodb:GetItem", "dynamodb:UpdateItem"]
    resources = [var.table_arn]
  }

  statement {
    sid       = "Logs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.containment[each.key].arn}:*"]
  }
}

data "aws_iam_policy_document" "ec2" {
  #checkov:skip=CKV_AWS_356:EC2 Describe actions do not support resource-level permissions
  #checkov:skip=CKV_AWS_111:Write actions are limited to EC2 resources of this account and Region
  source_policy_documents = [data.aws_iam_policy_document.base["ec2"].json]

  statement {
    sid       = "Describe"
    actions   = ["ec2:DescribeInstances", "ec2:DescribeSecurityGroups"]
    resources = ["*"]
  }

  statement {
    sid     = "IsolateAndSnapshot"
    actions = ["ec2:ModifyNetworkInterfaceAttribute", "ec2:CreateSnapshot", "ec2:CreateSecurityGroup"]
    resources = [
      "${local.ec2_arn}:network-interface/*",
      "${local.ec2_arn}:security-group/*",
      "${local.ec2_arn}:instance/*",
      "${local.ec2_arn}:volume/*",
      "${local.ec2_arn}:vpc/*",
      "arn:aws:ec2:${var.region}::snapshot/*",
    ]
  }

  statement {
    sid     = "TagEvidence"
    actions = ["ec2:CreateTags"]
    resources = [
      "${local.ec2_arn}:instance/*",
      "${local.ec2_arn}:security-group/*",
      "arn:aws:ec2:${var.region}::snapshot/*",
    ]
  }

  statement {
    sid       = "EmptyOnlyTheQuarantineGroup"
    actions   = ["ec2:RevokeSecurityGroupEgress"]
    resources = ["${local.ec2_arn}:security-group/*"]

    condition {
      test     = "StringEquals"
      variable = "aws:ResourceTag/Purpose"
      values   = ["ir-quarantine"]
    }
  }
}

data "aws_iam_policy_document" "iam" {
  source_policy_documents = [data.aws_iam_policy_document.base["iam"].json]

  statement {
    sid       = "AccessKeys"
    actions   = ["iam:ListAccessKeys", "iam:UpdateAccessKey"]
    resources = ["arn:aws:iam::${var.account_id}:user/*"]
  }

  statement {
    sid       = "ListRolePolicies"
    actions   = ["iam:ListAttachedRolePolicies"]
    resources = ["arn:aws:iam::${var.account_id}:role/*"]
  }

  # The only policy this function can attach or detach is AWSDenyAll, so it cannot grant anything
  statement {
    sid       = "QuarantineRole"
    actions   = ["iam:AttachRolePolicy", "iam:DetachRolePolicy"]
    resources = ["arn:aws:iam::${var.account_id}:role/*"]

    condition {
      test     = "ArnEquals"
      variable = "iam:PolicyARN"
      values   = ["arn:aws:iam::aws:policy/AWSDenyAll"]
    }
  }

  statement {
    sid       = "NeverProtectedRoles"
    effect    = "Deny"
    actions   = ["iam:AttachRolePolicy", "iam:DetachRolePolicy"]
    resources = concat(local.protected_role_arns, ["arn:aws:iam::${var.account_id}:role/${var.name}-*"])
  }
}

data "aws_iam_policy_document" "s3" {
  #checkov:skip=CKV_AWS_356:The bucket to protect is only known when a finding arrives
  #checkov:skip=CKV_AWS_111:Limited to the public access block setting of a bucket
  source_policy_documents = [data.aws_iam_policy_document.base["s3"].json]

  statement {
    sid = "PublicAccessBlock"
    actions = ["s3:GetBucketPublicAccessBlock",
      "s3:PutBucketPublicAccessBlock",
      "s3:DeleteBucketPublicAccessBlock"
    ]
    resources = ["arn:aws:s3:::*"]

    condition {
      test     = "StringEquals"
      variable = "s3:ResourceAccount"
      values   = [var.account_id]
    }
  }
}

resource "aws_iam_role_policy" "containment" {
  for_each = local.families
  name     = "contain"
  role     = aws_iam_role.containment[each.key].id
  policy = {
    ec2 = data.aws_iam_policy_document.ec2.json
    iam = data.aws_iam_policy_document.iam.json
    s3  = data.aws_iam_policy_document.s3.json
  }[each.key]
}

resource "aws_lambda_function" "containment" {
  #checkov:skip=CKV_AWS_115:Runs only when the workflow or a responder calls it, so no concurrency is reserved
  #checkov:skip=CKV_AWS_116:Invoked synchronously, the caller receives the error
  #checkov:skip=CKV_AWS_117:Calls AWS APIs only and the Landing Zone has no NAT or interface endpoints
  #checkov:skip=CKV_AWS_50:CloudTrail and the workflow history already record each call
  #checkov:skip=CKV_AWS_272:Code signing is on the roadmap
  #checkov:skip=CKV_AWS_173:Environment variables hold names only
  for_each         = local.families
  function_name    = "${var.name}-contain-${each.key}"
  role             = aws_iam_role.containment[each.key].arn
  runtime          = "python3.13"
  handler          = "handler.handler"
  filename         = data.archive_file.containment.output_path
  source_code_hash = data.archive_file.containment.output_base64sha256
  timeout          = 120
  memory_size      = 256

  environment {
    variables = {
      FAMILY            = each.key
      NAME_PREFIX       = var.name
      TABLE_NAME        = var.table_name
      PROTECTED_ROLES   = jsonencode(var.protected_role_names)
      PROTECTED_USERS   = jsonencode(var.protected_user_names)
      PROTECTED_BUCKETS = jsonencode(var.protected_buckets)
    }
  }

  depends_on = [aws_cloudwatch_log_group.containment, aws_iam_role_policy.containment]
}
