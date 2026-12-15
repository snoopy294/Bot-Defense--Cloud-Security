# ---------------------------------------------------------------------------
# Local operator access. A person runs the dev root and the live experiment as
# the IAM user botdef-operator, whose only power is to assume the
# botdef-operator role, instead of as the account root user. The role carries
# the same permissions boundary as the CI deploy role, so it can never exceed
# it, and the boundary denies it any change to itself. This root (the boundary,
# the deploy role, this file) still needs an admin, exactly as before.
#
# The user's console password and MFA device are set by an admin in the
# console, never in Terraform, so no secret reaches the state file.
# ---------------------------------------------------------------------------
locals {
  operator_name     = "botdef-operator"
  operator_role_arn = "arn:aws:iam::${local.account_id}:role/${local.operator_name}"
  operator_user_arn = "arn:aws:iam::${local.account_id}:user/${local.operator_name}"
}

# What the operator needs beyond the deploy and workload statements: account-wide
# reads for the teardown checks. Also a boundary source, or the boundary would
# silently deny them.
data "aws_iam_policy_document" "operator_extra" {
  statement {
    sid       = "OperatorTeardownChecks"
    actions   = ["lambda:ListFunctions", "tag:GetResources", "ec2:DescribeRegions"]
    resources = ["*"]
  }

  # The AI SOC analyst role (analyst.tf). Here, not in the operator policy alone, because the
  # boundary caps the operator role and must allow the call too.
  statement {
    sid       = "OperatorAssumeAnalyst"
    actions   = ["sts:AssumeRole"]
    resources = [local.analyst_role_arn]
  }
}

#trivy:ignore:AWS-0345 s3:* is inherited from the deploy policy and resource-scoped to botdef-logs-* buckets only.
data "aws_iam_policy_document" "operator" {
  source_policy_documents = [
    data.aws_iam_policy_document.deploy.json,
    data.aws_iam_policy_document.workload_runtime.json,
    data.aws_iam_policy_document.operator_extra.json,
  ]
}

resource "aws_iam_user" "operator" {
  #checkov:skip=CKV_AWS_273:Solo lab account with no IAM Identity Center; one MFA user whose only power is assuming the bounded operator role.
  name = local.operator_name
}

resource "aws_iam_user_policy_attachment" "operator_signin" {
  #checkov:skip=CKV_AWS_40:A single human operator; a group adds nothing for one user.
  user       = aws_iam_user.operator.name
  policy_arn = "arn:aws:iam::aws:policy/SignInLocalDevelopmentAccess" # aws login
}

data "aws_iam_policy_document" "operator_user" {
  statement {
    sid       = "AssumeOperatorRole"
    actions   = ["sts:AssumeRole"]
    resources = [local.operator_role_arn]
  }

  statement {
    sid       = "ChangeOwnPassword"
    actions   = ["iam:ChangePassword"]
    resources = [local.operator_user_arn]
  }

  statement {
    sid       = "ReadPasswordPolicy"
    actions   = ["iam:GetAccountPasswordPolicy"]
    resources = ["*"]
  }
}

resource "aws_iam_user_policy" "operator" {
  #checkov:skip=CKV_AWS_40:A single human operator; a group adds nothing for one user.
  name   = "${local.operator_name}-assume-role"
  user   = aws_iam_user.operator.name
  policy = data.aws_iam_policy_document.operator_user.json
}

data "aws_iam_policy_document" "operator_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = [aws_iam_user.operator.arn]
    }
    condition {
      test     = "Bool"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["true"]
    }
  }
}

resource "aws_iam_role" "operator" {
  name                 = local.operator_name
  description          = "Assumed by the botdef-operator user to run the dev root and the live experiment locally."
  assume_role_policy   = data.aws_iam_policy_document.operator_trust.json
  permissions_boundary = aws_iam_policy.boundary.arn
  # 12 h ceiling, but an aws login source makes this role chaining, which AWS caps at 1 h
  # per assume; the CLI re-assumes from the login session (docs/phase-0-foundation.md 2c).
  max_session_duration = 43200
}

resource "aws_iam_role_policy" "operator" {
  name   = "${local.operator_name}-permissions"
  role   = aws_iam_role.operator.id
  policy = data.aws_iam_policy_document.operator.json
}
