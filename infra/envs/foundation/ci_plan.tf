# ---------------------------------------------------------------------------
# Read-only CI plan role. deploy-dev's plan job assumes it without a reviewer's
# approval; only the apply job uses the deploy role behind the protected `dev`
# environment.
#
# Effective permissions = ReadOnlyAccess ∩ the botdef boundary: the reads the
# deploy role could do, no writes. The plan runs with -lock=false, so it needs
# no lock file write. Explicit denies keep data the plan never needs out of
# reach: the SSM admin token, table items, and the request logs. The one allow
# beyond ReadOnlyAccess is kms:Decrypt on the state key.
# ---------------------------------------------------------------------------
locals {
  plan_role_name = "botdef-github-actions-plan"
  plan_role_arn  = "arn:aws:iam::${local.account_id}:role/${local.plan_role_name}"
}

data "aws_iam_policy_document" "plan_trust" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [module.github_oidc.oidc_provider_arn]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    # Jobs on main outside any environment (workflow_dispatch from main). Pull
    # requests and other branches get a different subject and are refused.
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:${coalesce(var.github_oidc_sub_repo, var.github_repo)}:ref:refs/heads/main"]
    }
  }
}

resource "aws_iam_role" "github_plan" {
  name                 = local.plan_role_name
  description          = "Assumed by GitHub Actions via OIDC to run read-only terraform plans of the dev root."
  assume_role_policy   = data.aws_iam_policy_document.plan_trust.json
  permissions_boundary = aws_iam_policy.boundary.arn
}

resource "aws_iam_role_policy_attachment" "github_plan_read_only" {
  role       = aws_iam_role.github_plan.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

data "aws_iam_policy_document" "plan_permissions" {
  # ReadOnlyAccess has no kms:Decrypt; the plan needs it for the encrypted state.
  statement {
    sid       = "ReadEncryptedState"
    actions   = ["kms:Decrypt", "kms:DescribeKey"]
    resources = [var.state_kms_key_arn]
  }

  statement {
    sid       = "NoAppSecrets"
    effect    = "Deny"
    actions   = ["ssm:GetParameter*", "secretsmanager:GetSecretValue"]
    resources = ["*"]
  }

  statement {
    sid       = "NoTableItems"
    effect    = "Deny"
    actions   = ["dynamodb:GetItem", "dynamodb:BatchGetItem", "dynamodb:Query", "dynamodb:Scan", "dynamodb:GetRecords"]
    resources = ["*"]
  }

  statement {
    sid       = "NoLogObjects"
    effect    = "Deny"
    actions   = ["s3:GetObject*"]
    resources = ["arn:aws:s3:::botdef-logs-*/*"]
  }

  statement {
    sid    = "NoLogContent"
    effect = "Deny"
    actions = [
      "logs:GetLogEvents", "logs:FilterLogEvents", "logs:StartQuery",
      "logs:GetQueryResults", "logs:StartLiveTail", "logs:Unmask",
    ]
    resources = ["*"]
  }

  # Read state, never write it (the boundary would allow dev state writes).
  statement {
    sid       = "NoStateWrites"
    effect    = "Deny"
    actions   = ["s3:PutObject", "s3:DeleteObject", "kms:Encrypt", "kms:GenerateDataKey"]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "github_plan" {
  name   = "${local.plan_role_name}-permissions"
  role   = aws_iam_role.github_plan.id
  policy = data.aws_iam_policy_document.plan_permissions.json
}
