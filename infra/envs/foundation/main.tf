# ---------------------------------------------------------------------------
# Foundation root: operator-only. Owns what CI must never change:
#   - the GitHub Actions OIDC provider and the CI deploy role
#   - the permissions boundary that caps every botdef-* role
#   - the local operator user and role (operator.tf)
#   - the zero-spend budget
# An admin applies this root locally. The deploy role can't write its state
# (envs/foundation/terraform.tfstate) and the boundary denies it every change
# to these resources, so a compromised CI run or a dev destroy can't touch them.
# ---------------------------------------------------------------------------

data "aws_caller_identity" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id

  deploy_role_name = "botdef-github-actions-deploy"
  deploy_role_arn  = "arn:aws:iam::${local.account_id}:role/${local.deploy_role_name}"

  # Built as a string (not aws_iam_policy.boundary.arn) so the policy documents
  # below can reference it without a dependency cycle.
  boundary_policy_name = "botdef-permissions-boundary"
  boundary_policy_arn  = "arn:aws:iam::${local.account_id}:policy/${local.boundary_policy_name}"

  project_roles_arn = "arn:aws:iam::${local.account_id}:role/botdef-*"

  # Bootstrap default: state_bucket_prefix = "botdef-tfstate".
  state_bucket_arn = "arn:aws:s3:::botdef-tfstate-${local.account_id}"
}

# ---------------------------------------------------------------------------
# CI deploy role permissions (identity policy): exactly what the dev root needs.
#
# Writes are scoped to botdef-* names wherever the service has a stable name to
# scope on. API Gateway and CloudFront stay on "*": API ids and distribution ids
# are random, so there is no name to scope on. A few account-level reads and the
# log-delivery calls behind HTTP API access logs only accept "*".
# ---------------------------------------------------------------------------
#trivy:ignore:AWS-0345 s3:* (statement ProjectBuckets) is resource-scoped to botdef-logs-* buckets only.
data "aws_iam_policy_document" "deploy" {
  #checkov:skip=CKV_AWS_111:Accepted — write access on "*" is limited to API Gateway/CloudFront (random ids) and the log-delivery calls HTTP API access logging requires; capped by the botdef permissions boundary.
  #checkov:skip=CKV_AWS_356:Accepted — same as above, plus account-level List/Describe reads.
  #checkov:skip=CKV_AWS_109:Accepted — logs:PutResourcePolicy on "*" (HTTP API access-log delivery needs it); IAM itself is boundary-capped and botdef-* scoped.

  # API ids and distribution ids are random: no name to scope on.
  statement {
    sid       = "ApiAndEdge"
    actions   = ["apigateway:*", "cloudfront:*"]
    resources = ["*"]
  }

  # Account-level reads that Terraform's refresh and create paths call.
  statement {
    sid = "AccountReads"
    actions = [
      "wafv2:List*", "wafv2:Get*", "wafv2:Describe*", "wafv2:CheckCapacity",
      "logs:DescribeLogGroups", "logs:DescribeResourcePolicies", "logs:ListLogDeliveries", "logs:GetLogDelivery",
      "athena:ListWorkGroups",
      "firehose:ListDeliveryStreams",
    ]
    resources = ["*"]
  }

  # HTTP API access logging to CloudWatch Logs: these calls take no resource ARN.
  statement {
    sid = "ApiAccessLogDelivery"
    actions = [
      "logs:CreateLogDelivery", "logs:UpdateLogDelivery", "logs:DeleteLogDelivery",
      "logs:PutResourcePolicy", "logs:DeleteResourcePolicy",
    ]
    resources = ["*"]
  }

  # Region is pinned to us-east-1 (variables.tf); the CLOUDFRONT-scoped Web ACL lives there.
  statement {
    sid     = "ProjectWebAcls"
    actions = ["wafv2:*"]
    resources = [
      "arn:aws:wafv2:us-east-1:${local.account_id}:global/*/botdef-*/*",
      # AWS managed rule groups the Web ACL references.
      "arn:aws:wafv2:us-east-1:*:global/managedruleset/*/*",
    ]
  }

  # /aws/lambda/botdef-*, /aws/firehose/botdef-*, and the API access-log group /botdef/*.
  statement {
    sid     = "ProjectLogGroups"
    actions = ["logs:*"]
    resources = [
      "arn:aws:logs:us-east-1:${local.account_id}:log-group:/aws/*botdef*",
      "arn:aws:logs:us-east-1:${local.account_id}:log-group:/aws/*botdef*:*",
      "arn:aws:logs:us-east-1:${local.account_id}:log-group:/botdef/*",
      "arn:aws:logs:us-east-1:${local.account_id}:log-group:/botdef/*:*",
    ]
  }

  statement {
    sid       = "ProjectWorkgroups"
    actions   = ["athena:*"]
    resources = ["arn:aws:athena:us-east-1:${local.account_id}:workgroup/botdef-*"]
  }

  # Athena schema catalog: database/table/partition management only (no dev
  # endpoints, jobs, or resource policies).
  statement {
    sid = "GlueCatalog"
    actions = [
      "glue:*Database", "glue:*Databases",
      "glue:*Table", "glue:*Tables", "glue:*TableVersion", "glue:*TableVersions",
      "glue:*Partition", "glue:*Partitions", "glue:GetPartitionIndexes",
      "glue:GetTags", "glue:TagResource", "glue:UntagResource",
    ]
    resources = [
      "arn:aws:glue:${var.region}:${local.account_id}:catalog",
      "arn:aws:glue:${var.region}:${local.account_id}:database/botdef_*",
      "arn:aws:glue:${var.region}:${local.account_id}:table/botdef_*/*",
    ]
  }

  statement {
    sid       = "ProjectBuckets"
    actions   = ["s3:*"]
    resources = ["arn:aws:s3:::botdef-logs-*", "arn:aws:s3:::botdef-logs-*/*"]
  }

  # Remote state: the dev state object and its S3 lock file only. The foundation
  # and bootstrap state stay out of reach, so CI can't rewrite what manages its
  # own role.
  statement {
    sid       = "StateBucketList"
    actions   = ["s3:ListBucket", "s3:GetBucketLocation"]
    resources = [local.state_bucket_arn]
  }

  statement {
    sid     = "StateObjects"
    actions = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"]
    resources = [
      "${local.state_bucket_arn}/envs/dev/terraform.tfstate",
      "${local.state_bucket_arn}/envs/dev/terraform.tfstate.tflock",
    ]
  }

  # App tables (and their indexes).
  statement {
    sid       = "ProjectTables"
    actions   = ["dynamodb:*"]
    resources = ["arn:aws:dynamodb:${var.region}:${local.account_id}:table/botdef-*"]
  }

  statement {
    sid       = "ProjectFunctions"
    actions   = ["lambda:*"]
    resources = ["arn:aws:lambda:${var.region}:${local.account_id}:function:botdef-*"]
  }

  statement {
    sid     = "ProjectDeliveryStreams"
    actions = ["firehose:*"]
    resources = [
      "arn:aws:firehose:${var.region}:${local.account_id}:deliverystream/botdef-*",
      "arn:aws:firehose:${var.region}:${local.account_id}:deliverystream/aws-waf-logs-botdef-*",
    ]
  }

  # Alerting (infra/modules/logging/alarms.tf): botdef-* topics and alarms only.
  statement {
    sid = "ProjectAlerting"
    actions = ["sns:*", "cloudwatch:PutMetricAlarm", "cloudwatch:DeleteAlarms", "cloudwatch:DescribeAlarms",
    "cloudwatch:ListTagsForResource", "cloudwatch:TagResource", "cloudwatch:UntagResource"]
    resources = [
      "arn:aws:sns:${var.region}:${local.account_id}:botdef-*",
      "arn:aws:cloudwatch:${var.region}:${local.account_id}:alarm:botdef-*",
    ]
  }

  # IAM is granted narrowly: only roles under this project's name prefix.
  # No AttachRolePolicy: every project role uses inline policies.
  statement {
    sid    = "ProjectIamRoles"
    effect = "Allow"
    actions = [
      "iam:DeleteRole", "iam:GetRole", "iam:TagRole", "iam:UntagRole",
      "iam:DetachRolePolicy",
      "iam:PutRolePolicy", "iam:DeleteRolePolicy", "iam:GetRolePolicy",
      "iam:UpdateAssumeRolePolicy", "iam:UpdateRole",
      "iam:ListRolePolicies", "iam:ListAttachedRolePolicies", "iam:ListInstanceProfilesForRole",
    ]
    resources = [local.project_roles_arn]
  }

  # Roles go only to the services the stack hands them to: Lambda functions,
  # Firehose delivery streams, and the CloudWatch Logs subscription filters.
  statement {
    sid       = "PassProjectRolesToStackServices"
    actions   = ["iam:PassRole"]
    resources = [local.project_roles_arn]
    condition {
      test     = "StringEquals"
      variable = "iam:PassedToService"
      values   = ["lambda.amazonaws.com", "firehose.amazonaws.com", "logs.amazonaws.com"]
    }
  }

  # New roles (and boundary changes on existing ones) must carry the boundary.
  statement {
    sid       = "CreateProjectRolesWithBoundary"
    actions   = ["iam:CreateRole", "iam:PutRolePermissionsBoundary"]
    resources = [local.project_roles_arn]
    condition {
      test     = "StringEquals"
      variable = "iam:PermissionsBoundary"
      values   = [local.boundary_policy_arn]
    }
  }

  statement {
    sid       = "EncryptedStateAccess"
    actions   = ["kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKey", "kms:DescribeKey"]
    resources = [var.state_kms_key_arn]
  }

  # WAF logging can create its delivery service-linked role on first deploy.
  statement {
    sid       = "WafLoggingServiceRole"
    actions   = ["iam:CreateServiceLinkedRole"]
    resources = ["arn:aws:iam::${local.account_id}:role/aws-service-role/wafv2.amazonaws.com/AWSServiceRoleForWAFV2Logging"]
    condition {
      test     = "StringEquals"
      variable = "iam:AWSServiceName"
      values   = ["wafv2.amazonaws.com"]
    }
  }
}

# Runtime needs of the workload roles (Lambda, Firehose, CWL subscription) that
# the deploy statements above don't already cover.
data "aws_iam_policy_document" "workload_runtime" {
  statement {
    sid       = "AppAdminSecretRead"
    actions   = ["ssm:GetParameter"]
    resources = ["arn:aws:ssm:${var.region}:${local.account_id}:parameter/botdef/*"]
  }

  statement {
    sid       = "AppAdminSecretDecrypt"
    actions   = ["kms:Decrypt"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["ssm.${var.region}.amazonaws.com"]
    }
  }
}

# ---------------------------------------------------------------------------
# Permissions boundary: the ceiling for the deploy role, the operator role and
# every botdef-* role CI creates. Allows = deploy + workload + operator needs;
# explicit denies close the self-escalation paths (any change to the foundation
# roles, the boundary or the OIDC provider; unbounded roles).
# ---------------------------------------------------------------------------
#trivy:ignore:AWS-0345 s3:* is inherited from the deploy policy and resource-scoped to botdef-logs-* buckets only.
data "aws_iam_policy_document" "boundary" {
  source_policy_documents = [
    data.aws_iam_policy_document.deploy.json,
    data.aws_iam_policy_document.workload_runtime.json,
    data.aws_iam_policy_document.operator_extra.json,
    data.aws_iam_policy_document.analyst_allow.json,
  ]

  statement {
    sid    = "DenyBoundaryPolicyChanges"
    effect = "Deny"
    actions = [
      "iam:CreatePolicy", "iam:CreatePolicyVersion", "iam:DeletePolicy", "iam:DeletePolicyVersion",
      "iam:SetDefaultPolicyVersion", "iam:TagPolicy", "iam:UntagPolicy",
    ]
    resources = [local.boundary_policy_arn]
  }

  # The foundation roles (including the analyst role, which matches botdef-*) are admin-applied only: no bounded role may read,
  # pass, change or delete them.
  statement {
    sid       = "DenyFoundationRoleChanges"
    effect    = "Deny"
    actions   = ["iam:*"]
    resources = [local.deploy_role_arn, local.operator_role_arn, local.plan_role_arn, local.analyst_role_arn]
  }

  statement {
    sid       = "DenyOidcProviderChanges"
    effect    = "Deny"
    actions   = ["iam:*OpenIDConnectProvider*"]
    resources = ["*"]
  }

  statement {
    sid       = "DenyBoundaryRemoval"
    effect    = "Deny"
    actions   = ["iam:DeleteRolePermissionsBoundary"]
    resources = [local.project_roles_arn]
  }

  statement {
    sid       = "DenyRolesWithoutThisBoundary"
    effect    = "Deny"
    actions   = ["iam:CreateRole", "iam:PutRolePermissionsBoundary"]
    resources = ["*"]
    condition {
      test     = "StringNotEquals"
      variable = "iam:PermissionsBoundary"
      values   = [local.boundary_policy_arn]
    }
  }
}

resource "aws_iam_policy" "boundary" {
  name        = local.boundary_policy_name
  description = "Permissions boundary for the CI deploy role and all botdef-* roles it creates."
  policy      = data.aws_iam_policy_document.boundary.json
}

module "github_oidc" {
  source          = "../../modules/iam-oidc"
  github_repo     = var.github_repo
  role_name       = local.deploy_role_name
  github_sub_repo = var.github_oidc_sub_repo
  # Only jobs in the protected `dev` environment (reviewer approval, main only) get
  # credentials; the old ref:refs/heads/main subject is no longer trusted.
  allowed_refs             = ["environment:dev"]
  permissions_policy_json  = data.aws_iam_policy_document.deploy.json
  permissions_boundary_arn = aws_iam_policy.boundary.arn
}

# ---------------------------------------------------------------------------
# Cost guardrail: alert if monthly spend exceeds $1. On the free account plan
# this should never fire, but it is defense-in-depth and a good habit to show.
# ---------------------------------------------------------------------------
resource "aws_budgets_budget" "zero_spend" {
  name         = "botdef-zero-spend-guard"
  budget_type  = "COST"
  limit_amount = "1.0"
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 1
    threshold_type             = "ABSOLUTE_VALUE"
    notification_type          = "ACTUAL"
    subscriber_email_addresses = [var.budget_alert_email]
  }
}
