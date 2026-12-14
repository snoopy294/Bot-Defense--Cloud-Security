# ---------------------------------------------------------------------------
# Dev environment root: the experiment stack (app, logging, WAF). CI or
# scripts/dev.ps1 applies it. The CI deploy role, the operator role, the
# permissions boundary and the budget live in the operator-only foundation
# root (infra/envs/foundation), so nothing here can change them.
# ---------------------------------------------------------------------------

data "aws_caller_identity" "current" {}

locals {
  # Every botdef-* role must carry the foundation's boundary (the deploy role's
  # iam:CreateRole condition requires it).
  permissions_boundary_arn = coalesce(
    var.permissions_boundary_arn,
    "arn:aws:iam::${data.aws_caller_identity.current.account_id}:policy/botdef-permissions-boundary",
  )
}

# The foundation root adopted these (infra/envs/foundation/imports.tf). Forget
# them here without destroying them; apply the foundation root first.
removed {
  from = module.github_oidc
  lifecycle {
    destroy = false
  }
}

removed {
  from = aws_iam_policy.boundary
  lifecycle {
    destroy = false
  }
}

removed {
  from = aws_budgets_budget.zero_spend
  lifecycle {
    destroy = false
  }
}

# ---------------------------------------------------------------------------
# Phase 1: the "drop" target app that later phases attack, log, and defend.
# ---------------------------------------------------------------------------
resource "random_password" "origin" {
  length  = 64
  special = false
}

module "app" {
  source                   = "../../modules/app"
  environment              = "dev"
  permissions_boundary_arn = local.permissions_boundary_arn
  origin_secret            = random_password.origin.result
  # New accounts have a total Lambda concurrency of 10, and AWS refuses any
  # reservation that leaves fewer than 10 unreserved, so use the shared pool.
  reserved_concurrency = -1

  max_reservations_per_session = var.max_reservations_per_session
  min_session_age_seconds      = var.min_session_age_seconds
}

# ---------------------------------------------------------------------------
# Phase 2: observability / SOC data plane — Firehose -> S3 -> Athena for both
# the app's structured logs and API Gateway access logs, correlated by
# request_id.
# ---------------------------------------------------------------------------
module "logging" {
  source                   = "../../modules/logging"
  environment              = "dev"
  permissions_boundary_arn = local.permissions_boundary_arn
  app_log_group_names      = module.app.app_log_group_names
  apigw_log_group_name     = module.app.access_log_group_name
  api_id                   = module.app.api_id
  waf_delivery_stream_name = module.waf.delivery_stream_name
  alert_email              = var.budget_alert_email
}

# ---------------------------------------------------------------------------
# Phase 3: cloud-native bot defense — CloudFront + WAF in front of the app's
# API Gateway, with WAF request logs flowing into the Phase 2 logs bucket.
# ---------------------------------------------------------------------------
module "waf" {
  source                   = "../../modules/waf"
  environment              = "dev"
  permissions_boundary_arn = local.permissions_boundary_arn
  api_domain_name          = module.app.api_domain_name
  logs_bucket_name         = module.logging.logs_bucket_name
  logs_bucket_arn          = module.logging.logs_bucket_arn
  glue_database            = module.logging.glue_database
  origin_secret            = random_password.origin.result

  enforce_custom_rules = var.enforce_custom_rules
  session_rate_limit   = var.session_rate_limit
  rate_window_seconds  = var.rate_window_seconds
}
