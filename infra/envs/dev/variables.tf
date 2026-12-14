variable "region" {
  description = "AWS region for the dev environment. Keep us-east-1 for CloudFront/WAF compatibility."
  type        = string
  default     = "us-east-1"

  validation {
    condition     = var.region == "us-east-1"
    error_message = "region must be us-east-1: the Web ACL is CLOUDFRONT-scoped."
  }
}

variable "github_repo" {
  description = "GitHub repo in 'owner/name' form that CI deploys from."
  type        = string
}

variable "budget_alert_email" {
  description = "Email to notify if any spend appears (defense-in-depth on the free plan)."
  type        = string
}

variable "state_kms_key_arn" {
  description = "Bootstrap state KMS key ARN, used to grant the deploy role access to encrypted state."
  type        = string
  validation {
    condition     = can(regex("^arn:aws:kms:us-east-1:[0-9]{12}:key/", var.state_kms_key_arn))
    error_message = "Use the bootstrap state KMS key ARN in us-east-1."
  }
}

variable "github_oidc_sub_repo" {
  description = "Repo portion of the GitHub OIDC sub claim if the repo uses immutable subjects ('owner@OWNER_ID/name@REPO_ID'; see `gh api repos/OWNER/REPO/actions/oidc/customization/sub`). Null uses github_repo."
  type        = string
  default     = null
}

variable "max_reservations_per_session" {
  description = "Per-session cap on successful cart reservations; 0 disables it. Set per experiment condition (conditions/*.tfvars); no default, so every plan names a condition."
  type        = number

  validation {
    condition     = var.max_reservations_per_session >= 0 && var.max_reservations_per_session <= 100 && floor(var.max_reservations_per_session) == var.max_reservations_per_session
    error_message = "max_reservations_per_session must be a whole number between 0 and 100."
  }
}

variable "min_session_age_seconds" {
  description = "Minimum session age before POST /cart may reserve; 0 disables it. Set per experiment condition (conditions/*.tfvars); no default, so every plan names a condition."
  type        = number

  validation {
    condition     = var.min_session_age_seconds >= 0 && var.min_session_age_seconds <= 3600 && floor(var.min_session_age_seconds) == var.min_session_age_seconds
    error_message = "min_session_age_seconds must be a whole number between 0 and 3600."
  }
}

variable "enforce_custom_rules" {
  description = "Experiment condition: Block (true) or Count (false) for the protected-route-requires-session and session-rate-limit rules. The ip-rate-backstop rule always counts. No default: pass -var-file=conditions/<condition>.tfvars."
  type        = bool
}

variable "session_rate_limit" {
  description = "Requests per session_id cookie per rate_window_seconds before session-rate-limit matches."
  type        = number
  default     = 30

  validation {
    condition     = var.session_rate_limit >= 10 && floor(var.session_rate_limit) == var.session_rate_limit
    error_message = "session_rate_limit must be a whole number of at least 10 (the AWS WAF minimum)."
  }
}

variable "rate_window_seconds" {
  description = "Evaluation window for session-rate-limit, in seconds."
  type        = number
  default     = 60

  validation {
    condition     = contains([60, 120, 300, 600], var.rate_window_seconds)
    error_message = "rate_window_seconds must be one of 60, 120, 300, 600."
  }
}
