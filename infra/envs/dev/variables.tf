variable "region" {
  description = "AWS region for the dev environment. Keep us-east-1 for CloudFront/WAF compatibility."
  type        = string
  default     = "us-east-1"

  validation {
    condition     = var.region == "us-east-1"
    error_message = "region must be us-east-1: the Web ACL is CLOUDFRONT-scoped."
  }
}

variable "permissions_boundary_arn" {
  description = "ARN of the foundation root's permissions boundary (output boundary_policy_arn). Null builds arn:aws:iam::<account>:policy/botdef-permissions-boundary."
  type        = string
  default     = null

  validation {
    condition     = var.permissions_boundary_arn == null || can(regex("^arn:aws:iam::[0-9]{12}:policy/", var.permissions_boundary_arn))
    error_message = "permissions_boundary_arn must be an IAM policy ARN."
  }
}

variable "budget_alert_email" {
  description = "Email for the stack's delivery and 5xx alarms (SNS topic botdef-alerts-<env>)."
  type        = string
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
