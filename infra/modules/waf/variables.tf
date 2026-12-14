variable "environment" {
  description = "Environment name (e.g. dev), used only for tagging via the caller's default_tags and in resource names."
  type        = string
}

variable "origin_secret" {
  description = "Secret sent only from CloudFront to the app authorizer."
  type        = string
  sensitive   = true
}

variable "api_domain_name" {
  description = "Bare hostname of the app's API Gateway invoke URL (module.app.api_domain_name), used as the CloudFront origin domain."
  type        = string
}

variable "logs_bucket_name" {
  description = "Name of the Phase 2 logs bucket (module.logging.logs_bucket_name), used as the WAF log Firehose destination and Glue table location."
  type        = string
}

variable "logs_bucket_arn" {
  description = "ARN of the Phase 2 logs bucket (module.logging.logs_bucket_arn), used to scope the WAF Firehose delivery IAM policy."
  type        = string
}

variable "glue_database" {
  description = "Name of the Phase 2 Glue Catalog database (module.logging.glue_database), used as the parent database for the new waf_logs table."
  type        = string
}

variable "permissions_boundary_arn" {
  description = "Optional IAM permissions boundary ARN applied to every role this module creates (required by the dev deploy role's iam:CreateRole condition)."
  type        = string
  default     = null
}

variable "enforce_custom_rules" {
  description = "Block (true) or Count (false) for the protected-route-requires-session and session-rate-limit rules. The ip-rate-backstop rule always counts."
  type        = bool
  default     = false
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
