variable "environment" {
  description = "Environment name (e.g. dev), used only for tagging via the caller's default_tags."
  type        = string
}

variable "origin_secret" {
  description = "CloudFront origin authentication secret. Stored in encrypted Terraform state."
  type        = string
  sensitive   = true
}

variable "direct_lab_access" {
  description = "Explicit opt-in for the temporary lab without CloudFront; omit the origin header check."
  type        = bool
  default     = false
}

variable "log_retention_days" {
  type    = number
  default = 365
}

variable "enable_point_in_time_recovery" {
  type    = bool
  default = true
}

variable "reserved_concurrency" {
  description = "Per-function reserved concurrency; -1 uses the account pool for small new accounts."
  type        = number
  default     = 20
}

variable "api_rate_limit" {
  type    = number
  default = 10
}

variable "api_burst_limit" {
  type    = number
  default = 20
}

variable "admin_secret_param_name" {
  description = "SSM Parameter Store path for the admin secret. Terraform declares the name only — the value is put out-of-band (never in tfvars/state): aws ssm put-parameter --name <this> --type SecureString --value <secret>."
  type        = string
  default     = "/botdef/admin-secret"
}

variable "max_reservations_per_session" {
  description = "Per-session cap on successful cart reservations; 0 disables the cap."
  type        = number
  default     = 0

  validation {
    condition     = var.max_reservations_per_session >= 0 && var.max_reservations_per_session <= 100 && floor(var.max_reservations_per_session) == var.max_reservations_per_session
    error_message = "max_reservations_per_session must be a whole number between 0 and 100."
  }
}

variable "min_session_age_seconds" {
  description = "Minimum session age (seconds since the authorizer minted it) before POST /cart may reserve; 0 disables the check."
  type        = number
  default     = 0

  validation {
    condition     = var.min_session_age_seconds >= 0 && var.min_session_age_seconds <= 3600 && floor(var.min_session_age_seconds) == var.min_session_age_seconds
    error_message = "min_session_age_seconds must be a whole number between 0 and 3600."
  }
}

variable "permissions_boundary_arn" {
  description = "Optional IAM permissions boundary ARN applied to every role this module creates (required by the dev deploy role's iam:CreateRole condition)."
  type        = string
  default     = null
}
