variable "environment" {
  description = "Environment name (e.g. dev), used only for tagging via the caller's default_tags."
  type        = string
}

variable "app_log_group_names" {
  description = "CloudWatch Logs group names for the app Lambda functions (module.app.app_log_group_names), subscribed into the app-logs Firehose stream."
  type        = list(string)
}

variable "apigw_log_group_name" {
  description = "CloudWatch Logs group name for API Gateway access logs (module.app.access_log_group_name), subscribed into the apigw-logs Firehose stream."
  type        = string
}

variable "permissions_boundary_arn" {
  description = "Optional IAM permissions boundary ARN applied to every role this module creates (required by the dev deploy role's iam:CreateRole condition)."
  type        = string
  default     = null
}

variable "alert_email" {
  description = "Email subscribed to the delivery-freshness and API 5xx alarms (confirm the subscription email once)."
  type        = string
}

variable "waf_delivery_stream_name" {
  description = "Name of the WAF log Firehose stream (module.waf.delivery_stream_name), watched for stale delivery."
  type        = string
}

variable "api_id" {
  description = "API Gateway HTTP API id (module.app.api_id), watched for 5xx bursts."
  type        = string
}
