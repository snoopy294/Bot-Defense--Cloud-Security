variable "region" {
  description = "AWS region. Keep us-east-1: the CLOUDFRONT-scoped Web ACL and the deploy policy's ARNs assume it."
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

variable "github_oidc_sub_repo" {
  description = "Repo portion of the GitHub OIDC sub claim if the repo uses immutable subjects ('owner@OWNER_ID/name@REPO_ID'; see `gh api repos/OWNER/REPO/actions/oidc/customization/sub`). Null uses github_repo."
  type        = string
  default     = null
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

variable "analyst_models" {
  description = <<-EOT
    Bedrock models the AI SOC analyst role may call (docs/phase-6-ai-soc.md). Each entry is a
    US geo inference profile and the foundation model behind it; the role may invoke the profile,
    and the model only when reached through that profile. Change these to switch models without
    code edits (and add the same profile id to soc/analyst/pricing.json).
  EOT
  type = list(object({
    profile_id = string
    model_id   = string
  }))
  default = [
    { profile_id = "us.anthropic.claude-sonnet-5-5", model_id = "anthropic.claude-sonnet-5-5" },
    { profile_id = "us.amazon.nova-pro-v1:0", model_id = "amazon.nova-pro-v1:0" },
  ]
}
