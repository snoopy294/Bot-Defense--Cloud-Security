# CLOUDFRONT-scope Web ACLs must be created in us-east-1 — the dev
# environment's pinned default region (infra/envs/dev/variables.tf), so no
# separate provider alias is needed here.
resource "aws_wafv2_web_acl" "app" {
  name        = "botdef-waf-${var.environment}"
  description = "Edge WAF for the drop app CloudFront distribution."
  scope       = "CLOUDFRONT"

  default_action {
    allow {}
  }

  # Managed rule groups: pre-tuned by AWS, deployed straight to Block (see
  # docs/superpowers/specs/2026-08-31-phase-3-waf-design.md "Baseline managed
  # rule groups"). No AWSManagedRulesBotControlRuleSet — it bills a recurring
  # cash charge outside this lab's free-tier guarantee.
  rule {
    name     = "aws-common-rule-set"
    priority = 0

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesCommonRuleSet"
        vendor_name = "AWS"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "botdef-common-rule-set"
      sampled_requests_enabled   = false
    }
  }

  rule {
    name     = "aws-known-bad-inputs"
    priority = 1

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesKnownBadInputsRuleSet"
        vendor_name = "AWS"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "botdef-known-bad-inputs"
      sampled_requests_enabled   = false
    }
  }

  rule {
    name     = "aws-ip-reputation"
    priority = 2

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesAmazonIpReputationList"
        vendor_name = "AWS"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "botdef-ip-reputation"
      sampled_requests_enabled   = false
    }
  }

  # Custom rules. Rules 3 and 4 toggle between Count (baseline condition) and
  # Block (enforced condition) via var.enforce_custom_rules; see
  # infra/envs/dev/conditions/*.tfvars and docs/experiment-runbook.md.
  #
  # Removed in the experiment rework:
  #   missing-user-agent — the adversary always sends a User-Agent, and the
  #   managed Common Rule Set (priority 0) probably already covers requests
  #   without one, so the rule could never fire in this lab.

  # A request to /cart or /checkout without a session_id cookie. The authorizer
  # mints a session on the same request, so without this rule a bot that never
  # keeps cookies (or drops them) dodges every per-session control below and in
  # the app. Matches on the cookie *name* only; WAF logs redact cookie values.
  rule {
    name     = "protected-route-requires-session"
    priority = 3

    action {
      dynamic "block" {
        for_each = var.enforce_custom_rules ? [1] : []
        content {}
      }
      dynamic "count" {
        for_each = var.enforce_custom_rules ? [] : [1]
        content {}
      }
    }

    statement {
      and_statement {
        statement {
          or_statement {
            statement {
              byte_match_statement {
                search_string         = "/cart"
                positional_constraint = "STARTS_WITH"

                field_to_match {
                  uri_path {}
                }

                text_transformation {
                  priority = 0
                  type     = "NONE"
                }
              }
            }
            statement {
              byte_match_statement {
                search_string         = "/checkout"
                positional_constraint = "STARTS_WITH"

                field_to_match {
                  uri_path {}
                }

                text_transformation {
                  priority = 0
                  type     = "NONE"
                }
              }
            }
          }
        }
        statement {
          not_statement {
            statement {
              byte_match_statement {
                search_string         = "session_id"
                positional_constraint = "EXACTLY"

                field_to_match {
                  cookies {
                    match_pattern {
                      included_cookies = ["session_id"]
                    }
                    match_scope       = "KEY"
                    oversize_handling = "NO_MATCH"
                  }
                }

                text_transformation {
                  priority = 0
                  type     = "NONE"
                }
              }
            }
          }
        }
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "botdef-protected-route-requires-session"
      sampled_requests_enabled   = false
    }
  }

  # Rate limit keyed on the session_id cookie. A request without the cookie
  # has no aggregation key and is not counted (AWS behavior) — the
  # requires-session rule above is what covers cookieless requests.
  rule {
    name     = "session-rate-limit"
    priority = 4

    action {
      dynamic "block" {
        for_each = var.enforce_custom_rules ? [1] : []
        content {}
      }
      dynamic "count" {
        for_each = var.enforce_custom_rules ? [] : [1]
        content {}
      }
    }

    statement {
      rate_based_statement {
        limit                 = var.session_rate_limit
        evaluation_window_sec = var.rate_window_seconds
        aggregate_key_type    = "CUSTOM_KEYS"

        custom_key {
          cookie {
            name = "session_id"

            text_transformation {
              priority = 0
              type     = "NONE"
            }
          }
        }
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "botdef-session-rate-limit"
      sampled_requests_enabled   = false
    }
  }

  # Per-IP backstop on /checkout, always Count: every actor in the lab shares
  # one IP, so blocking on IP would block humans and bots alike. Kept for
  # visibility (would-block counts in the WAF logs), never enforced here.
  rule {
    name     = "ip-rate-backstop"
    priority = 5

    action {
      count {}
    }

    statement {
      rate_based_statement {
        limit              = 300
        aggregate_key_type = "IP"

        scope_down_statement {
          byte_match_statement {
            search_string         = "/checkout"
            positional_constraint = "STARTS_WITH"

            field_to_match {
              uri_path {}
            }

            text_transformation {
              priority = 0
              type     = "NONE"
            }
          }
        }
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "botdef-ip-rate-backstop"
      sampled_requests_enabled   = false
    }
  }

  # Request sampling is off on every rule: sampled requests keep full headers and cookies
  # (including x-admin-token), bypassing the redaction in logging.tf. Metrics stay on.
  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "botdef-waf-${var.environment}"
    sampled_requests_enabled   = false
  }
}
