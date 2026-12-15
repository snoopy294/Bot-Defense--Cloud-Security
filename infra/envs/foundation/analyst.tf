# ---------------------------------------------------------------------------
# AI SOC analyst role (docs/phase-6-ai-soc.md). Read-only on the request logs
# through Athena, plus Bedrock Converse behind a prompt-attack guardrail. It can
# change nothing: no WAF, IAM, Lambda or DynamoDB write, and no S3 delete. Only
# the botdef-operator role can assume it, and it carries the same permissions
# boundary as every botdef-* role. The boundary has no region condition, so the
# cross-region Bedrock calls below need no exemption.
# ---------------------------------------------------------------------------
locals {
  # The single source of the analyst's allowed actions: the allow statements use the groups, and the
  # NotAction deny below flattens all of them, so allow and deny cannot drift apart.
  analyst_actions = {
    athena        = ["athena:StartQueryExecution", "athena:GetQueryExecution", "athena:GetQueryResults", "athena:GetWorkGroup", "athena:StopQueryExecution"]
    glue_read     = ["glue:GetDatabase", "glue:GetTable", "glue:GetPartitions", "glue:GetPartition"]
    bucket        = ["s3:GetBucketLocation", "s3:ListBucket"]
    read_logs     = ["s3:GetObject"]
    write_results = ["s3:PutObject", "s3:AbortMultipartUpload"]
    invoke        = ["bedrock:InvokeModel"]
    guardrail     = ["bedrock:ApplyGuardrail"]
  }

  analyst_role_name = "botdef-analyst"
  analyst_role_arn  = "arn:aws:iam::${local.account_id}:role/${local.analyst_role_name}"

  analyst_workgroup_arn = "arn:aws:athena:${var.region}:${local.account_id}:workgroup/botdef-analytics-dev"
  analyst_logs_bucket   = "arn:aws:s3:::botdef-logs-dev-${local.account_id}"

  analyst_profile_arns = [
    for m in var.analyst_models : "arn:aws:bedrock:${var.region}:${local.account_id}:inference-profile/${m.profile_id}"
  ]
  # A US profile routes to several US regions, and the destination list could not be read
  # (no bedrock:List*/Get* for the operator), so the model ARN allows any US region.
  analyst_model_arns = [for m in var.analyst_models : "arn:aws:bedrock:us-*::foundation-model/${m.model_id}"]
}

resource "aws_bedrock_guardrail" "analyst" {
  name                      = "botdef-analyst-prompt-attack"
  description               = "Blocks prompt-injection attempts in text the analyst reads from request logs."
  blocked_input_messaging   = "Input blocked: possible prompt attack."
  blocked_outputs_messaging = "Output blocked."

  content_policy_config {
    filters_config {
      type            = "PROMPT_ATTACK"
      input_strength  = "HIGH"
      output_strength = "NONE" # the PROMPT_ATTACK filter only inspects inputs
    }
  }
}

resource "aws_bedrock_guardrail_version" "analyst" {
  guardrail_arn = aws_bedrock_guardrail.analyst.guardrail_arn
  description   = "Initial PROMPT_ATTACK HIGH."
}

# Allow list. Also a boundary source, or the boundary would silently deny the Bedrock calls
# (everything else here is already inside the deploy statements).
data "aws_iam_policy_document" "analyst_allow" {
  statement {
    sid = "AnalystAthenaQueries"
    # GetWorkGroup: the engine validates the workgroup's result and scan settings.
    # StopQueryExecution: experiment/athena.py cancels a query that hits its deadline.
    actions   = local.analyst_actions.athena
    resources = [local.analyst_workgroup_arn]
  }

  # Schema lookups for the query plan. Partition projection needs no GetPartitions rows, but the
  # engine still calls it; GetPartition is the single-partition form.
  statement {
    sid     = "AnalystGlueRead"
    actions = local.analyst_actions.glue_read
    resources = [
      "arn:aws:glue:${var.region}:${local.account_id}:catalog",
      "arn:aws:glue:${var.region}:${local.account_id}:database/botdef_logs_dev",
      "arn:aws:glue:${var.region}:${local.account_id}:table/botdef_logs_dev/*",
    ]
  }

  # Bucket-level calls Athena makes before it reads or writes. The logs bucket is SSE-S3
  # (AES256), so no KMS grant is needed.
  statement {
    sid       = "AnalystLogsBucket"
    actions   = local.analyst_actions.bucket
    resources = [local.analyst_logs_bucket]
  }

  # The three table locations (glue.tf / waf logging.tf). Not the *-errors prefixes.
  statement {
    sid     = "AnalystReadLogs"
    actions = local.analyst_actions.read_logs
    resources = [
      "${local.analyst_logs_bucket}/apigw/*",
      "${local.analyst_logs_bucket}/app/*",
      "${local.analyst_logs_bucket}/waf/*",
      "${local.analyst_logs_bucket}/athena-results/*",
    ]
  }

  # The workgroup's output_location, nothing else.
  statement {
    sid       = "AnalystWriteResults"
    actions   = local.analyst_actions.write_results
    resources = ["${local.analyst_logs_bucket}/athena-results/*"]
  }

  # Converse authorizes as bedrock:InvokeModel. Through the profile ...
  statement {
    sid       = "AnalystInvokeViaProfile"
    actions   = local.analyst_actions.invoke
    resources = local.analyst_profile_arns
  }

  # ... and on the underlying model in the profile's US regions, but only when the call arrived
  # through one of those profiles, so the model cannot be called directly.
  statement {
    sid       = "AnalystInvokeModelOnlyViaProfile"
    actions   = local.analyst_actions.invoke
    resources = local.analyst_model_arns
    condition {
      test     = "ArnLike"
      variable = "bedrock:InferenceProfileArn"
      values   = local.analyst_profile_arns
    }
  }

  statement {
    sid       = "AnalystApplyGuardrail"
    actions   = local.analyst_actions.guardrail
    resources = [aws_bedrock_guardrail.analyst.guardrail_arn]
  }
}

data "aws_iam_policy_document" "analyst_permissions" {
  source_policy_documents = [data.aws_iam_policy_document.analyst_allow.json]

  # Named denies: the allow list grants none of these, and an explicit deny survives any later
  # widening of it.
  statement {
    sid       = "DenyAnalystWrites"
    effect    = "Deny"
    actions   = ["wafv2:*", "iam:*", "lambda:*", "dynamodb:*", "s3:Delete*"]
    resources = ["*"]
  }

  # Everything the allow list does not name is denied in every service, including bedrock verbs
  # that do not exist yet (Retrieve, Rerank, InvokeInlineAgent, bedrock-agentcore:*, ...).
  statement {
    sid         = "DenyAllButAnalystAllowList"
    effect      = "Deny"
    not_actions = flatten(values(local.analyst_actions))
    resources   = ["*"]
  }
}

data "aws_iam_policy_document" "analyst_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = [local.operator_role_arn]
    }
  }
}

resource "aws_iam_role" "analyst" {
  name                 = local.analyst_role_name
  description          = "Assumed by botdef-operator to run the AI SOC analyst: read request logs via Athena, call Bedrock behind a guardrail."
  assume_role_policy   = data.aws_iam_policy_document.analyst_trust.json
  permissions_boundary = aws_iam_policy.boundary.arn
  max_session_duration = 3600
}

resource "aws_iam_role_policy" "analyst" {
  name   = "${local.analyst_role_name}-permissions"
  role   = aws_iam_role.analyst.id
  policy = data.aws_iam_policy_document.analyst_permissions.json
}
