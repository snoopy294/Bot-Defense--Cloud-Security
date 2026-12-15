# Phase 6: AI SOC analyst (IAM, guardrail, model access)

Foundation pieces for the analyst CLI (`soc/analyst`). Code: `infra/envs/foundation/analyst.tf`.

## The role: `botdef-analyst`

- Trust: only `arn:aws:iam::<acct>:role/botdef-operator` (no MFA condition of its own; the
  operator role already required MFA, and role chaining caps the session at 1 h).
- Carries the `botdef-permissions-boundary`. The boundary gained the analyst allow list
  (`analyst_allow`) as a source; Athena, Glue and S3 were already inside it through the deploy
  statements, so the only new boundary grants are `bedrock:InvokeModel` and `bedrock:ApplyGuardrail`.
- The boundary has **no region condition** (no `aws:RequestedRegion` anywhere in `infra/`), so
  cross-region inference needs no exemption.
- The operator role may `sts:AssumeRole` on it (statement `OperatorAssumeAnalyst` in
  `operator_extra`, which feeds both the operator policy and the boundary).
- The request-log bucket is SSE-S3 (AES256), so the role needs no KMS permission.

### Allow list

| Area | Actions | Resources | Why |
|---|---|---|---|
| Athena | StartQueryExecution, GetQueryExecution, GetQueryResults, GetWorkGroup | `workgroup/botdef-analytics-dev` | run and read live queries; GetWorkGroup because the engine validates workgroup settings |
| Glue | GetDatabase, GetTable, GetPartitions, GetPartition | catalog, `database/botdef_logs_dev`, `table/botdef_logs_dev/*` | query planning |
| S3 bucket | GetBucketLocation, ListBucket | `botdef-logs-dev-<acct>` | Athena prerequisites |
| S3 read | GetObject | `apigw/*`, `app/*`, `waf/*`, `athena-results/*` of that bucket | table data and own results (not `*-errors/`) |
| S3 write | PutObject, AbortMultipartUpload | `athena-results/*` only | workgroup `output_location` |
| Bedrock | InvokeModel (Converse uses it) | the inference-profile ARNs in `var.analyst_models` | model calls |
| Bedrock | InvokeModel | `arn:aws:bedrock:us-*::foundation-model/<model_id>`, only when `bedrock:InferenceProfileArn` matches a listed profile | the US profile routes to several US regions; the destination list could not be read, so any US region is allowed, but the model is unreachable except through the profile |
| Bedrock | ApplyGuardrail | the analyst guardrail ARN | scan tool results |

### Explicit deny

- `DenyAnalystWrites`: `wafv2:*`, `iam:*`, `lambda:*`, `dynamodb:*`, `s3:Delete*` on `*`.
- `DenyAllButAnalystAllowList`: a `NotAction` deny on `*` whose action list is exactly the allow
  list (both come from one `local.analyst_actions`, so they cannot drift). Every action outside
  the list is denied in every service, which closes bedrock verbs the allow list never names
  (Retrieve, Rerank, InvokeInlineAgent, InvokeModelWithResponseStream, CountTokens, bedrock-agentcore, ...)
  including ones AWS adds later. It does not block Athena or S3, because those actions are in the list.
- The boundary's `DenyFoundationRoleChanges` also covers `botdef-analyst`: it matches `botdef-*`, so
  without that the CI deploy role and the operator could otherwise rewrite its policy or trust.

## Guardrail

`aws_bedrock_guardrail.analyst` (+ `aws_bedrock_guardrail_version.analyst`): content filter
`PROMPT_ATTACK`, input strength HIGH, output NONE (the filter only inspects input). It lives in
foundation: no standing cost, and the role needs a stable ARN. Outputs: `analyst_role_arn`,
`guardrail_id`, `guardrail_version`.

## Model choice and fallback

- Primary: Claude Sonnet 5.5. Profile `us.anthropic.claude-sonnet-5-5`, model
  `anthropic.claude-sonnet-5-5` (from the AWS model card; bare-model in-region only in
  eu-west-2, so us-east-1 uses the US profile).
- Fallback: Amazon Nova Pro, profile `us.amazon.nova-pro-v1:0`.
- Both are the defaults of `var.analyst_models` (list of `{profile_id, model_id}`); change them in
  `terraform.tfvars` and add the same profile id to `soc/analyst/pricing.json`.
- Prices in `pricing.json` are **null on purpose** (the CLI refuses to run until filled; not
  invented). Guardrail price is also left null: the lead is $0.15 per 1,000 text units (1 unit =
  up to 1,000 characters), UNVERIFIED.

## Owner checkpoints

Use an admin credential for foundation (`docs/phase-0-foundation.md` section 2b; the operator
profile cannot read the foundation state, the plan was refused with a 403 on the state object).

1. **Anthropic use-case form / model access.** Bedrock console (us-east-1) -> Model access (or the
   model's first-use form) -> Anthropic Claude Sonnet 5.5 -> submit the use-case form. A first
   marketplace-billed Anthropic call may need `aws-marketplace:Subscribe` / `ViewSubscriptions`
   on the caller; the analyst role deliberately lacks them, so do the enablement and first call as
   admin.
2. **Apply foundation** (admin; never the operator profile):
   `./scripts/dev.ps1 -Root foundation -Action plan -Profile <admin profile>`, review (expect add:
   role, role policy, guardrail, guardrail version; in place: boundary, operator role policy),
   then `-Action apply`.
3. **IAM simulation**, then paste the output under "Simulation output". PowerShell (set `$A`
   to the account id and `$R` to `analyst_role_arn`):
   ```powershell
   $A = "<acct>"; $R = "<analyst_role_arn>"
   $wg = "arn:aws:athena:us-east-1:$A`:workgroup/botdef-analytics-dev"
   $bk = "arn:aws:s3:::botdef-logs-dev-$A"
   $pr = "arn:aws:bedrock:us-east-1:$A`:inference-profile/us.anthropic.claude-sonnet-5-5"
   $fm = "arn:aws:bedrock:us-east-2::foundation-model/anthropic.claude-sonnet-5-5"
   $sim = { param($act, $res, $ctx) $a = @("iam","simulate-principal-policy","--policy-source-arn",$R,"--action-names",$act,"--resource-arns",$res,"--query","EvaluationResults[0].EvalDecision","--output","text"); if ($ctx) { $a += @("--context-entries",$ctx) }; "$act -> " + (aws @a) }
   & $sim wafv2:UpdateWebACL "*"                    # explicitDeny
   & $sim athena:StartQueryExecution $wg            # allowed
   & $sim s3:DeleteObject "$bk/apigw/x"             # explicitDeny
   & $sim s3:PutObject "$bk/apigw/x"                # implicitDeny (writes only under athena-results/)
   & $sim s3:PutObject "$bk/athena-results/x"       # allowed
   & $sim bedrock:InvokeModel $pr                   # allowed
   & $sim bedrock:InvokeModel $fm                   # implicitDeny (no inference-profile context)
   & $sim bedrock:InvokeModel $fm "ContextKeyName=bedrock:InferenceProfileArn,ContextKeyValues=$pr,ContextKeyType=string"  # allowed
   & $sim bedrock:Retrieve "*"                      # explicitDeny
   ```
   bash equivalent for one check:
   `aws iam simulate-principal-policy --policy-source-arn <analyst_role_arn> --action-names athena:StartQueryExecution --resource-arns arn:aws:athena:us-east-1:<acct>:workgroup/botdef-analytics-dev --query 'EvaluationResults[0].EvalDecision' --output text`
   (The simulator may report the boundary as a separate decision; the effective decision is the
   one printed.)
4. **Tiny Converse call as the analyst role** (after step 1 is done):
   ```
   aws sts assume-role --profile botdef --role-arn <analyst_role_arn> --role-session-name credit-check
   # export the returned AccessKeyId / SecretAccessKey / SessionToken, then:
   aws bedrock-runtime converse --region us-east-1 --model-id us.anthropic.claude-sonnet-5-5 \
     --messages '[{"role":"user","content":[{"text":"ping"}]}]' --inference-config maxTokens=20
   ```
   Record the timestamp and token counts.
5. **Credit check, about 24 h later:** Cost Explorer grouped by Service and Record type (or the
   bill): was the charge offset by credits, or billed as AWS Marketplace (Anthropic)? If not
   covered, decide between a small charge under the $10 cap or switching `--model-id` to the Nova
   fallback. Task 12's Bedrock runs wait for this answer.
6. Fill `soc/analyst/pricing.json` from https://aws.amazon.com/bedrock/pricing/ (US East,
   on-demand).

## Simulation output

(Paste after step 3.)
