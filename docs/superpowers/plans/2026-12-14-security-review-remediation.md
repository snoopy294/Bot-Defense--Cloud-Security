# Security Review Remediation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Resolve the verified findings F1–F18 of the 2026-12-13 engineering review, fixing what is a real defect and recording a reasoned deferral for what is not worth building in a lab.

**Architecture:** Fixes land on a new branch `fix/review-2026-12-13` cut from `main` after PR #17 merges (F3's log redaction and F6/F7's code only exist on the feature branch). Terraform guards follow the existing static-test pattern in `scripts/tests/test_infra_static.py` (regex over `.tf` text); Python fixes follow TDD in each package's `tests/`. IAM, bootstrap and GitHub-settings changes are applied by the operator locally, because the boundary denies CI by design.

**Tech Stack:** Terraform 1.14.7 (CI pin), AWS provider 5.100, Python 3.12, pytest + moto, GitHub Actions, `gh` CLI.

**Spec:** `docs/security-review-2026-12-13/Review.md` §4 (findings table) and §5 (IAM audit).

## Verification results (2026-12-14)

Each finding was checked against the code at 61b4f98 plus the working tree. "Confirmed" means the cited code does what the review says.

| ID | Verdict | Evidence checked | Note |
|---|---|---|---|
| F1 | Confirmed | `infra/envs/dev/main.tf:39-50` `apigateway:*`, `cloudfront:*`, `wafv2:*`, `logs:*`, `athena:*` on `*`; `:118-129` `iam:PassRole` on `botdef-*` with no `iam:PassedToService`; `:82-86` state objects on whole bucket; `:156-165` CI manages the OIDC provider | Boundary sources the same deploy doc (`:210-213`), so it caps nothing extra for these services |
| F2 | Confirmed | `gh api .../branches/main` → `protected:false`; rules `[]`; environments `0`; rulesets `0`; `deploy.yml:55-77` gets creds then applies on a checkbox | |
| F3 | Confirmed | `web_acl.tf` has `sampled_requests_enabled = true` at 7 sites; `main` lacks `x-admin-token` redaction (`git show main:infra/modules/waf/logging.tf`) | Sampled requests are not covered by logging redaction |
| F4 | Confirmed (code) | `bootstrap/outputs.tf` `backend_hcl` and `backend.hcl.example` set `encrypt = true` with no `kms_key_id`; `deploy.yml:66-71` same; local `.terraform/terraform.tfstate` shows `"kms_key_id": null` | Live object metadata **not** checked: `aws` session expired. Task 3 step 1 checks it |
| F5 | Confirmed | `app/cart/handler.py:96-111` decrements stock at reserve; nothing restores it on TTL expiry; `app/README.md:19-20` documents it | Deferred: see Task 12 |
| F6 | Confirmed | `deploy.yml` passes no `-var-file`; `variables.tf:32-58` defaults = baseline (`enforce_custom_rules=false`, cap `0`) | A CI apply over an enforced stack silently downgrades it |
| F7 | Confirmed, sharper than stated | `summarize.py:34` counts every `status == 403`. An HTTP API Lambda authorizer returning `isAuthorized: false` (origin guard, invalid session) is a **403 from API Gateway with WAF ALLOW**, so the comment "the app never answers 403" is wrong. `:63` counts `ordered_retry` replays as orders. `join.py:106` `apigw_match_rate` denominator includes WAF-blocked requests | Introduced partly by our own 26194ef |
| F8 | Confirmed | `cart/handler.py:95` fresh `uuid4()` per attempt; README:11-13 warns clients | |
| F9 | Confirmed | `admin/handler.py:76-92` clears only reservations/orders; products absent from the seed persist; `sessions.reservation_count` survives reset (with cap=1 an old session is blocked post-reset); admin timeout 5 s (`lambda.tf:121`) | |
| F10 | Partly confirmed | Terraform has an explicit `direct_lab_access` flag (`lambda.tf:49`), but the authorizer (`authorizer/handler.py:39-42`) fails **open** when `ORIGIN_SECRET` is absent. `cloudfront.tf:58-61` `minimum_protocol_version` is ignored with the default certificate | TLS floor: document, don't buy a domain |
| F11 | Confirmed | `docs/phase-0-foundation.md:43-58` says dev apply "creates the OIDC role + budget" and "push to main" deploys; the dev root now builds the whole stack and `deploy.yml` is dispatch-only; §5 `terraform destroy` would destroy the foundation too | |
| F12 | Confirmed | No `aws_cloudwatch_metric_alarm`, `bytes_scanned_cutoff_per_query` or `aws_cloudtrail` anywhere in `infra/` | CloudTrail: use free 90-day Event history; no trail (Task 11) |
| F13 | Confirmed | `pokemon-monitor/notify.py:64,74` log `%s` of the exception; `requests` `HTTPError`/`ConnectionError` text includes the full URL (Discord webhook token, ntfy topic) | |
| F14 | Confirmed | `variables.tf:1-5` region unvalidated; `:32-52` `type = number` accepts `1.5` → `tostring` → `int("1.5")` → cart 500 | |
| F15 | Confirmed, low | `catalog/handler.py:56-61` drains all pages into one response | Deferred: seed is a handful of items (Task 12) |
| F16 | Confirmed | `app/iam.tf:13-23` logs on `*` although all 5 groups are precreated (`lambda.tf:140-174`), so the comment justifying `*` is stale; admin SSM ARN `arn:aws:ssm:*:*:` (`iam.tf:168`); admin `DeleteItem` unused (batch writer); Firehose role has `GetObject`, `PutObjectAcl` on whole bucket (`firehose.tf:27-38`); CWL trust has no source condition (`subscriptions.tf:1-10`) | |
| F17 | Confirmed as a research limitation, not a defect | `docs/live-defense-results-2026-12-07.md` shows L3/L4 unchanged | Resolve by stating it in results docs (Task 12); no new control |
| F18 | Confirmed, low | Archive packages `app/` by exclusion (`lambda.tf:1-9`); dependabot covers Actions + Terraform only | |

**Out of band, before any task:** memory records the dev stack as **up (enforced)** on 2026-12-11 pending pipeline teardown. With F3 live, sampled WAF requests may hold admin-token and cookie values. Task 0 checks this first.

## Global Constraints

- Terraform CI pin `1.14.7`; `required_version` floors unchanged. CI runs `terraform fmt -check -recursive infra/` and `init -backend=false` + `validate` per root.
- Python 3.12 runtime; app tests run `cd app && python -m pytest -q`; other suites `python -m pytest -q scripts/tests adversary/tests detection/tests experiment/tests`; monitor `cd pokemon-monitor && python -m pytest -q`.
- Region is `us-east-1` only (CloudFront WAF scope).
- Changes to the boundary, deploy role, bootstrap or GitHub settings are operator-applied with the `botdef` profile via `scripts/dev.ps1`, never CI.
- Never print secret values (admin token, origin secret, cookies, webhook URLs) in logs, tests, commit messages or chat.
- Commit trailer: `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Review Focus

1. **A CI deploy after Task 4 with no condition chosen** must fail at plan, not deploy baseline. Pinned by Task 4's test that the three condition variables have no `default`.
2. **The authorizer 403 that isn't a defense** (invalid session cookie, missing origin header) must not count as a human false positive. Pinned by Task 6's `test_apigw_403_with_waf_allow_is_not_a_denial`.
3. **Cart retry with the same token but a different product** must be a 409 conflict, not a silent second reservation. Pinned by Task 7's `test_replayed_token_different_product_conflicts`.
4. **State written before Task 3** stays readable after the bucket policy starts requiring the CMK (the deny is on writes only). Pinned by Task 3 step 5's manual `terraform plan` after the policy apply.
5. **Moving foundation resources to their own root** must not destroy and recreate the OIDC role (CI would break and trust would reset). Pinned by Task 5's plan check: `0 to destroy` in both roots.

---

### Task 0: Stack status and token hygiene (operator, no code)

- [x] **Step 1:** User runs `! aws login --profile botdef`. Then list stack resources read-only: `aws resourcegroupstaggingapi get-resources --region us-east-1 --profile botdef --query "ResourceTagMappingList[].ResourceARN"` and `aws wafv2 list-web-acls --scope CLOUDFRONT --region us-east-1 --profile botdef`.
  Expected: only Phase 0 resources (OIDC role, boundary, budget, state bucket/key/lock). If the app/WAF stack is listed, run `./scripts/dev.ps1 -Action destroy -Condition enforced` after the user confirms.
- [x] **Step 2:** Rotate the admin token. Overwrite the SSM SecureString named by `admin_secret_param_name` with a new 32+ char random value (`aws ssm put-parameter --overwrite --type SecureString`). Update the operator's local copy. The old value may sit in sampled WAF requests (kept for up to 3 h) and in main-branch WAF logs.
- [x] **Step 3:** Record the outcome in claude-mem work state `review-remediation-2026-12-14`.

### Task 1: Stop WAF sampling from capturing credentials (F3)

**Files:** Modify `infra/modules/waf/web_acl.tf` (7 `visibility_config` blocks). Test `scripts/tests/test_infra_static.py`.

- [x] **Step 1: Write the failing test**

```python
def test_waf_sampling_disabled_everywhere():
    # Sampled requests bypass logging redaction and expose cookie / x-admin-token values.
    text = (ROOT / "infra/modules/waf/web_acl.tf").read_text(encoding="utf-8")
    values = re.findall(r"sampled_requests_enabled\s*=\s*(\w+)", text)
    assert values and set(values) == {"false"}, values
```

- [x] **Step 2:** Run `python -m pytest -q scripts/tests/test_infra_static.py::test_waf_sampling_disabled_everywhere`. Expected: FAIL (`{'true'}`).
- [x] **Step 3:** Set all 7 to `false`, with one comment at the ACL-level block citing redaction bypass. Keep `cloudwatch_metrics_enabled = true` (rule metrics stay).
- [x] **Step 4:** Rerun the test (PASS). Run `terraform fmt -check -recursive infra/` and `terraform -chdir=infra/envs/dev validate`.
- [x] **Step 5:** Commit `fix(waf): disable request sampling, which bypasses log redaction`.

### Task 2: Keep capability URLs out of monitor logs (F13)

**Files:** Modify `pokemon-monitor/notify.py:56-90` (all three channels). Test `pokemon-monitor/tests/test_delivery.py`.

**Interfaces:** Produces `_describe_error(e: Exception) -> str` in `notify.py`, returning `type(e).__name__` plus ` status=<code>` when `e` has `.response.status_code`.

- [x] **Step 1: Write the failing test** `test_failed_send_logs_no_url`. Configure discord `webhook_url="https://discord.example/api/webhooks/123/CANARY-TOKEN"` and ntfy topic `"canary-topic-xyz"`. Use a session whose `post` raises `requests.HTTPError("404 Client Error for url: https://discord.example/api/webhooks/123/CANARY-TOKEN", response=<resp status 404>)`. Capture with `caplog`. Assert `"CANARY-TOKEN" not in caplog.text`, `"canary-topic-xyz" not in caplog.text`, and `"HTTPError status=404" in caplog.text`.
- [x] **Step 2:** Run `cd pokemon-monitor && python -m pytest -q tests/test_delivery.py::test_failed_send_logs_no_url`. Expected: FAIL.
- [x] **Step 3:** Implement `_describe_error` and use it in the three `log.warning` calls (`"<channel> notify failed: %s", _describe_error(e)`).
- [x] **Step 4:** Run the full monitor suite. Expected: 18 passed.
- [x] **Step 5:** Commit `fix(monitor): log notifier errors without request URLs`.

### Task 3: Write state with the bootstrap CMK (F4)

**Files:** Modify `infra/bootstrap/outputs.tf` (`backend_hcl`), `infra/bootstrap/main.tf` (`aws_s3_bucket_policy.state_tls_only`), `infra/envs/dev/backend.hcl.example`, `.github/workflows/deploy.yml:66-71`, `infra/README.md` (backend section). Test `scripts/tests/test_infra_static.py`.

- [x] **Step 1 (operator, read-only):** `aws s3api head-object --bucket <state bucket> --key envs/dev/terraform.tfstate --profile botdef --query "[ServerSideEncryption,SSEKMSKeyId]"`. Record whether the live object is `AES256` (confirms F4) or already `aws:kms`.
- [x] **Step 2: Write the failing test** `test_state_backend_selects_cmk`. Assert `kms_key_id` appears in the `backend_hcl` output text, in `backend.hcl.example` and in `deploy.yml`'s init step (`-backend-config="kms_key_id=$TF_VAR_state_kms_key_arn"`). Assert the bootstrap bucket policy contains a `Deny` on `s3:PutObject` with `StringNotEqualsIfExists` on `s3:x-amz-server-side-encryption-aws-kms-key-id` = the key ARN.
- [x] **Step 3:** Run the test. Expected: FAIL.
- [x] **Step 4:** Implement. Output `kms_key_id = "${aws_kms_key.state.arn}"` and use a `REPLACE_WITH_STATE_KMS_KEY_ARN` placeholder in the example. Add a second statement `DenyStateWritesWithoutCmk` to the bucket policy (`Action = "s3:PutObject"`, `Condition = { StringNotEqualsIfExists = { "s3:x-amz-server-side-encryption-aws-kms-key-id" = aws_kms_key.state.arn } }`) plus a `StringNotEquals` on `s3:x-amz-server-side-encryption` = `aws:kms`. Writes only: reads of old AES256 versions keep working.
- [x] **Step 5 (operator):** `terraform -chdir=infra/bootstrap apply`. Add `kms_key_id` to the local `infra/envs/dev/backend.hcl`. Run `./scripts/dev.ps1 -Action init`, which prompts to reconfigure, so run `terraform init -reconfigure -backend-config=backend.hcl` under the credential helper. Then `-Action plan -Condition baseline` (Review Focus 4). A refresh-only `terraform apply -refresh-only` rewrites the state, then the step 1 command must show `aws:kms` and the CMK ARN.
- [x] **Step 6:** Commit `fix(state): select the bootstrap CMK for state writes and enforce it`.

### Task 4: Deploys must name an experiment condition; reject bad inputs (F6, F14)

**Files:** Modify `infra/envs/dev/variables.tf`, `infra/modules/app/variables.tf`, `infra/modules/waf/variables.tf`, `.github/workflows/deploy.yml`. Test `scripts/tests/test_infra_static.py`.

- [x] **Step 1: Write failing tests**
  - `test_condition_variables_have_no_default`: in `infra/envs/dev/variables.tf`, the blocks for `enforce_custom_rules`, `max_reservations_per_session` and `min_session_age_seconds` contain no `default`.
  - `test_numeric_limits_require_integers`: every validation for `max_reservations_per_session`, `min_session_age_seconds`, `session_rate_limit` (dev root and both modules) contains `floor(var.<name>) == var.<name>`.
  - `test_region_pinned`: the `region` variable has a validation with `var.region == "us-east-1"`.
  - `test_ci_deploy_requires_condition`: `deploy.yml` has a `workflow_dispatch` input `condition` with `type: choice`, `options: [baseline, enforced]` and `required: true` with no default. The plan step contains `-var-file=conditions/${{ inputs.condition }}.tfvars`.
- [x] **Step 2:** Run them. Expected: 4 FAIL.
- [x] **Step 3:** Implement. Remove the three defaults. Add `floor()` to the conditions and the region validation. In `deploy.yml`, add the input. Pass it through `env: CONDITION: ${{ inputs.condition }}` and use `-var-file="conditions/$CONDITION.tfvars"` (don't interpolate inputs into `run:`). Add a step after plan that writes `terraform show -no-color tfplan | grep -E 'enforce|max_reservations|min_session_age|session_rate|action'` into `$GITHUB_STEP_SUMMARY`.
- [x] **Step 4:** Run the tests (PASS). `terraform -chdir=infra/envs/dev validate` passes. The no-default test is the offline proof. The live proof is in Task 5 step 5: a dev `plan` without `-Condition` must error with "No value for required variable".
- [x] **Step 5:** Update `docs/experiment-runbook.md` and `infra/README.md`: the CI deploy now needs a condition. Commit `fix(deploy): require an explicit experiment condition and integer limits`.

### Task 5: Foundation root out of CI's reach; narrow the deploy role (F1, F11)

Decision: split rather than only narrow. Move the OIDC provider, the deploy role, the boundary and the budget out of `infra/envs/dev` into a new operator-only root `infra/envs/foundation` with its own state key `envs/foundation/terraform.tfstate`. CI then has no reason to hold any `iam:*OpenIDConnectProvider*` grant, and a dev destroy can't touch the foundation. The pending operator IAM role (work state `live-defense-rerun-2026-12-11`, `operator.tf` in the scratchpad) belongs in this root too.

**Files:** Create `infra/envs/foundation/{main.tf,variables.tf,outputs.tf,providers.tf,versions.tf,backend.hcl.example,terraform.tfvars.example,.terraform.lock.hcl}`. Modify `infra/envs/dev/main.tf` (remove `aws_iam_policy.boundary`, `module.github_oidc`, `aws_budgets_budget.zero_spend`; add `removed {}` blocks with `lifecycle { destroy = false }`), `infra/envs/dev/outputs.tf`, `.github/workflows/iac-scan.yml` (add the root to fmt/validate), `scripts/dev.ps1` (add `-Root dev|foundation`, default `dev`), `docs/phase-0-foundation.md` (rewrite), `infra/README.md`. Test `scripts/tests/test_infra_static.py`.

**Interfaces:** Produces outputs `github_actions_role_arn` and `boundary_policy_arn` from the foundation root. Dev reads the boundary ARN as `var.permissions_boundary_arn` (string), replacing `aws_iam_policy.boundary.arn`.

- [x] **Step 1: Write failing tests**
  - `test_dev_root_has_no_foundation_resources`: `infra/envs/dev/*.tf` declares no `aws_iam_openid_connect_provider`, no `module "github_oidc"`, no `aws_iam_policy" "boundary"` and no `aws_budgets_budget`.
  - `test_deploy_policy_scoping`: in `infra/envs/foundation/main.tf`'s deploy policy document:
    - (a) no statement grants an action matching `iam:*OpenIDConnectProvider*`;
    - (b) the `iam:PassRole` statement is separate and carries `iam:PassedToService` with values `lambda.amazonaws.com` and `firehose.amazonaws.com`;
    - (c) state objects are scoped to `${local.state_bucket_arn}/envs/dev/terraform.tfstate`;
    - (d) `wafv2` writes are scoped to `arn:aws:wafv2:us-east-1:${local.account_id}:global/*/botdef-*/*`;
    - (e) `logs` writes are scoped to `arn:aws:logs:us-east-1:${local.account_id}:log-group:/aws/*botdef*` plus `:*`;
    - (f) `athena` writes are scoped to `workgroup/botdef-*`.
    Account-level `List*`/`Describe*`/`Get*` stay on `*` in their own statement. `cloudfront:*` and `apigateway:*` stay on `*` with a comment: CloudFront distribution IDs and API IDs are random, so there is no name to scope on.
  - `test_boundary_denies_foundation_changes`: the boundary has an explicit Deny on OIDC-provider actions and on `iam:*` against the foundation role names.
- [x] **Step 2:** Run. Expected: FAIL.
- [x] **Step 3:** Create the foundation root by moving the code verbatim, then apply the scoping above. Add `import {}` blocks for the four existing resources: the provider ARN, the role name `botdef-github-actions-deploy`, its inline policy `botdef-github-actions-deploy:botdef-github-actions-deploy-permissions`, the boundary policy ARN and the budget `<account>:botdef-zero-spend-guard`. In dev, add `removed { from = module.github_oidc  lifecycle { destroy = false } }` (likewise for the boundary and budget) and the new `permissions_boundary_arn` variable.
- [x] **Step 4:** Tests PASS; `validate` passes in both roots.
- [x] **Step 5 (operator, Review Focus 5):** Foundation `terraform plan` shows `4+ to import, 0 to destroy` and one in-place update (the narrowed policy). Dev `plan -Condition baseline` shows the removals as "will no longer be managed", `0 to destroy`. Apply the foundation first, then dev.
- [x] **Step 6 (operator):** IAM policy simulator checks under the deploy role:
  - `aws iam simulate-principal-policy --policy-source-arn <deploy role> --action-names wafv2:DeleteWebACL --resource-arns arn:aws:wafv2:us-east-1:<acct>:global/webacl/other/x` → `implicitDeny`;
  - the same call with `botdef-x` → `allowed`;
  - `iam:DeleteOpenIDConnectProvider` → `explicitDeny`;
  - `s3:PutObject` on `envs/foundation/terraform.tfstate` → `implicitDeny`.
- [x] **Step 7:** Rewrite `docs/phase-0-foundation.md` as "bootstrap → foundation root (operator) → dev root (CI or `dev.ps1`)", with a deploy/cleanup matrix that lists what each destroy leaves behind: foundation, SSM parameter, state versions, KMS key, budget and local `build/` artifacts. Commit `refactor(infra): move foundation IAM to an operator-only root and scope the deploy role`.

### Task 6: Honest denial, order and coverage metrics (F7)

**Files:** Modify `experiment/summarize.py:31-36,51-69`, `experiment/join.py:102-108`. Test `experiment/tests/test_summarize.py`, `experiment/tests/test_join.py`.

**Interfaces:** Produces `denial_kind(row: dict) -> str | None` returning `"waf"` (waf_action == BLOCK), `"app"` (error in DEFENSE_ERRORS), `"edge_inferred"` (status 403, waf_action is None, apigw_status is None) or `None`. `defense_denied(row) = denial_kind(row) is not None`. `_stats` adds `denials_by_kind: dict[str, int]` (counts actors) and `orders` excludes rows with `app_outcome == "ordered_retry"`. `match_rates` adds nothing new; its `apigw_match_rate` denominator becomes rows whose `waf_action != "BLOCK"`.

- [x] **Step 1: Write failing tests**
  - `test_apigw_403_with_waf_allow_is_not_a_denial`: a row `{status: 403, waf_action: "ALLOW", apigw_status: 403}` → `denial_kind is None`.
  - `test_unmatched_edge_403_is_inferred`: `{status: 403, waf_action: None, apigw_status: None}` → `"edge_inferred"`.
  - `test_checkout_replay_is_one_order`: two checkout 200 rows, the second with `app_outcome: "ordered_retry"` → `orders == 1`, `actors_with_order == 1`.
  - `test_apigw_match_rate_excludes_waf_blocks`: 2 rows, one `waf_action: BLOCK, apigw_status: None` and one matched → `apigw_match_rate == 1.0`.
- [x] **Step 2:** Run `python -m pytest -q experiment/tests`. Expected: 4 FAIL.
- [x] **Step 3:** Implement. Fix the docstring and the `defense_denied` comment to say that API Gateway answers 403 for authorizer denials.
- [x] **Step 4:** Tests PASS. Re-summarize the 2026-12-07 and 2026-12-11 joined data the same way `scripts/` / the runbook does, and diff against the committed summary. Expected: identical headline numbers (the review counted no `ordered_retry` and no unattributed 403). Note any difference in the results doc.
- [x] **Step 5:** Commit `fix(experiment): separate WAF, app and inferred denials; count orders once`.

### Task 7: Idempotent cart retries (F8)

**Files:** Modify `app/cart/handler.py:62,95-133`, `app/README.md:11-13`. Test `app/tests/test_cart.py`, `app/tests/test_cart_limits.py`.

**Interfaces:** `POST /cart` accepts an optional `Idempotency-Key` header (1-64 chars, `[A-Za-z0-9_-]`; otherwise 400 `invalid_idempotency_key`). With a key, `reservation_id = str(uuid.uuid5(RESERVATION_NAMESPACE, f"{session_id}:{key}"))`, where `RESERVATION_NAMESPACE` is a fixed `uuid.UUID` constant in the module. Without a key, behavior is unchanged (`uuid4`).

- [x] **Step 1: Write failing tests**
  - `test_replayed_token_returns_same_reservation`: two calls with the same key and product → both 201, same `reservation_id`, stock decremented once.
  - `test_replayed_token_with_cap_on_returns_same_reservation`: cap=1, same → both 201, `reservation_count == 1`.
  - `test_replayed_token_different_product_conflicts`: same key, second call for another product → 409 `idempotency_conflict`, that product's stock unchanged.
  - `test_replay_of_expired_reservation`: the reservation item has ttl < now → 410 `expired`.
- [x] **Step 2:** Run `cd app && python -m pytest -q tests/test_cart.py tests/test_cart_limits.py`. Expected: FAIL.
- [x] **Step 3:** Implement. On `TransactionCanceledException` where `reasons[1].Code == "ConditionalCheckFailed"` (the reservation already exists), do a consistent `get_item` on the reservation. Same session and product with ttl ≥ now → 201 with that id and log outcome `reserved_retry`. Same session and product with ttl < now → 410. Otherwise → 409 `idempotency_conflict`. Check `reasons[1]` **before** the existing `reasons[0]` sold-out branch: a replay on a now-sold-out product must still return its reservation.
- [x] **Step 4:** Full app suite PASS (`cd app && python -m pytest -q`). Note that `conftest.py` serializes transactions, so the race test doesn't prove concurrency, only ordering.
- [x] **Step 5:** Update the README cart paragraph and commit `feat(cart): idempotent retries via Idempotency-Key`.

### Task 8: Reset that leaves no residue (F9)

**Files:** Modify `app/admin/handler.py:76-98`, `infra/modules/app/lambda.tf:117-125` (admin `timeout = 30`), `infra/modules/app/iam.tf:143-175` (admin grants), `scripts/verify_deployment.py` (assert the reset response). Test `app/tests/test_admin.py`, `scripts/tests/test_verify_deployment.py`.

**Interfaces:** The reset response becomes `{"reset": <n products>, "removed_products": <int>, "cleared": {"reservations": <int>, "orders": <int>, "sessions": <int>}}`. `_clear_table` returns the count deleted.

- [x] **Step 1: Write failing tests**
  - `test_reset_removes_products_absent_from_seed`: seed A, B; reset with A only → B gone, `removed_products == 1`.
  - `test_reset_clears_session_counters`: a session item with `reservation_count = 1` → gone after reset.
  - `test_reset_reports_counts`: check the shape and values above.
  - `test_verify_deployment_checks_reset_counts` in `scripts/tests`: a reset response missing `cleared` fails verification.
- [x] **Step 2:** Run them. Expected: FAIL.
- [x] **Step 3:** Implement. Clear reservations, orders and sessions; then put the seed products; then delete product ids not in the seed (scan with `ProjectionExpression="product_id"`). Admin IAM: `dynamodb:Scan` + `BatchWriteItem` on products and sessions as well; drop `DeleteItem`. Raise the admin timeout to 30 s. Runbook: a reset must run with no traffic (quiescence) and `verify_deployment` asserts the counts before a run starts.
- [x] **Step 4:** App, scripts and static suites PASS.
- [x] **Step 5:** Commit `fix(admin): reset removes stale products and session counters, reports counts`.

### Task 9: Origin guard fails closed; TLS claim corrected (F10)

**Files:** Modify `app/authorizer/handler.py:37-42`, `infra/modules/app/lambda.tf:49`, `infra/modules/waf/cloudfront.tf:58-61` (comment), `docs/` wherever the viewer TLS 1.2 floor is claimed (`grep -rn "TLSv1.2_2021\|TLS 1.2" docs README.md`). Test `app/tests/test_authorizer.py`.

**Interfaces:** New env var `ORIGIN_MODE` ∈ {`cloudfront`, `direct_lab`}. Terraform sets `ORIGIN_MODE = var.direct_lab_access ? "direct_lab" : "cloudfront"`.

- [x] **Step 1: Write failing tests**
  - `test_missing_origin_mode_denies`: no `ORIGIN_MODE` and no `ORIGIN_SECRET` → `isAuthorized: False`.
  - `test_cloudfront_mode_without_secret_denies`.
  - `test_direct_lab_mode_allows_without_header`.
  - Existing header-match tests keep passing under `ORIGIN_MODE=cloudfront`.
- [x] **Step 2:** Run. Expected: FAIL.
- [x] **Step 3:** Implement. `cloudfront` requires a non-empty secret and a header match; `direct_lab` skips the check; anything else denies. Update `conftest.py` env defaults. Comment `minimum_protocol_version` as ineffective with the default certificate, and change doc claims to "viewer TLS policy is CloudFront's default-certificate policy; a TLS floor needs a custom domain + ACM certificate (not used in this lab)".
- [x] **Step 4:** PASS. Commit `fix(authorizer): require an explicit origin mode and fail closed`.

### Task 10: Least-privilege runtime and delivery roles (F16)

**Files:** Modify `infra/modules/app/iam.tf:13-23,168`, `infra/modules/logging/firehose.tf:19-52`, `infra/modules/logging/subscriptions.tf:1-10`. Test `scripts/tests/test_infra_static.py`.

- [x] **Step 1: Write failing tests**
  - `test_lambda_logs_scoped_to_own_group`: `iam.tf` contains no `Resource = "*"` and no `logs:CreateLogGroup`.
  - `test_admin_ssm_arn_pinned`: no `arn:aws:ssm:*:*`.
  - `test_firehose_role_minimal`: `firehose.tf` has no `s3:PutObjectAcl` and no `s3:GetObject`, and object ARNs end in the stream's own prefixes, not `/*` on the whole bucket.
  - `test_cwl_trust_has_source_condition`: the `cwl_to_firehose_trust` document has a condition on `aws:SourceArn` matching `arn:aws:logs:us-east-1:<account>:*`.
- [x] **Step 2:** Run. Expected: FAIL.
- [x] **Step 3:** Implement. Replace `local.logs_statement` with a per-role statement built from that function's `aws_cloudwatch_log_group.<fn>.arn` and `:*` (`CreateLogStream`, `PutLogEvents`). Add `depends_on` from each function to its group. Pin SSM to `arn:aws:ssm:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:parameter${var.admin_secret_param_name}`. For Firehose, read the two streams' `prefix`/`error_output_prefix` and grant `PutObject`/`AbortMultipartUpload` on just those, keeping bucket-level `GetBucketLocation`, `ListBucket`, `ListBucketMultipartUploads`. Delete the stale "log group doesn't exist yet" comment.
- [x] **Step 4:** Tests PASS, `validate` passes. Live check, the next time the stack is up: `verify_deployment` telemetry passes (app logs reach S3 and the Athena join matches).
- [x] **Step 5:** Commit `fix(iam): scope runtime log, SSM and delivery grants`.

### Task 11: Alerts on broken evidence and runaway queries (F12)

**Files:** Create `infra/modules/logging/alarms.tf`. Modify `infra/modules/logging/glue.tf` (workgroup), `infra/modules/logging/variables.tf` (`alert_email`), `infra/envs/dev/main.tf` (pass `var.budget_alert_email`). Test `scripts/tests/test_infra_static.py`.

- [x] **Step 1: Write failing tests**
  - `test_athena_scan_cutoff`: the workgroup has `bytes_scanned_cutoff_per_query = 1073741824`.
  - `test_delivery_alarms_exist`: `alarms.tf` declares an `aws_sns_topic`, an email subscription, and `aws_cloudwatch_metric_alarm`s on `AWS/Firehose` `DeliveryToS3.DataFreshness` (Maximum > 900 s, 1 datapoint over 5 min) for each of the three streams, plus `AWS/ApiGateway` `5xx` (Sum ≥ 5 over 2 × 5 min). Every alarm sets `alarm_actions`, `ok_actions` and `treat_missing_data = "notBreaching"`.
- [x] **Step 2:** Run. Expected: FAIL.
- [x] **Step 3:** Implement as specified. Decision on CloudTrail: no trail. Document in `infra/README.md` that the free 90-day CloudTrail Event history is the management audit source for this lab, and that a durable trail would need a bucket the deploy role can't write.
- [x] **Step 4:** PASS. Live check next time the stack is up: confirm the SNS subscription email, then `aws cloudwatch set-alarm-state --state-value ALARM` on one alarm → exactly one email, `OK` → recovery email.
- [x] **Step 5:** Commit `feat(logging): alert on stale delivery and API 5xx; cap Athena scans`.

### Task 12: Recorded deferrals and documentation (F5, F15, F17, F18)

Lab-appropriate resolution: state each limitation where a reader meets it, and build nothing that the experiment doesn't need.

**Files:** Modify `app/README.md`, `docs/live-defense-results-2026-12-07.md` (and the 2026-12-11 results doc when written), `infra/modules/app/lambda.tf:5-8`, `.github/dependabot.yml`, `README.md` (a known-limitations section).

- [x] **Step 1 (F5):** In `app/README.md`, describe stock as **consumed at reservation**, with reset as the only reclamation. Name the reclamation design for a persistent store: a DynamoDB Stream on reservation TTL deletes → a Lambda that increments stock conditionally on a `drop_generation` match, exactly once. Mark it not built.
- [x] **Step 2 (F15):** In `app/README.md`, say the catalog returns all items and is sized for seeds under 100 items. Pagination (`limit` + opaque cursor) is a prerequisite for larger inventory.
- [x] **Step 3 (F17):** In the results docs' conclusions, state that the session cap and minimum age cut orders only for single-session bots (L0-L2). Session-cycling bots (L3/L4) are unaffected. The shared-IP lab can't test distributed attacks, and no WAF rule blocked ladder traffic: the WAF denial seen in verification was a smoke test, separate from the comparison.
- [x] **Step 4 (F18):** Add `".env", ".env.*", ".venv", "**/*.pyc"` to the archive excludes. Add a dependabot `pip` entry for `/` (requirements-dev.lock). In `app/README.md`, state that the runtime uses Lambda's bundled boto3 (python3.12) and that the package ships no SDK. The SDK version is not recorded (YAGNI until the app pins its own SDK).
- [x] **Step 5:** `python -m pytest -q scripts/tests` PASS. Commit `docs: record lab limitations found in the 2026-12-13 review`.

### Task 13: Protect main and gate applies (F2) — GitHub settings, operator-confirmed

Order matters. Do this **after** Task 5 is applied (the foundation root owns the trust policy) and **after** Tasks 1-12 merge, so the protection doesn't block this branch's own merge path.

**Files:** Modify `infra/envs/foundation/main.tf` (OIDC `allowed_refs`), `.github/workflows/deploy.yml`. Test `scripts/tests/test_infra_static.py`.

- [x] **Step 1: Write the failing test** `test_deploy_uses_protected_environment`: the `deploy.yml` terraform job sets `environment: dev`, and the foundation root passes `allowed_refs = ["environment:dev"]`.
- [x] **Step 2:** Implement and run the test (PASS). Split the job in two. `plan`: no `environment`, read-only role, uploads `tfplan` as an artifact. `apply`: `environment: dev`, needs plan, downloads the same artifact. Decision: keep one role for now but trust only `environment:dev`, so a plain run on `main` gets no credentials. A separate read-only plan role is a follow-up; note it in the README.
- [x] **Step 3 (operator, outward-facing, confirm first):**
  - `gh api -X PUT repos/snoopy294/Bot-Defense--Cloud-Security/environments/dev` with `deployment_branch_policy={protected_branches:true,custom_branch_policies:false}` and the user as required reviewer.
  - Add a ruleset on `main`: require a PR, require status checks (`project-checks`, the iac-scan job names), block force-push and deletion. No approval count, since this is a solo repo.
- [x] **Step 4 (operator):** Apply the foundation root (trust update). Dispatch `deploy-dev` with `apply=false`: the plan job succeeds, and apply waits for review.
- [x] **Step 5:** Commit `ci: gate dev applies behind a protected environment`.

---

## Execution order and gating

1. Task 0 (now, before code).
2. Merge PR #17, so the redaction and experiment code reach `main`. Then branch `fix/review-2026-12-13`.
3. Tasks 1, 2 (exposure), 3, 4, 6, 7, 8, 9, 10, 11, 12: code-only, each independently testable.
4. Task 5: needs operator applies, and the operator IAM role work can ride along.
5. Task 13 last.

Operator applies (Tasks 3, 5, 13) need `aws login --profile botdef`; per work state, that profile is currently root (MFA, no keys). Doing Task 5 with the operator role in the foundation root ends that.

## Execution log (2026-12-14, operator applies)

Every step in Tasks 0-12 is done; Task 13 waits for this branch to merge.

- **Task 0:** the 2026-12-11 enforced pipeline finished first (joins, summary, raw export, then a targeted destroy of 78 resources; no botdef Lambda, WAF ACL, CloudFront distribution or API left). `/botdef/admin-secret` rotated to SSM version 2 (new 48-char random value, never printed). The old value survives only in exported WAF logs and no longer works.
- **Task 3 step 5:** bootstrap apply: 1 changed (bucket policy adds the three `DenyStateWrites*` statements). The dev plan read the old AES256 state without error (Review Focus 4). Both `envs/dev` and `envs/foundation` state objects are now `aws:kms` with the bootstrap CMK (F4 closed).
- **Task 5 step 5:** foundation apply: 5 imported, 5 added (operator user, sign-in attachment, user policy, role, role policy), 2 changed (boundary, deploy policy), 0 destroyed. The deploy role imported unchanged, so CI trust is intact (Review Focus 5).
  - **Deviation:** the dev stack was down, so applying dev's `removed {}` blocks would also have created the whole stack (plan: 84 to add). Instead the five foundation addresses were dropped with `terraform state rm`, which has the same effect as `destroy = false`. The dev plan afterwards shows 84 to add, 0 to change, 0 to destroy and no foundation resources.
- **Task 5 step 6:** simulator under the deploy role: `wafv2:DeleteWebACL` on `other` → implicitDeny, on `botdef-x` → allowed; `iam:DeleteOpenIDConnectProvider` → explicitDeny; `s3:PutObject` on the foundation state → implicitDeny (on the dev state → allowed).
- **Operator access:** `botdef-operator` has a console password and a passkey. The `aws login` session satisfies `aws:MultiFactorAuthPresent`, so no `mfa_serial`; role chaining caps each assume at 1 h (`duration_seconds = 3600`). Profiles: `botdef-admin` (root, bootstrap and foundation only), `botdef-user`, `botdef` (the role). Verified: reads work, self-modification is denied, dev plan runs.
- **Task 13 deviation (decided before implementing):** Step 2's split, with a credential-free `plan` job, can't work with a single role that trusts only `environment:dev`, because the plan job would get no credentials. Trusting both jobs would hand the unreviewed job write power. So one `terraform` job runs in `environment: dev`, and every run, plan-only included, waits for approval. The split returns with a read-only plan role (follow-up).
- **Task 6 on live data:** re-summarizing 2026-12-11 with the fixed summarizer leaves every headline number unchanged. All 36 enforced bot denials are `app` (reservation limit); none are WAF or inferred; the human false-positive rate stays 0%.
- **Task 13 applied:** environment `dev` (reviewer snoopy294, `main` only) and ruleset `protect-main` (PR plus `test`/`scan`, no force-push or deletion) created. Merged as #28. Foundation apply: 1 changed (deploy-role trust `ref:refs/heads/main` -> `environment:dev`). A `deploy-dev` dispatch with `apply=false` waited in `dev`, and once approved, OIDC, init with the CMK and plan all succeeded (84 to add, 0 to destroy). Apply was skipped. All tasks are complete.
