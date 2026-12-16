# Audit Remediation Implementation Plan

## Local work complete

Tasks 0 through 9 are complete on `fix/audit-remediation`. The baseline passed 354 tests.
The final run passed **384 tests** (75 app, 18 monitor, 291 combined). Terraform formatting
and validation passed for foundation, dev and lab. Task 3 used the installed `uv`-managed
Python 3.12.13 for the fresh environment because the Windows launcher could not find it.

Task 7 exposed an outdated test that required one state policy statement. The revised test
checks the exact grants for each object. Only the lock file permits deletion.

## Pending owner actions

No AWS calls or deployments were made. See the [owner hand-off](../../audit-remediation-status.md)
for commands and the optional archived-results check.

1. Generate a fresh foundation plan as `botdef-admin`. Verify the rendered policy sizes pass
   and the plan includes the `ACCOUNT` Access Analyzer.
2. Apply the reviewed plan only after the Bedrock account-verification hold clears.
3. Deploy dev when next needed to activate the cart IAM change.

## Original execution instructions

> **For Codex (or any agent executing this):** Work through the tasks in order, one commit per task.
> Each task is test-first: write the failing test, watch it fail, then make it pass. Do not
> start a task until the previous task's verification step passes. If a step's "Expected"
> output does not match, stop and report instead of improvising around it.

**Goal:** Fix the confirmed findings from `docs/audit-2026-12-15.md`, as reprioritized by the
independent review below, so the pending foundation apply can succeed and the cheap
correctness, CI and IAM gaps are closed. All work is local and offline.

**Architecture:** Mostly small, targeted edits to existing Terraform, Python handlers, scripts
and docs. One new script (`scripts/check_policy_sizes.py`) checks rendered IAM policy sizes in a
saved Terraform plan. One new Terraform file adds a free IAM Access Analyzer.

**Tech Stack:** Terraform (AWS provider ~> 6.0), Python 3.12 (CI) / 3.11 (local), pytest, moto,
PowerShell 5.1 scripts, GitHub Actions.

**Spec:** `docs/audit-2026-12-15.md` (findings F01–F21) plus the review decisions under
"Decisions from the independent review" below. Where they disagree, the decisions win.

## Global Constraints

- **No AWS calls of any kind.** Do not run `aws`, `terraform plan`, `terraform apply`,
  `terraform init` against a backend, `scripts/dev.ps1`, `scripts/lab.ps1`, or anything in
  `scripts/verify_*.py` live. `terraform fmt` and `terraform validate` are allowed.
- **Do not push, open PRs, or change git remotes.** Commit locally only.
- **Do not read, print, copy or commit** `*.tfvars`, `backend.hcl`, `*.tfplan`, `*.tfstate*`,
  `.terraform/`, or anything under `~/.aws`. They are gitignored and may hold secrets.
- Work on a new branch `fix/audit-remediation` created from the current `docs/phase-6-design` HEAD.
  Leave the untracked `docs/audit-2026-12-15.md` alone (do not commit or edit it).
- Do not edit archived experiment data, `docs/live-defense-results-*.md`, or
  `docs/aws-lab-results-*.md`.
- Do not add new AWS services beyond the IAM Access Analyzer in Task 4. Do not replace precise
  IAM actions/resources with wildcards to save space.
- IAM limits that matter: a customer-managed policy may hold at most **6,144** non-whitespace
  characters; a role's inline policies together may hold at most **10,240**.
- Keep existing code style: type hints, small functions, comments only where they explain why.
- Full verification commands (run from the repo root unless noted). All three must pass at the end
  of every task:
  - `python -m pytest -q` with working directory `app`
  - `python -m pytest -q` with working directory `pokemon-monitor`
  - `python -m pytest -q scripts/tests adversary/tests detection/tests experiment/tests soc/tests`
  - Terraform tasks also: `terraform fmt -check -recursive infra` and
    `terraform -chdir=infra/envs/<root> validate` for each root touched (using the existing local
    `.terraform` directories; if validate fails only because providers are not installed, note it
    in the commit message and continue).

## Decisions from the independent review

These override the audit where they differ:

1. **F01 is the top priority.** The live boundary already measures 6,012 / 6,144 characters, and the
   analyst statements push it to ~8,286, so the pending foundation apply would fail partway. Fix:
   take `analyst_allow` out of the shared boundary, give the `botdef-analyst` role **no**
   permissions boundary (only the admin creates it, its trust allows only the operator role,
   and its inline policy already ends in a `NotAction` deny), and turn all `sid = "..."` lines in
   the boundary's source documents into HCL comments. Measured estimate after the fix: ~5,416.
2. **F02 / F03** are real but latent: no client sends `Idempotency-Key`. Fix them together, small.
3. **F06** (wildcard API Gateway/CloudFront) and **F10** (plan drift between CI jobs) are
   **out of scope**: document-only, not implemented here.
4. **F13**: only make missing usage count as worst case. No ledger locking or reservation system.
5. **New item (not in the audit):** add a free IAM Access Analyzer (`type = "ACCOUNT"`) to detect
   `botdef-*` roles trusted by outside accounts. The deploy role can create such roles, and a
   permissions boundary does not limit trust policies.
6. **F04 lab:** the lab runs under the `botdef-admin` profile, not a new scoped identity. The
   `botdef` (operator) profile is refused because it cannot create unbounded roles or budgets.
7. Out of scope for this plan: F06, F10, F15–F21, P2.2, P3.1, README rework (F20).

## Review Focus

Failure modes no existing test covers. Each has a test in the task that owns it:

1. A saved plan in which a policy is still *unknown* at plan time: the size check must fail
   ("cannot verify"), not pass silently. Task 1, `test_unknown_policy_is_an_error`.
2. A cart replay at the exact expiry second: it must be treated as expired (410), the same as
   checkout. Task 2, `test_replay_at_exact_expiry_is_expired`.
3. Calibration with only one class labeled (bots only, or humans only): it must report
   insufficient evidence, not a chosen threshold. Task 6, `test_calibrate_single_class_insufficient`.
4. A Converse response with `inputTokens` present but `outputTokens` missing: the missing field
   must be charged at worst case. Task 8, `test_partial_usage_charged_as_worst_case`.
5. `lab.ps1 -Profile botdef`: it must refuse before Terraform runs. Task 5,
   `test_lab_script_refuses_operator_profile`.

---

### Task 0: Branch

- [x] **Step 1:** `git switch -c fix/audit-remediation` (from `docs/phase-6-design`). Run the three
  pytest commands from Global Constraints. Expected: all pass (baseline ~354 tests). If not,
  stop and report.

---

### Task 1: Shrink the shared permissions boundary and add a plan-based size check (F01)

Completed locally in `13a9134`.

**Files:**
- Modify: `infra/envs/foundation/main.tf` (boundary `source_policy_documents`, sids in `deploy`, `workload_runtime`, `boundary`)
- Modify: `infra/envs/foundation/operator.tf` (sids in `operator_extra`)
- Modify: `infra/envs/foundation/analyst.tf` (role boundary, header comment)
- Create: `scripts/check_policy_sizes.py`
- Create: `scripts/tests/test_check_policy_sizes.py`
- Modify: `scripts/tests/test_infra_static.py` (`test_analyst_role_has_boundary` and new guards)
- Modify: `scripts/dev.ps1` (run the check after a foundation plan)
- Modify: `docs/phase-6-ai-soc.md` and `docs/phase-0-foundation.md` (where they say the analyst carries the shared boundary, and the foundation apply procedure)

**Interfaces:**
- Produces: `scripts/check_policy_sizes.py` with
  - `MANAGED_POLICY_LIMIT = 6144`, `ROLE_INLINE_LIMIT = 10240`, `HEADROOM_WARN = 5800`
  - `policy_size(document: str) -> int`: count of non-whitespace characters
  - `check_plan(plan: dict) -> tuple[list[str], list[str]]`: returns (errors, warnings) for a
    `terraform show -json` document
  - `main(argv: list[str] | None = None) -> int`: one positional argument, a path or `-` for stdin;
    prints each error/warning and every measured size; returns 1 if there are errors, else 0

- [x] **Step 1: Write failing tests** in `scripts/tests/test_check_policy_sizes.py`. Build tiny
  plan dicts by hand: `{"resource_changes": [{"address": ..., "type": ..., "change": {"actions": [...], "after": {...}, "after_unknown": {...}}}]}`.
  - `test_policy_size_ignores_whitespace`: `policy_size('{ "a" : 1 }') == 7`
  - `test_managed_policy_over_limit_is_error`: an `aws_iam_policy` whose `after.policy` is 6,145
    non-whitespace characters → one error naming the address and the size
  - `test_managed_policy_near_limit_warns`: 5,900 characters → no error, one warning
  - `test_unknown_policy_is_an_error`: `after.policy` is null and `after_unknown.policy` is true →
    error containing `"cannot verify"`
  - `test_role_inline_policies_summed_per_role`: two `aws_iam_role_policy` resources with the same
    `after.role` ("r") of 6,000 characters each → one error for role `r` (12,000 > 10,240)
  - `test_deleted_resources_ignored`: `actions == ["delete"]` → no errors
  - `test_main_reads_stdin(monkeypatch, capsys)`: `main(["-"])` with a passing plan on stdin returns 0

- [x] **Step 2: Run them.** `python -m pytest -q scripts/tests/test_check_policy_sizes.py`.
  Expected: fails (module not found).

- [x] **Step 3: Implement `scripts/check_policy_sizes.py`.** Use only the standard library. Check
  `aws_iam_policy` (managed) individually. Group `aws_iam_role_policy` by `after.role`, falling back
  to the address if the role is unknown, and check the sum. Skip only `delete` and `read`
  actions. Check `no-op` changes too, using `change.after`, because an unchanged policy is still
  live and counts toward a role's inline total. Add `if __name__ == "__main__": raise SystemExit(main())`.

- [x] **Step 4: Run the tests.** Expected: pass.

- [x] **Step 5: Write failing static guards** in `scripts/tests/test_infra_static.py`:
  - `test_boundary_excludes_analyst_allow`: the `boundary` document's `source_policy_documents`
    list does not contain `analyst_allow`, and still contains `deploy`, `workload_runtime`, `operator_extra`
  - `test_boundary_sources_have_no_sids`: none of the `deploy`, `workload_runtime`,
    `operator_extra`, `boundary` documents contains a line matching `^\s*sid\s*=`
  - Replace `test_analyst_role_has_boundary` with `test_analyst_role_has_no_shared_boundary`:
    the `aws_iam_role.analyst` block has no `permissions_boundary` line, and its trust still names
    only the operator role (keep the existing name/trust assertions)
  - `test_boundary_still_denies_analyst_role_changes`: `DenyFoundationRoleChanges` (find it by its
    `actions = ["iam:*"]` deny) still lists `local.analyst_role_arn`
  - `test_dev_wrapper_checks_foundation_policy_sizes`: `scripts/dev.ps1` contains `check_policy_sizes.py`
  Run: expected failures for the new guards.

- [x] **Step 6: Edit Terraform.**
  - `main.tf`: remove `data.aws_iam_policy_document.analyst_allow.json` from the boundary's
    `source_policy_documents`. Replace every `sid = "Name"` in `deploy`, `workload_runtime` and
    `boundary` with a comment line `# Name` above the statement (keep any existing comment).
  - `operator.tf`: the same for `operator_extra` (keep `OperatorAssumeAnalyst` as a statement:
    the operator still needs `sts:AssumeRole` on the analyst inside its boundary).
  - `analyst.tf`: delete `permissions_boundary = aws_iam_policy.boundary.arn` from
    `aws_iam_role.analyst`. Update the header comment: the analyst role has no permissions
    boundary; it is admin-created, trusted only by the operator role, limited by the
    `DenyAllButAnalystAllowList` NotAction deny, and the shared boundary still denies every bounded
    role any IAM action on it. Remove the "Also a boundary source" sentence above `analyst_allow`.
  - Leave `analyst_allow` / `analyst_permissions` statements and their sids unchanged.

- [x] **Step 7: Wire the check into `scripts/dev.ps1`.** In the `'plan'` branch, when
  `$Root -eq 'foundation'` and the plan exit code is 0, run
  `terraform show -json $planFile | python (Join-Path $PSScriptRoot 'check_policy_sizes.py') -`
  and throw `"Policy size check failed; do not apply $planFile."` on a nonzero exit. Keep
  `$ErrorActionPreference = 'Continue'` semantics inside the block. Do not run the script.

- [x] **Step 8: Docs.** In `docs/phase-0-foundation.md` (foundation apply section) and
  `docs/phase-6-ai-soc.md` (owner checkpoints): the foundation plan now prints policy sizes and
  must pass the size check before `apply`; any older saved `foundation.tfplan` is stale and must
  be re-planned. Correct any statement that the analyst role carries the shared boundary.

- [x] **Step 9: Verify.** All three pytest commands pass; `terraform fmt -check -recursive infra`;
  `terraform -chdir=infra/envs/foundation validate`.

- [x] **Step 10: Commit.** `fix(iam): keep the shared boundary under the 6,144-char limit; check policy sizes after foundation plans`

---

### Task 2: Cart retries can read their reservation; one expiry rule (F02, F03)

Completed locally in `2c5a80c`.

**Files:**
- Modify: `infra/modules/app/iam.tf:82-110` (cart role)
- Modify: `app/cart/handler.py:70` (`_replay` expiry comparison)
- Modify: `app/tests/test_cart.py`
- Modify: `scripts/tests/test_infra_static.py`
- Modify: `app/README.md:11-16` (retry guarantee)

- [x] **Step 1: Failing static test** `test_cart_role_can_read_reservations_for_replay`: extract the
  `aws_iam_role_policy.cart` block; the statement whose `Resource = aws_dynamodb_table.reservations.arn`
  has actions exactly `["dynamodb:PutItem", "dynamodb:GetItem"]` (no Query/Scan/UpdateItem/DeleteItem),
  and no statement in the cart policy grants any action on `aws_dynamodb_table.orders`. Add a
  comment in the test: `app/cart/handler.py::_replay` calls `get_item` on the reservations table.

- [x] **Step 2: Failing handler tests** in `app/tests/test_cart.py`, reusing `_seed`, `_keyed`
  and `_stock_of`. Freeze time by monkeypatching `time.time` in the cart handler module to a
  fixed `NOW` before both calls:
  - `test_replay_one_second_before_expiry_succeeds`: set the reservation `ttl` to `NOW + 1` → replay 201, same id, stock decremented once
  - `test_replay_at_exact_expiry_is_expired`: `ttl == NOW` → 410 `{"error": "expired"}`
  - `test_replay_after_ttl_deletion_creates_new_hold`: delete the reservation item, replay → 201, same
    `reservation_id` (the id is derived from session and key), stock decremented twice. This pins
    the documented limit of the retry guarantee.

- [x] **Step 3: Run** `python -m pytest -q tests/test_cart.py` in `app/`. Expected: only
  `test_replay_at_exact_expiry_is_expired` fails (the other two pin current behavior), plus the static test.

- [x] **Step 4: Implement.** In `_replay`, use `if int(item["ttl"]) <= now:` so it matches checkout's
  `now >= ttl`. In `iam.tf`, add `"dynamodb:GetItem"` to the reservations statement and update the
  role's header comment.

- [x] **Step 5: README.** In `app/README.md`, state that a retry with the same `Idempotency-Key`
  returns the same reservation only while the hold is live (expiry is exclusive at `ttl`). After
  DynamoDB TTL deletes the item, the same key can create a new hold if stock and limits allow.

- [x] **Step 6: Verify** (all suites, fmt, `validate` for `infra/envs/dev` and `infra/envs/lab`).
  **Commit:** `fix(cart): grant the replay read on reservations; expire replays at ttl like checkout`

---

### Task 3: Reproducible CI dependencies and Terraform floor (F11, F12)

Completed locally in `a5ac461`.

**Files:**
- Modify: `requirements-dev.lock` (regenerated, never hand-edited)
- Modify: `.github/workflows/iac-scan.yml:7`
- Modify: `infra/envs/dev/versions.tf`, `infra/envs/foundation/versions.tf`
- Modify: `README.md:48` (bootstrap line)
- Modify: `scripts/tests/test_infra_static.py`

- [x] **Step 1: Failing tests** in `test_infra_static.py`:
  - `test_lock_satisfies_declared_minimums`: parse `app/requirements.txt` and
    `pokemon-monitor/requirements.txt` with `packaging.requirements.Requirement` (skip blanks and
    comments), parse `name==version` pins from `requirements-dev.lock`, and assert each pinned
    version is in its requirement's `specifier` (normalize names with `packaging.utils.canonicalize_name`)
  - `test_push_paths_cover_every_tested_package`: the push `paths` in `iac-scan.yml` include
    `"<dir>/**"` for each of `app`, `pokemon-monitor`, `adversary`, `detection`, `experiment`, `scripts`, `soc`
  - `test_remote_state_roots_require_lockfile_capable_terraform`: `infra/envs/dev/versions.tf` and
    `infra/envs/foundation/versions.tf` both contain `required_version = ">= 1.11"`
  - Extend the existing lock-table assertions: `README.md` does not contain `lock table`
  Run: expect 4 failures.

- [x] **Step 2: Regenerate the lock** exactly as its header says:
  `uv pip compile requirements-dev.in --python-version 3.12 --universal --generate-hashes --output-file requirements-dev.lock`.
  This needs network access to PyPI. **If `uv` or the network is unavailable, stop this task,
  leave the lock untouched, and report it.** Do not edit hashes by hand.

- [x] **Step 3: Edits.** Add `"soc/**"` to the push paths. Set `required_version = ">= 1.11"` in both
  remote-state roots (S3-native `use_lockfile` locking; CI pins 1.14.7). Change README line 48 to
  say bootstrap creates the state bucket and KMS key and that locking uses S3 lock files.

- [x] **Step 4: Verify** in a fresh venv:
  `py -3.12 -m venv .venv-check; .venv-check/Scripts/python -m pip install --require-hashes -r requirements-dev.lock`,
  then run the three suites with that interpreter. Delete `.venv-check` afterwards (do not commit it).
  **Commit:** `build: regenerate the dev lock to the declared minimums; run CI on soc pushes; require Terraform 1.11`

---

### Task 4: IAM Access Analyzer for outside trust (new)

Completed locally in `b82b392`.

**Files:**
- Create: `infra/envs/foundation/access_analyzer.tf`
- Modify: `infra/envs/foundation/outputs.tf`
- Modify: `docs/phase-0-foundation.md`
- Modify: `scripts/tests/test_infra_static.py`

- [x] **Step 1: Failing test** `test_access_analyzer_is_free_external_access_type`: the file defines
  exactly one `aws_accessanalyzer_analyzer`, with `analyzer_name = "botdef-external-access"` and
  `type = "ACCOUNT"` (exactly; `ACCOUNT_UNUSED_ACCESS` is billed and must not appear anywhere in `infra/`).

- [x] **Step 2: Implement** the resource with a header comment: the deploy role may create and
  re-trust `botdef-*` roles under the boundary, and a boundary limits permissions, not who may
  assume the role, so this analyzer flags any role or bucket reachable from outside the account.
  The external-access analyzer has no charge. Add output `access_analyzer_arn`.

- [x] **Step 3: Docs** (`phase-0-foundation.md`, foundation section): it is applied with the
  foundation root as `botdef-admin`. To review findings, run
  `aws accessanalyzer list-findings-v2 --analyzer-arn <access_analyzer_arn> --filter '{"status":{"eq":["ACTIVE"]}}' --profile botdef-admin --region us-east-1`.
  An active finding on a `botdef-*` role is an incident: stop CI deploys and investigate in CloudTrail event history.

- [x] **Step 4: Verify** (suites, fmt, foundation `validate`). **Commit:** `feat(foundation): free IAM Access Analyzer flags botdef roles trusted from outside the account`

---

### Task 5: Lab identity and secret-handling guidance (F04, F09)

Completed locally in `8c96130`.

**Files:**
- Modify: `scripts/lab.ps1`
- Modify: `docs/temporary-aws-lab.md:25-30`
- Modify: `docs/phase-0-foundation.md:20-28, 85-90`
- Modify: `docs/experiment-runbook.md:34-40`
- Modify: `scripts/tests/test_infra_static.py`

- [x] **Step 1: Failing tests:**
  - `test_lab_script_refuses_operator_profile`: `scripts/lab.ps1` has `[string]$Profile = 'botdef-admin'`
    and, before any Terraform call, a check that throws when `$Profile -eq 'botdef'`
    (match the text `if ($Profile -eq 'botdef')` followed by `throw`)
  - `test_docs_never_pass_secret_values_on_the_command_line`: no file under `docs/` (excluding
    `docs/superpowers/`, `docs/security-review-2026-12-13/` and dated results files) has a line
    containing both `put-parameter` and `--value`
  - `test_docs_do_not_keep_root_as_admin_profile`: `docs/phase-0-foundation.md` does not contain `Keep root under its own profile`
  Run: expect 3 failures.

- [x] **Step 2: `lab.ps1`.** Default `-Profile` to `botdef-admin`. Before `Push-Location`, for actions
  other than `init` and `output`, throw: `"The botdef operator role cannot create the lab's unbounded roles or its budget. Use -Profile botdef-admin."`

- [x] **Step 3: Docs.**
  - `temporary-aws-lab.md` step 1: `aws login --profile botdef-admin --region us-east-1`, with one
    sentence on why (the operator role is limited to the dev stack's boundary).
  - `phase-0-foundation.md` §1 and §2c: `botdef-admin` must be an IAM admin user (or IAM Identity
    Center user) with MFA. Root is used only for account-level tasks that need it (billing, account
    settings), never as a CLI profile.
  - `experiment-runbook.md` step 3: create the secret as `botdef-admin` (the operator role can read
    but not write it) without a literal on the command line. Write a randomly generated value to a
    temp JSON file with `[IO.File]::WriteAllText` (UTF-8 without BOM). The file has keys `Name`
    (`/botdef/admin-secret`), `Type` (`SecureString`) and `Value` (base64 of 32 bytes from
    `[Security.Cryptography.RandomNumberGenerator]`). Run
    `aws ssm put-parameter --cli-input-json "file://$tmp" --region us-east-1 --profile botdef-admin`,
    then `Remove-Item $tmp`. Keep the existing name-only existence check.
  - Search `docs/` (same exclusions as the test) for any other `put-parameter ... --value` or
    root-profile instruction and fix it the same way.

- [x] **Step 4: Verify** (suites). **Commit:** `docs(ops): lab runs as botdef-admin; no root CLI profile; admin secret never on the command line`

---

### Task 6: Refuse unreliable evidence (F05, F14)

Completed locally in `9720dfd`.

**Files:**
- Modify: `soc/calibrate.py:17-62`
- Modify: `soc/tests/test_rules_d2.py`
- Modify: `experiment/join.py:104-115` (`match_rates`)
- Modify: `experiment/summarize.py:55-90` (`_stats`)
- Modify: `experiment/tests/test_join.py`, `experiment/tests/test_summarize.py`

**Interfaces:**
- `calibrate(...)` may now also return `{"separable": False, "insufficient": <reason>, "grid": points}`,
  where `<reason>` is one of `"no_labeled_humans"`, `"no_labeled_cycling"`, `"zero_recall"`, with
  neither `chosen` nor `most_conservative`. Existing return shapes are unchanged otherwise.
- `match_rates(joined) -> dict[str, float]` gains `"app_match_rate"`: of the rows with an API
  Gateway record (`apigw_status is not None`), the fraction with `app_outcome is not None`; `0.0` when none.
- `_stats(...)` gains `"reservation_replays"` (cart 201 with `app_outcome == "reserved_retry"`) and
  `"unknown_outcomes"` (`/cart` or `/checkout` rows with status 200/201 and `app_outcome is None`).
  `"reservations"` excludes replays.

- [x] **Step 1: Failing tests:**
  - `test_calibrate_empty_inputs_insufficient`: `calibrate([], {}, GRID)` → `insufficient == "no_labeled_humans"`, no `chosen`
  - `test_calibrate_single_class_insufficient`: `_scenario(False)` with the human removed from
    `truth` → `"no_labeled_humans"`; with the bots removed → `"no_labeled_cycling"`
  - `test_calibrate_zero_recall_insufficient`: bots labeled but spaced so no grid point flags them
    (e.g. bot sessions 400 s apart) and humans clean → `"zero_recall"`
  - `test_calibrate_cli_reports_insufficient`: `main()` on such inputs returns 1, still writes `calibration.json`
  - Update `test_match_rates_reported` and the empty-input assertion to include `app_match_rate`;
    add `test_app_match_rate_counts_rows_with_gateway_record`
  - In `test_summarize.py`: `test_replays_and_unknown_outcomes_reported_separately`
  Run: expect failures.

- [x] **Step 2: Implement.** In `calibrate`, read `human_n` / `recall_n` from the first grid point
  (they do not vary by point) and return `insufficient` before choosing when either is 0, or when
  every zero-FP point has `recall_successes == 0`. In `main`, when `insufficient` is present, write
  the file, print the reason, and return 1. Implement `match_rates` and `_stats` per the Interfaces block.

- [x] **Step 3: Verify** (suites). Do not regenerate archived outputs. In `docs/experiment-runbook.md`'s
  analysis section, add one line: `app_match_rate` and `unknown_outcomes` must be reported with results.
  **Commit:** `fix(analysis): report insufficient calibration evidence; separate replays, unknown outcomes and app coverage`

---

### Task 7: Narrow state deletion and plan-role log reads (F07, F08)

Completed locally in `f1b07c7`.

**Files:**
- Modify: `infra/envs/foundation/main.tf` (`StateObjects` statement)
- Modify: `infra/envs/foundation/ci_plan.tf` (`plan_permissions`)
- Modify: `scripts/tests/test_infra_static.py:133-136` and `test_plan_role_is_read_only_and_main_only`
- Modify: `docs/phase-0-foundation.md`

- [x] **Step 1: Failing tests:**
  - Rewrite the state assertion: among `deploy` statements, `s3:DeleteObject` appears in exactly one
    statement, whose only resource is `.../envs/dev/terraform.tfstate.tflock`; a separate statement
    grants `s3:GetObject` and `s3:PutObject` on `.../envs/dev/terraform.tfstate`. Keep the "nothing
    else beside the dev state" key-set assertion across both.
  - In the plan-role test, require a deny on `"*"` for `logs:GetLogEvents`, `logs:FilterLogEvents`,
    `logs:StartQuery`, `logs:GetQueryResults`, `logs:StartLiveTail`, `logs:Unmask`.

- [x] **Step 2: Implement.** Split the statement (comment-labelled, no `sid`, per Task 1). Add
  the `NoLogContent` deny to `plan_permissions` (a sid there is fine: it is an inline policy, not a boundary source).
  Budget check: the split adds roughly 150 characters to the boundary (Task 1 estimate ~5,416), so it stays under the 5,800 warning line.

- [x] **Step 3: Docs.** In `phase-0-foundation.md`, wherever the plan role is described: plan
  credentials can decrypt dev state, and dev state holds the CloudFront origin secret, so treat the
  plan role as sensitive. Only `main` can assume it. Rotate the origin secret
  (`terraform apply -replace=random_password.<name>` in dev; use the actual resource name from
  `infra/envs/dev/main.tf`) if its exposure is suspected. Remove any wording claiming the plan role cannot reach secrets.

- [x] **Step 4: Verify** (suites, fmt, foundation `validate`). **Commit:** `fix(iam): deploy role may delete only the dev lock file; plan role cannot read log content`

---

### Task 8: Missing token usage is charged at worst case (F13)

Completed locally in `03ba824`.

**Files:**
- Modify: `soc/analyst/run.py:84-87, 128-147` and the totals loop near line 381
- Modify: `soc/tests/test_analyst.py`
- Modify: `docs/phase-6-ai-soc.md`

- [x] **Step 1: Failing tests** (use `FakeBedrock`, `final_turn`, `run`):
  - `test_missing_usage_charged_as_worst_case`: a final turn with `"usage"` deleted → `usage["input_tokens"]`
    equals the `spend.est_tokens(...)` estimate for that request (assert `> 0`),
    `usage["output_tokens"] == max_tokens` used for the call, and `usage["usage_estimated"] == 1`
  - `test_partial_usage_charged_as_worst_case`: `{"inputTokens": 10}` only → input 10, output `max_tokens`, `usage_estimated == 1`
  - `test_reported_usage_not_marked_estimated`: normal turn → `usage_estimated == 0`
  - Run: expect failures.

- [x] **Step 2: Implement.** Initialize `"usage_estimated": 0` in the usage dict. Compute the
  token estimate before every call, even without a budget. For each of `inputTokens` / `outputTokens`
  that is missing or not an int, add the estimate / `max_tokens` and set a flag that increments
  `usage_estimated` once per call. Include `usage_estimated` in the CLI totals and `usage.json`.

- [x] **Step 3: Docs.** In `phase-6-ai-soc.md`'s spend section: the ledger is an estimate, not a
  hard cap. Run one analyst run at a time (prior spend is read once at start). The AWS bill is the
  final authority, and missing usage is charged at worst case.

- [x] **Step 4: Verify** (suites). **Commit:** `fix(analyst): charge missing token usage at worst case and count estimated calls`

---

### Task 9: Hand-off note

Completed locally in `182b55f`.

- [x] **Step 1:** Create `docs/audit-remediation-status.md`, under 40 lines: a table of finding →
  task → commit hash → status. List the owner-only steps still pending, in order:
  1. `./scripts/dev.ps1 -Root foundation -Action plan -Profile botdef-admin`; confirm the size check
     passes and the plan includes the Access Analyzer.
  2. Apply only after the Bedrock account-verification hold clears.
  3. Run the dev deploy when next needed (the cart IAM change ships with it).
  4. Optionally re-run `experiment.summarize` on archived joins to confirm the totals are unchanged.
  List the out-of-scope items from Decision 7.
- [x] **Step 2: Commit.** `docs: audit remediation status and owner hand-off`. Run `git log --oneline docs/phase-6-design..HEAD` and report it.
