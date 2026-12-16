# Phase 0 — Cloud Foundation & Guardrails (runbook)

Goal: a reproducible, security-scanned IaC pipeline and a keyless deploy path — **before** any
app or AWS spend. Everything here either costs nothing or runs inside the free account plan.

## 0. Install the toolchain (free, one-time)

On Windows with winget:

```powershell
winget install --id Hashicorp.Terraform -e
winget install --id Amazon.AWSCLI -e
winget install --id Python.Python.3.12 -e   # if you prefer 3.12; 3.14 is already present
pip install checkov
winget install --id AquaSecurity.Trivy -e
```

Verify: `terraform -version`, `aws --version`, `checkov --version`, `trivy --version`.

## 1. Create the AWS account (free account plan)

1. Sign up at https://aws.amazon.com/free/ and choose the **free account plan** (it cannot incur
   cash charges until you manually upgrade; gives ~$100 credits). A card is required for identity
   only.
2. Enable MFA on root and reserve it for account-level tasks that require it, such as
   billing or account settings. Never use root as a CLI profile.
3. Configure `botdef-admin` for an IAM admin user or IAM Identity Center admin with MFA.
   Confirm with `aws sts get-caller-identity --profile botdef-admin`.

## 2. Three Terraform roots, applied in order

| Root | Applied by | State key | Owns |
| --- | --- | --- | --- |
| `infra/bootstrap` | admin, once | local | state bucket, state KMS key |
| `infra/envs/foundation` | admin, rarely | `envs/foundation/terraform.tfstate` | GitHub OIDC provider, CI deploy and plan roles, operator user + role, permissions boundary, external access analyzer, budget, Phase 6 analyst role + Bedrock guardrail |
| `infra/envs/dev` | CI (`deploy-dev`) or the operator (`scripts/dev.ps1`) | `envs/dev/terraform.tfstate` | the experiment stack: app, logging, WAF + CloudFront |

State is locked with S3 lock files (`use_lockfile = true`, Terraform 1.11+); there is no
DynamoDB lock table.

**Deployed vs. in code (as of 2026-12-16):** the deployed foundation has the OIDC provider, the
deploy, plan and operator roles, the operator user, the boundary and the budget. The access
analyzer, the analyst role and the guardrail are in code but not yet applied; the
[audit remediation status](audit-remediation-status.md) lists the pending owner steps.

The split keeps CI away from what governs CI. The deploy role can write only the dev state
object, and the boundary explicitly denies every bounded role any action on the OIDC provider,
the deploy, plan and operator roles, and the boundary itself. A compromised workflow, or a dev
`destroy`, cannot touch the foundation.

### 2a. Bootstrap the remote state backend (one-time)

```powershell
cd infra/bootstrap
terraform init
terraform apply          # encrypted, versioned state bucket + CMK
terraform output backend_hcl
```

Copy that output into `infra/envs/foundation/backend.hcl` and `infra/envs/dev/backend.hcl`
(templates: `backend.hcl.example`). Set `key` to each root's state key from the table above.

### 2b. Apply the foundation root (admin credentials)

```powershell
cd ../envs/foundation
copy terraform.tfvars.example terraform.tfvars   # github_repo, email, state_kms_key_arn
cd ../../..
./scripts/dev.ps1 -Root foundation -Action init -Profile botdef-admin
./scripts/dev.ps1 -Root foundation -Action plan -Profile botdef-admin
```

The plan prints IAM policy sizes. Treat every older `foundation.tfplan` as stale and
plan again. Review the new plan and apply only after the size check passes.

```powershell
./scripts/dev.ps1 -Root foundation -Action apply -Profile botdef-admin
./scripts/dev.ps1 -Root foundation -Action output -Profile botdef-admin
```

Applying foundation as `botdef-admin` creates a free external access analyzer.
Use the `access_analyzer_arn` output to review active findings.

```powershell
aws accessanalyzer list-findings-v2 --analyzer-arn <access_analyzer_arn> --filter '{"status":{"eq":["ACTIVE"]}}' --profile botdef-admin --region us-east-1
```

Treat an active finding on a `botdef-*` role as an incident. Stop CI deploys and
investigate the role's trust changes in CloudTrail event history.

The admin creates the analyst role without a boundary. Only the operator role
can assume it. The shared boundary blocks IAM changes to the analyst role.
The operator role cannot plan this root, by design: the boundary denies it reads on its own role.

**Accounts where the dev root owned these resources** (before 2026-12-14) were migrated once: the
foundation adopted the OIDC provider, deploy role and policy, boundary and budget with `import {}`
blocks, and the dev root dropped them with `removed { destroy = false }`. Both were deleted after
the migration. To migrate another such account, restore them from commit `e9cb3be`
(`infra/envs/foundation/imports.tf` and the `removed` blocks in `infra/envs/dev/main.tf`), apply the
foundation first (5 to import, 0 to destroy), then dev (0 to destroy).

### 2c. Operator access (replaces root for daily work)

1. In the console, as an admin, give the `botdef-operator` user a password and an MFA device.
   Neither goes through Terraform, so neither reaches state. A passkey works.
2. Use the MFA-protected `botdef-admin` IAM or Identity Center admin profile for bootstrap
   and foundation. Never configure a root CLI profile.
   Add an empty `botdef-user` profile, run `aws login --profile botdef-user` as the IAM user,
   then point the `botdef` profile at the role:

   ```ini
   [profile botdef]
   role_arn = <operator_role_arn>
   source_profile = botdef-user
   duration_seconds = 3600
   region = us-east-1
   ```

   No `mfa_serial`: the console sign-in behind `aws login` already carries MFA, which satisfies
   the trust policy's `aws:MultiFactorAuthPresent` (verified with a passkey, which `mfa_serial`
   could not use anyway). `duration_seconds` must stay at or under 3600: AWS treats an
   `aws login` session as a role session, so this is role chaining, capped at 1 hour. The CLI
   re-assumes the role when it expires, as long as the `aws login` session is still valid.
3. `aws sts get-caller-identity --profile botdef` shows `assumed-role/botdef-operator/...`.

The operator role has the deploy policy plus teardown reads, under the same boundary.

### 2d. Stand up the dev stack

```powershell
cd ../dev
copy terraform.tfvars.example terraform.tfvars   # budget_alert_email
./scripts/dev.ps1 -Action init
./scripts/dev.ps1 -Action plan -Condition baseline
./scripts/dev.ps1 -Action apply
```

## 3. Wire up GitHub (keyless CI)

1. Create the GitHub repo (matching `github_repo` in the foundation tfvars) and push this code.
2. In the repo: **Settings → Secrets and variables → Actions → Variables**, add the repository
   variables `AWS_ROLE_ARN` (the foundation's `github_actions_role_arn` output),
   `AWS_PLAN_ROLE_ARN` (`github_actions_plan_role_arn`),
   `TF_STATE_BUCKET`, `TF_STATE_KMS_KEY_ARN` and `BUDGET_ALERT_EMAIL`.
3. **Settings → Environments**: create `dev`, with yourself as a required reviewer and a
   deployment branch policy that allows only `main`. The deploy role trusts only the
   `environment:dev` subject, so a workflow outside this environment gets no credentials.
4. **Settings → Rules → Rulesets**: protect `main`. Require a pull request and the
   `project-checks` status checks (`test`, `scan`), and block force-pushes and deletion.
5. Push to `main`. `project-checks` runs with no credentials. `deploy-dev` (manual dispatch
   from `main`, with a condition) plans first with the read-only plan role, no approval needed:
   that role trusts only `ref:refs/heads/main`, has `ReadOnlyAccess` capped by the boundary,
   and cannot write state or read the SSM admin token, table items or request logs.
   **Treat plan credentials as sensitive.** They can decrypt dev state, which contains
   the CloudFront origin secret. If you suspect exposure, rotate it in `infra/envs/dev`
   with `terraform apply -replace=random_password.origin` using the active condition.
   The plan runs with `-lock=false` because the role can't write the S3 lock file. With
   `apply` set, the `apply` job then waits for your approval in the `dev` environment, assumes
   the deploy role, plans again with the lock, and applies. Confirm there are **zero** access
   keys stored anywhere.

## 4. Deploy and cleanup matrix

| Action | Removes | Leaves behind |
| --- | --- | --- |
| `dev.ps1 -Action destroy -Condition <c>` | everything in the dev root: app, logging, WAF, CloudFront, alarms, the origin secret | foundation; SSM parameter `/botdef/...` admin token (made out of band); old state versions in the bucket; local `infra/modules/app/build/` archives |
| `terraform destroy` in `infra/envs/foundation` (admin, by hand; the wrapper refuses) | OIDC provider, deploy role, operator user + role, boundary, budget | the operator's console password and MFA device go with the user; state versions; KMS key |
| `terraform destroy` in `infra/bootstrap` | state bucket (must be empty, versions included) | KMS key in its 7-day pending-deletion window |

Destroy in reverse order: dev, foundation, bootstrap. The bootstrap backend can stay between
sessions; it costs effectively nothing. Delete the SSM parameter by hand
(`aws ssm delete-parameter`) and empty `build/` locally if you want no residue.

## Known tradeoffs (be ready to explain these in an interview)

- **Deploy role breadth:** S3, DynamoDB, Lambda, Firehose, Glue, WAF, CloudWatch Logs and
  Athena writes are scoped to `botdef-*` ARNs, plus the dev state object only. API Gateway and
  CloudFront stay on `*`: API ids and distribution ids are random, so there is no name to scope
  on. A short list of account-level reads, and the log-delivery calls behind HTTP API access
  logs, also need `*`. `iam:PassRole` is limited to Lambda, Firehose and CloudWatch Logs.
- **Permissions boundary (`botdef-permissions-boundary`):** this caps the deploy role, the
  operator role and every `botdef-*` role CI creates. `iam:CreateRole` is allowed only with this
  boundary attached. The boundary explicitly denies any IAM action on the deploy and operator
  roles, any OIDC-provider action, edits to itself, and removing it from a project role. CI and
  the operator therefore can't change the foundation. An admin applies it locally.
- **State bucket = crown jewels:** it is KMS-encrypted, versioned, TLS-only, and fully
  public-access-blocked, and its policy refuses writes without the CMK. Anyone with read on it
  can read secrets in state — treat accordingly.
- **`.terraform.lock.hcl` is committed** in every root, and CI inits with `-lockfile=readonly`.

## Phase 0 done when

- [ ] `terraform fmt -check -recursive infra/` passes
- [ ] `checkov -d infra/` and `trivy config infra/` pass (or findings are triaged/justified)
- [ ] `aws sts get-caller-identity` works locally
- [ ] bootstrap, foundation and dev applied, in that order; `github_actions_role_arn` output exists
- [ ] a push to `main` runs the scan workflow green and the deploy workflow assumes the role
- [ ] AWS Budgets shows the zero-spend guard active
