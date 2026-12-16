# Cloud-Security Bot-Defense Lab

A personal AWS security lab. It deploys a small "limited drop" shopping API behind CloudFront
and AWS WAF with Terraform, sends it scripted bot and human traffic, measures what the defenses
actually stop, and then tears it down. All of it is driven from code: infrastructure, traffic,
log analysis and the offline bot classifier.

## Headline result: the December defense experiment

A baseline vs. enforced experiment on the full stack, run on 2026-12-07 and
**replicated on 2026-12-11 with identical findings**
([12-11 write-up](docs/live-defense-results-2026-12-11.md),
[12-07 write-up](docs/live-defense-results-2026-12-07.md)).
Per condition: 72 scripted bots across five escalating levels (L0–L4) and 72 scripted humans,
every request joined to the WAF and API Gateway logs (2,628 of 2,628 matched on 12-11).

| Measure (2026-12-11) | Baseline | Enforced |
|---|---|---|
| Total bot orders | 360 | **216 (−40%)** |
| Orders per bot, single-session bots (L0–L2) | 5 | 1 |
| Orders per bot, cookie-cycling bots (L3–L4) | 5 | 5 |
| Bots that completed at least one checkout | 72/72 | **72/72** |
| Scripted humans denied | 0/72 | **0/72** (95% CI 0%–5%) |

What the numbers say:

- **The only control that changed bot outcomes was the per-session reservation limit.** It held
  bots that keep one session to a single order.
- **Every simulated bot still checked out at least once**, in both conditions (95% CI for
  checkout success: 76%–100% per level for L0–L3, 86%–100% for L4). The defenses reduced volume;
  they did not stop scalping.
- **Cookie-cycling bots (L3, L4) defeated every enforced control.** A fresh session per
  reservation sidesteps the per-session limit and the minimum session age.
- **No scripted human was denied.** Zero denials in 72 actors bounds the false-positive rate
  below about 5% at 95% confidence. It does not show it is zero, and the humans are scripts.
  These intervals assume independent actors, which overstates their precision (see
  [Known limitations](#known-limitations)).
- Calibration found **no human-safe threshold that separates bots** on session age or request
  rate, which is why the WAF session-rate rule never fired.

## What the project demonstrates

- **Terraform-managed AWS infrastructure.** Three roots (bootstrap, foundation, dev) with remote
  state in an encrypted, versioned S3 bucket locked by S3 lock files.
- **Edge-to-data application stack.** CloudFront → AWS WAF (managed rule groups plus custom
  session and rate rules) → API Gateway HTTP API with a Lambda authorizer → five Lambda
  functions → four DynamoDB tables. The origin rejects requests that bypass CloudFront.
- **Centralized telemetry and Athena analysis.** WAF logs, API Gateway access logs and
  structured Lambda logs flow through Kinesis Data Firehose into partitioned S3, with Glue tables
  for Athena. CloudWatch alarms on log freshness and API 5xx go to SNS.
- **OIDC authentication and IAM privilege separation.** GitHub Actions gets short-lived
  credentials via OIDC: a read-only plan role (trusts `main` only) and a deploy role (trusts the
  `dev` environment, which requires approval). A human operator role requires MFA. A shared
  permissions boundary stops CI and the operator from changing the foundation that governs them.
  Each Lambda function has its own narrowly scoped role. The deploy role is broader, see
  [Known limitations](#known-limitations).
- **Automated infrastructure security scanning.** Every pull request runs Checkov and Trivy on
  the Terraform, `terraform fmt` and `validate`, and the Python test suites from a hash-pinned
  lock file.
- **Offline behavioral classification.** A dependency-free logistic regression and a fixed-rule
  baseline, evaluated on held-out runs
  ([results](docs/detection-results-2026-12-16.md)).
- **Replicated live findings.** The experiment was run twice with the same calibration and
  produced the same conclusions, with the analysis pipeline, checksums and invalid runs
  documented.

## Architecture

```mermaid
flowchart LR
  subgraph LOCAL["Laptop: traffic and offline analysis"]
    ADV["adversary/<br/>scripted bots L0-L4 + scripted humans<br/>independent labels"]
    JOIN["experiment/<br/>Athena export, request join, summary, calibration"]
    DET["detection/<br/>logistic regression + fixed-rule baseline"]
    SOC["soc/rules<br/>offline detection rules D1, D2"]
  end

  subgraph AWS["AWS, deployed"]
    subgraph DEV["Dev stack: applied per experiment, destroyed after"]
      CF["CloudFront"] --> WAF["AWS WAF<br/>managed + custom rules"]
      WAF --> APIGW["API Gateway HTTP API<br/>Lambda authorizer"]
      APIGW --> LAMBDA["Lambda<br/>catalog, cart, checkout, admin"]
      LAMBDA --> DDB[("DynamoDB<br/>sessions, products, reservations, orders")]
      WAF -. "WAF logs" .-> FH["Kinesis Data Firehose"]
      APIGW -. "access logs" .-> CWL["CloudWatch Logs"]
      LAMBDA -. "app logs" .-> CWL
      CWL -. "subscription filters" .-> FH
      FH --> S3[("S3 log bucket<br/>partitioned")]
      S3 --> ATH["Glue + Athena"]
      FH -. "freshness" .-> ALARM["CloudWatch alarms"]
      APIGW -. "5xx" .-> ALARM
      ALARM --> SNS["SNS email"]
    end
    subgraph FOUND["Foundation: retained"]
      STATE[("S3 state bucket + KMS key<br/>S3 lock files")]
      OIDC["GitHub OIDC provider<br/>plan, deploy, operator roles<br/>permissions boundary, budget"]
    end
  end

  subgraph FUTURE["Not implemented or not yet run"]
    AI["AI SOC analyst on Bedrock<br/>built and unit-tested, never run"]
    RT["Real-time ML scoring"]
    AUTO["Automated WAF blocking"]
    GD["GuardDuty, Security Hub, CloudTrail trail"]
  end

  GHA["GitHub Actions<br/>Checkov, Trivy, tests"] -- "OIDC" --> OIDC
  OIDC -. "plan / approved apply" .-> DEV
  ADV -- "HTTPS" --> CF
  ATH -- "query results" --> JOIN
  ADV -- "client records" --> JOIN
  ADV -- "client records" --> DET
  JOIN --> SOC
```

## Status

| Area | Status |
|---|---|
| Foundation (state, OIDC, CI roles, operator, boundary, budget) | Deployed and retained, at the version that predates this branch's foundation changes |
| Foundation changes in code, **not applied** | Smaller shared boundary, IAM Access Analyzer, analyst role and guardrail, deploy-role lock-file-only delete, plan role denied log content ([status](docs/audit-remediation-status.md)) |
| Dev stack (app, WAF, CloudFront, telemetry, Athena) | Deployed for each experiment, then destroyed. Not running now. The cart retry IAM fix is in code and has not been deployed |
| IAM policy structure | Verified by static tests and a policy-size checker. Rendered sizes against AWS's 6,144-character limit are still pending: they need a `terraform plan` |
| Live defense experiment | Completed 2026-12-07, replicated 2026-12-11 |
| Minimal lab (no WAF or CloudFront) | Completed 2026-09-16 ([results](docs/aws-lab-results-2026-09-16.md)) |
| Offline classifier | Completed on synthetic and live data ([results](docs/detection-results-2026-12-16.md)) |
| Offline detection rules (`soc/rules`) | Implemented and unit-tested; D2 calibrated on the 2026-12-07 joins |
| AI SOC analyst (`soc/analyst`, [Phase 6](docs/phase-6-ai-soc.md)) | Built and unit-tested; its IAM role and guardrail are not applied and it has never called Bedrock |
| Real-time ML scoring, automated blocking, GuardDuty / Security Hub, CloudTrail trail | Not implemented |

## Repository layout

```
infra/        Terraform
  bootstrap/    one-time: state bucket + KMS key (local state)
  envs/foundation/  OIDC provider, CI and operator roles, boundary, budget, analyst role (not applied)
  envs/dev/     the experiment stack, fully destroyable; conditions/ holds baseline and enforced tfvars
  envs/lab/     the minimal 2026-09-16 lab, local state
  modules/      app, waf (with CloudFront), logging, iam-oidc
app/          Lambda handlers: authorizer, catalog, cart, checkout, admin
adversary/    bounded traffic generator for a target we own: bot levels L0-L5, scripted humans
experiment/   Athena export, client-to-server request join, summaries, calibration
detection/    offline logistic regression and fixed-rule baseline
soc/          offline detection rules and incidents; Phase 6 AI analyst (not yet run)
scripts/      dev.ps1 / lab.ps1 wrappers, deployment verifiers, policy size check, static tests
docs/         runbooks and dated results
.github/      CI (tests and IaC scanning) and the manual OIDC deploy workflow
pokemon-monitor/  the original stock-monitor project that inspired the lab
```

## Try it

Everything below runs locally with no AWS account or credentials (Python 3.12 matches CI).

```powershell
python -m pip install --require-hashes -r requirements-dev.lock

# tests: the same suites CI runs
cd app; python -m pytest -q; cd ..
cd pokemon-monitor; python -m pytest -q; cd ..
python -m pytest -q scripts/tests adversary/tests detection/tests experiment/tests soc/tests

# Terraform checks without a backend
terraform fmt -check -recursive infra/
terraform -chdir=infra/envs/dev init -backend=false
terraform -chdir=infra/envs/dev validate
trivy config --severity HIGH,CRITICAL infra/

# offline classifier on the synthetic fixture
python -m adversary.generate --fixture --output adversary/runs/fixture --seed 42
python -m detection.evaluate --input adversary/runs/fixture --output detection/reports/fixture
```

Live deployment needs your own AWS account: start with the
[foundation runbook](docs/phase-0-foundation.md), then the
[experiment runbook](docs/experiment-runbook.md). The cheaper
[temporary lab](docs/temporary-aws-lab.md) deploys only the app, without WAF or CloudFront.

## Cost

The retained foundation costs about $1 a month (the state KMS key) plus cents of S3 storage.
The dev stack adds WAF, CloudFront, Firehose and Athena charges while it is up, so it is
destroyed after each experiment. The AWS budget is an alert, not a spending cap.

## Known limitations

- **The experiment is small and synthetic.** Scripted humans, one source IP, sequential actors,
  12–24 bots per level. Distributed and IP-based attacks and controls are out of scope.
- **The observations are correlated.** Actors share runs, levels, scripts and one source
  address, and one actor can contribute several sessions. Wilson intervals and per-session
  rule rates treat these as independent samples, so the real uncertainty is wider than
  reported. The classifier holds out whole runs, but only a few runs per date, so its
  held-out estimates are also optimistic. Resampling whole runs needs more independent runs.
- **The controls reach only single-session bots.** Cookie cycling defeats all of them.
- **The classifier is offline and whole-history.** It separates two scripted behaviors; it has
  not been tested on unseen strategies, early detection or real users.
- Cart stock is consumed at reservation and only an admin reset reclaims it
  ([app/README.md](app/README.md)). The catalog returns all items in one response.
- Viewer TLS uses CloudFront's default certificate; a TLS 1.2 floor needs a custom domain.
- There is no CloudTrail trail; the 90-day Event history is the audit source
  ([phase 2](docs/phase-2-observability.md)).
- **The deploy role keeps broad permissions.** Function roles are scoped per handler. The CI
  deploy role can still change API Gateway, CloudFront and log resource policies account-wide
  (audit F06, open). Use a dedicated lab account.
- **Approval covers the job, not an exact plan.** The `dev` environment approval gates the
  apply job. That job then runs a fresh `terraform plan` and applies it, so what gets applied
  can differ from the plan a reviewer saw (audit F10, open). Re-read the apply job's plan
  output before trusting a deploy.

## Documents

| Document | What it is |
|---|---|
| [live-defense-results-2026-12-11](docs/live-defense-results-2026-12-11.md) | Replication run, canonical numbers |
| [live-defense-results-2026-12-07](docs/live-defense-results-2026-12-07.md) | First full defense experiment |
| [detection-results-2026-12-16](docs/detection-results-2026-12-16.md) | Offline classifier, synthetic vs. live |
| [aws-lab-results-2026-09-16](docs/aws-lab-results-2026-09-16.md) | First minimal lab deployment |
| [experiment-runbook](docs/experiment-runbook.md) | How the experiment is run |
| [phase-0-foundation](docs/phase-0-foundation.md), [phase-2-observability](docs/phase-2-observability.md), [phase-3-waf](docs/phase-3-waf.md) | Build runbooks |
| [phase-6-ai-soc](docs/phase-6-ai-soc.md) | AI SOC analyst design (not yet run) |
| [security-review-2026-12-13](docs/security-review-2026-12-13/), [audit-remediation-status](docs/audit-remediation-status.md) | Reviews and fixes |

> **Origin:** the lab grew out of a Pokemon TCG stock monitor (`pokemon-monitor/`). The
> `adversary/` generator was written separately: it targets only infrastructure we own and does
> not reuse retailer adapters or evasion techniques.
