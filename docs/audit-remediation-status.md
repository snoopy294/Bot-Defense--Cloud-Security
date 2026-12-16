# Audit remediation status

Findings refer to the [2026-12-15 audit](audit-2026-12-15.md) unless marked as from the
independent review of PR #37. All checks below ran locally or in CI. No AWS changes have
been applied: every fix that touches Terraform is in code only.

## Fixed in code

| Finding | Commit | Status |
|---|---|---|
| F01 | `13a9134` | Shared boundary reduced, and the size checker has unit tests. The checker runs on a rendered `terraform plan`, which has not been run yet, so rendered sizes against the 6,144-character limit are **pending**. |
| F02, F03 | `2c5a80c` | Cart replay read grant and TTL-aligned expiry, verified with unit tests. **Not deployed**: needs the next dev deploy. |
| F11, F12 | `a5ac461` | Lock regenerated and verified on Python 3.12. CI runs on `soc/` pushes; Terraform ≥ 1.11 required. |
| External trust | `b82b392` | ACCOUNT Access Analyzer validated. **Not applied**: needs the foundation apply. |
| F04, F09 | `8c96130` | Lab profile and secret handling checked statically. |
| F05, F14 | `9720dfd` | Calibration and coverage tests passed. Archived totals unchanged. |
| F07, F08 | `f1b07c7` | Deploy role deletes only the dev lock file; plan role denied log content. Verified by static tests. **Not applied**: needs the foundation apply. |
| F13 | `03ba824` | Missing and partial token usage tested with simulated responses. |
| F19 | `860e88c` | README states that viewer TLS uses CloudFront's default certificate. |
| F20 | `860e88c`, `d77eb89`, this pass | README separates completed, deployed, in-code-only and not-implemented work. Phase 6 is marked built and unit-tested, not deployed or evaluated. |
| Review: analyst evidence sufficiency | this pass | Definitive verdicts need a summary and cited evidence. `block_sessions` needs a supported bot verdict. Anything else is downgraded to inconclusive and escalated. Offline tests only. See [phase-6](phase-6-ai-soc.md#report-validation-and-evidence-sufficiency). |
| Review: cross-platform hashes | this pass | Generator and evaluator write LF on every platform. Historical CRLF runs and their published hashes are kept, and no metric changed. See [detection results](detection-results-2026-12-16.md#line-endings-and-cross-platform-hashes). |

## Still open (known risks, not fixed)

- **F06**: the deploy role keeps account-wide API Gateway, CloudFront and log resource policy
  permissions. Workload (Lambda) roles are scoped per function. Mitigation: a dedicated lab
  account.
- **F10**: the `dev` environment approval gates the apply job, not an exact plan. The job
  re-plans after approval and applies that new plan.
- **F21 and the statistical limits**: actors share runs and a source address, and one actor
  can have several sessions. Intervals that assume independence are optimistic (see README,
  Known limitations).
- F15, F16, F17 and F18: accepted lab limitations or deferred, as the audit describes.
- No live evaluation of the AI analyst. It has never called Bedrock.

## Owner steps in order

1. Discard any stale plan and run `./scripts/dev.ps1 -Root foundation -Action plan -Profile botdef-admin`.
   Confirm the policy size check passes on the rendered plan and the plan includes the ACCOUNT
   Access Analyzer.
2. Apply the reviewed foundation plan only after the Bedrock account-verification hold clears.
3. Deploy dev when next needed to ship the cart IAM change.
4. Optionally rerun `experiment.summarize` on archived joins in a separate output directory
   to confirm the totals are unchanged.
