# Audit remediation status

All checks below ran locally. No AWS changes have been applied.

| Finding | Task | Commit | Status |
|---|---:|---|---|
| F01 | 1 | `13a9134` | Boundary reduced and checker tested. Rendered sizes pending. |
| F02, F03 | 2 | `2c5a80c` | Cart replay and expiry verified locally. Dev deploy pending. |
| F11, F12 | 3 | `a5ac461` | Lock verified on Python 3.12. CI paths and Terraform minimum updated. |
| External trust | 4 | `b82b392` | ACCOUNT analyzer validated. Foundation apply pending. |
| F04, F09 | 5 | `8c96130` | Lab profile and secret handling checked statically. |
| F05, F14 | 6 | `9720dfd` | Calibration and coverage tests passed. Archives unchanged. |
| F07, F08 | 7 | `f1b07c7` | State and log restrictions verified locally. Foundation apply pending. |
| F13 | 8 | `03ba824` | Missing and partial token usage tested with simulated responses. |

## Owner steps in order

1. Discard any stale plan and run `./scripts/dev.ps1 -Root foundation -Action plan -Profile botdef-admin`.
   Confirm the policy size check passes and the plan includes the ACCOUNT Access Analyzer.
2. Apply the reviewed foundation plan only after the Bedrock account-verification hold clears.
3. Deploy dev when next needed to ship the cart IAM change.
4. Optionally rerun `experiment.summarize` on archived joins in a separate output directory
   to confirm the totals are unchanged.

## Out of scope

F06, F10, F15-F21 (including the F20 README rework), P2.2 and P3.1.
