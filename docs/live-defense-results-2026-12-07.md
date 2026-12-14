# Live defense experiment: 2026-12-07

Baseline against enforced on the dev stack (CloudFront + WAF + API Gateway + Lambda), run
with the [runbook](experiment-runbook.md). The experiment ID is the baseline date: the
baseline ladder ran on 2026-12-07 (US Central; 03:45–05:21 UTC on 12-08) and the enforced
ladder on 2026-12-08 (20:51–22:21 UTC). Both halves use the `2026-12-07` run and results
names so they join and summarize as one experiment.

## Conditions

- **Baseline:** every custom rule in Count, no app-side limits.
- **Enforced** (`infra/envs/dev/conditions/enforced.tfvars`, commit `9caee7a`), calibrated
  from the baseline ladder:
  - `enforce_custom_rules = true` (WAF requires a `session_id` cookie on `/cart` and
    `/checkout`; session rate limit enforced)
  - `max_reservations_per_session = 1`
  - `min_session_age_seconds = 1`
  - `session_rate_limit = 11` per `rate_window_seconds = 60`

Live checks after the enforced apply passed on the first attempt: no cookie → 403 (WAF),
forged cookie → 429 `session_too_new`.

## Results

12 bots per level per condition (24 at L4, which ran a second invocation after hitting the
time limit), 72 scripted humans per condition. 95% Wilson intervals.

| Strategy | Baseline checkout | Enforced checkout | Orders per bot (baseline → enforced) | Bots denied (enforced) |
|---|---|---|---|---|
| scalp-L0 | 12/12 | 12/12 | 5.00 → 1.00 | 12 |
| scalp-L1 | 12/12 | 12/12 | 5.00 → 1.00 | 12 |
| scalp-L2 | 12/12 | 12/12 | 5.00 → 1.00 | 12 |
| scalp-L3 | 12/12 | 12/12 | 5.00 → 5.00 | 0 |
| scalp-L4 | 23/24 | 23/24 | 4.58 → 4.62 | 0 |

| Humans | Checkout | False-positive rate (95% CI) |
|---|---|---|
| Baseline | 72/72 | 0% (0%–5%) |
| Enforced | 72/72 | 0% (0%–5%) |

Denials in the enforced runs, from the joined server logs:

| Level | Response | Count |
|---|---|---|
| L0 | 429 `reservation_limit` | 36 |
| L0 | 429 `session_too_new` | 12 |
| L1 | 429 `reservation_limit` | 48 |
| L2 | 429 `reservation_limit` | 48 |

No WAF blocks and no session rate-limit hits occurred in either condition, and no
Count-mode rule matched any actor.

## Findings

1. **The per-session reservation limit is the only control that changed bot outcomes.**
   It cut bots that keep one cookie (L0–L2) from 5 orders to 1 each: total bot orders fell
   from 350 to 207 (−41%). It did not stop any bot from checking out once.
2. **Cookie cycling defeats every enforced control.** L3 and L4 bots take a fresh session
   per reservation and wait longer than 1 s before `POST /cart`, so neither the reservation
   limit nor the minimum session age touches them. Their results are unchanged.
3. **The calibrated thresholds do not separate bots from humans**, as the baseline
   calibration predicted (`separable: false`, `age_separable: false`): humans reach the cart
   no sooner than 3.9 s and peak at 6 requests per 60 s; non-cycling bots peak at 11, and
   cycling bots wait up to 37.3 s after a fresh session. The human-safe settings (age ≥ 1 s,
   rate 11/60 s) leave all cycling bots through; the rate limit never fired.
4. **No human was affected** under either condition (0/72; the upper bound of the 95%
   interval is 5%).

Calibration (from the baseline): window 60 s; humans min time to first cart 3.906 s, max
6 requests per window; non-cycling bots min of per-bot max requests per window 11;
cookie-cycling bots max session age at `POST /cart` 37.312 s.

## Data integrity

| Run | Requests | WAF match | API GW match | `joined.jsonl` SHA-256 |
|---|---|---|---|---|
| baseline-L0 | 189 | 1.0 | 1.0 | `200e3ea7dced9fd63b21e4112003eff8f8b59719d559f1a82a1682501eb70c05` |
| baseline-L1 | 189 | 1.0 | 1.0 | `ce46d29e5b2d943b59d6eaf9d9668fb33761611c64f4fca09cb3bf3c0ce8d9fd` |
| baseline-L2 | 218 | 1.0 | 1.0 | `635e22a94dc0c1f102811dce6213b1c00bff62a5589ad55d8651656572d9a8b6` |
| baseline-L3 | 262 | 1.0 | 1.0 | `74cbeb76f63f4836baddb606769c2f8df214c432e26e2e0677d5388f97033ba6` |
| baseline-L4 | 252 | 1.0 | 1.0 | `ba5616372be5f647fd2ac01cccf5646bc2f059e0dfa1efac8ffc8094f6623820` |
| baseline-L4b | 248 | 0.9919 | 0.9919 | `4ce52ceb50606f69075839d22cac42726dff1fc5f1dc317b342557137f53bf55` |
| enforced-L0 | 141 | 1.0 | 1.0 | `ab16298c3b8fc3abdad56805e63002bf67b9d2a0fe033d25a57ebd43f7154101` |
| enforced-L1 | 141 | 1.0 | 1.0 | `f60ac4e37c3be434f37c47fbc54a3e041d6a0d8c07a6689eee5c5244163d6196` |
| enforced-L2 | 168 | 1.0 | 1.0 | `1032d27424122e1f098f33466039da3b06b9b1d27f51c0cd0450cb5364e0be35` |
| enforced-L3 | 262 | 1.0 | 1.0 | `e8ba0d98eba0c52114b4335216c7f266895f25c9625ca4030b53b66705264472` |
| enforced-L4 | 252 | 0.9960 | 0.9960 | `994fa9067bdddc0663d6ef4dd9956ee39801ab8d803cfea07139d1d5163d3029` |
| enforced-L4b | 249 | 1.0 | 1.0 | `409c175a2dd0d0a6856dfd0acd98d84205239aeb7481d079fd34060928bf60bc` |

The three unmatched requests (2 in baseline-L4b, 1 in enforced-L4) are client-side records
with `status: 0` and no request or CloudFront ID. The enforced one was sent at 1799.6 s,
just before the 1800 s run limit, where the generator clamps the request timeout to the
time left, so a client-side timeout is the likely cause. The generator then recorded
network failures without a reason (since fixed: such rows now carry `client_timeout` or
`client_network_error`), so whether these reached the server is unknown. They
are 3 of 2,571 requests and are kept in the data as is.

Raw logs (539 files, 7.5 MB) were exported to `experiment/raw/2026-12-07/` before
teardown; joined data and summaries are in `experiment/results/2026-12-07/` (both
git-ignored), with checksums in `experiment/results/2026-12-07/checksums.txt`.

## Teardown

The targeted destroy (`module.app`, `module.logging`, `module.waf`: 78 resources) removed
everything except the Athena workgroup, which failed with `WorkGroup ... is not empty`: the
join's Athena queries leave execution history. The aborted apply left a stale state lock,
released with `terraform force-unlock` after confirming no Terraform process was running.
`force_destroy = true` was added to `aws_athena_workgroup.analytics`, and the workgroup
and the logs bucket were then destroyed.

Confirmed afterwards: no `botdef` Lambda functions, Web ACLs, CloudFront distributions,
Firehose streams or HTTP APIs; the only remaining resources are Phase 0 (state bucket, lock
table, GitHub OIDC deploy role, permissions boundary, budget).

## Limitations

The runbook's [limitations](experiment-runbook.md#limitations) apply: scripted humans,
one source IP, sequential actors, small samples. In addition:

- L4 hit the 1800 s time limit in both conditions, in both invocations. All 24 sessions
  per condition started, but the last one in a run can be cut short; the one L4 bot per
  condition without a checkout may be truncation rather than a defense.
- **Scope of the controls.** The session cap and minimum session age cut orders only for
  bots that keep one session (L0–L2). Session-cycling bots (L3/L4) are unaffected, and this
  lab, with every actor on one shared source IP, cannot test distributed attacks or any
  IP-based control. No WAF rule blocked ladder traffic in either condition
  (`denials_by_kind` has only `app` denials); the WAF denial seen during verification was the
  smoke test of the no-cookie rule, separate from the comparison.
- The CloudFront distribution uses the default certificate, so its
  `minimum_protocol_version = "TLSv1.2_2021"` is not in effect: AWS reports `TLSv1`, and
  every plan shows the difference. A TLS 1.2 floor needs a custom domain and ACM
  certificate.
