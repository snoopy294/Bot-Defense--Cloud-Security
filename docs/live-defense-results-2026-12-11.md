# Live defense experiment: 2026-12-11

A repeat of the [2026-12-07 experiment](live-defense-results-2026-12-07.md): baseline
against enforced on the dev stack (CloudFront + WAF + API Gateway + Lambda), run with the
[runbook](experiment-runbook.md). It is the first run with the fixes that followed 12-07:

- level 4 runs as four 2-run parts (`L4`–`L4d`, seeds 42–45), so no part hits the 1800 s cap
  (`9d3f62d`);
- a request with no response records why (`client_timeout` or `client_network_error`,
  `4f2c255`);
- an edge 403 counts as a defense denial (`26194ef`).

**Result: the 12-07 findings replicate exactly.** Only the per-session reservation limit
changes bot outcomes. It cuts bots that keep one session (L0–L2) from 5 orders to 1.
Session-cycling bots (L3, L4) are untouched, and no human was affected.

## Timeline (UTC)

| When | What |
|---|---|
| 12-11 20:02 | Baseline verify passed (origin rejected direct access, session cookie, inventory reset, checkout retry, telemetry in all three log streams) |
| 12-11 20:04–21:45 | Baseline ladder L0–L4d, every part `completed` |
| 12-11 21:52 | Joins, summary and calibration; `enforced.tfvars` written |
| 12-11 21:53–21:54 | Enforced apply (WAF ACL, cart Lambda, CloudFront updated in place); edge check: no cookie → 403, forged cookie → 429 |
| 12-11 21:54–22:04 | Enforced L0, L1 |
| 12-11 22:04–23:05 | Enforced L2, **invalid**: the machine slept mid-run (below) |
| 12-11 23:07–23:27 | Enforced L2 re-run, L3 |
| 12-11 23:27 | The pipeline process ended at the start of enforced L4; no 12-11 L4 data is in the results |
| 12-14 06:13–06:40 | Resumed: edge check passed again; L4 completed; L4b **stopped** for a shutdown (below) |
| 12-14 19:04–19:53 | Resumed: L4b (from the start), L4c, L4d |
| 12-14 ~20:00 | Joins (all 8 enforced runs matched on the first pass), summary, raw-log export, destroy |

The enforced stack stayed deployed and unchanged from 12-11 21:53 to 12-14 20:01: no apply
ran in between, and each resume re-checked the edge before sending traffic.

## Conditions

- **Baseline:** every custom rule in Count mode, no app-side limits.
- **Enforced** (`infra/envs/dev/conditions/enforced.tfvars`, `dce0e2a`), recalibrated from
  this experiment's baseline. The values came out identical to 12-07:
  - `enforce_custom_rules = true` (WAF requires a `session_id` cookie on `/cart` and
    `/checkout`; the session rate limit is enforced)
  - `max_reservations_per_session = 1`
  - `min_session_age_seconds = 1`
  - `session_rate_limit = 11` per `rate_window_seconds = 60`

## Results

12 bots per level per condition (24 at L4, which ran in four parts of 6 bots), plus 72
scripted humans per condition. Intervals are 95% Wilson.

| Strategy | Baseline checkout | Enforced checkout | Orders per bot (baseline → enforced) | Bots denied (enforced) |
|---|---|---|---|---|
| scalp-L0 | 12/12 | 12/12 | 5.00 → 1.00 | 12 |
| scalp-L1 | 12/12 | 12/12 | 5.00 → 1.00 | 12 |
| scalp-L2 | 12/12 | 12/12 | 5.00 → 1.00 | 12 |
| scalp-L3 | 12/12 | 12/12 | 5.00 → 5.00 | 0 |
| scalp-L4 | 24/24 | 24/24 | 5.00 → 5.00 | 0 |

Total bot orders fell from 360 to 216 (−40%). Every bot still checked out at least once
(95% CI for checkout success: 76%–100% for L0–L3, 86%–100% for L4).

| Humans | Checkout | False-positive rate (95% CI) |
|---|---|---|
| Baseline | 72/72 | 0% (0%–5%) |
| Enforced | 72/72 | 0% (0%–5%) |

Denials in the enforced runs, from the joined server logs (all app-side, `denials_by_kind:
app = 36` bots):

| Level | Response | Count |
|---|---|---|
| L0 | 429 `reservation_limit` | 36 |
| L0 | 429 `session_too_new` | 12 |
| L1 | 429 `reservation_limit` | 48 |
| L2 | 429 `reservation_limit` | 48 |

There were no WAF blocks and no session rate-limit hits in either condition. No Count-mode
rule matched any actor, and no human request was denied.

## Findings

1. **The per-session reservation limit is still the only control that changes bot
   outcomes.** It holds bots that keep one cookie (L0–L2) to 1 order each, down from 5. It
   doesn't stop any bot from checking out once.
2. **Cookie cycling still defeats every enforced control.** L3 and L4 bots take a fresh
   session for each reservation and wait more than 1 s before `POST /cart`. Neither the
   reservation limit nor the minimum session age touches them.
3. **The thresholds still don't separate bots from humans**
   (`separable: false`, `age_separable: false`):
   - Humans reach the cart after at least 3.95 s and peak at 6 requests per 60 s.
   - Non-cycling bots peak at 11 requests per 60 s.
   - Cycling bots wait up to 37.7 s after a fresh session.

   The human-safe settings (age ≥ 1 s, rate 11 per 60 s) let every cycling bot through, and
   the rate limit never fired.
4. **No human was affected** in either condition (0 of 72; the upper bound of the 95%
   interval is 5%).
5. **The L4 shortfall on 12-07 was truncation, not a defense.** With L4 split under the time
   cap, 24/24 L4 bots check out in both conditions, against 23/24 on 12-07. That's the
   result the 12-07 limitations section predicted.

### Against 2026-12-07

| Measure | 2026-12-07 | 2026-12-11 |
|---|---|---|
| Calibrated enforced values | age 1 s, rate 11/60 s, 1 reservation | same |
| Human min time to first cart | 3.906 s | 3.953 s |
| Human max requests per window | 6 | 6 |
| Non-cycling bots, min of per-bot max requests per window | 11 | 11 |
| Cycling bots, max session age at `POST /cart` | 37.312 s | 37.656 s |
| L0–L2 orders per bot, enforced | 1.00 | 1.00 |
| L3 / L4 orders per bot, enforced | 5.00 / 4.62 | 5.00 / 5.00 |
| Enforced denials (L0 / L1 / L2) | 48 / 48 / 48 | 48 / 48 / 48 |
| Human false positives | 0/72 per condition | 0/72 per condition |
| Unmatched requests | 3 of 2,571 | 0 of 2,628 |

L4's layout differs between the two experiments. On 12-07 it ran as two 4-run invocations;
here it ran as four 2-run parts, which resets the drop's stock every 2 runs instead of every
4. Nothing sold out in either experiment, so the counts are comparable.

## Invalid and interrupted runs

Two partial runs were set aside under `adversary/runs/` and are **not** in the joins or the
summary:

- **`2026-12-11-invalid-slept-enforced-L2`:** the laptop went to sleep during enforced L2.
  The run took an hour of wall-clock time, sent 80 requests across 12 of its 24 sessions,
  and ended with `stop_reason = time_limit`. Its timing data is meaningless, so L2 was
  re-run from the start (23:07–23:15, `completed`).
- **`2026-12-11-invalid-stopped-enforced-L4b`:** stopped by the operator on 12-14 so the
  machine could be shut down. It has no manifest. L4b was re-run from the start with the
  same seed (43) after the resume.

Separately, the pipeline process ended on 12-11 at the start of enforced L4, before writing
any usable data. L4 was run in full when the pipeline resumed on 12-14. Every run in the joins
ended with `stop_reason = completed`.

## Data integrity

| Run | Requests | WAF match | API GW match | `joined.jsonl` SHA-256 |
|---|---|---|---|---|
| baseline-L0 | 189 | 1.0 | 1.0 | `8413a33f7de690e8e2a2ed53c904fde411caeff839367958c34af27e6edd99c4` |
| baseline-L1 | 189 | 1.0 | 1.0 | `b98a21e6e250dddba880a1caee1948b88e119b5119b987c0fe17c2782d0785a9` |
| baseline-L2 | 218 | 1.0 | 1.0 | `a7eabc46f0ffa3bfcde5d1c010efa7bd3c4aa2e12c5b2c8df8f4df3a0231ae22` |
| baseline-L3 | 262 | 1.0 | 1.0 | `a2a42d496805918e1108e779ae077b923a042cd254285de003e484f9cc07a2ad` |
| baseline-L4 | 134 | 1.0 | 1.0 | `016fdd99b899c3a83936f696fcba7ec9ed2a87d0d4001a39f5b636d9a2be4926` |
| baseline-L4b | 130 | 1.0 | 1.0 | `dc520f755f3cc0a7f6d855b77de807546cb57e1cc9613ae0861ee7f347c279a1` |
| baseline-L4c | 132 | 1.0 | 1.0 | `6b7fe4a95a0f27fa188ea36409f28e225533d0dbea266796d6d850784ad754b3` |
| baseline-L4d | 133 | 1.0 | 1.0 | `6fd793bee3764d1df3d81f0dedc5605d2bad63bcb8b2d124302ff18ff334d2e9` |
| enforced-L0 | 141 | 1.0 | 1.0 | `aec9973397208052508de48f2f5d04ca6c35832a9d8313e231cd8848db60a0df` |
| enforced-L1 | 141 | 1.0 | 1.0 | `b078df8f57c0132d5e578646d284c621b98f1574dfbab8d2a8d351a155d5b435` |
| enforced-L2 | 168 | 1.0 | 1.0 | `51ba12428c942822fb242741a89cea8bc8b7e2e5ea1a5a6f50d5fe1a9a180410` |
| enforced-L3 | 262 | 1.0 | 1.0 | `457052cf82fd786c6145e42ac2b7d81d7f4148081df0d9551adc554d35c71daa` |
| enforced-L4 | 134 | 1.0 | 1.0 | `88576f1c11369d951dae8602f29611f6be1d299b69bdff6aaa1c85b462bdaf3e` |
| enforced-L4b | 130 | 1.0 | 1.0 | `9ead310ed4e52cbc84477e1cb6ec46821a9b1166c2d547414807905892e01d43` |
| enforced-L4c | 132 | 1.0 | 1.0 | `43727da7bb0adb3e6c50ecc9d01b834af06b50c2d8074fb28b48816dd8102a1e` |
| enforced-L4d | 133 | 1.0 | 1.0 | `50d1b47791f74464978acb141d483a90d4cb563c08b369012a3a39280cbb87e5` |

All 2,628 requests matched both the WAF and the API Gateway logs. No request went without a
response, so neither of the new no-response reasons appears.

Raw logs (641 files, 9.8 MB) were exported to `experiment/raw/2026-12-11/` before teardown.
Joined data and summaries are in `experiment/results/2026-12-11/` (both git-ignored), with
checksums in `experiment/results/2026-12-11/checksums.txt`.

The canonical summary is `summary-reviewfix/`, regenerated on 2026-12-14 with the summarizer
fixed in the 2026-12-13 review. Its numbers are identical to `summary/`; it adds only
`denials_by_kind`.

## Teardown

The targeted destroy removed all 78 resources in one pass. The Athena workgroup fix from
12-07 (`force_destroy = true`) held. Checked afterwards: no `botdef` Lambda functions, Web
ACLs, CloudFront distributions or HTTP APIs remain.

## Limitations

The runbook's [limitations](experiment-runbook.md#limitations) apply: scripted humans, one
source IP, sequential actors, small samples. The scope limits from
[12-07](live-defense-results-2026-12-07.md#limitations) also still hold:

- the controls only reach single-session bots;
- the lab can't test distributed or IP-based attacks or controls;
- the CloudFront default certificate leaves TLS 1.2 unenforced.

Two caveats are new in this run:

- **The enforced half spans three days.** It ran on 12-11 and 12-14, with no changes to the
  stack in between. Daily patterns in AWS edge behavior aren't controlled for, but this
  lab's synthetic, single-IP traffic is unlikely to be sensitive to them.
- **The two invalid runs were set aside, not analysed.** They are kept for audit only.
