# Offline detection results: 2026-12-16

A reproducible summary of the offline behavioral classifier in [`detection/`](../detection/README.md):
a standard-library logistic regression and a fixed-rule baseline. Nothing here ran against AWS.
Every number below came from `detection.evaluate` run locally on data that already existed. No
new traffic was generated.

There are three bodies of evidence. They must not be compared as if they were one result:

| Source | Kind | Status |
|---|---|---|
| Synthetic fixture (`--fixture`, seed 42) | Generated offline, never sent to AWS | Regenerated 2026-12-16 |
| 2026-12-11 baseline runs | Live traffic against the dev stack, client-observed | Re-evaluated offline 2026-12-16 |
| 2026-12-07 baseline runs | Live traffic, same design, earlier run | Re-evaluated offline 2026-12-16, as a replication |
| 2026-09-16 lab run | Live, earlier two-behavior generator | Historical; [published 2026-09-16](aws-lab-results-2026-09-16.md), local data no longer present |

## Method

- **Sample:** one actor's complete request history. The label comes from the generator's
  independent `labels.jsonl`, never from the request stream.
- **Features (allowlist):** request count, mean inter-request interval, catalog-request fraction,
  cart-request fraction. IDs, labels, scenario names, cookies, HTTP status and checkout outcome
  are excluded from model inputs.
- **Fixed-rule baseline:** flag an actor with at least 7 requests of which at least 60% are
  catalog requests. It was written for the September polling bot and was not changed afterwards.
- **Logistic regression:** standardized features (training-partition statistics only), full-batch
  gradient descent, 1,000 iterations, learning rate 0.1, L2 0.01, threshold 0.5. All fixed before
  evaluation; no tuning on the test set.
- **Split:** whole runs (one run = one batch of 6 actors on a shared drop) are held out at random
  with seed 42: one third of runs, rounded down. No actor appears in both partitions.
- **Live data used:** the **baseline** condition only (all custom WAF rules in Count mode, no
  app-side limits), so the classifier sees behavior that no control has altered. The enforced
  runs are not used here.

## Results

### Synthetic fixture (plumbing check, not evidence)

4 runs, 24 actors; train 18 actors (3 runs), test 6 actors (1 run: 3 bot, 3 human).

| Detector | TP | FP | TN | FN | Precision | Recall | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|
| Fixed rule | 0 | 0 | 3 | 3 | n/a (0 flagged) | 0.00 | 0.00 |
| Logistic regression | 3 | 0 | 3 | 0 | 1.00 | 1.00 | 0.00 |

The fixture shows that the code runs end to end and is deterministic. With 3 actors per class,
its intervals are uninformative (recall 3/3: 95% Wilson 44%–100%).

### Live, 2026-12-11 baseline (primary)

8 baseline invocations (levels L0–L3 and the four L4 parts), 24 runs, 144 actors: 72 scripted
humans (`browse-shop`) and 72 bots (`scalp-L0`…`scalp-L4`). Train 96 actors (16 runs); test 48
actors (8 runs): 24 humans and 24 bots (L1 9, L2 3, L3 6, L4 6; no L0 run was drawn for test).

| Detector | TP | FP | TN | FN | Precision | Recall (95% CI) | FPR (95% CI) |
|---|---:|---:|---:|---:|---:|---:|---:|
| Fixed rule | 0 | 0 | 24 | 24 | n/a (0 flagged) | 0.00 (0%–14%) | 0.00 (0%–14%) |
| Logistic regression | 24 | 0 | 24 | 0 | 1.00 | 1.00 (86%–100%) | 0.00 (0%–14%) |

Learned weights (standardized): request count +2.22, mean interval +0.61, catalog fraction −0.32,
cart fraction +1.78; bias +0.05. Request count and cart fraction carry the decision: the scalping
bots make more requests and spend more of them on the cart than the scripted shopper.

### Live, 2026-12-07 baseline (replication)

Same design: 144 actors (72 / 72), train 96, test 48 (24 humans; bots L0 6, L1 3, L3 3, L4 12).

| Detector | TP | FP | TN | FN | Precision | Recall (95% CI) | FPR (95% CI) |
|---|---:|---:|---:|---:|---:|---:|---:|
| Fixed rule | 0 | 0 | 24 | 24 | n/a (0 flagged) | 0.00 (0%–14%) | 0.00 (0%–14%) |
| Logistic regression | 23 | 0 | 24 | 1 | 1.00 | 0.96 (80%–99%) | 0.00 (0%–14%) |

The 12-07 L4 runs ended at the 1,800 s time limit (see that
[write-up](live-defense-results-2026-12-07.md)); the one missed bot was in a held-out L4 run.
Weights came out within 0.15 of the 12-11 model on every feature.

## What this does and does not show

It shows that, offline and given an actor's whole history, four simple features separate this
lab's scripted scalping bots from its scripted shopper, and that the result repeats across two
independent live collections.

It does **not** show:

- **Real-world detection.** The "humans" are one scripted behavior, not people. Perfect separation
  of two scripts is expected and says little about real traffic.
- **Generalization to new bots.** Every held-out bot used a strategy that also appeared in
  training. No strategy was held out.
- **Early detection.** The model sees the complete history after the fact. It is not scored in
  real time and blocks nothing.
- **Server-side truth.** Features are client-observed. The live runs were joined to WAF and API
  Gateway logs for the defense experiment (100% match), but this classifier reads the client
  record.
- **That the fixed rule is useless.** It targets the September polling bot (many catalog
  requests). The December scalpers go straight for the cart, so it flags nothing. That is a
  mismatch in threat model, recorded here rather than tuned away.

Small samples: 24 actors per class in each test set give 95% intervals about 14 points wide.

## Provenance

Raw runs (`adversary/runs/`) and reports (`detection/reports/`) are git-ignored and stay local:
they contain request-level records. Dataset checksums (from each run's `manifest.json`, verified
by the evaluator before feature extraction), first 16 hex digits:

| Run | Actors (H/B) | `requests.jsonl` | `labels.jsonl` |
|---|---|---|---|
| 2026-12-11-baseline-L0 | 12/12 | `8d5f6fd55342ee1c` | `208a4a2833e3b1ab` |
| 2026-12-11-baseline-L1 | 12/12 | `055f7ecb5a62160c` | `df30dadc6cf88511` |
| 2026-12-11-baseline-L2 | 12/12 | `e71156ad6c7c2318` | `1dee52acb530d21f` |
| 2026-12-11-baseline-L3 | 12/12 | `ab9d3073828372e7` | `8352fc215f4f57da` |
| 2026-12-11-baseline-L4 | 6/6 | `3c610bb0e9cc1c1e` | `167d7f337208b37d` |
| 2026-12-11-baseline-L4b | 6/6 | `3b496b56ea4f87ca` | `1f94450e76560691` |
| 2026-12-11-baseline-L4c | 6/6 | `91dd3d1377b630bb` | `c511dff9ed201c64` |
| 2026-12-11-baseline-L4d | 6/6 | `483268be47bebb1a` | `15b8141942073c39` |
| 2026-12-07-baseline-L0 | 12/12 | `bae17b9ae30ee128` | `c7f31bb0a395bc51` |
| 2026-12-07-baseline-L1 | 12/12 | `14d07b2c41601f71` | `b8c7aaa54ae92d87` |
| 2026-12-07-baseline-L2 | 12/12 | `81774062eef23748` | `05574ea98e72497e` |
| 2026-12-07-baseline-L3 | 12/12 | `e8190e9bb70b7a68` | `7d29a655edebb4b1` |
| 2026-12-07-baseline-L4 | 12/12 | `73aeb276d8ac9599` | `23e6603dd25af079` |
| 2026-12-07-baseline-L4b | 12/12 | `a0a0218f44bbb60a` | `1dc9e01a40e512bf` |
| fixture (seed 42) | 12/12 | `c6688ec76caf295e` | `356be8224567f100` |

`report.json` SHA-256 as originally published, from Windows, which two independent runs
reproduced byte for byte:

- fixture: `912afecac50bd85db4fe82514e6c7aaccc67a74561eef1766f5d1454b6e3b08d`
- 2026-12-11 baseline: `afe95f2628c59aef0723de796769b3a48c129099a68276de81f8d796d404ecaf`
- 2026-12-07 baseline: `77c2c81fcfe8f4e6554be1fba38ba5044cba60fe99e0318b7114d155e599b147`

### Line endings and cross-platform hashes

The values above, and the fixture row of the table, were produced before outputs had a fixed
line ending. Python's text writer then wrote CRLF on Windows and LF on Linux, so the same
seed gave different bytes. An independent Linux reproduction got the same fixture metrics
with report hash `52a64089…f3f5fe`. The difference was confirmed to be CRLF versus LF only.

`adversary.generate` and `detection.evaluate` now write LF on every platform. Historical
runs are not rewritten. Their manifests hash the CRLF bytes on disk, and the evaluator still
verifies and reads them. No metric changed. Regenerated on Windows after the change, all
three reports parse to the same JSON as before, except the fixture's input checksums. With
LF converted back to CRLF, the two live reports reproduce the original hashes above byte for
byte. Canonical (LF) `report.json` SHA-256 for new runs:

- fixture (inputs now LF too, so input checksums change: `requests.jsonl` `7c8932abf4356dc3`,
  `labels.jsonl` `fef1b895b151ee5f`): `52a64089342279e1a2e6e8d2ee2ac6f4b5202c2aaa208395dcae8213ecf3f5fe`,
  identical to the Linux reproduction and pinned in `detection/tests/test_evaluate.py`
- 2026-12-11 baseline (historical CRLF inputs): `f744b7927c893467ec6e7f009b7495317f4e3315484aa91e2417b075b4863d71`
- 2026-12-07 baseline (historical CRLF inputs): `2fcbb2e24983c521b4dece8640f621ff60dd43fb6105737fee618745ff0bdd8c`

## Reproduce

From the repository root, Python 3.10+, no packages or credentials (PowerShell):

```powershell
python -m adversary.generate --fixture --output adversary/runs/fixture --seed 42
python -m detection.evaluate --input adversary/runs/fixture --output detection/reports/fixture

# live: needs the git-ignored runs on the machine that collected them
python -m detection.evaluate --input (Get-ChildItem -Directory adversary/runs/2026-12-11-baseline-L*).FullName --output detection/reports/2026-12-11-baseline
python -m detection.evaluate --input (Get-ChildItem -Directory adversary/runs/2026-12-07-baseline-L*).FullName --output detection/reports/2026-12-07-baseline
```

The default `--seed 42` fixes the split. Output directories must be new.
