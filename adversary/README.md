# Owned-target traffic experiments

Python 3.10+; standard library only. Run commands from the repository root.

## Offline smoke test

```powershell
python -m adversary.generate --fixture --output adversary/runs/fixture --seed 42
python -m detection.evaluate --input adversary/runs/fixture --output detection/reports/fixture
python -m unittest discover -s adversary/tests -v
python -m unittest discover -s detection/tests -v
```

The default fixture contains four runs of six actors, alternating scripted human browsing
and level-0 bot scalping (see the evasion ladder below). All fixture responses and outcomes are **synthetic**. Identical arguments
produce identical files; no requests leave the process. Use a fresh output directory each time.

## Live owned-app experiment

Seed the owned app with a live, stocked product using its admin runbook first. This command
creates real reservations and orders in that lab, consuming stock. It does not reset inventory.

```powershell
python -m adversary.generate --target https://YOUR-DISTRIBUTION.cloudfront.net --allow-host YOUR-DISTRIBUTION.cloudfront.net --acknowledge-owned-target --output adversary/runs/live-01 --runs 4 --sessions-per-run 6 --max-requests 400 --rate 2 --timeout 10 --max-seconds 300
python -m detection.evaluate --input adversary/runs/live-01 --output detection/reports/live-01
```

The target must be an HTTPS origin whose hostname exactly matches `--allow-host`. Ownership
is explicitly acknowledged by the operator; this is not an ownership-verification service.
Redirects are refused. Each actor uses its own in-memory cookie jar, retaining the app's
server-minted session cookie across catalog, cart, and checkout. Cookies and response bodies
are never written to the dataset. Both classes use the same User-Agent. There is no browser
evasion, proxy rotation, or third-party retailer adapter in this generator.

Requests are sequential, with at most ten starts per second, 2,000 requests, a 30-second socket
timeout, and an 1,800-second run budget. Defaults are smaller. The run deadline prevents starting
additional requests; an in-flight response can take up to its timeout. Responses are capped at
1 MB. A failed catalog request or empty catalog skips that actor's purchase; a failed cart skips
checkout. No automatic retry amplifies rejected traffic. Inspect `stop_reason` and class counts;
a budget-truncated experiment may need more runs before it can be evaluated.

## Bot evasion ladder

`--bot-level 0..4` picks the bot strategy; `--reservation-attempts 1..20` (default 5) sets how
many times each bot tries `POST /cart` (each 201 is followed by `POST /checkout`). A bot stops
early only on `409 sold_out` or a budget stop; a `429` (reservation cap, session too new) or a
WAF `403` does not stop it. Levels are cumulative:

| Level | Pause between requests (s) | Browses product details | Fresh cookie jar per attempt |
|---|---|---|---|
| 0 | 0.05–0.2 | no | no |
| 1 | 0.8–2.5 (human-like) | no | no |
| 2 | 0.8–2.5 | yes (1–3 `GET /products/{id}`) | no |
| 3 | 0.8–2.5 | yes | yes (new jar + `GET /products` before each extra attempt) |
| 4 | 5.0–10.0 | yes | yes |

Scripted humans are the same at every level: catalog, 1–3 product details, one reservation and
checkout, pausing 0.8–2.5 s.

The ladder changes **only timing, browsing mix and cookie handling**. Every level sends the same
User-Agent as the humans, from the same IP, with no proxies, IP rotation, User-Agent rotation or
other header spoofing. All target guards above apply at every level.

## Dataset contract

- `manifest.json` (`schema_version: 2`): synthetic flag, seed, independent experiment ID, bounds,
  `bot_level`, `reservation_attempts`, counts, stop reason, `started_at`/`finished_at` (UTC
  ISO-8601 wall clock for live runs, `null` in fixtures so they stay byte-identical), and SHA-256
  checksums for both JSONL files.
- `requests.jsonl`: run ID, noncredential actor ID, method, route, relative timestamp, latency,
  HTTP status (`0` means transport failure), API request ID (`apigw-requestid`) and CloudFront
  request ID (`x-amz-cf-id`) when available, and `error` (the response body's `error` string,
  e.g. `reservation_limit`, or `null`).
- `labels.jsonl`: independent actor/run ground truth (`human` or `bot`), `strategy`
  (`browse-shop` or `scalp-L<level>`), `level` (`null` for humans), and `scenario` (same value
  as `strategy`, kept for schema-1 readers).

Live experiment/actor IDs are unique even when the random seed repeats. Fixture IDs are
deterministic. Run IDs are sent as `X-Lab-Run-Id`; labels are never sent. API Gateway request IDs
and CloudFront request IDs are the join keys `python -m experiment.join` uses to attach API
Gateway, app and WAF log rows. Generated runs are ignored by Git.
