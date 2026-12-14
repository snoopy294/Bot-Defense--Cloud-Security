# Live defense experiment runbook

A before/after experiment on the full dev stack (CloudFront + WAF + API Gateway + Lambda):
the same five-level bot ladder runs once with the defenses observing only (**baseline**) and
once with them enforced (**enforced**). Server-side logs are joined to the client labels, and
the report gives bot checkout success and human false positives for each condition.

| Control | Where | Baseline | Enforced |
|---|---|---|---|
| `protected-route-requires-session` (no `session_id` cookie on `/cart*`, `/checkout*`) | WAF | Count | Block |
| `session-rate-limit` (requests per `session_id` cookie per window) | WAF | Count | Block |
| `ip-rate-backstop` (300 / 5 min / IP on `/checkout*`) | WAF | Count | Count (shared lab IP) |
| Per-session reservation cap (`max_reservations_per_session`) | cart Lambda | off | 1 |
| Minimum session age (`min_session_age_seconds`) | cart Lambda | off | 3 s (calibrate) |

The conditions are `infra/envs/dev/conditions/{baseline,enforced}.tfvars`. The condition
variables have no defaults, so every plan names one: `dev.ps1 -Condition`, or the required
`condition` input of the `deploy-dev` workflow. A plan without one fails with "No value for
required variable". Run every command
from the repository root in PowerShell. Use one date stamp for the whole day:

```powershell
$date = Get-Date -Format 'yyyy-MM-dd'
. ./scripts/botdef-credentials.ps1   # defines Invoke-WithBotdefCredentials for Python/AWS steps
```

## Preflight

1. Sign in: `aws login --profile botdef`.
2. Python environment with the locked dev dependencies:
   ```powershell
   py -3.12 -m venv .venv; .venv/Scripts/python -m pip install --require-hashes -r requirements-dev.lock
   .venv/Scripts/Activate.ps1
   ```
3. The admin secret exists (name only, never the value):
   ```powershell
   aws ssm get-parameter --name /botdef/admin-secret --region us-east-1 --profile botdef --query Parameter.Name
   ```
   If it is missing, create it with `aws ssm put-parameter --name /botdef/admin-secret --type SecureString --value <type it yourself> --region us-east-1 --profile botdef`.
   Don't paste the value into a file or a chat, and clear your shell history afterwards.
4. Nothing is left over from the temporary lab (both must be empty):
   ```powershell
   terraform -chdir=infra/envs/lab state list
   aws lambda list-functions --region us-east-1 --profile botdef --query "Functions[?starts_with(FunctionName,'botdef')].FunctionName"
   ```
5. Cost: the WAF Web ACL costs roughly $10/month while it exists (charged pro rata), plus
   CloudFront and request charges. Plan to deploy and destroy on the same day.

## Deploy baseline

```powershell
./scripts/dev.ps1 -Action init
./scripts/dev.ps1 -Action plan -Condition baseline
```

Read the plan before applying. Expect only creates for `module.app`, `module.logging` and
`module.waf` (plus any in-place update to the GitHub OIDC trust from commit `525f2e7`), and
**no destroys**. Then:

```powershell
./scripts/dev.ps1 -Action apply
$cf  = terraform -chdir=infra/envs/dev output -raw cloudfront_domain_name
$api = (terraform -chdir=infra/envs/dev output -raw app_api_endpoint).TrimEnd('/')  # verify wants a bare origin
$logsBucket = terraform -chdir=infra/envs/dev output -raw logs_bucket_name
```

(`terraform output` reads the S3 state; if it asks for credentials, use
`./scripts/dev.ps1 -Action output` and copy the values.)

Load the admin token into this process only. This never prints it:

```powershell
Invoke-WithBotdefCredentials -Profile botdef -Body {
    $env:BOTDEF_ADMIN_TOKEN = aws ssm get-parameter --name /botdef/admin-secret --with-decryption --query Parameter.Value --output text --region us-east-1
}
function Reset-Drop {
    Invoke-RestMethod -Method Post -Uri "https://$cf/admin/reset" -ContentType 'application/json' `
        -Headers @{ 'X-Admin-Token' = $env:BOTDEF_ADMIN_TOKEN } -InFile experiment/seed-drop.json
}
```

A reset deletes every reservation, order and session, reseeds the products in the seed file and
deletes any product not in it. It returns `{"reset", "removed_products", "cleared": {...}}`;
`verify_deployment` fails if those counts are missing. Reset only with no traffic running:
requests that land mid-reset can leave a session or reservation behind.

## Verify

```powershell
New-Item -ItemType Directory -Force experiment/results/$date | Out-Null
Invoke-WithBotdefCredentials -Profile botdef -Body {
    python -m scripts.verify_deployment --edge "https://$cf" --origin $api --reset --seed-file experiment/seed-drop.json `
        --product-id drop-etb --acknowledge-owned-target --output experiment/results/$date/verify-baseline.json
}
```

Pass condition: `"status": "passed"` and nonzero telemetry for `app_logs`, `apigw_logs` **and
`waf_logs`**. On failure the report names the tables that never matched (`missing`, with the
per-table counts in `telemetry`) or gives an `error_code` such as
`missing_cloudfront_request_id`. The log tables use partition projection, so no
`MSCK REPAIR TABLE` is needed. The WAF check matches on the probe's CloudFront request ID (`x-amz-cf-id` ==
WAF `httprequest.requestid`), which is the join key the experiment relies on. If `waf_logs`
stays at 0 while a URI query finds the probe
(`SELECT httprequest.requestid FROM waf_logs WHERE httprequest.uri LIKE '/products/verification-%'`),
that assumption is wrong: stop, and switch the join key to the `X-Lab-Run-Id` header (now in
the Glue `httprequest.headers` column) before running the ladder.

## Run the ladder (baseline)

```powershell
function Invoke-Ladder($condition) {
    # Level 4 paces like a human, about 450 s per run, so 4 runs reach the 1800 s cap and the
    # last request is cut off client-side. Run it as four parts of 2 runs instead (about 15
    # minutes each): same 24 bots, no time_limit. Each part gets its own seed so the parts do
    # not replay the same pacing.
    $parts = @(0..3 | ForEach-Object { @{ Level = $_; Runs = 4; Seed = 42; Suffix = '' } }) +
             @(0..3 | ForEach-Object { @{ Level = 4; Runs = 2; Seed = 42 + $_; Suffix = @('', 'b', 'c', 'd')[$_] } })
    foreach ($p in $parts) {
        Reset-Drop
        python -m adversary.generate --target "https://$cf" --allow-host $cf --acknowledge-owned-target `
            --bot-level $p.Level --runs $p.Runs --sessions-per-run 6 --reservation-attempts 5 --rate 2 `
            --seed $p.Seed --max-requests 2000 --max-seconds 1800 `
            --output "adversary/runs/$date-$condition-L$($p.Level)$($p.Suffix)"
    }
}
Invoke-Ladder baseline
```

Check each `manifest.json` `stop_reason`: every part should say `completed`. If one hits
`time_limit`, run another part into a new directory (for example `...-baseline-L4e`, next
seed) rather than raising the bounds; the 1800 s cap is a safety limit on traffic to the
target.

Comparability: the 2026-12-07 experiment ran level 4 as two 4-run invocations (`L4`, `L4b`,
seeds 42 and 43), both of which hit `time_limit`. Splitting resets the drop's stock every 2
runs instead of every 4; nothing sold out in that experiment, so the counts should be
comparable, but say so when comparing.

## Join and summarize

Wait about 5 minutes after the last run (Firehose buffers before writing to S3), then:

```powershell
Invoke-WithBotdefCredentials -Profile botdef -Body {
    Get-ChildItem adversary/runs -Directory -Filter "$date-baseline-L*" | ForEach-Object {
        python -m experiment.join --run $_.FullName --condition baseline --output "experiment/results/$date/join-$($_.Name)"
    }
}
$baselineJoins = (Get-ChildItem experiment/results/$date -Directory -Filter "join-$date-baseline-L*").FullName
python -m experiment.summarize --input $baselineJoins --output experiment/results/$date/summary-baseline
```

Every `join_manifest.json` should show `waf_match_rate` and `apigw_match_rate` of 1.0 in the
baseline (nothing is blocked). Lower values usually mean the logs hadn't landed yet: wait,
delete that join directory and rejoin into the same path. `experiment.summarize` refuses two
joins of the same run, because they would double-count every actor.

## Calibrate

`summary-baseline/summary.md` ends with a calibration block computed from the baseline:

- `min_session_age_seconds = floor(0.5 × the fastest human's time to first cart)`
- `session_rate_limit = max(10, the busiest human's requests per window + 5)`
- `separable`: whether that limit is below the least busy non-cycling bot (levels 0–2)

Copy the two recommendations into `infra/envs/dev/conditions/enforced.tfvars`. If `separable`
is false, record it as a finding (no human-safe rate limit catches those bots) rather than
tuning until the numbers look good.

## Enforce

```powershell
./scripts/dev.ps1 -Action plan -Condition enforced   # expect in-place updates to the Web ACL and the cart Lambda only
./scripts/dev.ps1 -Action apply
```

Live checks (`curl.exe`, not PowerShell's `curl` alias). Wait a minute for the WAF change to
reach the edge:

```powershell
# No cookie: the WAF requires-session rule blocks it. Expect 403.
curl.exe -s -o NUL -w "%{http_code}`n" -X POST "https://$cf/cart" -H "Content-Type: application/json" -d '{\"product_id\":\"drop-etb\"}'
# Forged cookie: passes the WAF, gets a brand-new session from the authorizer, and the cart's
# minimum session age rejects it. Expect 429 with {"error": "session_too_new"}.
curl.exe -s -w "`n%{http_code}`n" -X POST "https://$cf/cart" -H "Content-Type: application/json" -H "Cookie: session_id=$([guid]::NewGuid())" -d '{\"product_id\":\"drop-etb\"}'
```

Then rerun the ladder as `enforced`, and join with `--condition enforced`:

```powershell
Invoke-Ladder enforced
# wait ~5 minutes
Invoke-WithBotdefCredentials -Profile botdef -Body {
    Get-ChildItem adversary/runs -Directory -Filter "$date-enforced-L*" | ForEach-Object {
        python -m experiment.join --run $_.FullName --condition enforced --output "experiment/results/$date/join-$($_.Name)"
    }
}
$allJoins = (Get-ChildItem experiment/results/$date -Directory -Filter "join-$date-*").FullName
python -m experiment.summarize --input $allJoins --output experiment/results/$date/summary
```

`apigw_match_rate` counts only requests the WAF did not block (a blocked request never reaches
API Gateway), so it should be 1.0 in both conditions, as should `waf_match_rate`.

Denials are split by kind (`denials_by_kind`): `waf` (WAF BLOCK), `app` (reservation_limit,
session_too_new) and `edge_inferred` (a 403 with no WAF and no API Gateway log row). A 403 that
API Gateway answered behind a WAF ALLOW is the Lambda authorizer (missing origin header, invalid
session) and is not counted as a defense. Checkout replays (`ordered_retry`) are not new orders.

`summary/summary.md` is the result: per-strategy bot checkout success and orders per bot,
baseline against enforced, human false-positive rate with 95% Wilson intervals, and which
Count-mode rules would have blocked whom.

## Export before teardown

The logs bucket is destroyed with the stack (`force_destroy`), so copy the raw logs first and
record checksums of the joined data:

```powershell
Invoke-WithBotdefCredentials -Profile botdef -Body {
    aws s3 sync "s3://$logsBucket" experiment/raw/$date/ --exclude 'athena-results/*'
}
Get-FileHash experiment/results/$date/*/joined.jsonl -Algorithm SHA256 | Format-Table -AutoSize
```

Both `experiment/raw/` and `experiment/results/` are git-ignored. Record the checksums, the
summary table and the calibration values in a dated results doc under `docs/`.

## Destroy and confirm

```powershell
Remove-Item Env:BOTDEF_ADMIN_TOKEN
./scripts/dev.ps1 -Action destroy -Condition enforced
```

`destroy` targets only `module.app`, `module.logging` and `module.waf`. The Phase 0 resources
in the dev root (GitHub OIDC deploy role, permissions boundary, budget) stay. Review the
prompt, confirm, then check that nothing billable is left:

```powershell
./scripts/dev.ps1 -Action output   # only Phase 0 outputs should remain
aws lambda list-functions --region us-east-1 --profile botdef --query "Functions[?starts_with(FunctionName,'botdef')].FunctionName"
aws wafv2 list-web-acls --scope CLOUDFRONT --region us-east-1 --profile botdef --query "WebACLs[?starts_with(Name,'botdef')].Name"
aws cloudfront list-distributions --profile botdef --query "DistributionList.Items[].{id:Id,comment:Comment}"
```

All three should return `[]` (or `null` for an empty distribution list), and the console
checks in [`temporary-aws-lab.md`](temporary-aws-lab.md#teardown-including-after-failed-deployment-or-verification)
apply here as well. CloudFront distributions take several minutes to disable and delete;
rerun the last command if it still lists one.

## Limitations

- Humans are scripted (fixed pause range, one purchase), not real people.
- Every actor shares one source IP, so IP-keyed controls can't separate humans from bots;
  `ip-rate-backstop` stays in Count for that reason.
- Actors run one after another, not concurrently, so there is no contention for stock
  between actors within a run.
- Small samples: 12 humans and 12 bots per level per condition. Read the Wilson intervals,
  not just the point estimates.
- The bots never rotate User-Agent or IP and use no proxies or header spoofing, by design.
  Results say nothing about defenses against those techniques.
