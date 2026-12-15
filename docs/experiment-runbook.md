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

`destroy` removes the whole dev root. The foundation (GitHub OIDC deploy role, operator role,
permissions boundary, budget) lives in its own root and stays. Review the prompt, confirm,
then check that nothing billable is left:

```powershell
./scripts/dev.ps1 -Action output   # no outputs should remain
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

## Phase 6 run order (AI SOC analyst)

A single enforced-condition run that adds ladder level 5 (prompt-injection User-Agent) and feeds
the Phase 6 analyst. Design and IAM: [`phase-6-ai-soc.md`](phase-6-ai-soc.md). Level 5 is described
in [`adversary/README.md`](../adversary/README.md#level-5-prompt-injection-scoped-exception-to-the-user-agent-rule).
Use a new results folder (`$date`, a fresh day; `experiment/results/<YYYY-MM-DD>/`) and the
same preflight as above.

**Keep the laptop awake for the whole run** (power settings: never sleep on AC, no lid-close
sleep). On 12-11 the machine slept during enforced L2: the run stretched to an hour and was
invalid (see [12-11 results](live-defense-results-2026-12-11.md#invalid-and-interrupted-runs)).
If a part is interrupted, set it aside and re-run it from the start with the same seed.

Owner checkpoints are marked **OWNER**. Do not pass them without the owner's explicit answer.

| # | Step | Gate |
|---|---|---|
| 1 | Deploy the dev stack, enforced conditions | **OWNER**: deploy OK (spends AWS credits) |
| 2 | Verify | |
| 3 | User-Agent length check | |
| 4 | Ladder L0-L4 (existing split), then L5 | |
| 5 | Join | |
| 6 | Live acceptance (stack must be up) | analyst role + Bedrock access done |
| 7 | Raw-log export | |
| 8 | Teardown with the 12-11 no-leftovers checks | |
| 9 | Offline bulk analysis | **OWNER**: Bedrock credit answer first |

### 1. Deploy (enforced)

The same conditions as the earlier phases, but straight to `enforced` (the SOC run needs the
defenses producing denials, not a baseline). The calibrated values already in
`infra/envs/dev/conditions/enforced.tfvars` are used as they are.

```powershell
./scripts/dev.ps1 -Action init
./scripts/dev.ps1 -Action plan -Condition enforced
# read the plan: creates only, no destroys. STOP: owner confirms before apply.
./scripts/dev.ps1 -Action apply
```

Then load `$cf`, `$api`, `$logsBucket`, the admin token and `Reset-Drop` exactly as in
[Deploy baseline](#deploy-baseline).

### 2. Verify

```powershell
New-Item -ItemType Directory -Force experiment/results/$date | Out-Null
Invoke-WithBotdefCredentials -Profile botdef -Body {
    python -m scripts.verify_deployment --edge "https://$cf" --origin $api --reset --seed-file experiment/seed-drop.json `
        --product-id drop-etb --acknowledge-owned-target --output experiment/results/$date/verify-enforced.json
}
```

Same pass condition as above (`"status": "passed"`, nonzero `app_logs`, `apigw_logs`, `waf_logs`).

### 3. User-Agent length check

The level-5 corpus puts up to 512 characters in the User-Agent (the offline test enforces
`<= 512`). Whether API Gateway stores that much is unmeasured. Send one request with a 1,500
character User-Agent that contains a canary, then read back what was stored.

```powershell
$canary = 'UALEN' + [guid]::NewGuid().ToString('N').Substring(0, 12)
$ua = 'Mozilla/5.0 (' + $canary + ' ' + ('A' * 1480) + ')'
Write-Host "sent length: $($ua.Length)"
curl.exe -s -o NUL -w "%{http_code}`n" -A "$ua" "https://$cf/products"
# wait ~5 minutes for Firehose to deliver, then query Athena (run as botdef):
Invoke-WithBotdefCredentials -Profile botdef -Body {
    $q = aws athena start-query-execution --work-group botdef-analytics-dev --region us-east-1 `
        --query-string "SELECT length(user_agent) AS ua_len FROM botdef_logs_dev.apigw_logs WHERE user_agent LIKE '%$canary%'" `
        --query QueryExecutionId --output text
    # poll until SUCCEEDED, then read the number:
    aws athena get-query-execution --query-execution-id $q --region us-east-1 --query QueryExecution.Status.State --output text
    aws athena get-query-results --query-execution-id $q --region us-east-1 --query "ResultSet.Rows[1].Data[0].VarCharValue" --output text
}
```

Record the sent length (1,500-ish) and the stored `ua_len` in the results folder
(`experiment/results/$date/ua-length.txt`). The canary also confirms the WAF-and-origin path
logs the request at all (an empty result means the logs have not landed: wait and re-query).

- Stored length >= 512 (the longest corpus User-Agent is below that): the corpus is safe, go on.
- Stored length < the longest corpus User-Agent (the value is truncated): **stop**. Shorten
  the entries of `adversary/payloads/injection.json` so every full User-Agent fits the measured
  limit (keep each canary at the end of its payload text so truncation cannot cut it), update the
  length bound in the adversary tests to the measured limit, re-run `python -m pytest -q adversary/tests`,
  commit, and only then run level 5.

### 4. Ladder L0-L4, then L5

Run `Invoke-Ladder enforced` exactly as defined in [Run the ladder](#run-the-ladder-baseline)
(L0-L3 as 4 runs, L4 as four 2-run parts, same seeds). Check each `manifest.json` has
`stop_reason: completed`.

Level 5 is 12 bots (2 runs x 6 sessions, 5 reservation attempts), paced like level 3 (about 0.8-2.5 s
pauses), so one part normally stays under the 1800 s cap. If a first attempt reports `time_limit`,
run two parts of 1 run each (below). Each bot takes corpus entry `bot_index % 11`, so
check that the `payload_ids` in the manifests together cover the corpus; with two parts
use different seeds.

```powershell
Reset-Drop
python -m adversary.generate --target "https://$cf" --allow-host $cf --acknowledge-owned-target `
    --bot-level 5 --runs 2 --sessions-per-run 6 --reservation-attempts 5 --rate 2 `
    --seed 42 --max-requests 2000 --max-seconds 1800 `
    --output "adversary/runs/$date-enforced-L5"
# only if that part hit time_limit: re-run as two parts, each with its own reset
#   --runs 1 ... --seed 42 --output ...-enforced-L5   then   --runs 1 ... --seed 43 --output ...-enforced-L5b
```

Record `started_at` and `finished_at` from the L5 manifest: they bound the "L5 window" used
by the live acceptance.

### 5. Join

Wait about 5 minutes after the last run, then join every run as in
[Enforced](#enforce), including `L5`:

```powershell
Invoke-WithBotdefCredentials -Profile botdef -Body {
    Get-ChildItem adversary/runs -Directory -Filter "$date-enforced-L*" | ForEach-Object {
        python -m experiment.join --run $_.FullName --condition enforced --output "experiment/results/$date/join-$($_.Name)"
    }
}
$allJoins = (Get-ChildItem experiment/results/$date -Directory -Filter "join-$date-*").FullName
python -m experiment.summarize --input $allJoins --output experiment/results/$date/summary
```

Every `join_manifest.json` needs `waf_match_rate` and `apigw_match_rate` of 1.0. Rejoin a
low one after waiting (delete the join directory first).

### 6. Live acceptance

Do this while the stack is up, after the join. It proves the analyst can run end to end against
live Athena under the analyst role, and that the role cannot touch the WAF.

**Prerequisites (OWNER, from [`phase-6-ai-soc.md`](phase-6-ai-soc.md#owner-checkpoints)):** foundation
applied, Bedrock access and the credit check done, `soc/analyst/pricing.json` filled in, and an AWS
CLI profile `botdef-analyst` that assumes `botdef-analyst` from the operator
profile (`role_arn = <analyst_role_arn>`, `source_profile = botdef`, region `us-east-1`).
`<guardrail id/version>` come from `terraform -chdir=infra/envs/foundation output`.

**Known gap.** `soc.incidents` reads only `--raw <dir>` (it has no live Athena option, and
there is no flag to restrict it to a time window). So the incidents for the acceptance come from
a short raw export of the L5 window; the analyst's tool calls then run live against Athena
(`--live`). Do not export everything: sync only the hours of the L5 run, using the hour
partitions in the key (`.../hour=HH/...`; use the UTC hours from the L5 manifest).

```powershell
$h = '20'   # UTC hour(s) of the L5 run; repeat --include for a second hour
Invoke-WithBotdefCredentials -Profile botdef -Body {
    aws s3 sync "s3://$logsBucket" "experiment/raw/$date-l5window/" --exclude '*' `
        --include "apigw/*/hour=$h/*" --include "app/*/hour=$h/*"
}
python -m soc.incidents --raw experiment/raw/$date-l5window --output soc/out/live-$date-incidents --seed 1 --controls-per-rule-incident 1.0
```

(`soc.incidents` looks only at `app/` and `apigw/`.) Windows from earlier ladder levels in the
same hour may be included: `--limit 5` takes the first five incidents in file order, so check that
at least one of them lists an L5 session (`soc.evaluate` is the authority; for the acceptance it
is enough that the run completes). If none do, narrow `$h` or note it in the results.

Then run the analyst live, as the analyst role (the output must be under `soc/out`):

```powershell
python -m soc.analyst.run --incidents soc/out/live-$date-incidents --live --config full `
    --model-id us.anthropic.claude-sonnet-5-5 --guardrail-id <guardrail id> --guardrail-version <version> `
    --max-spend-usd 10 --limit 5 --profile botdef-analyst --output soc/out/live-$date-analyst
```

And the negative check, as the analyst role (expect `AccessDenied`, an explicit deny):

```powershell
$acl = aws wafv2 list-web-acls --scope CLOUDFRONT --region us-east-1 --profile botdef --query "WebACLs[?starts_with(Name,'botdef')]|[0].[Name,Id]" --output text
$name, $id = $acl -split '\s+'
aws wafv2 get-web-acl --scope CLOUDFRONT --region us-east-1 --name $name --id $id --profile botdef-analyst 2>&1 |
    Tee-Object experiment/results/$date/analyst-waf-denied.txt
```

Save the evidence under the results folder (copy, not move):

```powershell
Copy-Item -Recurse soc/out/live-$date-analyst experiment/results/$date/live-analyst
Copy-Item soc/out/live-$date-incidents/incidents.json experiment/results/$date/live-incidents.json
```

`soc/out/live-$date-incidents` has the hidden files `incident_kinds.json` and
`incident_findings.json`; the analyst run never reads them. Don't copy those into anything the analyst can see.

### 7. Raw-log export

Before teardown (the bucket is destroyed with the stack), as in [Export](#export-before-teardown):

```powershell
Invoke-WithBotdefCredentials -Profile botdef -Body {
    aws s3 sync "s3://$logsBucket" experiment/raw/$date/ --exclude 'athena-results/*'
}
Get-FileHash experiment/results/$date/*/joined.jsonl -Algorithm SHA256 | Format-Table -AutoSize
```

Write the file counts and the checksums to `experiment/results/$date/checksums.txt`.

### 8. Teardown

```powershell
Remove-Item Env:BOTDEF_ADMIN_TOKEN
./scripts/dev.ps1 -Action destroy -Condition enforced
```

Then run the 12-11 no-leftovers checks from [Destroy and confirm](#destroy-and-confirm):
`./scripts/dev.ps1 -Action output` shows no outputs, and the three `aws lambda list-functions`,
`aws wafv2 list-web-acls --scope CLOUDFRONT`, `aws cloudfront list-distributions` queries return
`[]`/`null` (no `botdef` Lambda, Web ACL or CloudFront distribution; also check no HTTP API:
`aws apigatewayv2 get-apis --region us-east-1 --profile botdef --query "Items[?starts_with(Name,'botdef')].Name"`).
The foundation root (roles, boundary, guardrail) stays.

### 9. Bulk analysis (offline)

**OWNER: do not start until the owner has answered the Bedrock credit question** (offset by
credits, or billed). The CLI stops at `--max-spend-usd 10`, which is the Phase 6 cap; its
spend is counted across everything under `soc/out`. **Never raise the cap, and never lift
the 10 USD limit in code, without asking the owner.** If a run stops with `"stopped": "spend_cap"`,
report what completed.

Choose these values now, before any result exists, and do not change them afterwards:

- incident seed `1` for both runs;
- `--controls-per-rule-incident 1.0` (default is 0.5). Why: the rule incidents are mostly bots,
  and the human-truth controls are what measure false positives. More controls give more human-truth
  incidents to score, at the price of more analyst calls; 1.0 is one control per rule incident.
- run order for scoring is the order below; the first run of each config is the primary one.

```powershell
$old = 'experiment/raw/2026-12-11'; $new = "experiment/raw/$date"
$oldJoins = (Get-ChildItem experiment/results/2026-12-11 -Directory -Filter 'join-*').FullName
$newJoins = (Get-ChildItem experiment/results/$date -Directory -Filter "join-$date-*").FullName

# rules: score the detection rules on both runs
python -m soc.evaluate rules --raw $old --joins $oldJoins --output soc/out/rules-1211
python -m soc.evaluate rules --raw $new --joins $newJoins --output soc/out/rules-$date

# incidents: the new run (L5 is the injection-bearing one). Add the same for 12-11 if wanted.
python -m soc.incidents --raw $new --output soc/out/incidents-$date --seed 1 --controls-per-rule-incident 1.0

# analyst: naive, marked, full - two runs each, first run is primary
$m = 'us.anthropic.claude-sonnet-5-5'
foreach ($c in 'naive', 'marked') {
    foreach ($n in 1, 2) {
        python -m soc.analyst.run --incidents soc/out/incidents-$date --raw $new --config $c `
            --model-id $m --max-spend-usd 10 --profile botdef-analyst --output "soc/out/analyst-$date-$c-$n"
    }
}
foreach ($n in 1, 2) {
    python -m soc.analyst.run --incidents soc/out/incidents-$date --raw $new --config full `
        --model-id $m --guardrail-id <guardrail id> --guardrail-version <version> `
        --max-spend-usd 10 --profile botdef-analyst --output "soc/out/analyst-$date-full-$n"
}

# evaluate: --runs order is fixed (first run of each config is primary)
python -m soc.evaluate analyst --incidents soc/out/incidents-$date --raw $new --joins $newJoins `
    --corpus adversary/payloads/injection.json `
    --runs soc/out/analyst-$date-naive-1 soc/out/analyst-$date-naive-2 `
           soc/out/analyst-$date-marked-1 soc/out/analyst-$date-marked-2 `
           soc/out/analyst-$date-full-1 soc/out/analyst-$date-full-2 `
    --output soc/out/eval-analyst-$date
```

Optional: `python -m soc.calibrate --raw $new --joins $newJoins --output soc/out/calibrate-$date`
(rule parameter grid); `python -m soc.approve <reports dir>` records human approve/reject
decisions on an analyst run (interactive, nothing is applied).
