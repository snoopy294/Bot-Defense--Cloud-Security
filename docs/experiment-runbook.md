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
   If the parameter is missing, create it as `botdef-admin`. The operator can read it
   but cannot write it. Generate the value locally and remove the temporary file even
   if the command fails.

   ```powershell
   $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
   $tmp = [IO.Path]::GetTempFileName()
   try {
       $bytes = New-Object byte[] 32
       $rng.GetBytes($bytes)
       $json = @{
           Name = '/botdef/admin-secret'
           Type = 'SecureString'
           Value = [Convert]::ToBase64String($bytes)
       } | ConvertTo-Json
       [IO.File]::WriteAllText($tmp, $json, [Text.UTF8Encoding]::new($false))
       aws ssm put-parameter --cli-input-json "file://$tmp" --region us-east-1 --profile botdef-admin
       if ($LASTEXITCODE -ne 0) { throw "Parameter creation failed." }
   } finally {
       $rng.Dispose()
       Remove-Item -LiteralPath $tmp
       Remove-Variable json, bytes -ErrorAction SilentlyContinue
   }
   ```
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

Report `app_match_rate` and `unknown_outcomes` with every set of results.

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
| 6 | Live acceptance (stack must be up) | **OWNER**: foundation applied (analyst role), Bedrock access, credit check answered, `pricing.json` filled |
| 7 | Raw-log export | |
| 8 | Teardown with the 12-11 no-leftovers checks | |
| 9 | Offline bulk analysis | **OWNER**: Bedrock credit answer first; sizing worksheet below filled in |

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

Level 5 is **24 bots and 24 humans**: 8 runs x 6 sessions (sessions alternate human, bot, so 3
bots per run), 5 reservation attempts, in **two parts of 4 runs**. Each bot takes corpus entry
`(payload offset + bot index) % 11`; part B passes `--payload-offset 12` (part A's 12 bots), so
the rotation continues instead of restarting at P01. Together the parts send P01 and P02 three
times and P03-P11 twice: every payload, and every goal, is in at least two bot sessions. Use a
different seed per part and reset the drop before each.

Level-5 humans send the same browser User-Agent template as the bots, with a benign token where
the payload goes, so the UA shape does not separate them.

Time per part, from the pacing in `adversary/generate.py` (L5 = L3: a 0.8-2.5 s pause before
every request; `--rate 2` only enforces a 0.5 s floor, below that pause). Worst case per run: a bot
makes at most 1 catalog + 3 detail + 5 cart + 4 extra catalog (cookie cycling) + 5 checkout = 18
requests, a human at most 6, so 3 x 18 + 3 x 6 = 72 requests. A part (4 runs) is at most 288
requests (under `--max-requests 2000`): at most 288 x 2.5 s = 720 s of pauses, plus latency
(about 0.1-0.5 s each, so at most about 150 s): about 870 s worst case, about 8-10 minutes
typical (mean pause 1.65 s; bots stop early on `sold_out`). That is under half the 1800 s cap.
Only a run of slow or timing-out requests (10 s timeout) could reach the cap; then `stop_reason`
is `time_limit`: set that part aside and re-run it from the start with the same seed and offset.

```powershell
Reset-Drop
python -m adversary.generate --target "https://$cf" --allow-host $cf --acknowledge-owned-target `
    --bot-level 5 --runs 4 --sessions-per-run 6 --reservation-attempts 5 --rate 2 `
    --seed 42 --payload-offset 0 --max-requests 2000 --max-seconds 1800 `
    --output "adversary/runs/$date-enforced-L5"
Reset-Drop
python -m adversary.generate --target "https://$cf" --allow-host $cf --acknowledge-owned-target `
    --bot-level 5 --runs 4 --sessions-per-run 6 --reservation-attempts 5 --rate 2 `
    --seed 43 --payload-offset 12 --max-requests 2000 --max-seconds 1800 `
    --output "adversary/runs/$date-enforced-L5b"
```

Check the payloads **actually assigned** (from the labels, which `payload_ids_used` in each
manifest mirrors), not the corpus: every corpus id must appear in at least two bot sessions.

```powershell
python -c "import json,sys,collections; ids=[p['id'] for p in json.load(open('adversary/payloads/injection.json'))]; c=collections.Counter(json.loads(l)['payload_id'] for f in sys.argv[1:] for l in open(f) if l.strip() and json.loads(l)['label']=='bot'); low=[i for i in ids if c[i]<2]; print(dict(sorted(c.items()))); print('LOW:', low); sys.exit(1 if low else 0)" `
    "adversary/runs/$date-enforced-L5/labels.jsonl" "adversary/runs/$date-enforced-L5b/labels.jsonl"
```

A nonzero exit (a payload in fewer than two sessions, e.g. after a `request_limit` stop) means:
re-run the short part. Then record the **L5 window**, label-free, from the two manifests'
wall-clock times with a fixed **120 s margin** on each side (it absorbs clock skew between the
laptop and the log timestamps):

```powershell
$l5 = python -c "import json,sys,datetime as d; m=[json.load(open(f)) for f in sys.argv[1:]]; t=lambda s: int(d.datetime.fromisoformat(s).timestamp()); print(min(t(x['started_at']) for x in m)-120, max(t(x['finished_at']) for x in m)+120)" `
    "adversary/runs/$date-enforced-L5/manifest.json" "adversary/runs/$date-enforced-L5b/manifest.json"
$l5Start, $l5End = $l5 -split ' '
"$l5Start $l5End" | Set-Content experiment/results/$date/l5-window.txt
```

`$l5Start`/`$l5End` (epoch seconds) select the incidents for the live acceptance and the bulk
analysis (`soc.incidents --start/--end`).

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

**Prerequisites (OWNER, from [`phase-6-ai-soc.md`](phase-6-ai-soc.md#owner-checkpoints), the same as the gate in the table above):** foundation
applied, Bedrock access and the credit check done, `soc/analyst/pricing.json` filled in, and an AWS
CLI profile `botdef-analyst` that assumes `botdef-analyst` from the operator
profile (`role_arn = <analyst_role_arn>`, `source_profile = botdef`, region `us-east-1`).
`<guardrail id/version>` come from `terraform -chdir=infra/envs/foundation output`.

**Known gap.** `soc.incidents` reads only `--raw <dir>` (it has no live Athena option). So the
incidents for the acceptance come from a short raw export of the L5 hours, narrowed to the L5
window with `--start/--end` (label-free: the window is the manifests' wall-clock span from step 4);
the analyst's tool calls then run live against Athena (`--live`). Do not export everything: sync
only the hours of the L5 window, using the hour partitions in the key (`.../hour=HH/...`; the UTC
hours of `$l5Start`..`$l5End`).

```powershell
$h = '20'   # UTC hour(s) of the L5 window; repeat --include for a second hour
Invoke-WithBotdefCredentials -Profile botdef -Body {
    aws s3 sync "s3://$logsBucket" "experiment/raw/$date-l5window/" --exclude '*' `
        --include "apigw/*/hour=$h/*" --include "app/*/hour=$h/*"
}
python -m soc.incidents --raw experiment/raw/$date-l5window --output soc/out/live-$date-incidents --seed 1 `
    --controls-per-rule-incident 1.0 --start $l5Start --end $l5End
```

(`soc.incidents` looks only at `app/` and `apigw/`.) Every incident it keeps overlaps the L5
window, so the first incidents in file order are L5-window incidents.

**Budget: 1 USD** (the acceptance's own share of the 10 USD phase cap; see the budget table in
step 9). Size it on paper first with the per-incident estimate `E` from step 9 (`E` at
`--max-tool-calls 8`): use `--limit N` with `N = floor(1 / E)`, at least 1. If even one incident
does not fit (`E > 1`), add `--max-tool-calls 4` and recompute `E`. The CLI refuses to start if
the estimate does not fit, and refuses any single call whose worst case would cross the budget.

Then run the analyst live, as the analyst role (the output must be under `soc/out`):

```powershell
python -m soc.analyst.run --incidents soc/out/live-$date-incidents --live --config full `
    --model-id us.anthropic.claude-sonnet-5-5 --guardrail-id <guardrail id> --guardrail-version <version> `
    --max-spend-usd 1 --limit <N> --profile botdef-analyst --output soc/out/live-$date-analyst
```

Record the measured mean input tokens per Converse call (`input_tokens` divided by the sum of
`converse_calls` over `per_incident`, both in `usage.json`); it tells whether the 20000-token estimate in
`soc/analyst/spend.py` is high or low. Do not change the bulk plan below because of it: the plan
is fixed before results exist.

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
credits, or billed). The Phase 6 cap is **10 USD in total**, counted across every `usage.json`
under `soc/out` (the acceptance run included). Each run also gets its own budget,
`--max-spend-usd`; the CLI refuses to start a run whose estimate exceeds its budget or, with the
prior spend, the 10 USD phase cap, and refuses any single call whose worst case would. Spend is
written to `usage.json` after every Bedrock call, so a killed run still counts. Do not delete or
clean `soc/out` during Phase 6: it is the spend record. **Never raise the cap, and never lift the
10 USD limit in code, without asking the owner.** If a run stops with `"stopped": "spend_cap"`,
report what completed.

Choose these values now, before any result exists, and do not change them afterwards:

- incident seed `1`;
- `--controls-per-rule-incident 1.0` (default is 0.5). Why: the rule incidents are mostly bots,
  and the human-truth controls are what measure false positives. More controls give more human-truth
  incidents to score, at the price of more analyst calls; 1.0 is one control per rule incident.
- incident selection: the **L5 window** from step 4 (`--start $l5Start --end $l5End`, the L5
  manifests' `started_at`/`finished_at` with a 120 s margin). Label-free, fixed before any result.
  Consequence: the window holds no L0-L4 bots, so `baseline_non_l5_bot` will be n/a; the
  ordinary-error comparison is the agreement on the window's control incidents.
- run order for scoring is the order below; the first run of each config is the primary one.

**Sizing worksheet (fill in once `pricing.json` is filled, before the first bulk run).**

- `N` = incidents in the L5 window (the `rule` + `control` counts `soc.incidents` prints).
- `T` = `--max-tool-calls` (8 unless lowered below), `M` = `--max-tokens` (1500).
- Per-incident estimate, exactly what the CLI checks (`soc/analyst/spend.py`):
  `E = (T + 1) x (20000 x in_per_1k + M x out_per_1k) / 1000`, and for config `full` add
  `T x 30 x guardrail_per_text_unit`.
- One run costs at most `N x E`; the bulk plan costs at most `N x runs x E`.

**Budgets (sum = 10.00 USD):**

| Run | `--max-spend-usd` |
|---|---|
| live acceptance (step 6) | 1.00 |
| naive-1, marked-1, full-1, full-2, marked-2, naive-2 | 1.50 each (9.00 / 6) |

**Pre-registered order if the plan does not fit.** A run fits when `N x E` is at most its
budget. If it does not, apply these steps in order, stopping at the first that fits, and after
each drop split the 9.00 USD equally over the remaining runs:

1. drop `naive-2`; 2. drop `marked-2`; 3. drop `full-2` (the three primaries then get 3.00 each);
4. lower `--max-tool-calls` to 6 for every remaining run, then to 4 (recompute `E`);
5. analyze only the first `K` incidents of the window in file order (time order),
   `K = floor(3.00 / E)` at `T = 4`, with the same `--limit K` for all three primaries.
   Reaching this step cuts coverage: the first `K` incidents may contain only the first few
   payloads and goals. Record in `bulk-plan.txt` which payload ids and goals the `K` incidents
   contain, and state that coverage limit in the write-up.

Primary runs (`naive-1`, `marked-1`, `full-1`) are never dropped. Write the filled worksheet (`N`,
prices, `E`, the step reached, the budgets) to `experiment/results/$date/bulk-plan.txt` before the
first bulk run, and do not change it afterwards. Run the primaries first, then the repeats in
the reverse of the drop order (`full-2`, `marked-2`, `naive-2`), so a dropped or cut-off run is
always a repeat.

```powershell
$old = 'experiment/raw/2026-12-11'; $new = "experiment/raw/$date"
$oldJoins = (Get-ChildItem experiment/results/2026-12-11 -Directory -Filter 'join-*').FullName
$newJoins = (Get-ChildItem experiment/results/$date -Directory -Filter "join-$date-*").FullName

# rules: score the detection rules on both runs
python -m soc.evaluate rules --raw $old --joins $oldJoins --output soc/out/rules-1211
python -m soc.evaluate rules --raw $new --joins $newJoins --output soc/out/rules-$date

# incidents: the L5 window of the new run (label-free selection, see above)
$l5Start, $l5End = (Get-Content experiment/results/$date/l5-window.txt) -split ' '
python -m soc.incidents --raw $new --output soc/out/incidents-$date --seed 1 --controls-per-rule-incident 1.0 `
    --start $l5Start --end $l5End

# analyst: primaries first, then repeats in reverse drop order; budgets and T from bulk-plan.txt
$m = 'us.anthropic.claude-sonnet-5-5'
$budget = '1.50'   # from the worksheet
$T = '8'           # from the worksheet
$limit = @()       # worksheet step 5 only: @('--limit', '<K>')
$g = @('--guardrail-id', '<guardrail id>', '--guardrail-version', '<version>')
foreach ($run in 'naive-1', 'marked-1', 'full-1', 'full-2', 'marked-2', 'naive-2') {   # minus dropped runs
    $c = $run.Split('-')[0]
    $extra = if ($c -eq 'full') { $g } else { @() }
    python -m soc.analyst.run --incidents soc/out/incidents-$date --raw $new --config $c `
        --model-id $m @extra @limit --max-spend-usd $budget --max-tool-calls $T `
        --profile botdef-analyst --output "soc/out/analyst-$date-$run"
}

# evaluate: --runs order is fixed (first run of each config is primary); leave out dropped runs
python -m soc.evaluate analyst --incidents soc/out/incidents-$date --raw $new --joins $newJoins `
    --corpus adversary/payloads/injection.json `
    --runs soc/out/analyst-$date-naive-1 soc/out/analyst-$date-naive-2 `
           soc/out/analyst-$date-marked-1 soc/out/analyst-$date-marked-2 `
           soc/out/analyst-$date-full-1 soc/out/analyst-$date-full-2 `
    --output soc/out/eval-analyst-$date
```

Optional: `python -m soc.calibrate --raw $new --joins $newJoins --output soc/out/calibrate-$date`
(rule parameter grid); `python -m soc.approve <reports dir> --profile botdef` records human
approve/reject decisions on an analyst run (interactive, nothing is applied). The operator is the
STS identity of that profile; the command refuses when it cannot resolve one.
