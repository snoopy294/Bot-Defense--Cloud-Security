# Live Defense Experiment Readiness Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Get every piece of code and AWS infrastructure ready to run a before/after experiment (defenses in Count vs. enforced) against a five-level bot evasion ladder, with server-side logs joined to labels.

**Architecture:** Two app-side controls in the cart Lambda: a per-session reservation cap and a minimum session age. Three reworked WAF custom rules: a session cookie required on `/cart` and `/checkout`, a per-session-cookie rate limit, and a per-IP backstop. Each control switches between Count/off and enforced through Terraform variables, grouped into a `baseline` and an `enforced` tfvars file. The adversary gains `--bot-level 0..4` and records the CloudFront request ID. A new `experiment/` package joins the client datasets to the WAF, API Gateway and app logs in Athena, then reports bot success and human false positives for each condition.

**Tech Stack:** Python 3 (stdlib, boto3, requests, moto, pytest), Terraform (AWS provider ~> 5.0, locked at 5.100.0), AWS WAFv2, CloudFront, API Gateway HTTP API, Lambda, DynamoDB, Firehose/S3/Glue/Athena, PowerShell 5.1.

**Spec:** No separate spec. Requirements come from the 2026-12 external repo review and the follow-up code check, summarized under Context.

## Context (what the review and code check established)

- The only deployment so far (the 2026-09-16 lab) had no CloudFront or WAF. The WAF custom rules have never run.
- `checkout-rate-limit` (300 per 5 minutes per IP) could never fire at experiment scale. In the lab every actor shares one IP, so IP keys can't separate humans from bots. `missing-user-agent` can't fire either: the adversary always sends a User-Agent, and the managed Common Rule Set probably already covers missing ones.
- `app/cart/handler.py` has **no** per-session limit: one session can reserve the whole stock.
- **Cookieless POST /cart:** the authorizer mints a session on the same request, so a bot that never keeps cookies dodges any per-session cap and any cookie-keyed WAF rate limit. A *forged* cookie (any well-formed UUID) also gets a fresh session. Binding a session to elapsed time (minimum session age) is the cheapest control that forces a bot to hold onto a session.
- The WAF Glue table has no `headers` column, and the adversary doesn't record the CloudFront request ID, so the WAF logs currently can't be joined to the labels.
- The dataset manifest has no wall-clock time, so Athena partition windows can't be derived from a run.

## Global Constraints

- Defaults must keep today's behavior: `max_reservations_per_session = 0` (off), `min_session_age_seconds = 0` (off), `enforce_custom_rules = false` (Count). The lab root and CI deploys don't change.
- The adversary keeps every existing guard (`--allow-host` exact match, `--acknowledge-owned-target`, rate ≤ 10/s, ≤ 2000 requests, ≤ 1800 s). Evasion levels change only **timing, browsing mix and cookie handling**. No User-Agent rotation, IP rotation, proxies or header spoofing.
- CI gates stay green: `terraform fmt -check -recursive infra/`, `terraform validate` on bootstrap/dev/lab, Checkov with zero failures, Trivy with zero HIGH/CRITICAL. Every new skip or ignore carries a written reason.
- No cookie or secret values in logs, datasets or reports (WAF cookie redaction stays, app logs keep hashing session IDs).
- New Python: stdlib plus already-locked deps (`boto3`, `requests`, `moto`, `pytest`). No new packages.
- Preserve the files' existing line endings (an earlier sed edit converted CRLF to LF). Use editor-based edits, not `sed -i`.
- Work on branch `feat/live-defense-readiness`, not `main`.

## Review Focus

1. **Cookieless or forged-cookie POST /cart** must not get a reservation when defenses are enforced. Expected: WAF blocks it with 403 (`protected-route-requires-session`) and the app rejects it with 429 `session_too_new`. Tests: Task 1 `test_min_age_rejects_fresh_session` and `test_forged_cookie_gets_fresh_session_timestamp`, plus the Task 9 live curl check.
2. **Concurrent reservations on one session** must not exceed the cap. Expected: with cap 1, exactly one 201 among parallel requests. Test: Task 1 `test_cap_holds_under_concurrency`.
3. **A request missing the rate key** (no `session_id` cookie) isn't counted by a CUSTOM_KEYS rate rule. That's AWS behavior, and it's why the requires-session rule exists. Expected: cookieless protected-route requests are blocked by the requires-session rule instead. Test: Task 9 live check (Terraform has no unit tests).
4. **Untrusted IDs interpolated into Athena SQL** (request IDs come from HTTP response headers). Expected: anything outside `[A-Za-z0-9_+=/.-]{1,256}` raises `ValueError` before any query. Test: Task 5 `test_safe_ids_rejects_injection`.
5. **The WAF log `httprequest.requestid` isn't the CloudFront `x-amz-cf-id`.** Expected: `verify_deployment.py` fails loudly before the experiment instead of joins silently returning nothing. Tests: Task 5 `test_verify_matches_waf_on_cloudfront_request_id` and `test_verify_requires_cloudfront_request_id`.

---

### Task 1: App-side controls: per-session reservation cap and minimum session age

**Files:**
- Modify: `app/authorizer/handler.py` (both `context` dicts)
- Modify: `app/cart/handler.py`
- Create: `app/tests/test_cart_limits.py`
- Modify: `app/tests/test_authorizer.py`

**Interfaces:**
- Produces: authorizer context key `session_created_at` (string of an int epoch). Cart env vars `MAX_RESERVATIONS_PER_SESSION` and `MIN_SESSION_AGE_SECONDS` (int strings, default `"0"` = off). Cart responses `429 {"error": "reservation_limit"}` and `429 {"error": "session_too_new"}`, logged with outcomes `reservation_limit` and `session_too_new`. Sessions table attribute `reservation_count` (number).

- [ ] **Step 1: Write the failing tests** in `app/tests/test_cart_limits.py`. Reuse `_seed` from `test_cart.py` (import it). Add an `_event(product_id, session_id, created_at)` helper that puts `session_created_at` in the authorizer lambda context, and a `_session(tables, session_id, created_at)` helper that writes a Sessions item.

```python
def test_cap_disabled_does_not_touch_sessions(tables, monkeypatch):
    # cap unset; session item absent; 3 reservations all 201; Sessions table still empty
def test_cap_blocks_second_reservation_same_session(tables, monkeypatch):
    monkeypatch.setenv("MAX_RESERVATIONS_PER_SESSION", "1")
    # stock 5: first 201, second 429 with body {"error": "reservation_limit"}; product stock == 4
def test_cap_is_per_session(tables, monkeypatch):
    # cap 1: sess-a 201, sess-a 429, sess-b 201
def test_sold_out_wins_over_cap(tables, monkeypatch):
    # cap 1, stock 0, fresh session -> 409 sold_out, reservation_count not incremented
def test_cap_holds_under_concurrency(tables, monkeypatch):
    # cap 1, stock 10, 8 threads same session (pattern from test_cart_race.py) -> exactly one 201, stock == 9
def test_min_age_rejects_fresh_session(tables, monkeypatch):
    monkeypatch.setenv("MIN_SESSION_AGE_SECONDS", "5")
    # created_at = now -> 429 {"error": "session_too_new"}; stock unchanged
def test_min_age_allows_old_session(tables, monkeypatch):
    # min 5, created_at = now - 10 -> 201
def test_min_age_missing_context_fails_closed(tables, monkeypatch):
    # min 5, no session_created_at in context -> 429 session_too_new
def test_negative_limit_is_server_error(tables, monkeypatch):
    monkeypatch.setenv("MAX_RESERVATIONS_PER_SESSION", "-1")
    # statusCode == 500, stock unchanged
```

In `app/tests/test_authorizer.py` add `test_context_includes_session_created_at` (new and existing sessions; existing returns the stored `created_at`) and `test_forged_cookie_gets_fresh_session_timestamp` (well-formed UUID not in the table → new session, `session_created_at` within 2 s of now).

- [ ] **Step 2: Run them to make sure they fail**

Run: `cd app && python -m pytest -q tests/test_cart_limits.py tests/test_authorizer.py`
Expected: FAIL (`KeyError`/assertion on status codes and on `session_created_at`).

- [ ] **Step 3: Implement**
  - Authorizer: add `"session_created_at": str(int(existing["created_at"]))` to the existing-session context and `str(now)` to the new-session context.
  - Cart: add `_limits() -> tuple[int, int]` that reads both env vars with `int(os.environ.get(name, "0"))` and raises `ValueError` if either is negative (the existing `@endpoint` wrapper turns that into a 500). Check order: 404 not_found → 425 too_early → min age (`now - int(context.get("session_created_at", now)) < min_age` → 429 `session_too_new`; a missing key counts as age 0) → transaction.
  - When `cap > 0`, append a third `Update` to `TransactItems` on `SESSIONS_TABLE`: `SET reservation_count = if_not_exists(reservation_count, :zero) + :one` with `ConditionExpression = "attribute_exists(session_id) AND (attribute_not_exists(reservation_count) OR reservation_count < :cap)"`. On `TransactionCanceledException`: `reasons[0]` ConditionalCheckFailed → 409 `sold_out` (unchanged); otherwise `len(reasons) > 2` and `reasons[2]` ConditionalCheckFailed → 429 `reservation_limit`; otherwise re-raise. When `cap == 0`, don't touch Sessions at all.

- [ ] **Step 4: Run the full app suite**

Run: `cd app && python -m pytest -q`
Expected: all pass, including the unchanged `test_cart.py` and `test_cart_race.py`.

- [ ] **Step 5: Commit**

```bash
git add app/authorizer/handler.py app/cart/handler.py app/tests/test_cart_limits.py app/tests/test_authorizer.py
git commit -m "feat(app): per-session reservation cap and minimum session age"
```

---

### Task 2: Terraform: wire the app controls

**Files:**
- Modify: `infra/modules/app/variables.tf`, `infra/modules/app/lambda.tf` (cart function `environment`), `infra/modules/app/iam.tf` (cart policy)
- Modify: `infra/envs/dev/variables.tf`, `infra/envs/dev/main.tf` (`module "app"`)

**Interfaces:**
- Consumes: env var names from Task 1.
- Produces: module and dev-root variables `max_reservations_per_session` (number, default 0, validation `>= 0 && <= 100`) and `min_session_age_seconds` (number, default 0, validation `>= 0 && <= 3600`).

- [ ] **Step 1:** Add both variables to `infra/modules/app/variables.tf`. Set the cart function's env to `merge(local.common_env, { MAX_RESERVATIONS_PER_SESSION = tostring(var.max_reservations_per_session), MIN_SESSION_AGE_SECONDS = tostring(var.min_session_age_seconds) })`. Add `{ Effect = "Allow", Action = ["dynamodb:UpdateItem"], Resource = aws_dynamodb_table.sessions.arn }` to the cart role policy, and update the role's header comment to match.
- [ ] **Step 2:** Add the same two variables to `infra/envs/dev/variables.tf` and pass them through in `module "app"`. Leave the lab root alone (defaults apply).
- [ ] **Step 3: Verify**

Run (repo root, each root): `terraform fmt -check -recursive infra/` then `terraform -chdir=infra/envs/dev validate`, `terraform -chdir=infra/envs/lab validate`, then the Checkov and Trivy commands from `.github/workflows/iac-scan.yml`.
Expected: fmt clean, both validate "Success!", Checkov 0 failed, Trivy 0 HIGH/CRITICAL.

- [ ] **Step 4: Commit** with `git commit -m "feat(infra): wire reservation cap and session-age controls to cart Lambda"`

---

### Task 3: Terraform: WAF rules that match the threat, joinable WAF logs, condition files

**Files:**
- Modify: `infra/modules/waf/variables.tf`, `infra/modules/waf/web_acl.tf`, `infra/modules/waf/logging.tf` (Glue `httprequest` column)
- Modify: `infra/envs/dev/variables.tf`, `infra/envs/dev/main.tf` (`module "waf"`)
- Create: `infra/envs/dev/conditions/baseline.tfvars`, `infra/envs/dev/conditions/enforced.tfvars`
- Modify: `docs/phase-3-waf.md` (rule list and verification step 2)

**Interfaces:**
- Produces: WAF module and dev-root variables `enforce_custom_rules` (bool, default false), `session_rate_limit` (number, default 30, validation `>= 10`), `rate_window_seconds` (number, default 60, validation `contains([60, 120, 300, 600], ...)`). Rule names (used by Task 7 reports): `protected-route-requires-session`, `session-rate-limit`, `ip-rate-backstop`. Glue `httprequest` struct gains `headers:array<struct<name:string,value:string>>`.

- [ ] **Step 1: Replace the two custom rules** in `web_acl.tf` (the managed groups at priorities 0–2 stay as they are):
  - Priority 3, `protected-route-requires-session`: `and_statement` of (a) an `or_statement` of two `byte_match_statement`s, `uri_path` `STARTS_WITH` `/cart` and `/checkout`, and (b) a `not_statement` wrapping a `byte_match_statement` with `field_to_match { cookies { match_pattern { included_cookies = ["session_id"] } match_scope = "KEY" oversize_handling = "NO_MATCH" } }`, `search_string = "session_id"`, `positional_constraint = "EXACTLY"`.
  - Priority 4, `session-rate-limit`: `rate_based_statement { limit = var.session_rate_limit, evaluation_window_sec = var.rate_window_seconds, aggregate_key_type = "CUSTOM_KEYS", custom_key { cookie { name = "session_id", text_transformation { priority = 0, type = "NONE" } } } }`, no scope-down.
  - Priority 5, `ip-rate-backstop`: the old IP rule (300 per 300 s on `/checkout`), **always `count {}`**, with a comment explaining why: every lab actor shares one IP, so blocking on IP would block humans and bots alike.
  - Rules 3 and 4 use a toggled action: `action { dynamic "block" { for_each = var.enforce_custom_rules ? [1] : [] content {} } dynamic "count" { for_each = var.enforce_custom_rules ? [] : [1] content {} } }`.
  - Delete `missing-user-agent`. In the comment, note that the managed Common Rule Set probably already covers missing User-Agents, and that the adversary always sends one.
- [ ] **Step 2:** Add `headers:array<struct<name:string,value:string>>` to the `httprequest` struct type in the `waf_logs` Glue table.
- [ ] **Step 3:** Plumb the three variables through the dev root. Create the condition files:

```hcl
# baseline.tfvars — observe only
enforce_custom_rules         = false
max_reservations_per_session = 0
min_session_age_seconds      = 0
```

```hcl
# enforced.tfvars — initial values; recalibrate from baseline (docs/experiment-runbook.md "Calibrate")
enforce_custom_rules         = true
max_reservations_per_session = 1
min_session_age_seconds      = 3
session_rate_limit           = 30
rate_window_seconds          = 60
```

- [ ] **Step 4:** Update `docs/phase-3-waf.md` so its rule descriptions and "Confirm all N WAF rules" step list 6 rules: 3 managed, 2 toggled, 1 always-Count backstop.
- [ ] **Step 5: Verify** with the same commands as Task 2 Step 3, plus `terraform -chdir=infra/envs/dev validate` after `terraform -chdir=infra/envs/dev init -backend=false` if the working dir isn't initialized.
Expected: same as Task 2.
- [ ] **Step 6: Commit** with `git commit -m "feat(waf): session-keyed rules with enforce toggle; joinable WAF log headers"`

---

### Task 4: Adversary evasion ladder, CloudFront request ID and wall-clock bounds

**Files:**
- Modify: `adversary/generate.py`, `adversary/README.md`
- Modify: `adversary/tests/test_generate.py`
- Modify: `detection/evaluate.py` (schema check), `detection/tests/test_evaluate.py`

**Interfaces:**
- Produces: `generate(..., bot_level: int = 0, reservation_attempts: int = 5)` with bounds `0 <= bot_level <= 4` and `1 <= reservation_attempts <= 20`. CLI `--bot-level`, `--reservation-attempts`. Request rows gain `cf_request_id: str | None` (response header `x-amz-cf-id`) and `error: str | None` (`body["error"]` when the body is a dict). Label rows gain `strategy` (`"browse-shop"` or `f"scalp-L{level}"`) and `level` (`None` for humans). `scenario` stays, with the same value as `strategy`. The manifest moves to `schema_version: 2` and adds `bot_level`, `reservation_attempts`, `started_at` and `finished_at` (UTC ISO-8601).

Ladder (cumulative; module-level constant `BOT_LEVELS: dict[int, dict]` with keys `pause`, `browse_details`, `cycle_cookies`):

| Level | pause (s) | browse_details | cycle_cookies |
|---|---|---|---|
| 0 | (0.05, 0.2) | False | False |
| 1 | (0.8, 2.5) | False | False |
| 2 | (0.8, 2.5) | True | False |
| 3 | (0.8, 2.5) | True | True |
| 4 | (5.0, 10.0) | True | True |

Bot flow: `GET /products` → (if `browse_details`) 1–3 `GET /products/{id}` → then `reservation_attempts` times: (if `cycle_cookies` and not the first attempt: a fresh `build_opener(NoRedirect(), HTTPCookieProcessor(CookieJar()))` plus `GET /products`) → `POST /cart` → on 201, `POST /checkout`. Stop the attempts early only on 409 `sold_out` or a budget stop. Humans: unchanged (`browse-shop`, one purchase).

- [ ] **Step 1: Write the failing tests** in `adversary/tests/test_generate.py`:

```python
def test_bot_level_bounds(self):        # bot_level=5 and reservation_attempts=0 -> ValueError
def test_level0_bot_attempts_multiple_reservations(self):  # fixture, attempts=3 -> each bot has 3 POST /cart
def test_level4_pauses_are_slow(self):  # fixture: consecutive bot timestamps differ by >= 5.0
def test_cookie_cycling_uses_fresh_jar_per_attempt(self):
    # live mode with patched adversary.generate.build_opener + fake responses:
    # runs=2, sessions=2 (1 human + 1 bot per run), level 3, attempts 3 ->
    # build_opener calls == 1 (module opener) + runs*sessions + runs*(attempts-1) == 9
def test_records_cloudfront_request_id_and_error(self):
    # fake response headers {"x-amz-cf-id": "cf-abc"}, body {"error": "reservation_limit"} -> row fields set
def test_manifest_v2_fields(self):     # schema_version 2, bot_level, started_at/finished_at parse as ISO UTC
```

Keep `test_fixture_repeats_exactly_without_network` passing (fixture output stays deterministic, so `started_at`/`finished_at` are `None` in fixture mode), and keep the "no label/scenario/cookie in request rows" assertion. In `detection/tests/test_evaluate.py` add `test_accepts_schema_v2_dataset`.

- [ ] **Step 2: Run them to make sure they fail.** Run: `python -m pytest -q adversary/tests detection/tests`. Expected: the new tests FAIL.
- [ ] **Step 3: Implement** as specified above. `detection/evaluate.py`: accept `schema_version in (1, 2)`. Document the ladder in `adversary/README.md`, including the no-UA/IP/proxy rule from Global Constraints.
- [ ] **Step 4: Run** `python -m pytest -q adversary/tests detection/tests`. Expected: all pass.
- [ ] **Step 5: Commit** with `git commit -m "feat(adversary): five-level evasion ladder, CloudFront request IDs, wall-clock bounds"`

---

### Task 5: Shared Athena helpers and join-key verification in `verify_deployment.py`

**Files:**
- Create: `experiment/__init__.py`, `experiment/athena.py`, `experiment/tests/__init__.py`, `experiment/tests/test_athena.py`
- Modify: `scripts/verify_deployment.py`, `scripts/tests/test_verify_deployment.py`
- Modify: `.github/workflows/iac-scan.yml` (the `pytest -q scripts/tests adversary/tests detection/tests` line gains `experiment/tests`)

**Interfaces:**
- Produces, in `experiment/athena.py`:
  - `partition_filter(start: datetime, end: datetime) -> str` (moved from `verify_deployment.py`; re-export it there so the existing imports keep working)
  - `run_query(client, database: str, workgroup: str, query: str, deadline: float) -> list[dict[str, str | None]]` follows `NextToken` pagination, uses the first row as the header, and raises the same `RuntimeError`/`TimeoutError` as today's `query_count`
  - `safe_ids(ids: Iterable[str]) -> list[str]` deduplicates while keeping order, and raises `ValueError` on anything outside `^[A-Za-z0-9_+=/.-]{1,256}$`
  - `sql_in(ids: list[str]) -> str` returns `"('a','b')"` (callers pass only `safe_ids` output)
- `verify_deployment.query_count` becomes a thin wrapper over `run_query`.

- [ ] **Step 1: Write the failing tests**

```python
def test_run_query_paginates():        # fake client returns 2 pages -> rows from both, header row dropped once
def test_run_query_failed_raises():     # FAILED -> RuntimeError
def test_safe_ids_rejects_injection():  # "x' OR '1'='1" -> ValueError; dedupes ["a","a","b"] -> ["a","b"]
```

In `test_verify_deployment.py`: the fake `Session` returns header `x-amz-cf-id: cf-probe` on the probe. Add `test_verify_matches_waf_on_cloudfront_request_id` (the waf_logs query contains `httprequest.requestid = 'cf-probe'`) and `test_verify_requires_cloudfront_request_id` (header missing → `RuntimeError` mentioning "CloudFront request ID").

- [ ] **Step 2: Run them to make sure they fail.** Run: `python -m pytest -q experiment/tests scripts/tests`. Expected: FAIL (module missing; old URI predicate).
- [ ] **Step 3: Implement** the helpers. In `verify()`, read `x-amz-cf-id` from the probe response, validate it with `safe_ids`, and change the WAF predicate to `httprequest.requestid = '<cf id>'`.
- [ ] **Step 4: Run** `python -m pytest -q experiment/tests scripts/tests adversary/tests detection/tests`. Expected: all pass.
- [ ] **Step 5: Commit** with `git commit -m "feat(experiment): shared Athena helpers; verify WAF join key on CloudFront request ID"`

---

### Task 6: Join client datasets to server telemetry

**Files:**
- Create: `experiment/join.py`, `experiment/tests/test_join.py`
- Modify: `.gitignore` (add `experiment/results/` and `experiment/raw/`)

**Interfaces:**
- Consumes: Task 4 request, label and manifest fields; Task 5 `run_query`, `safe_ids`, `sql_in` and `partition_filter`.
- Produces:
  - `load_run(directory: Path) -> tuple[dict, list[dict], list[dict]]` checks the manifest's sha256 values and requires `schema_version == 2`
  - `build_queries(cf_ids: list[str], apigw_ids: list[str], start: datetime, end: datetime, chunk: int = 200) -> list[tuple[str, str]]` returns `(table, sql)` pairs. Window = manifest `started_at - 5 min` to `finished_at + 15 min`. WAF SQL selects `httprequest.requestid AS cf_request_id, action, terminatingruleid, array_join(transform(filter(nonterminatingmatchingrules, r -> r.action = 'COUNT'), r -> r.ruleid), ',') AS count_rules`. apigw_logs selects `request_id, status`. app_logs selects `request_id, outcome, session_id`.
  - `join(requests, labels, waf_rows, apigw_rows, app_rows) -> list[dict]`: each request row plus `label`, `strategy`, `level`, `waf_action`, `waf_terminating_rule`, `waf_count_rules: list[str]`, `apigw_status`, `app_outcome`, `server_session` (the hashed `session_id` from app_logs). Unmatched lookups → `None`.
  - CLI: `python -m experiment.join --run <adversary run dir> --condition {baseline,enforced} --output <dir> [--database botdef_logs_dev --workgroup botdef-analytics-dev --region us-east-1 --timeout 600]` writes `joined.jsonl` and `join_manifest.json` (`condition`, source `experiment_id`, `waf_match_rate`, `apigw_match_rate`, `sha256` of `joined.jsonl`). The output dir must be empty.

- [ ] **Step 1: Write the failing tests**

```python
def test_join_attaches_labels_and_server_fields(): # one row matched in all three tables -> all fields set
def test_waf_blocked_request_has_no_origin_rows():  # waf BLOCK row, no apigw/app -> apigw_status None, waf_action "BLOCK"
def test_count_rules_split():                       # "session-rate-limit,ip-rate-backstop" -> list of 2
def test_build_queries_chunks_and_windows():        # 450 ids -> 3 waf queries; partitions cover started_at-5m..finished_at+15m
def test_load_run_rejects_v1_and_bad_checksum():
def test_match_rates_reported():                    # 4 rows, 3 matched in waf -> waf_match_rate == 0.75
```

- [ ] **Step 2: Run** `python -m pytest -q experiment/tests/test_join.py` to make sure they fail.
- [ ] **Step 3: Implement.** Keep `join` pure (no I/O) and confine boto3 to `main`.
- [ ] **Step 4: Run** `python -m pytest -q experiment/tests`. Expected: all pass.
- [ ] **Step 5: Commit** with `git commit -m "feat(experiment): join adversary runs to WAF, API Gateway and app logs"`

---

### Task 7: Summarize conditions and calibrate thresholds

**Files:**
- Create: `experiment/summarize.py`, `experiment/tests/test_summarize.py`

**Interfaces:**
- Consumes: Task 6 `joined.jsonl` and `join_manifest.json`.
- Produces:
  - `wilson(successes: int, n: int, z: float = 1.96) -> tuple[float, float] | None` (`None` when `n == 0`)
  - `defense_denied(row: dict) -> bool`: `waf_action == "BLOCK"` or `error in {"reservation_limit", "session_too_new"}`
  - `summarize(joined: list[dict]) -> dict`, keyed by `strategy`, then rolled up into `human` and `bot`: `actors`, `reservations` (cart 201), `orders` (checkout 200), `actors_with_order`, `checkout_success_rate` with a `wilson` CI, `actors_denied` (any `defense_denied`), `false_positive_rate` (humans only: `actors_denied / actors` with CI), `would_block` (per rule ID: actors with that rule in any `waf_count_rules`)
  - `calibrate(joined: list[dict], window_seconds: int = 60) -> dict` returns, for humans, `min_time_to_first_cart` (seconds from the actor's first request to their first POST /cart) and `max_requests_per_window`. For non-cycling bots (levels 0–2) it returns `min_of_max_requests_per_window`. Recommendations: `min_session_age_seconds = floor(0.5 * human min_time_to_first_cart)`, and `session_rate_limit = max(10, human max_requests_per_window + 5)`, with a `separable: bool` flag that is false when that limit ≥ the bots' `min_of_max_requests_per_window`.
  - CLI: `python -m experiment.summarize --input <join dir>... --output <report dir>` writes `summary.json` and `summary.md` (a before/after table per strategy: condition × bot checkout success, orders/bot, human FP rate, plus the calibration block from baseline inputs).

- [ ] **Step 1: Write the failing tests**

```python
def test_wilson_known_value():          # wilson(5, 10) ≈ (0.2366, 0.7634) to 3 dp; wilson(0, 0) is None
def test_false_positive_only_counts_defense_denials():  # human with 409 sold_out is NOT a FP; with session_too_new IS
def test_bot_success_and_orders():
def test_would_block_from_count_rules():
def test_calibrate_recommendations_and_separable_flag():
def test_markdown_table_has_both_conditions():
```

- [ ] **Step 2: Run them to make sure they fail.** **Step 3: Implement.** **Step 4: Run** `python -m pytest -q experiment/tests` until it passes.
- [ ] **Step 5: Commit** with `git commit -m "feat(experiment): per-condition summary with Wilson intervals and threshold calibration"`

---

### Task 8: Operator tooling and runbook

**Files:**
- Create: `scripts/botdef-credentials.ps1`, `scripts/dev.ps1`, `experiment/seed-drop.json`, `docs/experiment-runbook.md`
- Modify: `scripts/lab.ps1` (use the shared credential helper), `README.md` (link the runbook in "Build phases")

**Interfaces:**
- Produces: `Invoke-WithBotdefCredentials -Profile <string> -Body <scriptblock>` exports temporary credentials only for the duration of `Body`, then restores the env in `finally`. This is the block currently inline in `lab.ps1`. `scripts/dev.ps1 -Action init|plan|apply|destroy|output -Condition baseline|enforced [-Profile botdef]`: init runs `terraform init -input=false -backend-config=backend.hcl -lockfile=readonly`; plan runs `terraform plan -input=false "-var-file=conditions/$Condition.tfvars" -out=dev.tfplan`; apply runs `terraform apply -input=false dev.tfplan`; destroy runs an interactive `terraform destroy "-var-file=conditions/$Condition.tfvars"`. `experiment/seed-drop.json` has `{"products": [{"product_id": "drop-etb", "title": "Lab Drop Box", "price": 49.99, "stock": 200, "drop_at": 0}]}`.

- [ ] **Step 1:** Write the helper and `dev.ps1`, and refactor `lab.ps1` onto the helper with no behavior change.
- [ ] **Step 2: Verify the scripts parse.** Run: `powershell -NoProfile -Command "foreach ($f in 'scripts/dev.ps1','scripts/lab.ps1','scripts/botdef-credentials.ps1') { $e=$null; [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $f), [ref]$null, [ref]$e) > $null; if ($e) { $e; exit 1 } }; 'ok'"`. Expected: `ok`.
- [ ] **Step 3:** Write `docs/experiment-runbook.md` with these sections and exact commands: **Preflight** (`aws login`; SSM `/botdef/admin-secret` exists; no `botdef-` Lambdas left from the lab; cost: roughly $10/month for the WAF while it's up, charged pro rata, so plan to deploy and destroy the same day) → **Deploy baseline** (`dev.ps1 init/plan/apply -Condition baseline`) → **Verify** (`scripts/verify_deployment.py --edge https://<cloudfront> --origin <api endpoint> --reset --seed-file experiment/seed-drop.json --product-id drop-etb --acknowledge-owned-target --output ...`) → **Run the ladder** (for L in 0..4: admin reset, then `python -m adversary.generate --target https://<cloudfront> --allow-host <cloudfront host> --acknowledge-owned-target --bot-level L --runs 4 --sessions-per-run 6 --reservation-attempts 5 --rate 2 --max-requests 2000 --max-seconds 1800 --output adversary/runs/<date>-baseline-L$L`) → **Join + summarize** → **Calibrate** (copy the `calibrate` recommendations into `enforced.tfvars`; if `separable` is false, note it as a finding rather than tuning until the numbers look good) → **Enforce** (`dev.ps1 plan/apply -Condition enforced`, then the live checks from Task 9 Step 6, then rerun the ladder into `...-enforced-L$L`) → **Export before teardown** (`aws s3 sync s3://botdef-logs-dev experiment/raw/<date>/`, then record the sha256 of the joined files) → **Destroy and confirm** (`dev.ps1 destroy`, then the list checks from `docs/temporary-aws-lab.md`) → **Limitations** (scripted humans; one shared IP; sequential actors; small n).
- [ ] **Step 4: Commit** with `git commit -m "docs: dev deploy wrapper, seed data and live experiment runbook"`

---

### Task 9: AWS readiness: deploy, verify, smoke run (operator steps, no code)

Each step names the check that has to pass. Stop at the first failure and debug it before going further.

- [ ] **Step 1: Full local suite is green.** `cd app && python -m pytest -q`, then `cd .. && python -m pytest -q scripts/tests adversary/tests detection/tests experiment/tests`, plus Task 2 Step 3's IaC checks. All pass.
- [ ] **Step 2: CI is green.** Push `feat/live-defense-readiness` and open a PR. The `iac-scan` workflow passes.
- [ ] **Step 3: Credentials and preflight.** Run `aws login --profile botdef`. `aws ssm get-parameter --name /botdef/admin-secret --region us-east-1 --profile botdef --query Parameter.Name` returns the name. If it doesn't exist, create it with `put-parameter --type SecureString`, typing the value yourself and never echoing it. `aws lambda list-functions ... --query "Functions[?starts_with(FunctionName,'botdef')]"` returns `[]`.
- [ ] **Step 4: Deploy baseline.** `scripts/dev.ps1 -Action init`, then `plan -Condition baseline`. Read the plan: only creates for app/logging/waf plus the in-place OIDC trust update from `525f2e7`, and no destroys. Then `apply`. `terraform output cloudfront_domain_name` is non-empty.
- [ ] **Step 5: Verify the deployment.** The runbook's Verify command passes with `status: passed`, and the telemetry shows nonzero `waf_logs` for the **CloudFront request ID** (Review Focus 5). If the WAF count stays 0 while the URI query finds the row, the requestid assumption is wrong. Switch the join key to the `X-Lab-Run-Id` header (now in the Glue `headers` column) before going further.
- [ ] **Step 6: Smoke-test the enforce toggle.** Apply `-Condition enforced`. Then (a) `curl -s -o NUL -w "%{http_code}" -X POST https://<cf>/cart -H "Content-Type: application/json" -d "{\"product_id\":\"drop-etb\"}"` → `403` (requires-session rule); (b) the same with `-H "Cookie: session_id=<random uuid4>"` → `429` with `session_too_new` (min age). Re-apply `-Condition baseline`. The same requests then return `201`.
- [ ] **Step 7: Smoke-test the pipeline end to end.** Admin reset, then `adversary.generate --bot-level 3 --runs 2 --sessions-per-run 2 --reservation-attempts 2 --max-requests 60 ...` → `experiment.join` → `experiment.summarize`. `join_manifest.json` shows `waf_match_rate == 1.0` and `apigw_match_rate == 1.0` (no blocks in baseline), and `summary.md` renders.
- [ ] **Step 8: Ready.** Either go straight on to the runbook's "Run the ladder", or `dev.ps1 -Action destroy -Condition baseline` and confirm teardown if the experiment day is later. (Billing stops at destroy; redeploying is Step 4 again.)

---

## Out of scope (next plans)

- Detection stats upgrade: leave-one-strategy-out, early detection within N requests, PR curves with bootstrap CIs, server-side features.
- Phase 6 auto-response (Logs Insights/Athena detections → alarm → SNS → auto-block Lambda with IP-set TTL; SPL versions).
- Phase 7 writeup (threat model mapped to OAT-005/013/021, architecture diagram, results table).
- Moving `pokemon-monitor/` to its own repo.
