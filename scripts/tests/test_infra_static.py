"""Static guards on Terraform text for properties the live experiment depends on."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _table_block(path: str, name: str) -> str:
    text = (ROOT / path).read_text(encoding="utf-8")
    start = text.index(f'resource "aws_glue_catalog_table" "{name}"')
    end = text.find('\nresource "', start + 1)
    return text[start:end if end != -1 else None]


def test_log_tables_use_partition_projection():
    # Without projection (or a repair per new hour), Athena sees no partitions and
    # verify_deployment / experiment.join silently match nothing.
    for path, name, prefix in [("infra/modules/logging/glue.tf", "apigw_logs", "apigw"),
                               ("infra/modules/logging/glue.tf", "app_logs", "app"),
                               ("infra/modules/waf/logging.tf", "waf_logs", "waf")]:
        block = _table_block(path, name)
        assert '"projection.enabled"' in block and '"true"' in block, name
        for key in ("year", "month", "day", "hour"):
            assert f'"projection.{key}.type"' in block, (name, key)
        template = re.search(r'"storage.location.template"\s*=\s*"([^"]+)"', block)
        assert template, name
        assert template.group(1).endswith(f"/{prefix}/year=$${{year}}/month=$${{month}}/day=$${{day}}/hour=$${{hour}}/"), template.group(1)


def test_waf_logs_redact_admin_token():
    text = (ROOT / "infra/modules/waf/logging.tf").read_text(encoding="utf-8")
    redacted = re.findall(r'single_header\s*{\s*name\s*=\s*"([^"]+)"', text)
    assert {"cookie", "authorization", "x-admin-token"} <= set(redacted)


# AWS WAFv2's pattern for resource descriptions (CreateWebACL, CreateIPSet, ...).
# Terraform validate doesn't check it, so a bad description only fails at apply.
WAFV2_DESCRIPTION = re.compile(r"^[\w+=:#@/\-,\.][\w+=:#@/\-,\.\s]+[\w+=:#@/\-,\.]$")


def _resource_blocks(text: str, type_prefix: str):
    for match in re.finditer(rf'resource "({type_prefix}\w*)" "(\w+)"', text):
        end = text.find('\nresource "', match.end())
        yield match.group(1), match.group(2), text[match.start():end if end != -1 else None]


def test_wafv2_descriptions_match_aws_pattern():
    checked = 0
    for path in (ROOT / "infra").rglob("*.tf"):
        if ".terraform" in path.parts:
            continue
        text = path.read_text(encoding="utf-8")
        for rtype, name, block in _resource_blocks(text, "aws_wafv2_"):
            for description in re.findall(r'^  description\s*=\s*"([^"]*)"', block, re.M):
                checked += 1
                assert WAFV2_DESCRIPTION.match(description), (path.name, rtype, name, description)
    assert checked, "no WAFv2 descriptions found; the guard is not looking in the right place"


def test_dev_app_uses_the_account_concurrency_pool():
    # New accounts have a total Lambda concurrency of 10, and AWS refuses any
    # reservation that leaves fewer than 10 unreserved. The lab root sets -1 too.
    text = (ROOT / "infra/envs/dev/main.tf").read_text(encoding="utf-8")
    start = text.index('module "app" {')
    block = text[start:text.index("\n}", start)]
    assert re.search(r"^\s*reserved_concurrency\s*=\s*-1\s*$", block, re.M), block


def test_cloudfront_origin_is_a_bare_hostname():
    # The $default stage's invoke_url ends in "/", so stripping only the scheme
    # leaves "<id>.execute-api.<region>.amazonaws.com/", which CloudFront rejects
    # ("origin name must be a domain name"). api_endpoint has no trailing slash.
    text = (ROOT / "infra/modules/app/outputs.tf").read_text(encoding="utf-8")
    start = text.index('output "api_domain_name"')
    block = text[start:text.index("\n}", start)]
    value = re.search(r"^\s*value\s*=\s*(.+)$", block, re.M).group(1).strip()
    assert "invoke_url" not in value, value
    assert value == 'trimprefix(aws_apigatewayv2_api.app.api_endpoint, "https://")', value


def test_terraform_wrappers_judge_success_by_exit_code():
    # Under the scripts' top-level 'Stop', a caller that redirects stderr turns a
    # terraform warning into a terminating error mid-run (a destroy once died this
    # way and left a stale state lock). The terraform block must opt out and rely on
    # $LASTEXITCODE instead.
    for path in ("scripts/dev.ps1", "scripts/lab.ps1"):
        text = (ROOT / path).read_text(encoding="utf-8")
        start = text.index("$terraformAction = {")
        block = text[start:text.index("switch ($Action)", start)]
        assert "$ErrorActionPreference = 'Continue'" in block, path
        assert "if ($LASTEXITCODE -ne 0) { throw" in text[start:], path


def test_waf_sampling_disabled_everywhere():
    # Sampled requests bypass logging redaction and expose cookie / x-admin-token values.
    text = (ROOT / "infra/modules/waf/web_acl.tf").read_text(encoding="utf-8")
    values = re.findall(r"sampled_requests_enabled\s*=\s*(\w+)", text)
    assert values and set(values) == {"false"}, values


def test_state_backend_selects_cmk():
    # encrypt = true without kms_key_id makes the S3 backend send SSE AES256 explicitly,
    # overriding the bucket's CMK default (observed 2026-12-14 on envs/dev/terraform.tfstate).
    outputs = (ROOT / "infra/bootstrap/outputs.tf").read_text(encoding="utf-8")
    backend_hcl = outputs[outputs.index('output "backend_hcl"'):]
    assert re.search(r'kms_key_id\s*=\s*"\$\{aws_kms_key\.state\.arn\}"', backend_hcl)
    for root in ("dev", "foundation"):
        example = (ROOT / f"infra/envs/{root}/backend.hcl.example").read_text(encoding="utf-8")
        assert re.search(r'^kms_key_id\s*=\s*"REPLACE_WITH_STATE_KMS_KEY_ARN"', example, re.M), root
    deploy = (ROOT / ".github/workflows/deploy.yml").read_text(encoding="utf-8")
    assert '-backend-config="kms_key_id=$TF_STATE_KMS_KEY_ARN"' in deploy

    main = (ROOT / "infra/bootstrap/main.tf").read_text(encoding="utf-8")
    policy = main[main.index('resource "aws_s3_bucket_policy" "state_tls_only"'):]
    policy = policy[:policy.find('\nresource "', 1)]
    assert '"DenyStateWritesWithoutCmk"' in policy
    assert re.search(r'StringNotEqualsIfExists\s*=\s*\{\s*"s3:x-amz-server-side-encryption-aws-kms-key-id"\s*=\s*aws_kms_key\.state\.arn', policy)
    assert re.search(r'"s3:x-amz-server-side-encryption"\s*=\s*"aws:kms"', policy)
    assert '"s3:PutObject"' in policy


def test_state_locking_uses_s3_lock_files():
    # The S3 backend's dynamodb_table is deprecated; every backend uses use_lockfile.
    for root in ("dev", "foundation"):
        example = (ROOT / f"infra/envs/{root}/backend.hcl.example").read_text(encoding="utf-8")
        assert re.search(r"^use_lockfile\s*=\s*true", example, re.M), root
        assert "dynamodb_table" not in example, root
    deploy = (ROOT / ".github/workflows/deploy.yml").read_text(encoding="utf-8")
    assert deploy.count('-backend-config="use_lockfile=true"') == 2
    assert "dynamodb_table" not in deploy and "LOCK_TABLE" not in deploy
    outputs = (ROOT / "infra/bootstrap/outputs.tf").read_text(encoding="utf-8")
    assert "use_lockfile   = true" in outputs and "dynamodb" not in outputs
    assert "lock table" not in (ROOT / "README.md").read_text(encoding="utf-8").lower()
    statements = _policy_statements("infra/envs/foundation/main.tf", "deploy")
    deletes = [s for s in statements if '"s3:DeleteObject"' in s]
    assert len(deletes) == 1
    state = "\n".join(s for s in statements if '"s3:PutObject"' in s)
    keys = set(re.findall(r'"\$\{local\.state_bucket_arn\}/([^"]+)"', state))
    assert keys == {"envs/dev/terraform.tfstate", "envs/dev/terraform.tfstate.tflock"}, keys
    prefix = r'resources\s*=\s*\[\s*"\$\{local\.state_bucket_arn\}/envs/dev/terraform\.tfstate'
    assert re.search(prefix + r'\.tflock"\s*\]', deletes[0])
    assert any(re.search(prefix + r'"\s*\]', s) and
               re.search(r'actions\s*=\s*\["s3:GetObject", "s3:PutObject"\]', s) for s in statements)


def _variable_block(path: str, name: str) -> str:
    text = (ROOT / path).read_text(encoding="utf-8")
    start = text.index(f'variable "{name}"')
    end = text.find('\nvariable "', start + 1)
    return text[start:end if end != -1 else None]


def test_condition_variables_have_no_default():
    # A deploy that names no condition must fail at plan, not silently apply baseline over enforced.
    for name in ("enforce_custom_rules", "max_reservations_per_session", "min_session_age_seconds"):
        block = _variable_block("infra/envs/dev/variables.tf", name)
        assert not re.search(r"^\s*default\s*=", block, re.M), name


def test_numeric_limits_require_integers():
    # type = number accepts 1.5; the cart Lambda then fails int("1.5") at request time.
    cases = [("infra/envs/dev/variables.tf", n) for n in
             ("max_reservations_per_session", "min_session_age_seconds", "session_rate_limit")]
    cases += [("infra/modules/app/variables.tf", "max_reservations_per_session"),
              ("infra/modules/app/variables.tf", "min_session_age_seconds"),
              ("infra/modules/waf/variables.tf", "session_rate_limit")]
    for path, name in cases:
        block = _variable_block(path, name)
        assert f"floor(var.{name}) == var.{name}" in block, (path, name)


def test_region_pinned():
    block = _variable_block("infra/envs/dev/variables.tf", "region")
    assert 'var.region == "us-east-1"' in block


def test_ci_deploy_requires_condition():
    text = (ROOT / ".github/workflows/deploy.yml").read_text(encoding="utf-8")
    inputs = text[text.index("inputs:"):text.index("permissions:")]
    cond = inputs[inputs.index("condition:"):]
    cond = cond[:re.search(r"\n {6}\w+:|\Z", cond[1:]).end()]
    assert "type: choice" in cond and "required: true" in cond, cond
    assert re.search(r"options:\s*\[\s*baseline\s*,\s*enforced\s*\]", cond), cond
    assert "default:" not in cond, cond
    assert "CONDITION: ${{ inputs.condition }}" in text
    assert '-var-file="conditions/$CONDITION.tfvars"' in text


def _resource_block(path: str, rtype: str, name: str) -> str:
    text = (ROOT / path).read_text(encoding="utf-8")
    start = text.index(f'resource "{rtype}" "{name}"')
    end = text.find('\nresource "', start + 1)
    return text[start:end if end != -1 else None]


def test_admin_reset_grants_and_timeout():
    # Reset now scans and batch-deletes products and sessions too; DeleteItem is never called.
    policy = _resource_block("infra/modules/app/iam.tf", "aws_iam_role_policy", "admin")
    assert "dynamodb:DeleteItem" not in policy
    scan = re.search(r'Action\s*=\s*\["dynamodb:Scan", "dynamodb:BatchWriteItem"\]\s*\n\s*Resource\s*=\s*\[([^\]]*)\]', policy)
    assert scan, policy
    for table in ("reservations", "orders", "products", "sessions"):
        assert f"aws_dynamodb_table.{table}.arn" in scan.group(1), table
    fn = _resource_block("infra/modules/app/lambda.tf", "aws_lambda_function", "admin")
    assert re.search(r"^\s*timeout\s*=\s*30\s*$", fn, re.M)


def test_lambda_logs_scoped_to_own_group():
    # Every function's log group is precreated, so no role needs logs on "*" or CreateLogGroup.
    text = (ROOT / "infra/modules/app/iam.tf").read_text(encoding="utf-8")
    assert not re.search(r'Resource\s*=\s*"\*"', text)
    assert "logs:CreateLogGroup" not in text
    for fn in ("authorizer", "catalog", "cart", "checkout", "admin"):
        policy = _resource_block("infra/modules/app/iam.tf", "aws_iam_role_policy", fn)
        assert f"aws_cloudwatch_log_group.{fn}.arn" in policy, fn
        for other in {"authorizer", "catalog", "cart", "checkout", "admin"} - {fn}:
            assert f"aws_cloudwatch_log_group.{other}.arn" not in policy, (fn, other)


def test_admin_ssm_arn_pinned():
    text = (ROOT / "infra/modules/app/iam.tf").read_text(encoding="utf-8")
    assert "arn:aws:ssm:*:*" not in text
    assert ("arn:aws:ssm:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}"
            ":parameter${var.admin_secret_param_name}") in text


def test_firehose_role_minimal():
    policy = _resource_block("infra/modules/logging/firehose.tf", "aws_iam_role_policy", "firehose")
    assert "s3:PutObjectAcl" not in policy and "s3:GetObject" not in policy
    assert '"${aws_s3_bucket.logs.arn}/*"' not in policy
    for prefix in ("app", "app-errors", "apigw", "apigw-errors"):
        assert f'"${{aws_s3_bucket.logs.arn}}/{prefix}/*"' in policy, prefix


def test_cwl_trust_has_source_condition():
    text = (ROOT / "infra/modules/logging/subscriptions.tf").read_text(encoding="utf-8")
    trust = text[text.index('data "aws_iam_policy_document" "cwl_to_firehose_trust"'):text.index('resource "aws_iam_role" "cwl_to_firehose"')]
    assert re.search(r'variable\s*=\s*"aws:SourceArn"', trust)
    assert 'arn:aws:logs:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:*' in trust


def test_athena_scan_cutoff():
    block = _resource_block("infra/modules/logging/glue.tf", "aws_athena_workgroup", "analytics")
    assert re.search(r"bytes_scanned_cutoff_per_query\s*=\s*1073741824\b", block)


def _alarm_blocks(text: str) -> list[str]:
    starts = [m.start() for m in re.finditer(r'resource "aws_cloudwatch_metric_alarm"', text)]
    return [text[s:text.find('\nresource "', s + 1) if text.find('\nresource "', s + 1) != -1 else None]
            for s in starts]


def test_delivery_alarms_exist():
    text = (ROOT / "infra/modules/logging/alarms.tf").read_text(encoding="utf-8")
    assert 'resource "aws_sns_topic"' in text
    assert re.search(r'resource "aws_sns_topic_subscription"[^}]*protocol\s*=\s*"email"', text, re.S)
    alarms = _alarm_blocks(text)
    freshness = [a for a in alarms if '"DeliveryToS3.DataFreshness"' in a]
    assert len(freshness) == 1 and "for_each" in freshness[0], "one freshness alarm per stream"
    f = freshness[0]
    assert 'namespace           = "AWS/Firehose"' in f or re.search(r'namespace\s*=\s*"AWS/Firehose"', f)
    for pattern in (r'statistic\s*=\s*"Maximum"', r"threshold\s*=\s*900\b", r"period\s*=\s*300\b",
                    r"evaluation_periods\s*=\s*1\b", r'comparison_operator\s*=\s*"GreaterThanThreshold"'):
        assert re.search(pattern, f), pattern
    for stream in ("aws_kinesis_firehose_delivery_stream.app_logs.name",
                   "aws_kinesis_firehose_delivery_stream.apigw_logs.name", "var.waf_delivery_stream_name"):
        assert stream in text, stream
    api = [a for a in alarms if '"5xx"' in a]
    assert len(api) == 1
    for pattern in (r'namespace\s*=\s*"AWS/ApiGateway"', r'statistic\s*=\s*"Sum"', r"threshold\s*=\s*5\b",
                    r"period\s*=\s*300\b", r"evaluation_periods\s*=\s*2\b",
                    r'comparison_operator\s*=\s*"GreaterThanOrEqualToThreshold"'):
        assert re.search(pattern, api[0]), pattern
    for alarm in alarms:
        for key in ("alarm_actions", "ok_actions"):
            assert re.search(rf"{key}\s*=\s*\[aws_sns_topic\.", alarm), key
        assert re.search(r'treat_missing_data\s*=\s*"notBreaching"', alarm)


def test_app_archive_excludes_local_secrets_and_bytecode():
    text = (ROOT / "infra/modules/app/lambda.tf").read_text(encoding="utf-8")
    archive = text[text.index('data "archive_file" "app"'):text.index("\nlocals {")]
    for pattern in ('"**/.env"', '"**/.env.*"', '".venv/**"', '"**/*.pyc"'):
        assert pattern in archive, pattern


def test_dependabot_covers_python_and_all_terraform_roots():
    text = (ROOT / ".github/dependabot.yml").read_text(encoding="utf-8")
    assert re.search(r"package-ecosystem: pip\s*\n\s*directory: /\s*\n", text)
    for root in ("/infra/envs/dev", "/infra/envs/foundation", "/infra/envs/lab", "/infra/bootstrap"):
        assert f"directory: {root}\n" in text, root


def _braced(text: str, start: int) -> str:
    """The text from start through the brace that closes the first { after start."""
    depth, i = 0, text.index("{", start)
    while True:
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[start:i + 1]
        i += 1


def _policy_statements(path: str, document: str) -> list[str]:
    text = (ROOT / path).read_text(encoding="utf-8")
    doc = _braced(text, text.index(f'data "aws_iam_policy_document" "{document}"'))
    return [_braced(doc, m.start()) for m in re.finditer(r"^\s*statement\s*\{", doc, re.M)]


def test_dev_root_has_no_foundation_resources():
    for tf in (ROOT / "infra/envs/dev").glob("*.tf"):
        text = tf.read_text(encoding="utf-8")
        for decl in ('resource "aws_iam_openid_connect_provider"', 'module "github_oidc"',
                     'resource "aws_iam_policy" "boundary"', 'resource "aws_budgets_budget"',
                     'data "aws_iam_policy_document" "deploy"'):
            assert decl not in text, (tf.name, decl)


def test_deploy_policy_scoping():
    path = "infra/envs/foundation/main.tf"
    statements = _policy_statements(path, "deploy")
    assert statements
    for s in statements:
        # (a) CI holds no grant on the OIDC provider.
        assert not re.search(r'"iam:[A-Za-z*]*OpenIDConnectProvider', s), s
        assert '"iam:*"' not in s
    # (b) PassRole is its own statement, limited to the services the stack hands roles to.
    passrole = [s for s in statements if '"iam:PassRole"' in s]
    assert len(passrole) == 1
    assert re.search(r'actions\s*=\s*\["iam:PassRole"\]', passrole[0])
    assert '"iam:PassedToService"' in passrole[0]
    services = set(re.findall(r'"([a-z]+\.amazonaws\.com)"', passrole[0]))
    assert services == {"lambda.amazonaws.com", "firehose.amazonaws.com", "logs.amazonaws.com"}, services
    text = "\n".join(statements)
    # (c) Both dev objects need writes, but only the lock can be deleted.
    state = [s for s in statements if '"s3:PutObject"' in s and "state_bucket_arn" in s]
    key = "${local.state_bucket_arn}/envs/dev/terraform.tfstate"
    grants = {}
    for statement in state:
        resource = re.search(r'resources\s*=\s*\[\s*"([^"]+)"\s*\]', statement)
        assert resource, statement
        grants[resource.group(1)] = set(re.findall(r'"(s3:[^"]+)"', statement))
    assert len(state) == 2
    assert grants == {
        key: {"s3:GetObject", "s3:PutObject"},
        key + ".tflock": {"s3:GetObject", "s3:PutObject", "s3:DeleteObject"},
    }
    assert '"${local.state_bucket_arn}/*"' not in text

    def writes(prefix):
        return [s for s in statements if re.search(rf'"{prefix}:\*"', s)]
    # (d) WAF writes on botdef-* web ACLs (plus the AWS managed rule sets they reference).
    waf = writes("wafv2")
    assert len(waf) == 1 and '"arn:aws:wafv2:us-east-1:${local.account_id}:global/*/botdef-*/*"' in waf[0]
    assert '"*"' not in waf[0]
    # (e) logs writes on botdef log groups.
    logs = writes("logs")
    assert len(logs) == 1
    for arn in ('"arn:aws:logs:us-east-1:${local.account_id}:log-group:/aws/*botdef*"',
                '"arn:aws:logs:us-east-1:${local.account_id}:log-group:/aws/*botdef*:*"'):
        assert arn in logs[0], arn
    assert '"*"' not in logs[0]
    # (f) athena writes on botdef-* workgroups.
    athena = writes("athena")
    assert len(athena) == 1 and '"arn:aws:athena:us-east-1:${local.account_id}:workgroup/botdef-*"' in athena[0]
    assert '"*"' not in athena[0]
    # API Gateway and CloudFront ids are random, so they stay on "*" (commented).
    assert any('"apigateway:*"' in s and '"cloudfront:*"' in s and '"*"' in s for s in statements)


def test_boundary_denies_foundation_changes():
    statements = _policy_statements("infra/envs/foundation/main.tf", "boundary")
    denies = [s for s in statements if re.search(r'effect\s*=\s*"Deny"', s)]
    assert any(re.search(r'"iam:\*OpenIDConnectProvider\*"', s) for s in denies)
    roles = [s for s in denies if re.search(r'actions\s*=\s*\["iam:\*"\]', s)]
    assert roles and all(f"local.{r}_role_arn" in roles[0] for r in ("deploy", "operator", "plan"))


def test_foundation_root_is_validated_in_ci():
    scan = (ROOT / ".github/workflows/iac-scan.yml").read_text(encoding="utf-8")
    assert "infra/envs/foundation" in scan
    wrapper = (ROOT / "scripts/dev.ps1").read_text(encoding="utf-8")
    assert re.search(r"ValidateSet\('dev', 'foundation'\)", wrapper)


def test_deploy_uses_protected_environment():
    # The deploy role trusts only the protected `dev` environment, so nothing changes the
    # stack until a reviewer approves it (F2). Plans use a separate read-only role.
    import yaml

    deploy = yaml.safe_load((ROOT / ".github/workflows/deploy.yml").read_text(encoding="utf-8"))
    jobs = deploy["jobs"]
    plan, apply = jobs["plan"], jobs["apply"]
    assert apply.get("environment") == "dev" and "inputs.apply" in apply["if"]
    assert "environment" not in plan

    def steps(job):
        return "\n".join(str(s.get("run", "")) + str(s.get("with", "")) for s in job["steps"])
    assert "vars.AWS_ROLE_ARN" in steps(apply) and "terraform apply" in steps(apply)
    assert "vars.AWS_PLAN_ROLE_ARN" in steps(plan) and "vars.AWS_ROLE_ARN" not in steps(plan)
    assert "terraform apply" not in steps(plan) and "-lock=false" in steps(plan)
    # Only the apply job holds the deploy role; every other job is credential-free or read-only.
    for name, job in jobs.items():
        if name != "apply":
            assert "AWS_ROLE_ARN }}" not in str(job), name

    foundation = (ROOT / "infra/envs/foundation/main.tf").read_text(encoding="utf-8")
    module = re.search(r'module "github_oidc" \{(.*?)\n\}', foundation, re.S).group(1)
    assert re.search(r'allowed_refs\s*=\s*\["environment:dev"\]', module), module


def test_plan_role_is_read_only_and_main_only():
    path = "infra/envs/foundation/ci_plan.tf"
    text = (ROOT / path).read_text(encoding="utf-8")
    trust = "\n".join(_policy_statements(path, "plan_trust"))
    assert ':ref:refs/heads/main"]' in trust and "StringEquals" in trust and "StringLike" not in trust
    role = _resource_block(path, "aws_iam_role", "github_plan")
    assert "permissions_boundary = aws_iam_policy.boundary.arn" in role
    attachments = re.findall(r'policy_arn\s*=\s*"([^"]+)"', text)
    assert attachments == ["arn:aws:iam::aws:policy/ReadOnlyAccess"], attachments
    denies = "\n".join(_policy_statements(path, "plan_permissions"))
    for action in ("ssm:GetParameter*", "dynamodb:Scan", "s3:GetObject*", "s3:PutObject", "kms:Encrypt"):
        assert f'"{action}"' in denies, action
    log_actions = {"logs:GetLogEvents", "logs:FilterLogEvents", "logs:StartQuery",
                   "logs:GetQueryResults", "logs:StartLiveTail", "logs:Unmask"}
    assert any(re.search(r'effect\s*=\s*"Deny"', s) and re.search(r'resources\s*=\s*\["\*"\]', s)
               and log_actions <= set(re.findall(r'"(logs:\w+)"', s))
               for s in _policy_statements(path, "plan_permissions"))
    # The only allow beyond ReadOnlyAccess ∩ boundary: decrypting state with the state key.
    allows = [s for s in _policy_statements(path, "plan_permissions") if not re.search(r'effect\s*=\s*"Deny"', s)]
    assert len(allows) == 1 and 'resources = [var.state_kms_key_arn]' in allows[0], allows
    assert re.search(r'actions\s*=\s*\["kms:Decrypt", "kms:DescribeKey"\]', allows[0]), allows


def test_required_checks_run_on_every_pull_request():
    # protect-main requires test and scan; a paths filter on pull_request would leave
    # docs-only PRs without those checks, unable to merge.
    text = (ROOT / ".github/workflows/iac-scan.yml").read_text(encoding="utf-8")
    on_block = text.split("\njobs:", 1)[0]
    pr_trigger = on_block.split("\n  pull_request:", 1)[1]
    assert not re.search(r"^    (paths|paths-ignore|branches):", pr_trigger, re.M), pr_trigger

ANALYST = "infra/envs/foundation/analyst.tf"


def _analyst_text() -> str:
    return (ROOT / ANALYST).read_text(encoding="utf-8")


def test_analyst_role_trusts_only_operator_role():
    trust = "\n".join(_policy_statements(ANALYST, "analyst_trust"))
    assert re.search(r'actions\s*=\s*\["sts:AssumeRole"\]', trust), trust
    assert re.search(r'type\s*=\s*"AWS"\s*\n\s*identifiers\s*=\s*\[local\.operator_role_arn\]', trust), trust
    assert trust.count("principals") == 1 and '"*"' not in trust


def test_analyst_role_has_no_shared_boundary():
    role = _resource_block(ANALYST, "aws_iam_role", "analyst")
    assert "local.analyst_role_name" in role
    assert 'analyst_role_name = "botdef-analyst"' in _analyst_text()
    assert not re.search(r"^\s*permissions_boundary\s*=", role, re.M)
    assert "analyst_trust" in role


def _analyst_actions() -> dict[str, list[str]]:
    """The one action map (locals.analyst_actions) that feeds both the allows and the NotAction deny."""
    text = _analyst_text()
    block = _braced(text, text.index("analyst_actions = {"))
    return {m.group(1): re.findall(r'"([a-z0-9-]+:[A-Za-z*]+)"', m.group(2))
            for m in re.finditer(r"^\s*(\w+)\s*=\s*\[([^\]]*)\]", block, re.M)}


def _stmt_actions(statement: str) -> list[str]:
    """Actions of one statement, resolved through local.analyst_actions.<key> or a literal list."""
    ref = re.search(r"(?:not_)?actions\s*=\s*local\.analyst_actions\.(\w+)", statement)
    if ref:
        return _analyst_actions()[ref.group(1)]
    lines = re.search(r"(?:not_)?actions\s*=\s*\[([^\]]*)\]", statement, re.S)
    return re.findall(r'"([a-z0-9-]+:[A-Za-z*]+)"', lines.group(1))


def test_analyst_role_has_explicit_write_deny():
    stmts = _policy_statements(ANALYST, "analyst_permissions")
    denies = [s for s in stmts if re.search(r'effect\s*=\s*"Deny"', s)]
    assert len(denies) == 2 and len(stmts) == 2, stmts
    named = [s for s in denies if re.search(r"^\s*actions\s*=", s, re.M)][0]
    assert set(_stmt_actions(named)) == {"wafv2:*", "iam:*", "lambda:*", "dynamodb:*", "s3:Delete*"}
    # Everything the allow list does not name is denied, in every service (covers new bedrock verbs).
    rest = [s for s in denies if re.search(r"^\s*not_actions\s*=", s, re.M)][0]
    assert "not_actions = flatten(values(local.analyst_actions))" in rest
    for s in denies:
        assert re.search(r'resources\s*=\s*\["\*"\]', s) and "condition" not in s, s


def test_analyst_allows_are_the_spec_list_only():
    assert {k: sorted(v) for k, v in _analyst_actions().items()} == {
        "athena": ["athena:GetQueryExecution", "athena:GetQueryResults", "athena:GetWorkGroup",
                   "athena:StartQueryExecution", "athena:StopQueryExecution"],
        "glue_read": ["glue:GetDatabase", "glue:GetPartition", "glue:GetPartitions", "glue:GetTable"],
        "bucket": ["s3:GetBucketLocation", "s3:ListBucket"],
        "read_logs": ["s3:GetObject"],
        "write_results": ["s3:AbortMultipartUpload", "s3:PutObject"],
        "invoke": ["bedrock:InvokeModel"],
        "guardrail": ["bedrock:ApplyGuardrail"],
    }
    allows = [s for s in _policy_statements(ANALYST, "analyst_allow")
              if not re.search(r'effect\s*=\s*"Deny"', s)]
    got = {}
    for s in allows:
        sid = re.search(r'sid\s*=\s*"(\w+)"', s).group(1)
        res = re.search(r"resources\s*=\s*(.+?)(?:\n\s*(?:condition|\})|$)", s, re.S).group(1)
        got[sid] = (sorted(_stmt_actions(s)), re.sub(r"\s+", " ", res.strip()))
        assert '"*"' not in res, sid
    bucket = "local.analyst_logs_bucket"
    assert got == {
        "AnalystAthenaQueries": (["athena:GetQueryExecution", "athena:GetQueryResults", "athena:GetWorkGroup",
                                  "athena:StartQueryExecution", "athena:StopQueryExecution"],
                                 "[local.analyst_workgroup_arn]"),
        "AnalystGlueRead": (["glue:GetDatabase", "glue:GetPartition", "glue:GetPartitions", "glue:GetTable"],
                            '[ "arn:aws:glue:${var.region}:${local.account_id}:catalog", '
                            '"arn:aws:glue:${var.region}:${local.account_id}:database/botdef_logs_dev", '
                            '"arn:aws:glue:${var.region}:${local.account_id}:table/botdef_logs_dev/*", ]'),
        "AnalystLogsBucket": (["s3:GetBucketLocation", "s3:ListBucket"], f"[{bucket}]"),
        "AnalystReadLogs": (["s3:GetObject"],
                            f'[ "${{{bucket}}}/apigw/*", "${{{bucket}}}/app/*", "${{{bucket}}}/waf/*", '
                            f'"${{{bucket}}}/athena-results/*", ]'),
        "AnalystWriteResults": (["s3:AbortMultipartUpload", "s3:PutObject"],
                                f'["${{{bucket}}}/athena-results/*"]'),
        "AnalystInvokeViaProfile": (["bedrock:InvokeModel"], "local.analyst_profile_arns"),
        "AnalystInvokeModelOnlyViaProfile": (["bedrock:InvokeModel"], "local.analyst_model_arns"),
        "AnalystApplyGuardrail": (["bedrock:ApplyGuardrail"], "[aws_bedrock_guardrail.analyst.guardrail_arn]"),
    }, got
    fm = [s for s in allows if "AnalystInvokeModelOnlyViaProfile" in s][0]
    assert 'variable = "bedrock:InferenceProfileArn"' in fm and "local.analyst_profile_arns" in fm
    assert "arn:aws:bedrock:us-*::foundation-model/${m.model_id}" in _analyst_text()


def test_analyst_can_cancel_its_timed_out_queries():
    # experiment/athena.py calls stop_query_execution on timeout; without the allow the NotAction
    # deny would block it and the query would keep running.
    assert "stop_query_execution" in Path("experiment/athena.py").read_text(encoding="utf-8")
    assert "athena:StopQueryExecution" in _analyst_actions()["athena"]


def test_boundary_still_denies_analyst_role_changes():
    statements = _policy_statements("infra/envs/foundation/main.tf", "boundary")
    assert any(re.search(r'effect\s*=\s*"Deny"', s) and re.search(r'actions\s*=\s*\["iam:\*"\]', s)
               and "local.analyst_role_arn" in s for s in statements)


def test_boundary_excludes_analyst_allow():
    text = (ROOT / "infra/envs/foundation/main.tf").read_text(encoding="utf-8")
    boundary = _braced(text, text.index('data "aws_iam_policy_document" "boundary"'))
    sources = re.search(r"source_policy_documents\s*=\s*\[([^]]+)\]", boundary).group(1)
    assert "analyst_allow" not in sources
    for name in ("deploy", "workload_runtime", "operator_extra"):
        assert f"data.aws_iam_policy_document.{name}.json" in sources


def test_boundary_sources_have_no_sids():
    for name in ("deploy", "workload_runtime", "operator_extra", "boundary"):
        filename = "operator.tf" if name == "operator_extra" else "main.tf"
        text = (ROOT / "infra/envs/foundation" / filename).read_text(encoding="utf-8")
        doc = _braced(text, text.index(f'data "aws_iam_policy_document" "{name}"'))
        assert not re.search(r"^\s*sid\s*=", doc, re.M), name


def test_dev_wrapper_checks_foundation_policy_sizes():
    assert "check_policy_sizes.py" in (ROOT / "scripts/dev.ps1").read_text(encoding="utf-8")


def test_analyst_reachable_from_operator():
    extra = "\n".join(_policy_statements("infra/envs/foundation/operator.tf", "operator_extra"))
    assert '"sts:AssumeRole"' in extra and "local.analyst_role_arn" in extra
    outputs = (ROOT / "infra/envs/foundation/outputs.tf").read_text(encoding="utf-8")
    for name in ("analyst_role_arn", "guardrail_id", "guardrail_version"):
        assert f'output "{name}"' in outputs, name


def test_guardrail_prompt_attack_high():
    block = _resource_block(ANALYST, "aws_bedrock_guardrail", "analyst")
    assert re.search(r'type\s*=\s*"PROMPT_ATTACK"', block)
    assert re.search(r'input_strength\s*=\s*"HIGH"', block)
    assert re.search(r'output_strength\s*=\s*"NONE"', block)
    assert "blocked_input_messaging" in block and "blocked_outputs_messaging" in block
    assert 'resource "aws_bedrock_guardrail_version" "analyst"' in _analyst_text()


def test_analyst_pricing_has_profile_entries_with_no_invented_prices():
    import json

    data = json.loads((ROOT / "soc/analyst/pricing.json").read_text(encoding="utf-8"))
    for profile in ("us.anthropic.claude-sonnet-5-5", "us.amazon.nova-pro-v1:0"):
        entry = data["models"][profile]
        assert entry["input_per_1k"] is None and entry["output_per_1k"] is None, profile
        assert "owner checkpoint" in entry["_source"]
    assert "PLACEHOLDER_MODEL_ID_FILLED_IN_TASK_9" not in data["models"]


def test_cart_role_can_read_reservations_for_replay():
    # app/cart/handler.py::_replay calls get_item on the reservations table.
    policy = _resource_block("infra/modules/app/iam.tf", "aws_iam_role_policy", "cart")
    statements = re.findall(r"\{[^{}]*Resource\s*=\s*aws_dynamodb_table\.reservations\.arn\s*\}", policy)
    assert len(statements) == 1 and re.search(r'Effect\s*=\s*"Allow"', statements[0])
    assert _cart_actions(statements[0]) == ["dynamodb:PutItem", "dynamodb:GetItem"]
    assert "aws_dynamodb_table.orders" not in policy


def _cart_actions(statement: str) -> list[str]:
    actions = re.search(r"Action\s*=\s*\[([^]]+)\]", statement).group(1)
    return re.findall(r'"([^"]+)"', actions)


def test_lock_satisfies_declared_minimums():
    from packaging.requirements import Requirement
    from packaging.utils import canonicalize_name

    lock = (ROOT / "requirements-dev.lock").read_text(encoding="utf-8")
    pins = {canonicalize_name(name): version for name, version in
            re.findall(r"^([\w.-]+)==([^\s;]+)", lock, re.M)}
    for package in ("app", "pokemon-monitor"):
        for line in (ROOT / package / "requirements.txt").read_text(encoding="utf-8").splitlines():
            line = line.partition("#")[0].strip()
            if line:
                req = Requirement(line)
                assert pins[canonicalize_name(req.name)] in req.specifier, line


def test_push_paths_cover_every_tested_package():
    workflow = (ROOT / ".github/workflows/iac-scan.yml").read_text(encoding="utf-8")
    push = workflow.split("  push:", 1)[1].split("  pull_request:", 1)[0]
    paths = re.search(r"paths:\s*\[([^]]+)\]", push).group(1)
    for package in ("app", "pokemon-monitor", "adversary", "detection", "experiment", "scripts", "soc"):
        assert f'"{package}/**"' in paths


def test_remote_state_roots_require_lockfile_capable_terraform():
    for root in ("dev", "foundation"):
        versions = (ROOT / f"infra/envs/{root}/versions.tf").read_text(encoding="utf-8")
        assert 'required_version = ">= 1.11"' in versions


def test_access_analyzer_is_free_external_access_type():
    infra = ROOT / "infra"
    text = (infra / "envs/foundation/access_analyzer.tf").read_text(encoding="utf-8")
    blocks = list(_resource_blocks(text, "aws_accessanalyzer_analyzer"))
    assert len(blocks) == 1
    block = blocks[0][2]
    assert re.search(r'analyzer_name\s*=\s*"botdef-external-access"', block)
    assert re.search(r'type\s*=\s*"ACCOUNT"', block)
    for path in infra.rglob("*.tf"):
        if ".terraform" not in path.parts:
            assert "ACCOUNT_UNUSED_ACCESS" not in path.read_text(encoding="utf-8"), path


def test_lab_script_refuses_operator_profile():
    script = (ROOT / "scripts/lab.ps1").read_text(encoding="utf-8")
    assert "[string]$Profile = 'botdef-admin'" in script
    before = script[:script.index("terraform init")]
    assert re.search(r"if \(\$Profile -eq 'botdef'\)\s*\{\s*throw", before)


def test_docs_never_pass_secret_values_on_the_command_line():
    for path in (ROOT / "docs").rglob("*.md"):
        if {"superpowers", "security-review-2026-12-13"} & set(path.parts):
            continue
        if re.search(r"-results-\d{4}-\d{2}-\d{2}", path.name):
            continue
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            assert not ("put-parameter" in line and "--value" in line), (path, number)


def test_docs_do_not_keep_root_as_admin_profile():
    text = (ROOT / "docs/phase-0-foundation.md").read_text(encoding="utf-8")
    assert "Keep root under its own profile" not in text
