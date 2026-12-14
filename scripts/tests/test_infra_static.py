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
