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
