import json
from argparse import Namespace
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from scripts import verify_deployment
from scripts.verify_deployment import TelemetryMissing, partition_filter, query_count, verify


def options(**kwargs):
    values = dict(edge="https://edge.example", origin="https://origin.example",
                  acknowledge_owned_target=True, reset=False, seed_file=None,
                  timeout=30, product_id="test", database="test", workgroup="test", region="us-east-1")
    values.update(kwargs)
    return Namespace(**values)


class Session:
    def __init__(self, origin_status=403, cf_id="cf-probe"):
        self.cf_id = cf_id
        self.headers = {}
        self.cookies = []
        self.calls = []
        self.origin_status = origin_status

    def request(self, method, url, **kwargs):
        self.calls.append(url)
        assert kwargs["allow_redirects"] is False
        assert kwargs["timeout"] == 15
        body = {}
        status = 200
        if "origin.example" in url:
            status = self.origin_status
        elif "/products/verification-" in url:
            status = 404
        elif url.endswith("/products"):
            self.cookies.append(SimpleNamespace(name="session_id", secure=True))
        elif url.endswith("/cart"):
            status = 201
            body = {"reservation_id": "reservation"}
        elif url.endswith("/checkout"):
            body = {"order_id": "same-order"}
        headers = {"apigw-requestid": "probe-request"}
        if self.cf_id:
            headers["x-amz-cf-id"] = self.cf_id
        return SimpleNamespace(status_code=status, headers=headers, json=lambda: body)


class Athena:
    def __init__(self):
        self.queries = []

    def start_query_execution(self, **kwargs):
        self.queries.append(kwargs["QueryString"])
        return {"QueryExecutionId": "query"}

    def get_query_execution(self, **kwargs):
        return {"QueryExecution": {"Status": {"State": "SUCCEEDED"}}}

    def get_query_results(self, **kwargs):
        return {"ResultSet": {"Rows": [{"Data": []}, {"Data": [{"VarCharValue": "1"}]}]}}

    def stop_query_execution(self, **kwargs):
        pass


def test_complete_smoke_requires_all_three_telemetry_sources():
    session, athena = Session(), Athena()
    report = verify(options(), session, athena)
    assert report["status"] == "passed"
    assert report["checks"]["telemetry"] == {"app_logs": 1, "apigw_logs": 1, "waf_logs": 1}
    assert len(athena.queries) == 3
    assert all("year=" in query for query in athena.queries)
    assert sum(url.endswith("/checkout") for url in session.calls) == 2


def test_origin_bypass_fails_before_shopping():
    session = Session(origin_status=200)
    with pytest.raises(RuntimeError, match="unexpected HTTP 200"):
        verify(options(), session, Athena())
    assert len(session.calls) == 1


@pytest.mark.parametrize("overrides", [
    {"acknowledge_owned_target": False}, {"reset": True},
    {"edge": "https://user:secret@edge.example"}, {"timeout": 10000},
])
def test_invalid_options_never_send_requests(overrides):
    session = Session()
    with pytest.raises(ValueError):
        verify(options(**overrides), session, Athena())
    assert not session.calls


def test_query_failure_does_not_claim_telemetry_success():
    class Failed(Athena):
        def get_query_execution(self, **kwargs):
            return {"QueryExecution": {"Status": {"State": "FAILED"}}}
    with pytest.raises(RuntimeError, match="failed"):
        verify(options(), Session(), Failed())


def test_verify_matches_waf_on_cloudfront_request_id():
    athena = Athena()
    verify(options(), Session(), athena)
    waf = [q for q in athena.queries if "FROM waf_logs" in q]
    assert len(waf) == 1
    assert "httprequest.requestid = 'cf-probe'" in waf[0]
    assert "httprequest.uri" not in waf[0]


def test_verify_requires_cloudfront_request_id():
    athena = Athena()
    with pytest.raises(RuntimeError, match="CloudFront request ID"):
        verify(options(), Session(cf_id=None), athena)
    assert not athena.queries


def test_verify_rejects_unsafe_cloudfront_request_id():
    athena = Athena()
    with pytest.raises(ValueError):
        verify(options(), Session(cf_id="x' OR '1'='1"), athena)
    assert not athena.queries


def test_missing_telemetry_names_the_tables():
    class Zero(Athena):
        def get_query_results(self, **kwargs):
            return {"ResultSet": {"Rows": [{"Data": []}, {"Data": [{"VarCharValue": "0"}]}]}}
    with pytest.raises(TelemetryMissing) as caught:
        verify(options(timeout=30), Session(), Zero(), poll_seconds=0, deadline_seconds=0.05)
    assert caught.value.missing == ["app_logs", "apigw_logs", "waf_logs"]


def test_main_reports_missing_tables_without_secrets(tmp_path, monkeypatch, capsys):
    def fail(args):
        raise TelemetryMissing(["waf_logs"], {"app_logs": 1, "apigw_logs": 1, "waf_logs": 0})
    monkeypatch.setattr(verify_deployment, "verify", fail)
    out = tmp_path / "report.json"
    code = verify_deployment.main(["--edge", "https://edge.example", "--origin", "https://origin.example",
                                   "--acknowledge-owned-target", "--output", str(out)])
    assert code == 1
    report = json.loads(out.read_text())
    assert report["status"] == "failed"
    assert report["error_type"] == "TelemetryMissing"
    assert report["missing"] == ["waf_logs"]
    assert report["telemetry"] == {"app_logs": 1, "apigw_logs": 1, "waf_logs": 0}


def test_main_reports_missing_cloudfront_id(tmp_path, monkeypatch):
    monkeypatch.setattr(verify_deployment, "verify", lambda args: verify(args, Session(cf_id=None), Athena()))
    out = tmp_path / "report.json"
    verify_deployment.main(["--edge", "https://edge.example", "--origin", "https://origin.example",
                            "--acknowledge-owned-target", "--product-id", "test", "--output", str(out)])
    assert json.loads(out.read_text())["error_code"] == "missing_cloudfront_request_id"


def test_partition_filter_spans_midnight():
    start = datetime(2026, 12, 31, 23, 59, tzinfo=timezone.utc)
    end = datetime(2027, 1, 1, 0, 1, tzinfo=timezone.utc)
    value = partition_filter(start, end)
    assert "year='2026' AND month='12' AND day='31'" in value
    assert "year='2027' AND month='01' AND day='01'" in value


class ResetSession(Session):
    def __init__(self, reset_body):
        super().__init__()
        self.reset_body = reset_body

    def request(self, method, url, **kwargs):
        if url.endswith("/admin/reset"):
            self.calls.append(url)
            return SimpleNamespace(status_code=200, headers={}, json=lambda: self.reset_body)
        return super().request(method, url, **kwargs)


def _reset_options(tmp_path, monkeypatch):
    seed = tmp_path / "seed.json"
    seed.write_text(json.dumps({"products": [{"product_id": "a"}, {"product_id": "b"}]}), encoding="utf-8")
    monkeypatch.setenv("BOTDEF_ADMIN_TOKEN", "unit-test-token")
    return options(reset=True, seed_file=str(seed))


def test_verify_deployment_checks_reset_counts(tmp_path, monkeypatch):
    with pytest.raises(RuntimeError, match="reset"):
        verify(_reset_options(tmp_path, monkeypatch), ResetSession({"reset": 2}), Athena())


def test_verify_deployment_accepts_complete_reset(tmp_path, monkeypatch):
    body = {"reset": 2, "removed_products": 0, "cleared": {"reservations": 4, "orders": 1, "sessions": 9}}
    session = ResetSession(body)
    report = verify(_reset_options(tmp_path, monkeypatch), session, Athena())
    assert report["checks"]["inventory_reset"] == body
    # Reset first: it clears sessions, so a cookie issued before it would no longer exist.
    assert session.calls.index("https://edge.example/admin/reset") < session.calls.index("https://edge.example/products")
