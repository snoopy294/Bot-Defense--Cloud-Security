import hashlib
import json
from datetime import datetime, timezone

import pytest

from experiment.join import build_queries, join, load_run, match_rates


def _req(n, **extra):
    row = {"run_id": "run-0", "actor_id": "actor-a", "method": "POST", "route": "/cart",
           "timestamp_seconds": float(n), "latency_ms": 10.0, "status": 201,
           "request_id": f"apigw-{n}", "cf_request_id": f"cf-{n}", "error": None}
    row.update(extra)
    return row


LABELS = [{"run_id": "run-0", "actor_id": "actor-a", "label": "bot", "strategy": "scalp-L3",
           "level": 3, "scenario": "scalp-L3"}]


def test_join_attaches_labels_and_server_fields():
    waf = [{"cf_request_id": "cf-1", "action": "ALLOW", "terminatingruleid": "Default_Action",
            "count_rules": "session-rate-limit"}]
    apigw = [{"request_id": "apigw-1", "status": "201"}]
    app = [{"request_id": "apigw-1", "route": "authorizer", "outcome": "existing_session", "session_id": "h-auth"},
           {"request_id": "apigw-1", "route": "POST /cart", "outcome": "reserved", "session_id": "h-cart"}]
    [row] = join([_req(1)], LABELS, waf, apigw, app)
    assert row["label"] == "bot" and row["strategy"] == "scalp-L3" and row["level"] == 3
    assert row["waf_action"] == "ALLOW"
    assert row["waf_terminating_rule"] == "Default_Action"
    assert row["waf_count_rules"] == ["session-rate-limit"]
    assert row["apigw_status"] == 201
    assert row["app_outcome"] == "reserved"
    assert row["server_session"] == "h-cart"
    assert row["request_id"] == "apigw-1"  # request fields kept


def test_waf_blocked_request_has_no_origin_rows():
    waf = [{"cf_request_id": "cf-1", "action": "BLOCK", "terminatingruleid": "protected-route-requires-session",
            "count_rules": ""}]
    [row] = join([_req(1, status=403, request_id=None)], LABELS, waf, [], [])
    assert row["waf_action"] == "BLOCK"
    assert row["waf_terminating_rule"] == "protected-route-requires-session"
    assert row["waf_count_rules"] == []
    assert row["apigw_status"] is None
    assert row["app_outcome"] is None
    assert row["server_session"] is None


def test_unmatched_lookups_are_none():
    [row] = join([_req(1)], LABELS, [], [], [])
    assert row["waf_action"] is None and row["waf_count_rules"] is None
    assert row["apigw_status"] is None and row["app_outcome"] is None


def test_count_rules_split():
    waf = [{"cf_request_id": "cf-1", "action": "ALLOW", "terminatingruleid": "Default_Action",
            "count_rules": "session-rate-limit,ip-rate-backstop"}]
    [row] = join([_req(1)], LABELS, waf, [], [])
    assert row["waf_count_rules"] == ["session-rate-limit", "ip-rate-backstop"]


def test_build_queries_chunks_and_windows():
    started = datetime(2027, 1, 1, 0, 3, tzinfo=timezone.utc)
    finished = datetime(2027, 1, 1, 23, 50, tzinfo=timezone.utc)
    cf = [f"cf-{i}" for i in range(450)]
    apigw = [f"apigw-{i}" for i in range(450)]
    queries = build_queries(cf, apigw, started, finished)
    waf = [sql for table, sql in queries if table == "waf_logs"]
    assert len(waf) == 3
    assert sum(sql.count("'cf-") for sql in waf) == 450
    assert len([t for t, _ in queries if t == "apigw_logs"]) == 3
    assert len([t for t, _ in queries if t == "app_logs"]) == 3
    for _, sql in queries:
        assert "year='2026' AND month='12' AND day='31'" in sql  # started_at - 5 min
        assert "year='2027' AND month='01' AND day='02'" in sql  # finished_at + 15 min
    assert "httprequest.requestid AS cf_request_id" in waf[0]
    assert "r.action = 'COUNT'" in waf[0]


def test_build_queries_rejects_unsafe_ids():
    now = datetime(2027, 1, 1, tzinfo=timezone.utc)
    with pytest.raises(ValueError):
        build_queries(["cf-1", "x' OR '1'='1"], ["apigw-1"], now, now)


def _write_run(directory, schema_version=2, corrupt=False):
    directory.mkdir()
    req = json.dumps(_req(1)) + "\n"
    lab = json.dumps(LABELS[0]) + "\n"
    (directory / "requests.jsonl").write_bytes(req.encode())
    (directory / "labels.jsonl").write_bytes(lab.encode())
    manifest = {"schema_version": schema_version, "experiment_id": "exp-1",
                "started_at": "2027-01-01T00:00:00+00:00", "finished_at": "2027-01-01T00:10:00+00:00",
                "sha256": {"requests.jsonl": hashlib.sha256(req.encode()).hexdigest(),
                           "labels.jsonl": hashlib.sha256(lab.encode()).hexdigest()}}
    if corrupt:
        manifest["sha256"]["labels.jsonl"] = "0" * 64
    (directory / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")


def test_load_run_rejects_v1_and_bad_checksum(tmp_path):
    _write_run(tmp_path / "ok")
    manifest, requests, labels = load_run(tmp_path / "ok")
    assert manifest["experiment_id"] == "exp-1" and len(requests) == 1 and len(labels) == 1
    _write_run(tmp_path / "v1", schema_version=1)
    with pytest.raises(ValueError, match="schema"):
        load_run(tmp_path / "v1")
    _write_run(tmp_path / "bad", corrupt=True)
    with pytest.raises(ValueError, match="checksum"):
        load_run(tmp_path / "bad")


def test_match_rates_reported():
    waf = [{"cf_request_id": f"cf-{n}", "action": "ALLOW", "terminatingruleid": "Default_Action",
            "count_rules": ""} for n in (1, 2, 3)]
    apigw = [{"request_id": "apigw-1", "status": "201"}]
    joined = join([_req(n) for n in (1, 2, 3, 4)], LABELS, waf, apigw, [])
    assert match_rates(joined) == {"waf_match_rate": 0.75, "apigw_match_rate": 0.25, "app_match_rate": 0.0}
    assert match_rates([]) == {"waf_match_rate": 0.0, "apigw_match_rate": 0.0, "app_match_rate": 0.0}


def test_main_writes_checksummed_outputs(tmp_path, monkeypatch):
    import boto3

    from experiment import join as join_module

    _write_run(tmp_path / "run")

    def fake_run_query(client, database, workgroup, sql, deadline):
        if "FROM waf_logs" in sql:
            return [{"cf_request_id": "cf-1", "action": "ALLOW", "terminatingruleid": "Default_Action",
                     "count_rules": ""}]
        if "FROM apigw_logs" in sql:
            return [{"request_id": "apigw-1", "status": "201"}]
        return [{"request_id": "apigw-1", "route": "POST /cart", "outcome": "reserved", "session_id": "h"}]

    monkeypatch.setattr(boto3, "client", lambda *a, **k: object())
    monkeypatch.setattr(join_module, "run_query", fake_run_query)
    out = tmp_path / "out"
    assert join_module.main(["--run", str(tmp_path / "run"), "--condition", "baseline", "--output", str(out)]) == 0
    manifest = json.loads((out / "join_manifest.json").read_text(encoding="utf-8"))
    assert manifest["condition"] == "baseline" and manifest["experiment_id"] == "exp-1"
    assert manifest["waf_match_rate"] == 1.0 and manifest["apigw_match_rate"] == 1.0
    digest = hashlib.sha256((out / "joined.jsonl").read_bytes()).hexdigest()
    assert manifest["sha256"]["joined.jsonl"] == digest
    with pytest.raises(SystemExit):
        join_module.main(["--run", str(tmp_path / "run"), "--condition", "baseline", "--output", str(out)])


def test_apigw_match_rate_excludes_waf_blocks():
    # A WAF-blocked request never reaches API Gateway, so it cannot have an API Gateway row.
    waf = [{"cf_request_id": "cf-1", "action": "BLOCK", "terminatingruleid": "r", "count_rules": ""},
           {"cf_request_id": "cf-2", "action": "ALLOW", "terminatingruleid": "Default_Action", "count_rules": ""}]
    apigw = [{"request_id": "apigw-2", "status": "201"}]
    joined = join([_req(1, status=403), _req(2)], LABELS, waf, apigw, [])
    assert match_rates(joined)["apigw_match_rate"] == 1.0


def test_app_match_rate_counts_rows_with_gateway_record():
    rows = [{"waf_action": "ALLOW", "apigw_status": status, "app_outcome": outcome}
            for status, outcome in [(201, "reserved"), (201, None), (None, "reserved")]]
    assert match_rates(rows)["app_match_rate"] == 0.5
    assert match_rates(rows[-1:])["app_match_rate"] == 0.0
