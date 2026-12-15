import json
import time
from datetime import datetime
from pathlib import Path

import pytest

from experiment.athena import partition_filter
from soc.events import Event, load_athena, load_raw, sessions

SESSION_A = "a" * 64
SESSION_B = "b" * 64


def _write(path: Path, lines: list[dict | str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(l if isinstance(l, str) else json.dumps(l) for l in lines) + "\n")


def _app(request_id, ts, route, session=SESSION_A, status=200, outcome="ok", product_id=None):
    return {"ts": ts, "request_id": request_id, "session_id": session, "route": route,
            "method": route.split()[0] if " " in route else "AUTH", "status": status,
            "latency_ms": 1.0, "product_id": product_id, "outcome": outcome}


def _gw(request_id, ts, route, status="200", ip="1.2.3.4", ua="curl/8"):
    return {"request_id": request_id, "ts": str(ts), "source_ip": ip, "user_agent": ua,
            "route": route, "method": route.split()[0], "status": status,
            "latency_ms": "10", "integration_error": "-"}


def test_handler_line_wins_over_authorizer(tmp_path):
    _write(tmp_path / "app" / "p" / "f1", [
        _app("R1", 100.5, "authorizer", outcome="new_session"),
        "",
        _app("R1", 100.9, "POST /cart", status=201),
    ])
    _write(tmp_path / "apigw" / "p" / "f1", [_gw("R1", 100, "POST /cart", "201")])
    events = load_raw(tmp_path)
    assert len(events) == 2
    auth = next(e for e in events if e.route == "authorizer")
    cart = next(e for e in events if e.route == "POST /cart")
    assert auth.outcome == "new_session"
    assert cart.status == 201
    assert cart.ts == 100.9
    assert cart.session_hash == SESSION_A


def test_missing_apigw_row_keeps_event(tmp_path):
    _write(tmp_path / "app" / "f", [_app("R2", 5.0, "GET /products")])
    (event,) = load_raw(tmp_path)
    assert event.user_agent is None
    assert event.source_ip is None
    assert event.status == 200


def test_apigw_fields_attached(tmp_path):
    _write(tmp_path / "app" / "f", [_app("R3", 5.0, "GET /products/{id}", product_id="p1")])
    _write(tmp_path / "apigw" / "f", [_gw("R3", 4, "GET /products/{id}", ip="9.9.9.9", ua="bot/1")])
    (event,) = load_raw(tmp_path)
    assert (event.source_ip, event.user_agent, event.product_id) == ("9.9.9.9", "bot/1", "p1")


def test_apigw_only_row_uses_gateway_ts_and_status(tmp_path):
    _write(tmp_path / "apigw" / "f", [_gw("R4", 77, "GET /products", "403")])
    (event,) = load_raw(tmp_path)
    assert (event.ts, event.status, event.session_hash) == (77.0, 403, None)
    assert isinstance(event.ts, float)


def test_events_sorted_and_grouped(tmp_path):
    _write(tmp_path / "app" / "f", [
        _app("R5", 30.0, "GET /products", session=SESSION_A),
        _app("R6", 10.0, "GET /products", session=SESSION_B),
        _app("R7", 20.0, "POST /cart", session=SESSION_A),
    ])
    _write(tmp_path / "apigw" / "f", [_gw("R8", 15, "GET /products", "403")])
    events = load_raw(tmp_path)
    assert [e.ts for e in events] == sorted(e.ts for e in events)
    grouped = sessions(events)
    assert set(grouped) == {SESSION_A, SESSION_B}
    assert [e.request_id for e in grouped[SESSION_A]] == ["R7", "R5"]
    assert isinstance(events[0], Event)


class _StubAthena:
    def __init__(self):
        self.queries = []

    def start_query_execution(self, QueryString, QueryExecutionContext, WorkGroup):
        self.queries.append(QueryString)
        return {"QueryExecutionId": f"q{len(self.queries)}"}

    def get_query_execution(self, QueryExecutionId):
        return {"QueryExecution": {"Status": {"State": "SUCCEEDED"}}}

    def get_query_results(self, QueryExecutionId, NextToken=None):
        table = "app" if QueryExecutionId == "q1" else "apigw"
        if table == "app":
            header = ["request_id", "ts", "session_id", "route", "status", "product_id", "outcome"]
            row = ["R1", "50.5", SESSION_A, "GET /products", "200", None, "ok"]
        else:
            header = ["request_id", "ts", "source_ip", "user_agent", "route", "status"]
            row = ["R1", "50", "1.1.1.1", "ua", "GET /products", "200"]
        def cells(values):
            return {"Data": [{} if v is None else {"VarCharValue": v} for v in values]}
        return {"ResultSet": {"Rows": [cells(header), cells(row)]}}


def test_load_athena_uses_partition_filter():
    client = _StubAthena()
    start, end = datetime(2026, 12, 11, 20), datetime(2026, 12, 12, 1)
    events = load_athena(client, "db", "wg", start, end)
    assert len(client.queries) == 2
    for query in client.queries:
        assert partition_filter(start, end) in query
    joined = " ".join(client.queries).lower()
    for forbidden in ("label", "run_id", "strategy", "actor", "level", "x-lab"):
        assert forbidden not in joined
    (event,) = events
    assert (event.ts, event.status, event.source_ip, event.session_hash) == (50.5, 200, "1.1.1.1", SESSION_A)


def test_load_raw_refuses_a_path_that_is_not_a_raw_export(tmp_path):
    with pytest.raises(ValueError, match="neither app/ nor apigw/"):
        load_raw(tmp_path / "typo")
    (tmp_path / "empty" / "app").mkdir(parents=True)
    with pytest.raises(ValueError, match="no events"):
        load_raw(tmp_path / "empty")
    _write(tmp_path / "ok" / "apigw" / "x.jsonl", [_gw("r1", 5.0, "GET /products")])
    assert [e.request_id for e in load_raw(tmp_path / "ok")] == ["r1"]
