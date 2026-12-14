from __future__ import annotations

import json
import time
from concurrent.futures import ThreadPoolExecutor

from cart.handler import handler
from test_cart import _seed


def _event(product_id: str, session_id: str = "sess-1", created_at: int | None = None) -> dict:
    lambda_ctx = {"session_id": session_id}
    if created_at is not None:
        lambda_ctx["session_created_at"] = str(created_at)
    return {
        "body": json.dumps({"product_id": product_id}),
        "requestContext": {"authorizer": {"lambda": lambda_ctx}},
    }


def _session(tables, session_id: str, created_at: int) -> None:
    tables.Table("Sessions").put_item(Item={
        "session_id": session_id,
        "created_at": created_at,
        "ttl": created_at + 3600,
        "request_count": 1,
    })


def _stock(tables) -> int:
    return int(tables.Table("Products").get_item(Key={"product_id": "prod-1"})["Item"]["stock"])


def _old() -> int:
    return int(time.time()) - 60


def test_cap_disabled_does_not_touch_sessions(tables, monkeypatch):
    monkeypatch.delenv("MAX_RESERVATIONS_PER_SESSION", raising=False)
    monkeypatch.delenv("MIN_SESSION_AGE_SECONDS", raising=False)
    _seed(tables, drop_at=int(time.time()) - 10, stock=5)
    statuses = [handler(_event("prod-1", created_at=_old()), None)["statusCode"] for _ in range(3)]
    assert statuses == [201, 201, 201]
    assert tables.Table("Sessions").scan()["Items"] == []


def test_cap_blocks_second_reservation_same_session(tables, monkeypatch):
    monkeypatch.setenv("MAX_RESERVATIONS_PER_SESSION", "1")
    _seed(tables, drop_at=int(time.time()) - 10, stock=5)
    _session(tables, "sess-1", _old())
    first = handler(_event("prod-1", created_at=_old()), None)
    second = handler(_event("prod-1", created_at=_old()), None)
    assert first["statusCode"] == 201
    assert second["statusCode"] == 429
    assert json.loads(second["body"]) == {"error": "reservation_limit"}
    assert _stock(tables) == 4


def test_cap_is_per_session(tables, monkeypatch):
    monkeypatch.setenv("MAX_RESERVATIONS_PER_SESSION", "1")
    _seed(tables, drop_at=int(time.time()) - 10, stock=5)
    _session(tables, "sess-a", _old())
    _session(tables, "sess-b", _old())
    assert handler(_event("prod-1", "sess-a", _old()), None)["statusCode"] == 201
    assert handler(_event("prod-1", "sess-a", _old()), None)["statusCode"] == 429
    assert handler(_event("prod-1", "sess-b", _old()), None)["statusCode"] == 201


def test_sold_out_wins_over_cap(tables, monkeypatch):
    monkeypatch.setenv("MAX_RESERVATIONS_PER_SESSION", "1")
    _seed(tables, drop_at=int(time.time()) - 10, stock=0)
    _session(tables, "sess-1", _old())
    result = handler(_event("prod-1", created_at=_old()), None)
    assert result["statusCode"] == 409
    assert json.loads(result["body"]) == {"error": "sold_out"}
    item = tables.Table("Sessions").get_item(Key={"session_id": "sess-1"})["Item"]
    assert "reservation_count" not in item


def test_cap_holds_under_concurrency(tables, serialized_transactions, monkeypatch):
    monkeypatch.setenv("MAX_RESERVATIONS_PER_SESSION", "1")
    _seed(tables, drop_at=int(time.time()) - 10, stock=10)
    _session(tables, "sess-1", _old())

    def attempt(_: int) -> int:
        return handler(_event("prod-1", created_at=_old()), None)["statusCode"]

    with ThreadPoolExecutor(max_workers=8) as pool:
        statuses = list(pool.map(attempt, range(8)))

    assert statuses.count(201) == 1
    assert statuses.count(429) == 7
    assert _stock(tables) == 9


def test_min_age_rejects_fresh_session(tables, monkeypatch):
    monkeypatch.setenv("MIN_SESSION_AGE_SECONDS", "5")
    _seed(tables, drop_at=int(time.time()) - 10, stock=5)
    result = handler(_event("prod-1", created_at=int(time.time())), None)
    assert result["statusCode"] == 429
    assert json.loads(result["body"]) == {"error": "session_too_new"}
    assert _stock(tables) == 5


def test_min_age_allows_old_session(tables, monkeypatch):
    monkeypatch.setenv("MIN_SESSION_AGE_SECONDS", "5")
    _seed(tables, drop_at=int(time.time()) - 10, stock=5)
    result = handler(_event("prod-1", created_at=int(time.time()) - 10), None)
    assert result["statusCode"] == 201


def test_min_age_missing_context_fails_closed(tables, monkeypatch):
    monkeypatch.setenv("MIN_SESSION_AGE_SECONDS", "5")
    _seed(tables, drop_at=int(time.time()) - 10, stock=5)
    result = handler(_event("prod-1"), None)
    assert result["statusCode"] == 429
    assert json.loads(result["body"]) == {"error": "session_too_new"}
    assert _stock(tables) == 5


def test_min_age_uses_millisecond_precision(tables, monkeypatch):
    # Created 0.5 s ago, but whole seconds would say 1 s (crossed a second boundary).
    monkeypatch.setenv("MIN_SESSION_AGE_SECONDS", "1")
    _seed(tables, drop_at=int(time.time()) - 10, stock=5)
    now = time.time()
    event = _event("prod-1", created_at=int(now) - 1)
    event["requestContext"]["authorizer"]["lambda"]["session_created_at_ms"] = str(int(now * 1000) - 500)
    result = handler(event, None)
    assert result["statusCode"] == 429
    assert json.loads(result["body"]) == {"error": "session_too_new"}


def test_min_age_is_measured_when_the_request_arrived(tables, monkeypatch):
    # A forged cookie gets a session created while this very request is being
    # authorized. Cold starts can delay the cart past the minimum age, so the age
    # is taken at API Gateway's arrival time (timeEpoch), not when the cart runs.
    monkeypatch.setenv("MIN_SESSION_AGE_SECONDS", "3")
    _seed(tables, drop_at=int(time.time()) - 10, stock=5)
    created_ms = int(time.time() * 1000) - 10_000  # cart runs 10 s after creation
    event = _event("prod-1", created_at=created_ms // 1000)
    event["requestContext"]["authorizer"]["lambda"]["session_created_at_ms"] = str(created_ms)
    event["requestContext"]["timeEpoch"] = created_ms - 50  # arrived before the session existed
    result = handler(event, None)
    assert result["statusCode"] == 429
    assert json.loads(result["body"]) == {"error": "session_too_new"}
    assert _stock(tables) == 5


def test_min_age_allows_old_session_by_arrival_time(tables, monkeypatch):
    monkeypatch.setenv("MIN_SESSION_AGE_SECONDS", "3")
    _seed(tables, drop_at=int(time.time()) - 10, stock=5)
    now_ms = int(time.time() * 1000)
    event = _event("prod-1", created_at=now_ms // 1000 - 60)
    event["requestContext"]["authorizer"]["lambda"]["session_created_at_ms"] = str(now_ms - 60_000)
    event["requestContext"]["timeEpoch"] = now_ms - 100
    assert handler(event, None)["statusCode"] == 201


def test_negative_limit_is_server_error(tables, monkeypatch):
    monkeypatch.setenv("MAX_RESERVATIONS_PER_SESSION", "-1")
    _seed(tables, drop_at=int(time.time()) - 10, stock=5)
    result = handler(_event("prod-1", created_at=_old()), None)
    assert result["statusCode"] == 500
    assert _stock(tables) == 5


def test_replayed_token_with_cap_on_returns_same_reservation(tables, monkeypatch):
    monkeypatch.setenv("MAX_RESERVATIONS_PER_SESSION", "1")
    _seed(tables, drop_at=int(time.time()) - 10, stock=5)
    _session(tables, "sess-1", _old())
    event = {**_event("prod-1", created_at=_old()), "headers": {"Idempotency-Key": "retry-1"}}
    first = handler(event, None)
    second = handler(event, None)
    assert first["statusCode"] == second["statusCode"] == 201
    assert json.loads(first["body"]) == json.loads(second["body"])
    session = tables.Table("Sessions").get_item(Key={"session_id": "sess-1"})["Item"]
    assert session["reservation_count"] == 1
    assert _stock(tables) == 4
