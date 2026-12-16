from __future__ import annotations

import json
import time
from decimal import Decimal

from cart.handler import handler


def _seed(tables, *, drop_at: int, stock: int = 1):
    tables.Table("Products").put_item(Item={
        "product_id": "prod-1",
        "catalog_pk": "PRODUCT",
        "title": "Elite Trainer Box",
        "price": Decimal("49.99"),
        "stock": stock,
        "total_units": stock,
        "drop_at": drop_at,
    })


def _event(product_id: str, session_id: str = "sess-1") -> dict:
    return {
        "body": json.dumps({"product_id": product_id}),
        "requestContext": {"authorizer": {"lambda": {"session_id": session_id}}},
    }


def test_cart_too_early_returns_425(tables):
    _seed(tables, drop_at=int(time.time()) + 3600)
    result = handler(_event("prod-1"), None)
    assert result["statusCode"] == 425


def test_cart_reserves_and_decrements_stock(tables):
    _seed(tables, drop_at=int(time.time()) - 10, stock=1)
    result = handler(_event("prod-1"), None)
    assert result["statusCode"] == 201
    reservation_id = json.loads(result["body"])["reservation_id"]

    product = tables.Table("Products").get_item(Key={"product_id": "prod-1"})["Item"]
    assert product["stock"] == 0

    reservation = tables.Table("Reservations").get_item(Key={"reservation_id": reservation_id})["Item"]
    assert reservation["session_id"] == "sess-1"
    assert reservation["status"] == "active"


def test_cart_sold_out_returns_409(tables):
    _seed(tables, drop_at=int(time.time()) - 10, stock=0)
    result = handler(_event("prod-1"), None)
    assert result["statusCode"] == 409


def test_cart_unknown_product_returns_404(tables):
    result = handler(_event("missing"), None)
    assert result["statusCode"] == 404


def _keyed(product_id: str, key: str, session_id: str = "sess-1") -> dict:
    return {**_event(product_id, session_id), "headers": {"idempotency-key": key}}


def _seed_product(tables, product_id: str, stock: int) -> None:
    tables.Table("Products").put_item(Item={
        "product_id": product_id, "catalog_pk": "PRODUCT", "title": product_id,
        "price": Decimal("9.99"), "stock": stock, "total_units": stock,
        "drop_at": int(time.time()) - 10,
    })


def _stock_of(tables, product_id: str) -> int:
    return int(tables.Table("Products").get_item(Key={"product_id": product_id})["Item"]["stock"])


def test_replayed_token_returns_same_reservation(tables):
    _seed(tables, drop_at=int(time.time()) - 10, stock=5)
    first = handler(_keyed("prod-1", "retry-abc"), None)
    second = handler(_keyed("prod-1", "retry-abc"), None)
    assert first["statusCode"] == second["statusCode"] == 201
    assert json.loads(first["body"])["reservation_id"] == json.loads(second["body"])["reservation_id"]
    assert _stock_of(tables, "prod-1") == 4


def test_replay_on_sold_out_product_returns_its_reservation(tables):
    _seed(tables, drop_at=int(time.time()) - 10, stock=1)
    first = handler(_keyed("prod-1", "retry-abc"), None)
    second = handler(_keyed("prod-1", "retry-abc"), None)
    assert second["statusCode"] == 201
    assert json.loads(first["body"]) == json.loads(second["body"])


def test_replayed_token_different_product_conflicts(tables):
    _seed(tables, drop_at=int(time.time()) - 10, stock=5)
    _seed_product(tables, "prod-2", 5)
    assert handler(_keyed("prod-1", "retry-abc"), None)["statusCode"] == 201
    result = handler(_keyed("prod-2", "retry-abc"), None)
    assert result["statusCode"] == 409
    assert json.loads(result["body"]) == {"error": "idempotency_conflict"}
    assert _stock_of(tables, "prod-2") == 5


def test_same_token_other_session_is_independent(tables):
    _seed(tables, drop_at=int(time.time()) - 10, stock=5)
    a = handler(_keyed("prod-1", "retry-abc", "sess-1"), None)
    b = handler(_keyed("prod-1", "retry-abc", "sess-2"), None)
    assert a["statusCode"] == b["statusCode"] == 201
    assert json.loads(a["body"]) != json.loads(b["body"])
    assert _stock_of(tables, "prod-1") == 3


def test_replay_of_expired_reservation(tables):
    _seed(tables, drop_at=int(time.time()) - 10, stock=5)
    rid = json.loads(handler(_keyed("prod-1", "retry-abc"), None)["body"])["reservation_id"]
    tables.Table("Reservations").update_item(Key={"reservation_id": rid}, UpdateExpression="SET #t = :t",
                                             ExpressionAttributeNames={"#t": "ttl"},
                                             ExpressionAttributeValues={":t": int(time.time()) - 1})
    result = handler(_keyed("prod-1", "retry-abc"), None)
    assert result["statusCode"] == 410
    assert json.loads(result["body"]) == {"error": "expired"}
    assert _stock_of(tables, "prod-1") == 4


def test_invalid_idempotency_key_rejected(tables):
    _seed(tables, drop_at=int(time.time()) - 10, stock=5)
    for key in ("", "x" * 65, "bad key", "a/b"):
        result = handler(_keyed("prod-1", key), None)
        assert result["statusCode"] == 400, key
        assert json.loads(result["body"]) == {"error": "invalid_idempotency_key"}
    assert _stock_of(tables, "prod-1") == 5


NOW = 1_800_000_000


def _retry_hold(tables, monkeypatch, ttl: int | None) -> tuple[str, dict]:
    monkeypatch.setattr("cart.handler.time.time", lambda: NOW)
    _seed(tables, drop_at=NOW - 10, stock=5)
    first = handler(_keyed("prod-1", "retry-abc"), None)
    assert first["statusCode"] == 201
    rid = json.loads(first["body"])["reservation_id"]
    table = tables.Table("Reservations")
    key = {"reservation_id": rid}
    if ttl is None:
        table.delete_item(Key=key)
    else:
        table.update_item(Key=key, UpdateExpression="SET #t = :t",
                          ExpressionAttributeNames={"#t": "ttl"},
                          ExpressionAttributeValues={":t": ttl})
    return rid, handler(_keyed("prod-1", "retry-abc"), None)


def test_replay_one_second_before_expiry_succeeds(tables, monkeypatch):
    rid, result = _retry_hold(tables, monkeypatch, NOW + 1)
    assert result["statusCode"] == 201
    assert json.loads(result["body"])["reservation_id"] == rid
    assert _stock_of(tables, "prod-1") == 4


def test_replay_at_exact_expiry_is_expired(tables, monkeypatch):
    _, result = _retry_hold(tables, monkeypatch, NOW)
    assert result["statusCode"] == 410
    assert json.loads(result["body"]) == {"error": "expired"}
    assert _stock_of(tables, "prod-1") == 4


def test_replay_after_ttl_deletion_creates_new_hold(tables, monkeypatch):
    rid, result = _retry_hold(tables, monkeypatch, None)
    assert result["statusCode"] == 201
    assert json.loads(result["body"])["reservation_id"] == rid
    assert _stock_of(tables, "prod-1") == 3
