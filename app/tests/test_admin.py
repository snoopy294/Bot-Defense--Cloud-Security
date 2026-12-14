from __future__ import annotations

import json
import time

from admin.handler import handler


def _event(token: str | None, products: list[dict]) -> dict:
    headers = {"x-admin-token": token} if token else {}
    return {"headers": headers, "body": json.dumps({"products": products})}


def test_admin_rejects_wrong_token(tables, admin_secret):
    result = handler(_event("wrong-token", []), None)
    assert result["statusCode"] == 401


def test_admin_reset_reseeds_products_and_clears_reservations_orders(tables, admin_secret):
    tables.Table("Reservations").put_item(Item={
        "reservation_id": "res-old", "product_id": "prod-old",
        "session_id": "sess-old", "ttl": 0, "status": "active",
    })
    tables.Table("Orders").put_item(Item={
        "order_id": "order-old", "reservation_id": "res-old",
        "product_id": "prod-old", "session_id": "sess-old", "created_at": 0,
    })

    drop_at = int(time.time()) + 3600
    result = handler(_event(admin_secret, [
        {"product_id": "prod-1", "title": "Elite Trainer Box", "price": 49.99, "stock": 5, "drop_at": drop_at},
    ]), None)

    assert result["statusCode"] == 200
    assert json.loads(result["body"])["reset"] == 1

    product = tables.Table("Products").get_item(Key={"product_id": "prod-1"})["Item"]
    assert product["stock"] == 5
    assert product["catalog_pk"] == "PRODUCT"

    assert "Item" not in tables.Table("Reservations").get_item(Key={"reservation_id": "res-old"})
    assert "Item" not in tables.Table("Orders").get_item(Key={"order_id": "order-old"})


def test_admin_reset_clears_multiple_items_across_pages(tables, admin_secret):
    # Seed multiple reservations and orders to test pagination logic
    for i in range(5):
        tables.Table("Reservations").put_item(Item={
            "reservation_id": f"res-{i}", "product_id": f"prod-{i}",
            "session_id": f"sess-{i}", "ttl": 0, "status": "active",
        })
        tables.Table("Orders").put_item(Item={
            "order_id": f"order-{i}", "reservation_id": f"res-{i}",
            "product_id": f"prod-{i}", "session_id": f"sess-{i}", "created_at": 0,
        })

    drop_at = int(time.time()) + 3600
    result = handler(_event(admin_secret, [
        {"product_id": "prod-new", "title": "New Product", "price": 29.99, "stock": 10, "drop_at": drop_at},
    ]), None)

    assert result["statusCode"] == 200
    assert json.loads(result["body"])["reset"] == 1

    # Verify all old reservations are cleared
    for i in range(5):
        assert "Item" not in tables.Table("Reservations").get_item(Key={"reservation_id": f"res-{i}"})
        assert "Item" not in tables.Table("Orders").get_item(Key={"order_id": f"order-{i}"})


def _product(product_id: str, stock: int = 5) -> dict:
    return {"product_id": product_id, "title": product_id, "price": 9.99, "stock": stock,
            "drop_at": int(time.time()) + 3600}


def test_reset_removes_products_absent_from_seed(tables, admin_secret):
    assert handler(_event(admin_secret, [_product("A"), _product("B")]), None)["statusCode"] == 200
    result = handler(_event(admin_secret, [_product("A")]), None)
    assert json.loads(result["body"])["removed_products"] == 1
    assert "Item" not in tables.Table("Products").get_item(Key={"product_id": "B"})
    assert "Item" in tables.Table("Products").get_item(Key={"product_id": "A"})


def test_reset_clears_session_counters(tables, admin_secret):
    # With a per-session cap, a session that reserved before the reset would stay blocked after it.
    tables.Table("Sessions").put_item(Item={"session_id": "s1", "created_at": 0, "ttl": 9999999999,
                                            "request_count": 3, "reservation_count": 1})
    handler(_event(admin_secret, [_product("A")]), None)
    assert "Item" not in tables.Table("Sessions").get_item(Key={"session_id": "s1"})


def test_reset_reports_counts(tables, admin_secret):
    tables.Table("Products").put_item(Item={"product_id": "old", "catalog_pk": "PRODUCT", "title": "old",
                                            "price": 1, "stock": 0, "total_units": 1, "drop_at": 0})
    for i in range(2):
        tables.Table("Reservations").put_item(Item={"reservation_id": f"r{i}", "product_id": "old",
                                                    "session_id": "s", "ttl": 0, "status": "active"})
    tables.Table("Orders").put_item(Item={"order_id": "o1", "reservation_id": "r0", "product_id": "old",
                                          "session_id": "s", "created_at": 0})
    for i in range(3):
        tables.Table("Sessions").put_item(Item={"session_id": f"s{i}", "created_at": 0, "ttl": 0,
                                                "request_count": 1})
    result = handler(_event(admin_secret, [_product("A"), _product("B")]), None)
    assert json.loads(result["body"]) == {"reset": 2, "removed_products": 1,
                                          "cleared": {"reservations": 2, "orders": 1, "sessions": 3}}
