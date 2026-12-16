from __future__ import annotations

import os
import re
import time
import uuid

import boto3
from botocore.exceptions import ClientError

from common.logging import log_request
from common.responses import json_response
from common.validation import InvalidRequest, endpoint, body_object, identifier

RESERVATION_TTL_SECONDS = 300
# Fixed namespace: a retried POST /cart with the same Idempotency-Key in the same session maps
# to the same reservation_id, so the reservation's existence condition dedupes the retry.
RESERVATION_NAMESPACE = uuid.UUID("6f1d3c52-8a7e-4b0f-9c1e-2d5a7b9e4f30")
_IDEMPOTENCY_KEY = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def _idempotency_key(event: dict) -> str | None:
    for name, value in (event.get("headers") or {}).items():
        if name.lower() == "idempotency-key":
            if not isinstance(value, str) or not _IDEMPOTENCY_KEY.match(value):
                raise InvalidRequest("invalid_idempotency_key")
            return value
    return None


def _limits() -> tuple[int, int]:
    """Per-session reservation cap and minimum session age; 0 means off."""
    cap = int(os.environ.get("MAX_RESERVATIONS_PER_SESSION", "0"))
    min_age = int(os.environ.get("MIN_SESSION_AGE_SECONDS", "0"))
    if cap < 0 or min_age < 0:
        raise ValueError("reservation limits must be >= 0")
    return cap, min_age


def _deny(status: int, error: str, *, start: float, session_id: str, product_id: str,
          request_id: str | None) -> dict:
    result = json_response(status, {"error": error})
    log_request(route="POST /cart", method="POST", status=status, start_time=start,
                session_id=session_id, product_id=product_id, outcome=error,
                request_id=request_id)
    return result


def _request_time_ms(event: dict) -> int:
    # When API Gateway received the request. Measuring session age here instead of
    # when this Lambda runs keeps cold starts from counting as session age.
    epoch = (event.get("requestContext") or {}).get("timeEpoch")
    try:
        return int(epoch)
    except (TypeError, ValueError):
        return int(time.time() * 1000)


def _products_table():
    return boto3.resource("dynamodb").Table(os.environ["PRODUCTS_TABLE"])


def _replay(reservation_id: str, now: int, *, start: float, session_id: str, product_id: str,
            request_id: str | None) -> dict:
    table = boto3.resource("dynamodb").Table(os.environ["RESERVATIONS_TABLE"])
    item = table.get_item(Key={"reservation_id": reservation_id}, ConsistentRead=True).get("Item")
    if not item or item.get("session_id") != session_id or item.get("product_id") != product_id:
        return _deny(409, "idempotency_conflict", start=start, session_id=session_id,
                     product_id=product_id, request_id=request_id)
    if int(item["ttl"]) <= now:
        return _deny(410, "expired", start=start, session_id=session_id,
                     product_id=product_id, request_id=request_id)
    result = json_response(201, {"reservation_id": reservation_id})
    log_request(route="POST /cart", method="POST", status=201, start_time=start,
                session_id=session_id, product_id=product_id, outcome="reserved_retry",
                request_id=request_id)
    return result


@endpoint
def handler(event: dict, context) -> dict:
    start = time.time()
    auth = event["requestContext"]["authorizer"]["lambda"]
    session_id = auth["session_id"]
    request_id = event.get("requestContext", {}).get("requestId")
    try:
        cap, min_age = _limits()
    except ValueError:
        log_request(route="POST /cart", method="POST", status=500, start_time=start,
                    session_id=session_id, product_id=None, outcome="misconfigured",
                    request_id=request_id)
        return json_response(500, {"error": "misconfigured"})
    product_id = identifier(body_object(event).get("product_id"))
    key = _idempotency_key(event)
    now = int(time.time())

    products = _products_table()
    product = products.get_item(Key={"product_id": product_id}).get("Item")

    if product is None:
        result = json_response(404, {"error": "not_found"})
        log_request(route="POST /cart", method="POST", status=404, start_time=start,
                    session_id=session_id, product_id=product_id, outcome="not_found",
                    request_id=request_id)
        return result

    if now < int(product["drop_at"]):
        result = json_response(425, {"error": "too_early", "drop_at": int(product["drop_at"])})
        log_request(route="POST /cart", method="POST", status=425, start_time=start,
                    session_id=session_id, product_id=product_id, outcome="too_early",
                    request_id=request_id)
        return result

    if min_age > 0:
        # Prefer millisecond precision: whole seconds on both sides let a session as
        # young as min_age - 1 s through. A missing timestamp counts as age 0: fail closed.
        request_ms = _request_time_ms(event)
        if "session_created_at_ms" in auth:
            age_ms = request_ms - int(auth["session_created_at_ms"])
        else:
            request_s = request_ms // 1000
            age_ms = (request_s - int(auth.get("session_created_at", request_s))) * 1000
        if age_ms < min_age * 1000:
            return _deny(429, "session_too_new", start=start, session_id=session_id,
                         product_id=product_id, request_id=request_id)

    reservation_id = (str(uuid.uuid5(RESERVATION_NAMESPACE, f"{session_id}:{key}")) if key
                      else str(uuid.uuid4()))
    transact_items = [
            {"Update": {
                "TableName": os.environ["PRODUCTS_TABLE"],
                "Key": {"product_id": {"S": product_id}},
                "UpdateExpression": "SET stock = stock - :one",
                "ConditionExpression": "stock > :zero AND drop_at <= :now",
                "ExpressionAttributeValues": {":one": {"N": "1"}, ":zero": {"N": "0"}, ":now": {"N": str(now)}},
            }},
            {"Put": {
                "TableName": os.environ["RESERVATIONS_TABLE"],
                "Item": {"reservation_id": {"S": reservation_id}, "product_id": {"S": product_id},
                         "session_id": {"S": session_id}, "ttl": {"N": str(now + RESERVATION_TTL_SECONDS)},
                         "status": {"S": "active"}},
                "ConditionExpression": "attribute_not_exists(reservation_id)",
            }},
    ]
    if cap > 0:
        transact_items.append({"Update": {
            "TableName": os.environ["SESSIONS_TABLE"],
            "Key": {"session_id": {"S": session_id}},
            "UpdateExpression": "SET reservation_count = if_not_exists(reservation_count, :zero) + :one",
            "ConditionExpression": ("attribute_exists(session_id) AND "
                                    "(attribute_not_exists(reservation_count) OR reservation_count < :cap)"),
            "ExpressionAttributeValues": {":one": {"N": "1"}, ":zero": {"N": "0"}, ":cap": {"N": str(cap)}},
        }})
    try:
        boto3.client("dynamodb").transact_write_items(TransactItems=transact_items)
    except ClientError as err:
        if err.response["Error"]["Code"] != "TransactionCanceledException":
            raise
        reasons = err.response.get("CancellationReasons", [])
        # A replay first: its reservation exists even if the product has since sold out.
        if key and len(reasons) > 1 and reasons[1].get("Code") == "ConditionalCheckFailed":
            return _replay(reservation_id, now, start=start, session_id=session_id,
                           product_id=product_id, request_id=request_id)
        if reasons and reasons[0].get("Code") == "ConditionalCheckFailed":
            return _deny(409, "sold_out", start=start, session_id=session_id,
                         product_id=product_id, request_id=request_id)
        if len(reasons) > 2 and reasons[2].get("Code") == "ConditionalCheckFailed":
            return _deny(429, "reservation_limit", start=start, session_id=session_id,
                         product_id=product_id, request_id=request_id)
        raise

    result = json_response(201, {"reservation_id": reservation_id})
    log_request(route="POST /cart", method="POST", status=201, start_time=start,
                session_id=session_id, product_id=product_id, outcome="reserved",
                request_id=request_id)
    return result
