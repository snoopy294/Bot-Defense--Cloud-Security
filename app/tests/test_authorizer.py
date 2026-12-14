from __future__ import annotations

import json
import time
import uuid

from authorizer.handler import handler


def _event(cookie: str | None) -> dict:
    return {"cookies": [cookie] if cookie else []}


def test_mints_new_session_when_no_cookie(tables):
    result = handler(_event(None), None)
    assert result["isAuthorized"] is True
    assert result["context"]["is_new_session"] == "true"
    session_id = result["context"]["session_id"]

    item = tables.Table("Sessions").get_item(Key={"session_id": session_id})["Item"]
    assert item["request_count"] == 1


def test_reuses_valid_existing_session_and_increments_request_count(tables):
    first = handler(_event(None), None)
    session_id = first["context"]["session_id"]

    second = handler(_event(f"session_id={session_id}"), None)
    assert second["isAuthorized"] is True
    assert second["context"]["is_new_session"] == "false"
    assert second["context"]["session_id"] == session_id

    item = tables.Table("Sessions").get_item(Key={"session_id": session_id})["Item"]
    assert item["request_count"] == 2


def test_rejects_malformed_session_cookie(tables):
    result = handler(_event("session_id=not-a-uuid"), None)
    assert result == {"isAuthorized": False}


def test_emits_structured_log_line_on_authorization(tables, capsys):
    handler(_event(None), None)
    line = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert set(line.keys()) == {
        "ts", "request_id", "session_id", "route", "method", "status",
        "latency_ms", "product_id", "outcome",
    }
    assert line["status"] == 200
    assert line["outcome"] == "new_session"


def test_emits_structured_log_line_on_rejection(tables, capsys):
    handler(_event("session_id=not-a-uuid"), None)
    line = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert line["status"] == 401
    assert line["outcome"] == "invalid_session"


def test_context_includes_session_created_at(tables):
    before = int(time.time())
    first = handler(_event(None), None)
    created = int(first["context"]["session_created_at"])
    assert before <= created <= int(time.time())
    session_id = first["context"]["session_id"]
    tables.Table("Sessions").update_item(
        Key={"session_id": session_id},
        UpdateExpression="SET created_at = :c",
        ExpressionAttributeValues={":c": created - 100},
    )
    second = handler(_event(f"session_id={session_id}"), None)
    assert second["context"]["is_new_session"] == "false"
    assert second["context"]["session_created_at"] == str(created - 100)


def test_context_includes_millisecond_session_created_at(tables):
    first = handler(_event(None), None)
    created_ms = int(first["context"]["session_created_at_ms"])
    assert abs(created_ms - time.time() * 1000) <= 2000
    second = handler(_event(f"session_id={first['context']['session_id']}"), None)
    assert second["context"]["session_created_at_ms"] == str(created_ms)


def test_forged_cookie_gets_fresh_session_timestamp(tables):
    forged = str(uuid.uuid4())
    result = handler(_event(f"session_id={forged}"), None)
    assert result["isAuthorized"] is True
    assert result["context"]["is_new_session"] == "true"
    assert result["context"]["session_id"] != forged
    assert abs(int(result["context"]["session_created_at"]) - time.time()) <= 2


def test_missing_origin_mode_denies(tables, monkeypatch):
    # A Lambda deployed without its origin configuration must fail closed, not serve direct traffic.
    monkeypatch.delenv("ORIGIN_MODE", raising=False)
    monkeypatch.delenv("ORIGIN_SECRET", raising=False)
    assert handler(_event(None), None) == {"isAuthorized": False}
    assert tables.Table("Sessions").scan()["Items"] == []


def test_unknown_origin_mode_denies(tables, monkeypatch):
    monkeypatch.setenv("ORIGIN_MODE", "Direct_Lab")
    assert handler(_event(None), None) == {"isAuthorized": False}


def test_cloudfront_mode_without_secret_denies(tables, monkeypatch):
    monkeypatch.setenv("ORIGIN_MODE", "cloudfront")
    monkeypatch.delenv("ORIGIN_SECRET", raising=False)
    event = {**_event(None), "headers": {"x-origin-verify": ""}}
    assert handler(event, None) == {"isAuthorized": False}


def test_direct_lab_mode_allows_without_header(tables, monkeypatch):
    monkeypatch.setenv("ORIGIN_MODE", "direct_lab")
    monkeypatch.delenv("ORIGIN_SECRET", raising=False)
    assert handler(_event(None), None)["isAuthorized"] is True
