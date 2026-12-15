"""Normalize app and API Gateway logs into one event stream for the SOC rules.

Only fields a real defender would see appear here: no experiment labels, run IDs
or actor IDs. Raw logs are joined on request_id; an authorizer line stays its own
event and is never merged into the handler event that shares its request_id.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from experiment.athena import partition_filter, run_query

AUTHORIZER = "authorizer"
ATHENA_DEADLINE_SECONDS = 300


@dataclass(frozen=True)
class Event:
    request_id: str
    ts: float
    session_hash: str | None
    route: str
    status: int | None
    product_id: str | None
    outcome: str | None
    source_ip: str | None
    user_agent: str | None


def _to_int(value) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _to_float(value) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _read_lines(directory: Path) -> list[dict]:
    rows: list[dict] = []
    if not directory.is_dir():
        return rows
    for path in sorted(p for p in directory.rglob("*") if p.is_file()):
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                rows.append(json.loads(line))
    return rows


def _build(app_rows: list[dict], apigw_rows: list[dict]) -> list[Event]:
    gateway = {r["request_id"]: r for r in apigw_rows if r.get("request_id")}
    events: list[Event] = []
    handled: set[str] = set()
    sessions_by_request: dict[str, str | None] = {}

    def event(rid, ts, session, route, status, product_id, outcome) -> Event:
        gw = gateway.get(rid, {})
        return Event(request_id=rid, ts=ts, session_hash=session or None, route=route,
                     status=status, product_id=product_id, outcome=outcome,
                     source_ip=gw.get("source_ip"), user_agent=gw.get("user_agent"))

    for row in app_rows:
        rid = row.get("request_id")
        ts = _to_float(row.get("ts"))
        if not rid or ts is None:
            continue
        route = row.get("route") or ""
        session = row.get("session_id")
        sessions_by_request.setdefault(rid, session)
        status = _to_int(row.get("status"))
        if status is None:
            status = _to_int(gateway.get(rid, {}).get("status"))
        if route != AUTHORIZER:
            handled.add(rid)
        events.append(event(rid, ts, session, route, status,
                            row.get("product_id"), row.get("outcome")))

    # A gateway row with no handler line (blocked or failed before the app ran) is
    # still a request; its timestamp comes from the gateway.
    for rid, gw in gateway.items():
        if rid in handled:
            continue
        ts = _to_float(gw.get("ts"))
        if ts is None:
            continue
        events.append(event(rid, ts, sessions_by_request.get(rid), gw.get("route") or "",
                            _to_int(gw.get("status")), None, None))

    events.sort(key=lambda e: e.ts)
    return events


def load_raw(raw_dir: Path) -> list[Event]:
    """Events from a raw log export (<raw_dir>/app and <raw_dir>/apigw). Raises ValueError when
    neither subdirectory exists or nothing loads, so a mistyped path cannot pass as empty data."""
    raw_dir = Path(raw_dir)
    if not (raw_dir / "app").is_dir() and not (raw_dir / "apigw").is_dir():
        raise ValueError(f"{raw_dir} has neither app/ nor apigw/ (not a raw log export)")
    events = _build(_read_lines(raw_dir / "app"), _read_lines(raw_dir / "apigw"))
    if not events:
        raise ValueError(f"no events loaded from {raw_dir}")
    return events


def load_athena(client, database: str, workgroup: str, start: datetime, end: datetime) -> list[Event]:
    partitions = partition_filter(start, end)
    deadline = time.monotonic() + ATHENA_DEADLINE_SECONDS
    app_rows = run_query(
        client, database, workgroup,
        "SELECT request_id, ts, session_id, route, status, product_id, outcome "
        f"FROM app_logs WHERE {partitions}", deadline)
    apigw_rows = run_query(
        client, database, workgroup,
        "SELECT request_id, ts, source_ip, user_agent, route, status "
        f"FROM apigw_logs WHERE {partitions}", deadline)
    return _build(app_rows, apigw_rows)


def sessions(events: list[Event]) -> dict[str, list[Event]]:
    grouped: dict[str, list[Event]] = {}
    for e in events:
        if e.session_hash is not None:
            grouped.setdefault(e.session_hash, []).append(e)
    for group in grouped.values():
        group.sort(key=lambda e: e.ts)
    return grouped
