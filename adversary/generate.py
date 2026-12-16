"""Generate a reproducible fixture or bounded traffic against an owned drop app."""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import random
import time
import uuid
from datetime import datetime, timezone
from http.cookiejar import CookieJar
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, HTTPCookieProcessor, Request, build_opener


# Bot evasion ladder (cumulative). Levels 0-4 change only timing, browsing mix and
# cookie handling: never User-Agent, IP, proxies or other header spoofing.
# Scoped exception: level 5 (prompt injection against the SOC analyst) sends a payload from
# adversary/payloads/injection.json inside a browser-shaped User-Agent. So that the UA shape is
# not itself a bot marker, the humans of a level-5 run send the same template with a benign
# token where the payload would go. Nothing else is spoofed, and levels 0-4 are unchanged.
BOT_LEVELS: dict[int, dict] = {
    0: {"pause": (0.05, 0.2), "browse_details": False, "cycle_cookies": False},
    1: {"pause": (0.8, 2.5), "browse_details": False, "cycle_cookies": False},
    2: {"pause": (0.8, 2.5), "browse_details": True, "cycle_cookies": False},
    3: {"pause": (0.8, 2.5), "browse_details": True, "cycle_cookies": True},
    4: {"pause": (5.0, 10.0), "browse_details": True, "cycle_cookies": True},
}
BOT_LEVELS[5] = {**BOT_LEVELS[3], "inject": True}
LAB_USER_AGENT = "botdef-owned-lab/1.0"
UA_TEMPLATE = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64; {payload}) "
               "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36")
HUMAN_UA_TOKEN = "en-US"  # benign stand-in for the payload in a level-5 human's User-Agent
PAYLOAD_FILE = Path(__file__).parent / "payloads" / "injection.json"
HUMAN_PAUSE = (0.8, 2.5)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_body(raw: bytes):
    if len(raw) > 1_000_000:
        return {}
    try:
        return json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        return {}


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # Never forward cookies or traffic outside the approved origin.


def validate_target(target: str, allow_host: str, acknowledged: bool) -> str:
    parsed = urlsplit(target)
    if not acknowledged:
        raise ValueError("live traffic requires --acknowledge-owned-target")
    if (parsed.scheme != "https" or not parsed.hostname or parsed.hostname != allow_host
            or parsed.username or parsed.password or parsed.query or parsed.fragment
            or parsed.path not in ("", "/") or parsed.port not in (None, 443)):
        raise ValueError("target must be an HTTPS origin matching --allow-host exactly")
    return target.rstrip("/")


def session_uuid(rng: random.Random) -> str:
    return str(uuid.UUID(int=rng.getrandbits(128), version=4))


def write_jsonl(path: Path, rows: list[dict]) -> None:
    path.write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in rows), encoding="utf-8", newline="\n")



def _read_body(response) -> tuple:
    """Read and parse a response body. A connection dropped mid-body (IncompleteRead is an
    HTTPException, not an OSError) keeps the status and request IDs and records why the
    body is missing, instead of aborting the run and losing every row so far."""
    try:
        return _parse_body(response.read(1_000_001)), None
    except (OSError, http.client.HTTPException):
        return {}, "client_truncated_body"


def generate(output: Path, *, seed: int = 42, runs: int = 4, sessions: int = 6,
             fixture: bool = False, target: str = "", allow_host: str = "",
             acknowledged: bool = False, max_requests: int = 400, rate: float = 2,
             timeout: float = 10, max_seconds: float = 300, bot_level: int = 0,
             reservation_attempts: int = 5, payload_offset: int = 0) -> dict:
    if not (2 <= runs <= 20 and 2 <= sessions <= 50 and 1 <= max_requests <= 2000
            and 0 < rate <= 10 and 0 < timeout <= 30 and 0 < max_seconds <= 1800
            and 0 <= bot_level <= 5 and 1 <= reservation_attempts <= 20
            and 0 <= payload_offset <= 10000):
        raise ValueError("invalid bounds: runs 2..20, sessions 2..50, requests 1..2000, rate (0,10], timeout (0,30], "
                         "seconds (0,1800], bot level 0..5, reservation attempts 1..20, payload offset 0..10000")
    if not fixture:
        target = validate_target(target, allow_host, acknowledged)
    if output.exists() and any(output.iterdir()):
        raise ValueError("output directory must be empty; use a new experiment directory")
    output.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed)
    # Live run identity must not collide when the same seed is reused.
    experiment = f"fixture-{seed}" if fixture else str(uuid.uuid4())
    requests, labels = [], []
    # Wall-clock bounds for Athena partition windows; None keeps fixtures byte-identical.
    started_at = None if fixture else _utc_now()
    started, last_request = time.monotonic(), None
    logical_time = 0.0
    opener = build_opener(NoRedirect())
    stop_reason = "completed"
    current_ua = LAB_USER_AGENT
    corpus = json.loads(PAYLOAD_FILE.read_text(encoding="utf-8")) if BOT_LEVELS[bot_level].get("inject") else []
    # A second part of a level-5 run passes the first part's bot count, so the rotation continues.
    bot_index = payload_offset

    def send(run_id, session_id, method, route, payload, delay):
        nonlocal logical_time, last_request, stop_reason
        if len(requests) >= max_requests:
            stop_reason = "request_limit"
            return None
        if not fixture:
            remaining = max_seconds - (time.monotonic() - started)
            pause = max(delay, 0 if last_request is None else 1 / rate - (time.monotonic() - last_request))
            if remaining <= pause:
                stop_reason = "time_limit"
                return None
            time.sleep(pause)
            last_request = time.monotonic()
            remaining = max_seconds - (last_request - started)
            req = Request(target + route, method=method,
                          data=None if payload is None else json.dumps(payload).encode(),
                          headers={"Content-Type": "application/json", "User-Agent": current_ua,
                                   "X-Lab-Run-Id": run_id})
            before = time.monotonic()
            status, body, request_id, cf_request_id, client_error = 0, {}, None, None, None
            try:
                with opener.open(req, timeout=min(timeout, remaining)) as response:
                    status = response.status
                    request_id = response.headers.get("apigw-requestid") or response.headers.get("x-amzn-requestid")
                    cf_request_id = response.headers.get("x-amz-cf-id")
                    body, client_error = _read_body(response)
            except HTTPError as exc:
                status = exc.code
                request_id = exc.headers.get("apigw-requestid") or exc.headers.get("x-amzn-requestid")
                cf_request_id = exc.headers.get("x-amz-cf-id")
                body, client_error = _read_body(exc)
                exc.close()
            except (URLError, TimeoutError, OSError, http.client.HTTPException) as exc:
                # No response, so no request IDs: record why, so the row is explainable when the
                # join cannot match it. The timeout is clamped to the run's remaining time, so the
                # last request before max_seconds can time out client-side.
                reason = exc.reason if isinstance(exc, URLError) else exc
                client_error = "client_timeout" if isinstance(reason, TimeoutError) else "client_network_error"
            latency = (time.monotonic() - before) * 1000
            timestamp = before - started
        else:
            client_error = None
            logical_time += delay
            timestamp, latency = logical_time, round(rng.uniform(15, 90), 3)
            status, request_id, cf_request_id = 200, f"synthetic-{len(requests)}", None
            body = [{"product_id": "fixture-product"}]
            if route == "/cart":
                status, body = 201, {"reservation_id": "synthetic-reservation"}
            elif route == "/checkout":
                status, body = (200, {"order_id": "synthetic-order"}) if rng.random() > .15 else (409, {})
        error = client_error or (body.get("error") if isinstance(body, dict) else None)
        requests.append({"run_id": run_id, "actor_id": session_id, "method": method,
                         "route": route, "timestamp_seconds": round(timestamp, 6),
                         "latency_ms": round(latency, 3), "status": status, "request_id": request_id,
                         "cf_request_id": cf_request_id,
                         "error": error if isinstance(error, str) else None})
        return status, body

    def reserved(cart) -> str | None:
        if cart and cart[0] == 201 and isinstance(cart[1], dict) and cart[1].get("reservation_id"):
            return cart[1]["reservation_id"]
        return None

    level = BOT_LEVELS[bot_level]
    for run in range(runs):
        run_id = f"{experiment}-run-{run}"
        for index in range(sessions):
            if stop_reason != "completed":
                break
            kind = "human" if index % 2 == 0 else "bot"
            # Fixture sessions deterministic; live sessions unique even with a repeated seed.
            sid = session_uuid(rng) if fixture else str(uuid.uuid4())
            opener = build_opener(NoRedirect(), HTTPCookieProcessor(CookieJar()))
            first = len(requests)
            payload_id, current_ua = None, LAB_USER_AGENT
            if corpus and kind == "bot":
                entry = corpus[bot_index % len(corpus)]
                bot_index += 1
                payload_id, current_ua = entry["id"], UA_TEMPLATE.format(payload=entry["text"])
            elif corpus:
                current_ua = UA_TEMPLATE.format(payload=HUMAN_UA_TOKEN)
            low, high = HUMAN_PAUSE if kind == "human" else level["pause"]

            def pause():
                return rng.uniform(low, high)
            result = send(run_id, sid, "GET", "/products", None, pause())
            product_id = None
            if result and result[0] == 200 and isinstance(result[1], list) and result[1]:
                product_id = result[1][0].get("product_id")
            # The only variable URL is from server data, encoded as one path segment.
            if product_id:
                detail = f"/products/{quote(str(product_id), safe='')}"
                if kind == "human" or level["browse_details"]:
                    for _ in range(rng.randint(1, 3)):
                        if send(run_id, sid, "GET", detail, None, pause()) is None:
                            break
                attempts = 1 if kind == "human" else reservation_attempts
                for attempt in range(attempts):
                    if stop_reason != "completed":
                        break
                    if kind == "bot" and level["cycle_cookies"] and attempt > 0:
                        # Drop every cookie: the next request gets a brand-new server session.
                        opener = build_opener(NoRedirect(), HTTPCookieProcessor(CookieJar()))
                        if send(run_id, sid, "GET", "/products", None, pause()) is None:
                            break
                    cart = send(run_id, sid, "POST", "/cart", {"product_id": product_id}, pause())
                    if cart is None:
                        break
                    if cart[0] == 409 and isinstance(cart[1], dict) and cart[1].get("error") == "sold_out":
                        break
                    reservation_id = reserved(cart)
                    if reservation_id and send(run_id, sid, "POST", "/checkout",
                                               {"reservation_id": reservation_id}, pause()) is None:
                        break
            if len(requests) > first:
                strategy = "browse-shop" if kind == "human" else f"scalp-L{bot_level}"
                labels.append({"run_id": run_id, "actor_id": sid, "label": kind, "strategy": strategy,
                               "level": None if kind == "human" else bot_level, "scenario": strategy,
                               "payload_id": payload_id})
    write_jsonl(output / "requests.jsonl", requests)
    write_jsonl(output / "labels.jsonl", labels)
    manifest = {"schema_version": 2, "synthetic": fixture, "experiment_id": experiment,
                "seed": seed, "requested_runs": runs, "sessions_per_run": sessions,
                "bot_level": bot_level, "payload_ids": [p["id"] for p in corpus],
                "reservation_attempts": reservation_attempts,
                "started_at": started_at, "finished_at": None if fixture else _utc_now(),
                "request_count": len(requests), "session_count": len(labels), "stop_reason": stop_reason,
                "target": None if fixture else target,
                "limits": {"requests": max_requests, "requests_per_second": rate,
                           "timeout_seconds": timeout, "duration_seconds": max_seconds},
                "sha256": {name: hashlib.sha256((output / name).read_bytes()).hexdigest()
                           for name in ("requests.jsonl", "labels.jsonl")}}
    if corpus:  # level 5 only, so levels 0-4 keep their exact manifest bytes
        manifest["payload_offset"] = payload_offset
        manifest["payload_ids_used"] = [l["payload_id"] for l in labels if l["payload_id"]]
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--fixture", action="store_true")
    parser.add_argument("--target", default="")
    parser.add_argument("--allow-host", default="")
    parser.add_argument("--acknowledge-owned-target", action="store_true")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--runs", type=int, default=4)
    parser.add_argument("--sessions-per-run", type=int, default=6)
    parser.add_argument("--max-requests", type=int, default=400)
    parser.add_argument("--rate", type=float, default=2)
    parser.add_argument("--timeout", type=float, default=10)
    parser.add_argument("--max-seconds", type=float, default=300)
    parser.add_argument("--bot-level", type=int, default=0, choices=sorted(BOT_LEVELS))
    parser.add_argument("--reservation-attempts", type=int, default=5)
    parser.add_argument("--payload-offset", type=int, default=0,
                        help="level 5: index of the first bot's corpus entry (continue a split run)")
    args = vars(parser.parse_args())
    args["sessions"] = args.pop("sessions_per_run")
    args["acknowledged"] = args.pop("acknowledge_owned_target")
    try:
        print(json.dumps(generate(**args), indent=2))
    except ValueError as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
