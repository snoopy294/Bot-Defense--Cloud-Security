"""Join an adversary run (client view, with labels) to WAF, API Gateway and app logs.

Pure join logic plus a CLI that runs the Athena queries. Join keys:
- WAF logs:    httprequest.requestid == request row cf_request_id (CloudFront x-amz-cf-id)
- API Gateway: request_id == request row request_id (apigw-requestid)
- App logs:    request_id == request row request_id; the handler line wins over the
               authorizer line, which shares the same request_id
"""
from __future__ import annotations

import argparse
import hashlib
import json
import time
from datetime import datetime, timedelta
from pathlib import Path

from experiment.athena import partition_filter, run_query, safe_ids, sql_in

WINDOW_BEFORE = timedelta(minutes=5)
WINDOW_AFTER = timedelta(minutes=15)  # Firehose buffering and late log delivery


def load_run(directory: Path) -> tuple[dict, list[dict], list[dict]]:
    manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    if manifest.get("schema_version") != 2:
        raise ValueError("unsupported dataset schema: experiment joins need schema_version 2")
    for name in ("requests.jsonl", "labels.jsonl"):
        digest = hashlib.sha256((directory / name).read_bytes()).hexdigest()
        if digest != manifest.get("sha256", {}).get(name):
            raise ValueError(f"dataset checksum mismatch: {name}")
    requests = [json.loads(line) for line in (directory / "requests.jsonl").read_text(encoding="utf-8").splitlines()]
    labels = [json.loads(line) for line in (directory / "labels.jsonl").read_text(encoding="utf-8").splitlines()]
    return manifest, requests, labels


def _chunks(values: list[str], size: int):
    for i in range(0, len(values), size):
        yield values[i:i + size]


def build_queries(cf_ids: list[str], apigw_ids: list[str], start: datetime, end: datetime,
                  chunk: int = 200) -> list[tuple[str, str]]:
    """Queries for one run. start/end are the run's started_at/finished_at; the window is padded."""
    cf_ids, apigw_ids = safe_ids(cf_ids), safe_ids(apigw_ids)
    partitions = partition_filter(start - WINDOW_BEFORE, end + WINDOW_AFTER)
    queries = []
    for ids in _chunks(cf_ids, chunk):
        queries.append(("waf_logs",
            "SELECT httprequest.requestid AS cf_request_id, action, terminatingruleid, "
            "array_join(transform(filter(nonterminatingmatchingrules, r -> r.action = 'COUNT'), "
            "r -> r.ruleid), ',') AS count_rules "
            f"FROM waf_logs WHERE {partitions} AND httprequest.requestid IN {sql_in(ids)}"))
    for ids in _chunks(apigw_ids, chunk):
        queries.append(("apigw_logs",
            f"SELECT request_id, status FROM apigw_logs WHERE {partitions} AND request_id IN {sql_in(ids)}"))
    for ids in _chunks(apigw_ids, chunk):
        queries.append(("app_logs",
            "SELECT request_id, route, outcome, session_id FROM app_logs "
            f"WHERE {partitions} AND request_id IN {sql_in(ids)}"))
    return queries


def _int_or_none(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def join(requests: list[dict], labels: list[dict], waf_rows: list[dict],
         apigw_rows: list[dict], app_rows: list[dict]) -> list[dict]:
    label_by_actor = {(l["run_id"], l["actor_id"]): l for l in labels}
    waf = {r["cf_request_id"]: r for r in waf_rows if r.get("cf_request_id")}
    apigw = {r["request_id"]: r for r in apigw_rows if r.get("request_id")}
    app: dict[str, dict] = {}
    for r in app_rows:
        key = r.get("request_id")
        if key and (key not in app or app[key].get("route") == "authorizer"):
            app[key] = r
    joined = []
    for request in requests:
        label = label_by_actor.get((request["run_id"], request["actor_id"]), {})
        w = waf.get(request.get("cf_request_id")) if request.get("cf_request_id") else None
        a = apigw.get(request.get("request_id")) if request.get("request_id") else None
        p = app.get(request.get("request_id")) if request.get("request_id") else None
        joined.append({
            **request,
            "label": label.get("label"),
            "strategy": label.get("strategy"),
            "level": label.get("level"),
            "waf_action": w.get("action") if w else None,
            "waf_terminating_rule": w.get("terminatingruleid") if w else None,
            "waf_count_rules": [x for x in (w.get("count_rules") or "").split(",") if x] if w else None,
            "apigw_status": _int_or_none(a.get("status")) if a else None,
            "app_outcome": p.get("outcome") if p else None,
            "server_session": p.get("session_id") if p else None,
        })
    return joined


def match_rates(joined: list[dict]) -> dict[str, float]:
    total = len(joined)
    if not total:
        return {"waf_match_rate": 0.0, "apigw_match_rate": 0.0, "app_match_rate": 0.0}
    # A WAF-blocked request never reaches API Gateway, so it is not in that denominator.
    reachable = [r for r in joined if r["waf_action"] != "BLOCK"]
    gateway = [r for r in joined if r["apigw_status"] is not None]
    return {"app_match_rate": (sum(r.get("app_outcome") is not None for r in gateway) / len(gateway)
                               if gateway else 0.0),
            "waf_match_rate": sum(r["waf_action"] is not None for r in joined) / total,
            "apigw_match_rate": (sum(r["apigw_status"] is not None for r in reachable) / len(reachable)
                                 if reachable else 0.0)}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--run", type=Path, required=True, help="adversary run directory")
    parser.add_argument("--condition", choices=("baseline", "enforced"), required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--database", default="botdef_logs_dev")
    parser.add_argument("--workgroup", default="botdef-analytics-dev")
    parser.add_argument("--region", default="us-east-1")
    parser.add_argument("--timeout", type=int, default=600)
    args = parser.parse_args(argv)

    if args.output.exists() and any(args.output.iterdir()):
        parser.error("output directory must be empty")
    manifest, requests, labels = load_run(args.run)
    if manifest.get("synthetic") or not manifest.get("started_at") or not manifest.get("finished_at"):
        parser.error("only live runs with started_at/finished_at can be joined")
    start = datetime.fromisoformat(manifest["started_at"])
    end = datetime.fromisoformat(manifest["finished_at"])
    cf_ids = [r["cf_request_id"] for r in requests if r.get("cf_request_id")]
    apigw_ids = [r["request_id"] for r in requests if r.get("request_id")]

    import boto3  # confined to the CLI so join() stays pure and testable
    athena = boto3.client("athena", region_name=args.region)
    deadline = time.monotonic() + args.timeout
    rows: dict[str, list[dict]] = {"waf_logs": [], "apigw_logs": [], "app_logs": []}
    for table, sql in build_queries(cf_ids, apigw_ids, start, end):
        rows[table].extend(run_query(athena, args.database, args.workgroup, sql, deadline))

    joined = join(requests, labels, rows["waf_logs"], rows["apigw_logs"], rows["app_logs"])
    args.output.mkdir(parents=True, exist_ok=True)
    body = "".join(json.dumps(row, sort_keys=True) + "\n" for row in joined)
    (args.output / "joined.jsonl").write_bytes(body.encode("utf-8"))  # exact bytes we hash
    join_manifest = {"condition": args.condition, "experiment_id": manifest.get("experiment_id"),
                     "bot_level": manifest.get("bot_level"), "run": str(args.run),
                     "request_count": len(joined), **match_rates(joined),
                     "sha256": {"joined.jsonl": hashlib.sha256(body.encode("utf-8")).hexdigest()}}
    (args.output / "join_manifest.json").write_text(json.dumps(join_manifest, indent=2, sort_keys=True) + "\n",
                                                    encoding="utf-8")
    print(json.dumps(join_manifest, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
