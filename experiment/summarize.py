"""Summarize joined experiment runs per condition and calibrate thresholds from baseline.

Bot success = an actor completed at least one checkout (HTTP 200); an idempotent
checkout replay (app outcome ordered_retry) is the same order, not a new one. Human false
positive = a human actor had at least one request denied by a defense: a WAF BLOCK, the
app's reservation_limit / session_too_new, or a 403 with neither a WAF nor an API Gateway
log row (inferred edge block). API Gateway itself answers 403 when the Lambda authorizer
denies (missing origin header, invalid session); behind a WAF ALLOW that is not a defense.
Sold-out is not a defense.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
from collections import defaultdict
from pathlib import Path

DEFENSE_ERRORS = {"reservation_limit", "session_too_new"}
NON_CYCLING_LEVELS = {0, 1, 2}
CYCLING_LEVELS = {3, 4}


def wilson(successes: int, n: int, z: float = 1.96) -> tuple[float, float] | None:
    if n == 0:
        return None
    p = successes / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    margin = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return max(0.0, centre - margin), min(1.0, centre + margin)


def denial_kind(row: dict) -> str | None:
    """Which defense denied this request, or None.

    "edge_inferred" is a 403 that matched no WAF row and no API Gateway row: most likely a
    WAF block whose log row was missing. A 403 with an API Gateway row came from the
    authorizer, which is not one of the experiment's defenses.
    """
    if row.get("waf_action") == "BLOCK":
        return "waf"
    if row.get("error") in DEFENSE_ERRORS:
        return "app"
    if row.get("status") == 403 and row.get("waf_action") is None and row.get("apigw_status") is None:
        return "edge_inferred"
    return None


def defense_denied(row: dict) -> bool:
    return denial_kind(row) is not None


def _is_order(row: dict) -> bool:
    return row["route"] == "/checkout" and row["status"] == 200 and row.get("app_outcome") != "ordered_retry"


def _rate(successes: int, n: int) -> dict:
    return {"value": successes / n if n else None, "successes": successes, "n": n, "ci": wilson(successes, n)}


def _actors(rows: list[dict]) -> dict[tuple, list[dict]]:
    grouped: dict[tuple, list[dict]] = defaultdict(list)
    for row in rows:
        grouped[(row["run_id"], row["actor_id"])].append(row)
    for history in grouped.values():
        history.sort(key=lambda r: r["timestamp_seconds"])
    return grouped


def _stats(actors: dict[tuple, list[dict]], label: str) -> dict:
    n = len(actors)
    with_order = sum(any(_is_order(r) for r in h) for h in actors.values())
    denied = sum(any(defense_denied(r) for r in h) for h in actors.values())
    denials_by_kind: dict[str, int] = defaultdict(int)
    for history in actors.values():
        for kind in {k for r in history if (k := denial_kind(r))}:
            denials_by_kind[kind] += 1
    would_block: dict[str, int] = defaultdict(int)
    for history in actors.values():
        for rule in {rule for r in history for rule in (r.get("waf_count_rules") or [])}:
            would_block[rule] += 1
    all_rows = [r for h in actors.values() for r in h]
    carts = [r for r in all_rows if r["route"] == "/cart" and r["status"] == 201]
    replays = sum(r.get("app_outcome") == "reserved_retry" for r in carts)
    return {
        "actors": n,
        "reservations": len(carts) - replays,
        "reservation_replays": replays,
        "unknown_outcomes": sum(r["route"] in ("/cart", "/checkout") and r["status"] in (200, 201)
                                and r.get("app_outcome") is None for r in all_rows),
        "orders": sum(_is_order(r) for r in all_rows),
        "actors_with_order": with_order,
        "checkout_success_rate": _rate(with_order, n),
        "actors_denied": denied,
        "denials_by_kind": dict(denials_by_kind),
        "false_positive_rate": _rate(denied, n) if label == "human" else None,
        "would_block": dict(would_block),
    }


def summarize(joined: list[dict]) -> dict:
    actors = _actors(joined)
    by_strategy: dict[str, dict] = defaultdict(dict)
    by_label: dict[str, dict] = defaultdict(dict)
    labels: dict[str, str] = {}
    for key, history in actors.items():
        first = history[0]
        by_strategy[first["strategy"]][key] = history
        by_label[first["label"]][key] = history
        labels[first["strategy"]] = first["label"]
    return {"by_strategy": {s: _stats(a, labels[s]) for s, a in sorted(by_strategy.items())},
            "by_label": {label: _stats(a, label) for label, a in sorted(by_label.items())}}


def _max_in_window(times: list[float], window: float) -> int:
    best, start = 0, 0
    for end in range(len(times)):
        while times[end] - times[start] >= window:
            start += 1
        best = max(best, end - start + 1)
    return best


def calibrate(joined: list[dict], window_seconds: int = 60) -> dict:
    actors = _actors(joined)
    first_cart, human_max, bot_max, fresh_to_cart = [], [], [], []
    for history in actors.values():
        times = [r["timestamp_seconds"] for r in history]
        label = history[0]["label"]
        if label == "human":
            carts = [r["timestamp_seconds"] for r in history if r["route"] == "/cart"]
            if carts:
                first_cart.append(carts[0] - times[0])
            human_max.append(_max_in_window(times, window_seconds))
        elif label == "bot" and history[0].get("level") in NON_CYCLING_LEVELS:
            bot_max.append(_max_in_window(times, window_seconds))
        elif label == "bot" and history[0].get("level") in CYCLING_LEVELS:
            # Each attempt starts a fresh session with GET /products (the actor's first
            # request does too); its age at POST /cart is what the min-age check sees.
            session_start = None
            for r in history:
                if r["route"] == "/products":
                    session_start = r["timestamp_seconds"]
                elif r["route"] == "/cart" and session_start is not None:
                    fresh_to_cart.append(r["timestamp_seconds"] - session_start)
    human = {"min_time_to_first_cart": min(first_cart) if first_cart else None,
             "max_requests_per_window": max(human_max) if human_max else None}
    bot = {"min_of_max_requests_per_window": min(bot_max) if bot_max else None,
           "max_time_from_fresh_session_to_cart": max(fresh_to_cart) if fresh_to_cart else None}
    limit = max(10, human["max_requests_per_window"] + 5) if human_max else None
    min_age = math.floor(0.5 * human["min_time_to_first_cart"]) if first_cart else None
    if min_age is None:
        age_separable = None
    elif min_age == 0:
        age_separable = False  # 0 turns the control off
    elif not fresh_to_cart:
        age_separable = None
    else:
        age_separable = bot["max_time_from_fresh_session_to_cart"] < min_age
    return {
        "window_seconds": window_seconds,
        "human": human,
        "bot": bot,
        "recommended": {
            "min_session_age_seconds": min_age,
            "age_separable": age_separable,
            "session_rate_limit": limit,
            "separable": (limit < bot["min_of_max_requests_per_window"]
                          if limit is not None and bot_max else None),
        },
    }


def _pct(rate: dict | None) -> str:
    if not rate or rate["value"] is None:
        return "n/a"
    return f"{rate['value']:.0%}"


def _ci(rate: dict | None) -> str:
    if not rate or not rate["ci"]:
        return "n/a"
    low, high = rate["ci"]
    return f"{low:.0%}–{high:.0%}"


def _seconds(value) -> str:
    return "n/a" if value is None else f"{value:.3f} s"


def render_markdown(report: dict) -> str:
    conditions = report["conditions"]
    lines = ["# Live defense experiment summary", "",
             "Bot success = actor completed a checkout. Human false positive = a human had any request",
             "denied by a defense (WAF block, reservation_limit, session_too_new). 95% Wilson intervals.", "",
             "## Bots", "",
             "| Strategy | Condition | Bots | Checkout success | 95% CI | Orders per bot | Bots denied |",
             "|---|---|---|---|---|---|---|"]
    strategies = sorted({s for c in conditions.values() for s, st in c["by_strategy"].items()
                         if st["false_positive_rate"] is None})
    for strategy in strategies:
        for condition, summary in sorted(conditions.items()):
            stats = summary["by_strategy"].get(strategy)
            if not stats:
                continue
            per_bot = stats["orders"] / stats["actors"] if stats["actors"] else 0
            lines.append(f"| {strategy} | {condition} | {stats['actors']} | {_pct(stats['checkout_success_rate'])} | "
                         f"{_ci(stats['checkout_success_rate'])} | {per_bot:.2f} | {stats['actors_denied']} |")
    lines += ["", "## Humans", "",
              "| Condition | Humans | Checkout success | False-positive rate | 95% CI |",
              "|---|---|---|---|---|"]
    for condition, summary in sorted(conditions.items()):
        stats = summary["by_label"].get("human")
        if stats:
            lines.append(f"| {condition} | {stats['actors']} | {_pct(stats['checkout_success_rate'])} | "
                         f"{_pct(stats['false_positive_rate'])} | {_ci(stats['false_positive_rate'])} |")
    lines += ["", "## Count-mode would-block (actors with a match)", "",
              "| Condition | Strategy | Rule | Actors |", "|---|---|---|---|"]
    for condition, summary in sorted(conditions.items()):
        for strategy, stats in summary["by_strategy"].items():
            for rule, count in sorted(stats["would_block"].items()):
                lines.append(f"| {condition} | {strategy} | {rule} | {count} |")
    calibration = report.get("calibration")
    lines += ["", "## Calibration (from baseline)", ""]
    if calibration:
        rec = calibration["recommended"]
        lines += [f"- Window: {calibration['window_seconds']} s",
                  f"- Humans: min time to first cart {_seconds(calibration['human']['min_time_to_first_cart'])}, "
                  f"max requests per window {calibration['human']['max_requests_per_window']}",
                  f"- Non-cycling bots (L0–L2): min of per-bot max requests per window "
                  f"{calibration['bot']['min_of_max_requests_per_window']}",
                  f"- Cookie-cycling bots (L3–L4): max session age at POST /cart "
                  f"{_seconds(calibration['bot'].get('max_time_from_fresh_session_to_cart'))}",
                  f"- Recommended `min_session_age_seconds = {rec['min_session_age_seconds']}`, "
                  f"`session_rate_limit = {rec['session_rate_limit']}`; rate separable: {rec['separable']}; "
                  f"age separable: {rec.get('age_separable')}"]
        if rec["min_session_age_seconds"] == 0:
            lines.append("- Finding: the recommended value would turn the minimum session age off "
                         "(humans reach the cart in under 2 s). Record it; don't raise it until bots fail.")
        elif rec.get("age_separable") is False:
            lines.append("- Finding: the minimum session age does not separate: cookie-cycling bots wait at "
                         "least as long after a fresh session as the human-safe threshold.")
        if rec["separable"] is False:
            lines.append("- Not separable: the human-safe rate limit does not catch non-cycling bots. "
                         "Report this as a finding; do not tune until the numbers look good.")
    else:
        lines.append("- No baseline input.")
    return "\n".join(lines) + "\n"


def load_join(directory: Path) -> tuple[dict, list[dict]]:
    manifest = json.loads((directory / "join_manifest.json").read_text(encoding="utf-8"))
    raw = (directory / "joined.jsonl").read_bytes()
    if hashlib.sha256(raw).hexdigest() != manifest.get("sha256", {}).get("joined.jsonl"):
        raise ValueError(f"joined dataset checksum mismatch: {directory}")
    return manifest, [json.loads(line) for line in raw.decode("utf-8").splitlines() if line.strip()]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--input", type=Path, nargs="+", required=True, help="join output directories")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--window-seconds", type=int, default=60)
    args = parser.parse_args(argv)
    if args.output.exists() and any(args.output.iterdir()):
        parser.error("output directory must be empty")
    by_condition: dict[str, list[dict]] = defaultdict(list)
    sources, seen_experiments = [], set()
    for directory in args.input:
        manifest, rows = load_join(directory)
        experiment_id = manifest.get("experiment_id")
        if experiment_id is not None and experiment_id in seen_experiments:
            parser.error(f"two joins of the same run ({experiment_id}): delete the stale join directory")
        seen_experiments.add(experiment_id)
        by_condition[manifest["condition"]].extend(rows)
        sources.append({"input": str(directory), "condition": manifest["condition"],
                        "sha256": manifest["sha256"]["joined.jsonl"]})
    report = {"conditions": {c: summarize(rows) for c, rows in sorted(by_condition.items())},
              "calibration": (calibrate(by_condition["baseline"], args.window_seconds)
                              if by_condition.get("baseline") else None),
              "sources": sources}
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "summary.json").write_bytes((json.dumps(report, indent=2, sort_keys=True) + "\n").encode())
    (args.output / "summary.md").write_bytes(render_markdown(report).encode("utf-8"))
    print(render_markdown(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
