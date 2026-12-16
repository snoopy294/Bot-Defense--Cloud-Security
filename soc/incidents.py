"""Group rule findings into incidents and add blind control incidents.

Labels, strategies and actor IDs never reach this module. Controls are windows of
reserving sessions (mostly human-only, some mixed) rendered exactly like rule
incidents. The analyst-facing record has no kind and no finding_ids: a control has
no real findings, so any finding_ids field would give it away. The kind and the
real finding IDs go to separate hidden files for the evaluator.
"""
from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import math
import random
from pathlib import Path

from soc.events import Event, load_raw, sessions
from soc.rules import RULES, Finding

RESERVE_ROUTE = "POST /cart"
MIXED_FRACTION = 1 / 3
ANALYST_KEYS = ("incident_id", "rule_ids", "severity", "window", "sessions", "sessions_truncated")


def _incident_id(seed: int, rule_ids: list[str], window: dict, session_list: list[str]) -> str:
    payload = json.dumps([seed, rule_ids, window["start"], window["end"], session_list])
    return hashlib.sha256(payload.encode()).hexdigest()[:12]


def _make(kind: str, seed: int, rule_id: str, severity: str, start: float, window_s: int,
          session_list: list[str], max_sessions: int, finding_ids: list[str]) -> dict:
    window = {"start": start, "end": start + window_s}
    session_list = sorted(set(session_list))
    shown = session_list[:max_sessions]
    return {
        "incident_id": _incident_id(seed, [rule_id], window, shown),
        "kind_hidden": kind,
        "rule_ids": [rule_id],
        "severity": severity,
        "window": window,
        "sessions": shown,
        "sessions_truncated": len(session_list) - len(shown),
        "finding_ids": sorted(finding_ids),
    }


def _controls(findings, events, existing, severity, n_controls, window_s, max_sessions,
              seed, rng, span=None) -> list[dict]:
    """Pick control windows [ts, ts+window_s) anchored at a reserving (POST /cart) event.

    Anchoring at a listed activity time mirrors rule windows (which start at a finding
    ts), so window.start carries no fixed residue. A candidate is mixed if any finding
    ts falls inside it. Human-only (unflagged) candidates are preferred, about 1/3 of
    controls are mixed. Selected controls never overlap each other and never duplicate
    an existing incident id. If fewer eligible windows exist than requested, fewer
    controls are returned. With span=(start, end), only anchors inside it are candidates.
    """
    carts = sorted((e.ts, e.session_hash) for e in events
                   if e.route == RESERVE_ROUTE and e.session_hash is not None)
    cart_ts = [t for t, _ in carts]
    finding_ts = sorted(f.ts for f in findings)
    flagged_by_ts = sorted(findings, key=lambda f: f.ts)
    candidates = []
    for t in sorted(set(cart_ts)):
        if span is not None and not span[0] <= t <= span[1]:
            continue
        lo, hi = bisect.bisect_left(cart_ts, t), bisect.bisect_left(cart_ts, t + window_s)
        members = sorted({h for _, h in carts[lo:hi]})
        flo = bisect.bisect_left(finding_ts, t)
        fhi = bisect.bisect_left(finding_ts, t + window_s)
        candidates.append((t, members, [f.finding_id for f in flagged_by_ts[flo:fhi]]))
    mixed = [c for c in candidates if c[2]]
    human = [c for c in candidates if not c[2]]
    rng.shuffle(mixed)
    rng.shuffle(human)
    pool = sorted(severity)
    used_ids = {i["incident_id"] for i in existing}
    chosen: list[dict] = []
    starts: list[float] = []

    def take(candidates_, want: int) -> None:
        got = 0
        for t, members, fids in candidates_:
            if got >= want:
                return
            if any(abs(t - s) < window_s for s in starts):
                continue
            rule_id = rng.choice(pool)
            inc = _make("control", seed, rule_id, severity[rule_id], t, window_s, members,
                        max_sessions, fids)
            if inc["incident_id"] in used_ids:
                continue
            used_ids.add(inc["incident_id"])
            starts.append(t)
            chosen.append(inc)
            got += 1

    take(mixed, round(n_controls * MIXED_FRACTION))
    take(human, n_controls - len(chosen))
    take(mixed, n_controls - len(chosen))
    return chosen


def build_incidents(findings: list[Finding], events: list[Event], *, window_s: int = 300,
                    max_sessions: int = 20, controls_per_rule_incident: float = 0.5,
                    seed: int, start: float | None = None, end: float | None = None) -> list[dict]:
    """Rule incidents plus blind controls. With start/end (epoch seconds, a wall-clock span
    chosen without labels, e.g. a run's manifest times), only rule incidents whose window
    overlaps [start, end] are kept, the control count follows the kept ones, and controls are
    anchored inside the span. Rules still see every event, so findings do not depend on it."""
    if (start is None) != (end is None):
        raise ValueError("start and end go together")
    span = None
    if start is not None:
        if not (math.isfinite(start) and math.isfinite(end) and start < end):
            raise ValueError("need finite start < end")
        span = (float(start), float(end))
    rng = random.Random(seed)
    severity = {f.rule_id: f.severity for f in findings}

    incidents: list[dict] = []
    by_rule: dict[str, list[Finding]] = {}
    for f in findings:
        by_rule.setdefault(f.rule_id, []).append(f)
    for rule_id in sorted(by_rule):
        group = sorted(by_rule[rule_id], key=lambda f: (f.ts, f.finding_id))
        origin = group[0].ts
        buckets: dict[int, list[Finding]] = {}
        for f in group:
            buckets.setdefault(int((f.ts - origin) // window_s), []).append(f)
        for idx in sorted(buckets):
            fs = buckets[idx]
            incidents.append(_make("rule", seed, rule_id, severity[rule_id],
                                   origin + idx * window_s, window_s,
                                   [f.session_hash for f in fs], max_sessions,
                                   [f.finding_id for f in fs]))

    if span is not None:
        incidents = [i for i in incidents
                     if i["window"]["start"] <= span[1] and i["window"]["end"] > span[0]]
    n_controls = round(controls_per_rule_incident * len(incidents))
    if n_controls and events and severity:
        incidents.extend(_controls(findings, events, incidents, severity, n_controls,
                                   window_s, max_sessions, seed, rng, span))

    incidents.sort(key=lambda i: (i["window"]["start"], i["incident_id"]))
    ids = [i["incident_id"] for i in incidents]
    if len(set(ids)) != len(ids):
        raise ValueError("duplicate incident_id")
    return incidents


def analyst_records(incidents: list[dict]) -> list[dict]:
    """What the analyst may see: no kind, no finding_ids."""
    return [{k: i[k] for k in ANALYST_KEYS} for i in incidents]


def _dump(path: Path, data) -> None:
    path.write_bytes((json.dumps(data, indent=2, sort_keys=True) + "\n").encode())


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Group SOC findings into incidents with blind controls.")
    parser.add_argument("--raw", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--window-s", type=int, default=300)
    parser.add_argument("--max-sessions", type=int, default=20)
    parser.add_argument("--controls-per-rule-incident", type=float, default=0.5)
    parser.add_argument("--start", type=float,
                        help="epoch seconds; keep incidents whose window overlaps [start, end] "
                             "(label-free: take it from the run manifests' wall-clock times)")
    parser.add_argument("--end", type=float, help="epoch seconds; see --start")
    args = parser.parse_args(argv)
    if (args.start is None) != (args.end is None):
        parser.error("--start and --end go together")
    if args.start is not None and not (math.isfinite(args.start) and math.isfinite(args.end)
                                       and args.start < args.end):
        parser.error("--start must be < --end (finite epoch seconds)")
    if args.output.exists() and any(args.output.iterdir()):
        parser.error("output directory must be empty")
    try:
        events = load_raw(args.raw)
    except ValueError as exc:
        parser.error(str(exc))
    findings = [f for rule in RULES.values() for f in rule(events)]
    incidents = build_incidents(findings, events, window_s=args.window_s,
                                max_sessions=args.max_sessions,
                                controls_per_rule_incident=args.controls_per_rule_incident,
                                seed=args.seed, start=args.start, end=args.end)
    args.output.mkdir(parents=True, exist_ok=True)
    _dump(args.output / "incidents.json", analyst_records(incidents))
    _dump(args.output / "incident_kinds.json", {i["incident_id"]: i["kind_hidden"] for i in incidents})
    _dump(args.output / "incident_findings.json", {i["incident_id"]: i["finding_ids"] for i in incidents})
    kinds = [i["kind_hidden"] for i in incidents]
    print(json.dumps({"rule": kinds.count("rule"), "control": kinds.count("control")}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
