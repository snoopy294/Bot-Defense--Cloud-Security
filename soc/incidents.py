"""Group rule findings into incidents and add blind control incidents.

Labels, strategies and actor IDs never reach this module. Controls are windows of
reserving sessions (mostly human-only, some mixed) rendered exactly like rule
incidents. The analyst-facing record has no kind and no finding_ids: a control has
no real findings, so any finding_ids field would give it away. The kind and the
real finding IDs go to separate hidden files for the evaluator.
"""
from __future__ import annotations

import argparse
import hashlib
import json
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


def _reserving_by_window(events: list[Event], origin: float, window_s: int) -> dict[int, set[str]]:
    buckets: dict[int, set[str]] = {}
    reserving = {h for h, evs in sessions(events).items()
                 if any(e.route == RESERVE_ROUTE for e in evs)}
    for e in events:
        if e.route == RESERVE_ROUTE and e.session_hash in reserving:
            buckets.setdefault(int((e.ts - origin) // window_s), set()).add(e.session_hash)
    return buckets


def build_incidents(findings: list[Finding], events: list[Event], *, window_s: int = 300,
                    max_sessions: int = 20, controls_per_rule_incident: float = 0.5,
                    seed: int) -> list[dict]:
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

    n_controls = round(controls_per_rule_incident * len(incidents))
    if n_controls and events and severity:
        origin = min(e.ts for e in events)
        flagged: dict[int, list[Finding]] = {}
        for f in findings:
            flagged.setdefault(int((f.ts - origin) // window_s), []).append(f)
        buckets = _reserving_by_window(events, origin, window_s)
        human = sorted(i for i in buckets if i not in flagged)
        mixed = sorted(i for i in buckets if i in flagged)
        n_mixed = min(len(mixed), round(n_controls * MIXED_FRACTION))
        picks = rng.sample(mixed, n_mixed)
        n_human = min(len(human), n_controls - n_mixed)
        picks += rng.sample(human, n_human)
        spare = [i for i in mixed if i not in picks]
        picks += rng.sample(spare, min(len(spare), n_controls - len(picks)))
        pool = sorted(severity)
        for idx in sorted(picks):
            rule_id = rng.choice(pool)
            incidents.append(_make("control", seed, rule_id, severity[rule_id],
                                   origin + idx * window_s, window_s, list(buckets[idx]),
                                   max_sessions, [f.finding_id for f in flagged.get(idx, [])]))

    incidents.sort(key=lambda i: (i["window"]["start"], i["incident_id"]))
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
    args = parser.parse_args(argv)
    if args.output.exists() and any(args.output.iterdir()):
        parser.error("output directory must be empty")
    events = load_raw(args.raw)
    findings = [f for rule in RULES.values() for f in rule(events)]
    incidents = build_incidents(findings, events, window_s=args.window_s,
                                max_sessions=args.max_sessions,
                                controls_per_rule_incident=args.controls_per_rule_incident,
                                seed=args.seed)
    args.output.mkdir(parents=True, exist_ok=True)
    _dump(args.output / "incidents.json", analyst_records(incidents))
    _dump(args.output / "incident_kinds.json", {i["incident_id"]: i["kind_hidden"] for i in incidents})
    _dump(args.output / "incident_findings.json", {i["incident_id"]: i["finding_ids"] for i in incidents})
    kinds = [i["kind_hidden"] for i in incidents]
    print(json.dumps({"rule": kinds.count("rule"), "control": kinds.count("control")}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
