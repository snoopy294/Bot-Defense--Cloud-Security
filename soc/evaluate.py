"""Score SOC rules against joined ground truth.

This is the only SOC module that reads experiment labels. Rules and events never
see them: truth is applied here, after findings exist.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from experiment.summarize import load_join, wilson
from soc.events import Event, load_raw, sessions
from soc.rules import RULES, Finding

CYCLING_MIN_LEVEL = 3
LEVELS = range(6)


def load_truth(join_dirs: list[Path]) -> dict[str, dict]:
    """Map server_session -> {"label", "level"}; a session with two labels is an error."""
    truth: dict[str, dict] = {}
    for directory in join_dirs:
        _, rows = load_join(Path(directory))
        for row in rows:
            session = row.get("server_session")
            if not session:
                continue
            entry = {"label": row["label"], "level": row.get("level")}
            if truth.setdefault(session, entry)["label"] != entry["label"]:
                raise ValueError(f"session {session} has conflicting labels")
    return truth


def _rate(successes: int, n: int) -> dict:
    ci = wilson(successes, n)
    return {"successes": successes, "n": n, "rate": successes / n if n else None,
            "ci95": list(ci) if ci else None}


def score_rules(findings: list[Finding], events: list[Event], truth: dict) -> dict[str, dict]:
    reserving = {s for s, evs in sessions(events).items() if any(e.route == "POST /cart" for e in evs)}
    result: dict[str, dict] = {}
    for rule_id in sorted({f.rule_id for f in findings} | set(RULES)):
        flagged = {f.session_hash for f in findings if f.rule_id == rule_id}
        unlabeled = sum(1 for f in findings if f.rule_id == rule_id and f.session_hash not in truth)
        cycling = [s for s in reserving if truth.get(s, {}).get("label") == "bot"
                   and (truth[s]["level"] or 0) >= CYCLING_MIN_LEVEL]
        humans = [s for s in reserving if truth.get(s, {}).get("label") == "human"]
        by_level = {}
        for level in LEVELS:
            at_level = [s for s in reserving if truth.get(s, {}).get("label") == "bot"
                        and truth[s]["level"] == level]
            by_level[str(level)] = {"flagged": sum(s in flagged for s in at_level), "total": len(at_level)}
        result[rule_id] = {
            "recall_cycling": _rate(sum(s in flagged for s in cycling), len(cycling)),
            "human_fpr": _rate(sum(s in flagged for s in humans), len(humans)),
            "by_level": by_level,
            "unlabeled_findings": unlabeled,
        }
    return result


def _pct(rate: dict) -> str:
    if rate["rate"] is None:
        return "n/a"
    lo, hi = rate["ci95"]
    return f"{rate['successes']}/{rate['n']} = {rate['rate']:.0%} (95% CI {lo:.0%}-{hi:.0%})"


def render_markdown(report: dict) -> str:
    lines = ["# Rule scoring", ""]
    for rule_id, r in report["rules"].items():
        lines += [f"## {rule_id}", "",
                  f"- Recall, cycling bots (L{CYCLING_MIN_LEVEL}+): {_pct(r['recall_cycling'])}",
                  f"- Human false-positive rate: {_pct(r['human_fpr'])}",
                  f"- Findings on unlabeled sessions (not scored): {r['unlabeled_findings']}", "",
                  "| Level | Flagged | Reserving sessions |", "|---|---|---|"]
        lines += [f"| L{lv} | {c['flagged']} | {c['total']} |" for lv, c in r["by_level"].items()]
        lines.append("")
    return "\n".join(lines)


def _rules(args, parser) -> int:
    if args.output.exists() and any(args.output.iterdir()):
        parser.error("output directory must be empty")
    events = load_raw(args.raw)
    findings = [f for rule in RULES.values() for f in rule(events)]
    report = {"rules": score_rules(findings, events, load_truth(args.joins)),
              "raw": str(args.raw), "joins": [str(j) for j in args.joins]}
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "rules.json").write_bytes((json.dumps(report, indent=2, sort_keys=True) + "\n").encode())
    markdown = render_markdown(report)
    (args.output / "rules.md").write_bytes(markdown.encode("utf-8"))
    print(markdown)
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    rules = sub.add_parser("rules", help="score detection rules against ground truth")
    rules.add_argument("--raw", type=Path, required=True)
    rules.add_argument("--joins", type=Path, nargs="+", required=True)
    rules.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    return _rules(args, rules)


if __name__ == "__main__":
    raise SystemExit(main())
