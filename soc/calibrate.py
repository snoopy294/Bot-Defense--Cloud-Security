"""Calibrate D2 parameters on one labeled day. A scoring tool, not a rule: it reads truth."""
from __future__ import annotations

import argparse
import itertools
import json
from pathlib import Path

from soc.evaluate import load_truth, score_rules
from soc.events import Event, load_raw
from soc.rules.fresh_session_burst import RULE_ID, fresh_session_burst

DEFAULT_GRID = {"max_age_s": [5, 10, 20, 40], "window_s": [60, 120, 300],
                "min_sessions": [2, 3, 4, 6]}


def calibrate(events: list[Event], truth: dict, grid: dict | None = None) -> dict:
    """Score every grid point; choose the highest cycling recall with zero human FPs.

    Returns {"separable": True, "chosen": point, "grid": [...]} or, when every point
    flags a human, {"separable": False, "most_conservative": point, "grid": [...]}.
    Missing labels or zero recall at all safe points yield an insufficient reason.
    """
    grid = grid or DEFAULT_GRID
    points = []
    for age, window, minimum in itertools.product(grid["max_age_s"], grid["window_s"],
                                                  grid["min_sessions"]):
        findings = fresh_session_burst(events, max_age_s=age, window_s=window, min_sessions=minimum)
        score = score_rules(findings, events, truth)[RULE_ID]
        rc, hf = score["recall_cycling"], score["human_fpr"]
        points.append({"max_age_s": age, "window_s": window, "min_sessions": minimum,
                       "recall_cycling": rc["rate"], "recall_successes": rc["successes"],
                       "recall_n": rc["n"], "human_fp": hf["successes"], "human_n": hf["n"],
                       "by_level": score["by_level"]})
    safe = [p for p in points if p["human_fp"] == 0]
    if not points[0]["human_n"]:
        return {"separable": False, "insufficient": "no_labeled_humans", "grid": points}
    if not points[0]["recall_n"]:
        return {"separable": False, "insufficient": "no_labeled_cycling", "grid": points}
    if safe:
        if not any(p["recall_successes"] for p in safe):
            return {"separable": False, "insufficient": "zero_recall", "grid": points}
        chosen = max(safe, key=lambda p: (p["recall_successes"], -p["max_age_s"],
                                          p["min_sessions"], -p["window_s"]))
        return {"separable": True, "chosen": chosen, "grid": points}
    conservative = min(points, key=lambda p: (p["human_fp"], p["max_age_s"], -p["min_sessions"],
                                              p["window_s"]))
    return {"separable": False, "most_conservative": conservative, "grid": points}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--raw", type=Path, required=True)
    parser.add_argument("--joins", type=Path, nargs="+", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.output.exists() and any(args.output.iterdir()):
        parser.error("output directory must be empty")
    try:
        events = load_raw(args.raw)
    except ValueError as exc:
        parser.error(str(exc))
    result = calibrate(events, load_truth(args.joins))
    result.update(raw=str(args.raw), joins=[str(j) for j in args.joins])
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "calibration.json").write_bytes(
        (json.dumps(result, indent=2, sort_keys=True) + "\n").encode())
    if "insufficient" in result:
        print(result["insufficient"])
        return 1
    pick = result.get("chosen") or result["most_conservative"]
    print(json.dumps({"separable": result["separable"], "point": pick}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
