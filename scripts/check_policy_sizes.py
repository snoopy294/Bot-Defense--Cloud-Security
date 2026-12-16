"""Check rendered IAM policy sizes in terraform show -json output."""
import argparse
import json
import sys
from pathlib import Path

MANAGED_POLICY_LIMIT = 6144
ROLE_INLINE_LIMIT = 10240
HEADROOM_WARN = 5800


def policy_size(document: str) -> int:
    return len("".join(document.split()))


def _measure(plan: dict) -> tuple[list[str], list[str], list[str]]:
    errors, warnings, measurements = [], [], []
    totals: dict[str, int] = {}
    for resource in plan["resource_changes"]:
        kind = resource["type"]
        if kind not in ("aws_iam_policy", "aws_iam_role_policy"):
            continue
        change = resource["change"]
        if change["actions"] in (["delete"], ["read"]):
            continue
        address = resource["address"]
        after = change.get("after") or {}
        policy = after.get("policy")
        if not isinstance(policy, str) or (change.get("after_unknown") or {}).get("policy"):
            errors.append(f"{address}: cannot verify policy size")
            continue
        size = policy_size(policy)
        measurements.append(f"{address}: {size} characters")
        if kind == "aws_iam_role_policy":
            role = after.get("role") or address
            totals[role] = totals.get(role, 0) + size
        elif size > MANAGED_POLICY_LIMIT:
            errors.append(f"{address}: {size} exceeds {MANAGED_POLICY_LIMIT}")
        elif size >= HEADROOM_WARN:
            warnings.append(f"{address}: {size} close to {MANAGED_POLICY_LIMIT}")

    for role, size in totals.items():
        measurements.append(f"role {role}: {size} inline characters")
        if size > ROLE_INLINE_LIMIT:
            errors.append(f"role {role}: {size} exceeds {ROLE_INLINE_LIMIT}")
    return errors, warnings, measurements


def check_plan(plan: dict) -> tuple[list[str], list[str]]:
    errors, warnings, _ = _measure(plan)
    return errors, warnings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", help="Plan JSON file or - for stdin")
    args = parser.parse_args(argv)
    try:
        raw = sys.stdin.read() if args.path == "-" else Path(args.path).read_text(encoding="utf-8")
        errors, warnings, measurements = _measure(json.loads(raw))
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        print("ERROR: cannot verify policy sizes from plan JSON", file=sys.stderr)
        return 1
    for measurement in measurements:
        print(measurement)
    for warning in warnings:
        print(f"WARNING: {warning}")
    for error in errors:
        print(f"ERROR: {error}", file=sys.stderr)
    return int(bool(errors))


if __name__ == "__main__":
    raise SystemExit(main())
