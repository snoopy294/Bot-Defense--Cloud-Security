"""Operator approval of analyst recommendations (human in the loop).

The agent never acts. The operator reviews each report in ``reports.jsonl`` and
approves, rejects or skips it. Every approve/reject is appended to
``decisions.jsonl``. Approved actions are RECORDED ONLY, never applied: every
actor shares one IP, so a block would also block humans.

``report_sha256`` is the sha256 of the exact report line bytes as stored in
reports.jsonl, without the trailing newline, so it is reproducible from the file:
``sed -n Np reports.jsonl | tr -d '\\n' | sha256sum``.

The decision log is append-only (opened with mode "a", never truncated).
Nothing here calls any cloud API except the identity lookup of the operator.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

ANSWERS = {"a": "approved", "approve": "approved", "r": "rejected", "reject": "rejected",
           "s": None, "skip": None}


def sanitize(text, limit: int = 2000) -> str:
    """Make untrusted text safe to print: drop control, format and separator
    characters (C0, C1, ESC, bidi overrides, newlines) and bound the length."""
    out = []
    for ch in str(text):
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Cf", "Zl", "Zp", "Cs", "Co", "Cn"):
            out.append(" " if ch in "\n\r\t" else "")
        else:
            out.append(ch)
    s = "".join(out)
    return s if len(s) <= limit else s[:limit] + "...[truncated]"


def render_report(report: dict) -> str:
    lines = []
    if report.get("failure"):
        lines.append(f"*** FAILURE REPORT: {sanitize(report['failure'], 200)} "
                     "(analyst did not produce a valid result) ***")
    lines.append(f"Incident: {sanitize(report.get('incident_id'), 200)}")
    lines.append(f"Verdict: {sanitize(report.get('verdict'), 100)}  "
                 f"Confidence: {sanitize(report.get('confidence'), 20)}")
    lines.append(f"Recommended action: {sanitize(report.get('recommended_action'), 300)}")
    lines.append("--- model-generated text below (untrusted, sanitized) ---")
    lines.append(f"Summary: {sanitize(report.get('summary'))}")
    ev = report.get("evidence")
    for e in ev if isinstance(ev, list) else []:
        if isinstance(e, dict):
            lines.append(f"  - {sanitize(e.get('request_id'), 200)}: {sanitize(e.get('why'), 500)}")
    lines.append("--- end model-generated text ---")
    return "\n".join(lines)


def _emit(text: str, stream=None) -> None:
    """Print without ever raising UnicodeEncodeError on a legacy console."""
    stream = stream or sys.stdout
    enc = getattr(stream, "encoding", None) or "utf-8"
    stream.write(text.encode(enc, errors="replace").decode(enc, errors="replace") + "\n")
    stream.flush()


def ask(report: dict) -> str:
    """Interactive prompt. Returns 'a', 'r' or 's'; re-asks on anything else;
    raises EOFError at end of input."""
    _emit("\n" + render_report(report))
    while True:
        ans = input("[a]pprove / [r]eject / [s]kip? ").strip().lower()
        if ans in ANSWERS:
            return ans[0]
        _emit("Please answer a, r or s.")


def _load_reports(reports_dir: Path) -> list[tuple[dict, str]]:
    data = (Path(reports_dir) / "reports.jsonl").read_bytes()
    out = []
    for raw in data.split(b"\n"):
        raw = raw.rstrip(b"\r")
        if not raw.strip():
            continue
        try:
            rep = json.loads(raw.decode("utf-8"))
        except (ValueError, RecursionError):
            print("warning: skipping unparsable report line", file=sys.stderr)
            continue
        if isinstance(rep, dict):
            out.append((rep, hashlib.sha256(raw).hexdigest()))
    return out


def _already_decided(path: Path) -> set[str]:
    done: set[str] = set()
    if path.exists():
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if isinstance(row, dict) and isinstance(row.get("report_sha256"), str):
                done.add(row["report_sha256"])
    return done


def _lacks_final_newline(path: Path) -> bool:
    try:
        with open(path, "rb") as f:
            f.seek(0, 2)
            if f.tell() == 0:
                return False
            f.seek(-1, 2)
            return f.read(1) != b"\n"
    except OSError:
        return False


def decide(reports_dir: Path, decisions_path: Path, *, prompt: Callable[[dict], str],
           operator: str, now: Callable[[], datetime]) -> int:
    """Ask about each undecided report; append one line per approve/reject.
    Returns the number of decisions written. Skips write nothing; EOF stops."""
    decisions_path = Path(decisions_path)
    done = _already_decided(decisions_path)
    written = 0
    needs_newline = _lacks_final_newline(decisions_path)
    for report, digest in _load_reports(Path(reports_dir)):
        if digest in done:
            continue
        try:
            ans = prompt(report)
        except EOFError:
            break
        decision = ANSWERS.get(str(ans).strip().lower())
        if decision is None:
            continue
        row = {"incident_id": report.get("incident_id"), "report_sha256": digest,
               "decision": decision, "operator": operator,
               "decided_at_utc": now().astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
        with open(decisions_path, "a", encoding="utf-8", newline="\n") as f:
            if needs_newline:
                f.write("\n")
                needs_newline = False
            f.write(json.dumps(row, sort_keys=True) + "\n")
        done.add(digest)
        written += 1
    return written


def resolve_operator(sts=None, profile: str | None = None) -> str:
    """Caller ARN from STS (optionally through a named AWS profile); 'unknown' if boto3,
    credentials or network fail."""
    try:
        if sts is None:
            import boto3  # lazy: tests and offline use never need it
            session = boto3.Session(profile_name=profile) if profile else boto3
            sts = session.client("sts")
        arn = sts.get_caller_identity()["Arn"]
        return sanitize(arn, 300) or "unknown"
    except Exception:
        return "unknown"


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Approve or reject SOC analyst recommendations.")
    p.add_argument("reports_dir", type=Path)
    p.add_argument("--decisions", type=Path, default=None,
                   help="default: <reports dir>/decisions.jsonl (append-only)")
    p.add_argument("--profile", help="AWS profile whose STS identity is recorded as the operator")
    p.add_argument("--allow-unknown-operator", action="store_true",
                   help="record decisions even when the STS identity cannot be resolved")
    args = p.parse_args(argv)
    for st in (sys.stdout, sys.stderr):
        if hasattr(st, "reconfigure"):
            st.reconfigure(errors="replace")
    operator = resolve_operator(profile=args.profile)
    if operator == "unknown":
        if not args.allow_unknown_operator:
            p.error("cannot resolve the operator from STS: pass --profile <operator profile> (or "
                    "run under Invoke-WithBotdefCredentials); --allow-unknown-operator records "
                    "'unknown' instead")
        print("warning: operator identity unresolved; decisions are recorded as 'unknown'",
              file=sys.stderr)
    dec = args.decisions or args.reports_dir / "decisions.jsonl"
    n = decide(args.reports_dir, dec, prompt=ask, operator=operator,
               now=_utcnow)
    print(f"{n} decision(s) recorded in {dec} (recorded only; nothing is applied)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
