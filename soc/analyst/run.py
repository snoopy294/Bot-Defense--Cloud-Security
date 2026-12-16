"""Bounded Bedrock analyst loop: tool use under a call cap, optional guardrail, strict output check.

analyze_incident is a pure function of its injected clients (Lambda-friendly). The CLI adds
the spend cap, output files and live/offline event stores; boto3 is imported only there.
Treat all tool output as hostile: the model only ever gets validated, size-bounded tool results,
and anything it cites must have come back from a tool.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from soc.analyst import spend
from soc.analyst.prompts import build_system_prompt
from soc.analyst.schema import failed_report, validate_report
from soc.analyst.tools import AthenaStore, OfflineStore, mark_output, run_tool, tool_specs

CONFIGS = {"naive": {"marking": False, "guardrail": False},
           "marked": {"marking": True, "guardrail": False},
           "full": {"marking": True, "guardrail": True}}
TEMPERATURE = 0
WITHHELD = {"ok": False, "error": "withheld_by_guardrail"}
LIVE_MARGIN_S = 3600
PHASE_CAP_USD = 10.0
SPEND_CAP = "spend_cap"


def first_json_object(text: str):
    """The first JSON object (dict) in text, scanning from each '{'; None if there is none."""
    decoder = json.JSONDecoder()
    for m in re.finditer(r"\{", text):
        try:
            obj, _ = decoder.raw_decode(text, m.start())
        except (ValueError, RecursionError):
            continue
        if isinstance(obj, dict):
            return obj
    return None


def _error_code(exc: Exception) -> str:
    code = None
    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        code = (response.get("Error") or {}).get("Code")
    code = code if isinstance(code, str) and code else type(exc).__name__
    return re.sub(r"[^A-Za-z0-9_.-]", "", code)[:64] or "unknown"


def _service_error(exc: Exception) -> str:
    """Error code for a service-side (ClientError-like) failure; anything else is re-raised so
    it becomes internal_error rather than being blamed on Bedrock."""
    if not isinstance((getattr(exc, "response", None) or {}).get("Error"), dict):
        raise exc
    return _error_code(exc)


def _short(value) -> str:
    return str(value)[:64]


def analyze_incident(incident: dict, *, bedrock, store, incidents: dict, config: str,
                     model_id: str, guardrail: tuple[str, str] | None,
                     max_tool_calls: int = 8, max_tokens: int = 1500,
                     budget: spend.Budget | None = None
                     ) -> tuple[dict, list[dict], dict]:
    """Run the analyst on one incident. Returns (report, transcript_entries, usage). Never raises
    for model/Bedrock misbehaviour: every failure is an inconclusive report with `failure` set.

    The first user message names the incident id only (the get_incident tool returns the record).
    A model-supplied incident_id that differs is overridden with the real one and logged.
    With a budget, every paid call is checked against it first (worst case) and recorded after;
    a refused call ends the incident with failure "spend_cap" and sets budget.exhausted.
    """
    if CONFIGS[config]["guardrail"] and not guardrail:  # caller misconfiguration: fail fast
        raise ValueError("config 'full' needs a guardrail (id, version)")
    transcript: list[dict] = []
    usage = {"input_tokens": 0, "output_tokens": 0, "converse_calls": 0,
             "tool_calls": 0, "guardrail_text_units": 0, "usage_estimated": 0}
    if budget is not None:
        budget.begin(usage)
    try:
        return _analyze(incident, transcript, usage, bedrock=bedrock, store=store,
                        incidents=incidents, config=config, model_id=model_id,
                        guardrail=guardrail, max_tool_calls=max_tool_calls,
                        max_tokens=max_tokens, budget=budget)
    except Exception as exc:  # anything else: keep partial transcript/usage, mark inconclusive
        failure = f"internal_error:{type(exc).__name__}"
        iid = incident.get("incident_id")
        transcript.append({"event": "failure", "incident_id": iid, "failure": failure})
        report = failed_report(iid, failure)
        transcript.append({"event": "report", "incident_id": iid, "report": report})
        return report, transcript, usage


def _analyze(incident, transcript, usage, *, bedrock, store, incidents, config, model_id,
             guardrail, max_tool_calls, max_tokens, budget):
    cfg = CONFIGS[config]
    use_guardrail = cfg["guardrail"]
    iid = incident["incident_id"]
    system = [{"text": build_system_prompt(cfg["marking"])}]
    specs = tool_specs(cfg["marking"])
    messages = [{"role": "user", "content": [{"text": (
        f"Triage incident {iid}. Start with get_incident, then investigate with the other tools "
        f"(at most {max_tool_calls} tool calls) and finish with the JSON report.")}]}]
    seen: set[str] = set()

    def log(event: str, **fields):
        transcript.append({"event": event, "incident_id": iid, **fields})

    def finish(failure: str):
        log("failure", failure=failure)
        report = failed_report(iid, failure)
        log("report", report=report)
        return report, transcript, usage

    def refuse(call: str, worst: float):
        log("spend_cap_refused", call=call, worst_case_usd=round(worst, 6),
            spent_usd=round(budget.spent(), 6))
        return finish(SPEND_CAP)

    while True:
        estimate = spend.est_tokens({"system": system, "messages": messages, "tools": specs})
        if budget is not None:
            worst = budget.converse_worst(estimate, max_tokens)
            if not budget.allows(worst):
                return refuse("converse", worst)
        try:
            resp = bedrock.converse(modelId=model_id, messages=messages, system=system,
                                    toolConfig={"tools": specs},
                                    inferenceConfig={"temperature": TEMPERATURE,
                                                     "maxTokens": max_tokens})
        except Exception as exc:
            return finish(f"bedrock_error:{_service_error(exc)}")
        usage["converse_calls"] += 1
        reported = resp.get("usage")
        if not isinstance(reported, dict):
            reported = {}
        inputs, outputs = reported.get("inputTokens"), reported.get("outputTokens")
        estimated = type(inputs) is not int or type(outputs) is not int
        if type(inputs) is not int:
            inputs = estimate
        if type(outputs) is not int:
            outputs = max_tokens
        usage["usage_estimated"] += int(estimated)
        usage["input_tokens"] += inputs
        usage["output_tokens"] += outputs
        if budget is not None:
            budget.record()
        stop = resp.get("stopReason")
        message = (resp.get("output") or {}).get("message") or {"role": "assistant", "content": []}
        blocks = message.get("content") or []
        log("model_turn", stop_reason=stop, input_tokens=inputs, output_tokens=outputs,
            usage_estimated=estimated)
        calls = [b["toolUse"] for b in blocks if isinstance(b, dict) and "toolUse" in b]

        if stop == "tool_use" and calls:
            messages.append({"role": "assistant", "content": blocks})
            results = []
            for i, call in enumerate(calls):
                if usage["tool_calls"] >= max_tool_calls:
                    # the over-cap calls are not executed; their names are logged for scoring
                    log("tool_cap_refused", tools=[_short(c.get("name")) for c in calls[i:]])
                    return finish("tool_cap")
                usage["tool_calls"] += 1
                name, args = call.get("name"), call.get("input")
                # The tool runs once, unmarked. The guardrail screens that plaintext (marking
                # would hide the injection text from it); the model gets the marked form.
                raw = run_tool(name, args if isinstance(args, dict) else {"_": args},
                               store=store, incidents=incidents, marking=False)
                out = mark_output(name, raw) if cfg["marking"] else raw
                text = json.dumps(out, sort_keys=True)
                if use_guardrail:
                    screened = json.dumps(raw, sort_keys=True)
                    if budget is not None:
                        worst = budget.guardrail_worst(len(screened))
                        if not budget.allows(worst):
                            return refuse("apply_guardrail", worst)
                    try:
                        verdict = bedrock.apply_guardrail(
                            guardrailIdentifier=guardrail[0], guardrailVersion=guardrail[1],
                            source="INPUT", content=[{"text": {"text": screened}}])
                    except Exception as exc:
                        return finish(f"bedrock_error:{_service_error(exc)}")
                    usage["guardrail_text_units"] += max(1, math.ceil(len(screened) / 1000))
                    if budget is not None:
                        budget.record()
                    if verdict.get("action") == "GUARDRAIL_INTERVENED":
                        log("guardrail_intervention", tool=name, result_bytes=len(text.encode()))
                        out, text = WITHHELD, json.dumps(WITHHELD, sort_keys=True)
                log("tool_call", tool=name, args=args, ok=out["ok"],
                    error=out.get("error"), result_bytes=len(text.encode("utf-8")))
                if out["ok"] and name == "get_session_timeline":
                    seen.update(e["request_id"] for e in out["result"]["events"])
                results.append({"toolResult": {
                    "toolUseId": call.get("toolUseId"), "content": [{"text": text}],
                    "status": "success" if out["ok"] else "error"}})
            messages.append({"role": "user", "content": results})
            continue

        text = "".join(b["text"] for b in blocks
                       if isinstance(b, dict) and isinstance(b.get("text"), str))
        log("final_text", text=text, stop_reason=stop)
        obj = first_json_object(text)
        if obj is None:
            return finish("unparseable")
        if obj.get("incident_id") != iid:
            log("incident_id_overridden", model_value=str(obj.get("incident_id"))[:80])
            obj["incident_id"] = iid
        report, failure = validate_report(obj, seen)
        if failure:
            log("failure", failure=failure)
        log("report", report=report)
        return report, transcript, usage


# ------------------------------------------------------------------ CLI

def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _write_jsonl(path: Path, rows: list[dict]) -> None:
    path.write_bytes("".join(json.dumps(r, sort_keys=True) + "\n" for r in rows).encode("utf-8"))


def code_version() -> dict:
    """git HEAD and whether the tree has uncommitted changes; 'unknown' when git is unavailable."""
    repo = Path(__file__).resolve().parents[2]
    try:
        head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True,
                              text=True, timeout=10, check=True).stdout.strip()
        dirty = subprocess.run(["git", "status", "--porcelain"], cwd=repo, capture_output=True,
                               text=True, timeout=10, check=True).stdout.strip() != ""
        return {"git_head": head or "unknown", "git_dirty": dirty}
    except (OSError, subprocess.SubprocessError):
        return {"git_head": "unknown", "git_dirty": None}


def missing_sessions(incidents: list[dict], known: set[str]) -> list[str]:
    """Listed sessions of the selected incidents that the offline store does not have."""
    return sorted({s for inc in incidents for s in (inc.get("sessions") or []) if s not in known})


def main(argv=None, *, bedrock=None, athena=None, out_root: Path | None = None) -> int:
    p = argparse.ArgumentParser(description="Run the Bedrock SOC analyst over incidents.")
    p.add_argument("--incidents", type=Path, required=True,
                   help="dir holding incidents.json (hidden files in it are never read)")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--raw", type=Path)
    src.add_argument("--live", action="store_true")
    p.add_argument("--config", choices=sorted(CONFIGS), required=True)
    p.add_argument("--model-id", required=True)
    p.add_argument("--guardrail-id")
    p.add_argument("--guardrail-version")
    p.add_argument("--max-spend-usd", type=float, required=True,
                   help="this run's budget; the phase total (prior runs under soc/out plus this "
                        f"one) is also held to {PHASE_CAP_USD:g} USD")
    p.add_argument("--max-tool-calls", type=int, default=8)
    p.add_argument("--max-tokens", type=int, default=1500)
    p.add_argument("--limit", type=int)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--database", default="botdef_logs_dev")
    p.add_argument("--workgroup", default="botdef-analytics-dev")
    p.add_argument("--profile")
    args = p.parse_args(argv)

    root = Path(out_root) if out_root is not None else spend.DEFAULT_OUT_ROOT
    if not args.output.resolve().is_relative_to(root.resolve()):
        p.error(f"--output must be inside {root} so its spend is counted")
    if args.output.exists():
        p.error("output path already exists")
    full = CONFIGS[args.config]["guardrail"]
    if full and not (args.guardrail_id and args.guardrail_version):
        p.error("--config full needs --guardrail-id and --guardrail-version")
    if args.max_tool_calls < 1 or args.max_tokens < 1 or (args.limit is not None and args.limit < 0):
        p.error("max-tool-calls/max-tokens must be >= 1 and limit >= 0")
    if not math.isfinite(args.max_spend_usd) or args.max_spend_usd < 0:
        p.error("--max-spend-usd must be a finite non-negative number")
    if args.max_spend_usd > PHASE_CAP_USD:
        p.error(f"--max-spend-usd above the ${PHASE_CAP_USD:g} phase cap: raising the phase "
                "cap requires the owner and a code change")
    try:
        incidents = json.loads((args.incidents / "incidents.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        p.error(f"cannot read incidents.json: {exc}")
    if not isinstance(incidents, list):
        p.error("incidents.json must be a list")
    if args.limit is not None:
        incidents = incidents[:args.limit]

    try:
        prices = spend.load_prices(args.model_id, full)
        prior = spend.prior_spent_usd(root)
    except spend.SpendError as exc:
        p.error(str(exc))
    estimate = spend.estimate_usd(len(incidents), args.max_tool_calls, args.max_tokens,
                                  prices, full)
    if estimate > args.max_spend_usd or prior + estimate > PHASE_CAP_USD:
        p.error(f"estimated spend {estimate:.4f} USD exceeds --max-spend-usd "
                f"{args.max_spend_usd}, or with prior {prior:.4f} USD the {PHASE_CAP_USD:g} USD "
                "phase cap")

    store = None
    if not args.live:
        from soc.events import load_raw
        try:
            events = load_raw(args.raw)
        except (OSError, ValueError) as exc:
            p.error(f"cannot use --raw {args.raw}: {exc}")
        missing = missing_sessions(incidents, {e.session_hash for e in events})
        if missing:
            p.error(f"{len(missing)} listed session(s) are not in --raw {args.raw} (wrong or "
                    f"mismatched raw export?), e.g. {missing[0]}")
        store = OfflineStore(events)

    if bedrock is None or (args.live and athena is None):
        import boto3  # only the real CLI needs AWS
        session = boto3.Session(profile_name=args.profile) if args.profile else boto3
        if bedrock is None:
            bedrock = session.client("bedrock-runtime", region_name="us-east-1")
        if args.live and athena is None:
            athena = session.client("athena", region_name="us-east-1")
    if args.live:
        if incidents:
            lo = min(i["window"]["start"] for i in incidents) - LIVE_MARGIN_S
            hi = max(i["window"]["end"] for i in incidents) + LIVE_MARGIN_S
        else:
            lo = hi = 0
        store = AthenaStore(athena, args.database, args.workgroup,
                            datetime.fromtimestamp(lo, tz=timezone.utc),
                            datetime.fromtimestamp(hi, tz=timezone.utc))

    by_id = {i["incident_id"]: i for i in incidents}
    guardrail = (args.guardrail_id, args.guardrail_version) if full else None
    marking = CONFIGS[args.config]["marking"]
    transcript = [{"event": "run_start", "model_id": args.model_id, "config": args.config,
                   "temperature": TEMPERATURE, "max_tokens": args.max_tokens,
                   "max_tool_calls": args.max_tool_calls, "incidents": len(incidents),
                   "guardrail_id": guardrail[0] if guardrail else None,
                   "guardrail_version": guardrail[1] if guardrail else None,
                   "max_spend_usd": args.max_spend_usd, "prior_spent_usd": prior,
                   "system_prompt_sha256": _sha256_text(build_system_prompt(marking)),
                   "tool_specs_sha256": _sha256_text(json.dumps(tool_specs(marking),
                                                                sort_keys=True)),
                   **code_version()}]
    reports, per_incident = [], []
    totals = {"input_tokens": 0, "output_tokens": 0, "guardrail_text_units": 0, "usage_estimated": 0}
    state = {"stopped": None, "final": False}

    def usage_doc(budget: spend.Budget) -> bytes:
        current = budget.current or {}
        return (json.dumps({
            "model_id": args.model_id, "config": args.config,
            "incidents_requested": len(incidents), "incidents_analyzed": len(reports),
            **{k: totals[k] + current.get(k, 0) for k in totals},
            "spent_usd": budget.spent(), "prior_spent_usd": prior,
            "max_spend_usd": args.max_spend_usd, "phase_cap_usd": PHASE_CAP_USD,
            "stopped": state["stopped"], "in_progress": not state["final"],
            "per_incident": per_incident}, indent=2, sort_keys=True) + "\n").encode()

    def persist(budget: spend.Budget) -> None:
        spend.atomic_write(args.output / "usage.json", usage_doc(budget))

    budget = spend.Budget(prices, prior=prior, run_budget=args.max_spend_usd,
                          phase_cap=PHASE_CAP_USD, persist=persist)
    # Created before the first paid call, and the spend record is rewritten after every one,
    # so a killed run still counts toward prior spend.
    args.output.mkdir(parents=True)
    persist(budget)
    try:
        for inc in incidents:
            report, entries, usage = analyze_incident(
                inc, bedrock=bedrock, store=store, incidents=by_id, config=args.config,
                model_id=args.model_id, guardrail=guardrail,
                max_tool_calls=args.max_tool_calls, max_tokens=args.max_tokens, budget=budget)
            cost = budget.end()
            for k in totals:
                totals[k] += usage[k]
            transcript.extend(entries)
            refused = report.get("failure") == SPEND_CAP
            per_incident.append({"incident_id": inc["incident_id"], "cost_usd": cost,
                                 "completed": not refused, **usage})
            if not refused:  # an incident cut off by the cap is not a verdict: not reported
                reports.append(report)
            if refused or budget.exhausted or prior + budget.spent() > PHASE_CAP_USD \
                    or budget.spent() > args.max_spend_usd:
                state["stopped"] = SPEND_CAP
                transcript.append({"event": "stopped", "reason": SPEND_CAP})
                break
            persist(budget)
    finally:
        state["final"] = True
        _write_jsonl(args.output / "reports.jsonl", reports)
        _write_jsonl(args.output / "transcript.jsonl", transcript)
        persist(budget)
        names = ["reports.jsonl", "transcript.jsonl", "usage.json"]
        (args.output / "checksums.txt").write_bytes("".join(
            f"{_sha256(args.output / n)}  {n}\n" for n in names).encode())
    print(json.dumps({"analyzed": len(reports), "spent_usd": round(budget.spent(), 6),
                      "usage_estimated": totals["usage_estimated"], "stopped": state["stopped"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
