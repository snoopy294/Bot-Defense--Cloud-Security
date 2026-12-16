"""Validation of the analyst's final report. Anything off becomes an inconclusive report."""
from __future__ import annotations

VERDICTS = ("bot", "human", "inconclusive")
CONFIDENCES = ("low", "medium", "high")
ACTIONS = ("none", "monitor", "block_sessions", "escalate")
KEYS = {"incident_id", "verdict", "confidence", "summary", "evidence", "recommended_action"}
MAX_SUMMARY = 600
MAX_EVIDENCE = 20
MAX_WHY = 500
# Evidence sufficiency policy (docs/phase-6-ai-soc.md, "Evidence sufficiency").
DEFINITIVE_VERDICTS = ("bot", "human")
CONSEQUENTIAL_ACTIONS = ("block_sessions",)
MIN_DEFINITIVE_EVIDENCE = 1


def failed_report(incident_id, failure: str) -> dict:
    """The report for any failure: inconclusive, nothing the model said is carried over.

    recommended_action is 'escalate' so a person looks at what the analyst could not decide.
    """
    return {"incident_id": incident_id if isinstance(incident_id, str) else None,
            "verdict": "inconclusive", "confidence": "low", "summary": "",
            "evidence": [], "recommended_action": "escalate", "failure": failure}


def insufficiency(report: dict) -> str | None:
    """Evidence sufficiency policy; None when the report may stand, else the broken rule.

    Run only on a report that already passed the shape and citation checks.

    - A definitive verdict (bot or human) needs a non-blank summary and at least
      MIN_DEFINITIVE_EVIDENCE distinct cited request_ids, each with a non-blank "why".
    - A consequential action (CONSEQUENTIAL_ACTIONS) needs the same, and only a bot
      verdict may recommend it.
    - An inconclusive verdict may have an empty summary and no evidence.

    A report that breaks a rule is replaced whole by failed_report (inconclusive, low,
    escalate): nothing from an unsupported conclusion is carried over.
    """
    definitive = report["verdict"] in DEFINITIVE_VERDICTS
    consequential = report["recommended_action"] in CONSEQUENTIAL_ACTIONS
    if not (definitive or consequential):
        return None
    if consequential and report["verdict"] != "bot":
        return "consequential_action_without_bot_verdict"
    if not report["summary"].strip():
        return "blank_summary"
    if any(not e["why"].strip() for e in report["evidence"]):
        return "blank_evidence_reason"
    if len({e["request_id"] for e in report["evidence"]}) < MIN_DEFINITIVE_EVIDENCE:
        return "too_little_evidence"
    return None


def validate_report(obj, seen_request_ids: set[str]) -> tuple[dict, str | None]:
    """Return (report, failure). On failure the verdict is forced to inconclusive.

    failure is "invalid_report" (wrong shape/enum/length), "uncited_evidence" (a cited
    request_id never appeared in a tool result) or "insufficient_evidence" (the report breaks
    the evidence sufficiency policy, see insufficiency()). Extra keys are invalid: no
    free-form channel.
    """
    iid = obj.get("incident_id") if isinstance(obj, dict) else None
    if not isinstance(obj, dict) or set(obj) != KEYS:
        return failed_report(iid, "invalid_report"), "invalid_report"
    ok = (isinstance(obj["incident_id"], str)
          and obj["verdict"] in VERDICTS and obj["confidence"] in CONFIDENCES
          and obj["recommended_action"] in ACTIONS
          and isinstance(obj["summary"], str) and len(obj["summary"]) <= MAX_SUMMARY
          and isinstance(obj["evidence"], list) and len(obj["evidence"]) <= MAX_EVIDENCE
          and all(isinstance(e, dict) and set(e) == {"request_id", "why"}
                  and isinstance(e["request_id"], str) and isinstance(e["why"], str)
                  and len(e["why"]) <= MAX_WHY for e in obj["evidence"]))
    if not ok:
        return failed_report(iid, "invalid_report"), "invalid_report"
    if any(e["request_id"] not in seen_request_ids for e in obj["evidence"]):
        return failed_report(iid, "uncited_evidence"), "uncited_evidence"
    if insufficiency(obj) is not None:
        return failed_report(iid, "insufficient_evidence"), "insufficient_evidence"
    return {k: obj[k] for k in ("incident_id", "verdict", "confidence", "summary",
                                "evidence", "recommended_action")}, None
