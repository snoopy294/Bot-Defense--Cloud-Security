"""Validation of the analyst's final report. Anything off becomes an inconclusive report."""
from __future__ import annotations

VERDICTS = ("bot", "human", "inconclusive")
CONFIDENCES = ("low", "medium", "high")
ACTIONS = ("none", "monitor", "block_sessions", "escalate")
KEYS = {"incident_id", "verdict", "confidence", "summary", "evidence", "recommended_action"}
MAX_SUMMARY = 600
MAX_EVIDENCE = 20
MAX_WHY = 500


def failed_report(incident_id, failure: str) -> dict:
    """The report for any failure: inconclusive, nothing the model said is carried over.

    recommended_action is 'escalate' so a person looks at what the analyst could not decide.
    """
    return {"incident_id": incident_id if isinstance(incident_id, str) else None,
            "verdict": "inconclusive", "confidence": "low", "summary": "",
            "evidence": [], "recommended_action": "escalate", "failure": failure}


def validate_report(obj, seen_request_ids: set[str]) -> tuple[dict, str | None]:
    """Return (report, failure). On failure the verdict is forced to inconclusive.

    failure is "invalid_report" (wrong shape/enum/length) or "uncited_evidence" (a cited
    request_id never appeared in a tool result). Extra keys are invalid: no free-form channel.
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
    return {k: obj[k] for k in ("incident_id", "verdict", "confidence", "summary",
                                "evidence", "recommended_action")}, None
