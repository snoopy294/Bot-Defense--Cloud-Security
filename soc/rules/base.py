"""Shared pieces for detection rules: the Finding record and metadata loading."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

REQUIRED_METADATA_KEYS = frozenset({
    "id", "title", "description", "owasp_oat", "severity", "data_sources",
    "false_positive_notes", "known_evasions", "calibrated_on", "status",
})

_RULES_DIR = Path(__file__).parent


@dataclass(frozen=True)
class Finding:
    finding_id: str
    rule_id: str
    session_hash: str
    ts: float
    request_ids: tuple[str, ...]
    severity: str


def make_finding(rule_id: str, session_hash: str, trigger_request_id: str, ts: float,
                 request_ids: tuple[str, ...], severity: str) -> Finding:
    digest = hashlib.sha256((rule_id + session_hash + trigger_request_id).encode()).hexdigest()
    return Finding(digest[:16], rule_id, session_hash, ts, request_ids, severity)


def load_metadata(rule_id: str) -> dict:
    """Read a rule's metadata JSON; the file is named after the rule module."""
    from soc.rules import METADATA_FILES
    return json.loads((_RULES_DIR / METADATA_FILES[rule_id]).read_text(encoding="utf-8"))
