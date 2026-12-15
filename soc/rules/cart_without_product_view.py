"""D1: a cart add in a session that never viewed a product detail page first."""
from __future__ import annotations

from soc.events import Event, sessions
from soc.rules.base import Finding, load_metadata, make_finding

RULE_ID = "D1-cart-without-product-view"
CART = "POST /cart"
DETAIL = "GET /products/{id}"


def detect(events: list[Event]) -> list[Finding]:
    severity = load_metadata(RULE_ID)["severity"]
    findings: list[Finding] = []
    for session, group in sessions(events).items():
        viewed = False
        seen: list[str] = []
        for e in group:
            seen.append(e.request_id)
            if e.route == DETAIL:
                viewed = True
            elif e.route == CART and not viewed:
                findings.append(make_finding(RULE_ID, session, e.request_id, e.ts,
                                             tuple(seen), severity))
    return findings
