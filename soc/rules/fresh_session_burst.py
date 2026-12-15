"""D2: a burst of brand-new sessions reserving (POST /cart) within seconds of first contact."""
from __future__ import annotations

from bisect import bisect_left

from soc.events import Event, sessions
from soc.rules.base import Finding, load_metadata, make_finding

RULE_ID = "D2-fresh-session-burst"
CART = "POST /cart"


def fresh_session_burst(events: list[Event], *, max_age_s: float, window_s: float,
                        min_sessions: int) -> list[Finding]:
    """Flag each POST /cart that is part of a burst of fresh sessions reserving.

    A cart is *fresh* when its session age is <= max_age_s, where age = cart ts minus
    the ts of the session's first event (the authorizer new_session line included).
    A fresh cart is flagged when the number of distinct sessions having at least one
    fresh cart with ts in the closed interval [cart ts - window_s, cart ts] is
    >= min_sessions. That count includes the current cart's own session. One finding
    per flagged cart; every finding is evaluated independently (no suppression).
    """
    severity = load_metadata(RULE_ID)["severity"]
    by_session = sessions(events)
    carts: list[tuple[float, str, str, tuple[str, ...]]] = []  # ts, session, request_id, history
    for session, group in by_session.items():
        first = group[0].ts
        seen: list[str] = []
        for e in group:
            seen.append(e.request_id)
            if e.route == CART and e.ts - first <= max_age_s:
                carts.append((e.ts, session, e.request_id, tuple(seen)))
    carts.sort(key=lambda c: (c[0], c[1], c[2]))
    times = [c[0] for c in carts]
    findings: list[Finding] = []
    for i, (ts, session, request_id, history) in enumerate(carts):
        lo = bisect_left(times, ts - window_s)
        # carts sharing the same ts but sorted after i still count: extend to equal ts
        hi = i + 1
        while hi < len(carts) and times[hi] == ts:
            hi += 1
        if len({c[1] for c in carts[lo:hi]}) >= min_sessions:
            findings.append(make_finding(RULE_ID, session, request_id, ts, history, severity))
    return findings


def detect(events: list[Event]) -> list[Finding]:
    params = load_metadata(RULE_ID)["parameters"]
    return fresh_session_burst(events, max_age_s=params["max_age_s"],
                               window_s=params["window_s"], min_sessions=params["min_sessions"])
