"""Rule registry. Adding a rule is one entry in RULES and one in METADATA_FILES."""
from __future__ import annotations

from typing import Callable

from soc.events import Event
from soc.rules import cart_without_product_view, fresh_session_burst
from soc.rules.base import REQUIRED_METADATA_KEYS, Finding, load_metadata

RULES: dict[str, Callable[[list[Event]], list[Finding]]] = {
    cart_without_product_view.RULE_ID: cart_without_product_view.detect,
    fresh_session_burst.RULE_ID: fresh_session_burst.detect,
}

METADATA_FILES: dict[str, str] = {
    cart_without_product_view.RULE_ID: "cart_without_product_view.json",
    fresh_session_burst.RULE_ID: "fresh_session_burst.json",
}

__all__ = ["RULES", "METADATA_FILES", "Finding", "REQUIRED_METADATA_KEYS", "load_metadata"]
