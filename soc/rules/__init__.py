"""Rule registry. Adding a rule is one entry in RULES and one in METADATA_FILES."""
from __future__ import annotations

from typing import Callable

from soc.events import Event
from soc.rules import cart_without_product_view
from soc.rules.base import REQUIRED_METADATA_KEYS, Finding, load_metadata

RULES: dict[str, Callable[[list[Event]], list[Finding]]] = {
    cart_without_product_view.RULE_ID: cart_without_product_view.detect,
}

METADATA_FILES: dict[str, str] = {
    cart_without_product_view.RULE_ID: "cart_without_product_view.json",
}

__all__ = ["RULES", "METADATA_FILES", "Finding", "REQUIRED_METADATA_KEYS", "load_metadata"]
