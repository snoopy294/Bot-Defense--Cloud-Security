"""Bedrock spend accounting for the analyst CLI: pricing lookup, pre-run estimate, prior spend."""
from __future__ import annotations

import json
import math
from pathlib import Path

PRICING_PATH = Path(__file__).with_name("pricing.json")
EST_INPUT_TOKENS = 8000          # per converse call, from the brief
EST_GUARDRAIL_UNITS_PER_CALL = 20  # tool results are at most ~20k characters
DEFAULT_OUT_ROOT = Path(__file__).resolve().parents[1] / "out"


class SpendError(Exception):
    pass


def load_prices(model_id: str, need_guardrail: bool) -> dict:
    """Return {"in": $/1K, "out": $/1K, "guardrail_unit": $ or 0}; raise if unknown or unfilled."""
    try:
        data = json.loads(Path(PRICING_PATH).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise SpendError(f"cannot read pricing.json: {exc}") from exc
    entry = (data.get("models") or {}).get(model_id)
    if not isinstance(entry, dict):
        raise SpendError(f"model {model_id!r} is not in pricing.json")
    p_in, p_out = entry.get("input_per_1k"), entry.get("output_per_1k")
    if not all(isinstance(v, (int, float)) and not isinstance(v, bool) and v >= 0
               for v in (p_in, p_out)):
        raise SpendError(f"pricing for {model_id!r} is not filled in")
    unit = data.get("guardrail_per_text_unit")
    if need_guardrail and not (isinstance(unit, (int, float)) and not isinstance(unit, bool)
                               and unit >= 0):
        raise SpendError("guardrail_per_text_unit is not filled in pricing.json")
    return {"in": float(p_in), "out": float(p_out),
            "guardrail_unit": float(unit) if need_guardrail else 0.0}


def estimate_usd(n_incidents: int, max_tool_calls: int, max_tokens: int, prices: dict,
                 guardrail: bool) -> float:
    per_call = (EST_INPUT_TOKENS * prices["in"] + max_tokens * prices["out"]) / 1000
    total = n_incidents * (max_tool_calls + 1) * per_call
    if guardrail:
        total += (n_incidents * max_tool_calls * EST_GUARDRAIL_UNITS_PER_CALL
                  * prices["guardrail_unit"])
    return total


def cost_usd(usage: dict, prices: dict) -> float:
    return (usage["input_tokens"] * prices["in"] + usage["output_tokens"] * prices["out"]) / 1000 \
        + usage.get("guardrail_text_units", 0) * prices["guardrail_unit"]


def prior_spent_usd(out_root: Path) -> float:
    total = 0.0
    for path in Path(out_root).glob("**/usage.json"):
        try:
            value = json.loads(path.read_text(encoding="utf-8")).get("spent_usd", 0)
        except (OSError, ValueError, AttributeError):
            raise SpendError(f"unreadable usage file {path}; fix or remove it") from None
        if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value):
            total += value
    return total
