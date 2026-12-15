"""Bedrock spend accounting for the analyst CLI: pricing lookup, pre-run estimate, prior spend,
and the per-call budget check with incremental, atomic spend records."""
from __future__ import annotations

import json
import math
import os
from pathlib import Path

PRICING_PATH = Path(__file__).with_name("pricing.json")
# Mean input tokens per Converse call, for the pre-run estimate only. Converse resends the whole
# conversation, and with up to 8 tool results of Base64-heavy JSON (a full timeline is ~20-30k
# characters) the later calls run far above the first one; 20000 is a deliberately high mean.
# Replace it with the measured mean (input_tokens / converse calls) once the acceptance run exists.
EST_INPUT_TOKENS = 20000
EST_GUARDRAIL_UNITS_PER_CALL = 30  # tool results are at most ~30k characters
# Conservative characters per token for the pre-call check (Base64 and escaped JSON tokenize
# badly, so this over-counts ordinary text on purpose).
EST_CHARS_PER_TOKEN = 2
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


def est_tokens(payload) -> int:
    """Conservative token estimate for a request body (system + messages + tool specs)."""
    text = json.dumps(payload, sort_keys=True, ensure_ascii=False)
    return math.ceil(len(text) / EST_CHARS_PER_TOKEN)


def atomic_write(path: Path, data: bytes) -> None:
    """Write via a temp file and os.replace, so a kill never leaves a half-written file."""
    path = Path(path)
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


class Budget:
    """Spend guard for one CLI run. Before each paid call the caller asks allows(worst_case):
    the run's spend so far plus the call's worst case must stay within both this run's budget
    and (with the prior spend under soc/out) the phase cap. After each paid call it calls
    record(), which persists the running total at once (see persist)."""

    def __init__(self, prices: dict, *, prior: float, run_budget: float, phase_cap: float,
                 persist=None):
        self.prices, self.prior = prices, prior
        self.run_budget, self.phase_cap = run_budget, phase_cap
        self.persist = persist or (lambda budget: None)
        self.done_usd = 0.0
        self.current: dict | None = None  # usage dict of the in-flight incident
        self.exhausted = False

    def begin(self, usage: dict) -> None:
        self.current = usage

    def end(self) -> float:
        cost = cost_usd(self.current, self.prices) if self.current else 0.0
        self.done_usd += cost
        self.current = None
        return cost

    def spent(self) -> float:
        return self.done_usd + (cost_usd(self.current, self.prices) if self.current else 0.0)

    def converse_worst(self, input_tokens: int, max_tokens: int) -> float:
        return (input_tokens * self.prices["in"] + max_tokens * self.prices["out"]) / 1000

    def guardrail_worst(self, n_chars: int) -> float:
        return max(1, math.ceil(n_chars / 1000)) * self.prices["guardrail_unit"]

    def allows(self, worst_case_usd: float) -> bool:
        total = self.spent() + worst_case_usd
        ok = total <= self.run_budget and self.prior + total <= self.phase_cap
        self.exhausted = self.exhausted or not ok
        return ok

    def record(self) -> None:
        self.persist(self)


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
