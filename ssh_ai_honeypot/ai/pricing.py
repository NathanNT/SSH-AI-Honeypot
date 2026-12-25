"""Published prices, and the arithmetic that turns token counts into dollars."""

from __future__ import annotations

import json
from dataclasses import dataclass
from importlib.resources import files

from ..config import ConfigError, Settings
from .providers import ModelSpec, Usage

CATALOG = json.loads(files(__package__).joinpath("models.json").read_text(encoding="utf-8"))


@dataclass(frozen=True)
class Price:
    tokens_in: float
    cached: float
    out: float
    write: float

    def cost(self, usage: Usage) -> float:
        fresh = max(0, usage.tokens_in - usage.cached - usage.cache_write)
        total = fresh * self.tokens_in + usage.cached * self.cached
        return (total + usage.cache_write * self.write + usage.tokens_out * self.out) / 1e6

    def worst_case(self, fixed_chars: int, visitor_bytes: int, max_tokens: int) -> float:
        """Upper bound before a call, nothing cached.

        Our own English text never reaches one token per 2 characters. What a visitor types can be
        chosen to be expensive: count one token per byte, which no tokenizer exceeds.
        """
        rate = max(self.tokens_in, self.write)
        return ((fixed_chars / 2 + visitor_bytes) * rate + max_tokens * self.out) / 1e6


FREE = Price(0, 0, 0, 0)


def overrides(settings: Settings) -> dict[str, Price]:
    """HONEY_AI_PRICES="provider:model=in/cached/out,..." in USD per million tokens."""
    table = {}
    for item in filter(None, (p.strip() for p in settings.ai_prices.split(","))):
        name, eq, value = item.rpartition("=")
        try:
            tokens_in, cached, out = map(float, value.split("/"))
        except ValueError:
            eq = ""
        if not eq or min(tokens_in, cached, out) < 0:
            raise ConfigError(f"HONEY_AI_PRICES: {item!r} is not provider:model=in/cached/out")
        table[name] = Price(tokens_in, cached, out, tokens_in * 1.25)
    return table


def price_of(spec: ModelSpec, settings: Settings, local: bool) -> Price | None:
    """None when unknown: without a price the budget cannot be enforced, so no call is made."""
    custom = overrides(settings).get(spec.name)
    if custom:
        return custom
    row = CATALOG["models"].get(spec.name)
    if row:
        return Price(row["in"], row["cached"], row["out"], row.get("write", row["in"]))
    return FREE if local else None


def default_effort(spec: ModelSpec) -> str:
    return CATALOG["models"].get(spec.name, {}).get("effort", "")
