"""Which model an agent uses, and what its calls cost."""

from dataclasses import dataclass
from functools import cache
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

MODELS_FILE = Path(__file__).with_name("models.yaml")


class ConfigModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Price(ConfigModel):
    """USD per million tokens."""

    input: float = Field(ge=0)
    cached_input: float = Field(ge=0)
    output: float = Field(ge=0)


class ModelConfig(ConfigModel):
    agents: dict[str, str]
    prices: dict[str, Price]
    requests_per_minute: float = Field(gt=0)

    @model_validator(mode="after")
    def every_model_has_a_price(self) -> "ModelConfig":
        missing = set(self.agents.values()) - self.prices.keys()
        if missing:
            raise ValueError(f"no price for {sorted(missing)}")
        return self


@dataclass(frozen=True)
class Usage:
    """Tokens of one call. Cached input is part of the input, thinking is part of the output."""

    input_tokens: int = 0
    cached_input_tokens: int = 0
    output_tokens: int = 0


@cache
def load_models(file: Path = MODELS_FILE) -> ModelConfig:
    return ModelConfig.model_validate(yaml.safe_load(file.read_text("utf-8")))


def cost_usd(usage: Usage, price: Price) -> float:
    fresh = usage.input_tokens - usage.cached_input_tokens
    total = (
        fresh * price.input
        + usage.cached_input_tokens * price.cached_input
        + usage.output_tokens * price.output
    )
    return total / 1_000_000
