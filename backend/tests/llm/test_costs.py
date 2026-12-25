import pytest
from pydantic import ValidationError

from app.llm.costs import ModelConfig, Price, Usage, cost_usd, load_models
from app.policies.seed import load_config


def test_cost_of_one_call():
    price = Price(input=0.30, cached_input=0.03, output=2.50)
    usage = Usage(input_tokens=1_000_000, cached_input_tokens=400_000, output_tokens=100_000)
    # 600,000 at 0.30, 400,000 at 0.03 and 100,000 at 2.50 per million
    assert cost_usd(usage, price) == pytest.approx(0.18 + 0.012 + 0.25)
    assert cost_usd(Usage(), price) == 0


def test_model_without_a_price_is_refused():
    with pytest.raises(ValidationError, match="no price"):
        ModelConfig(agents={"a": "m"}, prices={}, requests_per_minute=1)


def test_every_registered_agent_has_a_model():
    assert load_models().agents.keys() == load_config().agents.keys()
