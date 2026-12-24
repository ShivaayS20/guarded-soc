import pytest

from app.core.config import settings
from app.ingestion.generators import GENERATORS, generate
from app.ingestion.ingest import parse_record
from app.ingestion.scenarios import synthetic_scenarios

SCENARIOS = synthetic_scenarios(settings.datasets_dir)


def test_every_generator_has_a_benign_and_a_malicious_scenario():
    kinds = {(s["generator"], s["malicious"]) for s in SCENARIOS}
    assert kinds == {(name, flag) for name in GENERATORS for flag in (True, False)}
    assert len({s["scenario_id"] for s in SCENARIOS}) == len(SCENARIOS)


@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda s: s["scenario_id"])
def test_same_seed_gives_identical_valid_events(scenario):
    events = list(generate(scenario))
    assert events == list(generate(scenario))
    assert events != list(generate(scenario | {"seed": scenario["seed"] + 1}))
    timestamps = [parse_record(record).timestamp for record, _ in events]
    assert timestamps == sorted(timestamps)
    assert len({record["record_id"] for record, _ in events}) == len(events)
    assert {ref["seed"] for _, ref in events} == {scenario["seed"]}


@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda s: s["scenario_id"])
def test_events_do_not_reveal_whether_the_scenario_is_malicious(scenario):
    for record, _ in generate(scenario):
        text = str(record).lower()
        assert "malicious" not in text and "benign" not in text
