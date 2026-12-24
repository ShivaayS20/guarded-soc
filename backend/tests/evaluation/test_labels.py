import copy
import uuid

import pytest
from pydantic import ValidationError

from app.core.config import settings
from app.evaluation.validate_labels import (
    completion_problems,
    event_problems,
    load_label,
    load_split,
)
from app.schemas.labels import ScenarioLabel
from tests.evaluation.helpers import add_event, make_label


def problems_after(change) -> list[str]:
    """Apply a change to a complete label and return what the validator says."""
    data = copy.deepcopy(make_label(uuid.uuid4(), uuid.uuid4()))
    change(data)
    return completion_problems(ScenarioLabel.model_validate(data))


def test_complete_label_is_accepted():
    assert problems_after(lambda label: None) == []


@pytest.mark.parametrize(
    "field",
    [
        "dataset",
        "checked_against",
        "checked_on",
        "relevant_events",
        "timeline",
        "entities",
        "relationships",
        "attack_paths",
        "techniques",
    ],
)
def test_label_with_a_missing_field_is_not_complete(field):
    assert f"{field} is empty" in problems_after(lambda label: label.pop(field))


def test_partial_label_is_not_complete():
    problems = problems_after(lambda label: label.update(status="partial"))
    assert problems == ["status is partial"]


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda label: label["relationships"][0].update(event_ids=[]), "cites no event"),
        (
            lambda label: label["techniques"][0].update(event_ids=[str(uuid.uuid4())]),
            "not in relevant_events",
        ),
        (lambda label: label["relationships"][0].update(target="host:x"), "entity that is not"),
        (lambda label: label.update(timeline=[str(uuid.uuid4())]), "exactly the core events"),
        (lambda label: label["entities"][0].update(provenance="dataset_provided"), "not verified"),
        (
            lambda label: label["attack_paths"][0].update(
                edges=label["attack_paths"][0]["edges"] * 2
            ),
            "attack path breaks",
        ),
    ],
)
def test_broken_label_is_reported(change, message):
    assert any(message in problem for problem in problems_after(change))


def test_unchecked_technique_may_stay_but_is_not_enough():
    extra = {"technique_id": "T1047", "event_ids": [], "provenance": "dataset_provided"}
    assert problems_after(lambda label: label["techniques"].append(extra)) == []
    problems = problems_after(lambda label: label.update(techniques=[extra]))
    assert problems == ["no technique is verified"]


def test_misspelled_field_is_refused():
    with pytest.raises(ValidationError):
        problems_after(lambda label: label.update(atack_paths=[]))


def test_listed_events_are_checked_against_the_database(session):
    first, second = add_event(session, "S1"), add_event(session, "S1")
    good = ScenarioLabel(**make_label(first.event_id, second.event_id))
    assert event_problems(session, good) == []

    other = add_event(session, "S2")
    bad = ScenarioLabel(**make_label(uuid.uuid4(), other.event_id))
    problems = event_problems(session, bad)
    assert "not ingested" in problems[0]
    assert "belongs to S2" in problems[1]


def test_repository_labels_are_valid():
    for scenario_ids in load_split(settings.datasets_dir).values():
        for scenario_id in scenario_ids:
            label = load_label(settings.datasets_dir, scenario_id)
            if label is not None and label.status == "complete":
                assert completion_problems(label) == []


def test_split_is_frozen():
    """If this fails, restore split.yaml. Do not update the expected values."""
    assert load_split(settings.datasets_dir) == {
        "development": [
            "SDWIN-200806015757",
            "SDWIN-200722001847",
            "SDWIN-200805020926",
            "SDWIN-200806035621",
            "SDWIN-200721232741",
            "SDWIN-190518211456",
        ],
        "held_out": [
            "SDWIN-200904032946",
            "SDWIN-200806115603",
            "SDWIN-191027055035",
            "SDWIN-200921001437",
        ],
    }
