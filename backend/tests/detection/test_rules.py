import pytest
import yaml
from pydantic import ValidationError

from app.detection.rules import Rule, load_rules

MATCH = {
    "id": "r",
    "title": "t",
    "track": "host",
    "severity": "low",
    "kind": "match",
    "where": {"equals": {"action": ["logon"]}},
}


def test_shipped_rules_load():
    assert load_rules()


@pytest.mark.parametrize(
    "change",
    [
        {"where": {"equals": {"acton": ["logon"]}}},  # misspelled column
        {"where": {"matches": {"action": "("}}},  # broken pattern
        {"where": {"equal": {}}},  # misspelled condition
        {"severity": "urgent"},
        {"kind": "burst"},  # needs a group, a window and a limit
        {"at_least": 5},  # has no meaning for a match rule
    ],
)
def test_a_bad_rule_is_refused(change):
    with pytest.raises(ValidationError):
        Rule.model_validate(MATCH | change)


def test_rule_ids_must_be_unique(tmp_path):
    file = tmp_path / "rules.yaml"
    file.write_text(yaml.safe_dump([MATCH, MATCH]))
    with pytest.raises(ValueError, match="unique"):
        load_rules(file)
