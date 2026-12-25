import itertools

import pytest
import yaml
from pydantic import ValidationError

from app.detection.engine import Detection
from app.detection.risk import RISK_FILE, assess, load_risk_settings, severity_of

SETTINGS = load_risk_settings()
SEVERITIES = ("low", "medium", "high", "critical")


def finding(severity: str, rule: str = "some-rule") -> Detection:
    return Detection(rule, "Finding", severity, ())


def score(findings=(), entities=None) -> dict:
    risk = assess(findings, entities or {}, SETTINGS)
    return {"total": risk.score} | {factor.factor: factor.points for factor in risk.factors}


@pytest.mark.parametrize(
    ("points", "severity"),
    [
        (0, "low"),
        (24, "low"),
        (25, "medium"),
        (44, "medium"),
        (45, "high"),
        (69, "high"),
        (70, "critical"),
        (100, "critical"),
    ],
)
def test_score_boundaries(points, severity):
    assert severity_of(points, SETTINGS.levels) == severity


def test_contributions_always_add_up_and_stay_in_range():
    for severity, count, sensitivity, rule in itertools.product(
        SEVERITIES, (0, 1, 2, 50), ("normal", "sensitive", "restricted"), ("x", "api-admin-path")
    ):
        entities = {("host", f"pc{i}"): sensitivity for i in range(count)}
        risk = assess([finding(severity, rule)], entities, SETTINGS)
        assert risk.score == sum(factor.points for factor in risk.factors)
        assert 0 <= risk.score <= 100
        assert all(0 <= factor.points <= factor.max_points for factor in risk.factors)
        assert risk.severity == severity_of(risk.score, SETTINGS.levels)


def test_same_input_gives_the_same_result_in_any_order():
    findings = [finding("high", "b"), finding("high", "a"), finding("low", "c")]
    entities = {("user", "ann"): "normal", ("host", "pc1"): "sensitive"}
    expected = assess(findings, entities, SETTINGS)
    for order in itertools.permutations(findings):
        reversed_entities = dict(reversed(entities.items()))
        assert assess(order, reversed_entities, SETTINGS) == expected


def test_only_the_most_severe_finding_counts():
    many_small = score([finding("low", f"r{i}") for i in range(100)])
    assert many_small["total"] == 10
    assert score([finding("low"), finding("high", "b")])["finding_severity"] == 40


def test_one_affected_entity_adds_nothing_and_technical_details_do_not_count():
    details = {("ip", "1.1.1.1"): "normal", ("process", "pc1/x:9"): "normal"}
    assert score(entities={("host", "pc1"): "normal"} | details)["affected_entities"] == 0
    two = {("host", "pc1"): "normal", ("user", "ann"): "normal"}
    assert score(entities=two | details)["affected_entities"] == 5


def test_missing_rights_and_sensitive_assets_are_explained():
    risk = assess(
        [finding("high", "api-admin-path")], {("database", "orders"): "restricted"}, SETTINGS
    )
    factors = {factor.factor: factor for factor in risk.factors}
    assert factors["privilege_escalation"].evidence == ["api-admin-path"]
    assert factors["sensitive_asset"].evidence == ["database:orders"]
    assert risk.score == 40 + 0 + 15 + 10


def test_no_evidence_scores_zero():
    risk = assess([], {}, SETTINGS)
    assert (risk.score, risk.severity) == (0, "low")


@pytest.mark.parametrize(
    "change",
    [
        {"levels": {"medium": 50, "high": 45, "critical": 70}},
        {"finding_severity": {"low": 10, "medium": 25, "high": 40, "critical": 90}},  # over 100
        {"finding_severity": {"low": 10, "medium": 25, "high": 40}},
        {"privilege_escalation": {"points": 10, "rules": ["misspelled-rule"]}},
        {"asset_sensitivity": {"host": {"pc1": "secret"}}},
        {"llm_opinion": {"points": 5}},
    ],
)
def test_unusable_settings_are_refused(tmp_path, change):
    file = tmp_path / "risk.yaml"
    file.write_text(yaml.safe_dump(yaml.safe_load(RISK_FILE.read_text("utf-8")) | change))
    with pytest.raises(ValidationError):
        load_risk_settings(file)
