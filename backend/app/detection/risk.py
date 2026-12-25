"""Scores incidents with fixed rules, never with an LLM. The score is the sum of its factors."""

from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Annotated, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.detection.engine import Detection
from app.detection.rules import load_rules

RISK_FILE = Path(__file__).with_name("risk.yaml")
AFFECTED_TYPES = ("user", "host", "service", "database", "ai_agent")

Points = Annotated[int, Field(ge=0, le=100)]
Severity = Literal["low", "medium", "high", "critical"]
Sensitivity = Literal["normal", "sensitive", "restricted"]


class RiskModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SeverityPoints(RiskModel):
    low: Points
    medium: Points
    high: Points
    critical: Points


class EntityPoints(RiskModel):
    points_each: Points
    max_points: Points


class SensitivityPoints(RiskModel):
    normal: Points
    sensitive: Points
    restricted: Points


class EscalationPoints(RiskModel):
    points: Points
    rules: list[str]


class Levels(RiskModel):
    medium: Points
    high: Points
    critical: Points


class RiskSettings(RiskModel):
    finding_severity: SeverityPoints
    affected_entities: EntityPoints
    sensitive_asset: SensitivityPoints
    privilege_escalation: EscalationPoints
    levels: Levels
    asset_sensitivity: dict[str, dict[str, Sensitivity]]

    @model_validator(mode="after")
    def check(self) -> "RiskSettings":
        levels = self.levels
        if not 0 < levels.medium < levels.high < levels.critical:
            raise ValueError("levels must increase")
        highest = (
            max(self.finding_severity.model_dump().values())
            + self.affected_entities.max_points
            + max(self.sensitive_asset.model_dump().values())
            + self.privilege_escalation.points
        )
        if highest > 100:
            raise ValueError(f"factors can add up to {highest}, more than 100")
        # A misspelled rule must fail here, not silently never count.
        if unknown := set(self.privilege_escalation.rules) - {rule.id for rule in load_rules()}:
            raise ValueError(f"unknown rules {sorted(unknown)}")
        return self


class RiskFactor(BaseModel):
    """One reason for the score. Stored on the incident and shown by the API."""

    factor: str
    points: int
    max_points: int
    reason: str
    evidence: list[str]


class Risk(BaseModel):
    score: int
    severity: Severity
    factors: list[RiskFactor]


def load_risk_settings(file: Path = RISK_FILE) -> RiskSettings:
    return RiskSettings.model_validate(yaml.safe_load(file.read_text("utf-8")))


def severity_of(score: int, levels: Levels) -> Severity:
    if score >= levels.critical:
        return "critical"
    if score >= levels.high:
        return "high"
    return "medium" if score >= levels.medium else "low"


def assess(
    detections: Iterable[Detection],
    entities: Mapping[tuple[str, str], Sensitivity],
    settings: RiskSettings,
) -> Risk:
    """Score one incident from its findings and its entities, given as (type, name): sensitivity.

    Factors that add nothing are included with 0 points, so a reader sees what was considered.
    """
    severities = settings.finding_severity.model_dump()
    rules = {detection.rule_id: detection.severity for detection in detections}
    worst = max(rules.values(), key=severities.get, default=None)
    affected = sorted(f"{kind}:{name}" for kind, name in entities if kind in AFFECTED_TYPES)
    weights = settings.sensitive_asset.model_dump()
    most_sensitive = max(entities.values(), key=weights.get, default="normal")
    escalations = sorted(rules.keys() & set(settings.privilege_escalation.rules))
    per_entity = settings.affected_entities

    factors = [
        RiskFactor(
            factor="finding_severity",
            points=severities[worst] if worst else 0,
            max_points=max(severities.values()),
            reason=f"The most severe finding is {worst}" if worst else "No rule matched",
            evidence=sorted(rule for rule, severity in rules.items() if severity == worst),
        ),
        RiskFactor(
            factor="affected_entities",
            points=min(
                max(len(affected) - 1, 0) * per_entity.points_each, per_entity.max_points
            ),
            max_points=per_entity.max_points,
            reason=f"Users, hosts, services, databases and AI agents involved: {len(affected)}",
            evidence=affected,
        ),
        RiskFactor(
            factor="sensitive_asset",
            points=weights[most_sensitive],
            max_points=max(weights.values()),
            reason=f"The most sensitive entity is {most_sensitive}",
            evidence=sorted(
                f"{kind}:{name}"
                for (kind, name), sensitivity in entities.items()
                if sensitivity == most_sensitive != "normal"
            ),
        ),
        RiskFactor(
            factor="privilege_escalation",
            points=settings.privilege_escalation.points if escalations else 0,
            max_points=settings.privilege_escalation.points,
            reason="Rights were used that the caller does not have"
            if escalations
            else "No rule for missing rights matched",
            evidence=escalations,
        ),
    ]
    score = sum(factor.points for factor in factors)
    return Risk(score=score, severity=severity_of(score, settings.levels), factors=factors)
