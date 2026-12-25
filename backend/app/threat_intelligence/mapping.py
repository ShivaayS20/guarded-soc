"""Suggests ATT&CK techniques for events, using fixed rules."""

from collections.abc import Iterable
from pathlib import Path
from typing import Annotated
from uuid import UUID

import yaml
from pydantic import Field, model_validator
from sqlalchemy.orm import Session

from app.detection.engine import detect, field_value, meets
from app.detection.rules import Conditions, RuleModel, load_rules
from app.models import SecurityEvent
from app.schemas.attack import EvidenceMatch, TechniqueCandidate
from app.threat_intelligence.lookup import get_technique_details

MAPPING_FILE = Path(__file__).with_name("mapping.yaml")
MAX_VALUE_LENGTH = 300


class Hint(RuleModel):
    technique: Annotated[str, Field(pattern=r"^T\d{4}(\.\d{3})?$")]
    reason: str
    rule: str | None = None
    where: Conditions = Conditions()

    @model_validator(mode="after")
    def check(self) -> "Hint":
        if self.rule is None and not self.where.model_fields_set:
            raise ValueError(f"{self.technique}: a hint needs a rule or conditions")
        _ = self.where.patterns  # fail early if a pattern is wrong
        return self


def load_hints(file: Path = MAPPING_FILE) -> list[Hint]:
    hints = [Hint.model_validate(item) for item in yaml.safe_load(file.read_text("utf-8"))]
    # Catch misspelled rule names
    known = {rule.id for rule in load_rules()}
    unknown = {hint.rule for hint in hints if hint.rule} - known
    if unknown:
        raise ValueError(f"unknown rules {sorted(unknown)}")
    return hints


def _fields(event: SecurityEvent, conditions: Iterable[Conditions]) -> dict[str, str]:
    """The event fields that the conditions look at, with their values."""
    names = set()
    for item in conditions:
        for group in (item.equals, item.matches, item.any_bits, item.not_in, item.not_matches):
            names.update(group)
    fields = {}
    for name in sorted(names):
        value = field_value(event, name)
        if value is not None:
            fields[name] = str(value)[:MAX_VALUE_LENGTH]
    return fields


def map_evidence_to_techniques(
    session: Session, events: Iterable[SecurityEvent]
) -> list[TechniqueCandidate]:
    """Candidate techniques for a set of events, by ID, each with the events that point to it."""
    events = sorted(events, key=lambda event: (event.timestamp, event.event_id))
    rules = {rule.id: rule for rule in load_rules()}
    found_by: dict[str, set[UUID]] = {}
    for detection in detect(events, list(rules.values())):
        found_by.setdefault(detection.rule_id, set()).update(detection.event_ids)

    matches: dict[str, list[EvidenceMatch]] = {}
    for hint in load_hints():
        conditions = [hint.where]
        if hint.rule:
            conditions.append(rules[hint.rule].where)
        for event in events:
            if hint.rule and event.event_id not in found_by.get(hint.rule, ()):
                continue
            if meets(event, hint.where):
                match = EvidenceMatch(
                    event_id=event.event_id,
                    reason=hint.reason,
                    rule_id=hint.rule,
                    fields=_fields(event, conditions),
                )
                matches.setdefault(hint.technique, []).append(match)
    candidates = []
    for technique_id, found in sorted(matches.items()):
        technique = get_technique_details(session, technique_id)
        candidates.append(
            TechniqueCandidate(
                technique_id=technique_id,
                name=technique.name,
                tactics=technique.tactics,
                matches=found,
            )
        )
    return candidates
