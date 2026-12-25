import uuid

from pydantic import BaseModel, ConfigDict


class Tactic(BaseModel):
    """What the attacker wants to achieve, for example TA0008, Lateral Movement."""

    id: str
    name: str


class TechniqueSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    technique_id: str
    name: str
    tactics: list[Tactic]


class Technique(TechniqueSummary):
    parent_id: str | None
    description: str
    url: str
    platforms: list[str]
    attack_version: str


class EvidenceMatch(BaseModel):
    """Why one event points to a technique."""

    event_id: uuid.UUID
    reason: str
    rule_id: str | None
    fields: dict[str, str]


class TechniqueCandidate(TechniqueSummary):
    """A technique worth considering. Whether it applies is not decided here."""

    matches: list[EvidenceMatch]
