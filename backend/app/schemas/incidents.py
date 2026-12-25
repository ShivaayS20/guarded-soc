import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict

from app.detection.risk import RiskFactor, Sensitivity, Severity
from app.schemas.events import EventOut

IncidentStatus = Literal["open", "investigating", "closed"]


class IncidentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    title: str
    status: IncidentStatus
    severity: Severity | None
    risk_score: int | None
    first_event_at: datetime
    last_event_at: datetime
    created_at: datetime
    updated_at: datetime


class IncidentPage(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[IncidentOut]


class EntityOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    entity_type: str
    name: str
    sensitivity: Sensitivity


class IncidentDetails(IncidentOut):
    """An incident with the reasons for its score, its entities and one page of its events."""

    risk_factors: list[RiskFactor] | None
    entities: list[EntityOut]
    event_total: int
    events: list[EventOut]
