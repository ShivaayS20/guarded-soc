"""Ground-truth label files: datasets/labels/<scenario_id>.yaml."""

from datetime import date
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

Provenance = Literal["dataset_provided", "verified"]
# Values that mean the item was checked against the original event records.
VERIFIED = {"verified"}

EntityType = Literal[
    "user", "host", "ip", "process", "service", "database", "file", "ai_agent", "mcp_tool"
]
Relation = Literal[
    "logged_in_from",
    "accessed",
    "executed",
    "connected_to",
    "escalated_privileges",
    "transferred_data_to",
]
# "type:name", for example "host:workstation6".
EntityRef = Annotated[str, Field(pattern=r"^[a-z_]+:.+$")]


class LabelModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Dataset(LabelModel):
    source: str
    version: str


class RelevantEvent(LabelModel):
    event_id: UUID
    # Where a person can find the event: host/source_type/source_event_id.
    record: str
    # core: proves a step of the attack. supporting: repeats it or gives context.
    role: Literal["core", "supporting"]
    shows: str
    provenance: Provenance


class LabelEntity(LabelModel):
    type: EntityType
    name: str
    provenance: Provenance

    @property
    def ref(self) -> str:
        return f"{self.type}:{self.name}"


class Relationship(LabelModel):
    source: EntityRef
    relation: Relation
    target: EntityRef
    event_ids: list[UUID]
    provenance: Provenance


class AttackPath(LabelModel):
    """A chain of relationships: each edge starts where the one before it ended."""

    edges: list[Relationship]


class Technique(LabelModel):
    technique_id: Annotated[str, Field(pattern=r"^T\d{4}(\.\d{3})?$")]
    event_ids: list[UUID]
    provenance: Provenance


class ScenarioLabel(LabelModel):
    scenario_id: str
    status: Literal["partial", "complete"]
    dataset: Dataset | None = None
    checked_against: str | None = None
    checked_on: date | None = None
    summary: str = ""
    notes: list[str] = []
    relevant_events: list[RelevantEvent] = []
    timeline: list[UUID] = []
    entities: list[LabelEntity] = []
    relationships: list[Relationship] = []
    attack_paths: list[AttackPath] = []
    techniques: list[Technique] = []

    def event_ids(self, role: str) -> set[UUID]:
        return {event.event_id for event in self.relevant_events if event.role == role}
