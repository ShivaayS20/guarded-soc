import uuid
from datetime import datetime
from typing import Annotated, Literal

import networkx as nx
from pydantic import BaseModel, Field, computed_field

from app.detection.risk import Sensitivity
from app.schemas.labels import EntityType, Relation

EvidenceStatus = Literal["confirmed", "hypothesized"]


class GraphNode(BaseModel):
    """An entity. Sensitivity and suspicious are the hints for its visual style."""

    id: str
    entity_type: EntityType
    name: str
    sensitivity: Sensitivity
    # Was part of an event that a rule found
    suspicious: bool


class GraphEdge(BaseModel):
    """A relationship. evidence_status is the hint for its visual style."""

    id: str
    source: str
    target: str
    relation: Relation
    evidence_status: EvidenceStatus
    first_seen: datetime | None
    last_seen: datetime | None
    event_ids: list[uuid.UUID]

    @classmethod
    def of(cls, source: str, relation: str, target: str, attributes: dict) -> "GraphEdge":
        return cls(
            id=f"{source}|{relation}|{target}",
            source=source,
            target=target,
            relation=relation,
            **attributes,
        )


class GraphOut(BaseModel):
    """How the things in an incident are connected. This does not prove an attack by itself."""

    nodes: list[GraphNode]
    edges: list[GraphEdge]

    @classmethod
    def from_graph(cls, graph: nx.MultiDiGraph) -> "GraphOut":
        return cls(
            nodes=[GraphNode(id=ref, **node) for ref, node in graph.nodes(data=True)],
            edges=[
                GraphEdge.of(source, relation, target, edge)
                for source, target, relation, edge in graph.edges(keys=True, data=True)
            ],
        )


class GraphPath(BaseModel):
    """Entities in order, and the relationship behind each step."""

    nodes: list[str]
    steps: Annotated[list[GraphEdge], Field(min_length=1)]

    @computed_field
    @property
    def evidence_status(self) -> EvidenceStatus:
        """Confirmed only if every step is. Computed, so that no caller can claim it."""
        confirmed = all(step.evidence_status == "confirmed" for step in self.steps)
        return "confirmed" if confirmed else "hypothesized"
