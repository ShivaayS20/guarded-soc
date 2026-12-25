import uuid
from datetime import datetime
from typing import Literal

import networkx as nx
from pydantic import BaseModel

from app.detection.risk import Sensitivity
from app.schemas.labels import EntityType, Relation


class GraphNode(BaseModel):
    """An entity. Sensitivity and suspicious are the hints for its visual style."""

    id: str
    entity_type: EntityType
    name: str
    sensitivity: Sensitivity
    # Took part in an event that matched a detection rule. Not a verdict on the entity.
    suspicious: bool


class GraphEdge(BaseModel):
    """A relationship. evidence_status is the hint for its visual style."""

    id: str
    source: str
    target: str
    relation: Relation
    evidence_status: Literal["confirmed", "hypothesized"]
    first_seen: datetime | None
    last_seen: datetime | None
    event_ids: list[uuid.UUID]


class GraphOut(BaseModel):
    """How the things in an incident are connected. This does not prove an attack by itself."""

    nodes: list[GraphNode]
    edges: list[GraphEdge]

    @classmethod
    def from_graph(cls, graph: nx.MultiDiGraph) -> "GraphOut":
        return cls(
            nodes=[GraphNode(id=ref, **node) for ref, node in graph.nodes(data=True)],
            edges=[
                GraphEdge(
                    id=f"{source}|{relation}|{target}",
                    source=source,
                    target=target,
                    relation=relation,
                    **edge,
                )
                for source, target, relation, edge in graph.edges(keys=True, data=True)
            ],
        )
