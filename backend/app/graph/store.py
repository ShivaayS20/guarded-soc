"""Saves attack graphs as rows of entity_relationships and loads them again."""

from uuid import UUID

import networkx as nx
from sqlalchemy.orm import Session

from app.correlation.entities import entities_by_event
from app.detection.engine import detect
from app.detection.rules import load_rules
from app.graph.build import add_relationship
from app.models import EntityRelationship
from app.repositories import incidents as incident_repository
from app.repositories import relationships as repository


def _edges(graph: nx.MultiDiGraph) -> dict[tuple[str, str, str], dict]:
    return {
        (source, relation, target): attributes
        for source, target, relation, attributes in graph.edges(keys=True, data=True)
    }


def save_graph(session: Session, incident_id: UUID, graph: nx.MultiDiGraph) -> bool:
    """Replace the stored graph of an incident. Return whether anything changed."""
    if _edges(_load_edges(session, incident_id)) == _edges(graph):
        return False
    wanted = {(node["entity_type"], node["name"]) for _, node in graph.nodes(data=True)}
    incident_repository.add_entities(session, wanted)
    ids = {
        f"{entity.entity_type}:{entity.name}": entity.id
        for entity in incident_repository.find_entities(session, wanted)
    }
    repository.delete_relationships(session, incident_id)
    session.add_all(
        EntityRelationship(
            incident_id=incident_id,
            source_id=ids[source],
            target_id=ids[target],
            relation=relation,
            **attributes | {"event_ids": list(attributes["event_ids"])},
        )
        for (source, relation, target), attributes in _edges(graph).items()
    )
    session.flush()
    return True


def _load_edges(session: Session, incident_id: UUID) -> nx.MultiDiGraph:
    graph = nx.MultiDiGraph()
    for relationship, source, target in repository.find_relationships(session, incident_id):
        add_relationship(
            graph,
            (source.entity_type, source.name),
            relationship.relation,
            (target.entity_type, target.name),
            relationship.event_ids,
            relationship.first_seen,
            relationship.last_seen,
        )
        for entity in (source, target):
            graph.nodes[f"{entity.entity_type}:{entity.name}"]["sensitivity"] = entity.sensitivity
    return graph


def load_graph(session: Session, incident_id: UUID) -> nx.MultiDiGraph:
    """Load the graph of an incident.

    Nodes also say how sensitive they are, and whether they took part in an event that matched a
    detection rule ("suspicious").
    """
    graph = _load_edges(session, incident_id)
    events = incident_repository.incident_events(session, incident_id)
    entities = entities_by_event(events)
    suspicious = {
        f"{kind}:{name}"
        for detection in detect(events, load_rules())
        for event_id in detection.event_ids
        for kind, name in entities[event_id]
    }
    for ref, node in graph.nodes(data=True):
        node["suspicious"] = ref in suspicious
    return graph
