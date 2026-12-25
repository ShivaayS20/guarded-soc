"""Saving graphs, loading them again, and the API."""

import uuid

import networkx as nx
import pytest
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from app.core.config import settings
from app.correlation.incidents import create_incidents
from app.graph.build import add_relationship, build_graph
from app.graph.store import load_graph, save_graph
from app.ingestion.ingest import ingest
from app.ingestion.scenarios import open_scenario
from app.models import Entity, EntityRelationship, Incident
from app.repositories.incidents import incident_events
from tests.correlation.helpers import START, make_event
from tests.evaluation.helpers import RUN_KEY


@pytest.fixture
def incident(session, tmp_path) -> Incident:
    records = open_scenario("SYN-DB-MALICIOUS", settings.datasets_dir)
    ingest(session, records, "SYN-DB-MALICIOUS", tmp_path)
    create_incidents(session, "SYN-DB-MALICIOUS")
    return session.scalars(select(Incident)).one()


def content(graph: nx.MultiDiGraph) -> tuple:
    """Everything the builder decides, without what loading adds to the nodes."""
    nodes = {ref: (node["entity_type"], node["name"]) for ref, node in graph.nodes(data=True)}
    edges = {
        (source, target, relation): edge
        for source, target, relation, edge in graph.edges(keys=True, data=True)
    }
    return nodes, edges


def test_loaded_graph_equals_the_built_graph(session, incident):
    built = build_graph(incident_events(session, incident.id))
    session.expire_all()
    loaded = load_graph(session, incident.id)
    assert content(loaded) == content(built) and len(built.edges) == 2


def test_nodes_say_what_is_sensitive_and_suspicious(session, incident):
    nodes = load_graph(session, incident.id).nodes
    assert nodes["database:orders-db"]["sensitivity"] == "restricted"
    assert nodes["user:svc_reporting"]["sensitivity"] == "normal"
    assert nodes["user:svc_reporting"]["suspicious"]


def test_saving_again_changes_nothing(session, incident):
    before = set(session.scalars(select(EntityRelationship.id)))
    assert create_incidents(session, "SYN-DB-MALICIOUS") == {"unchanged": 1}
    assert set(session.scalars(select(EntityRelationship.id))) == before


def test_hypothesis_survives_saving_and_is_not_suspicious(session, incident):
    graph = build_graph(incident_events(session, incident.id))
    add_relationship(graph, ("user", "eve"), "accessed", ("database", "orders-db"), [], None, None)
    assert save_graph(session, incident.id, graph)
    loaded = load_graph(session, incident.id)
    assert content(loaded) == content(graph)
    edge = loaded.edges["user:eve", "database:orders-db", "accessed"]
    assert edge["evidence_status"] == "hypothesized"
    assert not loaded.nodes["user:eve"]["suspicious"]


@pytest.mark.parametrize(
    ("status", "with_event"), [("confirmed", False), ("hypothesized", True), ("maybe", False)]
)
def test_database_refuses_a_status_that_does_not_match_the_events(
    session, incident, status, with_event
):
    source, target = session.scalars(select(Entity).limit(2))
    session.add(
        EntityRelationship(
            incident_id=incident.id,
            source_id=source.id,
            target_id=target.id,
            relation="executed",
            evidence_status=status,
            event_ids=[uuid.uuid4()] if with_event else [],
            first_seen=START,
            last_seen=START,
        )
    )
    with pytest.raises(IntegrityError):
        session.flush()


def test_new_event_updates_the_graph(session):
    def add(minute: float, pid: int) -> None:
        columns = {"host": "pc1", "actor": "ann", "process_id": pid, "resource": RUN_KEY}
        session.add(make_event(minute, {"Image": "C:\\a.exe"}, **columns))
        session.flush()

    add(0, 100)
    create_incidents(session, "S1")
    add(1, 200)
    assert create_incidents(session, "S1") == {"updated": 1}
    incident = session.scalars(select(Incident)).one()
    assert set(load_graph(session, incident.id)) == {
        "user:ann",
        "process:pc1/a.exe:100",
        "process:pc1/a.exe:200",
    }


def test_merged_incident_keeps_no_graph(session):
    def add(minute: float, **columns) -> None:
        columns |= {"host": "pc1", "process_id": 100, "resource": RUN_KEY}
        session.add(make_event(minute, {"Image": "C:\\a.exe"}, **columns))
        session.flush()

    add(0, actor="ann")
    add(100, actor="ann")
    assert create_incidents(session, "S1") == {"created": 2}
    add(50, actor="ann")
    create_incidents(session, "S1")
    closed = session.scalars(select(Incident).where(Incident.status == "closed")).one()
    kept = session.scalars(select(Incident).where(Incident.status == "open")).one()
    count = select(func.count()).select_from(EntityRelationship)
    assert session.scalar(count.where(EntityRelationship.incident_id == closed.id)) == 0
    [(_, _, edge)] = load_graph(session, kept.id).edges(data=True)
    assert len(edge["event_ids"]) == 3


def test_api_returns_the_graph(analyst_client, session, incident):
    response = analyst_client.get(f"/incidents/{incident.id}/graph")
    assert response.status_code == 200
    graph = response.json()
    nodes = {node["id"]: node for node in graph["nodes"]}
    assert nodes["database:orders-db"] == {
        "id": "database:orders-db",
        "entity_type": "database",
        "name": "orders-db",
        "sensitivity": "restricted",
        "suspicious": True,
    }
    known = {str(event.event_id) for event in incident_events(session, incident.id)}
    for edge in graph["edges"]:
        assert edge["source"] in nodes and edge["target"] in nodes
        assert edge["evidence_status"] == "confirmed"
        assert edge["event_ids"] and set(edge["event_ids"]) <= known


def test_api_needs_a_token_and_a_known_incident(client, analyst_client, incident):
    assert client.get(f"/incidents/{incident.id}/graph").status_code == 401
    assert analyst_client.get(f"/incidents/{uuid.uuid4()}/graph").status_code == 404
