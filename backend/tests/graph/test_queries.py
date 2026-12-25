"""Reading small graphs written by hand, and random ones checked with NetworkX."""

import random
import time
from datetime import UTC, datetime
from uuid import uuid4

import networkx as nx
import pytest
from pydantic import ValidationError

from app.graph.build import add_relationship
from app.graph.queries import (
    SearchLimits,
    UnknownEntity,
    find_complete_paths,
    get_entity_relationships,
    load_limits,
)
from app.schemas.graph import GraphPath

LIMITS = SearchLimits(max_depth=8, max_paths=50, max_steps=10_000)
NOW = datetime(2026, 1, 1, tzinfo=UTC)
ANN, IP, APP = "user:ann", "ip:10.0.0.9", "service:portal"
WEB, SQL, DB = "process:web", "process:sql", "database:orders"


def make_graph(*edges: str, sensitive: str = "", hypotheses: tuple[str, ...] = ()):
    """Edges are written as "source relation target"."""
    graph = nx.MultiDiGraph()
    for text in (*edges, *hypotheses):
        source, relation, target = text.split()
        evidence = [] if text in hypotheses else [uuid4()]
        seen = NOW if evidence else None
        add_relationship(
            graph,
            tuple(source.split(":", 1)),
            relation,
            tuple(target.split(":", 1)),
            evidence,
            seen,
            seen,
        )
    for ref, node in graph.nodes(data=True):
        node["sensitivity"] = "restricted" if ref == sensitive else "normal"
        node["suspicious"] = False
    return graph


@pytest.fixture
def graph():
    """Ann logs in, gains rights in the portal, and reaches the database in two ways."""
    return make_graph(
        f"{ANN} logged_in_from {IP}",
        f"{ANN} accessed {APP}",
        f"{ANN} escalated_privileges {APP}",
        f"{APP} executed {WEB}",
        f"{WEB} executed {SQL}",
        f"{SQL} accessed {DB}",
        f"{WEB} accessed {DB}",
        sensitive=DB,
    )


def routes(paths: list[GraphPath]) -> list[list[str]]:
    return [path.nodes for path in paths]


def test_relationships_of_an_entity(graph):
    assert len(get_entity_relationships(graph, ANN)) == 3
    assert {edge.source for edge in get_entity_relationships(graph, WEB)} == {APP, WEB}
    with pytest.raises(UnknownEntity, match="typo"):
        get_entity_relationships(graph, "user:typo")


def test_entity_related_to_itself():
    graph = make_graph("process:a executed process:a", "process:a executed process:b")
    assert len(get_entity_relationships(graph, "process:a")) == 2
    assert routes(find_complete_paths(graph, LIMITS)) == [["process:a", "process:b"]]


def test_all_complete_paths(graph):
    # Two ways in, two ways on
    assert routes(find_complete_paths(graph, LIMITS)) == [
        [ANN, IP],
        *[[ANN, APP, WEB, DB]] * 2,
        *[[ANN, APP, WEB, SQL, DB]] * 2,
    ]
    assert find_complete_paths(nx.MultiDiGraph(), LIMITS) == []


@pytest.mark.parametrize("position", [0, 1, 2])
def test_one_step_without_an_event_makes_a_path_hypothesized(position):
    edges = [f"{ANN} accessed {APP}", f"{APP} executed {WEB}", f"{WEB} accessed {DB}"]
    [proven] = find_complete_paths(make_graph(*edges), LIMITS)
    assert proven.evidence_status == "confirmed"
    guess = edges.pop(position)
    [path] = find_complete_paths(make_graph(*edges, hypotheses=(guess,)), LIMITS)
    assert path.evidence_status == "hypothesized"


def test_nobody_can_claim_that_a_path_is_confirmed(graph):
    edge = get_entity_relationships(graph, IP)[0]
    guess = edge.model_copy(update={"evidence_status": "hypothesized", "event_ids": []})
    path = GraphPath(nodes=[ANN, IP], steps=[guess], evidence_status="confirmed")
    assert path.evidence_status == "hypothesized"
    assert path.model_dump()["evidence_status"] == "hypothesized"
    with pytest.raises(ValidationError):  # without steps, "every step" would be true
        GraphPath(nodes=[ANN], steps=[])


def circle(size: int, **options) -> nx.MultiDiGraph:
    return make_graph(
        *(f"host:{n} connected_to host:{(n + 1) % size}" for n in range(size)), **options
    )


def test_depth_limit_on_a_circle():
    graph = circle(6)
    shallow = LIMITS.model_copy(update={"max_depth": 3})
    assert {len(path.steps) for path in find_complete_paths(graph, shallow)} == {3}
    # Still ends, because no entity is visited twice
    assert [len(path.steps) for path in find_complete_paths(graph, LIMITS)] == [5] * 6


def test_dense_graph_does_not_explode():
    """30 hosts that all reach each other have more than 10^10 paths of 8 steps."""
    names = [f"host:{n}" for n in range(30)]
    graph = make_graph(*(f"{a} connected_to {b}" for a in names for b in names if a != b))
    started = time.monotonic()
    for limits in (load_limits(), LIMITS.model_copy(update={"max_paths": 10**9})):
        assert len(find_complete_paths(graph, limits)) <= limits.max_paths
    assert time.monotonic() - started < 15


def test_random_graphs_agree_with_networkx():
    choose = random.Random(7)
    limits = SearchLimits(max_depth=10, max_paths=10_000, max_steps=100_000)
    for _ in range(150):
        names = [f"host:{n}" for n in range(choose.randint(2, 6))]
        # Edges only go to higher numbers
        possible = [
            f"{a} {relation} {b}"
            for a in names
            for b in names
            if a < b
            for relation in ("accessed", "executed")
        ]
        graph = make_graph(*choose.sample(possible, choose.randint(1, min(9, len(possible)))))
        starts = [node for node in graph if not graph.in_degree(node)]
        ends = [node for node in graph if not graph.out_degree(node)]
        expected = [
            [(a, r, b) for a, b, r in path]
            for start in starts
            for path in nx.all_simple_edge_paths(graph, start, ends)
        ]
        found = [
            [(step.source, step.relation, step.target) for step in path.steps]
            for path in find_complete_paths(graph, limits)
        ]
        assert sorted(found) == sorted(expected)


@pytest.mark.parametrize("bad", ["max_depth: 0", "max_paths: -1", "max_dept: 3"])
def test_bad_limits_are_refused(tmp_path, bad):
    good = {"max_depth": 8, "max_paths": 50, "max_steps": 100}
    name, value = bad.split(": ")
    file = tmp_path / "queries.yaml"
    file.write_text("\n".join(f"{k}: {v}" for k, v in (good | {name: value}).items()))
    with pytest.raises(ValidationError):
        load_limits(file)
