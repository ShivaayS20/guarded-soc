"""Reads an attack graph: the relationships of one entity, and all paths."""

from collections import deque
from collections.abc import Iterable
from pathlib import Path

import networkx as nx
import yaml
from pydantic import BaseModel, ConfigDict, PositiveInt

from app.schemas.graph import GraphEdge, GraphPath

LIMITS_FILE = Path(__file__).with_name("queries.yaml")


class SearchLimits(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_depth: PositiveInt
    max_paths: PositiveInt
    max_steps: PositiveInt


def load_limits(file: Path = LIMITS_FILE) -> SearchLimits:
    return SearchLimits.model_validate(yaml.safe_load(file.read_text("utf-8")))


class UnknownEntity(ValueError):
    pass


def _relationships(edges: Iterable[tuple[str, str, str, dict]]) -> list[GraphEdge]:
    """Edges in a fixed order, because the order in the graph can differ between loads."""
    return [
        GraphEdge.of(source, relation, target, attributes)
        for source, target, relation, attributes in sorted(edges, key=lambda edge: edge[:3])
    ]


def get_entity_relationships(graph: nx.MultiDiGraph, entity: str) -> list[GraphEdge]:
    """Every relationship that starts or ends at an entity."""
    if entity not in graph:
        # Probably a misspelled name
        raise UnknownEntity(f"{entity} is not in this graph")
    edges = [
        *graph.out_edges(entity, keys=True, data=True),
        # Do not list a self-loop twice
        *(edge for edge in graph.in_edges(entity, keys=True, data=True) if edge[0] != entity),
    ]
    return _relationships(edges)


def _starts(graph: nx.MultiDiGraph) -> set[str]:
    """Entities that nothing leads to. In a circle that nothing leads to, all of them."""
    components = nx.condensation(nx.DiGraph(graph))
    return {
        entity
        for component, incoming in components.in_degree()
        if incoming == 0
        for entity in components.nodes[component]["members"]
    }


def find_complete_paths(graph: nx.MultiDiGraph, limits: SearchLimits) -> list[GraphPath]:
    """Find all paths with a breadth-first search, shortest first. No node is visited twice."""
    paths: list[GraphPath] = []
    steps_taken = 0
    queue = deque(([start], []) for start in sorted(_starts(graph)))
    while queue and len(paths) < limits.max_paths:
        nodes, steps = queue.popleft()
        outgoing = _relationships(graph.out_edges(nodes[-1], keys=True, data=True))
        onward = [edge for edge in outgoing if edge.target not in nodes]
        if steps and (not onward or len(steps) == limits.max_depth):
            paths.append(GraphPath(nodes=nodes, steps=steps))
            continue
        for edge in onward:
            if steps_taken == limits.max_steps:
                return paths
            steps_taken += 1
            queue.append(([*nodes, edge.target], [*steps, edge]))
    return paths
