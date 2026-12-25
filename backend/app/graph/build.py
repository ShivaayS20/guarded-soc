"""Builds the attack graph of an incident from its events.

Nodes are entities, named "type:name" as in the ground-truth labels. Every edge says what an
event recorded, so a failed login or a refused request makes no edge. A graph shows how things
are connected. It does not prove an attack.
"""

from collections import defaultdict
from collections.abc import Collection, Iterable
from datetime import datetime
from uuid import UUID

import networkx as nx

from app.correlation import keys
from app.correlation.entities import (
    Entity,
    actor,
    file,
    machine,
    process_entity,
    processes_of,
    runner,
)
from app.ingestion.normalize import clean_int
from app.models import SecurityEvent

# Windows events that show a user working on the machine that recorded them.
HOST_ACCESS = {"logon", "share_access", "share_file_access", "object_operation"}

# (source, relation, target)
Edge = tuple[Entity, str, Entity]


def add_relationship(
    graph: nx.MultiDiGraph,
    source: Entity,
    relation: str,
    target: Entity,
    event_ids: Collection[UUID],
    first_seen: datetime | None,
    last_seen: datetime | None,
) -> None:
    """Add an edge. Only supporting events can make it "confirmed"."""
    for kind, name in (source, target):
        graph.add_node(f"{kind}:{name}", entity_type=kind, name=name)
    graph.add_edge(
        f"{source[0]}:{source[1]}",
        f"{target[0]}:{target[1]}",
        key=relation,
        event_ids=tuple(event_ids),
        first_seen=first_seen,
        last_seen=last_seen,
        evidence_status="confirmed" if event_ids else "hypothesized",
    )


def _parent(event: SecurityEvent) -> Entity | None:
    if event.action != "process_create":
        return None
    fields = event.source_fields
    # In the Security log, ProcessId of a "process created" event is the parent.
    pid = fields.get("ProcessId" if event.source_type == "win_security" else "ParentProcessId")
    program = fields.get("ParentImage") or fields.get("ParentProcessName")
    return process_entity(event.host, program, clean_int(pid))


def _process_edges(
    events: list[SecurityEvent], processes: dict[UUID, Entity]
) -> Iterable[tuple[Edge, SecurityEvent]]:
    """What users and processes started, and the files that processes wrote or deleted."""
    # Parents that do nothing else in the incident, such as the desktop, would only add noise.
    present = set(processes.values())
    users: dict[Entity, set[Entity]] = defaultdict(set)
    parents: dict[Entity, Entity] = {}
    for event in events:
        process = processes.get(event.event_id)
        if process is None:
            continue
        if user := runner(event):
            users[process].add(user)
        parent = _parent(event)
        if parent in present and parent != process:
            parents[process] = parent
            yield (parent, "executed", process), event
        if path := file(event):
            yield (process, "accessed", path), event
    for event in events:
        process = processes.get(event.event_id)
        user = runner(event)
        # The user of a child process is already connected to it through the parent.
        if process and user and user not in users[parents.get(process)]:
            yield (user, "executed", process), event


def _is_inbound(event: SecurityEvent) -> bool | None:
    """Whether the recording host received the connection. None if the log does not say."""
    fields = event.source_fields
    direction = str(fields.get("Initiated") or fields.get("Direction")).lower()
    return {"false": True, "%%14592": True, "true": False, "%%14593": False}.get(direction)


def _connection_edges(
    events: list[SecurityEvent], processes: dict[UUID, Entity]
) -> Iterable[tuple[Edge, SecurityEvent]]:
    """process, host or address connected_to host or address.

    Both ends and both logs record the same connection. Together they make one edge that starts
    at the process that opened it. Addresses become hosts where an event shows whose they are.
    """
    connections = [
        (event, keys.route(event))
        for event in events
        if event.action in keys.CONNECTIONS and keys.route(event)
    ]
    hosts: dict[str, set[Entity]] = defaultdict(set)
    openers: dict[keys.Key, set[Entity]] = defaultdict(set)
    for event, route in connections:
        inbound = _is_inbound(event)
        if inbound is None or not event.host:
            continue
        hosts[route[2] if inbound else route[0]].add(machine(event))
        if not inbound and event.event_id in processes:
            openers[route].add(processes[event.event_id])

    def owner(address: str) -> Entity:
        found = hosts[address]
        return next(iter(found)) if len(found) == 1 else ("ip", address)

    for event, route in connections:
        opened_by = openers[route]
        source = next(iter(opened_by)) if len(opened_by) == 1 else owner(route[0])
        target = owner(route[2])
        if source != target:
            yield (source, "connected_to", target), event


def _access_edges(
    event: SecurityEvent, escalation_events: Collection[UUID]
) -> Iterable[tuple[Edge, SecurityEvent]]:
    """What a user or AI agent reached. Only actions that succeeded count."""
    who, where = actor(event), machine(event)
    if event.outcome != "success" or who is None or where is None:
        return
    address = ("ip", event.source_ip) if keys.is_address(event.source_ip) else None
    if address and event.action in ("logon", "login"):
        yield (who, "logged_in_from", address), event
    if event.action in HOST_ACCESS or event.source_type in ("app_auth", "api_gateway", "db_audit"):
        yield (who, "accessed", where), event
    if event.action == "share_file_access" and (path := file(event)):
        yield (who, "accessed", path), event
    if event.source_type == "mcp_tool_call" and event.resource:
        yield (who, "executed", ("mcp_tool", event.resource)), event
    if event.source_type == "db_audit" and address:
        if (clean_int(event.source_fields.get("bytes_out")) or 0) > 0:
            yield (where, "transferred_data_to", address), event
    if event.event_id in escalation_events:
        yield (who, "escalated_privileges", where), event


def build_graph(
    events: Iterable[SecurityEvent], escalation_events: Collection[UUID] = ()
) -> nx.MultiDiGraph:
    """Turn the events of one incident into a graph.

    escalation_events are the events in which a rule found use of rights the caller lacks.
    """
    events = sorted(events, key=lambda event: (event.timestamp, event.event_id))
    support: dict[Edge, dict[UUID, datetime]] = defaultdict(dict)
    processes = processes_of(events)
    found = [*_process_edges(events, processes), *_connection_edges(events, processes)]
    for event in events:
        found += _access_edges(event, escalation_events)
    for edge, event in found:
        support[edge][event.event_id] = event.timestamp

    graph = nx.MultiDiGraph()
    for edge in sorted(support):
        evidence = sorted(support[edge].items(), key=lambda item: (item[1], item[0]))
        add_relationship(
            graph, *edge, [event_id for event_id, _ in evidence], evidence[0][1], evidence[-1][1]
        )
    return graph
