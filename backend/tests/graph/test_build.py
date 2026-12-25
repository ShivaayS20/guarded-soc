"""Which events make which relationships."""

import pytest

from app.correlation.entities import entities_in
from app.graph.build import add_relationship, build_graph
from tests.correlation.helpers import START, make_event

SYSTEM32 = "C:\\Windows\\System32\\"


def edges(*events, escalations=()) -> dict[tuple[str, str, str], tuple]:
    graph = build_graph(events, escalations)
    assert {(n["entity_type"], n["name"]) for _, n in graph.nodes(data=True)} <= entities_in(events)
    for *_, edge in graph.edges(data=True):
        assert edge["evidence_status"] == "confirmed" and edge["event_ids"]
    return {
        (source, relation, target): edge["event_ids"]
        for source, target, relation, edge in graph.edges(keys=True, data=True)
    }


def security(minute: float = 0, fields: dict | None = None, **columns):
    defaults = {"source_type": "win_security", "outcome": "success", "host": "pc1"}
    return make_event(minute, fields, **defaults | columns)


def start(minute: float, pid: int, program: str, parent: tuple[int, str], **columns):
    """A Sysmon process start."""
    fields = {"ParentProcessId": str(parent[0]), "ParentImage": SYSTEM32 + parent[1]}
    defaults = {"host": "pc1", "actor": "ann", "action": "process_create", "process_id": pid}
    return make_event(minute, fields, **defaults | {"resource": SYSTEM32 + program} | columns)


def connect(minute: float, host: str, inbound: bool, program: str, pid: int | None, **columns):
    """A Sysmon connection from pc1 (10.0.0.1) to pc2 (10.0.0.2)."""
    fields = {"Initiated": str(not inbound).lower(), "Image": SYSTEM32 + program}
    fields |= {"SourcePort": "50000", "DestinationPort": "445"}
    defaults = {"source_ip": "10.0.0.1", "resource": "10.0.0.2", "action": "network_connect"}
    return make_event(minute, fields, host=host, process_id=pid, **defaults | columns)


def test_logon_makes_edges_with_its_event_id():
    logon = security(action="logon", actor="Ann", source_ip="10.0.0.9")
    assert edges(logon) == {
        ("user:ann", "logged_in_from", "ip:10.0.0.9"): (logon.event_id,),
        ("user:ann", "accessed", "host:pc1"): (logon.event_id,),
    }


@pytest.mark.parametrize(
    "columns",
    [
        {"actor": "ann", "outcome": "failure"},
        {"actor": "pc7$"},
        {"actor": "system"},
        {"actor": None},
        {"actor": "ann", "host": None},
    ],
)
def test_failed_or_system_logon_makes_no_edge(columns):
    assert edges(security(action="logon", source_ip="10.0.0.9", **columns)) == {}


def test_local_logon_has_no_address():
    assert set(edges(security(action="logon", actor="ann", source_ip="127.0.0.1"))) == {
        ("user:ann", "accessed", "host:pc1")
    }


def test_time_range_and_evidence_cover_all_events_oldest_first():
    late, early = (security(m, action="logon", actor="ann") for m in (9, 2))
    [(_, _, edge)] = build_graph([late, early]).edges(data=True)
    assert edge["event_ids"] == (early.event_id, late.event_id)
    assert (edge["first_seen"], edge["last_seen"]) == (early.timestamp, late.timestamp)


def test_user_is_connected_to_the_first_process_of_a_chain():
    first = start(0, 100, "cmd.exe", (50, "explorer.exe"))
    second = start(1, 200, "whoami.exe", (100, "cmd.exe"))
    # explorer.exe did nothing else, so it is left out.
    assert edges(second, first) == {
        ("user:ann", "executed", "process:pc1/cmd.exe:100"): (first.event_id,),
        ("process:pc1/cmd.exe:100", "executed", "process:pc1/whoami.exe:200"): (second.event_id,),
    }


def test_child_running_as_another_user_is_connected_to_that_user():
    first = start(0, 100, "cmd.exe", (50, "explorer.exe"))
    second = start(1, 200, "whoami.exe", (100, "cmd.exe"), actor="bob")
    found = edges(first, second)
    assert ("user:bob", "executed", "process:pc1/whoami.exe:200") in found
    assert ("process:pc1/cmd.exe:100", "executed", "process:pc1/whoami.exe:200") in found


def test_security_log_names_the_user_a_process_was_started_as():
    fields = {"ProcessId": "0x32", "ParentProcessName": SYSTEM32 + "explorer.exe"}
    columns = {"action": "process_create", "process_id": 100, "resource": SYSTEM32 + "cmd.exe"}
    same = security(fields=fields | {"TargetUserName": "-"}, actor="ann", **columns)
    other = security(fields=fields | {"TargetUserName": "LAB\\Bob"}, actor="ann", **columns)
    windows = security(fields=fields | {"TargetUserName": "SYSTEM"}, actor="ann", **columns)
    assert set(edges(same)) == {("user:ann", "executed", "process:pc1/cmd.exe:100")}
    assert set(edges(other)) == {("user:bob", "executed", "process:pc1/cmd.exe:100")}
    assert edges(windows) == {}


def test_both_ends_of_a_connection_make_one_edge_between_hosts():
    out = connect(0, "pc1", False, "a.exe", 100, actor="ann")
    received = connect(0, "pc2", True, "svchost.exe", 900)
    assert edges(received, out) == {
        ("user:ann", "executed", "process:pc1/a.exe:100"): (out.event_id,),
        ("process:pc1/a.exe:100", "connected_to", "host:pc2"): tuple(
            sorted((out.event_id, received.event_id))
        ),
    }


def test_unknown_address_stays_an_address():
    assert set(edges(connect(0, "pc1", False, "a.exe", 100))) == {
        ("process:pc1/a.exe:100", "connected_to", "ip:10.0.0.2")
    }
    # Only the receiving end was recorded, so the opener is unknown.
    assert set(edges(connect(0, "pc2", True, "a.exe", 100))) == {
        ("ip:10.0.0.1", "connected_to", "host:pc2")
    }


def test_two_hosts_claiming_one_address_leave_it_an_address():
    claims = [connect(0, host, True, "a.exe", 100) for host in ("pc2", "pc3")]
    assert set(edges(*claims)) == {("ip:10.0.0.1", "connected_to", "ip:10.0.0.2")}


@pytest.mark.parametrize(
    "changed",
    [
        {"fields": {"SourcePort": "x", "DestinationPort": "445"}},
        {"source_ip": None},
        {"resource": "127.0.0.1"},
        {"resource": "somewhere"},
    ],
)
def test_incomplete_connection_makes_no_edge(changed):
    columns = {"source_ip": "10.0.0.1", "resource": "10.0.0.2", "action": "network_connect"}
    fields = {"SourcePort": "1", "DestinationPort": "2"}
    assert edges(make_event(**{"fields": fields, "host": "pc1"} | columns | changed)) == {}


def test_process_without_an_id_is_matched_with_the_security_log():
    sysmon = connect(0, "pc1", False, "a.exe", None, actor="ann")
    sysmon.source_fields |= {"ProcessGuid": "{1}"}
    fields = {"SourcePort": "50000", "DestPort": "445", "Direction": "%%14593"}
    fields["Application"] = "\\device\\harddiskvolume2\\windows\\system32\\a.exe"
    columns = {"source_ip": "10.0.0.1", "resource": "10.0.0.2", "action": "connection_allowed"}
    firewall = security(fields=fields, process_id=100, **columns)
    assert ("user:ann", "executed", "process:pc1/a.exe:100") in edges(sysmon, firewall)
    # Two processes fit, so neither is chosen.
    twin = security(fields=fields, process_id=101, **columns)
    assert not any(relation == "executed" for _, relation, _ in edges(sysmon, firewall, twin))


def test_file_written_through_a_share():
    fields = {"ShareLocalPath": "\\??\\C:\\", "RelativeTargetName": "Temp\\A.exe"}
    copied = security(fields=fields, action="share_file_access", actor="ann")
    assert ("user:ann", "accessed", "file:pc1/c:\\temp\\a.exe") in edges(copied)
    folder = security(
        fields=fields | {"RelativeTargetName": "\\"}, action="share_file_access", actor="ann"
    )
    assert set(edges(folder)) == {("user:ann", "accessed", "host:pc1")}


def test_process_that_writes_a_file():
    wrote = make_event(
        fields={"Image": SYSTEM32 + "a.exe"},
        host="pc1",
        process_id=100,
        action="file_create",
        resource="C:\\B.dll",
    )
    assert set(edges(wrote)) == {("process:pc1/a.exe:100", "accessed", "file:pc1/c:\\b.dll")}


def app_event(source_type: str, action: str, outcome: str = "success", **columns):
    return make_event(
        track="app_ai", source_type=source_type, action=action, outcome=outcome, **columns
    )


def test_database_export():
    query = {"actor": "svc", "host": "orders-db", "source_ip": "10.0.0.9", "resource": "o.cards"}
    export = app_event("db_audit", "SELECT", fields={"bytes_out": 500}, **query)
    empty = app_event("db_audit", "SELECT", fields={"bytes_out": 0}, **query)
    refused = app_event("db_audit", "SELECT", "denied", fields={"bytes_out": 0}, **query)
    moved = ("database:orders-db", "transferred_data_to", "ip:10.0.0.9")
    assert edges(export)[moved] == (export.event_id,)
    assert set(edges(empty)) == {("user:svc", "accessed", "database:orders-db")}
    assert edges(refused) == {}


def test_agent_tool_calls_and_escalation():
    call = {"actor": "bot", "host": "assistant", "resource": "delete_user"}
    allowed = app_event("mcp_tool_call", "tool_call", **call)
    denied = app_event("mcp_tool_call", "tool_call", "denied", **call)
    executed = ("ai_agent:bot", "executed", "mcp_tool:delete_user")
    assert set(edges(allowed)) == {executed}
    assert set(edges(allowed, escalations={allowed.event_id})) == {
        executed,
        ("ai_agent:bot", "escalated_privileges", "service:assistant"),
    }
    # A refused attempt gave no rights.
    assert edges(denied, escalations={denied.event_id}) == {}


def test_edge_without_events_is_a_hypothesis():
    graph = build_graph([])
    assert not graph.nodes
    add_relationship(graph, ("user", "ann"), "accessed", ("host", "pc1"), [], None, None)
    [(_, _, edge)] = graph.edges(data=True)
    assert edge["evidence_status"] == "hypothesized"
    event = make_event()
    add_relationship(
        graph, ("user", "ann"), "accessed", ("host", "pc1"), [event.event_id], START, START
    )
    [(_, _, edge)] = graph.edges(data=True)
    assert edge["evidence_status"] == "confirmed"


def test_order_of_events_does_not_matter():
    events = [
        start(0, 100, "cmd.exe", (50, "explorer.exe")),
        start(1, 200, "whoami.exe", (100, "cmd.exe")),
        connect(2, "pc1", False, "whoami.exe", 200, actor="ann"),
    ]
    assert edges(*events) == edges(*reversed(events))
