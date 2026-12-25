import random

import pytest
from pydantic import ValidationError

from app.correlation.correlate import correlate, load_windows
from app.detection.engine import Detection
from tests.correlation.helpers import group, make_event, members


@pytest.mark.parametrize(
    ("window", "columns", "fields"),
    [
        (60, {"session_id": "pc1:0xabc"}, {}),
        (60, {"host": "pc1", "process_id": 900}, {}),
        (60, {"host": "pc1"}, {"ProcessGuid": "{A-1}"}),
        (30, {"actor": "ann"}, {}),
        (30, {"source_ip": "203.0.113.9"}, {}),
        (30, {"host": "pc1", "resource": "C:\\x.exe"}, {}),
        (10, {"host": "pc1"}, {}),
    ],
    ids=["session", "process", "process GUID", "user", "address", "resource", "host"],
)
def test_shared_evidence_joins_only_within_its_window(window, columns, fields):
    first = make_event(0, fields, **columns)
    near = make_event(window, fields, **columns)
    far = make_event(2 * window + 0.1, fields, **columns)
    assert members(group([first, near, far])) == [[first, near], [far]]


def test_user_is_followed_across_hosts():
    events = [make_event(0, host="pc1", actor="ann"), make_event(5, host="pc2", actor="Ann")]
    assert members(group(events)) == [events]


def test_different_users_stay_separate_even_on_one_host():
    ann = make_event(0, host="pc1", actor="ann", resource="hklm\\run")
    bob = make_event(1, host="pc1", actor="bob", resource="hklm\\run")
    assert members(group([ann, bob])) == [[ann], [bob]]


def test_event_without_a_user_joins_the_nearest_incident_and_connects_no_users():
    ann = make_event(0, host="pc1", actor="ann")
    unnamed = make_event(4, host="pc1")
    bob = make_event(6, host="pc1", actor="bob")
    assert members(group([ann, unnamed, bob])) == [[ann], [unnamed, bob]]


@pytest.mark.parametrize(
    "columns",
    [
        {"actor": "system"},
        {"actor": "pc9$"},
        {"session_id": "0x3e7"},
        {"source_ip": "127.0.0.1"},
        {"source_ip": "fe80::1"},
        {"process_id": 4},
    ],
)
def test_values_that_every_host_has_connect_nothing(columns):
    # The host is the only thing left that could connect them, so give each event its own.
    first, second = make_event(0, host="pc1", **columns), make_event(1, host="pc2", **columns)
    assert len(group([first, second])) == 2


def test_own_address_of_a_host_does_not_connect_its_users():
    events = [
        make_event(0, host="pc1", action="network_connect", source_ip="10.0.0.5", actor=name)
        for name in ("ann", "bob")
    ]
    assert len(group(events)) == 2


def test_two_hosts_that_contact_one_address_are_connected_when_no_user_is_named():
    address = "203.0.113.9"
    events = [make_event(0, host="pc1", resource=address)]
    events.append(make_event(1, host="pc2", resource=address))
    assert members(group(events)) == [events]


def test_events_of_one_detection_are_never_split():
    events = [make_event(0, actor="ann"), make_event(500, actor="bob")]
    detection = Detection("r", "Finding", "low", tuple(event.event_id for event in events))
    assert len(correlate(events, [detection], load_windows())) == 1


def test_logon_and_its_connection_are_context():
    access = make_event(1, host="pc2", actor="ann", session_id="pc2:0xabc", action="share_access")
    client = {"source_ip": "10.0.0.5"}
    port = {"IpPort": "50000"}
    logon = make_event(0, port, host="pc2", session_id="pc2:0xabc", action="logon", **client)
    connect = {"action": "network_connect", "host": "pc1", **client}
    same_port = make_event(0, {"SourcePort": "50000"}, **connect)
    other_port = make_event(0, {"SourcePort": "50001"}, **connect)
    other_logon = make_event(0, host="pc2", session_id="pc2:0xdef", action="logon")
    [incident] = group([access], [logon, same_port, other_port, other_logon])
    assert set(incident.context) == {logon, same_port}


def started(minute: float, pid: int, parent: int) -> object:
    fields = {"ParentProcessId": str(parent)}
    return make_event(minute, fields, host="pc1", action="process_create", process_id=pid)


def test_parent_and_descendants_are_context_but_siblings_are_not():
    parent, suspicious = started(0, 100, 50), started(1, 200, 100)
    child, grandchild = started(2, 300, 200), started(3, 400, 300)
    sibling = started(2, 500, 100)
    traffic = make_event(4, host="pc1", action="connection_allowed", process_id=400)
    unrelated = make_event(4, host="pc1", action="connection_allowed", process_id=500)
    [incident] = group([suspicious], [parent, child, grandchild, sibling, traffic, unrelated])
    assert set(incident.context) == {parent, child, grandchild, traffic}


def test_security_log_names_the_parent_in_process_id():
    suspicious = make_event(1, host="pc1", action="registry_value_set", process_id=0x1F4)
    child = make_event(
        2,
        {"ProcessId": "0x1f4", "NewProcessId": "0x2f4"},
        host="pc1",
        source_type="win_security",
        action="process_create",
        process_id=0x2F4,
    )
    [incident] = group([suspicious], [child])
    assert incident.context == (child,)


def test_processes_that_name_each_other_as_parent_do_not_loop():
    one, two = started(0, 100, 200), started(1, 200, 100)
    [incident] = group([one], [two])
    assert set(incident.events) == {one, two}


def test_suspicious_event_is_never_context_of_another_incident():
    events = [started(0, 100, 50), started(1, 200, 100), make_event(2, host="pc1", actor="ann")]
    incidents = group(events)
    ids = [event.event_id for incident in incidents for event in incident.events]
    assert len(ids) == len(set(ids)) == 3


def test_result_does_not_depend_on_input_order():
    names = ("ann", "bob", None)
    events = [make_event(i * 3, host="pc1", actor=names[i % 3]) for i in range(12)]
    expected = members(group(events))
    for seed in range(5):
        shuffled = random.Random(seed).sample(events, len(events))
        assert members(group(shuffled)) == expected


def test_title_uses_the_most_severe_finding():
    event = make_event(host="pc1", actor="ann")
    detections = [
        Detection("a", "Small", "low", (event.event_id,)),
        Detection("b", "Large", "high", (event.event_id,)),
    ]
    [incident] = correlate([event], detections, load_windows())
    assert incident.title == "Large (ann on pc1)"


def test_no_detections_give_no_incidents():
    assert group([], [make_event(host="pc1")]) == []


def test_settings_reject_unknown_and_unusable_windows(tmp_path):
    file = tmp_path / "correlation.yaml"
    good = load_windows().model_dump()
    for bad in ({**good, "hots": 5}, {**good, "host": 0}):
        file.write_text(f"window_minutes: {bad}")
        with pytest.raises(ValidationError):
            load_windows(file)
