import sys
from collections import Counter

import pytest
from sqlalchemy import func, select

from app.correlation.entities import entities_in
from app.correlation.incidents import create_incidents
from app.models import Entity, Incident, IncidentEvent
from scripts import correlate as command
from tests.correlation.helpers import START, make_event
from tests.evaluation.helpers import RUN_KEY


def add(session, minute: float, **columns):
    """An event that the real autostart rule finds."""
    event = make_event(minute, resource=RUN_KEY, **columns)
    session.add(event)
    session.flush()
    return event


def snapshot(session) -> tuple:
    incidents = session.execute(
        select(Incident.id, Incident.title, Incident.status, Incident.updated_at)
    ).all()
    links = session.execute(select(IncidentEvent.incident_id, IncidentEvent.event_id)).all()
    entities = session.scalars(select(Entity.id)).all()
    return sorted(incidents), sorted(links), sorted(entities)


def test_incident_is_stored_with_events_and_entities(session):
    first = add(session, 0, host="pc1", actor="ann")
    last = add(session, 5, host="pc2", actor="ann")
    assert create_incidents(session, "S1") == Counter(created=1)

    incident = session.scalars(select(Incident)).one()
    assert (incident.first_event_at, incident.last_event_at) == (START, last.timestamp)
    # One high finding, and three users or hosts.
    assert (incident.status, incident.severity, incident.risk_score) == ("open", "high", 50)
    assert set(session.scalars(select(IncidentEvent.event_id))) == {first.event_id, last.event_id}
    names = session.execute(select(Entity.entity_type, Entity.name)).all()
    assert set(names) == {("user", "ann"), ("host", "pc1"), ("host", "pc2")}


def test_running_again_changes_nothing(session):
    add(session, 0, host="pc1", actor="ann")
    add(session, 0, host="pc2", actor="bob")
    assert create_incidents(session, "S1") == Counter(created=2)
    before = snapshot(session)
    session.expire_all()
    assert create_incidents(session, "S1") == Counter(unchanged=2)
    assert snapshot(session) == before


def test_new_event_extends_the_incident(session):
    add(session, 0, host="pc1", actor="ann")
    create_incidents(session, "S1")
    late = add(session, 20, host="pc1", actor="ann")
    assert create_incidents(session, "S1") == Counter(updated=1)
    incident = session.scalars(select(Incident)).one()
    assert incident.last_event_at == late.timestamp
    assert session.scalar(select(func.count()).select_from(IncidentEvent)) == 2


def test_new_event_that_connects_two_incidents_merges_them(session):
    add(session, 0, host="pc1", actor="ann")
    add(session, 50, host="pc1", actor="ann")
    assert create_incidents(session, "S1") == Counter(created=2)
    add(session, 25, host="pc1", actor="ann")
    assert create_incidents(session, "S1") == Counter(updated=1)

    [kept] = session.scalars(select(Incident).where(Incident.status == "open"))
    [merged] = session.scalars(select(Incident).where(Incident.status == "closed"))
    assert merged.title == f"Merged into incident {kept.id}"
    assert (merged.risk_score, merged.severity) == (None, None)
    assert session.scalar(select(func.count()).where(Incident.risk_factors.is_(None))) == 1
    links = session.scalars(select(IncidentEvent.incident_id)).all()
    assert links == [kept.id] * 3
    assert (kept.last_event_at - kept.first_event_at).seconds == 50 * 60
    session.expire_all()
    assert create_incidents(session, "S1") == Counter(unchanged=1)


def test_closed_incident_reopens_only_for_new_suspicious_events(session):
    add(session, 0, host="pc1", actor="ann")
    create_incidents(session, "S1")
    incident = session.scalars(select(Incident)).one()
    incident.status = "closed"
    session.flush()
    create_incidents(session, "S1")
    assert incident.status == "closed"
    add(session, 5, host="pc1", actor="ann")
    create_incidents(session, "S1")
    assert incident.status == "open"


def test_other_scenarios_are_not_touched(session):
    add(session, 0, host="pc1", actor="ann")
    add(session, 1, host="pc1", actor="ann", dataset_id="S2")
    assert create_incidents(session, "S1") == Counter(created=1)
    assert session.scalar(select(func.count()).select_from(IncidentEvent)) == 1


def test_known_entity_keeps_its_sensitivity(session):
    session.add(Entity(entity_type="host", name="pc1", sensitivity="restricted"))
    add(session, 0, host="pc1", actor="ann")
    create_incidents(session, "S1")
    entity = session.scalars(select(Entity).where(Entity.name == "pc1")).one()
    assert entity.sensitivity == "restricted"


@pytest.mark.parametrize(
    ("columns", "expected"),
    [
        (
            {
                "host": "pc1",
                "actor": "system",
                "action": "process_create",
                "resource": "C:\\Windows\\CMD.exe",
                "process_id": 77,
            },
            {("host", "pc1"), ("process", "pc1/cmd.exe:77")},
        ),
        (
            {"host": "pc1", "action": "network_connect", "resource": "203.0.113.9"},
            {("host", "pc1"), ("ip", "203.0.113.9")},
        ),
        (
            {"source_type": "db_audit", "host": "orders-db", "actor": "svc", "resource": "a.b"},
            {("database", "orders-db"), ("user", "svc")},
        ),
        (
            {"source_type": "mcp_tool_call", "host": "app", "actor": "bot", "resource": "send"},
            {("service", "app"), ("ai_agent", "bot"), ("mcp_tool", "send")},
        ),
        (
            {"host": "pc1", "action": "file_create", "resource": "C:\\A.exe"},
            {("host", "pc1"), ("file", "pc1/c:\\a.exe")},
        ),
    ],
)
def test_entities_are_typed_and_named_like_the_labels(columns, expected):
    assert entities_in([make_event(**columns)]) == expected


def test_command_refuses_a_held_out_scenario(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["correlate.py", "SDWIN-200904032946"])
    with pytest.raises(SystemExit, match="held-out"):
        command.main()


def test_everyday_activity_creates_no_incident(session):
    """Things administrators and programs do all day, which look a little like attacks."""
    everyday = [
        {"action": "logon", "source_type": "win_security", "outcome": "success"},
        {"action": "logon", "source_type": "win_security", "outcome": "failure"},
        {"action": "process_create", "resource": r"C:\Windows\System32\cmd.exe"},
        {
            "action": "process_create",
            "resource": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "fields": {"CommandLine": "powershell.exe -File backup.ps1"},
        },
        {
            "action": "network_connect",
            "resource": "203.0.113.9",
            "fields": {"Image": r"C:\Program Files\Browser\browser.exe", "Initiated": "true"},
        },
        {"action": "registry_value_set", "resource": r"HKLM\Software\Vendor\Run"},
        {"action": "file_create", "resource": r"C:\Users\ann\Documents\report.docx"},
    ]
    for minute, columns in enumerate(everyday):
        session.add(make_event(minute, host="pc1", actor="ann", **columns))
    session.flush()
    assert create_incidents(session, "S1") == Counter()
    assert session.scalar(select(func.count()).select_from(Incident)) == 0
