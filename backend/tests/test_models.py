import uuid
from datetime import UTC, datetime, timedelta, timezone

import pytest
from sqlalchemy.exc import IntegrityError

from app.models import Entity, Incident, IncidentEvent, PlatformUser, SecurityEvent


def make_event(**overrides) -> SecurityEvent:
    values = {
        "event_id": uuid.uuid4(),
        "dedup_key": uuid.uuid4().hex,
        "track": "host",
        "source_type": "sysmon",
        "dataset_id": "test",
        "timestamp": datetime(2020, 9, 22, 18, 53, tzinfo=UTC),
        "host": "WORKSTATION5",
        "raw_ref": {"line": 1},
        "source_fields": {"EventID": 1},
    }
    return SecurityEvent(**values | overrides)


def assert_rejected(session, row, constraint: str) -> None:
    session.add(row)
    with pytest.raises(IntegrityError, match=constraint):
        session.flush()


def test_duplicate_dedup_key_is_rejected(session):
    session.add(make_event(dedup_key="same"))
    session.flush()
    assert_rejected(session, make_event(dedup_key="same"), "uq_security_events_dedup_key")


def test_event_id_must_be_supplied(session):
    assert_rejected(session, make_event(event_id=None), "event_id")


def test_timestamp_round_trips_as_utc(session):
    ist = timezone(timedelta(hours=5, minutes=30))
    event = make_event(timestamp=datetime(2020, 9, 23, 0, 23, tzinfo=ist))
    session.add(event)
    session.flush()
    session.refresh(event)
    assert event.timestamp == datetime(2020, 9, 22, 18, 53, tzinfo=UTC)
    assert event.timestamp.utcoffset() == timedelta(0)


def test_event_needs_an_actor_host_or_source_ip(session):
    assert_rejected(session, make_event(host=None), "has_identity")


def test_unknown_track_is_rejected(session):
    assert_rejected(session, make_event(track="other"), "ck_security_events_track")


def test_entity_is_unique_per_type_and_name(session):
    session.add_all([Entity(entity_type="user", name="a"), Entity(entity_type="host", name="a")])
    session.flush()
    assert_rejected(session, Entity(entity_type="user", name="a"), "uq_entities")


def test_unknown_role_is_rejected(session):
    user = PlatformUser(username="x", password_hash="x", role="superuser")
    assert_rejected(session, user, "ck_platform_users_role")


def test_incident_links_only_existing_events(session):
    now = datetime.now(UTC)
    incident = Incident(title="t", first_event_at=now, last_event_at=now)
    event = make_event()
    session.add_all([incident, event])
    session.flush()
    session.add(IncidentEvent(incident_id=incident.id, event_id=event.event_id))
    session.flush()
    missing = IncidentEvent(incident_id=incident.id, event_id=uuid.uuid4())
    assert_rejected(session, missing, "fk_incident_events_event_id")
