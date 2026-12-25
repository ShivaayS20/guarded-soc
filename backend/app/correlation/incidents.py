"""Stores correlated incidents. Running it again on the same events changes nothing."""

from collections import Counter

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.correlation.correlate import CorrelatedIncident, correlate, load_windows
from app.correlation.entities import entities_in
from app.detection.engine import detect
from app.detection.rules import load_rules
from app.models import Incident
from app.repositories import incidents as repository


def save_incident(session: Session, found: CorrelatedIncident) -> str:
    """Create an incident, or extend the one that already holds one of the suspicious events.

    Returns "created", "updated" or "unchanged".
    """
    suspicious = [event.event_id for event in found.suspicious]
    first, last = found.events[0].timestamp, found.events[-1].timestamp
    existing = repository.incidents_with_events(session, suspicious)
    if existing:
        incident, *duplicates = existing
        known = repository.linked_event_ids(session, incident.id)
    else:
        incident, duplicates, known = Incident(title=found.title, first_event_at=first), [], set()
        incident.last_event_at = last
        session.add(incident)
        session.flush()

    new = {event.event_id for event in found.events} - known
    if not new and not duplicates:
        return "unchanged"
    for duplicate in duplicates:
        # New events showed that two incidents are one. The older incident takes everything.
        new |= repository.linked_event_ids(session, duplicate.id)
        repository.unlink_all_events(session, duplicate.id)
        first = min(first, duplicate.first_event_at)
        last = max(last, duplicate.last_event_at)
        duplicate.title = f"Merged into incident {incident.id}"
        duplicate.status = "closed"
    repository.link_events(session, incident.id, new)
    repository.add_entities(session, entities_in(found.events))
    if not existing:
        return "created"
    incident.title = found.title
    incident.first_event_at = min(incident.first_event_at, first)
    incident.last_event_at = max(incident.last_event_at, last)
    incident.updated_at = func.now()
    if incident.status == "closed" and not known.issuperset(suspicious):
        # The attack went on after someone closed the incident.
        incident.status = "open"
    return "updated"


def create_incidents(session: Session, dataset_id: str) -> Counter:
    """Detect, correlate and store one scenario. Returns counts by result. The caller commits."""
    repository.lock_incidents(session)
    events = repository.scenario_events(session, dataset_id)
    found = correlate(events, detect(events, load_rules()), load_windows())
    return Counter(save_incident(session, incident) for incident in found)
