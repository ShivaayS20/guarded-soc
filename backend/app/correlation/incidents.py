"""Stores correlated incidents with their risk score.

Running it again on the same events changes nothing.
"""

from collections import Counter

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.correlation.correlate import CorrelatedIncident, correlate, load_windows
from app.correlation.entities import entities_in
from app.detection.engine import detect
from app.detection.risk import RiskSettings, assess, load_risk_settings
from app.detection.rules import Rule, load_rules
from app.models import Incident
from app.repositories import incidents as repository


def score_incident(
    session: Session, incident: Incident, rules: list[Rule], settings: RiskSettings
) -> bool:
    """Score an incident from its stored events. Return whether anything changed."""
    events = repository.incident_events(session, incident.id)
    entities = {
        (entity.entity_type, entity.name): entity.sensitivity
        for entity in repository.find_entities(session, entities_in(events))
    }
    risk = assess(detect(events, rules), entities, settings)
    new = (risk.score, risk.severity, [factor.model_dump() for factor in risk.factors])
    if new == (incident.risk_score, incident.severity, incident.risk_factors):
        return False
    incident.risk_score, incident.severity, incident.risk_factors = new
    return True


def save_incident(session: Session, found: CorrelatedIncident) -> tuple[Incident, str]:
    """Create an incident, or extend the one that already holds one of the suspicious events.

    Returns the incident and "created", "updated" or "unchanged".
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
        return incident, "unchanged"
    for duplicate in duplicates:
        # New events showed that two incidents are one. The older incident takes everything.
        new |= repository.linked_event_ids(session, duplicate.id)
        repository.unlink_all_events(session, duplicate.id)
        first = min(first, duplicate.first_event_at)
        last = max(last, duplicate.last_event_at)
        duplicate.title = f"Merged into incident {incident.id}"
        duplicate.status = "closed"
        # It has no events left to explain a score.
        duplicate.risk_score = duplicate.severity = duplicate.risk_factors = None
    repository.link_events(session, incident.id, new)
    repository.add_entities(session, entities_in(found.events))
    if not existing:
        return incident, "created"
    incident.title = found.title
    incident.first_event_at = min(incident.first_event_at, first)
    incident.last_event_at = max(incident.last_event_at, last)
    incident.updated_at = func.now()
    if incident.status == "closed" and not known.issuperset(suspicious):
        # The attack went on after someone closed the incident.
        incident.status = "open"
    return incident, "updated"


def create_incidents(session: Session, dataset_id: str) -> Counter:
    """Detect, correlate, store and score one scenario. The caller commits.

    Returns how many incidents were created, updated or unchanged.
    """
    repository.lock_incidents(session)
    rules, settings = load_rules(), load_risk_settings()
    events = repository.scenario_events(session, dataset_id)
    saved = [
        save_incident(session, incident)
        for incident in correlate(events, detect(events, rules), load_windows())
    ]
    repository.set_sensitivity(session, settings.asset_sensitivity)
    results = Counter()
    for incident, result in saved:
        # Unchanged incidents are scored too, because the settings may have changed.
        rescored = score_incident(session, incident, rules, settings)
        results["updated" if rescored and result == "unchanged" else result] += 1
    return results
