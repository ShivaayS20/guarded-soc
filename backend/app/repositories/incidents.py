from collections.abc import Iterable
from uuid import UUID

from sqlalchemy import ARRAY, Uuid, any_, delete, func, literal, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.models import Entity, Incident, IncidentEvent, SecurityEvent


def lock_incidents(session: Session) -> None:
    """Wait until no other transaction is creating incidents. Released at commit or rollback."""
    session.execute(select(func.pg_advisory_xact_lock(func.hashtext("incidents"))))


def incidents_with_events(session: Session, event_ids: list[UUID]) -> list[Incident]:
    """Incidents linked to any of these events, oldest first."""
    linked = select(IncidentEvent.incident_id).where(
        IncidentEvent.event_id == any_(literal(event_ids, ARRAY(Uuid)))
    )
    query = select(Incident).where(Incident.id.in_(linked))
    return list(session.scalars(query.order_by(Incident.created_at, Incident.id)))


def linked_event_ids(session: Session, incident_id: UUID) -> set[UUID]:
    query = select(IncidentEvent.event_id).where(IncidentEvent.incident_id == incident_id)
    return set(session.scalars(query))


def link_events(session: Session, incident_id: UUID, event_ids: Iterable[UUID]) -> None:
    rows = [{"incident_id": incident_id, "event_id": event_id} for event_id in event_ids]
    if rows:
        session.execute(insert(IncidentEvent).on_conflict_do_nothing(), rows)


def unlink_all_events(session: Session, incident_id: UUID) -> None:
    session.execute(delete(IncidentEvent).where(IncidentEvent.incident_id == incident_id))


def add_entities(session: Session, entities: set[tuple[str, str]]) -> None:
    """Add entities that are not known yet. Known ones keep their sensitivity and attributes."""
    rows = [{"entity_type": kind, "name": name} for kind, name in sorted(entities)]
    if rows:
        session.execute(insert(Entity).on_conflict_do_nothing(), rows)


def scenario_events(session: Session, dataset_id: str) -> list[SecurityEvent]:
    query = select(SecurityEvent).where(SecurityEvent.dataset_id == dataset_id)
    return list(session.scalars(query))
