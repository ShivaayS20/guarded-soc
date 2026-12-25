from collections.abc import Iterable
from datetime import datetime
from uuid import UUID

from sqlalchemy import ARRAY, Text, Uuid, any_, delete, func, literal, select, update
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


def set_sensitivity(session: Session, inventory: dict[str, dict[str, str]]) -> None:
    """Apply the asset inventory, given as {type: {name: sensitivity}}, to known entities."""
    for kind, assets in inventory.items():
        for name, sensitivity in assets.items():
            session.execute(
                update(Entity)
                .where(Entity.entity_type == kind, Entity.name == name)
                .where(Entity.sensitivity != sensitivity)
                .values(sensitivity=sensitivity)
            )


def find_entities(session: Session, wanted: set[tuple[str, str]]) -> list[Entity]:
    """Stored entities for (type, name) pairs, sorted by type and name."""
    names = literal(sorted({name for _, name in wanted}), ARRAY(Text))
    query = select(Entity).where(Entity.name == any_(names))
    return [
        entity
        for entity in session.scalars(query.order_by(Entity.entity_type, Entity.name))
        if (entity.entity_type, entity.name) in wanted
    ]


def incident_events(session: Session, incident_id: UUID) -> list[SecurityEvent]:
    """All events of an incident, oldest first."""
    query = (
        select(SecurityEvent)
        .join(IncidentEvent)
        .where(IncidentEvent.incident_id == incident_id)
        .order_by(SecurityEvent.timestamp, SecurityEvent.event_id)
    )
    return list(session.scalars(query))


def list_incidents(
    session: Session,
    *,
    status: str | None,
    severity: str | None,
    start: datetime | None,
    end: datetime | None,
    limit: int,
    offset: int,
) -> tuple[int, list[Incident]]:
    """Return the total match count and one page, highest risk first.

    An incident matches a time range if any part of it lies inside.
    """
    conditions = []
    if status is not None:
        conditions.append(Incident.status == status)
    if severity is not None:
        conditions.append(Incident.severity == severity)
    if start is not None:
        conditions.append(Incident.last_event_at >= start)
    if end is not None:
        conditions.append(Incident.first_event_at < end)
    total = session.scalar(select(func.count()).select_from(Incident).where(*conditions))
    page = (
        select(Incident)
        .where(*conditions)
        # The ID breaks ties so that pages never overlap.
        .order_by(
            Incident.risk_score.desc().nulls_last(), Incident.last_event_at.desc(), Incident.id
        )
        .limit(limit)
        .offset(offset)
    )
    return total, list(session.scalars(page))


def scenario_events(session: Session, dataset_id: str) -> list[SecurityEvent]:
    query = select(SecurityEvent).where(SecurityEvent.dataset_id == dataset_id)
    return list(session.scalars(query))
