from uuid import UUID

from sqlalchemy import delete, select
from sqlalchemy.orm import Session, aliased

from app.models import Entity, EntityRelationship


def find_relationships(
    session: Session, incident_id: UUID
) -> list[tuple[EntityRelationship, Entity, Entity]]:
    """Relationships of an incident, each with its source and target entity."""
    source, target = aliased(Entity), aliased(Entity)
    query = (
        select(EntityRelationship, source, target)
        .join(source, source.id == EntityRelationship.source_id)
        .join(target, target.id == EntityRelationship.target_id)
        .where(EntityRelationship.incident_id == incident_id)
        .order_by(EntityRelationship.first_seen, EntityRelationship.id)
    )
    return [tuple(row) for row in session.execute(query)]


def delete_relationships(session: Session, incident_id: UUID) -> None:
    session.execute(delete(EntityRelationship).where(EntityRelationship.incident_id == incident_id))
