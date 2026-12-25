import uuid
from datetime import datetime

from sqlalchemy import (
    ARRAY,
    CheckConstraint,
    DateTime,
    ForeignKey,
    String,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, CreatedAt


class EntityRelationship(Base):
    """One edge of an incident's attack graph."""

    __tablename__ = "entity_relationships"
    __table_args__ = (
        UniqueConstraint("incident_id", "source_id", "relation", "target_id"),
        CheckConstraint(
            "relation IN ('logged_in_from', 'accessed', 'executed', 'connected_to', "
            "'escalated_privileges', 'transferred_data_to')",
            name="relation",
        ),
        CheckConstraint("evidence_status IN ('confirmed', 'hypothesized')", name="evidence_status"),
        CheckConstraint(
            "(evidence_status = 'confirmed') = (cardinality(event_ids) > 0) "
            "AND (evidence_status = 'hypothesized' "
            "OR (first_seen IS NOT NULL AND last_seen IS NOT NULL))",
            name="confirmed_has_events",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"))
    source_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("entities.id"))
    target_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("entities.id"))
    relation: Mapped[str] = mapped_column(String(32))
    evidence_status: Mapped[str] = mapped_column(String(16))
    # Supporting events, oldest first, and the time they span.
    event_ids: Mapped[list[uuid.UUID]] = mapped_column(ARRAY(Uuid))
    first_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[CreatedAt]
