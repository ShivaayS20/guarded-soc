import uuid

from sqlalchemy import ARRAY, CheckConstraint, ForeignKey, String, Text, UniqueConstraint, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, CreatedAt


class TechniqueMapping(Base):
    """A technique assigned to an incident, with the events that support it."""

    __tablename__ = "technique_mappings"
    __table_args__ = (
        UniqueConstraint("incident_id", "technique_id"),
        CheckConstraint("cardinality(event_ids) > 0", name="has_evidence"),
        CheckConstraint("confidence IN ('low', 'medium', 'high')", name="confidence"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"))
    technique_id: Mapped[str] = mapped_column(
        ForeignKey("attack_techniques.technique_id"), index=True
    )
    event_ids: Mapped[list[uuid.UUID]] = mapped_column(ARRAY(Uuid))
    rationale: Mapped[str] = mapped_column(Text)
    confidence: Mapped[str] = mapped_column(String(16))
    created_at: Mapped[CreatedAt]
