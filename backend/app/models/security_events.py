import uuid
from datetime import datetime

from sqlalchemy import BigInteger, CheckConstraint, DateTime, String, Text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, CreatedAt


class SecurityEvent(Base):
    """One normalized event from either data track."""

    __tablename__ = "security_events"
    __table_args__ = (
        CheckConstraint("track IN ('host', 'app_ai')", name="track"),
        CheckConstraint(
            "actor IS NOT NULL OR host IS NOT NULL OR source_ip IS NOT NULL",
            name="has_identity",
        ),
    )

    # UUIDv5 of dedup_key, set by ingestion. There is deliberately no default:
    # a random ID would break ground-truth labels when the database is rebuilt.
    event_id: Mapped[uuid.UUID] = mapped_column(primary_key=True)
    source_event_id: Mapped[str | None] = mapped_column(Text)
    dedup_key: Mapped[str] = mapped_column(String(64), unique=True)

    track: Mapped[str] = mapped_column(String(16))
    source_type: Mapped[str] = mapped_column(String(32), index=True)
    dataset_id: Mapped[str] = mapped_column(Text, index=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)

    actor: Mapped[str | None] = mapped_column(Text, index=True)
    host: Mapped[str | None] = mapped_column(Text, index=True)
    source_ip: Mapped[str | None] = mapped_column(Text, index=True)
    session_id: Mapped[str | None] = mapped_column(Text, index=True)
    process_id: Mapped[int | None] = mapped_column(BigInteger)
    resource: Mapped[str | None] = mapped_column(Text)
    action: Mapped[str | None] = mapped_column(Text)
    outcome: Mapped[str | None] = mapped_column(Text)
    category: Mapped[str | None] = mapped_column(Text)

    raw_ref: Mapped[dict] = mapped_column(JSONB)
    source_fields: Mapped[dict] = mapped_column(JSONB)
    ingested_at: Mapped[CreatedAt]
