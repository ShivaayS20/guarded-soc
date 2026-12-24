import uuid

from sqlalchemy import CheckConstraint, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, CreatedAt


class Entity(Base):
    """A monitored thing seen in events. Not a GuardedSOC login (see PlatformUser)."""

    __tablename__ = "entities"
    __table_args__ = (
        UniqueConstraint("entity_type", "name"),
        CheckConstraint(
            "entity_type IN ('user', 'host', 'ip', 'process', 'service', 'database', 'file', "
            "'ai_agent', 'mcp_tool')",
            name="entity_type",
        ),
        CheckConstraint("sensitivity IN ('normal', 'sensitive', 'restricted')", name="sensitivity"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    entity_type: Mapped[str] = mapped_column(String(16))
    name: Mapped[str] = mapped_column(Text)
    sensitivity: Mapped[str] = mapped_column(String(16), server_default="normal")
    attributes: Mapped[dict] = mapped_column(JSONB, server_default="{}")
    created_at: Mapped[CreatedAt]
