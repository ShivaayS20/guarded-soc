import uuid

from sqlalchemy import CheckConstraint, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, CreatedAt


class PlatformUser(Base):
    """Someone who logs in to GuardedSOC. Monitored users are entities."""

    __tablename__ = "platform_users"
    __table_args__ = (CheckConstraint("role IN ('analyst', 'administrator')", name="role"),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    password_hash: Mapped[str] = mapped_column(Text)
    role: Mapped[str] = mapped_column(String(16))
    created_at: Mapped[CreatedAt]
