from sqlalchemy import ARRAY, ForeignKey, String, Text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class AttackTechnique(Base):
    """One current MITRE ATT&CK Enterprise technique, loaded from the official STIX data."""

    __tablename__ = "attack_techniques"

    technique_id: Mapped[str] = mapped_column(String(16), primary_key=True)
    # T1078 for T1078.002
    parent_id: Mapped[str | None] = mapped_column(
        ForeignKey("attack_techniques.technique_id"), index=True
    )
    stix_id: Mapped[str] = mapped_column(String(64), unique=True)
    name: Mapped[str] = mapped_column(Text)
    description: Mapped[str] = mapped_column(Text)
    url: Mapped[str] = mapped_column(Text)
    # [{"id": "TA0008", "name": "Lateral Movement"}]
    tactics: Mapped[list] = mapped_column(JSONB)
    platforms: Mapped[list[str]] = mapped_column(ARRAY(Text))
    attack_version: Mapped[str] = mapped_column(String(16))
