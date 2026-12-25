import uuid
from datetime import datetime
from decimal import Decimal

from sqlalchemy import ARRAY, CheckConstraint, DateTime, ForeignKey, Numeric, String, Text, Uuid
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, CreatedAt


class InvestigationRun(Base):
    """One investigation of an incident, with what it used."""

    __tablename__ = "investigation_runs"
    __table_args__ = (
        CheckConstraint("status IN ('running', 'completed', 'partial', 'failed')", name="status"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    incident_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"), index=True
    )
    status: Mapped[str] = mapped_column(String(16), server_default="running")
    models: Mapped[dict] = mapped_column(JSONB, server_default="{}")
    limits: Mapped[dict] = mapped_column(JSONB)
    tool_calls: Mapped[int] = mapped_column(server_default="0")
    input_tokens: Mapped[int] = mapped_column(server_default="0")
    output_tokens: Mapped[int] = mapped_column(server_default="0")
    # At list price
    estimated_cost_usd: Mapped[Decimal] = mapped_column(Numeric(12, 6), server_default="0")
    created_at: Mapped[CreatedAt]
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AgentFinding(Base):
    """What one agent reported in one run. An agent can run more than once."""

    __tablename__ = "agent_findings"
    __table_args__ = (
        CheckConstraint("status IN ('completed', 'partial', 'failed')", name="status"),
        CheckConstraint("status = 'failed' OR findings IS NOT NULL", name="has_findings"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    run_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("investigation_runs.id", ondelete="CASCADE"), index=True
    )
    agent_id: Mapped[str] = mapped_column(ForeignKey("registered_agents.agent_id"))
    status: Mapped[str] = mapped_column(String(16))
    findings: Mapped[dict | None] = mapped_column(JSONB(none_as_null=True))
    event_ids: Mapped[list[uuid.UUID]] = mapped_column(ARRAY(Uuid))
    limit_hit: Mapped[str | None] = mapped_column(String(32))
    error: Mapped[str | None] = mapped_column(Text)
    usage: Mapped[dict] = mapped_column(JSONB)
    created_at: Mapped[CreatedAt]
