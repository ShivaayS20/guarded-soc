"""Who may call which tool, the rules on top of that, and every request that was made."""

import uuid

from sqlalchemy import ARRAY, CheckConstraint, ForeignKey, String, Text, Uuid
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, CreatedAt


class RegisteredAgent(Base):
    __tablename__ = "registered_agents"
    __table_args__ = (
        # Internal agents never log in with a key
        CheckConstraint("NOT is_internal OR api_key_hash IS NULL", name="internal_has_no_key"),
    )

    agent_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    description: Mapped[str] = mapped_column(Text)
    is_internal: Mapped[bool]
    api_key_hash: Mapped[str | None] = mapped_column(String(64), unique=True)
    enabled: Mapped[bool] = mapped_column(server_default="true")
    created_at: Mapped[CreatedAt]


class RegisteredTool(Base):
    __tablename__ = "registered_tools"
    __table_args__ = (
        CheckConstraint("kind IN ('read', 'response', 'outbound')", name="kind"),
        CheckConstraint(
            "sensitivity IN ('normal', 'sensitive', 'restricted')", name="sensitivity"
        ),
    )

    name: Mapped[str] = mapped_column(String(64), primary_key=True)
    description: Mapped[str] = mapped_column(Text)
    kind: Mapped[str] = mapped_column(String(16))
    sensitivity: Mapped[str] = mapped_column(String(16))
    enabled: Mapped[bool] = mapped_column(server_default="true")
    created_at: Mapped[CreatedAt]


class AgentPermission(Base):
    """An agent may use a tool only if this row exists."""

    __tablename__ = "agent_permissions"

    agent_id: Mapped[str] = mapped_column(
        ForeignKey("registered_agents.agent_id", ondelete="CASCADE"), primary_key=True
    )
    tool_name: Mapped[str] = mapped_column(
        ForeignKey("registered_tools.name", ondelete="CASCADE"), primary_key=True
    )
    # For example {"limit": 50}
    constraints: Mapped[dict] = mapped_column(JSONB, server_default="{}")
    created_at: Mapped[CreatedAt]


class SecurityPolicy(Base):
    """A rule that restricts calls which the permissions allow."""

    __tablename__ = "security_policies"
    __table_args__ = (
        CheckConstraint("effect IN ('DENY', 'REQUIRE_APPROVAL')", name="effect"),
        CheckConstraint("version > 0", name="version"),
    )

    policy_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    effect: Mapped[str] = mapped_column(String(16))
    reason: Mapped[str] = mapped_column(Text)
    conditions: Mapped[dict] = mapped_column(JSONB)
    # Never deleted, only switched off
    enabled: Mapped[bool] = mapped_column(server_default="true")
    # Policy version in which this row changed
    version: Mapped[int]
    created_at: Mapped[CreatedAt]


class GatewayRequest(Base):
    """One request to the gateway, permitted or not."""

    __tablename__ = "gateway_requests"
    __table_args__ = (
        CheckConstraint("decision IN ('ALLOW', 'DENY', 'REQUIRE_APPROVAL')", name="decision"),
        CheckConstraint(
            "execution IN ('not_executed', 'started', 'succeeded', 'failed')", name="execution"
        ),
        CheckConstraint(
            "decision = 'ALLOW' OR execution = 'not_executed'", name="only_allowed_run"
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True)
    decision_id: Mapped[uuid.UUID]
    # No foreign keys, unknown names are recorded too
    agent_id: Mapped[str] = mapped_column(Text, index=True)
    tool_name: Mapped[str] = mapped_column(Text)
    run_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, index=True)
    arguments: Mapped[dict] = mapped_column(JSONB)
    arguments_hash: Mapped[str] = mapped_column(String(64))
    decision: Mapped[str] = mapped_column(String(16))
    rule_ids: Mapped[list[str]] = mapped_column(ARRAY(Text))
    reason: Mapped[str] = mapped_column(Text)
    # Empty if no policy was read
    policy_version: Mapped[int | None]
    execution: Mapped[str] = mapped_column(String(16))
    created_at: Mapped[CreatedAt] = mapped_column(index=True)
