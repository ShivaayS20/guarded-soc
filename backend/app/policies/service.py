"""Decides what a caller may do."""

from dataclasses import dataclass, field
from typing import Any, Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, model_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import AgentPermission, Entity, RegisteredAgent, RegisteredTool, SecurityPolicy

Outcome = Literal["ALLOW", "DENY", "REQUIRE_APPROVAL"]
ToolKind = Literal["read", "response", "outbound"]
Sensitivity = Literal["normal", "sensitive", "restricted"]


@dataclass(frozen=True)
class PolicyRequest:
    agent_id: str
    tool: str
    arguments: dict[str, Any] = field(default_factory=dict)
    # For example "host:pc1"
    target: str | None = None


@dataclass(frozen=True)
class Decision:
    outcome: Outcome
    rule_ids: tuple[str, ...]
    reason: str
    policy_version: int | None
    id: UUID = field(default_factory=uuid4)


class Conditions(BaseModel):
    """When a policy applies. Every condition that is given must hold."""

    model_config = ConfigDict(extra="forbid")

    agents: list[str] | None = None
    tools: list[str] | None = None
    tool_kinds: list[ToolKind] | None = None
    target_sensitivity: list[Sensitivity] | None = None

    @model_validator(mode="after")
    def not_empty(self) -> "Conditions":
        if not self.model_dump(exclude_none=True):
            raise ValueError("a policy needs at least one condition")
        return self

    def match(self, request: PolicyRequest, kind: str, sensitivity: str) -> bool:
        checks = (
            (self.agents, request.agent_id),
            (self.tools, request.tool),
            (self.tool_kinds, kind),
            (self.target_sensitivity, sensitivity),
        )
        return all(allowed is None or value in allowed for allowed, value in checks)


def current_version(session: Session) -> int:
    return session.scalar(select(func.coalesce(func.max(SecurityPolicy.version), 0)))


def _target_sensitivity(session: Session, target: str | None) -> str:
    kind, _, name = (target or "").partition(":")
    query = select(Entity.sensitivity).where(Entity.entity_type == kind, Entity.name == name)
    return session.scalar(query) or "normal"


def evaluate(session: Session, request: PolicyRequest) -> Decision:
    """Decide about one request. Errors are raised, and the gateway turns them into DENY."""
    version = current_version(session)

    def deny(rule_id: str, reason: str) -> Decision:
        return Decision("DENY", (rule_id,), reason, version)

    agent = session.get(RegisteredAgent, request.agent_id)
    if agent is None or not agent.enabled:
        return deny("agent-not-registered", "The agent is not registered or is switched off")
    tool = session.get(RegisteredTool, request.tool)
    if tool is None or not tool.enabled:
        return deny("tool-not-registered", "The tool is not registered or is switched off")
    permission = session.get(AgentPermission, (request.agent_id, request.tool))
    if permission is None:
        return deny("tool-not-permitted", "The agent has no permission for this tool")
    for name, highest in permission.constraints.items():
        value = request.arguments.get(name)
        if value is not None and value > highest:
            return deny("argument-over-limit", f"{name} may be at most {highest}")

    sensitivity = _target_sensitivity(session, request.target)
    policies = session.scalars(
        select(SecurityPolicy).where(SecurityPolicy.enabled).order_by(SecurityPolicy.policy_id)
    )
    matching = []
    for policy in policies:
        conditions = Conditions.model_validate(policy.conditions)
        if conditions.match(request, tool.kind, sensitivity):
            matching.append(policy)
    for effect in ("DENY", "REQUIRE_APPROVAL"):
        found = [policy for policy in matching if policy.effect == effect]
        if found:
            rule_ids = tuple(policy.policy_id for policy in found)
            reason = "; ".join(policy.reason for policy in found)
            return Decision(effect, rule_ids, reason, version)
    return Decision("ALLOW", ("agent-permission",), "The agent may use this tool", version)
