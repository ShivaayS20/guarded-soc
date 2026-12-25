"""Bring agents, tools, permissions and policies in the database in line with policies.yaml."""

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, model_validator
from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from app.models import AgentPermission, AuditLog, RegisteredAgent, RegisteredTool, SecurityPolicy
from app.policies.service import Conditions, Sensitivity, ToolKind, current_version

POLICY_FILE = Path(__file__).with_name("policies.yaml")


class ConfigModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AgentConfig(ConfigModel):
    description: str
    is_internal: bool
    tools: dict[str, dict[str, int]]


class ToolConfig(ConfigModel):
    kind: ToolKind
    sensitivity: Sensitivity
    description: str


class PolicyConfig(ConfigModel):
    effect: Literal["DENY", "REQUIRE_APPROVAL"]
    reason: str
    conditions: Conditions


class GatewayConfig(ConfigModel):
    agents: dict[str, AgentConfig]
    tools: dict[str, ToolConfig]
    policies: dict[str, PolicyConfig]

    @model_validator(mode="after")
    def names_exist(self) -> "GatewayConfig":
        """A misspelled name must fail here, not silently never apply."""
        for name, agent in self.agents.items():
            unknown = agent.tools.keys() - self.tools.keys()
            if unknown:
                raise ValueError(f"{name} may use unknown tools {sorted(unknown)}")
        for name, policy in self.policies.items():
            unknown = set(policy.conditions.agents or ()) - self.agents.keys()
            unknown |= set(policy.conditions.tools or ()) - self.tools.keys()
            if unknown:
                raise ValueError(f"{name} names unknown agents or tools {sorted(unknown)}")
        return self


def load_config(file: Path = POLICY_FILE) -> GatewayConfig:
    return GatewayConfig.model_validate(yaml.safe_load(file.read_text("utf-8")))


def _seed_policies(session: Session, policies: dict[str, PolicyConfig]) -> None:
    """Store the policies. If anything changed, the changed rows get a new version."""
    stored = {row.policy_id: row for row in session.scalars(select(SecurityPolicy))}
    version, changed = current_version(session) + 1, []
    for name, policy in policies.items():
        values = {
            "effect": policy.effect,
            "reason": policy.reason,
            "conditions": policy.conditions.model_dump(exclude_none=True),
            "enabled": True,
        }
        row = stored.get(name)
        if row is None or any(getattr(row, key) != value for key, value in values.items()):
            session.merge(SecurityPolicy(policy_id=name, version=version, **values))
            changed.append(name)
    for name, row in stored.items():
        if name not in policies and row.enabled:
            row.enabled, row.version = False, version
            changed.append(name)
    if changed:
        session.add(
            AuditLog(
                actor="scripts/seed_gateway.py",
                action="policies_changed",
                outcome="success",
                details={"policies": changed, "policy_version": version},
            )
        )


def seed(session: Session, config: GatewayConfig) -> None:
    """Make the database equal to policies.yaml."""
    for name, tool in config.tools.items():
        session.merge(RegisteredTool(name=name, enabled=True, **tool.model_dump()))
    for name, agent in config.agents.items():
        values = agent.model_dump(exclude={"tools"})
        session.merge(RegisteredAgent(agent_id=name, enabled=True, **values))
    session.flush()
    old_tools = RegisteredTool.name.not_in(config.tools)
    session.execute(update(RegisteredTool).where(old_tools).values(enabled=False))
    old_agents = RegisteredAgent.agent_id.not_in(config.agents)
    session.execute(update(RegisteredAgent).where(old_agents).values(enabled=False))
    session.execute(delete(AgentPermission))
    for name, agent in config.agents.items():
        for tool, limits in agent.tools.items():
            session.add(AgentPermission(agent_id=name, tool_name=tool, constraints=limits))
    _seed_policies(session, config.policies)
    session.flush()
