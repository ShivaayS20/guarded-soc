"""The only way for agents to reach protected data. Any error means DENY."""

import hashlib
import json
import logging
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from uuid import UUID, uuid4

from pydantic import ValidationError
from sqlalchemy import select, text
from sqlalchemy.orm import Session, sessionmaker

from app.mcp_gateway.context import GatewayContext, issue_context
from app.mcp_gateway.handles import ToolHandle, ToolResult
from app.models import AgentPermission, AuditLog, GatewayRequest, RegisteredAgent
from app.policies.service import Decision, PolicyRequest, evaluate
from app.schemas.problems import describe
from app.tools.protected import events

logger = logging.getLogger(__name__)
POLICY_TIMEOUT = "2s"


@dataclass(frozen=True)
class ProtectedTool:
    function: Callable[[Session, GatewayContext, Any], events.Output]
    arguments: type[events.Arguments]
    description: str


TOOLS = {
    "get_incident_context": ProtectedTool(
        events.get_incident_context,
        events.NoArguments,
        "The incident: title, risk, what the detection rules found, the entities and the events "
        "that are already linked to it.",
    ),
    "search_events": ProtectedTool(
        events.search_events,
        events.SearchEvents,
        "Search all recorded events by text, host, action, log type and time. Oldest first.",
    ),
    "get_event_details": ProtectedTool(
        events.get_event_details,
        events.EventDetails,
        "All recorded fields of up to 5 events.",
    ),
    "get_related_events": ProtectedTool(
        events.get_related_events,
        events.RelatedEvents,
        "Events that share a process, logon session or network connection with one event.",
    ),
}


class UnknownAgent(Exception):
    pass


class Gateway:
    def __init__(self, sessions: sessionmaker[Session]) -> None:
        # Own sessions, so records stay if the caller fails
        self.sessions = sessions

    def handles_for(self, agent_id: str, run_id: UUID) -> list[ToolHandle]:
        """The tools that an internal agent may use, bound to its identity and run."""
        with self.sessions() as session:
            agent = session.get(RegisteredAgent, agent_id)
            if agent is None or not agent.is_internal or not agent.enabled:
                raise UnknownAgent(f"{agent_id} is not a registered internal agent")
            query = select(AgentPermission.tool_name).where(AgentPermission.agent_id == agent_id)
            permitted = set(session.scalars(query))
        return [self._handle(agent_id, run_id, name) for name in TOOLS if name in permitted]

    def _handle(self, agent_id: str, run_id: UUID, name: str) -> ToolHandle:
        def call(arguments: dict[str, Any]) -> ToolResult:
            return self.call(agent_id, run_id, name, arguments)

        tool = TOOLS[name]
        return ToolHandle(name, tool.description, tool.arguments.model_json_schema(), call)

    def call(
        self, agent_id: str, run_id: UUID, name: str, arguments: dict[str, Any]
    ) -> ToolResult:
        """Decide, record and run one call. The identity comes from the handle."""
        given = None
        if name not in TOOLS:
            decision = Decision("DENY", ("tool-not-registered",), "The tool does not exist", None)
        else:
            try:
                given = TOOLS[name].arguments.model_validate(arguments)
                request = PolicyRequest(agent_id, name, given.model_dump(), given.target)
                decision = self.decide(request)
            except ValidationError as error:
                decision = Decision("DENY", ("invalid-arguments",), describe(error), None)
        try:
            request_id = self._record(agent_id, run_id, name, arguments, decision)
        except Exception:
            logger.exception("a gateway request could not be recorded", extra={"tool": name})
            return ToolResult("DENY", {"error": "the request could not be recorded"})
        if decision.outcome != "ALLOW":
            return ToolResult(decision.outcome, {"error": decision.reason, "executed": False})

        try:
            with self.sessions() as session:
                context = GatewayContext(agent_id, name, run_id, request_id, decision.id)
                output = TOOLS[name].function(session, issue_context(context), given)
            result = ToolResult("ALLOW", output.content, output.event_ids)
        except events.NotFound as error:
            result = ToolResult("ERROR", {"error": str(error)})
        except Exception:
            logger.exception("a protected tool failed", extra={"tool": name})
            result = ToolResult("ERROR", {"error": "the tool failed"})
        with self.sessions() as session:
            request = session.get(GatewayRequest, request_id)
            request.execution = "succeeded" if result.status == "ALLOW" else "failed"
            session.commit()
        return result

    def decide(self, request: PolicyRequest) -> Decision:
        """Ask the policy service. Runs nothing. An error or a timeout means DENY."""
        try:
            with self.sessions() as session:
                session.execute(text(f"SET LOCAL statement_timeout = '{POLICY_TIMEOUT}'"))
                return evaluate(session, request)
        except Exception:
            logger.exception("the policy service failed", extra={"tool": request.tool})
            return Decision("DENY", ("policy-error",), "The policy service failed", None)

    def _record(
        self, agent_id: str, run_id: UUID, name: str, arguments: dict, decision: Decision
    ) -> UUID:
        canonical = json.dumps(arguments, sort_keys=True, default=str)
        request = GatewayRequest(
            id=uuid4(),
            decision_id=decision.id,
            agent_id=agent_id,
            tool_name=name,
            run_id=run_id,
            arguments=arguments,
            arguments_hash=hashlib.sha256(canonical.encode()).hexdigest(),
            decision=decision.outcome,
            rule_ids=list(decision.rule_ids),
            reason=decision.reason,
            policy_version=decision.policy_version,
            execution="started" if decision.outcome == "ALLOW" else "not_executed",
        )
        with self.sessions() as session:
            session.add(request)
            session.add(
                AuditLog(
                    actor=agent_id,
                    action="gateway_request",
                    target=name,
                    outcome=decision.outcome,
                    details={"request_id": str(request.id), "rule_ids": list(decision.rule_ids)},
                )
            )
            session.commit()
            return request.id
