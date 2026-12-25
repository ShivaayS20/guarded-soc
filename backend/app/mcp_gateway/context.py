"""Proof that the gateway allowed a call. It works only once."""

from dataclasses import dataclass
from uuid import UUID


@dataclass(frozen=True)
class GatewayContext:
    agent_id: str
    tool: str
    run_id: UUID
    request_id: UUID
    decision_id: UUID


class InvalidContext(Exception):
    pass


_issued: dict[UUID, GatewayContext] = {}


def issue_context(context: GatewayContext) -> GatewayContext:
    _issued[context.request_id] = context
    return context


def use_context(context: GatewayContext, tool: str) -> None:
    if not isinstance(context, GatewayContext) or context.tool != tool:
        raise InvalidContext(f"{tool} can only be called through the gateway")
    if _issued.get(context.request_id) is not context:
        raise InvalidContext(f"{tool} was called with a forged or used context")
    del _issued[context.request_id]
