"""The gateway boundary: who gets through, what is recorded, and that errors mean DENY."""

import copy
import uuid
from dataclasses import replace

import pytest
from sqlalchemy import select, text

from app.mcp_gateway import gateway as gateway_module
from app.mcp_gateway.context import GatewayContext, InvalidContext, issue_context, use_context
from app.mcp_gateway.gateway import UnknownAgent
from app.mcp_gateway.handles import ToolHandle
from app.models import AgentPermission, AuditLog, GatewayRequest, RegisteredAgent
from app.policies.service import Decision
from app.tools.protected import events as protected
from tests.gateway.conftest import AGENT


def requests(session) -> list[GatewayRequest]:
    session.expire_all()
    return list(session.scalars(select(GatewayRequest).order_by(GatewayRequest.created_at)))


def make_context(tool: str = "search_events") -> GatewayContext:
    return GatewayContext(AGENT, tool, uuid.uuid4(), uuid.uuid4(), uuid.uuid4())


def test_allowed_call_runs_and_is_recorded(session, tools, run_id):
    result = tools["search_events"].call({"host": "pc1"})
    assert result.status == "ALLOW" and result.content["total"] == 3
    [request] = requests(session)
    assert (request.agent_id, request.run_id) == (AGENT, run_id)
    assert (request.decision, request.execution) == ("ALLOW", "succeeded")
    assert request.rule_ids == ["agent-permission"]
    assert request.policy_version == 1
    assert request.arguments == {"host": "pc1"} and len(request.arguments_hash) == 64
    audit = session.scalars(select(AuditLog).where(AuditLog.action == "gateway_request")).one()
    assert (audit.actor, audit.target, audit.outcome) == (AGENT, "search_events", "ALLOW")
    assert audit.details["request_id"] == str(request.id)


def test_unregistered_tool_is_denied(session, gateway, run_id):
    result = gateway.call(AGENT, run_id, "run_sql", {"sql": "x"})
    assert result.status == "DENY"
    [request] = requests(session)
    assert (request.rule_ids, request.execution) == (["tool-not-registered"], "not_executed")


def test_missing_permission_is_denied(session, tools, run_id):
    # The handle was made while the permission still existed.
    session.delete(session.get(AgentPermission, (AGENT, "search_events")))
    session.flush()
    assert tools["search_events"].call({}).status == "DENY"
    assert requests(session)[0].rule_ids == ["tool-not-permitted"]


def test_policy_exception_is_denied(session, tools, monkeypatch):
    def broken(*_):
        raise KeyError("secret detail")

    monkeypatch.setattr(gateway_module, "evaluate", broken)
    result = tools["search_events"].call({})
    assert result.status == "DENY" and "secret" not in str(result.content)
    assert requests(session)[0].rule_ids == ["policy-error"]


def test_policy_timeout_is_denied(session, tools, monkeypatch):
    monkeypatch.setattr(gateway_module, "POLICY_TIMEOUT", "50ms")
    monkeypatch.setattr(
        gateway_module, "evaluate", lambda session, _: session.execute(text("SELECT pg_sleep(5)"))
    )
    assert tools["search_events"].call({}).status == "DENY"
    [request] = requests(session)
    assert (request.rule_ids, request.execution) == (["policy-error"], "not_executed")


def test_required_approval_does_not_run_the_tool(session, tools, monkeypatch):
    decision = Decision("REQUIRE_APPROVAL", ("p",), "ask first", 2)
    monkeypatch.setattr(gateway_module, "evaluate", lambda *_: decision)
    result = tools["search_events"].call({})
    assert result.status == "REQUIRE_APPROVAL"
    assert result.content == {"error": "ask first", "executed": False}
    assert requests(session)[0].execution == "not_executed"


def test_text_that_cannot_be_stored_is_denied(tools):
    for strange in ("a\x00", "a\ud800", "x" * 20_000):
        assert tools["search_events"].call({"text": strange}).status == "DENY"


def test_call_that_cannot_be_recorded_is_denied(gateway, run_id, monkeypatch):
    ran = []
    monkeypatch.setattr(gateway, "_record", lambda *_: 1 / 0)
    tool = replace(gateway_module.TOOLS["search_events"], function=lambda *_: ran.append(1))
    monkeypatch.setitem(gateway_module.TOOLS, "search_events", tool)
    assert gateway.call(AGENT, run_id, "search_events", {}).status == "DENY"
    assert ran == []


@pytest.mark.parametrize(
    "arguments",
    [{"limit": 0}, {"limit": "many"}, {"agent_id": "admin"}, {"start": "2026-01-01T00:00:00"}],
)
def test_invalid_arguments_are_denied(session, tools, arguments):
    """That includes any claim about who is calling, and times without a time zone."""
    assert tools["search_events"].call(arguments).status == "DENY"
    assert requests(session)[0].rule_ids == ["invalid-arguments"]


def test_argument_over_the_agents_limit_is_denied(session, tools):
    result = tools["search_events"].call({"limit": 60})
    assert result.status == "DENY" and "at most 50" in result.content["error"]
    assert requests(session)[0].rule_ids == ["argument-over-limit"]


def test_failing_tool_is_reported_without_details(session, tools, monkeypatch):
    def broken(*_):
        raise RuntimeError("password=x")

    tool = replace(gateway_module.TOOLS["search_events"], function=broken)
    monkeypatch.setitem(gateway_module.TOOLS, "search_events", tool)
    result = tools["search_events"].call({})
    assert (result.status, result.content) == ("ERROR", {"error": "the tool failed"})
    assert requests(session)[0].execution == "failed"


def test_agents_get_only_handles(gateway, run_id):
    handles = gateway.handles_for(AGENT, run_id)
    assert all(type(handle) is ToolHandle for handle in handles)
    assert {handle.name for handle in handles} == {
        "get_incident_context",
        "search_events",
        "get_event_details",
        "get_related_events",
    }
    raw = {tool.function for tool in gateway_module.TOOLS.values()}
    for handle in handles:
        assert handle.call not in raw
        assert "agent" not in str(handle.parameters.get("properties"))


def test_handles_are_only_for_registered_internal_agents(session, gateway, run_id):
    session.add(RegisteredAgent(agent_id="external", description="x", is_internal=False))
    session.flush()
    for agent_id in ("external", "stranger"):
        with pytest.raises(UnknownAgent):
            gateway.handles_for(agent_id, run_id)


@pytest.mark.parametrize("name", list(gateway_module.TOOLS))
@pytest.mark.parametrize("make", [lambda name: None, make_context, lambda name: {"tool": name}])
def test_protected_tool_refuses_a_call_without_a_real_context(session, name, make):
    tool = gateway_module.TOOLS[name]
    with pytest.raises(InvalidContext):
        tool.function(session, make(name), None)


def test_context_works_once_and_only_for_its_tool():
    context = issue_context(make_context())
    with pytest.raises(InvalidContext):
        use_context(context, "get_event_details")
    for forged in (replace(context), copy.copy(context)):
        assert forged == context
        with pytest.raises(InvalidContext):
            use_context(forged, "search_events")
    use_context(context, "search_events")
    with pytest.raises(InvalidContext):
        use_context(context, "search_events")


def test_protected_tools_are_the_registered_ones():
    functions = {
        value.__name__
        for value in vars(protected).values()
        if callable(value) and getattr(value, "__module__", "") == protected.__name__
        and value.__name__.startswith(("get_", "search_"))
    }
    assert functions == set(gateway_module.TOOLS)
