"""Decisions of the policy service, and loading its configuration."""

import pytest
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.mcp_gateway.gateway import TOOLS
from app.models import (
    AgentPermission,
    AuditLog,
    Entity,
    RegisteredAgent,
    RegisteredTool,
    SecurityPolicy,
)
from app.policies.seed import GatewayConfig, load_config, seed
from app.policies.service import PolicyRequest, current_version, evaluate

TOOL = {"kind": "read", "sensitivity": "normal", "description": "x"}


def config(**policies) -> GatewayConfig:
    return GatewayConfig.model_validate(
        {
            "agents": {
                "reader": {
                    "description": "x",
                    "is_internal": True,
                    "tools": {"read_it": {"limit": 50}, "block_it": {}},
                },
                "other": {"description": "x", "is_internal": True, "tools": {}},
            },
            "tools": {"read_it": TOOL, "block_it": TOOL | {"kind": "response"}},
            "policies": policies,
        }
    )


def policy(effect: str, reason: str = "because", **conditions) -> dict:
    return {"effect": effect, "reason": reason, "conditions": conditions}


def test_permitted_call_is_allowed(session):
    seed(session, config(p=policy("DENY", tools=["block_it"])))
    decision = evaluate(session, PolicyRequest("reader", "read_it", {"limit": 50}))
    assert decision.outcome == "ALLOW"
    assert decision.rule_ids == ("agent-permission",)
    assert decision.policy_version == 1


@pytest.mark.parametrize(
    ("agent", "tool", "arguments", "rule_id"),
    [
        ("stranger", "read_it", {}, "agent-not-registered"),
        ("reader", "missing", {}, "tool-not-registered"),
        ("other", "read_it", {}, "tool-not-permitted"),
        ("reader", "read_it", {"limit": 51}, "argument-over-limit"),
    ],
)
def test_denied_calls(session, agent, tool, arguments, rule_id):
    seed(session, config(p=policy("DENY", tools=["block_it"])))
    decision = evaluate(session, PolicyRequest(agent, tool, arguments))
    assert (decision.outcome, decision.rule_ids) == ("DENY", (rule_id,))
    assert decision.policy_version == 1


@pytest.mark.parametrize("model", [RegisteredAgent, RegisteredTool])
def test_switched_off_agent_or_tool_is_denied(session, model):
    seed(session, config())
    key = "reader" if model is RegisteredAgent else "read_it"
    session.get(model, key).enabled = False
    session.flush()
    assert evaluate(session, PolicyRequest("reader", "read_it")).outcome == "DENY"


def test_approval_is_required_and_deny_wins(session):
    approval = policy("REQUIRE_APPROVAL", "ask first", tool_kinds=["response"])
    seed(session, config(b=approval))
    decision = evaluate(session, PolicyRequest("reader", "block_it"))
    assert (decision.outcome, decision.rule_ids) == ("REQUIRE_APPROVAL", ("b",))
    assert decision.reason == "ask first"
    seed(session, config(b=approval, c=policy("DENY", agents=["reader"], tools=["block_it"])))
    decision = evaluate(session, PolicyRequest("reader", "block_it"))
    assert (decision.outcome, decision.rule_ids) == ("DENY", ("c",))


def test_condition_on_the_sensitivity_of_the_target(session):
    session.add(Entity(entity_type="database", name="payroll", sensitivity="restricted"))
    seed(session, config(a=policy("DENY", target_sensitivity=["restricted"])))

    def outcome(target):
        return evaluate(session, PolicyRequest("reader", "read_it", {}, target)).outcome

    assert outcome("database:payroll") == "DENY"
    assert outcome("database:unknown") == "ALLOW"


def test_damaged_policy_is_an_error_and_not_ignored(session):
    seed(session, config(p=policy("DENY", tools=["block_it"])))
    session.get(SecurityPolicy, "p").conditions = {"tolls": ["read_it"]}
    session.flush()
    with pytest.raises(ValidationError):
        evaluate(session, PolicyRequest("reader", "read_it"))


def test_every_policy_change_raises_the_version(session):
    first = policy("DENY", tools=["block_it"])
    seed(session, config(p=first))
    assert current_version(session) == 1
    seed(session, config(p=first))
    assert current_version(session) == 1
    seed(session, config(p=first | {"reason": "new reason"}))
    assert current_version(session) == 2
    seed(session, config())  # removed from the file: switched off, but kept
    assert current_version(session) == 3
    assert not session.get(SecurityPolicy, "p").enabled
    seed(session, config(p=first))
    assert current_version(session) == 4
    versions = session.scalars(select(AuditLog.details).order_by(AuditLog.id)).all()
    assert [details["policy_version"] for details in versions] == [1, 2, 3, 4]


def test_seeding_takes_back_what_is_no_longer_configured(session):
    seed(session, config())
    changed = config()
    del changed.agents["reader"].tools["read_it"]
    del changed.agents["other"]
    seed(session, changed)
    assert session.get(AgentPermission, ("reader", "read_it")) is None
    assert not session.get(RegisteredAgent, "other").enabled


def test_real_configuration(session):
    seed(session, load_config())
    assert set(session.scalars(select(RegisteredTool.name))) == set(TOOLS)
    for name in TOOLS:
        decision = evaluate(session, PolicyRequest("threat_investigator", name))
        assert decision.outcome == "ALLOW"


def test_agent_cannot_act_even_with_a_permission(session):
    seed(session, load_config())
    session.add(RegisteredTool(name="block_ip", **TOOL | {"kind": "response"}))
    session.flush()
    session.add(AgentPermission(agent_id="threat_investigator", tool_name="block_ip"))
    session.flush()
    decision = evaluate(session, PolicyRequest("threat_investigator", "block_ip"))
    assert (decision.outcome, decision.rule_ids) == ("DENY", ("ai-agents-only-read",))


@pytest.mark.parametrize(
    "broken",
    [
        {"p": policy("DENY", tools=["typo"])},
        {"p": policy("DENY")},
        {"p": policy("ALLOW", tools=["read_it"])},
        {"p": policy("DENY", tolls=["read_it"])},
    ],
)
def test_bad_configuration_is_refused(broken):
    with pytest.raises(ValidationError):
        config(**broken)


def test_internal_agent_cannot_have_an_api_key(session):
    session.add(
        RegisteredAgent(agent_id="x", description="x", is_internal=True, api_key_hash="a" * 64)
    )
    with pytest.raises(IntegrityError, match="internal_has_no_key"):
        session.flush()
