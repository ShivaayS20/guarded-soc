"""The agent loop with a fake model and fake tools."""

import uuid

import pytest

from app.agents.loop import MAX_MISTAKES, SUBMIT, AgentOutput, Limits, run_agent
from app.llm.costs import Usage
from app.llm.provider import LLMError, ModelMessage, ToolResults
from app.mcp_gateway.handles import ToolHandle, ToolResult
from tests.fake_llm import FakeLLM, calls

SEEN, UNSEEN = uuid.uuid4(), uuid.uuid4()
LIMITS = Limits(tool_calls=5, tokens=100_000, seconds=60)


class Output(AgentOutput):
    event_ids: list[uuid.UUID]

    def cited_events(self) -> set[uuid.UUID]:
        return set(self.event_ids)


def run(*steps, limits: Limits = LIMITS):
    used = []

    def look(arguments: dict) -> ToolResult:
        used.append(arguments)
        return ToolResult("ALLOW", {"found": len(used)}, frozenset({SEEN}))

    model = FakeLLM(steps)
    handle = ToolHandle("look", "Looks", {"type": "object"}, look)
    return run_agent(model, "system", "task", [handle], Output, limits), model, used


def submit(*event_ids) -> ModelMessage:
    return calls((SUBMIT, {"event_ids": [str(event_id) for event_id in event_ids]}))


LOOK = calls(("look", {"q": 1}))


def answers(model: FakeLLM) -> list[dict]:
    """What the agent told the model in reply to its last tool calls."""
    last = model.requests[-1][1][-1]
    assert isinstance(last, ToolResults)
    return [content for _, content in last.results]


def test_tools_then_findings():
    result, model, used = run(calls(("look", {"q": 1}), ("look", {"q": 2})), submit(SEEN))
    assert result.status == "completed" and result.output.event_ids == [SEEN]
    assert used == [{"q": 1}, {"q": 2}] and result.tool_calls == 2
    assert answers(model) == [{"status": "ALLOW", "found": 1}, {"status": "ALLOW", "found": 2}]
    assert [tool.name for tool in model.requests[0][2]] == ["look", SUBMIT]


def test_tokens_and_cost_are_recorded_for_every_call():
    result, _, _ = run(LOOK, submit(SEEN))
    assert (result.llm_calls, result.input_tokens, result.output_tokens) == (2, 2000, 200)
    one_call = (800 * 0.30 + 200 * 0.03 + 100 * 2.50) / 1_000_000
    assert result.cost_usd == pytest.approx(2 * one_call)


def test_event_that_no_tool_returned_is_refused_and_can_be_corrected():
    result, model, _ = run(LOOK, submit(SEEN, UNSEEN), submit(SEEN))
    assert result.status == "completed" and result.error is None
    [answer] = answers(model)
    assert answer["status"] == "ERROR"
    assert str(UNSEEN) in answer["error"] and str(SEEN) not in answer["error"]


def test_agent_gives_up_after_repeated_mistakes():
    result, model, _ = run(LOOK, *[submit(UNSEEN)] * 10)
    assert result.status == "failed"
    assert result.output is None and "no tool returned" in result.error
    assert len(model.requests) == 1 + MAX_MISTAKES


def test_answers_without_tool_calls_end_too():
    result, _, _ = run(*[ModelMessage(text="All fine.", raw={})] * 10)
    assert result.status == "failed" and result.llm_calls == MAX_MISTAKES
    assert "did not submit" in result.error


def test_tool_call_limit_stops_a_looping_model():
    result, model, used = run(*[LOOK] * 20, limits=Limits(3, 100_000, 60))
    assert len(used) == 3 == result.tool_calls
    assert (result.status, result.limit_hit) == ("failed", "tool_calls")
    assert len(model.requests) <= 3 + MAX_MISTAKES


def test_findings_after_a_limit_are_partial():
    result, model, _ = run(LOOK, submit(SEEN), limits=Limits(1, 100_000, 60))
    assert (result.status, result.limit_hit) == ("partial", "tool_calls")
    assert model.requests[-1][3] == SUBMIT


def test_calls_beyond_the_limit_in_one_answer_do_not_run():
    many = calls(*[("look", {})] * 4)
    result, model, used = run(many, submit(SEEN), limits=Limits(2, 100_000, 60))
    assert len(used) == 2 and result.status == "partial"
    assert [answer["status"] for answer in answers(model)] == ["ALLOW"] * 2 + ["ERROR"] * 2


def test_token_limit_leaves_room_for_the_answer():
    big = calls(("look", {}), usage=Usage(input_tokens=40_000, output_tokens=10))
    result, _, _ = run(big, submit(SEEN), limits=Limits(5, 100_000, 60))
    assert (result.status, result.limit_hit) == ("partial", "tokens")
    assert result.input_tokens + result.output_tokens < 100_000


def test_time_limit(monkeypatch):
    clock = iter(range(0, 10_000, 40))
    monkeypatch.setattr("app.agents.loop.time.monotonic", lambda: next(clock))
    result, _, _ = run(LOOK, submit(SEEN), limits=LIMITS)
    assert (result.status, result.limit_hit) == ("partial", "seconds")


def test_model_error_keeps_what_was_used():
    result, _, _ = run(LOOK, LLMError("no quota"))
    assert (result.status, result.error) == ("failed", "no quota")
    assert result.llm_calls == 1 and result.tool_calls == 1


def test_unknown_tool_counts_as_a_call():
    result, model, used = run(calls(("run_sql", {})), LOOK, submit(SEEN))
    assert result.status == "completed" and result.tool_calls == 2 and len(used) == 1
