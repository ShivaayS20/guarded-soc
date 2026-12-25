"""The loop that every agent runs in."""

import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Literal
from uuid import UUID

from pydantic import ValidationError

from app.agents.schemas import AgentOutput
from app.llm.costs import cost_usd, load_models
from app.llm.provider import LLMClient, LLMError, Message, ToolResults, ToolSpec, UserMessage
from app.mcp_gateway.handles import ToolHandle
from app.schemas.problems import describe

SUBMIT = "submit_findings"
MAX_MISTAKES = 3
# Time left for the last answer
MIN_SECONDS_PER_CALL = 30

# Returns a list of problems
Check = Callable[[Any], list[str]]


@dataclass(frozen=True)
class Limits:
    tool_calls: int
    tokens: int
    seconds: int


@dataclass
class AgentResult:
    # partial: stopped at a limit
    status: Literal["completed", "partial", "failed"] = "failed"
    output: AgentOutput | None = None
    error: str | None = None
    limit_hit: Literal["tool_calls", "tokens", "seconds"] | None = None
    tool_calls: int = 0
    llm_calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    seconds: float = 0.0


def _limit_reached(result: AgentResult, limits: Limits, last_input: int) -> str | None:
    if result.tool_calls >= limits.tool_calls:
        return "tool_calls"
    # Keep room for the final answer
    if result.input_tokens + result.output_tokens + 2 * last_input >= limits.tokens:
        return "tokens"
    return "seconds" if result.seconds >= limits.seconds else None


def _problem(
    arguments: dict[str, Any], output_type: type[AgentOutput], seen: set[UUID], check: Check | None
) -> tuple[AgentOutput | None, str]:
    """Return the findings, or None and what is wrong with them."""
    try:
        output = output_type.model_validate(arguments)
    except ValidationError as error:
        return None, describe(error)
    problems = check(output) if check else []
    unknown = sorted(str(event_id) for event_id in output.cited_events() - seen)
    if unknown:
        problems.append(f"no tool returned these events: {', '.join(unknown[:10])}")
    if problems:
        return None, "; ".join(problems[:10])
    return output, ""


def run_agent(
    client: LLMClient,
    system: str,
    task: str,
    tools: list[ToolHandle],
    output_type: type[AgentOutput],
    limits: Limits,
    check: Check | None = None,
    known_events: set[UUID] = frozenset(),
) -> AgentResult:
    """Run one agent until it submits valid findings or gives up."""
    result = AgentResult()
    by_name = {tool.name: tool for tool in tools}
    specs = [ToolSpec(tool.name, tool.description, tool.parameters) for tool in tools]
    specs.append(ToolSpec(SUBMIT, "Report your findings.", output_type.model_json_schema()))
    messages: list[Message] = [UserMessage(task)]
    seen, mistakes, last_input, started = set(known_events), 0, 0, time.monotonic()

    while result.output is None and mistakes < MAX_MISTAKES:
        result.seconds = round(time.monotonic() - started, 3)
        result.limit_hit = result.limit_hit or _limit_reached(result, limits, last_input)
        if result.limit_hit:
            mistakes += 1
        try:
            answer = client.complete(
                system,
                messages,
                specs,
                must_use=SUBMIT if result.limit_hit else None,
                timeout=max(limits.seconds - result.seconds, MIN_SECONDS_PER_CALL),
            )
        except LLMError as error:
            result.error = str(error)
            break
        last_input = answer.usage.input_tokens
        result.llm_calls += 1
        result.input_tokens += answer.usage.input_tokens
        result.output_tokens += answer.usage.output_tokens
        result.cost_usd += cost_usd(answer.usage, load_models().prices[client.model])
        messages.append(answer)
        if not answer.tool_calls:
            mistakes += 1
            result.error = "the model did not submit findings"
            messages.append(UserMessage(f"Use the tools, or call {SUBMIT} with your findings."))
            continue

        replies = []
        for call in answer.tool_calls:
            if call.name == SUBMIT:
                result.output, problem = _problem(call.arguments, output_type, seen, check)
                reply = {"status": "accepted"}
                if problem:
                    mistakes += 1
                    result.error = f"invalid findings: {problem}"
                    reply = {"status": "ERROR", "error": f"{problem}. Correct this, submit again."}
            elif result.limit_hit or result.tool_calls >= limits.tool_calls:
                reply = {"status": "ERROR", "error": f"No more tool calls. Call {SUBMIT} now."}
            else:
                result.tool_calls += 1
                if call.name in by_name:
                    found = by_name[call.name].call(call.arguments)
                    seen |= found.event_ids
                    reply = {"status": found.status} | found.content
                else:
                    reply = {"status": "ERROR", "error": "There is no such tool."}
            replies.append((call, reply))
        messages.append(ToolResults(tuple(replies)))

    result.seconds = round(time.monotonic() - started, 3)
    if result.output is not None:
        result.status, result.error = "partial" if result.limit_hit else "completed", None
    elif result.error is None:
        result.error = "the model did not submit findings"
    return result
