"""A model for tests: it returns prepared answers and never uses the network."""

from collections.abc import Callable, Iterable

from app.llm.costs import Usage
from app.llm.provider import LLMError, Message, ModelMessage, ToolCall, ToolSpec

FAKE_USAGE = Usage(input_tokens=1000, cached_input_tokens=200, output_tokens=100)

Step = ModelMessage | LLMError | Callable[[list[Message]], ModelMessage]


def calls(*tool_calls: tuple[str, dict], usage: Usage = FAKE_USAGE) -> ModelMessage:
    """An answer that calls tools, given as (name, arguments)."""
    return ModelMessage(
        tool_calls=tuple(
            ToolCall(name, arguments, id=f"call-{number}")
            for number, (name, arguments) in enumerate(tool_calls)
        ),
        usage=usage,
    )


class FakeLLM:
    def __init__(self, steps: Iterable[Step], model: str = "gemini-3.5-flash-lite") -> None:
        self.model = model
        self._steps = iter(steps)
        # (system, messages, tools, must_use) of every call
        self.requests: list[tuple[str, list[Message], list[ToolSpec], str | None]] = []

    def complete(
        self,
        system: str,
        messages: list[Message],
        tools: list[ToolSpec],
        *,
        must_use: str | None = None,
        timeout: float = 60,
    ) -> ModelMessage:
        self.requests.append((system, list(messages), tools, must_use))
        step = next(self._steps, None)
        if step is None:
            raise LLMError("the fake model has no more answers")
        if isinstance(step, LLMError):
            raise step
        return step if isinstance(step, ModelMessage) else step(messages)
