"""What agents need from a language model, whoever provides it."""

from dataclasses import dataclass, field
from typing import Any, Protocol

from app.llm.costs import Usage


class LLMError(Exception):
    """The model could not answer. The message never contains the key."""


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    # JSON Schema
    parameters: dict[str, Any]


@dataclass(frozen=True)
class ToolCall:
    name: str
    arguments: dict[str, Any]
    id: str | None = None


@dataclass(frozen=True)
class UserMessage:
    text: str


@dataclass(frozen=True)
class ModelMessage:
    """An answer of the model: text, tool calls or both."""

    text: str = ""
    tool_calls: tuple[ToolCall, ...] = ()
    usage: Usage = field(default_factory=Usage)
    # Original answer of the provider
    raw: Any = None


@dataclass(frozen=True)
class ToolResults:
    """One answer for each tool call of the message before, in the same order."""

    results: tuple[tuple[ToolCall, dict[str, Any]], ...]


Message = UserMessage | ModelMessage | ToolResults


class LLMClient(Protocol):
    model: str

    def complete(
        self,
        system: str,
        messages: list[Message],
        tools: list[ToolSpec],
        *,
        must_use: str | None = None,
        timeout: float = 60,
    ) -> ModelMessage:
        """Return the next message. With `must_use` the model has to call that tool."""
        ...
