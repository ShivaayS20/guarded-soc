"""What agents get instead of tools. This is the only gateway module that agents may import."""

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal
from uuid import UUID

# ERROR: allowed, but the tool failed
ResultStatus = Literal["ALLOW", "DENY", "REQUIRE_APPROVAL", "ERROR"]


@dataclass(frozen=True)
class ToolResult:
    status: ResultStatus
    content: dict[str, Any]
    # Findings may cite only these events
    event_ids: frozenset[UUID] = frozenset()


@dataclass(frozen=True)
class ToolHandle:
    """One tool, for one agent in one run. The identity is fixed and is not an argument."""

    name: str
    description: str
    parameters: dict[str, Any]
    call: Callable[[dict[str, Any]], ToolResult] = field(repr=False)
