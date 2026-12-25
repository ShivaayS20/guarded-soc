"""Parts of findings that several agents use. Every claim names its events."""

from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

Confidence = Literal["low", "medium", "high"]
Sentence = Annotated[str, Field(min_length=1, max_length=2000)]
Evidence = Annotated[
    list[UUID],
    Field(min_length=1, max_length=20, description="IDs of the events that show this"),
]
EntityName = Annotated[
    str,
    Field(
        pattern=r"^(user|host|ip|process|service|database|file|ai_agent|mcp_tool):.+$",
        max_length=1000,
        description='"type:name", as the tools write it',
    ),
]


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AgentOutput(Finding):
    """Everything that one agent reports."""

    def cited_events(self) -> set[UUID]:
        """Every event that the findings refer to."""
        raise NotImplementedError


class Claim(Finding):
    statement: Sentence
    event_ids: Evidence


class AffectedEntity(Finding):
    entity: EntityName
    event_ids: Evidence
