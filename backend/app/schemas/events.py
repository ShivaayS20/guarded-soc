import uuid
from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

Track = Literal["host", "app_ai"]
SourceType = Literal[
    "sysmon",
    "win_security",
    "win_powershell",
    "api_gateway",
    "app_auth",
    "db_audit",
    "mcp_tool_call",
]

# These columns are indexed, and PostgreSQL refuses index entries over about 2,700 bytes.
IndexedText = Annotated[str, Field(max_length=512)]


class ParsedEvent(BaseModel):
    """What a parser extracts from one raw record: the common fields of both tracks."""

    track: Track
    source_type: SourceType
    source_event_id: str | None = None
    timestamp: AwareDatetime
    actor: IndexedText | None = None
    host: IndexedText | None = None
    source_ip: IndexedText | None = None
    session_id: IndexedText | None = None
    process_id: int | None = Field(default=None, ge=0, lt=2**32)
    resource: str | None = None
    action: str | None = None
    outcome: str | None = None
    category: str | None = None

    @model_validator(mode="after")
    def has_identity(self) -> "ParsedEvent":
        if not (self.actor or self.host or self.source_ip):
            raise ValueError("one of actor, host or source_ip is required")
        return self


class EventOut(ParsedEvent):
    model_config = ConfigDict(from_attributes=True)

    event_id: uuid.UUID
    dataset_id: str
    raw_ref: dict
    source_fields: dict


class EventPage(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[EventOut]


class IngestRequest(BaseModel):
    """Names a known OTRF or synthetic scenario. File paths are never accepted."""

    scenario_id: str


class IngestResult(BaseModel):
    batch_id: uuid.UUID
    scenario_id: str
    inserted: int
    duplicate: int
    rejected: int
    rejected_by_reason: dict[str, int]
    rejects_file: str | None
