"""Tools that read events. Only the gateway may import this file."""

import json
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Annotated, Any
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field
from sqlalchemy import Select, Text, cast, func, or_, select
from sqlalchemy.orm import Session

from app.correlation import keys
from app.correlation.entities import entities_in
from app.detection.engine import detect
from app.detection.rules import load_rules
from app.mcp_gateway.context import GatewayContext, use_context
from app.models import Incident, IncidentEvent, InvestigationRun, SecurityEvent
from app.repositories.incidents import find_entities, incident_events

SHORT, LONG = 300, 2000
# Most useful fields, shown in lists
KEY_FIELDS = (
    *("EventID", "Image", "Application", "CommandLine", "ParentImage", "ParentProcessName"),
    *("TargetUserName", "LogonType", "Initiated", "DestinationPort", "DestPort"),
    *("RelativeTargetName", "AccessMask", "Properties", "Details", "Payload", "ScriptBlockText"),
    *("arguments", "operation", "rows", "bytes_out", "status", "path", "failure_reason"),
)
# Not useful for the agents
NOISE = {
    *("@timestamp", "@version", "host", "port", "tags", "Keywords", "RecordNumber", "Task"),
    *("Opcode", "OpcodeValue", "Version", "Severity", "SeverityValue", "SourceModuleName"),
    *("SourceModuleType", "EventReceivedTime", "ProviderGuid", "ThreadID", "EventType"),
    *("EventTypeOrignal", "ExecutionProcessID", "ERROR_EVT_UNRESOLVED"),
}


class Arguments(BaseModel):
    # Refuse unknown arguments
    model_config = ConfigDict(extra="forbid")

    @property
    def target(self) -> str | None:
        """The entity that is asked about, for the policy service."""
        return None


class NoArguments(Arguments):
    pass


class Page(Arguments):
    start: AwareDatetime | None = Field(None, description="Only events at or after this time (UTC)")
    end: AwareDatetime | None = Field(None, description="Only events before this time (UTC)")
    limit: int = Field(20, ge=1, le=100, description="Highest number of events, at most 50")
    offset: int = Field(0, ge=0, le=100_000, description="How many events to skip")


class SearchEvents(Page):
    text: str | None = Field(
        None, min_length=2, max_length=200, description="Text anywhere in the event, any case"
    )
    host: str | None = Field(None, description="Exact host name")
    action: str | None = Field(None, description="Exact action, for example process_create")
    source_type: str | None = Field(None, description="Exact log type, for example sysmon")

    @property
    def target(self) -> str | None:
        return f"host:{self.host}" if self.host else None


class EventDetails(Arguments):
    event_ids: Annotated[list[UUID], Field(min_length=1, max_length=5)]


class RelatedEvents(Arguments):
    event_id: UUID
    minutes: int = Field(10, ge=1, le=1440, description="Time before and after, at most 60")
    limit: int = Field(20, ge=1, le=100, description="Highest number of events, at most 50")


@dataclass(frozen=True)
class Output:
    content: dict[str, Any]
    event_ids: frozenset[UUID] = frozenset()


class NotFound(Exception):
    """The run, or an event in its data sources, does not exist. The message is shown to agents."""


def _cut(value: object, length: int) -> object:
    if value is None or isinstance(value, bool | int | float):
        return value
    text = value if isinstance(value, str) else json.dumps(value, default=str)
    if len(text) <= length:
        return text
    return f"{text[:length]} [cut, {len(text)} characters in total]"


def _fields(event: SecurityEvent) -> dict[str, Any]:
    """The recorded fields, without those that say nothing."""
    fields = {name: value for name, value in event.source_fields.items() if name not in NOISE}
    if event.source_type != "win_powershell":
        fields.pop("Message", None)  # repeats the other fields
    return {name: value for name, value in fields.items() if value not in (None, "", "-")}


def _summary(event: SecurityEvent) -> dict[str, Any]:
    recorded = _fields(event)
    names = [name for name in KEY_FIELDS if name in recorded]
    if "Payload" not in recorded and "ScriptBlockText" not in recorded and "Message" in recorded:
        names.append("Message")
    values = {
        "event_id": str(event.event_id),
        "time": event.timestamp.isoformat(),
        "log": event.source_type,
        "host": event.host,
        "user": event.actor,
        "action": event.action,
        "resource": _cut(event.resource, SHORT),
        "outcome": event.outcome,
        "source_ip": event.source_ip,
        "process_id": event.process_id,
        "fields": {name: _cut(recorded[name], SHORT) for name in names},
    }
    return {name: value for name, value in values.items() if value not in (None, {})}


def _listing(events: list[SecurityEvent], total: int, **more: object) -> Output:
    content = {"total": total, "returned": len(events), **more}
    return Output(
        content | {"events": [_summary(event) for event in events]},
        frozenset(event.event_id for event in events),
    )


def _incident(session: Session, run_id: UUID) -> Incident:
    run = session.get(InvestigationRun, run_id)
    if run is None or run.status != "running":
        raise NotFound("the investigation run does not exist or has ended")
    return session.get(Incident, run.incident_id)


def _visible(session: Session, run_id: UUID) -> Select:
    """All events that the run may see."""
    sources = (
        select(SecurityEvent.dataset_id)
        .join(IncidentEvent)
        .where(IncidentEvent.incident_id == _incident(session, run_id).id)
    )
    # Separate query, much faster than a join
    names = session.scalars(sources.distinct()).all()
    return select(SecurityEvent).where(SecurityEvent.dataset_id.in_(names))


def _between(query: Select, start: datetime | None, end: datetime | None) -> Select:
    if start is not None:
        query = query.where(SecurityEvent.timestamp >= start)
    if end is not None:
        query = query.where(SecurityEvent.timestamp < end)
    return query


def _ordered(query: Select) -> Select:
    return query.order_by(SecurityEvent.timestamp, SecurityEvent.event_id)


def get_incident_context(session: Session, context: GatewayContext, _: NoArguments) -> Output:
    use_context(context, "get_incident_context")
    incident = _incident(session, context.run_id)
    events = incident_events(session, incident.id)
    findings = []
    for detection in detect(events, load_rules()):
        findings.append(
            {
                "finding": detection.title,
                "severity": detection.severity,
                "event_ids": [str(event_id) for event_id in detection.event_ids[:20]],
                "events": len(detection.event_ids),
            }
        )
    return _listing(
        events[:60],
        len(events),
        title=incident.title,
        severity=incident.severity,
        risk_score=incident.risk_score,
        first_event_at=incident.first_event_at.isoformat(),
        last_event_at=incident.last_event_at.isoformat(),
        findings=findings,
        entities=[
            {"entity": f"{entity.entity_type}:{entity.name}", "sensitivity": entity.sensitivity}
            for entity in find_entities(session, entities_in(events))
        ],
    )


def search_events(session: Session, context: GatewayContext, wanted: SearchEvents) -> Output:
    use_context(context, "search_events")
    query = _between(_visible(session, context.run_id), wanted.start, wanted.end)
    if wanted.host:
        query = query.where(func.lower(SecurityEvent.host) == wanted.host.lower())
    if wanted.action:
        query = query.where(SecurityEvent.action == wanted.action)
    if wanted.source_type:
        query = query.where(SecurityEvent.source_type == wanted.source_type)
    if wanted.text:
        # Backslashes and quotes are escaped in stored JSON
        in_json = json.dumps(wanted.text, ensure_ascii=False)[1:-1]
        query = query.where(
            or_(
                SecurityEvent.resource.icontains(wanted.text, autoescape=True),
                SecurityEvent.actor.icontains(wanted.text, autoescape=True),
                cast(SecurityEvent.source_fields, Text).icontains(in_json, autoescape=True),
            )
        )
    total = session.scalar(select(func.count()).select_from(query.subquery()))
    page = _ordered(query).limit(wanted.limit).offset(wanted.offset)
    return _listing(list(session.scalars(page)), total)


def get_event_details(session: Session, context: GatewayContext, wanted: EventDetails) -> Output:
    use_context(context, "get_event_details")
    query = _visible(session, context.run_id).where(SecurityEvent.event_id.in_(wanted.event_ids))
    events = list(session.scalars(_ordered(query)))
    missing = set(wanted.event_ids) - {event.event_id for event in events}
    details = []
    for event in events:
        shown = _summary(event)
        shown["fields"] = {name: _cut(value, LONG) for name, value in _fields(event).items()}
        details.append(shown)
    content = {"events": details, "not_found": sorted(str(event_id) for event_id in missing)}
    return Output(content, frozenset(event.event_id for event in events))


def _links(event: SecurityEvent) -> Iterable[tuple[str, keys.Key]]:
    for key in keys.process(event) | keys.parent_process(event):
        yield "process", key
    for kind, key in (("session", keys.session(event)), ("connection", keys.connection(event))):
        if key is not None:
            yield kind, key


def get_related_events(session: Session, context: GatewayContext, wanted: RelatedEvents) -> Output:
    use_context(context, "get_related_events")
    visible = _visible(session, context.run_id)
    event = session.scalar(visible.where(SecurityEvent.event_id == wanted.event_id))
    if event is None:
        raise NotFound(f"there is no event {wanted.event_id}")
    window = timedelta(minutes=wanted.minutes)
    nearby = _between(visible, event.timestamp - window, event.timestamp + window)
    links = set(_links(event))
    related, shares = [], []
    for other in session.scalars(_ordered(nearby)):
        shared = links & set(_links(other))
        if shared and other.event_id != event.event_id:
            related.append(other)
            shares.append(sorted({kind for kind, _ in shared}))
    result = _listing(related[: wanted.limit], len(related))
    for number, item in enumerate(result.content["events"]):
        item["shares"] = shares[number]
    return result
