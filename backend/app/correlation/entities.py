"""The monitored things that events mention, named as in the ground-truth labels."""

from collections.abc import Iterable
from ntpath import basename

from app.correlation import keys
from app.models import SecurityEvent

SERVICE_SOURCES = {"app_auth", "api_gateway", "mcp_tool_call"}


def _entities_of(event: SecurityEvent) -> Iterable[tuple[str, str]]:
    if name := keys.user(event):
        yield ("ai_agent" if event.source_type == "mcp_tool_call" else "user"), name
    if event.host:
        if event.source_type == "db_audit":
            yield "database", event.host
        else:
            yield ("service" if event.source_type in SERVICE_SOURCES else "host"), event.host
    for address in (event.source_ip, event.resource):
        if keys.is_address(address):
            yield "ip", address
    if event.source_type == "mcp_tool_call" and event.resource:
        yield "mcp_tool", event.resource
    if event.action in ("file_create", "file_delete") and event.resource:
        yield "file", f"{event.host}/{event.resource.lower()}"
    # Events that only mention a process ID do not always say which program it was.
    program = event.source_fields.get("Image")
    if event.action == "process_create":
        program = event.resource
    if event.process_id and event.process_id > 4 and program:
        yield "process", f"{event.host}/{basename(str(program)).lower()}:{event.process_id}"


def entities_in(events: Iterable[SecurityEvent]) -> set[tuple[str, str]]:
    """Return (entity type, name) pairs."""
    return {entity for event in events for entity in _entities_of(event)}
