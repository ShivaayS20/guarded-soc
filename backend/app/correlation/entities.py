"""The monitored things that events mention, named as in the ground-truth labels."""

from collections import defaultdict
from collections.abc import Iterable
from ntpath import basename
from uuid import UUID

from app.correlation import keys
from app.ingestion.windows import account_name
from app.models import SecurityEvent

SERVICE_SOURCES = {"app_auth", "api_gateway", "mcp_tool_call"}

# (entity type, name)
Entity = tuple[str, str]


def actor(event: SecurityEvent) -> Entity | None:
    if name := keys.user(event):
        return ("ai_agent" if event.source_type == "mcp_tool_call" else "user"), name
    return None


def runner(event: SecurityEvent) -> Entity | None:
    """The user a process runs as."""
    if event.source_type == "win_security" and event.action == "process_create":
        # The actor started the process. A target user means it was started as that user.
        if target := account_name(event.source_fields.get("TargetUserName")):
            return ("user", target) if keys.is_person(target) else None
    return actor(event)


def machine(event: SecurityEvent) -> Entity | None:
    """The host, service or database that recorded the event."""
    if not event.host:
        return None
    if event.source_type == "db_audit":
        return "database", event.host
    return ("service" if event.source_type in SERVICE_SOURCES else "host"), event.host


def file(event: SecurityEvent) -> Entity | None:
    path = None
    if event.action in ("file_create", "file_delete"):
        path = event.resource
    elif event.action == "share_file_access":
        # The folder behind the share plus the path inside it: \??\C:\ and Temp\a.exe.
        folder = event.source_fields.get("ShareLocalPath")
        inside = str(event.source_fields.get("RelativeTargetName") or "").strip("\\")
        if folder and inside:
            path = f"{str(folder).removeprefix('\\??\\').rstrip('\\')}\\{inside}"
    return ("file", f"{event.host}/{path.lower()}") if path else None


def process_entity(host: str | None, program: object, pid: int | None) -> Entity | None:
    # 0 and 4 are Windows itself.
    if not program or pid is None or pid <= 4:
        return None
    return "process", f"{host}/{basename(str(program)).lower()}:{pid}"


def _program(event: SecurityEvent) -> object:
    if event.action == "process_create":
        return event.resource
    return event.source_fields.get("Image") or event.source_fields.get("Application")


def _same_moment(event: SecurityEvent) -> keys.Key | None:
    """What the Sysmon and the Security record of one process start or connection share."""
    if event.action == "process_create":
        parents = {key[2] for key in keys.parent_process(event) if key[1] == "pid"}
        return (event.host, str(event.resource).lower(), *parents) if parents else None
    if event.action in keys.CONNECTIONS and (route := keys.route(event)):
        return event.host, route
    return None


def processes_of(events: Iterable[SecurityEvent]) -> dict[UUID, Entity]:
    """The process that acted, or was started, in each event that says which one it was.

    Some Sysmon logs give a process only a GUID. Its ID is then taken from the Security record
    of the same process start or connection, if exactly one process fits.
    """
    events = list(events)
    seen: dict[keys.Key, set[int]] = defaultdict(set)
    guid_pids: dict[keys.Key, set[int]] = defaultdict(set)
    for event in events:
        if event.process_id and (moment := _same_moment(event)):
            seen[moment].add(event.process_id)
    for event in events:
        moment = _same_moment(event)
        if event.process_id is None and moment and (guid := event.source_fields.get("ProcessGuid")):
            guid_pids[event.host, guid] |= seen.get(moment, set())

    found = {}
    for event in events:
        pid = event.process_id
        if pid is None:
            candidates = guid_pids.get((event.host, event.source_fields.get("ProcessGuid")), set())
            pid = next(iter(candidates)) if len(candidates) == 1 else None
        if process := process_entity(event.host, _program(event), pid):
            found[event.event_id] = process
    return found


def entities_by_event(events: Iterable[SecurityEvent]) -> dict[UUID, set[Entity]]:
    events = list(events)
    processes = processes_of(events)
    result = {}
    for event in events:
        entities = {actor(event), runner(event), machine(event), file(event)}
        entities.add(processes.get(event.event_id))
        for address in (event.source_ip, event.resource):
            if keys.is_address(address):
                entities.add(("ip", address))
        if event.source_type == "mcp_tool_call" and event.resource:
            entities.add(("mcp_tool", event.resource))
        result[event.event_id] = entities - {None}
    return result


def entities_in(events: Iterable[SecurityEvent]) -> set[Entity]:
    return set().union(*entities_by_event(events).values())
