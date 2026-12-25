"""What an event can be connected by: its user, session, processes and addresses."""

from ipaddress import ip_address

from app.ingestion.normalize import clean, clean_int
from app.models import SecurityEvent

# Built-in Windows accounts and logon sessions. Every host has them, so they connect nothing.
BUILT_IN_ACCOUNTS = {"system", "local service", "network service", "anonymous logon"}
BUILT_IN_SESSIONS = {"0x0", "0x3e4", "0x3e5", "0x3e7"}
CONNECTIONS = {"network_connect", "connection_allowed"}

Key = tuple


def is_person(name: str) -> bool:
    """False for Windows itself and machine accounts."""
    return name not in BUILT_IN_ACCOUNTS and not name.endswith("$")


def user(event: SecurityEvent) -> str | None:
    """The person, service account or AI agent; None for Windows itself and machine accounts."""
    if event.actor is None:
        return None
    name = event.actor.lower()
    return name if is_person(name) else None


def session(event: SecurityEvent) -> str | None:
    if event.session_id is None or event.session_id.rpartition(":")[2] in BUILT_IN_SESSIONS:
        return None
    return event.session_id


def is_address(value: str | None) -> bool:
    """True for an address that means the same machine on every host."""
    try:
        address = ip_address(value or "")
    except ValueError:
        return False
    return not (address.is_loopback or address.is_link_local or address.is_unspecified)


def source_ip(event: SecurityEvent) -> str | None:
    """The remote address. In connection events source_ip can be the host's own address."""
    if event.action in CONNECTIONS or not is_address(event.source_ip):
        return None
    return event.source_ip


def connection(event: SecurityEvent) -> Key | None:
    """Client address and port. Logons, share access and connection events all record it."""
    port = clean_int(event.source_fields.get("IpPort") or event.source_fields.get("SourcePort"))
    return (event.source_ip, port) if port and is_address(event.source_ip) else None


def route(event: SecurityEvent) -> Key | None:
    """Both ends of a network connection: (address, port, address, port)."""
    fields = event.source_fields
    ports = (
        clean_int(fields.get("SourcePort")),
        clean_int(fields.get("DestinationPort") or fields.get("DestPort")),
    )
    if None in ports or not (is_address(event.source_ip) and is_address(event.resource)):
        return None
    return event.source_ip, ports[0], event.resource, ports[1]


def _process_keys(event: SecurityEvent, pid: object, guid: object) -> set[Key]:
    keys = set()
    number = clean_int(pid)
    # 0 and 4 are Windows itself.
    if number is not None and number > 4:
        keys.add((event.host, "pid", number))
    if clean(guid):
        keys.add((event.host, "guid", str(guid).lower()))
    return keys


def process(event: SecurityEvent) -> set[Key]:
    """Keys of the process that acted, or that was started. Some logs have only the GUID."""
    fields = event.source_fields
    # A logon names the Windows process that handled it, which all logons share.
    if event.action == "logon" or fields.get("Image") == "System":
        return set()
    return _process_keys(event, event.process_id, fields.get("ProcessGuid"))


def parent_process(event: SecurityEvent) -> set[Key]:
    if event.action != "process_create":
        return set()
    fields = event.source_fields
    # In the Security log, ProcessId of a "process created" event is the parent.
    pid = fields.get("ProcessId" if event.source_type == "win_security" else "ParentProcessId")
    return _process_keys(event, pid, fields.get("ParentProcessGuid"))


def resource(event: SecurityEvent) -> Key | None:
    if event.resource is None:
        return None
    # An address is the same everywhere. A path or table name belongs to its host.
    host = None if is_address(event.resource) else event.host
    return (host, event.resource.lower())
