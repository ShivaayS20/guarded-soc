from datetime import UTC

from app.ingestion.normalize import clean, clean_int, clean_ip, parse_timestamp
from app.ingestion.windows import account_name, logon_session, short_host, windows_event_time
from app.schemas.events import ParsedEvent

# Event ID: (category, action, field that names the resource)
EVENTS = {
    1: ("process", "process_create", "Image"),
    2: ("file", "file_time_change", "TargetFilename"),
    3: ("network", "network_connect", "DestinationIp"),
    5: ("process", "process_terminate", "Image"),
    6: ("driver", "driver_load", "ImageLoaded"),
    7: ("module", "module_load", "ImageLoaded"),
    8: ("process", "remote_thread_create", "TargetImage"),
    9: ("file", "raw_disk_read", "Device"),
    10: ("process", "process_access", "TargetImage"),
    11: ("file", "file_create", "TargetFilename"),
    12: ("registry", "registry_key_change", "TargetObject"),
    13: ("registry", "registry_value_set", "TargetObject"),
    14: ("registry", "registry_rename", "TargetObject"),
    15: ("file", "file_stream_create", "TargetFilename"),
    17: ("pipe", "pipe_create", "PipeName"),
    18: ("pipe", "pipe_connect", "PipeName"),
    19: ("wmi", "wmi_filter", "Name"),
    20: ("wmi", "wmi_consumer", "Name"),
    21: ("wmi", "wmi_binding", "Consumer"),
    22: ("network", "dns_query", "QueryName"),
    23: ("file", "file_delete", "TargetFilename"),
}


def parse(record: dict) -> ParsedEvent:
    event_id = clean_int(record.get("EventID"))
    category, action, resource_field = EVENTS.get(event_id, ("other", f"sysmon_{event_id}", None))
    host = short_host(record)
    if clean(record.get("UtcTime")):
        timestamp = parse_timestamp(record["UtcTime"]).replace(tzinfo=UTC)
    else:
        timestamp = windows_event_time(record)
    return ParsedEvent(
        track="host",
        source_type="sysmon",
        source_event_id=clean(record.get("RecordNumber")),
        timestamp=timestamp,
        # AccountName is the account of the Sysmon service itself, so it is not used.
        actor=account_name(record.get("User")),
        host=host,
        source_ip=clean_ip(record.get("SourceIp")),
        session_id=logon_session(host, record.get("LogonId")),
        # Some OTRF exports have no ProcessId at all; ProcessGuid stays in source_fields.
        process_id=clean_int(record.get("ProcessId") or record.get("SourceProcessId")),
        resource=clean(record.get(resource_field)) if resource_field else None,
        action=action,
        category=category,
    )
