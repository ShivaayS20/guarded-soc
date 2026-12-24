from app.ingestion.normalize import clean, clean_int, clean_ip
from app.ingestion.windows import account_name, logon_session, short_host, windows_event_time
from app.schemas.events import ParsedEvent

# Event ID: (category, action, field that names the resource)
EVENTS = {
    1102: ("audit", "audit_log_clear", None),
    4624: ("authentication", "logon", None),
    4625: ("authentication", "logon", None),
    4627: ("authentication", "logon_groups", None),
    4634: ("authentication", "logoff", None),
    4647: ("authentication", "logoff", None),
    4648: ("authentication", "explicit_credential_logon", "TargetServerName"),
    4656: ("object", "handle_request", "ObjectName"),
    4658: ("object", "handle_close", None),
    4661: ("object", "handle_request", "ObjectName"),
    4662: ("object", "object_operation", "ObjectName"),
    4663: ("object", "object_access", "ObjectName"),
    4672: ("privilege", "special_privileges_assigned", None),
    4673: ("privilege", "privileged_service_call", "Service"),
    4674: ("privilege", "privileged_object_operation", "ObjectName"),
    4688: ("process", "process_create", "NewProcessName"),
    4689: ("process", "process_terminate", "ProcessName"),
    4690: ("object", "handle_duplicate", None),
    4697: ("service", "service_install", "ServiceName"),
    4698: ("task", "scheduled_task_create", "TaskName"),
    4702: ("task", "scheduled_task_update", "TaskName"),
    4703: ("privilege", "token_right_change", None),
    4720: ("account", "account_create", "TargetUserName"),
    4724: ("account", "password_reset", "TargetUserName"),
    4726: ("account", "account_delete", "TargetUserName"),
    4728: ("account", "group_member_add", "TargetUserName"),
    4732: ("account", "group_member_add", "TargetUserName"),
    4768: ("authentication", "kerberos_tgt_request", "ServiceName"),
    4769: ("authentication", "kerberos_service_request", "ServiceName"),
    4776: ("authentication", "credential_validation", None),
    5140: ("share", "share_access", "ShareName"),
    5145: ("share", "share_file_access", "ShareName"),
    5154: ("network", "port_listen", None),
    5156: ("network", "connection_allowed", "DestAddress"),
    5158: ("network", "port_bind", None),
    5447: ("network", "firewall_filter_change", None),
}

# In these events the account that acted is the Target, not the Subject.
TARGET_IS_ACTOR = {4624, 4625, 4627, 4634, 4647, 4768, 4769, 4776}

OUTCOMES = {"AUDIT_SUCCESS": "success", "AUDIT_FAILURE": "failure"}


def parse(record: dict) -> ParsedEvent:
    event_id = clean_int(record.get("EventID"))
    category, action, resource_field = EVENTS.get(event_id, ("other", f"security_{event_id}", None))
    host = short_host(record)
    side = "Target" if event_id in TARGET_IS_ACTOR else "Subject"
    resource = clean(record.get(resource_field)) if resource_field else None
    if event_id == 5145 and resource and (file_name := clean(record.get("RelativeTargetName"))):
        resource = f"{resource}\\{file_name}"
    # For 4688, ProcessId is the parent; the created process is NewProcessId.
    process_field = "NewProcessId" if event_id == 4688 else "ProcessId"
    return ParsedEvent(
        track="host",
        source_type="win_security",
        source_event_id=clean(record.get("RecordNumber")),
        timestamp=windows_event_time(record),
        actor=account_name(record.get(f"{side}UserName")),
        host=host,
        source_ip=clean_ip(record.get("IpAddress") or record.get("SourceAddress")),
        session_id=logon_session(host, record.get(f"{side}LogonId")),
        process_id=clean_int(record.get(process_field)),
        resource=resource,
        action=action,
        outcome=OUTCOMES.get(clean(record.get("EventType"))),
        category=category,
    )
