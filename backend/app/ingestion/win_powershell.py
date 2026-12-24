import re

from app.ingestion.normalize import clean, clean_int
from app.ingestion.windows import account_name, short_host, windows_event_time
from app.schemas.events import ParsedEvent

ACTIONS = {
    400: "engine_start",
    403: "engine_stop",
    600: "provider_start",
    800: "pipeline_execute",
    4103: "command_invoke",
    4104: "script_block",
}

# The classic "Windows PowerShell" log names the user only inside the message.
MESSAGE_USER = re.compile(r"^\s*UserId=(.+?)\s*$", re.MULTILINE)


def parse(record: dict) -> ParsedEvent:
    event_id = clean_int(record.get("EventID"))
    user = clean(record.get("AccountName"))
    if user is None and (match := MESSAGE_USER.search(clean(record.get("Message")) or "")):
        user = match.group(1)
    return ParsedEvent(
        track="host",
        source_type="win_powershell",
        source_event_id=clean(record.get("RecordNumber")),
        timestamp=windows_event_time(record),
        actor=account_name(user),
        host=short_host(record),
        # The classic log writes 0 when it does not know the process.
        process_id=clean_int(record.get("ExecutionProcessID")) or None,
        action=ACTIONS.get(event_id, f"powershell_{event_id}"),
        category="powershell",
    )
