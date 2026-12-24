"""Stable event identity.

Ground-truth labels refer to event_id. Changing anything here changes every event_id
and breaks all existing labels.
"""

import hashlib
import json
import uuid

EVENT_NAMESPACE = uuid.UUID("5e471e1a-0c5a-4b0e-9d1e-7a3f6c2b8d90")


def _canonical_json(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def dedup_key(source_type: str, dataset_id: str, source_event_id: str | None, record: dict) -> str:
    """Hash the source's own identity for the record, or the whole record without one.

    Host and channel are the original values, because a Windows record ID is unique
    only within one log on one machine.
    """
    host, channel = record.get("Hostname"), record.get("Channel")
    is_windows = source_type in ("sysmon", "win_security", "win_powershell")
    if source_event_id is None or (is_windows and not (host and channel)):
        identity = record
    else:
        identity = [source_type, dataset_id, host, channel, source_event_id]
    return hashlib.sha256(_canonical_json(identity).encode()).hexdigest()


def event_id_for(key: str) -> uuid.UUID:
    return uuid.uuid5(EVENT_NAMESPACE, key)
