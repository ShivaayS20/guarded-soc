"""Rules shared by the Windows parsers (OTRF Windows timestamps)."""

from datetime import datetime, timedelta, timezone

from app.ingestion.normalize import RejectedEvent, clean, parse_timestamp, to_utc

OFFSET_STEP = timedelta(minutes=15)


def windows_event_time(record: dict) -> datetime:
    """Convert local EventTime to UTC with the offset found in the same record."""
    local = parse_timestamp(record.get("EventTime"))
    if local.tzinfo is not None:
        return to_utc(local)
    if not clean(record.get("@timestamp")) or not clean(record.get("EventReceivedTime")):
        raise RejectedEvent("ambiguous_timezone")
    received_utc = to_utc(parse_timestamp(record["@timestamp"])).replace(tzinfo=None)
    received_local = parse_timestamp(record["EventReceivedTime"]).replace(tzinfo=None)
    # Real offsets are multiples of 15 minutes; rounding removes the sub-second noise.
    offset = OFFSET_STEP * round((received_local - received_utc) / OFFSET_STEP)
    if abs(offset) > timedelta(hours=14):
        raise RejectedEvent("ambiguous_timezone")
    return to_utc(local.replace(tzinfo=timezone(offset)))


def short_host(record: dict) -> str | None:
    """OTRF mixes WORKSTATION6 and WORKSTATION6.theshire.local for one machine."""
    host = clean(record.get("Hostname"))
    return host.split(".")[0].lower() if host else None


def account_name(value: object) -> str | None:
    r"""Reduce DOMAIN\user and user@REALM to a lower-case user name.

    The domain stays available in source_fields.
    """
    name = clean(value)
    return name.rsplit("\\", 1)[-1].split("@")[0].lower() if name else None


def logon_session(host: str | None, logon_id: object) -> str | None:
    """Logon IDs repeat across machines, so the session ID includes the host."""
    logon = clean(logon_id)
    if host is None or logon is None or logon == "0x0":
        return None
    return f"{host}:{logon.lower()}"
