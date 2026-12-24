"""Turns raw records into stored events, one batch at a time."""

import json
import logging
import uuid
from collections import Counter
from collections.abc import Callable, Iterable
from itertools import batched
from pathlib import Path

from pydantic import ValidationError
from sqlalchemy.orm import Session

from app.ingestion import app_events, sysmon, win_powershell, win_security
from app.ingestion.dedup import dedup_key, event_id_for
from app.ingestion.normalize import RejectedEvent
from app.repositories.events import insert_events
from app.schemas.events import IngestResult, ParsedEvent

logger = logging.getLogger(__name__)

CHUNK_SIZE = 1000

# A raw record (JSON text or an already decoded object) and where it came from.
RawRecord = tuple[str | dict, dict]

WINDOWS_PARSERS: dict[str, Callable[[dict], ParsedEvent]] = {
    "microsoft-windows-sysmon/operational": sysmon.parse,
    "security": win_security.parse,
    "windows powershell": win_powershell.parse,
    "microsoft-windows-powershell/operational": win_powershell.parse,
}
APP_PARSERS: dict[str, Callable[[dict], ParsedEvent]] = {
    "api_gateway": app_events.parse_api_gateway,
    "app_auth": app_events.parse_app_auth,
    "db_audit": app_events.parse_db_audit,
    "mcp_tool_call": app_events.parse_mcp_tool_call,
}


def _reject_constant(name: str) -> None:
    raise ValueError(f"{name} is not valid JSON")


def decode(raw: str | dict) -> dict:
    """Return the record as an object that PostgreSQL JSONB can store unchanged."""
    if isinstance(raw, str):
        try:
            raw = json.loads(raw, parse_constant=_reject_constant)
        except (ValueError, RecursionError):
            raise RejectedEvent("invalid_json") from None
    if not isinstance(raw, dict):
        raise RejectedEvent("invalid_json")
    # JSONB cannot hold infinite numbers (1e400), NUL characters or unpaired surrogates.
    try:
        text = json.dumps(raw, ensure_ascii=False, allow_nan=False)
        text.encode()
    except UnicodeEncodeError:
        raise RejectedEvent("invalid_characters") from None
    except (ValueError, RecursionError):
        raise RejectedEvent("invalid_json") from None
    if "\\u0000" in text and _contains_nul(raw):
        raise RejectedEvent("invalid_characters")
    return raw


def _contains_nul(value: object) -> bool:
    if isinstance(value, str):
        return "\0" in value
    if isinstance(value, dict):
        return any(_contains_nul(k) or _contains_nul(v) for k, v in value.items())
    if isinstance(value, list):
        return any(_contains_nul(item) for item in value)
    return False


def parse_record(record: dict) -> ParsedEvent:
    """Choose the parser from the record itself and validate its output."""
    if "Channel" in record:
        parser = WINDOWS_PARSERS.get(str(record["Channel"]).lower())
    elif "source_type" in record:
        parser = APP_PARSERS.get(str(record["source_type"]))
    else:
        raise RejectedEvent("missing_field:source_type")
    if parser is None:
        raise RejectedEvent("unsupported_source")
    try:
        return parser(record)
    except ValidationError as error:
        # has_identity is the only model-level check, and model-level errors have no location.
        location = error.errors()[0]["loc"]
        reason = f"invalid_field:{location[0]}" if location else "missing_field:actor_host_or_ip"
        raise RejectedEvent(reason) from None


def to_row(raw: str | dict, raw_ref: dict, dataset_id: str) -> dict:
    record = decode(raw)
    event = parse_record(record)
    key = dedup_key(event.source_type, dataset_id, event.source_event_id, record)
    return event.model_dump() | {
        "event_id": event_id_for(key),
        "dedup_key": key,
        "dataset_id": dataset_id,
        "raw_ref": raw_ref,
        "source_fields": record,
    }


def ingest(
    session: Session, records: Iterable[RawRecord], dataset_id: str, rejects_dir: Path
) -> IngestResult:
    """Store every valid record. Bad records are written to a rejects file instead.

    The caller commits, so a batch is stored completely or not at all.
    """
    batch_id = uuid.uuid4()
    inserted = duplicate = 0
    rejects: list[dict] = []
    for chunk in batched(records, CHUNK_SIZE):
        rows = []
        for raw, raw_ref in chunk:
            try:
                rows.append(to_row(raw, raw_ref, dataset_id))
            except RejectedEvent as reason:
                rejects.append({"reason": str(reason), "raw_ref": raw_ref, "record": raw})
        new = insert_events(session, rows) if rows else 0
        inserted += new
        duplicate += len(rows) - new

    rejects_file = None
    if rejects:
        rejects_dir.mkdir(parents=True, exist_ok=True)
        path = rejects_dir / f"{batch_id}.jsonl"
        with path.open("w", encoding="utf-8", newline="\n") as file:
            file.writelines(json.dumps(reject) + "\n" for reject in rejects)
        rejects_file = path.name

    result = IngestResult(
        batch_id=batch_id,
        scenario_id=dataset_id,
        inserted=inserted,
        duplicate=duplicate,
        rejected=len(rejects),
        rejected_by_reason=dict(Counter(reject["reason"] for reject in rejects)),
        rejects_file=rejects_file,
    )
    logger.info("batch ingested", extra=result.model_dump(mode="json"))
    return result
