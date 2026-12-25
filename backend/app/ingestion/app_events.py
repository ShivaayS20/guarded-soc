"""Parsers for the synthetic application and AI events (Track B)."""

from app.ingestion.normalize import clean, clean_ip, parse_timestamp, to_utc
from app.schemas.events import ParsedEvent


def _common(record: dict) -> dict:
    return {
        "track": "app_ai",
        "source_type": record["source_type"],
        "source_event_id": clean(record.get("record_id")),
        "timestamp": to_utc(parse_timestamp(record.get("timestamp"))),
        "host": clean(record.get("service")),
        "source_ip": clean_ip(record.get("client_ip")),
        "session_id": clean(record.get("session_id")),
        "outcome": clean(record.get("outcome")),
    }


def parse_api_gateway(record: dict) -> ParsedEvent:
    return ParsedEvent(
        **_common(record),
        actor=clean(record.get("user")),
        resource=clean(record.get("path")),
        action=clean(record.get("method")),
        category="api",
    )


def parse_app_auth(record: dict) -> ParsedEvent:
    return ParsedEvent(
        **_common(record),
        actor=clean(record.get("user")),
        action="login",
        category="authentication",
    )


def parse_db_audit(record: dict) -> ParsedEvent:
    table = clean(record.get("table"))
    return ParsedEvent(
        **_common(record),
        actor=clean(record.get("db_user")),
        resource=f"{record.get('database')}.{table}" if table else clean(record.get("database")),
        action=clean(record.get("operation")),
        category="database",
    )


def parse_mcp_tool_call(record: dict) -> ParsedEvent:
    return ParsedEvent(
        **_common(record),
        actor=clean(record.get("agent_id")),
        resource=clean(record.get("tool_name")),
        action="tool_call",
        category="mcp",
    )
