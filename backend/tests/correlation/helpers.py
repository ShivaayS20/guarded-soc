"""Builds events that a simple test rule marks as suspicious."""

from datetime import UTC, datetime, timedelta
from uuid import uuid4

from app.correlation.correlate import CorrelatedIncident, correlate, load_windows
from app.detection.engine import Detection
from app.models import SecurityEvent

START = datetime(2026, 1, 1, tzinfo=UTC)


def make_event(minute: float = 0, fields: dict | None = None, **columns) -> SecurityEvent:
    defaults = {
        "event_id": uuid4(),
        "dedup_key": uuid4().hex,
        "track": "host",
        "source_type": "sysmon",
        "dataset_id": "S1",
        "timestamp": START + timedelta(minutes=minute),
        "action": "registry_value_set",
        "raw_ref": {},
        "source_fields": fields or {},
    }
    return SecurityEvent(**defaults | columns)


def group(suspicious: list, others: list | None = None) -> list[CorrelatedIncident]:
    """Correlate with one detection for each suspicious event and the real settings."""
    detections = [Detection("r", "Finding", "low", (event.event_id,)) for event in suspicious]
    return correlate([*(others or []), *suspicious], detections, load_windows())


def members(incidents: list[CorrelatedIncident]) -> list[list[SecurityEvent]]:
    return [list(incident.suspicious) for incident in incidents]
