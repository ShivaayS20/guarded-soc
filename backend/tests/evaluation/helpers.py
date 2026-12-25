"""Small label files and events for evaluation tests."""

import uuid
from datetime import UTC, datetime
from pathlib import Path

import yaml
from sqlalchemy.orm import Session

from app.models import SecurityEvent

RUN_KEY = r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run\x"


def add_event(
    session: Session, dataset_id: str, resource: str | None = None, host: str = "pc1"
) -> SecurityEvent:
    event = SecurityEvent(
        event_id=uuid.uuid4(),
        source_event_id="1",
        dedup_key=uuid.uuid4().hex,
        track="host",
        source_type="sysmon",
        dataset_id=dataset_id,
        timestamp=datetime(2026, 1, 1, tzinfo=UTC),
        host=host,
        action="registry_value_set",
        resource=resource,
        raw_ref={},
        source_fields={},
    )
    session.add(event)
    session.flush()
    return event


def make_label(core: uuid.UUID, supporting: uuid.UUID, scenario_id: str = "S1") -> dict:
    checked = {"provenance": "verified"}
    edge = {
        "source": "user:ann",
        "relation": "accessed",
        "target": "host:pc1",
        "event_ids": [str(core)],
        **checked,
    }
    return {
        "scenario_id": scenario_id,
        "status": "complete",
        "dataset": {"source": "test", "version": "v1"},
        "checked_against": "test",
        "checked_on": "2026-01-01",
        "relevant_events": [
            {"event_id": str(i), "record": "pc1/sysmon/1", "role": role, "shows": "x", **checked}
            for i, role in ((core, "core"), (supporting, "supporting"))
        ],
        "timeline": [str(core)],
        "entities": [
            {"type": "user", "name": "ann", **checked},
            {"type": "host", "name": "pc1", **checked},
        ],
        "relationships": [edge],
        "attack_paths": [{"edges": [edge]}],
        "techniques": [{"technique_id": "T1547.001", "event_ids": [str(core)], **checked}],
    }


def write_dataset(folder: Path, split: dict, labels: list[dict]) -> None:
    (folder / "labels").mkdir()
    (folder / "labels/split.yaml").write_text(yaml.safe_dump(split))
    for label in labels:
        (folder / f"labels/{label['scenario_id']}.yaml").write_text(yaml.safe_dump(label))
