import json
from pathlib import Path

FIXTURES = Path(__file__).parents[1] / "fixtures/events"


def load(name: str) -> list[dict]:
    text = (FIXTURES / f"{name}.jsonl").read_text("utf-8")
    return [json.loads(line) for line in text.splitlines()]


def by_event_id(name: str, event_id: int) -> dict:
    return next(record for record in load(name) if record["EventID"] == event_id)
