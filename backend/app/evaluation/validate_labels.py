"""Check label files against the schema, the completion definition and the ingested events.

    python -m app.evaluation.validate_labels
"""

import sys
from pathlib import Path

import yaml
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import SessionLocal
from app.models import SecurityEvent
from app.schemas.labels import VERIFIED, ScenarioLabel


def load_split(datasets_dir: Path) -> dict[str, list[str]]:
    return yaml.safe_load((datasets_dir / "labels/split.yaml").read_text("utf-8"))


def load_label(datasets_dir: Path, scenario_id: str) -> ScenarioLabel | None:
    """Return the label, or None if the file does not exist yet."""
    file = datasets_dir / "labels" / f"{scenario_id}.yaml"
    if not file.exists():
        return None
    label = ScenarioLabel.model_validate(yaml.safe_load(file.read_text("utf-8")))
    if label.scenario_id != scenario_id:
        raise ValueError(f"{file.name} contains scenario_id {label.scenario_id}")
    return label


def completion_problems(label: ScenarioLabel) -> list[str]:
    """Say why a label does not meet the completion definition."""
    problems = [
        f"{field} is empty"
        for field in (
            "dataset",
            "checked_against",
            "checked_on",
            "relevant_events",
            "timeline",
            "entities",
            "relationships",
            "attack_paths",
            "techniques",
        )
        if not getattr(label, field)
    ]
    if label.status != "complete":
        problems.append(f"status is {label.status}")

    ids = [event.event_id for event in label.relevant_events]
    if len(ids) != len(set(ids)):
        problems.append("relevant_events lists an event twice")
    if len(label.timeline) != len(set(label.timeline)):
        problems.append("timeline lists an event twice")
    if set(label.timeline) != label.event_ids("core"):
        problems.append("timeline must hold exactly the core events")

    path_edges = [edge for path in label.attack_paths for edge in path.edges]
    cited = [(f"{e.source} {e.relation} {e.target}", e) for e in label.relationships + path_edges]
    # Unchecked techniques copied from the dataset may stay in the file without evidence.
    cited += [(t.technique_id, t) for t in label.techniques if t.provenance in VERIFIED]
    for name, item in cited:
        if not item.event_ids:
            problems.append(f"{name} cites no event")
        elif not set(item.event_ids) <= set(ids):
            problems.append(f"{name} cites an event that is not in relevant_events")

    known = {entity.ref for entity in label.entities}
    for name, edge in cited[: len(label.relationships) + len(path_edges)]:
        if not {edge.source, edge.target} <= known:
            problems.append(f"{name} uses an entity that is not listed")
    for path in label.attack_paths:
        if not path.edges:
            problems.append("an attack path has no edges")
        for before, after in zip(path.edges, path.edges[1:], strict=False):
            if before.target != after.source:
                problems.append(f"attack path breaks between {before.target} and {after.source}")

    items = [*label.relevant_events, *label.entities, *label.relationships, *path_edges]
    if any(item.provenance not in VERIFIED for item in items):
        problems.append("an event, entity or relationship is not verified")
    if not any(technique.provenance in VERIFIED for technique in label.techniques):
        problems.append("no technique is verified")
    return problems


def event_problems(session: Session, label: ScenarioLabel) -> list[str]:
    """Check that each listed event exists, belongs to the scenario and is the named record."""
    query = select(SecurityEvent).where(
        SecurityEvent.event_id.in_([event.event_id for event in label.relevant_events])
    )
    stored = {event.event_id: event for event in session.scalars(query)}
    problems = []
    for item in label.relevant_events:
        event = stored.get(item.event_id)
        if event is None:
            problems.append(f"{item.record}: event {item.event_id} is not ingested")
        elif event.dataset_id != label.scenario_id:
            problems.append(f"{item.record}: event belongs to {event.dataset_id}")
        elif item.record != f"{event.host}/{event.source_type}/{event.source_event_id}":
            problems.append(f"{item.record}: event_id points to a different record")
    return problems


def main() -> None:
    datasets_dir = settings.datasets_dir
    failed = False
    with SessionLocal() as session:
        for split, scenario_ids in load_split(datasets_dir).items():
            for scenario_id in scenario_ids:
                try:
                    label = load_label(datasets_dir, scenario_id)
                except (ValidationError, ValueError) as error:
                    failed = True
                    print(f"{split:<12} {scenario_id}  INVALID\n{error}")
                    continue
                if label is None or label.status == "partial":
                    state = "not labelled" if label is None else "partial"
                    print(f"{split:<12} {scenario_id}  {state}")
                    continue
                problems = completion_problems(label) + event_problems(session, label)
                failed = failed or bool(problems)
                print(f"{split:<12} {scenario_id}  {'INVALID' if problems else 'complete'}")
                for problem in problems:
                    print(f"    {problem}")
    sys.exit(failed)


if __name__ == "__main__":
    main()
