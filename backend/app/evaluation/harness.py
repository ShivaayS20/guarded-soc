"""Run a module against labelled scenarios, store the result and write its report.

    python -m app.evaluation.harness correlation --commit $(git describe --always --dirty)

Development scenarios are used by default. Held-out scenarios need --final, which must not
be used before the final evaluation.
"""

import argparse
import hashlib
import sys
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import SessionLocal
from app.correlation.correlate import SETTINGS_FILE, correlate, load_windows
from app.detection.engine import Detection, detect
from app.detection.rules import RULES_FILE, load_rules
from app.evaluation.metrics import aggregate, compare, scores
from app.evaluation.report import write_report
from app.evaluation.validate_labels import (
    completion_problems,
    event_problems,
    load_label,
    load_split,
)
from app.models import EvaluationRun, SecurityEvent
from app.schemas.labels import ScenarioLabel


class EvaluationRefused(Exception):
    pass


def _load_and_detect(
    session: Session, label: ScenarioLabel
) -> tuple[dict[UUID, SecurityEvent], list[Detection]]:
    query = select(SecurityEvent).where(SecurityEvent.dataset_id == label.scenario_id)
    events = {event.event_id: event for event in session.scalars(query)}
    return events, detect(events.values(), load_rules())


def _records(events: dict[UUID, SecurityEvent], event_ids: set[UUID]) -> list[str]:
    chosen = [events[event_id] for event_id in event_ids]
    return sorted(f"{e.host}/{e.source_type}/{e.source_event_id}" for e in chosen)


def _score_events(events: dict, found: set[UUID], label: ScenarioLabel) -> tuple[dict, dict]:
    """Score found events against the core events. Also return the details to look into."""
    core, supporting = label.event_ids("core"), label.event_ids("supporting")
    details = {
        "supporting_found": len(found & supporting),
        "missed": _records(events, core - found),
        "false_positives": _records(events, found - core - supporting),
    }
    return compare(found, core, supporting), details


def _score_detection(events: dict, detections: list[Detection], label: ScenarioLabel) -> dict:
    found = {event_id for detection in detections for event_id in detection.event_ids}
    measure, details = _score_events(events, found, label)
    return {
        "events": len(events),
        "measures": {"detected events": measure},
        "details": {"detected events": details},
        "detections_by_rule": dict(Counter(detection.rule_id for detection in detections)),
    }


def evaluate_detection(session: Session, label: ScenarioLabel) -> dict:
    """Compare the events that rules point at with the labelled core events."""
    return _score_detection(*_load_and_detect(session, label), label)


def evaluate_correlation(session: Session, label: ScenarioLabel) -> dict:
    """Score detection, the incidents, and the events of the incident that shows the attack.

    A label describes one attack, so one incident is expected. The incident with the most core
    events is matched to it. Every other incident is a false positive, including a second
    incident about the same attack.
    """
    events, detections = _load_and_detect(session, label)
    result = _score_detection(events, detections, label)
    core = label.event_ids("core")
    incidents = [
        {event.event_id for event in incident.events}
        for incident in correlate(events.values(), detections, load_windows())
    ]
    best = max(incidents, key=lambda incident: len(incident & core), default=set())
    matched = int(bool(best & core))
    measure, details = _score_events(events, best if matched else set(), label)
    result["measures"] |= {
        "incidents": scores(tp=matched, fp=len(incidents) - matched, fn=1 - matched),
        "incident events": measure,
    }
    result["details"]["incident events"] = details
    return result


def file_hash(file: Path) -> str:
    return hashlib.sha256(file.read_bytes()).hexdigest()


# Module name: (function that evaluates one scenario, settings files it depends on)
MODULES: dict[str, tuple[Callable[[Session, ScenarioLabel], dict], list[Path]]] = {
    "detection": (evaluate_detection, [RULES_FILE]),
    "correlation": (evaluate_correlation, [RULES_FILE, SETTINGS_FILE]),
}


def choose_scenarios(split: dict, requested: list[str], final: bool) -> tuple[str, list[str]]:
    """Return the split name and its scenario IDs, or refuse."""
    name = "held_out" if final else "development"
    for scenario_id in requested:
        if scenario_id in split["held_out"] and not final:
            raise EvaluationRefused(f"{scenario_id} is held out; it needs --final")
        if scenario_id not in split[name]:
            raise EvaluationRefused(f"{scenario_id} is not a {name} scenario")
    return name, requested or split[name]


def run(
    session: Session,
    module: str,
    commit: str,
    datasets_dir: Path,
    requested: list[str] | None = None,
    final: bool = False,
) -> EvaluationRun:
    """Evaluate every complete scenario and add one evaluation_runs row. The caller commits."""
    evaluate, settings_files = MODULES[module]
    split_name, scenario_ids = choose_scenarios(load_split(datasets_dir), requested or [], final)
    per_scenario, excluded, labels = {}, {}, []
    for scenario_id in scenario_ids:
        label = load_label(datasets_dir, scenario_id)
        if label is None or label.status != "complete":
            excluded[scenario_id] = "not labelled" if label is None else "label is partial"
            continue
        if problems := completion_problems(label) + event_problems(session, label):
            raise EvaluationRefused(f"{scenario_id}: {'; '.join(problems[:3])}")
        labels.append(label)
        per_scenario[scenario_id] = evaluate(session, label)
    if not labels:
        raise EvaluationRefused("no complete scenario to evaluate")

    label_files = [datasets_dir / f"labels/{scenario_id}.yaml" for scenario_id in per_scenario]
    label_types = {event.provenance for label in labels for event in label.relevant_events}
    rows = list(per_scenario.values())
    aggregates = {
        measure: aggregate(row["measures"][measure] for row in rows)
        for measure in rows[0]["measures"]
    }
    result = EvaluationRun(
        module=module,
        track="host",
        split=split_name,
        scenario_ids=list(per_scenario),
        dataset_version=", ".join(sorted({label.dataset.version for label in labels})),
        label_type=", ".join(sorted(label_types)),
        code_commit=commit,
        configuration={
            "settings": {file.name: file_hash(file) for file in settings_files},
            "labels": {file.stem: file_hash(file) for file in label_files},
        },
        results={
            "per_scenario": per_scenario,
            "excluded": excluded,
            "aggregates": aggregates,
        },
    )
    session.add(result)
    session.flush()
    return result


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("module", choices=MODULES)
    parser.add_argument("scenario_ids", nargs="*", help="default: the whole split")
    parser.add_argument("--commit", required=True, help="git commit of the code being evaluated")
    parser.add_argument("--final", action="store_true", help="use the held-out scenarios")
    parser.add_argument(
        "--reports-dir", type=Path, default=settings.reports_dir, help="where the report is written"
    )
    args = parser.parse_args()
    with SessionLocal() as session:
        try:
            result = run(
                session,
                args.module,
                args.commit,
                settings.datasets_dir,
                args.scenario_ids,
                args.final,
            )
        except EvaluationRefused as error:
            sys.exit(f"refused: {error}")
        session.commit()
        print(write_report(result, args.reports_dir))


if __name__ == "__main__":
    main()
