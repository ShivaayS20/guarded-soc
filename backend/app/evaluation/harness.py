"""Run a module against labelled scenarios and store the result.

    python -m app.evaluation.harness detection --commit $(git describe --always --dirty)

Development scenarios are used by default. Held-out scenarios need --final, which must not
be used before the final evaluation.
"""

import argparse
import hashlib
import sys
from collections import Counter
from collections.abc import Callable
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import SessionLocal
from app.detection.engine import detect
from app.detection.rules import RULES_FILE, load_rules
from app.evaluation.metrics import aggregate, compare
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


def evaluate_detection(session: Session, label: ScenarioLabel) -> dict:
    """Compare the events that rules point at with the labelled core events."""
    query = select(SecurityEvent).where(SecurityEvent.dataset_id == label.scenario_id)
    events = {event.event_id: event for event in session.scalars(query)}
    detections = detect(events.values(), load_rules())
    found = {event_id for detection in detections for event_id in detection.event_ids}
    core, supporting = label.event_ids("core"), label.event_ids("supporting")

    def records(event_ids: set) -> list[str]:
        chosen = [events[event_id] for event_id in event_ids]
        return sorted(f"{e.host}/{e.source_type}/{e.source_event_id}" for e in chosen)

    return compare(found, core, supporting) | {
        "events": len(events),
        "supporting_found": len(found & supporting),
        "false_positive_records": records(found - core - supporting),
        "missed_records": records(core - found),
        "detections_by_rule": dict(Counter(detection.rule_id for detection in detections)),
    }


def file_hash(file: Path) -> str:
    return hashlib.sha256(file.read_bytes()).hexdigest()


# Module name: (function that evaluates one scenario, settings file it depends on)
MODULES: dict[str, tuple[Callable[[Session, ScenarioLabel], dict], Path]] = {
    "detection": (evaluate_detection, RULES_FILE),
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
    evaluate, settings_file = MODULES[module]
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
    result = EvaluationRun(
        module=module,
        track="host",
        split=split_name,
        scenario_ids=list(per_scenario),
        dataset_version=", ".join(sorted({label.dataset.version for label in labels})),
        label_type=", ".join(sorted(label_types)),
        code_commit=commit,
        configuration={
            settings_file.name: file_hash(settings_file),
            "labels": {file.stem: file_hash(file) for file in label_files},
        },
        results={
            "per_scenario": per_scenario,
            "excluded": excluded,
            **aggregate(per_scenario.values()),
        },
    )
    session.add(result)
    session.flush()
    return result


def show(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.2f}"


def print_run(result: EvaluationRun) -> None:
    print(f"run {result.id}  module={result.module}  split={result.split}")
    print(f"labels={result.label_type}  code={result.code_commit}")
    print(f"{'scenario':<22}{'TP':>4}{'FP':>4}{'FN':>4}{'precision':>11}{'recall':>8}")
    rows = [*result.results["per_scenario"].items(), ("micro total", result.results["micro"])]
    for name, row in rows:
        print(
            f"{name:<22}{row['tp']:>4}{row['fp']:>4}{row['fn']:>4}"
            f"{show(row['precision']):>11}{show(row['recall']):>8}"
        )
    macro = result.results["macro"]
    print(f"{'macro average':<34}{show(macro['precision']):>11}{show(macro['recall']):>8}")
    for scenario_id, row in result.results["per_scenario"].items():
        print(f"\n{scenario_id}: {row['detections_by_rule']}")
        print(f"  missed: {', '.join(row['missed_records']) or 'none'}")
        print(f"  false positives: {', '.join(row['false_positive_records']) or 'none'}")
    for scenario_id, reason in result.results["excluded"].items():
        print(f"\nexcluded {scenario_id}: {reason}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("module", choices=MODULES)
    parser.add_argument("scenario_ids", nargs="*", help="default: the whole split")
    parser.add_argument("--commit", required=True, help="git commit of the code being evaluated")
    parser.add_argument("--final", action="store_true", help="use the held-out scenarios")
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
        print_run(result)


if __name__ == "__main__":
    main()
