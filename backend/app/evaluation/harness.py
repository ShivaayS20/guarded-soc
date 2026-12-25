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
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import settings
from app.core.database import SessionLocal
from app.correlation.correlate import SETTINGS_FILE, correlate, load_windows
from app.correlation.incidents import incident_graph
from app.detection.engine import Detection, detect
from app.detection.risk import RISK_FILE, load_risk_settings
from app.detection.rules import RULES_FILE, load_rules
from app.evaluation.metrics import (
    aggregate,
    compare,
    compare_paths,
    compare_techniques,
    scores,
)
from app.evaluation.report import write_report
from app.evaluation.validate_labels import (
    completion_problems,
    event_problems,
    load_label,
    load_split,
)
from app.graph.queries import LIMITS_FILE, find_complete_paths, load_limits
from app.llm.gemini import client_for
from app.llm.provider import LLMError
from app.models import EvaluationRun, Incident, IncidentEvent, SecurityEvent
from app.orchestration.agents import INVESTIGATOR
from app.orchestration.workflow import investigate, start_run
from app.schemas.graph import GraphEdge
from app.schemas.labels import VERIFIED, Relationship, ScenarioLabel
from app.threat_intelligence.lookup import techniques
from app.threat_intelligence.mapping import MAPPING_FILE, map_evidence_to_techniques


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


def _edge(relationship: GraphEdge | Relationship) -> tuple[str, str, str]:
    return relationship.source, relationship.relation, relationship.target


def _path_text(path: tuple[tuple[str, str, str], ...]) -> str:
    """For example "user:ann executed process:pc1/a.exe:5 connected_to ip:10.0.0.1"."""
    return " ".join([path[0][0], *(f"{relation} {target}" for _, relation, target in path)])


def evaluate_graph(session: Session, label: ScenarioLabel) -> dict:
    """Compare the graphs of all incidents, and the complete paths in them, with the label."""
    events, detections = _load_and_detect(session, label)
    rules, settings, limits = load_rules(), load_risk_settings(), load_limits()
    edges, paths = set(), {}
    for incident in correlate(events.values(), detections, load_windows()):
        # As for stored incidents: the rules look at the events of the incident only.
        graph = incident_graph(incident.events, detect(incident.events, rules), settings)
        edges |= {(source, relation, target) for source, target, relation in graph.edges(keys=True)}
        for path in find_complete_paths(graph, limits):
            steps = tuple(_edge(step) for step in path.steps)
            paths[steps] = path.evidence_status == "confirmed"
    expected_edges = {_edge(relationship) for relationship in label.relationships}
    expected_paths = {tuple(_edge(edge) for edge in path.edges) for path in label.attack_paths}
    return {
        "events": len(events),
        "measures": {
            "graph edges": compare(edges, expected_edges),
            "attack paths": compare_paths(paths, expected_paths),
        },
        "graph_details": {
            name: {
                "missed": sorted(_path_text(item) for item in expected - found),
                "not_in_label": sorted(_path_text(item) for item in found - expected),
            }
            for name, found, expected in (
                ("graph edges", {(edge,) for edge in edges}, {(edge,) for edge in expected_edges}),
                ("attack paths", set(paths), expected_paths),
            )
        },
    }


def evaluate_techniques(session: Session, label: ScenarioLabel) -> dict:
    """Compare the candidate techniques of all incidents with the verified techniques.

    This is the baseline for the Security Intelligence Analyst: every candidate is accepted.
    """
    events, detections = _load_and_detect(session, label)
    found: dict[str, set[UUID]] = {}
    for incident in correlate(events.values(), detections, load_windows()):
        for candidate in map_evidence_to_techniques(session, incident.events):
            cited = {match.event_id for match in candidate.matches}
            found.setdefault(candidate.technique_id, set()).update(cited)
    expected = {t.technique_id for t in label.techniques if t.provenance in VERIFIED}
    attack_events = label.event_ids("core") | label.event_ids("supporting")
    names = {key: f"{key} {technique.name}" for key, technique in techniques(session).items()}
    return {
        "events": len(events),
        "measures": {"techniques": compare_techniques(found, expected, attack_events)},
        "technique_details": {
            "right": [names[key] for key in sorted(expected & set(found))],
            "missed": [names.get(key, key) for key in sorted(expected - set(found))],
            "not_in_label": [names[key] for key in sorted(set(found) - expected)],
        },
        "attack_version": next(iter(techniques(session).values())).attack_version,
    }


def _stored_incident(session: Session, scenario_id: str) -> UUID:
    """The incident with the highest risk. An analyst would open this one first."""
    query = (
        select(Incident.id)
        .join(IncidentEvent)
        .join(SecurityEvent)
        .where(SecurityEvent.dataset_id == scenario_id)
        .order_by(Incident.risk_score.desc().nulls_last())
    )
    incident_id = session.scalar(query.limit(1))
    if incident_id is None:
        raise EvaluationRefused(f"{scenario_id} has no incident; run scripts/correlate.py first")
    return incident_id


def evaluate_investigator(session: Session, label: ScenarioLabel) -> dict:
    """Let the Threat Investigator work on the stored incident with the real model."""
    sessions = sessionmaker(session.get_bind(), join_transaction_mode="create_savepoint")
    try:
        clients = {INVESTIGATOR: client_for(INVESTIGATOR)}
    except LLMError as error:
        raise EvaluationRefused(str(error)) from None
    run = start_run(session, _stored_incident(session, label.scenario_id), sessions, clients)
    session.commit()
    result = investigate(run)
    query = select(SecurityEvent).where(SecurityEvent.dataset_id == label.scenario_id)
    events = {event.event_id: event for event in session.scalars(query)}
    relevant = set(result.output.relevant_event_ids) if result.output else set()
    measure, details = _score_events(events, relevant, label)
    return {
        "events": len(events),
        "measures": {"relevant events": measure},
        "details": {"relevant events": details},
        "investigation": {
            "model": clients[INVESTIGATOR].model,
            "status": result.status,
            "error": result.error,
            "tool_calls": result.tool_calls,
            "tokens": result.input_tokens + result.output_tokens,
            "cost_usd": result.cost_usd,
            "seconds": result.seconds,
        },
    }


def file_hash(file: Path) -> str:
    return hashlib.sha256(file.read_bytes()).hexdigest()


# Module name: (function that evaluates one scenario, settings files it depends on)
MODULES: dict[str, tuple[Callable[[Session, ScenarioLabel], dict], list[Path]]] = {
    "detection": (evaluate_detection, [RULES_FILE]),
    "correlation": (evaluate_correlation, [RULES_FILE, SETTINGS_FILE]),
    "graph": (evaluate_graph, [RULES_FILE, SETTINGS_FILE, RISK_FILE, LIMITS_FILE]),
    "techniques": (evaluate_techniques, [RULES_FILE, SETTINGS_FILE, MAPPING_FILE]),
    "investigator": (evaluate_investigator, [RULES_FILE, SETTINGS_FILE]),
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
