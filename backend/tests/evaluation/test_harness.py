import sys

import pytest
from sqlalchemy import func, select

from app.evaluation import harness
from app.evaluation.harness import EvaluationRefused, choose_scenarios, run
from app.models import EvaluationRun
from tests.evaluation.helpers import RUN_KEY, add_event, make_label, write_dataset

SPLIT = {"development": ["S1", "S2"], "held_out": ["H1"]}


def test_held_out_scenario_needs_the_final_flag():
    with pytest.raises(EvaluationRefused, match="--final"):
        choose_scenarios(SPLIT, ["H1"], final=False)
    with pytest.raises(EvaluationRefused, match="--final"):
        choose_scenarios(SPLIT, ["S1", "H1"], final=False)
    assert choose_scenarios(SPLIT, [], final=False) == ("development", ["S1", "S2"])
    assert choose_scenarios(SPLIT, ["H1"], final=True) == ("held_out", ["H1"])


def test_unknown_and_mixed_scenarios_are_refused():
    with pytest.raises(EvaluationRefused):
        choose_scenarios(SPLIT, ["nope"], final=False)
    with pytest.raises(EvaluationRefused):
        choose_scenarios(SPLIT, ["S1"], final=True)


def test_command_line_refuses_a_held_out_scenario(monkeypatch):
    """The real command, the real split and a real held-out ID."""
    arguments = ["harness", "detection", "SDWIN-200904032946", "--commit", "test"]
    monkeypatch.setattr(sys, "argv", arguments)
    with pytest.raises(SystemExit, match="held out"):
        harness.main()


def test_run_scores_and_stores_a_result(session, tmp_path):
    hit = add_event(session, "S1", RUN_KEY)  # labelled core, found by a rule
    supporting = add_event(session, "S1", RUN_KEY)  # found, but neither right nor wrong
    add_event(session, "S1", RUN_KEY)  # not labelled, so a false positive
    write_dataset(tmp_path, SPLIT, [make_label(hit.event_id, supporting.event_id)])

    result = run(session, "detection", "abc123", tmp_path)

    row = result.results["per_scenario"]["S1"]
    scored = row["measures"]["detected events"]
    assert (scored["tp"], scored["fp"], scored["fn"]) == (1, 1, 0)
    assert row["details"]["detected events"]["supporting_found"] == 1
    assert result.results["aggregates"]["detected events"]["micro"]["precision"] == 0.5
    assert result.results["excluded"] == {"S2": "not labelled"}
    stored = session.scalars(select(EvaluationRun)).one()
    assert stored.scenario_ids == ["S1"]
    assert (stored.split, stored.track, stored.label_type) == ("development", "host", "verified")
    assert (stored.code_commit, stored.dataset_version) == ("abc123", "v1")
    assert stored.configuration["settings"]["rules.yaml"]


def test_partial_label_is_never_scored(session, tmp_path):
    event, other = add_event(session, "S1", RUN_KEY), add_event(session, "S1")
    label = make_label(event.event_id, other.event_id) | {"status": "partial"}
    write_dataset(tmp_path, SPLIT, [label])
    with pytest.raises(EvaluationRefused, match="no complete scenario"):
        run(session, "detection", "abc", tmp_path)


def test_invalid_label_stops_the_run(session, tmp_path):
    event = add_event(session, "S1", RUN_KEY)
    write_dataset(tmp_path, SPLIT, [make_label(event.event_id, event.event_id)])
    with pytest.raises(EvaluationRefused, match="twice"):
        run(session, "detection", "abc", tmp_path)
    assert session.scalar(select(func.count()).select_from(EvaluationRun)) == 0


def test_correlation_run_scores_incidents_and_their_events(session, tmp_path):
    hit = add_event(session, "S1", RUN_KEY)
    supporting = add_event(session, "S1", RUN_KEY)
    add_event(session, "S1", RUN_KEY, host="pc2")  # unrelated host, so a second incident
    write_dataset(tmp_path, SPLIT, [make_label(hit.event_id, supporting.event_id)])

    result = run(session, "correlation", "abc", tmp_path)

    measures = result.results["per_scenario"]["S1"]["measures"]
    counts = {name: (m["tp"], m["fp"], m["fn"]) for name, m in measures.items()}
    assert counts == {
        "detected events": (1, 1, 0),
        "incidents": (1, 1, 0),
        "incident events": (1, 0, 0),  # the unrelated event is not in the matched incident
    }
    assert set(result.configuration["settings"]) == {"rules.yaml", "correlation.yaml"}


def test_attack_without_an_incident_is_a_miss(session, tmp_path):
    core, supporting = add_event(session, "S1"), add_event(session, "S1")
    add_event(session, "S1", RUN_KEY)  # an incident that has nothing to do with the attack
    write_dataset(tmp_path, SPLIT, [make_label(core.event_id, supporting.event_id)])
    # Only the incident score matters here; the unrelated incident is a false positive.
    result = run(session, "correlation", "abc", tmp_path)
    measures = result.results["per_scenario"]["S1"]["measures"]
    assert [measures["incidents"][name] for name in ("tp", "fp", "fn")] == [0, 1, 1]
    assert [measures["incident events"][name] for name in ("tp", "fp", "fn")] == [0, 0, 1]
