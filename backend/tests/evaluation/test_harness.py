import sys

import pytest
from sqlalchemy import func, select

from app.agents.loop import SUBMIT
from app.core.config import settings
from app.correlation.incidents import create_incidents
from app.evaluation import harness
from app.evaluation.harness import EvaluationRefused, choose_scenarios, run
from app.evaluation.report import render
from app.ingestion.ingest import ingest
from app.ingestion.scenarios import open_scenario
from app.llm.provider import LLMError
from app.models import EvaluationRun, SecurityEvent
from app.policies.seed import load_config, seed
from app.threat_intelligence.lookup import clear_cache
from app.threat_intelligence.stix_ingest import load_attack
from tests.evaluation.helpers import RUN_KEY, add_event, make_label, write_dataset
from tests.fake_llm import FakeLLM, calls
from tests.threat_intelligence.conftest import BUNDLE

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


def test_graph_run_scores_relationships_and_paths(session, tmp_path):
    """The graph is user -accessed-> database -transferred_data_to-> address."""
    scenario = "SYN-DB-MALICIOUS"
    ingest(session, open_scenario(scenario, settings.datasets_dir), scenario, tmp_path)
    first, second = session.scalars(select(SecurityEvent).limit(2))
    label = make_label(first.event_id, second.event_id, scenario)
    for item, event in zip(label["relevant_events"], (first, second), strict=True):
        item["record"] = f"{event.host}/{event.source_type}/{event.source_event_id}"
    names = [("user", "svc_reporting"), ("database", "orders-db"), ("ip", "10.20.7.99")]
    names.append(("user", "eve"))
    label["entities"] = [{"type": a, "name": b, "provenance": "verified"} for a, b in names]
    user, database, address, eve = (f"{kind}:{name}" for kind, name in names)
    edge = label["relationships"][0]
    accessed = edge | {"source": user, "target": database}
    sent = edge | {"source": database, "relation": "transferred_data_to", "target": address}
    never_seen = edge | {"source": eve, "target": database}
    label["relationships"] = [accessed, never_seen]
    label["attack_paths"] = [{"edges": [accessed, sent]}, {"edges": [never_seen]}]
    write_dataset(tmp_path, {"development": [scenario], "held_out": []}, [label])

    result = run(session, "graph", "abc", tmp_path)

    row = result.results["per_scenario"][scenario]
    counts = {name: (m["tp"], m["fp"], m["fn"]) for name, m in row["measures"].items()}
    assert counts == {"graph edges": (1, 1, 1), "attack paths": (1, 0, 1)}
    assert row["measures"]["attack paths"]["false_confirmed_rate"] == 0
    assert row["graph_details"]["attack paths"]["missed"] == [f"{eve} accessed {database}"]
    assert set(result.configuration["settings"]) == {
        "rules.yaml",
        "correlation.yaml",
        "risk.yaml",
        "queries.yaml",
    }
    session.refresh(result)
    assert f"`{eve} accessed {database}`" in render(result)


def test_technique_run_scores_and_reports_the_candidates(session, tmp_path):
    clear_cache()
    load_attack(session, BUNDLE)
    hit, other = add_event(session, "S1", RUN_KEY), add_event(session, "S1")
    label = make_label(hit.event_id, other.event_id)
    copied = {"technique_id": "T1078", "event_ids": [], "provenance": "dataset_provided"}
    missed = label["techniques"][0] | {"technique_id": "T1110"}
    # An unchecked technique from the dataset is not expected.
    label["techniques"] += [copied, missed]
    write_dataset(tmp_path, SPLIT, [label])

    result = run(session, "techniques", "abc", tmp_path)
    clear_cache()

    scored = result.results["per_scenario"]["S1"]["measures"]["techniques"]
    assert (scored["tp"], scored["fp"], scored["fn"]) == (1, 0, 1)
    assert (scored["mapped"], scored["unsupported"]) == (1, 0)
    assert result.configuration["settings"]["mapping.yaml"]
    session.refresh(result)
    text = render(result)
    right = "T1547.001 Registry Run Keys / Startup Folder"
    assert f"| S1 | {right} | T1110 Brute Force | none |" in text
    assert "version: 20.2" in text


@pytest.mark.parametrize("fails", [False, True])
def test_investigator_run_scores_findings_and_reports_the_use(
    session, tmp_path, monkeypatch, fails
):
    seed(session, load_config())
    hit, extra, other = (add_event(session, "S1", text) for text in (RUN_KEY, "a", "b"))
    write_dataset(tmp_path, SPLIT, [make_label(hit.event_id, extra.event_id)])
    create_incidents(session, "S1")
    output = {
        "summary": {"statement": "x", "event_ids": [str(hit.event_id)]},
        "relevant_event_ids": [str(hit.event_id), str(other.event_id)],
        "timeline": [],
        "affected_entities": [],
        "missing_evidence": [],
    }
    last = LLMError("no quota") if fails else calls((SUBMIT, output))
    model = FakeLLM([calls(("search_events", {})), last])
    monkeypatch.setattr(harness, "client_for", lambda agent_id: model)

    result = run(session, "investigator", "abc", tmp_path)

    row = result.results["per_scenario"]["S1"]["measures"]["relevant events"]
    assert (row["tp"], row["fp"], row["fn"]) == ((0, 0, 1) if fails else (1, 1, 0))
    session.refresh(result)
    text = render(result)
    assert ("| failed | 1 | 1100 |" if fails else "| completed | 1 | 2200 |") in text
    assert ("no quota" in text) == fails
