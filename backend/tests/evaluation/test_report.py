from datetime import UTC, datetime
from uuid import uuid4

from app.evaluation.metrics import aggregate, compare_paths, scores
from app.evaluation.report import render, write_report
from app.models import EvaluationRun


def make_run(split: str = "development") -> EvaluationRun:
    details = {"supporting_found": 2, "missed": ["pc1/sysmon/7"], "false_positives": []}
    counts = {"S1": scores(3, 0, 1), "S2": scores(0, 1, 1)}
    return EvaluationRun(
        id=uuid4(),
        module="correlation",
        track="host",
        split=split,
        scenario_ids=["S2", "S1"],
        dataset_version="v1",
        label_type="verified",
        code_commit="abc123",
        created_at=datetime(2026, 1, 2, 3, 4, tzinfo=UTC),
        configuration={"settings": {"rules.yaml": "hash"}, "labels": {}},
        results={
            "per_scenario": {
                name: {"measures": {"incidents": c}, "details": {"incident events": details}}
                for name, c in counts.items()
            },
            "excluded": {"S3": "not labelled"},
            "aggregates": {"incidents": aggregate(counts.values())},
        },
    )


def test_report_has_scenario_rows_and_both_aggregates():
    text = render(make_run())
    assert "| S1 | 3 | 0 | 1 | 1.00 | 0.75 | 0.86 |" in text
    assert "| S2 | 0 | 1 | 1 | 0.00 | 0.00 | 0.00 |" in text
    assert "| **Micro total** | 3 | 1 | 2 | 0.75 | 0.60 | 0.67 |" in text
    assert "| **Macro average** |  |  |  | 0.50 | 0.38 | 0.43 |" in text
    assert text.index("| S2 |") < text.index("| S1 |")  # the order of the run


def test_report_states_configuration_exclusions_and_limits():
    text = render(make_run())
    for expected in ("`abc123`", "`v1`", "`S3`: not labelled", "pc1/sysmon/7", "Track A", "hash"):
        assert expected in text
    assert "optimistic" in text
    assert "independent review" in text


def test_held_out_report_has_the_required_statement():
    text = render(make_run("held_out"))
    assert (
        "The held-out set contains 2 scenarios. A set this small (four or five scenarios) cannot "
        "support claims about general effectiveness; these results describe performance on these "
        "scenarios only."
    ) in text


def test_report_file_is_named_after_the_run(tmp_path):
    run = make_run()
    assert write_report(run, tmp_path) == tmp_path / f"{run.id}.md"


def test_graph_report_lists_paths_and_the_false_confirmed_rate():
    right, wrong = (("a", "accessed", "b"),), (("a", "accessed", "c"),)
    run = make_run()
    run.module = "graph"
    measures = {
        "graph edges": scores(1, 1, 0),
        "attack paths": compare_paths({right: True, wrong: True}, {right}),
    }
    details = {
        "graph edges": {"missed": [], "not_in_label": []},
        "attack paths": {"missed": [], "not_in_label": ["a accessed c"]},
    }
    run.scenario_ids = ["S1"]
    run.results = {
        "per_scenario": {"S1": {"measures": measures, "graph_details": details}},
        "excluded": {},
        "aggregates": {name: aggregate([measure]) for name, measure in measures.items()},
    }
    text = render(run)
    assert "| S1 | 1 | 1 | 0 | 0.50 | 1.00 | 0.67 |" in text
    assert "| S1 | 2 | 1 | 0.50 |" in text
    assert "- Not in the label, attack paths: `a accessed c`" in text
