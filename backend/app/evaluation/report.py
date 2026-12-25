"""Writes the report of one evaluation run as Markdown."""

from pathlib import Path

from app.models import EvaluationRun

# The database does not keep the order of keys, so the report sets it.
MEASURES = (
    "detected events",
    "incidents",
    "incident events",
    "graph edges",
    "attack paths",
    "techniques",
    "relevant events",
)
TRACKS = {"host": "Track A (public OTRF host data)", "app_ai": "Track B (synthetic data)"}


def show(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.2f}"


def table(header: list[str], rows: list[list]) -> str:
    lines = [header, ["---"] * len(header), *rows]
    return "\n".join("| " + " | ".join(str(cell) for cell in line) + " |" for line in lines)


def _cells(scored: dict) -> list:
    counts = [scored[name] for name in ("tp", "fp", "fn")]
    return counts + [show(scored[name]) for name in ("precision", "recall", "f1")]


def _measure_section(name: str, results: dict, scenario_ids: list[str]) -> str:
    rows = [
        [scenario_id, *_cells(results["per_scenario"][scenario_id]["measures"][name])]
        for scenario_id in scenario_ids
    ]
    micro, macro = results["aggregates"][name]["micro"], results["aggregates"][name]["macro"]
    averages = [show(macro[score]) for score in ("precision", "recall", "f1")]
    rows += [["**Micro total**", *_cells(micro)], ["**Macro average**", "", "", "", *averages]]
    header = ["Scenario", "TP", "FP", "FN", "Precision", "Recall", "F1"]
    return f"### {name.capitalize()}\n\n{table(header, rows)}"


def _details_section(results: dict, scenario_ids: list[str]) -> str:
    rows = [
        [
            scenario_id,
            name,
            details["supporting_found"],
            ", ".join(details["missed"]) or "none",
            ", ".join(details["false_positives"]) or "none",
        ]
        for scenario_id in scenario_ids
        for name in MEASURES
        if (details := results["per_scenario"][scenario_id]["details"].get(name))
    ]
    header = ["Scenario", "Measure", "Supporting events found", "Missed", "False positives"]
    return table(header, rows)


def _confirmed_section(results: dict, scenario_ids: list[str]) -> str:
    scored = [(name, results["per_scenario"][name]["measures"]) for name in scenario_ids]
    rows = [(name, measures["attack paths"]) for name, measures in scored]
    rows.append(("**Total**", results["aggregates"]["attack paths"]["micro"]))
    cells = [
        [name, row["confirmed"], row["false_confirmed"], show(row["false_confirmed_rate"])]
        for name, row in rows
    ]
    header = ["Scenario", "Paths reported as confirmed", "Of these not in the label", "Rate"]
    return table(header, cells)


def _graph_details_section(results: dict, scenario_ids: list[str]) -> str:
    lines = []
    for scenario_id in scenario_ids:
        row = results["per_scenario"][scenario_id]
        lines.append(f"### {scenario_id}")
        items = [
            f"- {title}, {name}: `{item}`"
            for name in ("graph edges", "attack paths")
            for title, key in (("Missed", "missed"), ("Not in the label", "not_in_label"))
            for item in row["graph_details"][name][key]
        ]
        lines.append("\n".join(items) or "Nothing missed and nothing extra.")
    return "\n\n".join(lines)


def _technique_sections(results: dict, scenario_ids: list[str]) -> list[str]:
    per_scenario = results["per_scenario"]
    scored = [(name, per_scenario[name]["measures"]["techniques"]) for name in scenario_ids]
    scored.append(("**Total**", results["aggregates"]["techniques"]["micro"]))
    support = [
        [name, row["mapped"], row["unsupported"], show(row["unsupported_rate"])]
        for name, row in scored
    ]
    rows = [
        [name, *(", ".join(details[key]) or "none" for key in ("right", "missed", "not_in_label"))]
        for name in scenario_ids
        for details in [per_scenario[name]["technique_details"]]
    ]
    versions = {per_scenario[name]["attack_version"] for name in scenario_ids}
    return [
        f"ATT&CK Enterprise version: {', '.join(sorted(versions))}.",
        "## Unsupported mappings",
        "A mapping is unsupported if none of the events it cites is in the label.",
        table(["Scenario", "Techniques mapped", "Unsupported", "Rate"], support),
        "## Techniques",
        table(["Scenario", "Right", "Missed", "Not in the label"], rows),
    ]


def _usage_section(results: dict, scenario_ids: list[str]) -> str:
    keys = ("model", "status", "tool_calls", "tokens", "cost_usd", "seconds", "error")
    rows = [
        [name, *(run[key] if run[key] is not None else "" for key in keys)]
        for name in scenario_ids
        for run in [results["per_scenario"][name]["investigation"]]
    ]
    header = ["Scenario", "Model", "Result", "Tool calls", "Tokens", "Cost in USD", "Seconds"]
    return table([*header, "Error"], rows)


def _findings(run: EvaluationRun) -> list[str]:
    """What was missed or wrong, and what this run does not cover."""
    missing = (
        "Agent results and cost have their own module, `investigator`. Response actions and "
        "end-to-end results do not exist yet."
    )
    if run.module == "graph":
        return [
            "## False confirmed paths",
            "A confirmed path is one in which every step has a supporting event. The step did "
            "happen, but the path need not belong to the attack.",
            _confirmed_section(run.results, run.scenario_ids),
            "## Missed and extra relationships and paths",
            _graph_details_section(run.results, run.scenario_ids),
            "## Not measured in this run",
            "Detection and correlation have their own module, `correlation`, and ATT&CK techniques "
            f"have `techniques`. {missing}",
        ]
    if run.module == "techniques":
        return [
            *_technique_sections(run.results, run.scenario_ids),
            "## Not measured in this run",
            "Detection and correlation have their own module, `correlation`, and graph paths have "
            f"`graph`. {missing}",
        ]
    if run.module == "investigator":
        return [
            "## Use of the model",
            "Costs are at list price. A model can answer differently each time, so small "
            "differences between runs mean nothing.",
            _usage_section(run.results, run.scenario_ids),
            "## Missed and wrong events",
            "Events are written as host/log/record number.",
            _details_section(run.results, run.scenario_ids),
        ]
    return [
        "## Missed and wrong events",
        "Events are written as host/log/record number.",
        _details_section(run.results, run.scenario_ids),
        "## Not measured in this run",
        "Graph paths have their own module, `graph`, and ATT&CK techniques have `techniques`. "
        f"{missing}",
    ]


def render(run: EvaluationRun) -> str:
    results, count = run.results, len(run.scenario_ids)
    excluded = [f"- `{name}`: {reason}" for name, reason in results["excluded"].items()]
    split = run.split.replace("_", "-")
    if run.split == "held_out":
        caution = (
            f"The held-out set contains {count} scenarios. A set this small (four or five "
            "scenarios) cannot support claims about general effectiveness; these results describe "
            "performance on these scenarios only."
        )
    else:
        caution = (
            "These are development scenarios. The rules and settings were written with knowledge "
            "of them, so the results are optimistic and say nothing about unseen attacks."
        )
    hashes = run.configuration["settings"]
    settings = [f"  - `{name}`: `{digest}`" for name, digest in hashes.items()]
    parts = [
        f"# Evaluation report: {run.module}",
        f"Generated from `evaluation_runs` row `{run.id}`. Do not edit.",
        f"**{caution}**",
        "## Scenarios",
        f"- Track: {TRACKS[run.track]}\n- Split: {split}\n- Complete scenarios used: {count}\n"
        + ("- Excluded:\n  " + "\n  ".join(excluded) if excluded else "- Excluded: none"),
        "## Results",
        "Micro totals add up the counts of all scenarios and are the headline figures. Macro "
        "averages give each scenario the same weight. `n/a` means the value is undefined. How "
        "each measure is scored is explained in [README.md](README.md).",
        *[
            _measure_section(name, results, run.scenario_ids)
            for name in MEASURES
            if name in results["aggregates"]
        ],
        *_findings(run),
        "## Configuration",
        f"- Run date: {run.created_at:%Y-%m-%d %H:%M} UTC\n- Code commit: `{run.code_commit}`\n"
        f"- Dataset version: `{run.dataset_version}`\n- Label type: `{run.label_type}`\n"
        "- Settings (SHA-256):\n"
        + "\n".join(settings),
    ]
    if "verified" in run.label_type:
        parts.append(
            "The labels and the rules come from the same source, and the labels have had no "
            "independent review. Scores may be too favourable."
        )
    return "\n\n".join(parts) + "\n"


def write_report(run: EvaluationRun, folder: Path) -> Path:
    file = folder / f"{run.id}.md"
    file.write_text(render(run), encoding="utf-8", newline="\n")
    return file
