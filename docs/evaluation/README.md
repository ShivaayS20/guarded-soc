# Evaluation

Results here cover the public OTRF data only. Synthetic data will be reported separately.

## How to run it

Check the labels:

```
docker compose exec backend python -m app.evaluation.validate_labels
```

Evaluate detection and correlation on the development scenarios:

```
docker compose exec backend python -m app.evaluation.harness correlation --commit $(git describe --always --dirty)
```

Use `detection` in place of `correlation` to evaluate the rules alone.

The command stores one row in `evaluation_runs` with the code commit, the dataset version, the label type, and hashes of the settings and label files. It writes the report to `docs/evaluation/<run_id>.md`. A commit that ends in `-dirty` means the code had uncommitted changes, so do not quote that result.

## The split

`datasets/labels/split.yaml` holds 6 development and 4 held-out scenarios. It was committed before any detection rule was written and must never change. `test_split_is_frozen` fails if it does.

The scenarios were chosen from file names, sizes and OTRF technique names only:

- small files first, because every label has to be checked event by event;
- different tactics on both sides;
- held-out scenarios that contain both familiar techniques (WMI, PowerShell remoting) and techniques that no development scenario shows (UAC bypass, LSASS dump).

The harness refuses held-out scenarios without `--final`. That flag is for the final evaluation only.

## Label format

One file per scenario: `datasets/labels/<scenario_id>.yaml`. The schema is `backend/app/schemas/labels.py`.

| Field | Content |
|---|---|
| `relevant_events` | Event ID, original record, role, and what the event shows |
| `timeline` | The core events in order of cause and effect |
| `entities` | Users, hosts, processes, addresses and files involved |
| `relationships` | Who did what to what, with the events that prove it |
| `attack_paths` | Connected chains of relationships |
| `techniques` | ATT&CK technique IDs with evidence |

Each event has a role:

- **core:** proves a step of the attack.
- **supporting:** the same step in another log, a repeat of it, or context.

Every item has a provenance: `dataset_provided` (copied from OTRF) or `verified` (checked against the original event records).

## When a label is complete

`status: complete` counts only if the validator finds no problem. All fields must be filled in, every event must exist in the database and match the named record, every relationship and verified technique must cite listed events, and attack paths must be connected. Partial or missing labels are excluded from scores and listed as excluded.

## How detection is scored

An event counts as found if any rule points at it.

- **True positive:** a core event that was found.
- **False negative:** a core event that was missed.
- **False positive:** an event that was found but is not in the label.
- Supporting events are ignored. Finding one is neither right nor wrong.

A value that would need division by zero is shown as `n/a`, never as 0 or 1. Micro totals add up the counts of all scenarios. Macro averages give each scenario the same weight.

## How correlation is scored

A label describes one attack, so each scenario should give exactly one incident.

- **Incidents:** the incident with the most core events is matched to the attack and is a true positive. Every other incident is a false positive, even if it shows part of the same attack. An attack without an incident is a false negative.
- **Incident events:** the events of the matched incident are scored like detected events. If no incident matches, every core event is missed.

## Why both averages are reported

The micro total follows scenarios with many events. The macro average counts every scenario equally, so it shows when a small scenario goes badly. A large difference between them means the results depend on the scenario.

## Results on development scenarios

Full report: [b0e04ae5](b0e04ae5-1ae8-48d2-81cb-75fdf086f72a.md), code `a76e062`, 6 of 6 scenarios.

| Measure | TP | FP | FN | Micro precision | Micro recall | Macro recall |
|---|---|---|---|---|---|---|
| Detected events | 22 | 0 | 10 | 1.00 | 0.69 | 0.68 |
| Incidents | 6 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| Incident events | 31 | 0 | 1 | 1.00 | 0.97 | 0.98 |

**This does not show that the system works in general.** The rules were written with D1 to D4 in view and correlation with all six, so the results are optimistic. Each recording also holds only one attack, so wrongly joined attacks cannot show up here. The final held-out result is the meaningful one.

The rules were not changed after D5 and D6 were labelled. On those two scenarios alone they found 6 of 10 core events with no false positive. This is the fairest detection figure so far, but it covers only two scenarios.

The one event missing from the incidents is a PowerShell command in D2. Adding every command of that process would also add many records that the label leaves out.

## Limitations

- The labels and the rules come from the same source, and the labels have had no independent review. Scores may be too favourable.
- Each file is a short lab recording with little normal activity. False positive rates in a real network would be higher.
- The held-out scenarios were ingested and counted earlier. Their attacks were not examined before the rules were written.
- Two held-out scenarios (`SDWIN-200904032946` and `SDWIN-200806115603`) were labelled after `rules.yaml` and `correlation.yaml` were committed. The other two (`SDWIN-191027055035` and `SDWIN-200921001437`) were labelled after the graph code was committed as well. All four attacks are known since then, so the rules, the correlation settings and the way graphs are built must not change before the final evaluation. If they do, the change and its reason must be reported with the result.
