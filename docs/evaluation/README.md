# Evaluation

Results here cover the public OTRF data only. Synthetic data will be reported separately.

## How to run it

Check the labels:

```
docker compose exec backend python -m app.evaluation.validate_labels
```

Evaluate detection on the development scenarios:

```
docker compose exec backend python -m app.evaluation.harness detection --commit $(git describe --always --dirty)
```

The command prints a table and stores one row in `evaluation_runs` with the code commit, the dataset version, the label type, and hashes of the rules and label files. A commit that ends in `-dirty` means the code had uncommitted changes, so do not quote that result.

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

## First detection result

Development scenarios, 4 of 6 labelled, code `82a3b61`:

| Scenario | TP | FP | FN | Precision | Recall |
|---|---|---|---|---|---|
| D1 Remote File Copy | 4 | 0 | 2 | 1.00 | 0.67 |
| D2 Registry Run Keys | 6 | 0 | 1 | 1.00 | 0.86 |
| D3 DCSync | 4 | 0 | 1 | 1.00 | 0.80 |
| D4 SharpWMI Exec | 2 | 0 | 2 | 1.00 | 0.50 |
| **Micro total** | 16 | 0 | 6 | 1.00 | 0.73 |
| **Macro average** | | | | 1.00 | 0.71 |

**This does not show that detection works in general.** The rules were written after studying these same four attacks, so the result is optimistic, and four scenarios are very few. The final held-out result is the meaningful one.

The missed events are mostly ordinary network logons with a valid account and a normal file-sharing connection. A rule for each of those would also flag everyday administration, so they are left to correlation, which comes next.

## Limitations

- The labels and the rules come from the same source, and the labels have had no independent review. Scores may be too favourable.
- Each file is a short lab recording with little normal activity. False positive rates in a real network would be higher.
- The held-out scenarios were ingested and counted earlier. Their attacks were not examined before the rules were written.
