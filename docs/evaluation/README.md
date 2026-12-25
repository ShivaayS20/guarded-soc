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

Use `graph` in place of `correlation` to evaluate relationships and attack paths, `techniques` to evaluate ATT&CK techniques, `investigator` to evaluate the Threat Investigator with the real model, or `detection` to evaluate the rules alone.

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

## How graphs are scored

- **Graph edges:** the relationships in the graphs of all incidents, compared with the labelled relationships. Source, relation and target must match.
- **Attack paths:** every complete path in those graphs, compared with the labelled attack paths. A complete path starts at an entity that nothing leads to and goes on as far as it can. It is right only if it has the same relationships in the same order. A path that is one step too long counts as wrong, and the labelled path as missed.
- **False confirmed-path rate:** of the paths reported as confirmed, the share that is not in the label. It matters because an analyst trusts "confirmed". Nothing creates hypothesized edges yet, so every path is confirmed for now and the rate is simply 1 minus precision.

This measures what the graph alone gives, without any judgement of what belongs to the attack. It is the baseline for the agents that come later.

## How techniques are scored

- **Techniques:** the candidates that `map_evidence_to_techniques` proposes for all incidents of a scenario, compared with the verified techniques of the label. The ID must be the same. A parent technique does not count for its sub-technique.
- **Unsupported-mapping rate:** the share of mapped techniques that cite no event of the label. A mapping can be wrong and still be supported, if it reads the right events in the wrong way.

Every candidate is accepted, so this is a baseline too.

## How the Threat Investigator is scored

It investigates the stored incident of the scenario with the highest risk. The events that it calls relevant are compared with the core events. Supporting events are ignored, as in detection. An investigation that failed counts as finding nothing, and the report names the reason.

Whether a sentence describes its events correctly is not checked. No scores are published yet. They follow when all agents exist.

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

### Graphs

Full report: [3a9a87c5](3a9a87c5-2e8e-4e96-8e07-433e269a1b30.md), code `60df8f8`, 6 of 6 scenarios.

| Measure | TP | FP | FN | Micro precision | Micro recall | Macro precision |
|---|---|---|---|---|---|---|
| Graph edges | 27 | 4 | 0 | 0.87 | 1.00 | 0.90 |
| Attack paths | 10 | 13 | 0 | 0.43 | 1.00 | 0.53 |

The false confirmed-path rate is 0.57 (13 of 23).

**The recall is not an achievement.** The graph code was written with these labels in view, so finding everything in them was expected. The held-out result will probably be lower: two kinds of edges are knowingly missing (see [attack-graph.md](../architecture/attack-graph.md)).

**The precision shows what the graph cannot do.** All 13 extra paths really happened. Most are logins and logons that the labels list as relationships but not as attack paths, or attack paths with a harmless helper program at the end. The graph cannot tell what matters. A filter for such paths would have raised the score, but it would have been written to match the labels.

### ATT&CK techniques

Full report: [0dabc34e](0dabc34e-f5cd-47f0-a12f-3180b17eade7.md), code `06327f6`, ATT&CK 20.2, 6 of 6 scenarios.

| Measure | TP | FP | FN | Micro precision | Micro recall | Macro recall |
|---|---|---|---|---|---|---|
| Techniques | 14 | 1 | 1 | 0.93 | 0.93 | 0.92 |

The unsupported-mapping rate is 0.00 (0 of 15).

**These scores are close to a best case.** The hints were written with these labels in view. They cover what the detection rules and these six scenarios show. The held-out scenarios contain techniques without a hint, so the result there will be lower.

- **Missed:** Web Protocols in D4. The program that contacted the attacker was stored in a Windows system folder, so no rule found it suspicious.
- **Not in the label:** Fileless Storage in D2. Long encoded text was stored in the registry, which fits the technique. The label may be too strict here, but it was not changed to match the result.

## Limitations

- The OTRF recordings are public. A model may have seen them or articles about them in its training.
- The labels and the rules come from the same source, and the labels have had no independent review. Scores may be too favourable.
- Each file is a short lab recording with little normal activity. False positive rates in a real network would be higher.
- The held-out scenarios were ingested and counted earlier. Their attacks were not examined before the rules were written.
- Two held-out scenarios (`SDWIN-200904032946` and `SDWIN-200806115603`) were labelled after `rules.yaml` and `correlation.yaml` were committed. The other two (`SDWIN-191027055035` and `SDWIN-200921001437`) were labelled after the graph code was committed as well. All four attacks are known since then, so the rules, the correlation settings, the way graphs are built, the path search with its limits and `mapping.yaml` must not change before the final evaluation. If they do, the change and its reason must be reported with the result.
