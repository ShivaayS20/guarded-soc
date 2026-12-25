# Threat intelligence

MITRE ATT&CK is a public catalogue of attack techniques. GuardedSOC uses it to name what the evidence shows.

```
attack.yaml (pinned version) → load_attack.py → attack_techniques → memory → lookup functions
                                                                              ↑
incident events → detection rules + mapping.yaml → map_evidence_to_techniques → candidates
```

## The data

`python scripts/load_attack.py` downloads the official Enterprise STIX 2.1 file, checks its SHA-256 and loads it. Version, commit and hash are in `datasets/metadata/attack.yaml`.

| ATT&CK Enterprise 20.2 | Count |
|---|---|
| Techniques | 227 |
| Sub-techniques | 479 |
| Tactics | 15 |
| Left out: revoked | 149 |
| Left out: deprecated | 12 |

- **Revoked and deprecated techniques are left out.** MITRE keeps them in the file with a mark. Asking for one gives the same error as an ID that never existed.
- **Only what is needed is loaded:** techniques, tactics and the parent of each sub-technique. Malware, groups, campaigns and mitigations are not.
- **Loading a new version** updates the table and removes techniques that are gone. The database refuses to remove one that a stored mapping uses.

The techniques are read from the database once and then kept in memory. Restart the API after loading a new version.

ATT&CK is © The MITRE Corporation and is used under its [terms of use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/).

## The functions

These are Python functions, not API endpoints.

| Function | Answers |
|---|---|
| `search_attack_techniques` | Which techniques share words with this text? Rare words and words in the name count more. |
| `get_technique_details` | What is this technique? |
| `map_evidence_to_techniques` | Which techniques do these events point to, and why? |

An unknown ID is an error, so an agent cannot use a technique that it made up.

## Mapping evidence

`mapping.yaml` says which evidence points to which technique. A hint uses the events of a detection rule, conditions on event fields, or both. Each candidate comes with the events that point to it, the fields that were compared with their values, and the reason.

**What it does not do:** decide. It gives no confidence, does not choose between candidates and stores nothing. The table `technique_mappings` is for later decisions and is still empty. The database refuses a mapping without events or with a technique that MITRE does not have.

Event text cannot choose a technique, because only the conditions in the file do. The field values can still hold text written by an attacker, so agents must treat them as data.

## Known limits

- Techniques are covered only where a detection rule or a development scenario led to a hint. Others are never proposed.
- A connection to a web port points to Web Protocols (T1071.001). The logs do not show what was sent, and the reason says so.
- A program in a Windows system folder that contacts a server gives no candidate, because no rule finds it suspicious.
- Misuse of tools by AI agents has no candidate. ATT&CK Enterprise does not describe it.
- The search compares whole words. It does not know that "replicate" and "replication" belong together.
