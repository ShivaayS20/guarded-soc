# Attack graph

The graph shows how the users, machines, programs and addresses in an incident are connected. It does not prove an attack by itself.

```
incident events → build_graph → entity_relationships → load_graph → GET /incidents/{id}/graph
```

## What an edge stores

| Field | Meaning |
|---|---|
| source, relation, target | For example `user:pgustavo` `executed` `process:workstation5/powershell.exe:9076` |
| `event_ids` | The events that show it, oldest first |
| `first_seen`, `last_seen` | The time these events span |
| `evidence_status` | `confirmed` if there are supporting events, otherwise `hypothesized` |

**What makes an edge confirmed:** at least one stored event recorded it. The code derives the status from the events, and a database rule refuses a row where the two disagree. "Confirmed" means the relationship happened, not that it was malicious.

The builder only makes confirmed edges. Hypothesized edges are reserved for later analysis; nothing creates them yet.

## Which events make which edges

| Relation | Made from |
|---|---|
| `logged_in_from` user → address | Successful logins that record a remote address |
| `accessed` user → host, service, database | Successful logons, share access, directory operations, API requests and queries |
| `accessed` user or process → file | Files opened through a share, or written or deleted by a process |
| `executed` user or process → process | Process starts, and other events that name a user and a process |
| `executed` AI agent → tool | Tool calls that were allowed |
| `connected_to` process, host or address → host or address | Network connections |
| `transferred_data_to` database → address | Queries that returned data |
| `escalated_privileges` user or agent → service | Successful events of the rules listed under `privilege_escalation` in `risk.yaml` |

Rules that keep the graph small and correct:

- **Failed and refused actions make no edge.** They stay visible in the event list.
- **One connection, one edge.** Both machines and two logs can record the same connection. The edge starts at the process that opened it.
- **An address becomes a host** when an event of the incident shows whose address it is. If two hosts claim it, it stays an address.
- **A user is connected to the first process of a chain.** Later processes follow from their parent. Parents that do nothing else in the incident, such as the desktop, are left out.
- **Missing process IDs:** some Sysmon logs name a process only by a GUID. The ID is taken from the Security record of the same start or connection, if exactly one process fits.

## Storage

Graphs are stored so that the API, the agents and the evaluation all use the same one, and so that every edge keeps its evidence after a restart. A graph kept only in memory would have to be built again by each of them.

`python scripts/correlate.py` builds the graph of every incident it finds. If nothing changed, nothing is written. A changed graph replaces the old one. When two incidents merge, the closed one loses its graph.

## API

`GET /incidents/{id}/graph` needs a token. It returns `nodes` and `edges`, with these hints for the display:

| Field | Use |
|---|---|
| edge `evidence_status` | Confirmed or hypothesized |
| node `sensitivity` | `normal`, `sensitive` or `restricted`, from the asset inventory |
| node `suspicious` | The entity takes part in an event that matched a detection rule. This is not a verdict: a victim's account is marked too. |

## Queries

`backend/app/graph/queries.py` has two functions. They are not API endpoints.

- `get_entity_relationships`: every relationship of one entity, with its event IDs. An unknown entity is an error, because a misspelled name must not look like "there is nothing".
- `find_complete_paths`: every path from an entity that nothing leads to, as far as it goes, shortest first. Paths follow the direction of the relationships.

A path is confirmed only if every step has events. The status is computed from the steps, so no caller can set it.

### Limits

`queries.yaml` limits every path search. No entity is visited twice, so circles end.

| Setting | Limits |
|---|---|
| `max_depth` | Relationships in one path |
| `max_paths` | Paths in one answer, shortest first |
| `max_steps` | Partial paths a search looks at |

`max_paths` alone is not enough, because a search can look at very many partial paths. In a test graph of 30 hosts that all reach each other, which has more than 10 billion paths, the search still ends quickly.

## Known limits

- One process opening the memory of another, and a Windows program gaining administrator rights, make no edges. Both were noticed while labelling held-out scenarios, so adding them now would tune the graph to those scenarios.
- Registry changes and PowerShell commands make no edges, because there is no entity type for them.
- If Windows reuses a process ID for the same program within one incident, both appear as one process.
- A path shows what is connected, not what happened first. Each step has its times, but the search does not compare them.
- A connection to a host does not lead on to the programs on that host, because no edge joins them. An attack that moves between hosts therefore appears as several paths.
- Loading a graph reads all events of the incident to mark the suspicious nodes.
