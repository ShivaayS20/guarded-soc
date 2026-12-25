# Detection and correlation

Risk scoring is described in [risk-and-auth.md](risk-and-auth.md). No LLM is involved, and the same events always give the same incidents.

```
stored events -> detect() -> detections -> correlate() -> incidents -> database
```

| File | Role |
|---|---|
| `backend/app/detection/` | Rules, and the engine that applies them |
| `backend/app/correlation/keys.py` | What an event can be connected by |
| `backend/app/correlation/correlate.py` | Groups events into incidents; reads no database |
| `backend/app/correlation/correlation.yaml` | Time windows |
| `backend/app/correlation/incidents.py` | Stores incidents and entities |

Create incidents for the development and synthetic scenarios:

```
docker compose exec backend python scripts/correlate.py --all
```

## How events are grouped

**Step 1: strong evidence.** Events that a rule points at are suspicious. Two suspicious events join one incident when they share one of these within its window:

| Evidence | Window | Not used |
|---|---|---|
| Logon session | 60 min | Built-in Windows sessions |
| Process, or a process and its parent | 60 min | Process IDs 0 and 4 |
| User, service account or AI agent | 30 min | Built-in and machine accounts |
| Remote IP address | 30 min | Loopback and link-local addresses, and a host's own address in connection events |
| Client address and port | 2 min | |

The excluded values exist on every host, so they would connect unrelated events.

**Step 2: weak evidence.** Many Sysmon events name no user. Such an event joins the one incident nearest in time on the same resource (30 min) or host (10 min). It joins only one, so it can never connect the incidents of two users. A shared host or resource alone never joins two named users.

**Step 3: context.** Each incident also gets events that explain it and that no rule flags, because they are normal by themselves:

- the logon that opened the session;
- the program that started a suspicious program, and everything the suspicious program started;
- the network connections of the logon and of those programs.

Other activity in the same session or on the same host is left out.

## What the time window does

The window is the largest allowed gap between two neighbouring events, not the length of the incident. A steady chain of events can therefore form a long incident.

- **Longer windows** follow slow attackers, but join unrelated activity, which gives false positives.
- **Shorter windows** keep activity apart, but split one attack into several incidents or miss its context, which gives false negatives.

The current values are reasoned choices, not measured ones. The recordings last two minutes at most, so they cannot show which window is best.

## Why running it twice is safe

Before storing an incident, the code looks for incidents that already hold one of its suspicious events.

| Found | Result |
|---|---|
| None | A new incident |
| One, with nothing new | No change |
| One, with new events | The new events are added. A closed incident opens again if a new event is suspicious |
| Several | New events showed that they are one incident. The oldest takes all events; the others are closed with the title "Merged into incident …" |

A database lock lets only one run create incidents at a time.

## Entities

The users, hosts, addresses, processes, files, services, databases, AI agents and MCP tools in incident events are added to `entities`. Names follow the label files, for example `workstation5/powershell.exe:9076`. Known entities keep their sensitivity. Built-in accounts are not stored, because "system" on two hosts is not one user.

## Known limits

- Two attacks through the same account within 30 minutes become one incident.
- An attack that continues on another host without a user name can become two incidents. This happened in `SDWIN-190518210652`, a recording outside the evaluation split.
- Different users behind one shared remote address join one incident.
- An event without a user can join the wrong incident when several happen on one host.
- Each run reads all events of one scenario. Incidents never span two datasets.
