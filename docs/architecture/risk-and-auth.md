# Risk scoring and login

How incidents get their score, and how people log in.

## Risk score

`backend/app/detection/risk.py` scores each incident from 0 to 100. The score is the sum of its factors, and each factor is stored with its points, a reason and its evidence.

| Factor | Points | Based on |
|---|---|---|
| `finding_severity` | low 10, medium 25, high 40, critical 50 | The most severe rule that matched |
| `affected_entities` | 5 for each after the first, at most 10 | Users, hosts, services, databases and AI agents in the incident |
| `sensitive_asset` | sensitive 10, restricted 15 | The most sensitive entity involved |
| `privilege_escalation` | 10 | Rules that show the use of missing rights |

| Score | Severity |
|---|---|
| 0–24 | low |
| 25–44 | medium |
| 45–69 | high |
| 70–100 | critical |

All values are in `risk.yaml`. They are judgements, not measurements.

- **Highest possible score today: 85.** The other 15 points are kept for the last two factors, attack-path and threat-intelligence evidence. They are added when those modules exist.
- **Only the most severe finding counts.** Many small findings do not add up to a serious one, so an attacker or a noisy program cannot raise a score by repetition.
- **Privilege escalation has no Windows rule yet.** Today it covers administrative APIs and AI agent tools only.
- **Asset inventory:** `risk.yaml` lists the assets that matter more, such as the domain controller. The list sets the sensitivity in `entities`.

`python scripts/correlate.py` scores incidents whenever it runs, so a changed setting reaches old incidents at the next run.

### Why an LLM never produces the score

The score decides what people look at first. It has to be the same for the same evidence, and someone must be able to check it. An LLM can answer differently each time, and log text written by an attacker could influence it.

## Login

```
POST /auth/login  username + password  ->  signed token, valid for 30 minutes
GET  /incidents   Authorization: Bearer <token>
```

1. Passwords are hashed with Argon2id. Plain passwords are never stored or logged.
2. The token names the user and its expiry time, and is signed with `AUTH_SECRET`.
3. On every request, `current_user` checks the signature and expiry and loads the user from the database. The role is read there, not from the token, so a removed user or a changed role takes effect at once.
4. Names or roles in the request body, query or headers are ignored.

**Authentication** (`current_user`) answers who is calling and gives 401 if that is unknown. **Authorization** (`require_administrator`) answers whether that person may do it and gives 403 if not.

| Endpoint | Who |
|---|---|
| `GET /health`, `POST /auth/login` | Everyone |
| `GET /auth/me`, `GET /events`, `GET /incidents`, `GET /incidents/{id}`, `GET /incidents/{id}/graph` | Analyst and administrator |
| `POST /events/ingest` | Administrator |

If a client changes a token, the signature no longer matches and the request gets 401.

Other safeguards: a wrong password and an unknown username give the same answer and take the same time, the token cannot choose its own signing algorithm, and every login attempt is written to `audit_logs`. Unknown usernames are not stored, because people sometimes type a password there. An answer to an invalid request says what is wrong but never repeats the input, which could hold a password.

## Creating the users

Set `ANALYST_PASSWORD` and `ADMIN_PASSWORD` in `.env`, then run:

```
docker compose run --rm seed-users
```

This creates the logins `analyst` and `admin`. Running it again applies changed passwords. It runs in its own container, so the API never holds these passwords.

## Known limits

- Login attempts are not limited yet. The API is published on localhost only.
- A token stays valid until it expires, even after a password change. There is no logout.
- There are only two users, and no screen to manage them.
- Incident details read all events of the incident to list its entities, which would be slow for very large incidents.
