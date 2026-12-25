# GuardedSOC

A multi-agent security operations platform with runtime security enforcement for AI agents.

**Status:** in development. Event ingestion, deterministic detection, correlation into incidents, risk scores, attack graphs with path search, MITRE ATT&CK lookup, login, an incident API and an evaluation harness work. Agents, the gateway and the UI do not exist yet.

## Setup

You need Docker with Docker Compose. Run these from the repository root.

1. Copy `.env.example` to `.env`, change `POSTGRES_PASSWORD` and fill in the empty values.
2. Start PostgreSQL and the API:
   ```
   docker compose up -d --build
   ```
3. Create the tables:
   ```
   docker compose exec backend alembic upgrade head
   ```
4. Create the logins `analyst` and `admin` with the passwords from `.env`:
   ```
   docker compose run --rm seed-users
   ```
5. Check <http://localhost:8001/health>.

To use the API, open <http://localhost:8001/docs>, call `POST /auth/login` and paste the `access_token` into **Authorize**.

## Tests

```
docker compose exec backend pytest
```

Tests create their own temporary databases and never touch application data.

## Datasets

Raw OTRF files are not committed. This downloads the candidates and verifies their SHA-256:

```
docker compose exec backend python scripts/fetch_otrf.py
```

The scenarios come from [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) and are described in `datasets/metadata/candidates.yaml`. They contain logs of real attack tools, so antivirus software may react to extracted files.

Synthetic application scenarios are defined in `datasets/synthetic/`.

This downloads the official [MITRE ATT&CK](https://attack.mitre.org) data (55 MB), verifies it and loads it into the database:

```
docker compose exec backend python scripts/load_attack.py
```

## Ingesting events

Ingest every shortlisted OTRF scenario and all synthetic ones, and print the counts:

```
docker compose exec backend python scripts/ingest.py --all
```

This took about 4 minutes on the development machine. To ingest only some, name them:

```
docker compose exec backend python scripts/ingest.py SDWIN-200806015757 SYN-LOGIN-MALICIOUS
```

Running this again adds nothing. Browse the events with `GET /events`.

## Creating incidents

Detect, correlate and score the development and synthetic scenarios, and store the incidents with their attack graphs:

```
docker compose exec backend python scripts/correlate.py --all
```

Running this again changes nothing. See them with `GET /incidents`, highest risk first, and their graphs with `GET /incidents/{id}/graph`.

## Documentation

- `docs/architecture/ingestion.md`: how ingestion works
- `docs/architecture/detection-correlation.md`: how events become incidents
- `docs/architecture/attack-graph.md`: what the graph shows and what an edge needs as evidence
- `docs/architecture/threat-intelligence.md`: MITRE ATT&CK data, and how evidence points to techniques
- `docs/architecture/risk-and-auth.md`: how incidents are scored, and how login works
- `docs/evaluation/README.md`: labels, the held-out split, how to run an evaluation, and results
