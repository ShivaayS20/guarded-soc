# GuardedSOC

A multi-agent security operations platform with runtime security enforcement for AI agents.

**Status:** in development. Event ingestion, deterministic detection, correlation into incidents and an evaluation harness work. Risk scores, agents, the gateway and the UI do not exist yet.

## Setup

You need Docker with Docker Compose. Run these from the repository root.

1. Copy `.env.example` to `.env` and set `POSTGRES_PASSWORD`.
2. Start PostgreSQL and the API:
   ```
   docker compose up -d --build
   ```
3. Create the tables:
   ```
   docker compose exec backend alembic upgrade head
   ```
4. Check <http://localhost:8001/health>. API docs are at <http://localhost:8001/docs>.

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

## Ingesting events

Ingest every shortlisted OTRF scenario and all synthetic ones, and print the counts:

```
docker compose exec backend python scripts/ingest.py --all
```

This took about 4 minutes on the development machine. To ingest only some, name them:

```
docker compose exec backend python scripts/ingest.py SDWIN-200806015757 SYN-LOGIN-MALICIOUS
```

Running this again adds nothing. Browse the events with `GET /events` at <http://localhost:8001/docs>.

## Creating incidents

Detect and correlate the development and synthetic scenarios, and store the incidents:

```
docker compose exec backend python scripts/correlate.py --all
```

Running this again changes nothing. There is no API for incidents yet.

## Documentation

- `docs/architecture/ingestion.md`: how ingestion works
- `docs/architecture/detection-correlation.md`: how events become incidents
- `docs/evaluation/README.md`: labels, the held-out split, how to run an evaluation, and results
