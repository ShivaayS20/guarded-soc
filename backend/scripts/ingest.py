"""Ingest scenarios and print the counts.

    python scripts/ingest.py --all          every shortlisted OTRF scenario and all of Track B
    python scripts/ingest.py ID [ID ...]    only the named scenarios
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core.config import settings  # noqa: E402
from app.core.database import SessionLocal  # noqa: E402
from app.ingestion.ingest import ingest  # noqa: E402
from app.ingestion.scenarios import (  # noqa: E402
    open_scenario,
    otrf_candidates,
    synthetic_scenarios,
)


def main() -> None:
    scenario_ids = sys.argv[1:]
    if not scenario_ids:
        sys.exit(__doc__)
    if scenario_ids == ["--all"]:
        shortlisted = [c for c in otrf_candidates(settings.datasets_dir) if c["shortlisted"]]
        scenarios = synthetic_scenarios(settings.datasets_dir) + shortlisted
        scenario_ids = [scenario["scenario_id"] for scenario in scenarios]
    print(f"{'scenario':<32}{'inserted':>9}{'duplicate':>10}{'rejected':>9}  reasons")
    for scenario_id in scenario_ids:
        records = open_scenario(scenario_id, settings.datasets_dir)
        with SessionLocal() as session:
            result = ingest(session, records, scenario_id, settings.rejects_dir)
            session.commit()
        print(
            f"{scenario_id:<32}{result.inserted:>9}{result.duplicate:>10}{result.rejected:>9}"
            f"  {result.rejected_by_reason or ''}",
            flush=True,
        )


if __name__ == "__main__":
    main()
