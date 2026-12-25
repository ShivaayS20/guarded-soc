"""Create incidents from stored events and print the counts.

    python scripts/correlate.py --all          development and all synthetic scenarios
    python scripts/correlate.py ID [ID ...]    only the named scenarios

Held-out scenarios are refused; they are for the final evaluation only.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core.config import settings  # noqa: E402
from app.core.database import SessionLocal  # noqa: E402
from app.correlation.incidents import create_incidents  # noqa: E402
from app.evaluation.validate_labels import load_split  # noqa: E402
from app.ingestion.scenarios import synthetic_scenarios  # noqa: E402


def main() -> None:
    scenario_ids = sys.argv[1:]
    if not scenario_ids:
        sys.exit(__doc__)
    split = load_split(settings.datasets_dir)
    if scenario_ids == ["--all"]:
        synthetic = synthetic_scenarios(settings.datasets_dir)
        scenario_ids = split["development"] + [scenario["scenario_id"] for scenario in synthetic]
    if held_out := sorted(set(scenario_ids) & set(split["held_out"])):
        sys.exit(f"refused: held-out scenarios: {', '.join(held_out)}")
    print(f"{'scenario':<32}{'created':>8}{'updated':>8}{'unchanged':>10}")
    for scenario_id in scenario_ids:
        with SessionLocal() as session:
            counts = create_incidents(session, scenario_id)
            session.commit()
        print(
            f"{scenario_id:<32}{counts['created']:>8}{counts['updated']:>8}"
            f"{counts['unchanged']:>10}",
            flush=True,
        )


if __name__ == "__main__":
    main()
