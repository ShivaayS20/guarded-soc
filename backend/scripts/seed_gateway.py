"""Load agents, tools and policies from policies.yaml."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core.database import SessionLocal  # noqa: E402
from app.policies.seed import load_config, seed  # noqa: E402
from app.policies.service import current_version  # noqa: E402


def main() -> None:
    with SessionLocal() as session:
        seed(session, load_config())
        session.commit()
        print(f"policy version: {current_version(session)}")


if __name__ == "__main__":
    main()
