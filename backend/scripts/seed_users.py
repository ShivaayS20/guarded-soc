"""Create the platform users, or give them new passwords.

    docker compose run --rm seed-users

Passwords come from ANALYST_PASSWORD and ADMIN_PASSWORD in .env.
"""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sqlalchemy import select  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

from app.core.database import SessionLocal  # noqa: E402
from app.core.security import hash_password, password_matches  # noqa: E402
from app.models import PlatformUser  # noqa: E402

# Username, role, environment variable with the password
USERS = (
    ("analyst", "analyst", "ANALYST_PASSWORD"),
    ("admin", "administrator", "ADMIN_PASSWORD"),
)
MIN_LENGTH, MAX_LENGTH = 12, 128


def seed(session: Session) -> dict[str, str]:
    """Return what happened to each user. Nothing changes if any password is unusable."""
    for _, _, variable in USERS:
        if not MIN_LENGTH <= len(os.environ.get(variable, "")) <= MAX_LENGTH:
            sys.exit(f"{variable} must have {MIN_LENGTH} to {MAX_LENGTH} characters")
    results = {}
    for username, role, variable in USERS:
        password = os.environ[variable]
        user = session.scalar(select(PlatformUser).where(PlatformUser.username == username))
        if user is None:
            user = PlatformUser(username=username, role=role, password_hash=hash_password(password))
            session.add(user)
            results[username] = "created"
        elif not password_matches(password, user.password_hash):
            user.password_hash = hash_password(password)
            results[username] = "password changed"
        else:
            results[username] = "unchanged"
    return results


if __name__ == "__main__":
    with SessionLocal() as session:
        outcome = seed(session)
        session.commit()
    for name, result in outcome.items():
        print(f"{name}: {result}")
