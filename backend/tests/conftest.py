import os
from collections.abc import Iterator

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, make_url, text
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import settings
from app.core.database import get_session
from app.core.security import create_token, hash_password
from app.main import app
from app.models import PlatformUser


def alembic_config(url: str) -> Config:
    config = Config("alembic.ini")
    config.attributes["database_url"] = url
    return config


@pytest.fixture(scope="session")
def make_database() -> Iterator:
    """Create throwaway databases next to the application database, never inside it."""
    admin = create_engine(settings.database_url, isolation_level="AUTOCOMMIT")
    created = []

    def make(suffix: str) -> str:
        url = make_url(settings.database_url)
        # Set TEST_RUN to different values to run groups of tests at the same time.
        name = f"{url.database}_test_{suffix}{os.environ.get('TEST_RUN', '')}"
        with admin.connect() as connection:
            connection.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
            connection.execute(text(f'CREATE DATABASE "{name}"'))
        created.append(name)
        return url.set(database=name).render_as_string(hide_password=False)

    yield make
    with admin.connect() as connection:
        for name in created:
            connection.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
    admin.dispose()


@pytest.fixture(scope="session")
def engine(make_database) -> Iterator[Engine]:
    url = make_database("main")
    command.upgrade(alembic_config(url), "head")
    engine = create_engine(url, connect_args={"options": "-c timezone=utc"})
    yield engine
    engine.dispose()


@pytest.fixture
def session(engine: Engine) -> Iterator[Session]:
    """A session whose changes are always rolled back."""
    with engine.connect() as connection:
        transaction = connection.begin()
        with Session(connection, join_transaction_mode="create_savepoint") as session:
            yield session
        transaction.rollback()


@pytest.fixture
def sessions(session: Session) -> sessionmaker[Session]:
    """Further sessions in the same transaction, for code that opens its own."""
    return sessionmaker(session.get_bind(), join_transaction_mode="create_savepoint")


@pytest.fixture
def client(session: Session) -> Iterator[TestClient]:
    app.dependency_overrides[get_session] = lambda: session
    yield TestClient(app)
    app.dependency_overrides.clear()


PASSWORD = "a long test password"


def _logged_in(session: Session, username: str, role: str) -> TestClient:
    user = PlatformUser(username=username, role=role, password_hash=hash_password(PASSWORD))
    session.add(user)
    session.flush()
    return TestClient(app, headers={"Authorization": f"Bearer {create_token(user.id)}"})


@pytest.fixture
def analyst_client(client: TestClient, session: Session) -> TestClient:
    return _logged_in(session, "analyst", "analyst")


@pytest.fixture
def admin_client(client: TestClient, session: Session) -> TestClient:
    return _logged_in(session, "admin", "administrator")
