from alembic import command
from sqlalchemy import create_engine, inspect

from tests.conftest import alembic_config

DAY_1_TABLES = {
    "audit_logs",
    "entities",
    "evaluation_runs",
    "incident_events",
    "incidents",
    "platform_users",
    "security_events",
}


def tables(url: str) -> set[str]:
    engine = create_engine(url)
    try:
        return set(inspect(engine).get_table_names()) - {"alembic_version"}
    finally:
        engine.dispose()


def test_upgrade_matches_models_and_downgrade_removes_everything(make_database):
    url = make_database("migrations")
    config = alembic_config(url)

    command.upgrade(config, "head")
    assert tables(url) >= DAY_1_TABLES
    command.check(config)  # fails if the models and migrations have drifted apart

    command.downgrade(config, "base")
    assert tables(url) == set()

    command.upgrade(config, "head")
    assert tables(url) >= DAY_1_TABLES
