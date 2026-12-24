from alembic import context
from sqlalchemy import create_engine

from app.core.config import settings
from app.models import Base

# Tests pass their own database URL; everything else uses the application settings.
url = context.config.attributes.get("database_url", settings.database_url)

with create_engine(url).connect() as connection:
    context.configure(connection=connection, target_metadata=Base.metadata)
    with context.begin_transaction():
        context.run_migrations()
