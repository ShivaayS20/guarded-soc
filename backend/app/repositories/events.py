from datetime import datetime

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.models import SecurityEvent


def insert_events(session: Session, rows: list[dict]) -> int:
    """Insert rows, skipping known events. Returns how many were new."""
    statement = insert(SecurityEvent).on_conflict_do_nothing().returning(SecurityEvent.event_id)
    return len(session.execute(statement, rows).all())


def list_events(
    session: Session,
    *,
    filters: dict[str, str | None],
    start: datetime | None,
    end: datetime | None,
    limit: int,
    offset: int,
) -> tuple[int, list[SecurityEvent]]:
    """Return the total match count and one page, oldest first.

    `filters` maps column names to required values; None means no filter.
    """
    conditions = [
        getattr(SecurityEvent, column) == value
        for column, value in filters.items()
        if value is not None
    ]
    if start is not None:
        conditions.append(SecurityEvent.timestamp >= start)
    if end is not None:
        conditions.append(SecurityEvent.timestamp < end)
    total = session.scalar(select(func.count()).select_from(SecurityEvent).where(*conditions))
    # event_id breaks ties so that pages never overlap.
    page = (
        select(SecurityEvent)
        .where(*conditions)
        .order_by(SecurityEvent.timestamp, SecurityEvent.event_id)
        .limit(limit)
        .offset(offset)
    )
    return total, list(session.scalars(page))
