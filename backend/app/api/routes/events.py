from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import AwareDatetime

from app.api.dependencies import (
    UNAUTHENTICATED,
    FilterText,
    Limit,
    Offset,
    SessionDep,
    current_user,
    require_administrator,
)
from app.core.config import settings
from app.ingestion.ingest import ingest
from app.ingestion.scenarios import ScenarioNotFound, ScenarioUnavailable, open_scenario
from app.repositories.events import list_events
from app.schemas.events import EventPage, IngestRequest, IngestResult, SourceType, Track

router = APIRouter(
    prefix="/events",
    tags=["events"],
    dependencies=[Depends(current_user)],
    responses=UNAUTHENTICATED,
)


@router.post(
    "/ingest",
    dependencies=[Depends(require_administrator)],
    responses={
        403: {"description": "Not an administrator"},
        404: {"description": "Unknown scenario"},
        409: {"description": "Scenario file missing or changed"},
    },
)
def ingest_scenario(request: IngestRequest, session: SessionDep) -> IngestResult:
    """Ingest one known scenario. Administrators only. Repeating it adds nothing."""
    try:
        records = open_scenario(request.scenario_id, settings.datasets_dir)
    except ScenarioNotFound:
        raise HTTPException(404, "Unknown scenario") from None
    except ScenarioUnavailable as error:
        raise HTTPException(409, str(error)) from None
    result = ingest(session, records, request.scenario_id, settings.rejects_dir)
    session.commit()
    return result


@router.get("")
def get_events(
    session: SessionDep,
    track: Track | None = None,
    source_type: SourceType | None = None,
    dataset_id: FilterText | None = None,
    actor: FilterText | None = None,
    host: FilterText | None = None,
    start: Annotated[AwareDatetime | None, Query(description="Inclusive, with time zone")] = None,
    end: Annotated[AwareDatetime | None, Query(description="Exclusive, with time zone")] = None,
    limit: Limit = 50,
    offset: Offset = 0,
) -> EventPage:
    """List events, oldest first."""
    filters = {
        "track": track,
        "source_type": source_type,
        "dataset_id": dataset_id,
        "actor": actor,
        "host": host,
    }
    total, items = list_events(
        session, filters=filters, start=start, end=end, limit=limit, offset=offset
    )
    return EventPage(total=total, limit=limit, offset=offset, items=items)
