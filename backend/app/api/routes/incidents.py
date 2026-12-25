import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import AwareDatetime

from app.api.dependencies import UNAUTHENTICATED, Limit, Offset, SessionDep, current_user
from app.correlation.entities import entities_in
from app.detection.risk import Severity
from app.graph.store import load_graph
from app.models import Incident
from app.repositories import incidents as repository
from app.schemas.graph import GraphOut
from app.schemas.incidents import IncidentDetails, IncidentOut, IncidentPage, IncidentStatus

router = APIRouter(
    prefix="/incidents",
    tags=["incidents"],
    dependencies=[Depends(current_user)],
    responses=UNAUTHENTICATED,
)


@router.get("")
def get_incidents(
    session: SessionDep,
    status: IncidentStatus | None = None,
    severity: Severity | None = None,
    start: Annotated[
        AwareDatetime | None, Query(description="Incidents still active at or after this time")
    ] = None,
    end: Annotated[
        AwareDatetime | None, Query(description="Incidents that began before this time")
    ] = None,
    limit: Limit = 50,
    offset: Offset = 0,
) -> IncidentPage:
    """List incidents, highest risk first."""
    total, items = repository.list_incidents(
        session,
        status=status,
        severity=severity,
        start=start,
        end=end,
        limit=limit,
        offset=offset,
    )
    return IncidentPage(total=total, limit=limit, offset=offset, items=items)


@router.get("/{incident_id}", responses={404: {"description": "Unknown incident"}})
def get_incident(
    incident_id: uuid.UUID,
    session: SessionDep,
    event_limit: Limit = 50,
    event_offset: Offset = 0,
) -> IncidentDetails:
    """Return one incident with its risk factors, entities and events, oldest event first."""
    incident = session.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(404, "Unknown incident")
    events = repository.incident_events(session, incident_id)
    return IncidentDetails(
        **IncidentOut.model_validate(incident).model_dump(),
        risk_factors=incident.risk_factors,
        entities=repository.find_entities(session, entities_in(events)),
        event_total=len(events),
        events=events[event_offset : event_offset + event_limit],
    )


@router.get("/{incident_id}/graph", responses={404: {"description": "Unknown incident"}})
def get_incident_graph(incident_id: uuid.UUID, session: SessionDep) -> GraphOut:
    """Return the attack graph of one incident. Every confirmed edge names its events."""
    if session.get(Incident, incident_id) is None:
        raise HTTPException(404, "Unknown incident")
    return GraphOut.from_graph(load_graph(session, incident_id))
