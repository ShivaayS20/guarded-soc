import uuid

import pytest
from sqlalchemy import select

from app.core.config import settings
from app.correlation.incidents import create_incidents
from app.ingestion.ingest import ingest
from app.ingestion.scenarios import open_scenario
from app.models import Entity, Incident


@pytest.fixture
def incidents(session, tmp_path) -> dict[str, str]:
    """One incident for each malicious synthetic scenario. Benign scenarios are loaded too."""
    for name in ("LOGIN", "DB", "MCP"):
        for kind in ("BENIGN", "MALICIOUS"):
            scenario_id = f"SYN-{name}-{kind}"
            records = open_scenario(scenario_id, settings.datasets_dir)
            ingest(session, records, scenario_id, tmp_path)
            created = create_incidents(session, scenario_id)
            assert created == ({"created": 1} if kind == "MALICIOUS" else {})
    return {incident.title: str(incident.id) for incident in session.scalars(select(Incident))}


def find(client, incidents, text: str, **params) -> dict:
    [incident_id] = [incident_id for title, incident_id in incidents.items() if text in title]
    response = client.get(f"/incidents/{incident_id}", params=params)
    assert response.status_code == 200
    return response.json()


def listed(client, **params) -> list[dict]:
    response = client.get("/incidents", params=params)
    assert response.status_code == 200
    return response.json()["items"]


def test_list_is_ordered_by_risk(analyst_client, incidents):
    scores = [incident["risk_score"] for incident in listed(analyst_client)]
    assert scores == sorted(scores, reverse=True) and len(scores) == 3


def test_filters(analyst_client, session, incidents):
    closed = session.scalars(select(Incident)).first()
    closed.status, closed.severity = "closed", "low"
    session.flush()
    assert [i["id"] for i in listed(analyst_client, status="closed")] == [str(closed.id)]
    assert len(listed(analyst_client, status="open")) == 2
    assert len(listed(analyst_client, severity="low")) == 1
    assert listed(analyst_client, severity="critical") == []
    start, end = closed.first_event_at, closed.last_event_at
    during = {incident["id"] for incident in listed(analyst_client, start=end.isoformat())}
    assert str(closed.id) in during
    before = {incident["id"] for incident in listed(analyst_client, end=start.isoformat())}
    assert str(closed.id) not in before


def test_pages_cover_every_incident_once(analyst_client, incidents):
    pages = [listed(analyst_client, limit=1, offset=offset) for offset in range(4)]
    assert {i["id"] for page in pages for i in page} == set(incidents.values())
    assert [len(page) for page in pages] == [1, 1, 1, 0]


def test_details_explain_the_score(analyst_client, incidents):
    incident = find(analyst_client, incidents, "database")
    factors = {factor["factor"]: factor for factor in incident["risk_factors"]}
    assert sum(factor["points"] for factor in factors.values()) == incident["risk_score"] == 60
    assert incident["severity"] == "high"
    assert factors["sensitive_asset"]["evidence"] == ["database:orders-db"]
    database = {"entity_type": "database", "name": "orders-db", "sensitivity": "restricted"}
    assert database in incident["entities"]


def test_details_page_through_events_but_keep_all_entities(analyst_client, incidents):
    whole = find(analyst_client, incidents, "Login")
    assert whole["event_total"] == len(whole["events"]) == 27
    part = find(analyst_client, incidents, "Login", event_limit=5, event_offset=25)
    assert part["events"] == whole["events"][25:]
    assert part["entities"] == whole["entities"]


def test_unknown_and_malformed_ids(analyst_client):
    assert analyst_client.get(f"/incidents/{uuid.uuid4()}").status_code == 404
    assert analyst_client.get("/incidents/1 or 1=1").status_code == 422


@pytest.mark.parametrize(
    "params", [{"status": "x"}, {"severity": "x"}, {"limit": 0}, {"offset": 10**20}, {"end": "now"}]
)
def test_invalid_parameters_are_refused(analyst_client, params):
    assert analyst_client.get("/incidents", params=params).status_code == 422


def test_more_sensitive_asset_raises_the_stored_score(session, incidents):
    [incident] = session.scalars(select(Incident).where(Incident.title.contains("AI agent")))
    before = incident.risk_score
    [host] = session.scalars(select(Entity).where(Entity.name == "support-assistant"))
    host.sensitivity = "sensitive"
    session.flush()
    assert create_incidents(session, "SYN-MCP-MALICIOUS") == {"updated": 1}
    assert incident.risk_score == before + 10
    assert create_incidents(session, "SYN-MCP-MALICIOUS") == {"unchanged": 1}
