from datetime import timedelta

import pytest

from app.mcp_gateway.gateway import Gateway
from app.models import Incident, IncidentEvent, InvestigationRun
from app.policies.seed import load_config, seed
from tests.correlation.helpers import START, make_event
from tests.evaluation.helpers import RUN_KEY

AGENT = "threat_investigator"


@pytest.fixture
def events(session) -> dict:
    """Four events of one recording, and one of another recording."""
    program = {"ParentProcessId": "7", "Image": "C:\\a.exe", "Message": "x"}
    found = {
        "start": make_event(
            0, program, host="pc1", actor="Ann", process_id=8, action="process_create",
            resource="C:\\Temp\\a.exe",
        ),
        "write": make_event(1, host="pc1", process_id=8, resource=RUN_KEY),
        "later": make_event(200, host="pc1", process_id=8, resource="100%"),
        "bob": make_event(2, host="pc2", actor="bob", process_id=9),
        "elsewhere": make_event(1, host="pc1", actor="ann", process_id=8, dataset_id="S2"),
    }
    session.add_all(found.values())
    session.flush()
    return found


@pytest.fixture
def run_id(session, events):
    seed(session, load_config())
    incident = Incident(
        title="Autostart (ann)", first_event_at=START, last_event_at=START + timedelta(minutes=1)
    )
    session.add(incident)
    session.flush()
    session.add(IncidentEvent(incident_id=incident.id, event_id=events["write"].event_id))
    run = InvestigationRun(incident_id=incident.id, limits={})
    session.add(run)
    session.flush()
    return run.id


@pytest.fixture
def gateway(sessions, run_id) -> Gateway:
    return Gateway(sessions)


@pytest.fixture
def tools(gateway, run_id) -> dict:
    return {handle.name: handle for handle in gateway.handles_for(AGENT, run_id)}
