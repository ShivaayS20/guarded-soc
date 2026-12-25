"""What the protected event tools return, called through the gateway."""

import uuid

import pytest

from app.models import InvestigationRun
from app.tools.protected.events import LONG, SHORT
from tests.correlation.helpers import make_event
from tests.evaluation.helpers import RUN_KEY


def shown(result) -> list[str]:
    assert result.status == "ALLOW", result.content
    ids = [event["event_id"] for event in result.content["events"]]
    assert {uuid.UUID(event_id) for event_id in ids} == result.event_ids
    return ids


def ids(events, *names) -> list[str]:
    return [str(events[name].event_id) for name in names]


def test_incident_context(tools, events):
    result = tools["get_incident_context"].call({})
    assert shown(result) == ids(events, "write")
    assert result.content["title"] == "Autostart (ann)"
    [finding] = result.content["findings"]
    assert finding["event_ids"] == ids(events, "write")
    assert "dataset_id" not in str(result.content)


def test_search(tools, events):
    search = tools["search_events"].call
    assert shown(search({})) == ids(events, "start", "write", "bob", "later")
    assert shown(search({"host": "PC1", "action": "process_create"})) == ids(events, "start")
    # A backslash is written twice in stored JSON, and % is not a wildcard.
    assert shown(search({"text": "c:\\a.EXE"})) == ids(events, "start")
    assert shown(search({"text": "currentversion\\run"})) == ids(events, "write")
    assert shown(search({"text": "0%"})) == ids(events, "later")
    assert shown(search({"text": "' OR 1=1 --"})) == []
    assert shown(search({"start": "2026-01-01T00:01:00Z", "end": "2026-01-01T00:02:00Z"})) == ids(
        events, "write"
    )
    page = search({"limit": 1, "offset": 1})
    assert shown(page) == ids(events, "write") and page.content["total"] == 4


def test_events_of_other_recordings_are_invisible(tools, events):
    hidden = ids(events, "elsewhere")
    assert shown(tools["search_events"].call({"text": "ann"})) == ids(events, "start")
    details = tools["get_event_details"].call({"event_ids": hidden})
    assert shown(details) == [] and details.content["not_found"] == hidden
    assert tools["get_related_events"].call({"event_id": hidden[0]}).status == "ERROR"


def test_details_are_complete_but_cut(session, tools, events):
    long = make_event(5, {"CommandLine": "a" * 9000, "tags": ["x"]}, host="pc1")
    session.add(long)
    session.flush()
    event_id = str(long.event_id)
    [event] = tools["get_event_details"].call({"event_ids": [event_id]}).content["events"]
    assert event["fields"]["CommandLine"].startswith("a" * LONG + " [cut, 9000 characters")
    assert "tags" not in event["fields"]
    listed = tools["search_events"].call({"text": "aaaa"}).content["events"][0]
    assert listed["fields"]["CommandLine"].startswith("a" * SHORT + " [cut")
    [start] = tools["get_event_details"].call({"event_ids": ids(events, "start")}).content["events"]
    assert start["fields"] == {"ParentProcessId": "7", "Image": "C:\\a.exe"}


def test_related_events_share_something_and_are_near(tools, events):
    [event_id] = ids(events, "write")
    result = tools["get_related_events"].call({"event_id": event_id})
    assert shown(result) == ids(events, "start")
    assert result.content["events"][0]["shares"] == ["process"]
    denied = tools["get_related_events"].call({"event_id": event_id, "minutes": 61})
    assert denied.status == "DENY"


@pytest.mark.parametrize("change", ["ended", "missing"])
def test_run_must_be_active(session, gateway, run_id, change):
    if change == "ended":
        session.get(InvestigationRun, run_id).status = "completed"
        session.flush()
    else:
        run_id = uuid.uuid4()
    result = gateway.call("threat_investigator", run_id, "search_events", {"text": RUN_KEY})
    assert result.status == "ERROR" and "events" not in result.content
