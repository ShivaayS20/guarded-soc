import pytest

LOGIN = "SYN-LOGIN-MALICIOUS"


@pytest.fixture
def ingested(admin_client):
    for scenario_id in (LOGIN, "SYN-MCP-BENIGN"):
        response = admin_client.post("/events/ingest", json={"scenario_id": scenario_id})
        assert response.status_code == 200
    return admin_client


def total(client, **params) -> int:
    response = client.get("/events", params=params)
    assert response.status_code == 200
    return response.json()["total"]


def test_ingest_reports_counts_and_is_repeatable(admin_client):
    first = admin_client.post("/events/ingest", json={"scenario_id": LOGIN}).json()
    second = admin_client.post("/events/ingest", json={"scenario_id": LOGIN}).json()
    assert (first["inserted"], first["duplicate"], first["rejected"]) == (34, 0, 0)
    assert (second["inserted"], second["duplicate"], second["rejected"]) == (0, 34, 0)


@pytest.mark.parametrize("scenario_id", ["nope", "../../etc/passwd", "raw/otrf/x.zip"])
def test_only_known_scenarios_can_be_ingested(admin_client, scenario_id):
    assert admin_client.post("/events/ingest", json={"scenario_id": scenario_id}).status_code == 404


def test_filters(ingested):
    assert total(ingested) == 37
    assert total(ingested, track="app_ai") == 37
    assert total(ingested, track="host") == 0
    assert total(ingested, source_type="mcp_tool_call") == 3
    assert total(ingested, dataset_id=LOGIN) == 34
    assert total(ingested, actor="alice.kumar") == 28
    assert total(ingested, host="support-assistant") == 3
    assert total(ingested, actor="alice.kumar", source_type="api_gateway") == 2


def test_time_range_includes_start_and_excludes_end(ingested):
    items = ingested.get("/events", params={"dataset_id": LOGIN}).json()["items"]
    first, last = items[0]["timestamp"], items[-1]["timestamp"]
    assert total(ingested, dataset_id=LOGIN, start=first, end=last) == 33
    assert total(ingested, dataset_id=LOGIN, start=last) == 1


def test_pages_cover_every_event_once_in_time_order(ingested):
    items = []
    for offset in range(0, 40, 10):
        params = {"limit": 10, "offset": offset}
        items += ingested.get("/events", params=params).json()["items"]
    assert len({item["event_id"] for item in items}) == len(items) == 37
    timestamps = [item["timestamp"] for item in items]
    assert timestamps == sorted(timestamps)


@pytest.mark.parametrize(
    "params",
    [
        {"limit": 0},
        {"limit": 201},
        {"offset": -1},
        {"offset": 10**20},
        {"track": "x"},
        {"actor": "a\x00"},
        {"start": "2026-01-01T00:00:00"},
    ],
)
def test_invalid_parameters_are_refused(admin_client, params):
    assert admin_client.get("/events", params=params).status_code == 422


def test_only_an_administrator_can_ingest(analyst_client):
    response = analyst_client.post("/events/ingest", json={"scenario_id": LOGIN})
    assert response.status_code == 403
    assert total(analyst_client) == 0
