from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.core.database import get_session
from app.main import app


def test_health_ok_with_live_database(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "database": "ok"}


def test_health_reports_unreachable_database():
    unreachable = create_engine("postgresql+psycopg://nobody@127.0.0.1:1/none")
    app.dependency_overrides[get_session] = lambda: Session(unreachable)
    try:
        response = TestClient(app).get("/health")
    finally:
        app.dependency_overrides.clear()
    assert response.status_code == 503
    assert response.json()["database"] == "unavailable"
