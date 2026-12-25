import uuid
from datetime import UTC, datetime, timedelta

import jwt
import pytest
from pydantic import ValidationError
from sqlalchemy import select

from app.core.config import Settings, settings
from app.core.security import create_token, hash_password, password_matches, token_user_id
from app.main import app
from app.models import AuditLog, PlatformUser
from scripts.seed_users import seed
from tests.conftest import PASSWORD

SECRET = settings.auth_secret.get_secret_value()


def claims(**changes) -> dict:
    now = datetime.now(UTC)
    values = {"sub": str(uuid.uuid4()), "iat": now, "exp": now + timedelta(minutes=5)} | changes
    return {name: value for name, value in values.items() if value is not None}


def log_in(client, username="analyst", password=PASSWORD):
    return client.post("/auth/login", json={"username": username, "password": password})


def test_login_gives_a_token_that_works(client, analyst_client):
    response = log_in(client)
    assert response.status_code == 200
    assert response.json()["expires_in"] == settings.token_minutes * 60
    headers = {"Authorization": f"Bearer {response.json()['access_token']}"}
    user = client.get("/auth/me", headers=headers).json()
    assert (user["username"], user["role"]) == ("analyst", "analyst")
    assert "password_hash" not in user


def test_wrong_password_and_unknown_user_get_the_same_answer(client, analyst_client):
    wrong, unknown = log_in(client, password="wrong"), log_in(client, username="nobody")
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json()


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"username": "analyst"},
        {"username": "analyst", "password": ""},
        {"username": "analyst", "password": "x" * 129},
        {"username": "a\x00", "password": "x"},
        {"username": ["analyst"], "password": "x"},
    ],
)
def test_malformed_login_is_refused(client, body):
    assert client.post("/auth/login", json=body).status_code == 422


def test_logins_are_audited_without_unknown_names(client, session, analyst_client):
    log_in(client)
    log_in(client, password="wrong")
    log_in(client, username="maybe-a-password")
    rows = session.execute(select(AuditLog.actor, AuditLog.outcome).order_by(AuditLog.id)).all()
    assert rows == [("analyst", "success"), ("analyst", "failure"), ("unknown user", "failure")]


def test_every_route_except_health_and_login_needs_a_token(client):
    """Covers routes that are added later, too."""
    public = {"/health", "/auth/login"}
    checked = 0
    for path, operations in app.openapi()["paths"].items():
        if path in public:
            continue
        for method in operations:
            url = path.replace("{incident_id}", str(uuid.uuid4()))
            response = client.request(method, url)
            assert response.status_code == 401, f"{method} {path}"
            assert response.headers["WWW-Authenticate"] == "Bearer"
            checked += 1
    assert checked >= 5


def test_expired_token_is_refused(client, session, analyst_client):
    user = session.scalars(select(PlatformUser)).one()
    old = datetime.now(UTC) - timedelta(minutes=settings.token_minutes, seconds=1)
    for moment, status in ((old, 401), (datetime.now(UTC), 200)):
        headers = {"Authorization": f"Bearer {create_token(user.id, moment)}"}
        assert client.get("/auth/me", headers=headers).status_code == status


def test_changed_token_is_refused():
    user_id = uuid.uuid4()
    header, payload, signature = create_token(user_id).split(".")
    other_payload = create_token(uuid.uuid4()).split(".")[1]
    assert token_user_id(f"{header}.{payload}.{signature}") == user_id
    assert token_user_id(f"{header}.{other_payload}.{signature}") is None
    assert token_user_id(f"{header}.{payload}.") is None


@pytest.mark.parametrize(
    "token",
    [
        jwt.encode(claims(), "another secret that is long enough", "HS256"),
        jwt.encode(claims(), None, "none"),
        jwt.encode(claims(exp=None), SECRET, "HS256"),
        jwt.encode(claims(sub=None), SECRET, "HS256"),
        jwt.encode(claims(sub="admin"), SECRET, "HS256"),
        jwt.encode(claims(), SECRET, "HS512"),
        "not a token",
        "",
    ],
    ids=["secret", "unsigned", "no expiry", "no user", "bad user", "algorithm", "text", "empty"],
)
def test_token_not_issued_by_this_api_is_refused(token):
    assert token_user_id(token) is None


def test_deleted_user_loses_access_at_once(session, analyst_client):
    session.delete(session.scalars(select(PlatformUser)).one())
    session.flush()
    assert analyst_client.get("/auth/me").status_code == 401


def test_role_comes_from_the_database_and_not_from_the_request(session, analyst_client):
    forged = {"X-User": "admin", "X-Role": "administrator"}
    params = {"user": "admin", "role": "administrator"}
    body = {"scenario_id": "SYN-MCP-BENIGN", "role": "administrator", "user": "admin"}
    me = analyst_client.get("/auth/me", params=params, headers=forged).json()
    assert (me["username"], me["role"]) == ("analyst", "analyst")
    ingest = {"url": "/events/ingest", "json": body, "params": params, "headers": forged}
    assert analyst_client.post(**ingest).status_code == 403
    # A new role applies to tokens that were issued before.
    session.scalars(select(PlatformUser)).one().role = "administrator"
    session.flush()
    assert analyst_client.post(**ingest).status_code == 200


def test_passwords_are_hashed_with_a_salt():
    one, two = hash_password(PASSWORD), hash_password(PASSWORD)
    assert one.startswith("$argon2id$") and PASSWORD not in one
    assert one != two
    assert password_matches(PASSWORD, one)
    assert not password_matches("wrong", one)
    assert not password_matches(PASSWORD, None)
    assert not password_matches(PASSWORD, "not a hash")


def test_seeding_creates_both_roles_and_can_change_passwords(session, monkeypatch):
    monkeypatch.setenv("ANALYST_PASSWORD", "first password")
    monkeypatch.setenv("ADMIN_PASSWORD", "second password")
    assert seed(session) == {"analyst": "created", "admin": "created"}
    assert seed(session) == {"analyst": "unchanged", "admin": "unchanged"}
    monkeypatch.setenv("ADMIN_PASSWORD", "third password")
    assert seed(session) == {"analyst": "unchanged", "admin": "password changed"}
    users = {user.username: user for user in session.scalars(select(PlatformUser))}
    assert {name: user.role for name, user in users.items()} == {
        "analyst": "analyst",
        "admin": "administrator",
    }
    assert password_matches("third password", users["admin"].password_hash)
    assert not password_matches("second password", users["admin"].password_hash)


@pytest.mark.parametrize("password", ["", "short", "x" * 129])
def test_seeding_refuses_unusable_passwords(session, monkeypatch, password):
    monkeypatch.setenv("ANALYST_PASSWORD", "a good password")
    monkeypatch.setenv("ADMIN_PASSWORD", password)
    with pytest.raises(SystemExit, match="ADMIN_PASSWORD"):
        seed(session)
    assert session.scalars(select(PlatformUser)).all() == []


def test_short_signing_secret_stops_the_app():
    with pytest.raises(ValidationError):
        Settings(database_url="x", auth_secret="short")


@pytest.mark.parametrize(
    "body",
    [
        '{"username": "\\ud800", "password": "hunter2-secret"}',
        '{"username": 5, "password": "hunter2-secret"}',
        '{"user": "ann", "password": "hunter2-secret"}',
        '["hunter2-secret"]',
    ],
)
def test_invalid_login_is_refused_without_repeating_the_password(client, body):
    response = client.post(
        "/auth/login", content=body, headers={"Content-Type": "application/json"}
    )
    assert response.status_code == 422
    assert response.json()["detail"][0]["msg"]
    assert "hunter2" not in response.text


def test_password_with_an_invalid_character_is_wrong(client):
    response = client.post(
        "/auth/login",
        content='{"username": "ann", "password": "\\ud800"}',
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 401
