"""Authentication controls shared across independent database connections."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from app.auth import UserCreate, build_token_response, create_user, login_throttle, seed_admin_user
from app.auth.auth import LoginThrottle, _user_from_token
from app.auth.models import AuthSession, LoginAttempt
from app.core.config import settings
from app.core.database import SessionLocal
from app.core.security import create_access_token, decode_access_token
from app.models.models import User

from .conftest import register


def test_logout_revokes_only_current_session_across_fresh_connections(client):
    headers, email = register(client)
    original_token = headers["Authorization"].split(" ", 1)[1]
    other = client.post("/api/v1/auth/login/json", json={"email": email, "password": "Passw0rd!x"})
    assert other.status_code == 200
    other_token = other.json()["access_token"]
    assert original_token != other_token
    assert decode_access_token(original_token)["jti"] != decode_access_token(other_token)["jti"]
    with SessionLocal() as db:
        assert _user_from_token(original_token, db) is not None
        session = db.get(AuthSession, decode_access_token(original_token)["jti"])
        assert session.expires_at > datetime.now(timezone.utc).replace(tzinfo=None)
    assert client.post("/api/v1/auth/logout", headers=headers).status_code == 200
    with SessionLocal() as db:
        assert _user_from_token(original_token, db) is None
        assert _user_from_token(other_token, db) is not None
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 401
    assert client.post("/api/v1/auth/logout", headers=headers).status_code == 401
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {other_token}"}).status_code == 200


def test_valid_signed_token_without_database_session_is_rejected(client):
    _, email = register(client)
    with SessionLocal() as db:
        user = db.query(User).filter(User.email == email).one()
        token = create_access_token(user.email, user.id)
        assert _user_from_token(token, db) is None
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_expired_database_session_is_rejected(client):
    headers, _ = register(client)
    token = headers["Authorization"].split(" ", 1)[1]
    with SessionLocal() as db:
        session = db.get(AuthSession, decode_access_token(token)["jti"])
        session.expires_at = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(seconds=1)
        db.commit()
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 401


def test_registration_disabled_and_admin_can_provision(client, monkeypatch):
    regular_headers, _ = register(client)
    monkeypatch.setattr(settings, "REGISTRATION_ENABLED", False)
    assert client.get("/api/v1/auth/config").json() == {"registration_enabled": False}
    payload = {"email": "provisioned@example.com", "password": "Passw0rd!x", "full_name": "Provisioned"}
    assert client.post("/api/v1/auth/register", json=payload).status_code == 403
    assert client.post("/api/v1/auth/users", json=payload).status_code == 401
    assert client.post("/api/v1/auth/users", json=payload, headers=regular_headers).status_code == 403
    with SessionLocal() as db:
        admin = create_user(
            db, UserCreate(email="provision-admin@example.com", password="Passw0rd!x", full_name="Admin"),
            is_admin=True,
        )
        admin_token = build_token_response(admin, db).access_token
    response = client.post("/api/v1/auth/users", json=payload, headers={"Authorization": f"Bearer {admin_token}"})
    assert response.status_code == 201
    assert response.json()["is_admin"] is False
    assert "hashed_password" not in response.json() and "access_token" not in response.json()
    assert client.post("/api/v1/auth/login/json", json={"email": payload["email"], "password": payload["password"]}).status_code == 200


def test_seed_admin_is_not_blocked_by_registration_setting(client, monkeypatch):
    monkeypatch.setattr(settings, "REGISTRATION_ENABLED", False)
    monkeypatch.setattr(settings, "SEED_ADMIN_EMAIL", "seed-controls@example.com")
    monkeypatch.setattr(settings, "SEED_ADMIN_PASSWORD", "Passw0rd!x")
    with SessionLocal() as db:
        user = seed_admin_user(db)
        assert user.is_admin and user.email == "seed-controls@example.com"


def test_throttle_shared_atomic_and_bounded(client, monkeypatch):
    monkeypatch.setattr(settings, "LOGIN_MAX_ATTEMPTS", 3)
    key = "shared-client:concurrent@example.com"

    def reserve(_):
        with SessionLocal() as db:
            return LoginThrottle().reserve(key, db)

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(reserve, range(16)))
    assert sum(results) == 3
    with SessionLocal() as db:
        row = db.get(LoginAttempt, login_throttle._key(key))
        assert row.attempts == 3
        assert LoginThrottle().is_blocked(key, db)
    # Reset compatibility must clear the shared database, not just this object.
    login_throttle.reset(key)
    with SessionLocal() as db:
        assert not LoginThrottle().is_blocked(key, db)
        assert LoginThrottle().reserve(key, db)
    login_throttle.reset()
    with SessionLocal() as db:
        assert db.query(LoginAttempt).count() == 0


def test_throttle_expires_and_prunes_stale_keys(client, monkeypatch):
    monkeypatch.setattr(settings, "LOGIN_MAX_ATTEMPTS", 1)
    with SessionLocal() as db:
        assert login_throttle.reserve("expired-key", db)
        assert not login_throttle.reserve("expired-key", db)
        row = db.get(LoginAttempt, login_throttle._key("expired-key"))
        row.window_start = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(seconds=settings.LOGIN_WINDOW_SECONDS + 1)
        db.commit()
        assert login_throttle.reserve("new-key", db)
        assert db.get(LoginAttempt, login_throttle._key("expired-key"), populate_existing=True) is None
        assert login_throttle.reserve("expired-key", db)


def test_successful_login_resets_shared_failures(client, monkeypatch):
    monkeypatch.setattr(settings, "LOGIN_MAX_ATTEMPTS", 2)
    _, email = register(client)
    assert client.post("/api/v1/auth/login/json", json={"email": email, "password": "wrong1"}).status_code == 401
    assert client.post("/api/v1/auth/login/json", json={"email": email, "password": "Passw0rd!x"}).status_code == 200
    assert client.post("/api/v1/auth/login/json", json={"email": email, "password": "wrong1"}).status_code == 401
    assert client.post("/api/v1/auth/login/json", json={"email": email, "password": "wrong1"}).status_code == 401
    assert client.post("/api/v1/auth/login/json", json={"email": email, "password": "Passw0rd!x"}).status_code == 429


def test_forwarded_headers_cannot_bypass_login_throttle(client, monkeypatch):
    monkeypatch.setattr(settings, "LOGIN_MAX_ATTEMPTS", 1)
    credentials = {"email": "forwarded@example.com", "password": "wrong1"}
    first = client.post("/api/v1/auth/login/json", json=credentials, headers={"X-Forwarded-For": "192.0.2.1"})
    second = client.post("/api/v1/auth/login/json", json=credentials, headers={"X-Forwarded-For": "192.0.2.2"})
    assert first.status_code == 401
    assert second.status_code == 429


def test_expired_auth_state_cleanup_is_bounded(client):
    _, email = register(client)
    expired = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=1)
    with SessionLocal() as db:
        user = db.query(User).filter(User.email == email).one()
        db.add_all([AuthSession(jti=f"old-session-{i}", user_id=user.id, expires_at=expired) for i in range(102)])
        db.add_all([LoginAttempt(key=f"old-bucket-{i}", attempts=5, window_start=expired) for i in range(102)])
        db.commit()
        build_token_response(user, db)
        assert db.query(AuthSession).filter(AuthSession.expires_at <= expired).count() == 2
        assert login_throttle.reserve("cleanup-key", db)
        assert db.query(LoginAttempt).filter(LoginAttempt.window_start <= expired).count() == 2


def test_auth_audit_records_are_safe_and_structured(client, caplog):
    with caplog.at_level("INFO", logger="app.api.auth_routes"):
        headers, email = register(client)
        client.post("/api/v1/auth/login/json", json={"email": email, "password": "wrong-password"})
        client.post("/api/v1/auth/logout", headers=headers)
    records = [record for record in caplog.records if hasattr(record, "auth_event")]
    assert {record.auth_event for record in records} >= {"registration_success", "login_failed", "logout_success"}
    for record in records:
        assert "password" not in record.__dict__
        assert "token" not in record.__dict__
        assert email not in record.getMessage()
