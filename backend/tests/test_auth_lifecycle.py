"""Local account lifecycle controls, authorization, and session invalidation."""
import pytest
from fastapi import HTTPException

from app.auth import UserCreate, authenticate_user, build_token_response, create_user
from app.auth.models import AuthSession
from app.core.database import SessionLocal
from app.models.models import User

from .conftest import register

OLD_PASSWORD = "Passw0rd!x"
NEW_PASSWORD = "Replaced-password123"


def _login(client, email, password=OLD_PASSWORD):
    return client.post("/api/v1/auth/login/json", json={"email": email, "password": password})


def _admin():
    from uuid import uuid4

    with SessionLocal() as db:
        user = create_user(db, UserCreate(
            email=f"admin-{uuid4().hex}@example.com", password=OLD_PASSWORD, full_name="Lifecycle Admin",
        ), is_admin=True)
        token = build_token_response(user, db).access_token
        return {"Authorization": f"Bearer {token}"}, user.id


def _user_id(client, headers):
    return client.get("/api/v1/auth/me", headers=headers).json()["id"]


def test_password_change_requires_authentication(client):
    response = client.post("/api/v1/auth/password", json={"old_password": OLD_PASSWORD, "new_password": NEW_PASSWORD})
    assert response.status_code == 401


@pytest.mark.parametrize("old,new", [
    ("incorrect-password", NEW_PASSWORD),
    (OLD_PASSWORD, "weak"),
    (OLD_PASSWORD, "a" * 73 + "1"),
])
def test_rejected_password_change_preserves_credentials_and_sessions(client, old, new):
    headers, email = register(client)
    response = client.post("/api/v1/auth/password", headers=headers, json={"old_password": old, "new_password": new})
    assert response.status_code == 400
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 200
    assert _login(client, email).status_code == 200


def test_password_change_rotates_token_revokes_all_sessions_and_updates_password(client):
    headers, email = register(client)
    second = {"Authorization": f"Bearer {_login(client, email).json()['access_token']}"}
    response = client.post("/api/v1/auth/password", headers=headers, json={
        "old_password": OLD_PASSWORD, "new_password": NEW_PASSWORD,
    })
    assert response.status_code == 200
    replacement = {"Authorization": f"Bearer {response.json()['access_token']}"}
    assert replacement != headers and replacement != second
    for previous in (headers, second):
        assert client.get("/api/v1/auth/me", headers=previous).status_code == 401
    assert client.get("/api/v1/auth/me", headers=replacement).status_code == 200
    with SessionLocal() as db:
        assert db.query(AuthSession).filter(AuthSession.user_id == response.json()["user"]["id"]).count() == 1
    assert _login(client, email).status_code == 401
    assert _login(client, email, NEW_PASSWORD).status_code == 200


def test_admin_can_change_own_password_without_losing_admin_access(client):
    headers, _ = _admin()
    response = client.post("/api/v1/auth/password", headers=headers, json={
        "old_password": OLD_PASSWORD, "new_password": NEW_PASSWORD,
    })
    assert response.status_code == 200 and response.json()["user"]["is_admin"]
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 401


@pytest.mark.parametrize("suffix,payload", [("deactivate", None), ("password", {"new_password": NEW_PASSWORD})])
def test_admin_lifecycle_requires_admin_and_protects_self_and_other_admins(client, suffix, payload):
    regular, _ = register(client)
    target_id = _user_id(client, regular)
    admin, admin_id = _admin()
    _, other_admin_id = _admin()
    url = f"/api/v1/auth/users/{target_id}/{suffix}"
    assert client.post(url, json=payload).status_code == 401
    assert client.post(url, headers=regular, json=payload).status_code == 403
    for protected_id in (admin_id, other_admin_id):
        assert client.post(f"/api/v1/auth/users/{protected_id}/{suffix}", headers=admin, json=payload).status_code == 403
    assert client.get("/api/v1/auth/me", headers=admin).status_code == 200
    assert client.post(f"/api/v1/auth/users/2147483647/{suffix}", headers=admin, json=payload).status_code == 404


def test_deactivation_revokes_all_sessions_and_blocks_login(client):
    headers, email = register(client)
    target_id = _user_id(client, headers)
    second = {"Authorization": f"Bearer {_login(client, email).json()['access_token']}"}
    admin, _ = _admin()
    response = client.post(f"/api/v1/auth/users/{target_id}/deactivate", headers=admin)
    assert response.status_code == 200 and response.json()["is_active"] is False
    for previous in (headers, second):
        assert client.get("/api/v1/auth/me", headers=previous).status_code == 401
    assert _login(client, email).status_code == 401
    with SessionLocal() as db:
        assert db.query(AuthSession).filter(AuthSession.user_id == target_id).count() == 0
        assert db.get(User, target_id).is_active is False


def test_admin_reset_enforces_policy_and_revokes_all_sessions(client):
    headers, email = register(client)
    target_id = _user_id(client, headers)
    second = {"Authorization": f"Bearer {_login(client, email).json()['access_token']}"}
    admin, _ = _admin()
    url = f"/api/v1/auth/users/{target_id}/password"
    assert client.post(url, headers=admin, json={"new_password": "weak"}).status_code == 400
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 200
    response = client.post(url, headers=admin, json={"new_password": NEW_PASSWORD})
    assert response.status_code == 200 and "hashed_password" not in response.json()
    for previous in (headers, second):
        assert client.get("/api/v1/auth/me", headers=previous).status_code == 401
    with SessionLocal() as db:
        assert db.query(AuthSession).filter(AuthSession.user_id == target_id).count() == 0
    assert _login(client, email).status_code == 401
    assert _login(client, email, NEW_PASSWORD).status_code == 200


@pytest.mark.parametrize("operation", ["password", "deactivate"])
def test_stale_authentication_cannot_issue_session_after_admin_lifecycle_change(client, operation):
    headers, email = register(client)
    target_id = _user_id(client, headers)
    admin, _ = _admin()
    with SessionLocal() as stale_db:
        stale_user = authenticate_user(stale_db, email, OLD_PASSWORD)
        response = client.post(f"/api/v1/auth/users/{target_id}/{operation}", headers=admin,
                               json={"new_password": NEW_PASSWORD} if operation == "password" else None)
        assert response.status_code == 200
        with pytest.raises(HTTPException) as error:
            build_token_response(stale_user, stale_db)
        assert error.value.status_code == 401
    with SessionLocal() as db:
        assert db.query(AuthSession).filter(AuthSession.user_id == target_id).count() == 0


def test_failed_password_rotation_rolls_back_password_and_session_revocation(client, monkeypatch):
    headers, email = register(client)
    from app.auth import auth as auth_module

    with monkeypatch.context() as patch:
        def fail_issuance(*args, **kwargs):
            raise RuntimeError("token issuance unavailable")

        patch.setattr(auth_module, "create_access_token", fail_issuance)
        with pytest.raises(RuntimeError, match="token issuance unavailable"):
            client.post("/api/v1/auth/password", headers=headers, json={
                "old_password": OLD_PASSWORD, "new_password": NEW_PASSWORD,
            })
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 200
    assert _login(client, email).status_code == 200
