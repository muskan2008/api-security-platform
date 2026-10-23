"""Multi-tenancy: organizations, roles, project API keys, verified targets, isolation and quota."""
import time

import pytest

from .conftest import SPEC_PATH, register


def _make_admin(email):
    from app.core.database import SessionLocal
    from app.models.models import User

    with SessionLocal() as db:
        db.query(User).filter(User.email == email).update({"is_admin": True})
        db.commit()


@pytest.fixture
def tenant(client):
    """An owner with an org, a project, a project key and an admin-approved target."""
    owner, owner_email = register(client)
    admin, admin_email = register(client)
    _make_admin(admin_email)
    org = client.post("/api/v1/orgs", headers=owner, json={"name": "Acme Corp"}).json()
    project = client.post(f"/api/v1/orgs/{org['id']}/projects", headers=owner,
                          json={"name": "Payments API", "fail_on_severity": "critical"}).json()
    target = client.post(f"/api/v1/orgs/{org['id']}/targets", headers=owner, json={"host": "vuln.test"}).json()
    assert client.post(f"/api/v1/targets/{target['id']}/approve", headers=admin).status_code == 200
    created = client.post(f"/api/v1/projects/{project['id']}/keys", headers=owner, json={"name": "jenkins"}).json()
    return {"owner": owner, "owner_email": owner_email, "admin": admin, "org": org, "project": project,
            "target": target, "key": {"X-API-Key": created["key"]}, "key_row": created}


def _upload(client, key, target="http://vuln.test", **data):
    with open(SPEC_PATH, "rb") as spec:
        return client.post("/api/v1/webhook/jenkins/upload", headers=key,
                           files={"spec_file": ("openapi.yaml", spec, "application/yaml")},
                           data={"target_url": target, "detectors": "injection", **data})


def _wait(client, key, scan_id):
    for _ in range(100):
        status = client.get(f"/api/v1/webhook/status/{scan_id}", headers=key).json()["status"]
        if status in ("completed", "failed"):
            return status
        time.sleep(0.05)
    raise AssertionError("scan did not finish")


def test_org_creator_is_owner_and_key_is_shown_once(client, tenant):
    org, owner = tenant["org"], tenant["owner"]
    assert org["role"] == "owner" and org["slug"].startswith("acme-corp")
    assert tenant["key_row"]["key"].startswith("asp_" + tenant["key_row"]["prefix"] + "_")
    keys = client.get(f"/api/v1/projects/{tenant['project']['id']}/keys", headers=owner).json()
    assert len(keys) == 1 and "key" not in keys[0] and "key_hash" not in keys[0]
    usage = client.get(f"/api/v1/orgs/{org['id']}/usage", headers=owner).json()
    assert usage["scans_used"] == 0 and usage["monthly_scan_limit"] == 500


def test_project_key_scan_is_scoped_gated_and_visible_to_members(client, tenant):
    key, owner = tenant["key"], tenant["owner"]
    queued = _upload(client, key)
    assert queued.status_code == 202, queued.text
    scan_id = queued.json()["scan_id"]
    assert _wait(client, key, scan_id) == "completed"
    result = client.get(f"/api/v1/webhook/result/{scan_id}", headers=key).json()
    assert result["gate"]["threshold"] == "critical"  # project default, no explicit fail_on_severity
    assert result["project_id"] == tenant["project"]["id"]

    project_scans = client.get(f"/api/v1/projects/{tenant['project']['id']}/scans", headers=owner).json()
    assert [s["scan_id"] for s in project_scans] == [scan_id]

    viewer, viewer_email = register(client)
    assert client.get(f"/api/v1/scans/{scan_id}", headers=viewer).status_code == 404
    added = client.post(f"/api/v1/orgs/{tenant['org']['id']}/members", headers=owner,
                        json={"email": viewer_email, "role": "viewer"})
    assert added.status_code == 201
    assert client.get(f"/api/v1/scans/{scan_id}", headers=viewer).status_code == 200
    # Viewers can read but not manage.
    assert client.post(f"/api/v1/projects/{tenant['project']['id']}/keys", headers=viewer,
                       json={"name": "x"}).status_code == 403
    assert client.post(f"/api/v1/orgs/{tenant['org']['id']}/projects", headers=viewer,
                       json={"name": "x"}).status_code == 403

    # The legacy global key still works, and a key from another org cannot read this scan.
    assert client.get(f"/api/v1/webhook/status/{scan_id}", headers={"X-API-Key": "ci-test-key"}).status_code == 200
    other, _ = register(client)
    other_org = client.post("/api/v1/orgs", headers=other, json={"name": "Other"}).json()
    other_project = client.post(f"/api/v1/orgs/{other_org['id']}/projects", headers=other,
                                json={"name": "P"}).json()
    other_key = client.post(f"/api/v1/projects/{other_project['id']}/keys", headers=other,
                            json={"name": "k"}).json()["key"]
    for url in (f"/api/v1/webhook/status/{scan_id}", f"/api/v1/webhook/report/{scan_id}/junit"):
        assert client.get(url, headers={"X-API-Key": other_key}).status_code == 404
    assert client.get(f"/api/v1/orgs/{tenant['org']['id']}/projects", headers=other).status_code == 404


def test_unverified_target_is_rejected_for_project_keys(client, tenant):
    response = _upload(client, tenant["key"], target="http://localhost:9")
    assert response.status_code == 403 and "not verified" in response.json()["detail"]
    pending = client.post(f"/api/v1/orgs/{tenant['org']['id']}/targets", headers=tenant["owner"],
                          json={"host": "https://LocalHost:8443/path"}).json()
    assert pending["host"] == "localhost" and pending["verified_at"] is None
    assert pending["instructions"]["dns_txt"]["name"] == "_asp-verification.localhost"
    # Nothing is published, so self-service verification fails; only platform admins may approve.
    assert client.post(f"/api/v1/targets/{pending['id']}/verify", headers=tenant["owner"]).status_code == 422
    assert client.post(f"/api/v1/targets/{pending['id']}/approve", headers=tenant["owner"]).status_code == 403


def test_http_file_verification(client, tenant, monkeypatch):
    from app.services import tenancy

    target = client.post(f"/api/v1/orgs/{tenant['org']['id']}/targets", headers=tenant["owner"],
                         json={"host": "localhost"}).json()
    monkeypatch.setattr(tenancy, "_dns_proves", lambda host, token: False)
    monkeypatch.setattr(tenancy, "_http_proves", lambda host, token: token == target["token"])
    verified = client.post(f"/api/v1/targets/{target['id']}/verify", headers=tenant["owner"]).json()
    assert verified["method"] == "http" and verified["verified_at"]


def test_revoked_key_and_quota(client, tenant):
    from app.core.database import SessionLocal
    from app.models.tenancy import Organization

    with SessionLocal() as db:
        db.get(Organization, tenant["org"]["id"]).monthly_scan_limit = 1
        db.commit()
    assert _upload(client, tenant["key"]).status_code == 202
    over = _upload(client, tenant["key"])
    assert over.status_code == 429 and "Monthly scan limit" in over.json()["detail"]

    project_id, key_id = tenant["project"]["id"], tenant["key_row"]["id"]
    revoked = client.delete(f"/api/v1/projects/{project_id}/keys/{key_id}", headers=tenant["owner"]).json()
    assert revoked["revoked_at"]
    assert _upload(client, tenant["key"]).status_code == 401


def test_last_owner_cannot_be_removed(client, tenant):
    members = client.get(f"/api/v1/orgs/{tenant['org']['id']}/members", headers=tenant["owner"]).json()
    owner_id = next(m["user_id"] for m in members if m["email"] == tenant["owner_email"])
    response = client.delete(f"/api/v1/orgs/{tenant['org']['id']}/members/{owner_id}", headers=tenant["owner"])
    assert response.status_code == 400
