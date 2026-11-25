"""Integration tests through the REST API (FastAPI TestClient + in-process vulnerable API)."""
import hashlib
import hmac
import json
import time

import pytest

from .conftest import SPEC_PATH, register

CI = {"X-API-Key": "ci-test-key"}


def _upload(client, headers, target="http://vuln.test", **form):
    with open(SPEC_PATH, "rb") as f:
        return client.post(
            "/api/v1/scans",
            files={"spec_file": ("openapi.yaml", f, "application/yaml")},
            data={"target_url": target, **form},
            headers=headers,
        )


def _wait(client, headers, scan_id, url="/api/v1/scans/{}"):
    for _ in range(100):
        body = client.get(url.format(scan_id), headers=headers).json()
        if body["status"] in ("completed", "failed"):
            return body
        time.sleep(0.05)
    raise AssertionError("scan did not finish")


# ---------------------------------------------------------------- auth

def test_register_login_me(client):
    r = client.post("/api/v1/auth/register", json={"email": "Alice@Example.com", "password": "Passw0rd!x", "full_name": "Alice"})
    assert r.status_code == 201
    r = client.post("/api/v1/auth/login", data={"username": "alice@example.com", "password": "Passw0rd!x"})
    assert r.status_code == 200
    token = r.json()["access_token"]
    me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200 and me.json()["email"] == "alice@example.com"
    assert "hashed_password" not in me.json()


def test_register_rejects_weak_and_duplicate(client):
    weak = client.post("/api/v1/auth/register", json={"email": "w@example.com", "password": "x", "full_name": "W"})
    assert weak.status_code == 400
    register(client, "dup@example.com")
    dup = client.post("/api/v1/auth/register", json={"email": "dup@example.com", "password": "Passw0rd!x", "full_name": "D"})
    assert dup.status_code == 400


def test_no_default_admin_and_bad_tokens(client):
    r = client.post("/api/v1/auth/login/json", json={"email": "admin@example.com", "password": "admin123"})
    assert r.status_code == 401
    assert client.get("/api/v1/auth/me").status_code == 401
    assert client.get("/api/v1/auth/me", headers={"Authorization": "Bearer invalid"}).status_code == 401


def test_login_throttling(client):
    register(client, "throttle@example.com")
    codes = [
        client.post("/api/v1/auth/login/json", json={"email": "throttle@example.com", "password": "wrong-pass1"}).status_code
        for _ in range(6)
    ]
    assert codes[:5] == [401] * 5 and codes[5] == 429


# ---------------------------------------------------------------- scans

@pytest.mark.parametrize("path", ["/api/v1/scans", "/api/v1/history", "/api/v1/history/trends", "/api/v1/history/stats"])
def test_endpoints_require_auth(client, path):
    assert client.get(path).status_code == 401


def test_scan_lifecycle_persistence_and_reports(client, auth_headers):
    r = _upload(client, auth_headers, auth_token="token_1_admin", auth_token_secondary="token_2_john")
    assert r.status_code == 202, r.text
    scan_id = r.json()["scan_id"]
    detail = _wait(client, auth_headers, scan_id)
    assert detail["status"] == "completed"
    assert detail["total_vulnerabilities"] > 0
    assert detail["config"]["secondary_token_provided"] is True
    assert "token_1_admin" not in json.dumps(detail)  # credentials are never persisted/returned
    titles = {v["title"] for v in detail["results"]["vulnerabilities"]}
    assert "Cross-User Object Access (BOLA)" in titles

    for fmt, magic in (("json", b"{"), ("html", b"<!DOCTYPE"), ("pdf", b"%PDF")):
        rep = client.get(f"/api/v1/scans/{scan_id}/report/{fmt}", headers=auth_headers)
        assert rep.status_code == 200 and rep.content.startswith(magic)
    assert client.get(f"/api/v1/scans/{scan_id}/report/xml", headers=auth_headers).status_code == 400

    listed = client.get("/api/v1/scans", headers=auth_headers).json()
    assert scan_id in [s["scan_id"] for s in listed]

    # persisted in the database: visible through a fresh session
    from app.core.database import SessionLocal
    from app.models import Scan

    with SessionLocal() as db:
        row = db.get(Scan, scan_id)
        assert row.vulnerabilities_found == detail["total_vulnerabilities"]
        assert row.specification is not None and len(row.specification.endpoints) == row.total_endpoints


def test_scan_ownership_isolation(client, auth_headers):
    scan_id = _upload(client, auth_headers, enabled_detectors="auth").json()["scan_id"]
    _wait(client, auth_headers, scan_id)
    other, _ = register(client)
    assert client.get(f"/api/v1/scans/{scan_id}", headers=other).status_code == 404
    assert client.get(f"/api/v1/scans/{scan_id}/report/json", headers=other).status_code == 404
    assert client.delete(f"/api/v1/scans/{scan_id}", headers=other).status_code == 404
    assert scan_id not in [s["scan_id"] for s in client.get("/api/v1/scans", headers=other).json()]


def test_mark_false_positive(client, auth_headers):
    import xml.etree.ElementTree as ET

    from app.api.webhook_routes import quality_gate
    from app.core.database import SessionLocal
    from app.models import Scan
    from app.reporters.junit import build_junit

    scan_id = _upload(client, auth_headers, enabled_detectors="injection").json()["scan_id"]
    vulns = _wait(client, auth_headers, scan_id)["results"]["vulnerabilities"]
    assert vulns and all(v["id"] and v["is_false_positive"] is False for v in vulns)
    url = f"/api/v1/scans/{scan_id}/vulnerabilities/{{}}"

    other, _ = register(client)
    assert client.patch(url.format(vulns[0]["id"]), json={"is_false_positive": True}, headers=other).status_code == 404
    assert client.patch(url.format(999999), json={"is_false_positive": True}, headers=auth_headers).status_code == 404

    for v in vulns:
        r = client.patch(url.format(v["id"]), json={"is_false_positive": True}, headers=auth_headers)
        assert r.status_code == 200 and r.json()["id"] == v["id"] and r.json()["is_false_positive"] is True

    detail = client.get(f"/api/v1/scans/{scan_id}", headers=auth_headers).json()
    assert all(v["is_false_positive"] for v in detail["results"]["vulnerabilities"])
    assert len(detail["results"]["vulnerabilities"]) == len(vulns)  # still listed so they can be restored
    assert detail["total_vulnerabilities"] == 0 and detail["results"]["summary"]["total_vulnerabilities"] == 0
    report = client.get(f"/api/v1/scans/{scan_id}/report/json", headers=auth_headers).json()
    assert report["vulnerabilities"] == []
    with SessionLocal() as db:
        scan = db.get(Scan, scan_id)
        assert quality_gate(scan, "low")["blocking_findings"] == 0
        assert ET.fromstring(build_junit(scan)).get("failures") == "0"

    r = client.patch(url.format(vulns[0]["id"]), json={"is_false_positive": False}, headers=auth_headers)
    assert r.status_code == 200 and r.json()["is_false_positive"] is False
    assert client.get(f"/api/v1/scans/{scan_id}", headers=auth_headers).json()["total_vulnerabilities"] == 1


def test_report_regeneration_failure_returns_explicit_error(client, auth_headers, monkeypatch):
    from app.reporters import ReportGenerator

    def fail_pdf(*args, **kwargs):
        raise OSError("report disk unavailable")

    monkeypatch.setattr(ReportGenerator, "generate_pdf", fail_pdf)
    scan_id = _upload(client, auth_headers, enabled_detectors="injection").json()["scan_id"]
    detail = _wait(client, auth_headers, scan_id)
    assert any("Report generation failed" in error for error in detail["results"]["errors"])
    response = client.get(f"/api/v1/scans/{scan_id}/report/pdf", headers=auth_headers)
    assert response.status_code == 500
    assert response.json()["detail"] == "Report generation failed; check server logs"


def test_webhook_spec_persists_endpoint_rows(client):
    from app.core.database import SessionLocal
    from app.models import Scan

    response = client.post("/api/v1/webhook/trigger", headers=CI, json={
        "target_url": "http://vuln.test", "spec_url": "http://vuln.test/openapi.yaml",
        "detectors": ["injection"],
    })
    assert response.status_code == 202
    scan_id = response.json()["scan_id"]
    assert _wait(client, CI, scan_id, "/api/v1/webhook/status/{}")["status"] == "completed"
    with SessionLocal() as db:
        scan = db.get(Scan, scan_id)
        assert len(scan.specification.endpoints) == scan.total_endpoints == 10


def test_scan_rejects_unauthorized_target_and_bad_input(client, auth_headers):
    assert _upload(client, auth_headers, target="http://169.254.169.254").status_code == 403
    assert _upload(client, auth_headers, enabled_detectors="bogus").status_code == 400
    assert _upload(client, auth_headers, custom_headers="not-json").status_code == 400
    r = client.post(
        "/api/v1/scans",
        files={"spec_file": ("x.yaml", b"hello: world", "application/yaml")},
        data={"target_url": "http://vuln.test"},
        headers=auth_headers,
    )
    assert r.status_code == 400


def test_delete_scan(client, auth_headers):
    scan_id = _upload(client, auth_headers, enabled_detectors="auth").json()["scan_id"]
    _wait(client, auth_headers, scan_id)
    assert client.delete(f"/api/v1/scans/{scan_id}", headers=auth_headers).status_code == 200
    assert client.get(f"/api/v1/scans/{scan_id}", headers=auth_headers).status_code == 404


def test_validate_spec_and_quick_scan(client, auth_headers):
    with open(SPEC_PATH, "rb") as f:
        v = client.post("/api/v1/validate-spec", files={"spec_file": ("o.yaml", f)}, headers=auth_headers).json()
    assert v["valid"] and v["endpoint_count"] == 10
    with open(SPEC_PATH, "rb") as f:
        q = client.post(
            "/api/v1/quick-scan", files={"spec_file": ("o.yaml", f)},
            data={"target_url": "http://vuln.test", "enabled_detectors": "injection"}, headers=auth_headers,
        )
    assert q.status_code == 200 and q.json()["summary"]["total_vulnerabilities"] >= 3


# ---------------------------------------------------------------- history

def test_history_trends_compare(client):
    headers, _ = register(client)
    first = _upload(client, headers, enabled_detectors="injection").json()["scan_id"]
    _wait(client, headers, first)
    second = _upload(client, headers, enabled_detectors="injection,data_exposure").json()["scan_id"]
    _wait(client, headers, second)

    hist = client.get("/api/v1/history", headers=headers)
    assert hist.status_code == 200 and [h["scan_id"] for h in hist.json()] == [second, first]
    assert client.get("/api/v1/history/scans", headers=headers).json() == hist.json()

    trends = client.get("/api/v1/history/trends", headers=headers).json()
    assert trends["total_scans"] == 2 and trends["trends"]

    cmp = client.get(f"/api/v1/history/compare/{first}/{second}", headers=headers).json()
    assert cmp["new_vulnerabilities"] and not cmp["fixed_vulnerabilities"]
    assert len(cmp["unchanged_vulnerabilities"]) == cmp["scan1"]["total_vulnerabilities"]
    assert all(v["owasp_category"].startswith("API3") for v in cmp["new_vulnerabilities"])

    stats = client.get("/api/v1/history/stats", headers=headers).json()
    assert stats["total_scans"] == 2 and stats["unique_targets"] == 1
    target = client.get("/api/v1/history/target/vuln.test", headers=headers).json()
    assert target["total_scans"] == 2


# ---------------------------------------------------------------- webhooks

def test_trigger_requires_api_key(client):
    body = {"target_url": "http://vuln.test", "spec_url": "http://vuln.test/openapi.yaml"}
    assert client.post("/api/v1/webhook/trigger", json=body).status_code == 401
    assert client.post("/api/v1/webhook/trigger", json=body, headers={"X-API-Key": "nope"}).status_code == 401


def test_trigger_runs_scan_with_quality_gate(client):
    body = {
        "target_url": "http://vuln.test", "spec_url": "http://vuln.test/openapi.yaml",
        "detectors": ["injection"], "fail_on_severity": "critical",
    }
    r = client.post("/api/v1/webhook/trigger", json=body, headers=CI)
    assert r.status_code == 202
    scan_id = r.json()["scan_id"]
    status = _wait(client, CI, scan_id, "/api/v1/webhook/status/{}")
    assert status["status"] == "completed" and status["total_vulnerabilities"] > 0
    result = client.get(f"/api/v1/webhook/result/{scan_id}", headers=CI).json()
    assert result["gate"] == {"threshold": "critical", "passed": False, "blocking_findings": result["critical_count"]}
    assert client.get(f"/api/v1/scans/{scan_id}/report/html", headers=CI).status_code == 401


def test_trigger_rejects_ssrf_targets(client):
    body = {"target_url": "http://vuln.test", "spec_url": "http://169.254.169.254/latest"}
    assert client.post("/api/v1/webhook/trigger", json=body, headers=CI).status_code == 403
    body = {"target_url": "http://vuln.test", "spec_content": "x", "callback_url": "http://evil.example.com/hook"}
    assert client.post("/api/v1/webhook/trigger", json=body, headers=CI).status_code == 403


def _gh(client, payload, secret="gh-test-secret", event="push"):
    raw = json.dumps(payload).encode()
    sig = "sha256=" + hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()
    return client.post(
        "/api/v1/webhook/github", content=raw,
        headers={"X-Hub-Signature-256": sig, "X-GitHub-Event": event, "Content-Type": "application/json"},
    )


def test_github_webhook_signature_and_scan(client):
    payload = {"ref": "refs/heads/main", "repository": {"full_name": "org/repo"}, "sender": {"login": "dev"}}
    assert _gh(client, payload, secret="wrong").status_code == 401
    assert client.post("/api/v1/webhook/github", json=payload, headers={"X-GitHub-Event": "push"}).status_code == 401
    assert _gh(client, {}, event="ping").json() == {"status": "pong"}
    r = _gh(client, payload)
    assert r.status_code == 202 and r.json()["repository"] == "org/repo"
    status = _wait(client, CI, r.json()["scan_id"], "/api/v1/webhook/status/{}")
    assert status["status"] == "completed" and status["source"] == "github"


def test_gitlab_webhook_token_and_scan(client):
    payload = {"object_kind": "push", "ref": "main", "project": {"path_with_namespace": "grp/proj"}}
    assert client.post("/api/v1/webhook/gitlab", json=payload, headers={"X-Gitlab-Token": "bad"}).status_code == 401
    r = client.post("/api/v1/webhook/gitlab", json=payload, headers={"X-Gitlab-Token": "gl-test-token"})
    assert r.status_code == 202
    assert _wait(client, CI, r.json()["scan_id"], "/api/v1/webhook/status/{}")["status"] == "completed"


def test_jenkins_webhook(client):
    payload = {"job_name": "api-build", "build_number": 42, "target_url": "http://vuln.test",
               "spec_url": "http://vuln.test/openapi.yaml", "detectors": ["auth"]}
    assert client.post("/api/v1/webhook/jenkins", json=payload).status_code == 401
    r = client.post("/api/v1/webhook/jenkins", json=payload, headers=CI)
    assert r.status_code == 202 and r.json()["build"] == 42
    done = _wait(client, CI, r.json()["scan_id"], "/api/v1/webhook/status/{}")
    assert done["status"] == "completed" and done["source"] == "jenkins"


def test_cors_restricted(client):
    r = client.options("/api/v1/scans", headers={"Origin": "http://evil.example.com", "Access-Control-Request-Method": "GET"})
    assert r.headers.get("access-control-allow-origin") != "*"
    r = client.options("/api/v1/scans", headers={"Origin": "http://localhost:3000", "Access-Control-Request-Method": "GET"})
    assert r.headers.get("access-control-allow-origin") == "http://localhost:3000"
