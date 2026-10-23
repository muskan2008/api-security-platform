"""Jenkins publisher contracts, safe dashboard and authenticated report downloads."""
import importlib.util
import json
from pathlib import Path

import httpx
import pytest

from .conftest import ROOT, SPEC_PATH

spec = importlib.util.spec_from_file_location("jenkins_scan", Path(ROOT) / "scripts" / "jenkins_scan.py")
publisher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(publisher)

SCAN_ID = "abcdef012345"


def result(*, findings=0, errors=None, status="completed"):
    return {
        "scan_id": SCAN_ID, "status": status, "target_url": "http://private-agent:8001",
        "total_endpoints": 9, "total_tests": 285,
        "results": {
            "summary": {"critical": findings, "high": 0, "medium": 0, "low": 0,
                        "total_vulnerabilities": findings},
            "vulnerabilities": [], "errors": errors or [],
        },
        "gate": {"passed": findings == 0 and not errors and status == "completed",
                 "threshold": "high", "blocking_findings": findings},
    }


@pytest.mark.parametrize("findings,errors,status,exit_code", [
    (0, [], "completed", 0), (2, [], "completed", 2),
    (0, ["transport failure"], "completed", 2), (0, [], "failed", 2),
])
def test_publisher_collects_reports_even_when_gate_fails(tmp_path, findings, errors, status, exit_code):
    body = result(findings=findings, errors=errors, status=status)
    calls = []

    def handler(request):
        calls.append(request)
        assert request.headers["X-API-Key"] == "fixture-key"
        if request.url.path.endswith("/jenkins"):
            payload = json.loads(request.content)
            assert payload["target_url"] == "http://private-agent:8001"
            assert payload["fail_on_severity"] == "high"
            return httpx.Response(202, json={"scan_id": SCAN_ID})
        if "/status/" in request.url.path:
            return httpx.Response(200, json={"scan_id": SCAN_ID, "status": status})
        if "/result/" in request.url.path:
            return httpx.Response(200, json=body)
        return httpx.Response(200, content={
            "json": b'{"report":true}', "html": b"<!DOCTYPE html><html></html>", "pdf": b"%PDF-1.4",
            "junit": b'<?xml version="1.0" encoding="utf-8"?><testsuites tests="0"/>',
        }[request.url.path.rsplit("/", 1)[1]])

    with httpx.Client(transport=httpx.MockTransport(handler), headers={"X-API-Key": "fixture-key"}) as client:
        code = publisher.run_scan(client, origin="https://scanner.test", target="http://private-agent:8001",
                                  spec="http://private-agent:8001/openapi.yaml", output=tmp_path)
    assert code == exit_code
    assert {path.name for path in tmp_path.iterdir()} == {
        "dashboard.html", "result.json", "report.json", "report.html", "report.pdf", "junit.xml", "links.txt",
    }
    dashboard = (tmp_path / "dashboard.html").read_text()
    assert ("Quality gate: PASSED" if exit_code == 0 else "Quality gate: FAILED") in dashboard
    assert "fixture-key" not in dashboard
    assert len(calls) == 7


def test_dashboard_is_script_free_and_escapes_target_evidence():
    body = result(findings=1)
    body["results"]["vulnerabilities"] = [{
        "title": '<script>alert("x")</script>',
        "endpoint": '<img src=x onerror="alert(1)">',
        "severity": "critical",
    }]
    body["results"]["errors"] = ["<svg onload=alert(1)>"]
    page = publisher.dashboard(body, "https://scanner.test")
    assert "<script" not in page and "<img " not in page and "<svg " not in page
    assert "&lt;script&gt;" in page
    assert "<style" not in page and "style=" not in page
    assert 'href="https://scanner.test"' in page


def test_dashboard_does_not_trust_inconsistent_server_success():
    body = result(findings=2)
    body["gate"]["passed"] = True
    assert "Quality gate: FAILED" in publisher.dashboard(body, "https://scanner.test")


@pytest.mark.parametrize("field,value", [
    ("summary", None), ("vulnerabilities", ["invalid"]), ("errors", None),
])
def test_malformed_result_fails_explicitly(field, value):
    body = result()
    body["results"][field] = value
    with pytest.raises(ValueError):
        publisher.require_result(body, SCAN_ID)


def test_poll_timeout_is_not_success(tmp_path):
    now = [0]

    def sleep(seconds):
        now[0] += seconds

    def handler(request):
        return httpx.Response(202 if request.method == "POST" else 200,
                              json={"scan_id": SCAN_ID, "status": "running"})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(TimeoutError):
            publisher.run_scan(client, origin="https://scanner.test", target="http://private-agent:8001",
                               spec="http://private-agent:8001/openapi.yaml", output=tmp_path,
                               timeout=3, clock=lambda: now[0], sleep=sleep)
    assert not (tmp_path / "dashboard.html").exists()


@pytest.mark.parametrize("origin", [
    "http://scanner.test", "https://user:pass@scanner.test", "https://scanner.test/secret",
    "https://scanner.test?token=secret", "https://scanner.test#x",
])
def test_client_requires_trusted_https_origin(origin):
    with pytest.raises(ValueError):
        publisher.platform_origin(origin)


def test_client_removes_stale_success_on_configuration_error(tmp_path, monkeypatch):
    monkeypatch.delenv("ASP_API_KEY", raising=False)
    (tmp_path / "dashboard.html").write_text("Quality gate: PASSED")
    (tmp_path / "report.pdf").write_bytes(b"stale")
    code = publisher.main(["--platform-url", "https://scanner.test", "--target-url", "http://private:8001",
                           "--spec-url", "http://private:8001/openapi.yaml", "--output", str(tmp_path)])
    assert code == 1
    assert "SCAN ERROR" in (tmp_path / "dashboard.html").read_text()
    assert not (tmp_path / "report.pdf").exists()


def test_report_download_error_replaces_success_dashboard(tmp_path, monkeypatch):
    monkeypatch.setenv("ASP_API_KEY", "secret-not-for-logs")
    original = httpx.Client

    def handler(request):
        if request.url.path.endswith("/jenkins"):
            return httpx.Response(202, json={"scan_id": SCAN_ID})
        if "/status/" in request.url.path:
            return httpx.Response(200, json={"scan_id": SCAN_ID, "status": "completed"})
        if "/result/" in request.url.path:
            return httpx.Response(200, json=result())
        return httpx.Response(500, text="secret-not-for-logs")

    monkeypatch.setattr(publisher.httpx, "Client",
                        lambda **kw: original(transport=httpx.MockTransport(handler), **kw))
    code = publisher.main(["--platform-url", "https://scanner.test", "--target-url", "http://private:8001",
                           "--spec-url", "http://private:8001/openapi.yaml", "--output", str(tmp_path)])
    assert code == 1
    dashboard = (tmp_path / "dashboard.html").read_text()
    assert "SCAN ERROR" in dashboard and "PASSED" not in dashboard
    assert "secret-not-for-logs" not in (tmp_path / "scan-error.txt").read_text()


def test_ci_reports_require_key_and_download_all_formats(client):
    headers = {"X-API-Key": "ci-test-key"}
    payload = {"target_url": "http://vuln.test", "spec_url": "http://vuln.test/openapi.yaml",
               "detectors": ["injection"], "fail_on_severity": "critical"}
    response = client.post("/api/v1/webhook/jenkins", headers=headers, json=payload)
    assert response.status_code == 202
    scan_id = response.json()["scan_id"]
    for format_, magic in (("json", b"{"), ("html", b"<!DOCTYPE"), ("pdf", b"%PDF")):
        url = f"/api/v1/webhook/report/{scan_id}/{format_}"
        assert client.get(url).status_code == 401
        assert client.get(url, headers={"X-API-Key": "wrong"}).status_code == 401
        response = client.get(url, headers=headers)
        assert response.status_code == 200 and response.content.startswith(magic)
    assert client.get(f"/api/v1/webhook/report/{scan_id}/exe", headers=headers).status_code == 400
    assert client.get("/api/v1/webhook/report/not-found/json", headers=headers).status_code == 404


def test_jenkins_invalid_gate_rejected_before_queue(client):
    response = client.post("/api/v1/webhook/jenkins", headers={"X-API-Key": "ci-test-key"}, json={
        "target_url": "http://vuln.test", "spec_url": "http://vuln.test/openapi.yaml",
        "fail_on_severity": "ignore-everything",
    })
    assert response.status_code == 400


def test_full_jenkins_publisher_to_real_scanner_api(client, tmp_path):
    def forward(request):
        response = client.request(request.method, request.url.raw_path.decode(),
                                  headers={"X-API-Key": "ci-test-key",
                                           "Content-Type": request.headers.get("Content-Type", "application/json")},
                                  content=request.content)
        return httpx.Response(response.status_code, headers=response.headers, content=response.content)

    with httpx.Client(transport=httpx.MockTransport(forward)) as http:
        code = publisher.run_scan(http, origin="https://scanner.test", target="http://vuln.test",
                                  spec="http://vuln.test/openapi.yaml", output=tmp_path)
    assert code == 2  # The intentionally vulnerable fixture must fail the gate.
    detail = json.loads((tmp_path / "result.json").read_text())
    assert detail["source"] == "jenkins"
    assert detail["total_endpoints"] == 9
    assert not detail["results"]["errors"]
    assert "Quality gate: FAILED" in (tmp_path / "dashboard.html").read_text()
    assert (tmp_path / "report.pdf").read_bytes().startswith(b"%PDF")


def test_jenkins_stage_uploads_yaml_and_returns_dashboard_and_test_result_urls(client, tmp_path, monkeypatch):
    """End-to-end contract: Jenkins sends the YAML file; backend scans and returns usable URLs."""
    import xml.etree.ElementTree as ET
    from app.core.config import settings

    monkeypatch.setattr(settings, "PUBLIC_BASE_URL", "https://security.example.test")
    monkeypatch.setenv("JOB_NAME", "developer-api-project")
    monkeypatch.setenv("BUILD_NUMBER", "17")

    def forward(request):
        response = client.request(request.method, request.url.raw_path.decode(),
                                  headers={"X-API-Key": "ci-test-key",
                                           "Content-Type": request.headers.get("Content-Type", "application/json")},
                                  content=request.content)
        return httpx.Response(response.status_code, headers=response.headers, content=response.content)

    with httpx.Client(transport=httpx.MockTransport(forward)) as http:
        code = publisher.run_scan(http, origin="https://security.example.test", target="http://vuln.test",
                                  spec_file=SPEC_PATH, output=tmp_path)
    assert code == 2
    detail = json.loads((tmp_path / "result.json").read_text())
    scan_id = detail["scan_id"]
    assert detail["source"] == "jenkins" and not detail["results"]["errors"]
    assert detail["source_metadata"]["job_name"] == "developer-api-project"
    assert detail["source_metadata"]["spec_filename"] == "openapi.yaml"
    assert detail["links"]["dashboard"] == f"https://security.example.test/?scan={scan_id}"
    assert detail["links"]["test_results"] == f"https://security.example.test/api/v1/webhook/report/{scan_id}/junit"
    links = (tmp_path / "links.txt").read_text()
    assert f"https://security.example.test/?scan={scan_id}" in links and "/junit" in links
    assert f'href="https://security.example.test/?scan={scan_id}"' in (tmp_path / "dashboard.html").read_text()

    suites = ET.parse(tmp_path / "junit.xml").getroot()
    assert int(suites.get("tests")) == 5 * 9  # every endpoint x every detector
    assert int(suites.get("failures")) > 0 and int(suites.get("errors")) == 0
    failing = {(case.get("classname"), case.get("name"))
               for case in suites.iter("testcase") if case.find("failure") is not None}
    assert ("api-security.injection", "POST /api/search") in failing
    assert all(not name.startswith(("GET /api/secure", "POST /api/secure")) for _, name in failing)


def test_jenkins_upload_rejects_bad_yaml_and_requires_key(client):
    headers = {"X-API-Key": "ci-test-key"}
    files = {"spec_file": ("openapi.yaml", b"hello: world", "application/yaml")}
    data = {"target_url": "http://vuln.test"}
    assert client.post("/api/v1/webhook/jenkins/upload", files=files, data=data).status_code == 401
    response = client.post("/api/v1/webhook/jenkins/upload", headers=headers, files=files, data=data)
    assert response.status_code == 400 and "Invalid specification" in response.json()["detail"]
    with open(SPEC_PATH, "rb") as spec:
        blocked = client.post("/api/v1/webhook/jenkins/upload", headers=headers,
                              files={"spec_file": ("openapi.yaml", spec, "application/yaml")},
                              data={"target_url": "http://169.254.169.254"})
    assert blocked.status_code == 403


def test_junit_marks_execution_errors_and_escapes_control_characters():
    import xml.etree.ElementTree as ET
    from types import SimpleNamespace
    from app.reporters.junit import build_junit

    finding = SimpleNamespace(owasp_category="API8:2023 Security Misconfiguration", endpoint_method="POST",
                              endpoint_path="/x", severity="high", title="Bad\x00<script>", description="d",
                              remediation="r", confidence="high", cwe_id="CWE-89", is_false_positive=False)
    scan = SimpleNamespace(id="abcdef012345", config={"enabled_detectors": ["injection", "auth"]},
                           vulnerabilities=[finding], specification=None,
                           errors=["Injection Detector: ReadError contacting POST /x"], status="completed")
    root = ET.fromstring(build_junit(scan))
    assert root.get("errors") == "1" and root.get("failures") == "1"
    suites = {suite.get("name"): suite for suite in root}
    assert suites["API2:2023 auth"].find("testcase").get("name") == "no findings reported"
    assert "<script>" in suites["API8:2023 injection"].find("testcase/failure").get("message")
