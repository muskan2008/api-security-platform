"""Jenkins integration: the pipeline's API Security Scan stage contract and CI report downloads."""
import time
import xml.etree.ElementTree as ET

from .conftest import SPEC_PATH

KEY = {"X-API-Key": "ci-test-key"}


def test_jenkins_stage_flow_upload_yaml_poll_and_get_urls(client, monkeypatch):
    """Same calls as the Jenkinsfile: upload YAML, poll status, read result, download JUnit + reports."""
    from app.core.config import settings

    monkeypatch.setattr(settings, "PUBLIC_BASE_URL", "https://security.example.test")
    with open(SPEC_PATH, "rb") as spec:
        queued = client.post("/api/v1/webhook/jenkins/upload", headers=KEY,
                             files={"spec_file": ("openapi.yaml", spec, "application/yaml")},
                             data={"target_url": "http://vuln.test", "fail_on_severity": "high",
                                   "job_name": "developer-api-project", "build_number": "17"})
    assert queued.status_code == 202
    links = queued.json()["links"]
    scan_id = queued.json()["scan_id"]
    base = "https://security.example.test"
    assert links["dashboard"] == f"{base}/?scan={scan_id}"
    assert links["test_results"] == f"{base}/api/v1/webhook/report/{scan_id}/junit"
    # The pipeline only sends its API key to links on the platform itself.
    for name in ("status", "result", "test_results", "report_html", "report_pdf"):
        assert links[name].startswith(base + "/")

    def path(url):
        return url.removeprefix(base)

    for _ in range(100):
        status = client.get(path(links["status"]), headers=KEY).json()["status"]
        if status in ("completed", "failed"):
            break
        time.sleep(0.05)
    result = client.get(path(links["result"]), headers=KEY).json()
    assert result["status"] == "completed" and result["results"]["errors"] == []
    assert result["gate"]["threshold"] == "high" and result["gate"]["passed"] is False
    assert result["gate"]["blocking_findings"] > 0  # the sample API is intentionally vulnerable
    assert result["links"]["dashboard"] == links["dashboard"]
    assert result["source_metadata"]["job_name"] == "developer-api-project"

    suites = ET.fromstring(client.get(path(links["test_results"]), headers=KEY).content)
    from app.scanner.scanner import ALL_DETECTORS

    assert int(suites.get("tests")) == len(ALL_DETECTORS) * 10  # every endpoint x every detector
    assert int(suites.get("failures")) > 0 and int(suites.get("errors")) == 0
    failing = {(case.get("classname"), case.get("name"))
               for case in suites.iter("testcase") if case.find("failure") is not None}
    assert ("api-security.injection", "POST /api/search") in failing
    # Injection and misconfiguration share API8 but are reported as separate suites.
    assert ("api-security.misconfig", "GET /api/debug") in failing
    assert ("api-security.injection", "GET /api/debug") not in failing
    assert all(not name.startswith(("GET /api/secure", "POST /api/secure")) for _, name in failing)
    assert client.get(path(links["report_pdf"]), headers=KEY).content.startswith(b"%PDF")


def test_ci_reports_require_key_and_download_all_formats(client):
    payload = {"target_url": "http://vuln.test", "spec_url": "http://vuln.test/openapi.yaml",
               "detectors": ["injection"], "fail_on_severity": "critical"}
    response = client.post("/api/v1/webhook/jenkins", headers=KEY, json=payload)
    assert response.status_code == 202
    scan_id = response.json()["scan_id"]
    for format_, magic in (("json", b"{"), ("html", b"<!DOCTYPE"), ("pdf", b"%PDF"), ("junit", b"<?xml")):
        url = f"/api/v1/webhook/report/{scan_id}/{format_}"
        assert client.get(url).status_code == 401
        assert client.get(url, headers={"X-API-Key": "wrong"}).status_code == 401
        response = client.get(url, headers=KEY)
        assert response.status_code == 200 and response.content.startswith(magic)
    assert client.get(f"/api/v1/webhook/report/{scan_id}/exe", headers=KEY).status_code == 400
    assert client.get("/api/v1/webhook/report/not-found/json", headers=KEY).status_code == 404


def test_jenkins_invalid_gate_rejected_before_queue(client):
    response = client.post("/api/v1/webhook/jenkins", headers=KEY, json={
        "target_url": "http://vuln.test", "spec_url": "http://vuln.test/openapi.yaml",
        "fail_on_severity": "ignore-everything",
    })
    assert response.status_code == 400


def test_jenkins_upload_rejects_bad_yaml_and_requires_key(client):
    files = {"spec_file": ("openapi.yaml", b"hello: world", "application/yaml")}
    data = {"target_url": "http://vuln.test"}
    assert client.post("/api/v1/webhook/jenkins/upload", files=files, data=data).status_code == 401
    response = client.post("/api/v1/webhook/jenkins/upload", headers=KEY, files=files, data=data)
    assert response.status_code == 400 and "Invalid specification" in response.json()["detail"]
    with open(SPEC_PATH, "rb") as spec:
        blocked = client.post("/api/v1/webhook/jenkins/upload", headers=KEY,
                              files={"spec_file": ("openapi.yaml", spec, "application/yaml")},
                              data={"target_url": "http://169.254.169.254"})
    assert blocked.status_code == 403


def test_junit_marks_execution_errors_and_escapes_control_characters():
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
