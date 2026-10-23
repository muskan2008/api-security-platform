"""Unit tests: parser, security helpers, detectors (against the in-process vulnerable API), reporters."""
import asyncio
import json
import os

import pytest

from app.core import security
from app.core.config import settings
from app.parsers import OpenAPIParser
from app.reporters import ReportGenerator
from app.scanner import ScanConfig, SecurityScanner

from .conftest import vuln_transport

SWAGGER2 = """
swagger: "2.0"
info: {title: Petstore, version: "1.0"}
host: localhost:9000
basePath: /v1
schemes: [http]
securityDefinitions:
  api_key: {type: apiKey, in: header, name: X-API-Key}
paths:
  /pets/{petId}:
    parameters:
      - {name: petId, in: path, required: true, type: integer}
    get:
      operationId: getPet
      responses: {"200": {description: ok}}
  /pets:
    post:
      parameters:
        - {name: body, in: body, required: true, schema: {type: object, properties: {name: {type: string}}}}
      responses: {"201": {description: created}}
"""


# ---------------------------------------------------------------- parser

def test_parse_openapi3(spec_text):
    parsed = OpenAPIParser().parse(spec_text)
    assert parsed.format == "openapi3"
    assert parsed.base_url == "http://localhost:8001"
    paths = {(e.method, e.path) for e in parsed.endpoints}
    assert ("GET", "/api/users/{user_id}") in paths
    assert ("POST", "/api/search") in paths
    assert "bearerAuth" in parsed.security_schemes
    search = next(e for e in parsed.endpoints if e.path == "/api/search")
    assert "query" in search.request_body["schema"]["properties"]


def test_parse_swagger2_with_path_level_params_and_body():
    parsed = OpenAPIParser().parse(SWAGGER2)
    assert parsed.format == "swagger2"
    assert parsed.base_url == "http://localhost:9000/v1"
    get_pet = next(e for e in parsed.endpoints if e.method == "GET")
    assert [p.name for p in get_pet.parameters] == ["petId"]
    post = next(e for e in parsed.endpoints if e.method == "POST")
    assert post.request_body["schema"]["properties"]["name"]["type"] == "string"


def test_parse_json_and_invalid():
    doc = {"openapi": "3.0.0", "info": {"title": "x", "version": "1"}, "paths": {"/a": {"get": {"responses": {}}}}}
    assert len(OpenAPIParser().parse(json.dumps(doc)).endpoints) == 1
    with pytest.raises(ValueError):
        OpenAPIParser().parse('{"hello": "world"}')


def test_resolve_reference(spec_text):
    parser = OpenAPIParser()
    parser.parse(spec_text)
    assert "ssn" in parser.resolve_reference("#/components/schemas/UserDetail")["properties"]
    assert parser.resolve_reference("#/does/not/exist") == {}


# ---------------------------------------------------------------- security helpers

@pytest.mark.parametrize("url,ok", [
    ("http://localhost:8001", True),
    ("http://vuln.test/api", True),
    ("https://evil.example.com", False),
    ("http://169.254.169.254/latest/meta-data", False),
    ("file:///etc/passwd", False),
    ("not a url", False),
])
def test_target_allow_list(url, ok):
    if ok:
        assert security.validate_outbound_url(url) == url
    else:
        with pytest.raises(security.TargetNotAllowedError):
            security.validate_outbound_url(url)


def test_wildcard_allow_list(monkeypatch):
    monkeypatch.setattr(settings, "ALLOWED_TARGET_HOSTS", "*.corp.example")
    assert security.host_is_allowed("api.corp.example")
    assert not security.host_is_allowed("corp.example.evil.com")


def test_redaction():
    text = '{"username": "bob", "password": "hunter2", "ssn": "123-45-6789", "api_key": "sk_live_x"}'
    out = security.redact_text(text)
    assert "hunter2" not in out and "123-45-6789" not in out and "sk_live_x" not in out
    assert '"username": "bob"' in out
    ev = security.redact_evidence({"headers": {"Authorization": "Bearer abc.def"}, "card": "4111 1111 1111 1111", "long": "x" * 2000})
    assert "abc.def" not in json.dumps(ev)
    assert "4111" not in ev["card"]
    assert ev["long"].endswith("[truncated]")


def test_password_policy_and_hashing():
    assert security.validate_password_policy("x")
    assert security.validate_password_policy("onlyletters")
    assert security.validate_password_policy("Passw0rd!") is None
    hashed = security.hash_password("Passw0rd!")
    assert security.verify_password("Passw0rd!", hashed)
    assert not security.verify_password("wrong", hashed)


def test_jwt_roundtrip_and_tamper():
    token = security.create_access_token("a@b.com", 7)
    assert security.decode_access_token(token)["uid"] == 7
    assert security.decode_access_token(token[:-2] + "xx") is None
    import jwt
    forged = jwt.encode({"sub": "a@b.com", "uid": 7, "exp": 9999999999}, "wrong-key-of-sufficient-length-0123456789", algorithm="HS256")
    assert security.decode_access_token(forged) is None


# ---------------------------------------------------------------- scanner + detectors

def _scan(spec_text, **kw):
    cfg = ScanConfig(target_url="http://vuln.test", transport=vuln_transport(), **kw)
    return asyncio.run(SecurityScanner().scan(spec_text, cfg))


def _keys(result):
    return {(v.owasp_category.split(" ")[0], v.endpoint_method, v.endpoint_path) for v in result.vulnerabilities}


def test_full_scan_detects_each_category(spec_text):
    result = _scan(spec_text)
    assert result.status == "completed", result.errors
    assert result.errors == []
    keys = _keys(result)
    assert ("API1:2023", "GET", "/api/users/{user_id}") in keys
    assert ("API2:2023", "GET", "/api/users") in keys
    assert ("API3:2023", "GET", "/api/users/{user_id}") in keys
    assert ("API4:2023", "GET", "/api/status") in keys
    assert ("API8:2023", "POST", "/api/search") in keys
    assert ("API8:2023", "POST", "/api/auth/login") in keys
    # total_tests counts real HTTP probes, not endpoints
    assert result.total_tests > result.total_endpoints * 5


def test_secure_control_endpoint_has_no_findings(spec_text):
    for kw in ({}, {"auth_token": "token_1_admin", "auth_token_secondary": "token_2_john"}):
        result = _scan(spec_text, **kw)
        secure = [v for v in result.vulnerabilities if v.endpoint_path.startswith("/api/secure/")]
        assert secure == [], [(v.owasp_category, v.title) for v in secure]


def test_cross_user_bola_with_two_identities(spec_text):
    result = _scan(spec_text, auth_token="token_1_admin", auth_token_secondary="token_2_john")
    titles = {(v.endpoint_path, v.title) for v in result.vulnerabilities}
    assert ("/api/users/{user_id}", "Cross-User Object Access (BOLA)") in titles
    assert ("/api/orders/{order_id}", "Cross-User Object Access (BOLA)") in titles


def test_scan_is_deterministic(spec_text):
    a = [(v.endpoint_path, v.title) for v in _scan(spec_text).vulnerabilities]
    b = [(v.endpoint_path, v.title) for v in _scan(spec_text).vulnerabilities]
    assert a == b


def test_enabled_detectors_respected(spec_text):
    result = _scan(spec_text, enabled_detectors=["injection"])
    assert {v.owasp_category.split(" ")[0] for v in result.vulnerabilities} == {"API8:2023"}


def test_evidence_is_redacted(spec_text):
    result = _scan(spec_text, enabled_detectors=["data_exposure", "bola"])
    dumped = json.dumps([v.evidence for v in result.vulnerabilities])
    assert "123-45-6789" not in dumped
    assert "4111111111111111" not in dumped
    assert "sk_live_abc123xyz789" not in dumped


def test_unreachable_target_reports_errors(spec_text):
    import httpx

    def refuse(request):
        raise httpx.ConnectError("connection refused", request=request)

    cfg = ScanConfig(target_url="http://127.0.0.1:9", enabled_detectors=["auth"], timeout=2,
                     transport=httpx.MockTransport(refuse))
    result = asyncio.run(SecurityScanner().scan(spec_text, cfg))
    assert result.status == "completed"
    assert result.vulnerability_count == 0
    assert any("ConnectError" in e or "contacting" in e for e in result.errors)


def test_invalid_spec_marks_failed():
    result = asyncio.run(SecurityScanner().scan("not: [valid", ScanConfig(target_url="http://vuln.test")))
    assert result.status == "failed"
    assert result.errors


# ---------------------------------------------------------------- reporters

def test_reports_all_formats_and_html_escaping(spec_text, tmp_path):
    result = _scan(spec_text, enabled_detectors=["injection", "data_exposure"])
    result.vulnerabilities[0].title = "<script>alert(1)</script>"
    paths = ReportGenerator(output_dir=str(tmp_path)).generate_all(result)
    assert set(paths) == {"json", "html", "pdf"}
    html = open(paths["html"], encoding="utf-8").read()
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html
    assert "<details" in html and 'href="#coverage"' in html
    data = json.load(open(paths["json"], encoding="utf-8"))
    assert data["summary"]["total_vulnerabilities"] == result.vulnerability_count
    assert {c["id"] for c in data["owasp_coverage"]} >= {"API1:2023", "API8:2023"}
    with open(paths["pdf"], "rb") as f:
        assert f.read(4) == b"%PDF"
    assert os.path.getsize(paths["pdf"]) > 2000


def test_pdf_generation_failure_is_not_a_partial_success(spec_text, tmp_path, monkeypatch):
    reporter = ReportGenerator(output_dir=str(tmp_path))

    def fail_pdf(*args, **kwargs):
        raise OSError("report disk unavailable")

    monkeypatch.setattr(reporter, "generate_pdf", fail_pdf)
    with pytest.raises(OSError, match="report disk unavailable"):
        reporter.generate_all(_scan(spec_text, enabled_detectors=["injection"]))


def test_login_sql_errors_preserve_injection_and_next_request():
    import httpx

    async def exercise():
        async with httpx.AsyncClient(transport=vuln_transport(), base_url="http://vuln.test") as client:
            error = await client.post("/api/auth/login", json={"username": "'; SELECT 1; --", "password": "x"})
            assert error.status_code == 500
            assert "SQLite error" in error.json()["detail"]
            injected = await client.post("/api/auth/login", json={"username": "' OR 1=1 --", "password": "x"})
            assert injected.status_code == 200
            normal = await client.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
            assert normal.status_code == 200

    asyncio.run(exercise())


def test_invalid_seed_configuration_logs_without_secrets(monkeypatch, caplog):
    from app.main import app, lifespan

    monkeypatch.setattr(settings, "SEED_ADMIN_EMAIL", "not-an-email")
    monkeypatch.setattr(settings, "SEED_ADMIN_PASSWORD", "seed-secret-123")

    async def start():
        async with lifespan(app):
            pass

    asyncio.run(start())
    assert "Invalid bootstrap admin configuration" in caplog.text
    assert "seed-secret-123" not in caplog.text


def test_seed_database_errors_stop_startup(monkeypatch):
    from app import main
    from sqlalchemy.exc import OperationalError

    def fail_seed(db):
        raise OperationalError("SELECT", {}, RuntimeError("database unavailable"))

    monkeypatch.setattr(main, "seed_admin_user", fail_seed)

    async def start():
        async with main.lifespan(main.app):
            pass

    with pytest.raises(OperationalError):
        asyncio.run(start())
