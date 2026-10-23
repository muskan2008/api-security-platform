"""
Shared pytest fixtures.

Every test session uses a throw-away SQLite database and reports directory, and the
bundled vulnerable API is mounted in-process through httpx.ASGITransport, so the suite
needs no network access, containers or running servers.
"""
import importlib.util
import os
import sys
import tempfile

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
_TMP = tempfile.mkdtemp(prefix="asp-tests-")

os.environ.update(
    APP_ENV="test",
    DATABASE_URL=f"sqlite:///{_TMP}/test.db",
    REPORTS_DIR=os.path.join(_TMP, "reports"),
    SECRET_KEY="test-secret-key-for-pytest-only-0123456789",
    ALLOWED_TARGET_HOSTS="localhost,127.0.0.1,vuln.test",
    CI_API_KEYS="ci-test-key",
    WEBHOOK_SECRET="gh-test-secret",
    GITLAB_WEBHOOK_TOKEN="gl-test-token",
    DEFAULT_SCAN_TARGET_URL="http://vuln.test",
    DEFAULT_SCAN_SPEC_URL="http://vuln.test/openapi.yaml",
    RATE_LIMIT_TEST_REQUESTS="12",
    RATE_LIMIT_TEST_DELAY="0",
    VULN_DB_PATH=os.path.join(_TMP, "vulnerable.db"),
)
sys.path.insert(0, os.path.join(ROOT, "backend"))

import httpx  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

SPEC_PATH = os.path.join(ROOT, "vulnerable-api", "openapi.yaml")


def _load_vulnerable_app():
    spec = importlib.util.spec_from_file_location("vulnerable_api_app", os.path.join(ROOT, "vulnerable-api", "app.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.app


VULN_APP = _load_vulnerable_app()


def vuln_transport() -> httpx.ASGITransport:
    return httpx.ASGITransport(app=VULN_APP, client=("10.1.2.3", 4321))


@pytest.fixture(scope="session")
def spec_text() -> str:
    with open(SPEC_PATH, encoding="utf-8") as f:
        return f.read()


@pytest.fixture(autouse=True)
def _route_outbound_http_to_vulnerable_api(monkeypatch):
    """Scans started through the REST API use the in-process vulnerable API and spec URL."""
    from app.scanner import scanner as scanner_module
    from app.services import scan_service

    original_init = scanner_module.ScanConfig.__init__

    def init(self, *args, **kwargs):
        original_init(self, *args, **kwargs)
        if self.transport is None:
            self.transport = vuln_transport()

    monkeypatch.setattr(scanner_module.ScanConfig, "__init__", init)

    async def fake_fetch_spec(url, max_bytes):
        from app.core.security import validate_outbound_url

        validate_outbound_url(url, "spec")
        with open(SPEC_PATH, encoding="utf-8") as f:
            return f.read()

    monkeypatch.setattr(scan_service, "fetch_spec", fake_fetch_spec)

    async def no_callback(url, payload):
        return None

    monkeypatch.setattr(scan_service, "send_callback", no_callback)
    from app.auth import login_throttle

    login_throttle.reset()
    yield


@pytest.fixture(scope="session")
def client():
    from app.main import app

    with TestClient(app) as c:
        yield c


_counter = {"n": 0}


def register(client, email=None, password="Passw0rd!x"):
    _counter["n"] += 1
    email = email or f"user{_counter['n']}@example.com"
    r = client.post("/api/v1/auth/register", json={"email": email, "password": password, "full_name": "Test User"})
    assert r.status_code == 201, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}, email


@pytest.fixture
def auth_headers(client):
    headers, _ = register(client)
    return headers
