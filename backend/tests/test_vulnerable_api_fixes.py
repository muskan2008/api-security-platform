"""FIXED_VULNERABILITIES on the demo API: remediated endpoints stop producing those findings."""
import asyncio
import importlib.util
import os

import httpx

from .conftest import ROOT, vuln_transport


def _scan(spec_text, app):
    from app.scanner.scanner import ScanConfig, SecurityScanner

    transport = httpx.ASGITransport(app=app, client=("10.1.2.3", 4321))
    config = ScanConfig(target_url="http://vuln.test", transport=transport,
                        enabled_detectors=["bola", "data_exposure", "injection"])
    return asyncio.run(SecurityScanner().scan(spec_text, config))


def _findings(result):
    return {(v.detector_name, v.endpoint_method, v.endpoint_path) for v in result.vulnerabilities}


def test_fixed_mode_removes_injection_exposure_and_bola(spec_text, monkeypatch):
    monkeypatch.setenv("FIXED_VULNERABILITIES", "all")
    spec = importlib.util.spec_from_file_location("vulnerable_api_fixed", os.path.join(ROOT, "vulnerable-api", "app.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    before = _findings(_scan(spec_text, vuln_transport().app))
    after = _findings(_scan(spec_text, module.app))

    fixed_paths = {"/api/search", "/api/auth/login", "/api/users/{user_id}", "/api/orders/{order_id}"}
    assert any(path in fixed_paths for _, _, path in before)
    assert not [f for f in after if f[2] in fixed_paths], after
    assert len(after) < len(before)
