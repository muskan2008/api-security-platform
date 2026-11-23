"""API3 mass assignment, API4 page/request size limits and API8 misconfiguration checks."""
import asyncio

import httpx

from .conftest import vuln_transport


def _scan(spec_text, detectors):
    from app.scanner.scanner import ScanConfig, SecurityScanner

    config = ScanConfig(target_url="http://vuln.test", transport=vuln_transport(), enabled_detectors=detectors,
                        auth_token="token_1_admin", auth_token_secondary="token_2_john")
    return asyncio.run(SecurityScanner().scan(spec_text, config))


def _titles(result, method, path):
    return {v.title for v in result.vulnerabilities if v.endpoint_method == method and v.endpoint_path == path}


async def _get_user_1():
    async with httpx.AsyncClient(transport=vuln_transport(), base_url="http://vuln.test") as c:
        r = await c.get("/api/users/1", headers={"Authorization": "Bearer token_1_admin"})
        return r.json()


def test_mass_assignment_detected_and_original_values_restored(spec_text):
    before = asyncio.run(_get_user_1())
    result = _scan(spec_text, ["data_exposure"])

    hits = [v for v in result.vulnerabilities if v.cwe_id == "CWE-915"]
    assert [(v.endpoint_method, v.endpoint_path) for v in hits] == [("PUT", "/api/users/{user_id}")]
    assert "role" in hits[0].evidence["undeclared_fields_accepted"] and hits[0].evidence["original_values_restored"]
    after = asyncio.run(_get_user_1())
    assert (after["role"], after["salary"]) == (before["role"], before["salary"])


def test_page_size_and_request_size_limits(spec_text):
    result = _scan(spec_text, ["rate_limit"])

    assert "No Maximum Page Size" in _titles(result, "GET", "/api/users")
    assert "No Request Size Limit" in _titles(result, "PUT", "/api/users/{user_id}")
    assert not _titles(result, "GET", "/api/secure/orders/{order_id}")


def test_misconfiguration_cors_and_debug_but_secure_endpoint_clean(spec_text):
    result = _scan(spec_text, ["misconfig"])

    assert {v.owasp_category.split(" ")[0] for v in result.vulnerabilities} == {"API8:2023"}
    debug = _titles(result, "GET", "/api/debug")
    assert any("CORS" in t for t in debug) and any("Debug" in t for t in debug)
    assert not _titles(result, "GET", "/api/secure/orders/{order_id}")
