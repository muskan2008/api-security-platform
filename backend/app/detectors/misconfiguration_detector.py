"""
Security Misconfiguration Detector
API8:2023 - Security Misconfiguration

Black-box checks of how the API is configured:
- CORS that trusts any origin (reflected origin, or wildcard with credentials)
- Missing security response headers
- Debug or configuration data in responses
(Verbose error messages are reported by the data exposure detector.)
"""
import re
from typing import List, Optional

import httpx

from .base import BaseDetector, DetectorResult, TestContext

PROBE_ORIGIN = "https://asp-cors-probe.invalid"

# JSON keys that only appear when debug or internal configuration data is returned.
_DEBUG_KEYS = re.compile(
    r'"(debug|debug_mode|secret_key|database_path|database_url|db_password|connection_string|'
    r'stack_trace|stacktrace|traceback|env_vars|environment_variables|internal_endpoints|config_file)"\s*:',
    re.IGNORECASE,
)


class MisconfigurationDetector(BaseDetector):
    """Detects CORS, security-header and debug/configuration misconfigurations."""

    def __init__(self):
        super().__init__(
            name="Misconfiguration Detector",
            owasp_category="API8:2023 Security Misconfiguration",
        )

    async def detect(self, context: TestContext) -> List[DetectorResult]:
        headers = self.auth_headers(context)
        headers["Origin"] = PROBE_ORIGIN
        try:
            # No body on purpose: configuration is visible on any response and nothing is modified.
            response = await self.make_request(
                method=context.method,
                url=self.build_url(context.base_url, context.endpoint_path),
                headers=headers,
            )
        except Exception:
            return []
        results = [
            self._check_cors(context, response),
            self._check_security_headers(context, response),
            self._check_debug_data(context, response),
        ]
        return [r for r in results if r]

    def _check_cors(self, context: TestContext, response: httpx.Response) -> Optional[DetectorResult]:
        allow_origin = response.headers.get("access-control-allow-origin")
        credentials = (response.headers.get("access-control-allow-credentials") or "").lower() == "true"
        if allow_origin == PROBE_ORIGIN:
            severity, title = ("high" if credentials else "medium"), "CORS Reflects Any Origin"
            detail = "echoes back an arbitrary Origin header"
        elif allow_origin == "*" and credentials:
            severity, title = "medium", "Permissive CORS: Wildcard Origin with Credentials"
            detail = "allows any origin ('*') and also sets Access-Control-Allow-Credentials: true"
        else:
            return None
        return self.create_result(
            severity=severity,
            title=title,
            description=(
                f"The endpoint {context.endpoint_path} {detail}. Malicious websites may be able to call "
                "the API from a victim's browser and read the responses."
            ),
            endpoint_path=context.endpoint_path,
            endpoint_method=context.method,
            evidence={
                "request_origin": PROBE_ORIGIN,
                "access_control_allow_origin": allow_origin,
                "access_control_allow_credentials": credentials,
            },
            remediation=(
                "Allow only an explicit list of trusted origins. Never reflect the request Origin, and never "
                "combine a wildcard origin with credentials."
            ),
            cwe_id="CWE-942",
            cvss_score="6.5" if severity == "medium" else "8.1",
        )

    def _check_security_headers(self, context: TestContext, response: httpx.Response) -> Optional[DetectorResult]:
        missing = []
        if (response.headers.get("x-content-type-options") or "").lower() != "nosniff":
            missing.append("X-Content-Type-Options: nosniff")
        if context.security and "no-store" not in (response.headers.get("cache-control") or "").lower():
            missing.append("Cache-Control: no-store (authenticated data)")
        if str(response.request.url).startswith("https://") and not response.headers.get("strict-transport-security"):
            missing.append("Strict-Transport-Security")
        if not missing:
            return None
        return self.create_result(
            severity="low",
            title="Missing Security Headers",
            description=f"Responses of {context.endpoint_path} do not set: {', '.join(missing)}.",
            endpoint_path=context.endpoint_path,
            endpoint_method=context.method,
            evidence={"missing_headers": missing, "status_code": response.status_code},
            remediation=(
                "Set X-Content-Type-Options: nosniff on all responses, Cache-Control: no-store on responses "
                "with user data, and Strict-Transport-Security on HTTPS APIs (e.g. in the gateway or middleware)."
            ),
            cwe_id="CWE-693",
            cvss_score="3.1",
            confidence="medium",
        )

    def _check_debug_data(self, context: TestContext, response: httpx.Response) -> Optional[DetectorResult]:
        if response.status_code >= 400:
            return None
        keys = sorted({m.group(1).lower() for m in _DEBUG_KEYS.finditer(response.text or "")})
        if not keys:
            return None
        return self.create_result(
            severity="high",
            title="Debug or Configuration Data Exposed",
            description=(
                f"The endpoint {context.endpoint_path} returns debug or internal configuration data "
                f"({', '.join(keys)}). Debug endpoints and settings must not be reachable in deployed APIs."
            ),
            endpoint_path=context.endpoint_path,
            endpoint_method=context.method,
            evidence={"debug_keys": keys, "status_code": response.status_code},
            remediation=(
                "Remove or disable debug endpoints and debug mode in deployed environments, and never return "
                "secrets, file paths or configuration in API responses."
            ),
            cwe_id="CWE-215",
            cvss_score="7.5",
        )
