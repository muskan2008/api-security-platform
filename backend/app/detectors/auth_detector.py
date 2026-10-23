"""
Broken Authentication Detector
API2:2023 - Broken Authentication

Detects authentication mechanism weaknesses including:
- Missing authentication
- Weak token validation
- JWT vulnerabilities
"""
import base64
import json
from typing import List, Dict, Any, Optional
from .base import BaseDetector, DetectorResult, TestContext


class AuthenticationDetector(BaseDetector):
    """
    Detects Broken Authentication vulnerabilities.

    Tests authentication mechanisms for common weaknesses.
    """

    def __init__(self):
        super().__init__(
            name="Authentication Detector",
            owasp_category="API2:2023 Broken Authentication"
        )
        # Common weak/test credentials
        self.weak_credentials = [
            {"username": "admin", "password": "admin"},
            {"username": "admin", "password": "password"},
            {"username": "test", "password": "test"},
            {"username": "user", "password": "user123"},
            {"username": "admin", "password": "123456"},
        ]
        # JWT manipulation test tokens
        self.test_tokens = [
            "",  # Empty token
            "invalid",  # Invalid format
            "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.",  # alg:none
        ]

    async def detect(self, context: TestContext) -> List[DetectorResult]:
        """
        Run authentication detection tests.

        Tests:
        1. Missing authentication on protected endpoints
        2. Invalid/malformed token acceptance
        3. JWT algorithm manipulation
        4. Weak credentials (if login endpoint detected)
        """
        results = []

        # Login endpoints: test weak credentials regardless of other results
        if self._is_login_endpoint(context.endpoint_path):
            results.extend(await self._test_weak_credentials(context))

        # Test 1: Missing authentication
        missing_auth_result = await self._test_missing_authentication(context)
        if missing_auth_result:
            # The endpoint is public: token-validation and header-bypass probes
            # would only restate the same issue, so they are skipped.
            results.append(missing_auth_result)
            return results

        # Test 2: Invalid token acceptance
        results.extend(await self._test_invalid_tokens(context))

        # Test 3: Authentication bypass via spoofable headers
        bypass_result = await self._test_auth_bypass_headers(context)
        if bypass_result:
            results.append(bypass_result)

        return results

    async def _test_missing_authentication(
        self,
        context: TestContext
    ) -> Optional[DetectorResult]:
        """Test if endpoint requires authentication."""
        try:
            url = self.build_url(context.base_url, context.endpoint_path)

            # Request without any auth headers
            headers = {
                "Content-Type": "application/json",
                "Accept": "application/json"
            }

            response = await self.make_request(
                method=context.method,
                url=url,
                headers=headers
            )

            # If we get a success response without auth, it's a finding
            if response.status_code in [200, 201, 204]:
                declared = bool(context.security)
                return self.create_result(
                    severity="high" if declared else "medium",
                    confidence="high" if declared else "low",
                    title="Endpoint Accessible Without Authentication",
                    description=(
                        f"The endpoint {context.endpoint_path} can be accessed without "
                        "any authentication. If this endpoint handles sensitive data or "
                        "operations, this represents a significant security risk."
                    ),
                    endpoint_path=context.endpoint_path,
                    endpoint_method=context.method,
                    evidence={
                        "request_url": url,
                        "response_status": response.status_code,
                        "authenticated": False
                    },
                    remediation=(
                        "Implement authentication requirements for all sensitive endpoints. "
                        "Use industry-standard authentication mechanisms such as OAuth 2.0 "
                        "or JWT tokens. Ensure authentication is validated server-side."
                    ),
                    cwe_id="CWE-306",
                    cvss_score="7.5"
                )
        except Exception:
            pass
        return None

    async def _test_invalid_tokens(
        self,
        context: TestContext
    ) -> List[DetectorResult]:
        """Test if API accepts invalid/malformed tokens."""
        results = []

        for token in self.test_tokens:
            try:
                url = self.build_url(context.base_url, context.endpoint_path)

                headers = {
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "Authorization": f"Bearer {token}" if token else ""
                }

                response = await self.make_request(
                    method=context.method,
                    url=url,
                    headers=headers
                )

                # Check for JWT none algorithm vulnerability
                if "none" in token.lower() and response.status_code in [200, 201]:
                    results.append(self.create_result(
                        severity="critical",
                        title="JWT Algorithm None Vulnerability",
                        description=(
                            f"The endpoint {context.endpoint_path} accepts JWT tokens "
                            "with 'alg: none'. This allows attackers to forge valid tokens "
                            "without knowing the secret key."
                        ),
                        endpoint_path=context.endpoint_path,
                        endpoint_method=context.method,
                        evidence={
                            "test_token": token[:50] + "..." if len(token) > 50 else token,
                            "response_status": response.status_code,
                            "vulnerability_type": "JWT_ALG_NONE"
                        },
                        remediation=(
                            "Always validate the JWT algorithm server-side. Reject tokens "
                            "with 'alg: none' or unexpected algorithms. Use a whitelist of "
                            "accepted algorithms (e.g., RS256, HS256)."
                        ),
                        cwe_id="CWE-347",
                        cvss_score="9.8"
                    ))

                # Check if empty/invalid token is accepted (reported once per endpoint)
                elif (not token or token == "invalid") and response.status_code in [200, 201] \
                        and not any(r.title == "Invalid Authentication Token Accepted" for r in results):
                    results.append(self.create_result(
                        severity="critical",
                        title="Invalid Authentication Token Accepted",
                        description=(
                            f"The endpoint {context.endpoint_path} accepts invalid or "
                            "empty authentication tokens. This indicates broken "
                            "authentication validation."
                        ),
                        endpoint_path=context.endpoint_path,
                        endpoint_method=context.method,
                        evidence={
                            "test_token": repr(token),
                            "response_status": response.status_code,
                            "vulnerability_type": "INVALID_TOKEN_ACCEPTED"
                        },
                        remediation=(
                            "Implement proper token validation. Verify token signature, "
                            "expiration, issuer, and audience claims. Reject all invalid "
                            "or malformed tokens with 401 Unauthorized."
                        ),
                        cwe_id="CWE-287",
                        cvss_score="9.1"
                    ))

            except Exception:
                continue

        return results

    async def _test_auth_bypass_headers(
        self,
        context: TestContext
    ) -> Optional[DetectorResult]:
        """Test for authentication bypass via special headers."""
        bypass_headers = [
            {"X-Forwarded-For": "127.0.0.1"},
            {"X-Real-IP": "127.0.0.1"},
            {"X-Original-URL": "/admin"},
            {"X-Custom-IP-Authorization": "127.0.0.1"},
            {"X-Originating-IP": "127.0.0.1"},
        ]

        try:
            url = self.build_url(context.base_url, context.endpoint_path)

            for bypass_header in bypass_headers:
                headers = {
                    "Content-Type": "application/json",
                    **bypass_header
                }

                response = await self.make_request(
                    method=context.method,
                    url=url,
                    headers=headers
                )

                if response.status_code in [200, 201]:
                    return self.create_result(
                        severity="high",
                        title="Authentication Bypass via Headers",
                        description=(
                            f"The endpoint {context.endpoint_path} may be bypassed "
                            f"using the header: {list(bypass_header.keys())[0]}. "
                            "This could allow unauthorized access."
                        ),
                        endpoint_path=context.endpoint_path,
                        endpoint_method=context.method,
                        evidence={
                            "bypass_header": bypass_header,
                            "response_status": response.status_code
                        },
                        remediation=(
                            "Do not trust client-provided headers for authentication "
                            "decisions. Always validate authentication tokens properly "
                            "and ignore potentially spoofed headers like X-Forwarded-For."
                        ),
                        cwe_id="CWE-290",
                        cvss_score="8.1"
                    )
        except Exception:
            pass
        return None

    async def _test_weak_credentials(
        self,
        context: TestContext
    ) -> List[DetectorResult]:
        """Test login endpoints for weak credentials."""
        results = []

        for creds in self.weak_credentials:
            try:
                url = self.build_url(context.base_url, context.endpoint_path)

                response = await self.make_request(
                    method="POST",
                    url=url,
                    headers={"Content-Type": "application/json"},
                    json_data=creds
                )

                # Check if login succeeded with weak credentials
                if response.status_code == 200:
                    try:
                        data = response.json()
                        # Look for token in response
                        if any(k in str(data).lower() for k in ['token', 'jwt', 'access']):
                            results.append(self.create_result(
                                severity="critical",
                                title="Weak Credentials Accepted",
                                description=(
                                    f"The login endpoint accepts weak credentials: "
                                    f"username='{creds['username']}'. This allows "
                                    "attackers to easily gain access."
                                ),
                                endpoint_path=context.endpoint_path,
                                endpoint_method="POST",
                                evidence={
                                    "username": creds["username"],
                                    "password": "***REDACTED***",
                                    "response_status": response.status_code
                                },
                                remediation=(
                                    "Enforce strong password policies. Require minimum "
                                    "length, complexity, and prohibit common passwords. "
                                    "Implement account lockout after failed attempts."
                                ),
                                cwe_id="CWE-521",
                                cvss_score="7.5"
                            ))
                            break
                    except Exception:
                        pass
            except Exception:
                continue

        return results

    def _is_login_endpoint(self, path: str) -> bool:
        """Check if the endpoint appears to be a login endpoint."""
        login_patterns = [
            '/login', '/signin', '/auth', '/authenticate',
            '/token', '/oauth', '/session'
        ]
        path_lower = path.lower()
        return any(pattern in path_lower for pattern in login_patterns)
