"""
BOLA (Broken Object Level Authorization) Detector
API1:2023 - Broken Object Level Authorization

Detects when an API allows access to objects that should be restricted
based on user authorization context.
"""
import re
from typing import List, Dict, Any, Optional
from .base import BaseDetector, DetectorResult, TestContext


class BOLADetector(BaseDetector):
    """
    Detects Broken Object Level Authorization vulnerabilities.

    Tests whether an authenticated user can access resources
    belonging to other users by manipulating object IDs.
    """

    def __init__(self):
        super().__init__(
            name="BOLA Detector",
            owasp_category="API1:2023 Broken Object Level Authorization"
        )
        # Common patterns for object identifiers in paths
        self.id_patterns = [
            r'\{(\w*id)\}',
            r'\{(\w*Id)\}',
            r'\{(\w*ID)\}',
            r'\{(user\w*)\}',
            r'\{(account\w*)\}',
            r'\{(order\w*)\}',
            r'\{(profile\w*)\}',
        ]
        # Test ID values to use for BOLA testing
        self.test_ids = ["1", "2", "999", "admin", "0", "-1", "test"]

    async def detect(self, context: TestContext) -> List[DetectorResult]:
        """
        Run BOLA detection tests.

        Tests:
        1. Access with different user's ID
        2. Access without authentication
        3. ID enumeration
        """
        results = []

        # Check if path contains object identifiers
        id_params = self._find_id_parameters(context.endpoint_path)
        if not id_params:
            return results

        # Test 1: Access without authentication token
        result = await self._test_unauthenticated_access(context, id_params)
        if result:
            results.append(result)

        if context.auth_token_secondary:
            # Two test identities available: the cross-user test is authoritative
            # (identity B requesting identity A's object).
            cross_user_result = await self._test_cross_user_access(context, id_params)
            if cross_user_result:
                results.append(cross_user_result)
        else:
            # Single identity: fall back to an ID-manipulation heuristic (medium confidence,
            # since the object may legitimately belong to the caller).
            results.extend(await self._test_id_manipulation(context, id_params))

        return results

    def _find_id_parameters(self, path: str) -> List[str]:
        """Find potential object ID parameters in the path."""
        id_params = []
        for pattern in self.id_patterns:
            matches = re.findall(pattern, path, re.IGNORECASE)
            id_params.extend(matches)

        # Also check for generic path parameters
        generic_params = re.findall(r'\{(\w+)\}', path)
        for param in generic_params:
            if any(kw in param.lower() for kw in ['id', 'user', 'account', 'order']):
                if param not in id_params:
                    id_params.append(param)

        return id_params

    async def _test_unauthenticated_access(self, context: TestContext, id_params: List[str]) -> Optional[DetectorResult]:
        """Test if endpoint allows unauthenticated access to protected resources."""
        try:
            # Build URL with a test ID
            test_url = self.build_url(
                context.base_url,
                context.endpoint_path,
                {p: "1" for p in id_params}
            )

            # Make request without auth
            headers = {k: v for k, v in context.headers.items() if 'auth' not in k.lower()}

            response = await self.make_request(
                method=context.method,
                url=test_url,
                headers=headers
            )

            # Check if access was granted without authentication
            if response.status_code == 200:
                return self.create_result(
                    severity="high",
                    title="Unauthenticated Access to Protected Resource",
                    description=(
                        f"The endpoint {context.endpoint_path} allows access to "
                        "protected resources without authentication. This could "
                        "allow attackers to access sensitive data."
                    ),
                    endpoint_path=context.endpoint_path,
                    endpoint_method=context.method,
                    evidence={
                        "request_url": test_url,
                        "request_method": context.method,
                        "response_status": response.status_code,
                        "response_preview": response.text[:500] if response.text else ""
                    },
                    remediation=(
                        "Implement proper authentication checks before allowing "
                        "access to protected resources. Verify user identity and "
                        "ensure the authentication token is valid and not expired."
                    ),
                    cwe_id="CWE-306",
                    cvss_score="7.5"
                )
        except Exception:
            pass
        return None

    async def _test_id_manipulation(
        self,
        context: TestContext,
        id_params: List[str]
    ) -> List[DetectorResult]:
        """Test for IDOR by manipulating object IDs."""
        results = []

        for test_id in self.test_ids:
            try:
                # Build path params dict
                path_params = {param: test_id for param in id_params}

                test_url = self.build_url(
                    context.base_url,
                    context.endpoint_path,
                    path_params
                )

                headers = dict(context.headers)
                if context.auth_token:
                    headers["Authorization"] = f"Bearer {context.auth_token}"

                response = await self.make_request(
                    method=context.method,
                    url=test_url,
                    headers=headers
                )

                # Analyze response for potential BOLA
                if self._is_potential_bola(response, test_id):
                    results.append(self.create_result(
                        severity="critical",
                        title="Potential BOLA - Object ID Manipulation",
                        description=(
                            f"The endpoint {context.endpoint_path} may be vulnerable "
                            f"to Broken Object Level Authorization. Successfully accessed "
                            f"resource with ID '{test_id}' which may belong to another user."
                        ),
                        endpoint_path=context.endpoint_path,
                        endpoint_method=context.method,
                        evidence={
                            "test_id": test_id,
                            "request_url": test_url,
                            "response_status": response.status_code,
                            "response_preview": response.text[:500] if response.text else ""
                        },
                        remediation=(
                            "Implement object-level authorization checks. Before returning "
                            "any object, verify that the authenticated user has permission "
                            "to access that specific object. Use user context from the "
                            "authentication token to validate ownership."
                        ),
                        cwe_id="CWE-639",
                        cvss_score="8.6",
                        confidence="medium",
                    ))
                    break  # One finding per endpoint is sufficient

            except Exception:
                continue

        return results

    async def _test_cross_user_access(self, context: TestContext, id_params: List[str]) -> Optional[DetectorResult]:
        """Test accessing User A's resources with User B's token."""
        try:
            test_url = self.build_url(
                context.base_url,
                context.endpoint_path,
                {p: "1" for p in id_params}  # User A's object
            )

            # Use User B's token
            headers = dict(context.headers)
            headers["Authorization"] = f"Bearer {context.auth_token_secondary}"

            response = await self.make_request(
                method=context.method,
                url=test_url,
                headers=headers
            )

            if response.status_code == 200:
                return self.create_result(
                    severity="critical",
                    title="Cross-User Object Access (BOLA)",
                    description=(
                        f"User B can access User A's resources at {context.endpoint_path}. "
                        "The API does not properly validate object ownership."
                    ),
                    endpoint_path=context.endpoint_path,
                    endpoint_method=context.method,
                    evidence={
                        "request_url": test_url,
                        "access_type": "cross-user",
                        "response_status": response.status_code
                    },
                    remediation=(
                        "Implement per-object authorization checks. Validate that the "
                        "authenticated user owns or has explicit permission to access "
                        "the requested object before returning data."
                    ),
                    cwe_id="CWE-639",
                    cvss_score="9.1"
                )
        except Exception:
            pass
        return None

    def _is_potential_bola(self, response, test_id: str) -> bool:
        """Analyze response to determine if BOLA is likely."""
        # Success responses might indicate BOLA
        if response.status_code == 200:
            return True

        # Some APIs return 201 for successful resource creation
        if response.status_code == 201:
            return True

        # Check if response contains actual data (not just error)
        if response.status_code < 400:
            try:
                data = response.json()
                # If we got actual data back, it might be BOLA
                if isinstance(data, dict) and len(data) > 0:
                    return True
                if isinstance(data, list) and len(data) > 0:
                    return True
            except Exception:
                pass

        return False
