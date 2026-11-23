"""
Excessive Data Exposure Detector
API3:2023 - Broken Object Property Level Authorization

Detects when API responses contain more data than necessary,
potentially exposing sensitive information.
"""
import re
from typing import List, Dict, Any, Optional
from .base import BaseDetector, DetectorResult, TestContext


class DataExposureDetector(BaseDetector):
    """
    Detects Excessive Data Exposure vulnerabilities.

    Analyzes API responses for sensitive data that shouldn't be exposed.
    """

    def __init__(self):
        super().__init__(
            name="Data Exposure Detector",
            owasp_category="API3:2023 Broken Object Property Level Authorization"
        )
        # Patterns for sensitive data fields
        self.sensitive_fields = {
            "high": [
                r'password',
                r'passwd',
                r'secret',
                r'api[_-]?key',
                r'apikey',
                r'private[_-]?key',
                r'access[_-]?token',
                r'refresh[_-]?token',
                r'auth[_-]?token',
                r'credit[_-]?card',
                r'card[_-]?number',
                r'cvv',
                r'ssn',
                r'social[_-]?security',
            ],
            "medium": [
                r'email',
                r'phone',
                r'address',
                r'date[_-]?of[_-]?birth',
                r'dob',
                r'birth[_-]?date',
                r'salary',
                r'income',
                r'bank[_-]?account',
                r'routing[_-]?number',
            ],
            "low": [
                r'internal[_-]?id',
                r'user[_-]?id',
                r'session[_-]?id',
                r'ip[_-]?address',
                r'created[_-]?at',
                r'updated[_-]?at',
                r'deleted[_-]?at',
                r'is[_-]?admin',
                r'role',
                r'permissions',
            ]
        }
        # Patterns for sensitive data values
        self.sensitive_patterns = {
            "credit_card": r'\b(?:\d{4}[-\s]?){3}\d{4}\b',
            "ssn": r'\b\d{3}-\d{2}-\d{4}\b',
            "email": r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
            "phone": r'\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b',
            "api_key": r'\b[A-Za-z0-9]{32,}\b',
            "jwt": r'eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*',
        }

    async def detect(self, context: TestContext) -> List[DetectorResult]:
        """
        Run data exposure detection tests.

        Tests:
        1. Scan response for sensitive field names
        2. Scan response for sensitive data patterns
        3. Check for verbose error messages
        """
        results = []

        try:
            url = self.build_url(context.base_url, context.endpoint_path)

            headers = dict(context.headers)
            if context.auth_token:
                headers["Authorization"] = f"Bearer {context.auth_token}"

            response = await self.make_request(
                method=context.method,
                url=url,
                headers=headers
            )

            if response.status_code < 400:
                # Test 1: Check for sensitive fields in response
                field_results = self._check_sensitive_fields(
                    response.text,
                    context.endpoint_path,
                    context.method
                )
                results.extend(field_results)

                # Test 2: Check for sensitive data patterns
                pattern_results = self._check_sensitive_patterns(
                    response.text,
                    context.endpoint_path,
                    context.method
                )
                results.extend(pattern_results)

            # Test 3: Check for verbose error messages
            error_result = await self._check_verbose_errors(context)
            if error_result:
                results.append(error_result)

        except Exception:
            pass

        # Test 4: Mass assignment (writing properties the client must not control)
        try:
            mass_result = await self._check_mass_assignment(context)
            if mass_result:
                results.append(mass_result)
        except Exception:
            pass

        return results

    # Privileged properties a client should never be able to set, with probe values.
    PRIVILEGED_FIELDS = {
        "role": "admin", "is_admin": True, "isAdmin": True, "admin": True, "is_verified": True,
        "verified": True, "balance": 999999, "credits": 999999, "account_type": "premium",
    }

    async def _read_object(self, url: str, headers: Dict[str, str]) -> Optional[Dict[str, Any]]:
        try:
            response = await self.make_request(method="GET", url=url, headers=headers)
            data = response.json() if response.status_code == 200 else None
        except Exception:
            return None
        return data if isinstance(data, dict) else None

    async def _check_mass_assignment(self, context: TestContext) -> Optional[DetectorResult]:
        """Send undeclared privileged properties in an update and read the object back.

        Only runs for PUT/PATCH operations whose object can be read with GET on the same URL,
        so the original values are known and restored afterwards.
        """
        if context.method.upper() not in ("PUT", "PATCH") or not context.request_body:
            return None
        url = self.build_url(context.base_url, context.endpoint_path)
        headers = self.auth_headers(context)
        before = await self._read_object(url, headers)
        if before is None:
            return None
        declared = set(((context.request_body.get("schema") or {}).get("properties") or {}).keys())
        probe: Dict[str, Any] = {}
        for name, value in self.PRIVILEGED_FIELDS.items():
            if name in declared:
                continue
            if before.get(name) == value:
                if isinstance(value, bool):
                    continue  # already at the privileged value: nothing to prove
                value = "superuser" if isinstance(value, str) else value + 1
            probe[name] = value
        current = {k: before[k] for k in declared if k in before}
        response = await self.make_request(
            method=context.method, url=url, headers=headers, json_data={**current, **probe}
        )
        if response.status_code >= 400:
            return None
        after = await self._read_object(url, headers)
        if after is None:
            try:
                after = response.json()
            except Exception:
                after = {}
            after = after if isinstance(after, dict) else {}
        changed = sorted(k for k, v in probe.items() if after.get(k) == v and before.get(k) != v)
        if not changed:
            return None
        restore = {k: before[k] for k in changed if k in before}
        restored = False
        if restore:
            try:
                undo = await self.make_request(method=context.method, url=url, headers=headers,
                                               json_data={**current, **restore})
                restored = undo.status_code < 400
            except Exception:
                restored = False
        return self.create_result(
            severity="high",
            title="Mass Assignment of Privileged Properties",
            description=(
                f"{context.method} {context.endpoint_path} saved properties that are not part of its "
                f"documented request body: {', '.join(changed)}. A client can change protected values such "
                "as its own role or balance."
            ),
            endpoint_path=context.endpoint_path,
            endpoint_method=context.method,
            evidence={
                "undeclared_fields_accepted": changed,
                "declared_fields": sorted(declared),
                "values_before": {k: before.get(k) for k in changed},
                "values_sent": {k: probe[k] for k in changed},
                "original_values_restored": restored,
            },
            remediation=(
                "Bind request bodies to an explicit allow-list of writable properties (a dedicated input "
                "model) and ignore or reject everything else. Never copy client input directly into stored "
                "objects; set privileged properties such as role or balance only in server-side logic."
            ),
            cwe_id="CWE-915",
            cvss_score="8.1",
        )

    def _check_sensitive_fields(
        self,
        response_text: str,
        endpoint_path: str,
        method: str
    ) -> List[DetectorResult]:
        """Check response for sensitive field names."""
        results = []
        found_fields = {"high": [], "medium": [], "low": []}

        response_lower = response_text.lower()

        for severity, patterns in self.sensitive_fields.items():
            for pattern in patterns:
                if re.search(pattern, response_lower):
                    # Try to find the actual field name
                    match = re.search(rf'"({pattern})"', response_lower)
                    if match:
                        found_fields[severity].append(match.group(1))
                    else:
                        found_fields[severity].append(pattern)

        # Create findings for each severity level
        if found_fields["high"]:
            results.append(self.create_result(
                severity="high",
                title="Highly Sensitive Data Exposure",
                description=(
                    f"The endpoint {endpoint_path} exposes highly sensitive "
                    f"fields in the response: {', '.join(found_fields['high'][:5])}. "
                    "This data should never be exposed in API responses."
                ),
                endpoint_path=endpoint_path,
                endpoint_method=method,
                evidence={
                    "sensitive_fields": found_fields["high"][:10],
                    "field_count": len(found_fields["high"]),
                    "response_preview": response_text[:200]
                },
                remediation=(
                    "Implement response filtering to exclude sensitive fields. "
                    "Use DTOs (Data Transfer Objects) to control exactly what data "
                    "is included in API responses. Never expose passwords, tokens, "
                    "or other credentials."
                ),
                cwe_id="CWE-200",
                cvss_score="7.5"
            ))

        if found_fields["medium"]:
            results.append(self.create_result(
                severity="medium",
                title="Personal Data Exposure",
                description=(
                    f"The endpoint {endpoint_path} exposes personal/sensitive "
                    f"fields: {', '.join(found_fields['medium'][:5])}. "
                    "Consider if all these fields are necessary."
                ),
                endpoint_path=endpoint_path,
                endpoint_method=method,
                evidence={
                    "sensitive_fields": found_fields["medium"][:10],
                    "field_count": len(found_fields["medium"])
                },
                remediation=(
                    "Apply data minimization principles. Only return fields that "
                    "are necessary for the client. Consider GDPR and other privacy "
                    "regulations when exposing personal data."
                ),
                cwe_id="CWE-359",
                cvss_score="5.3"
            ))

        return results

    def _check_sensitive_patterns(
        self,
        response_text: str,
        endpoint_path: str,
        method: str
    ) -> List[DetectorResult]:
        """Check response for sensitive data patterns."""
        results = []
        found_patterns = []

        for pattern_name, pattern in self.sensitive_patterns.items():
            matches = re.findall(pattern, response_text)
            if matches:
                # Redact the actual values for evidence
                redacted = [self._redact_value(m, pattern_name) for m in matches[:3]]
                found_patterns.append({
                    "type": pattern_name,
                    "count": len(matches),
                    "samples": redacted
                })

        if found_patterns:
            # Determine severity based on what was found
            high_severity_types = ['credit_card', 'ssn', 'api_key', 'jwt']
            severity = "high" if any(
                p['type'] in high_severity_types for p in found_patterns
            ) else "medium"

            results.append(self.create_result(
                severity=severity,
                title="Sensitive Data Pattern Detected",
                description=(
                    f"The endpoint {endpoint_path} response contains data matching "
                    f"sensitive patterns: {', '.join(p['type'] for p in found_patterns)}. "
                    "This may indicate excessive data exposure."
                ),
                endpoint_path=endpoint_path,
                endpoint_method=method,
                evidence={
                    "patterns_found": found_patterns
                },
                remediation=(
                    "Review the API response to ensure only necessary data is returned. "
                    "Mask or exclude sensitive information such as credit card numbers, "
                    "SSNs, and API keys. Implement proper data classification."
                ),
                cwe_id="CWE-200",
                cvss_score="6.5" if severity == "medium" else "7.5"
            ))

        return results

    async def _check_verbose_errors(
        self,
        context: TestContext
    ) -> Optional[DetectorResult]:
        """Check if error responses contain verbose information."""
        try:
            # Make request with invalid data to trigger error
            url = self.build_url(context.base_url, context.endpoint_path)

            headers = dict(context.headers)
            if context.auth_token:
                headers["Authorization"] = f"Bearer {context.auth_token}"

            response = await self.make_request(
                method=context.method,
                url=url + "/nonexistent-resource-12345",
                headers=headers
            )

            if response.status_code >= 400:
                # Check for verbose error information
                verbose_indicators = [
                    'stack trace', 'traceback', 'exception',
                    'sql', 'query', 'database', 'connection',
                    'file path', '/var/', '/home/', '/usr/',
                    'line number', 'at line', 'debug',
                    'internal server', 'syntax error'
                ]

                response_lower = response.text.lower()
                found_indicators = [
                    ind for ind in verbose_indicators
                    if ind in response_lower
                ]

                if found_indicators:
                    return self.create_result(
                        severity="medium",
                        title="Verbose Error Messages",
                        description=(
                            f"The endpoint {context.endpoint_path} returns verbose "
                            f"error information that may help attackers: "
                            f"{', '.join(found_indicators[:5])}"
                        ),
                        endpoint_path=context.endpoint_path,
                        endpoint_method=context.method,
                        evidence={
                            "verbose_indicators": found_indicators,
                            "response_preview": response.text[:300]
                        },
                        remediation=(
                            "Implement generic error messages for production. Log detailed "
                            "errors server-side but return only user-friendly messages to "
                            "clients. Avoid exposing stack traces, file paths, or SQL queries."
                        ),
                        cwe_id="CWE-209",
                        cvss_score="5.3"
                    )
        except Exception:
            pass
        return None

    def _redact_value(self, value: str, pattern_type: str) -> str:
        """Redact sensitive values for safe logging."""
        if pattern_type == "credit_card":
            return value[:4] + "****" + value[-4:]
        elif pattern_type == "ssn":
            return "***-**-" + value[-4:]
        elif pattern_type == "email":
            parts = value.split("@")
            return parts[0][:2] + "***@" + parts[1] if len(parts) == 2 else "***"
        elif pattern_type == "phone":
            return "***-***-" + value[-4:]
        else:
            return value[:4] + "***" + value[-4:] if len(value) > 8 else "***"
