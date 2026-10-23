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

        return results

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
