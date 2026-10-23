"""
Injection Detector
API8:2023 - Security Misconfiguration (Injection vulnerabilities)

Detects injection vulnerabilities including:
- SQL Injection
- NoSQL Injection
- Command Injection
- LDAP Injection
"""
import re
from typing import List, Dict, Any, Optional
from .base import BaseDetector, DetectorResult, TestContext


class InjectionDetector(BaseDetector):
    """
    Detects various injection vulnerabilities.

    Uses safe, non-destructive payloads to detect injection points.
    """

    def __init__(self):
        super().__init__(
            name="Injection Detector",
            owasp_category="API8:2023 Security Misconfiguration"
        )
        # SQL injection test payloads (safe, detection-only)
        self.sql_payloads = [
            "' OR '1'='1",
            "' OR '1'='1' --",
            "1' OR '1'='1",
            "admin'--",
            "1; SELECT * FROM users--",
            "' UNION SELECT NULL--",
            "1 AND 1=1",
            "1 AND 1=2",
        ]
        # NoSQL injection payloads
        self.nosql_payloads = [
            '{"$gt": ""}',
            '{"$ne": null}',
            '{"$where": "1==1"}',
            "'; return true; var dummy='",
        ]
        # Command injection payloads (safe)
        self.command_payloads = [
            "; echo $((48271*3))",
            "| echo $((48271*3))",
            "`echo $((48271*3))`",
            "$(echo $((48271*3)))",
            "&& echo $((48271*3))",
        ]
        # SQL error patterns that indicate vulnerability
        self.sql_error_patterns = [
            r'sql syntax',
            r'mysql',
            r'postgresql',
            r'sqlite',
            r'ora-\d+',
            r'sql server',
            r'syntax error',
            r'unclosed quotation',
            r'unterminated string',
            r'query failed',
            r'database error',
        ]

    async def detect(self, context: TestContext) -> List[DetectorResult]:
        """
        Run injection detection tests.

        Tests:
        1. SQL injection
        2. NoSQL injection
        3. Command injection
        """
        results = []

        # Get injectable parameters
        injectable_params = self._get_injectable_params(context)

        if not injectable_params:
            return results

        # Test SQL injection
        sql_results = await self._test_sql_injection(context, injectable_params)
        results.extend(sql_results)

        # Test NoSQL injection
        nosql_results = await self._test_nosql_injection(context, injectable_params)
        results.extend(nosql_results)

        # Test command injection
        cmd_results = await self._test_command_injection(context, injectable_params)
        results.extend(cmd_results)

        return results

    def _get_injectable_params(self, context: TestContext) -> List[Dict]:
        """Identify parameters that could be injectable."""
        injectable = []

        # Check query/path parameters
        for param in context.parameters:
            if param.get('location') in ['query', 'path']:
                injectable.append({
                    'name': param.get('name'),
                    'location': param.get('location'),
                    'type': param.get('param_type', 'string')
                })

        # Check request body for injectable fields
        if context.request_body:
            schema = context.request_body.get('schema', {})
            properties = schema.get('properties', {})
            for field_name, field_schema in properties.items():
                if field_schema.get('type') in ['string', 'integer', 'number']:
                    injectable.append({
                        'name': field_name,
                        'location': 'body',
                        'type': field_schema.get('type', 'string')
                    })

        return injectable

    async def _test_sql_injection(
        self,
        context: TestContext,
        params: List[Dict]
    ) -> List[DetectorResult]:
        """Test for SQL injection vulnerabilities."""
        results = []

        for param in params:
            for payload in self.sql_payloads[:3]:  # Test with first 3 payloads
                try:
                    # Build request with payload
                    url = self.build_url(context.base_url, context.endpoint_path)

                    headers = dict(context.headers)
                    if context.auth_token:
                        headers["Authorization"] = f"Bearer {context.auth_token}"

                    query_params = {}
                    body_data = {}

                    if param['location'] == 'query':
                        query_params[param['name']] = payload
                    elif param['location'] == 'body':
                        body_data = self._body_with(context, param['name'], payload)

                    response = await self.make_request(
                        method=context.method,
                        url=url,
                        headers=headers,
                        params=query_params if query_params else None,
                        json_data=body_data if body_data else None
                    )

                    # Analyze response for SQL injection indicators
                    vulnerability = self._analyze_sql_response(
                        response.text,
                        response.status_code,
                        payload,
                        await self._baseline(context, param),
                        response,
                    )

                    if vulnerability:
                        results.append(self.create_result(
                            severity="critical",
                            title=f"SQL Injection in '{param['name']}'",
                            description=(
                                f"The parameter '{param['name']}' at {context.endpoint_path} "
                                f"appears vulnerable to SQL injection. {vulnerability['reason']}"
                            ),
                            endpoint_path=context.endpoint_path,
                            endpoint_method=context.method,
                            evidence={
                                "parameter": param['name'],
                                "payload": payload,
                                "response_status": response.status_code,
                                "vulnerability_type": vulnerability['type'],
                                "response_preview": response.text[:300]
                            },
                            remediation=(
                                "Use parameterized queries or prepared statements. Never "
                                "concatenate user input directly into SQL queries. Use an "
                                "ORM or query builder that handles escaping. Implement "
                                "input validation and sanitization."
                            ),
                            cwe_id="CWE-89",
                            cvss_score="9.8"
                        ))
                        break  # One finding per parameter is sufficient

                except Exception:
                    continue

        return results

    async def _test_nosql_injection(
        self,
        context: TestContext,
        params: List[Dict]
    ) -> List[DetectorResult]:
        """Test for NoSQL injection vulnerabilities."""
        results = []

        for param in params:
            if param['location'] != 'body':
                continue

            for payload in self.nosql_payloads:
                try:
                    url = self.build_url(context.base_url, context.endpoint_path)

                    headers = dict(context.headers)
                    headers["Content-Type"] = "application/json"
                    if context.auth_token:
                        headers["Authorization"] = f"Bearer {context.auth_token}"

                    # For NoSQL, we try sending the payload as the field value
                    body_data = self._body_with(context, param['name'], payload)

                    response = await self.make_request(
                        method="POST",
                        url=url,
                        headers=headers,
                        json_data=body_data
                    )

                    # Check for NoSQL injection indicators
                    if self._is_nosql_vulnerable(response, await self._baseline(context, param, method="POST")):
                        results.append(self.create_result(
                            severity="critical",
                            title=f"NoSQL Injection in '{param['name']}'",
                            description=(
                                f"The parameter '{param['name']}' may be vulnerable "
                                "to NoSQL injection. The server processed the "
                                "injection payload without proper sanitization."
                            ),
                            endpoint_path=context.endpoint_path,
                            endpoint_method="POST",
                            evidence={
                                "parameter": param['name'],
                                "payload": payload,
                                "response_status": response.status_code
                            },
                            remediation=(
                                "Sanitize and validate all user input. Use ODM/ORM "
                                "libraries that handle injection prevention. Avoid "
                                "using operators like $where that execute JavaScript. "
                                "Implement strict type checking."
                            ),
                            cwe_id="CWE-943",
                            cvss_score="9.1"
                        ))
                        break

                except Exception:
                    continue

        return results

    async def _test_command_injection(
        self,
        context: TestContext,
        params: List[Dict]
    ) -> List[DetectorResult]:
        """Test for command injection vulnerabilities."""
        results = []

        for param in params:
            for payload in self.command_payloads[:2]:  # Limited testing
                try:
                    url = self.build_url(context.base_url, context.endpoint_path)

                    headers = dict(context.headers)
                    if context.auth_token:
                        headers["Authorization"] = f"Bearer {context.auth_token}"

                    query_params = {}
                    body_data = {}

                    if param['location'] == 'query':
                        query_params[param['name']] = payload
                    elif param['location'] == 'body':
                        body_data = self._body_with(context, param['name'], payload)

                    response = await self.make_request(
                        method=context.method,
                        url=url,
                        headers=headers,
                        params=query_params if query_params else None,
                        json_data=body_data if body_data else None
                    )

                    # Check for command injection indicators
                    if self._is_command_injection_vulnerable(response, payload):
                        results.append(self.create_result(
                            severity="critical",
                            title=f"Command Injection in '{param['name']}'",
                            description=(
                                f"The parameter '{param['name']}' may be vulnerable "
                                "to OS command injection. User input appears to be "
                                "passed to system commands."
                            ),
                            endpoint_path=context.endpoint_path,
                            endpoint_method=context.method,
                            evidence={
                                "parameter": param['name'],
                                "payload": payload,
                                "response_status": response.status_code
                            },
                            remediation=(
                                "Never pass user input directly to system commands. "
                                "Use language-specific APIs instead of shell commands. "
                                "If shell commands are necessary, use strict whitelisting "
                                "and escape all user input."
                            ),
                            cwe_id="CWE-78",
                            cvss_score="9.8"
                        ))
                        break

                except Exception:
                    continue

        return results

    # ----------------------------------------------------------------- helpers

    BENIGN_VALUE = "sample"

    def _body_with(self, context: TestContext, field: str, value: Any) -> Dict[str, Any]:
        """Build a complete, schema-shaped JSON body with one field replaced by the payload,
        so probes are not rejected by request validation before reaching the handler."""
        body: Dict[str, Any] = {}
        schema = (context.request_body or {}).get("schema", {}) or {}
        for name, prop in (schema.get("properties") or {}).items():
            prop = prop or {}
            if "example" in prop:
                body[name] = prop["example"]
            elif prop.get("type") in ("integer", "number"):
                body[name] = 1
            elif prop.get("type") == "boolean":
                body[name] = True
            else:
                body[name] = self.BENIGN_VALUE
        body[field] = value
        return body

    async def _baseline(self, context: TestContext, param: Dict, method: Optional[str] = None):
        """Response for a benign value of the same parameter (cached per parameter)."""
        cache = self.__dict__.setdefault("_baseline_cache", {})
        key = (context.endpoint_path, context.method, param["name"], param["location"], method)
        if key in cache:
            return cache[key]
        headers = dict(context.headers)
        if context.auth_token:
            headers["Authorization"] = f"Bearer {context.auth_token}"
        params = {param["name"]: self.BENIGN_VALUE} if param["location"] == "query" else None
        body = self._body_with(context, param["name"], self.BENIGN_VALUE) if param["location"] == "body" else None
        try:
            resp = await self.make_request(
                method=method or context.method,
                url=self.build_url(context.base_url, context.endpoint_path),
                headers=headers, params=params, json_data=body,
            )
        except Exception:
            resp = None
        cache[key] = resp
        return resp

    @staticmethod
    def _result_size(response) -> int:
        try:
            data = response.json()
        except Exception:
            return len(response.content or b"")
        if isinstance(data, list):
            return len(data)
        if isinstance(data, dict):
            lists = [v for v in data.values() if isinstance(v, list)]
            return sum(len(v) for v in lists) if lists else len(data)
        return 1

    def _analyze_sql_response(
        self,
        response_text: str,
        status_code: int,
        payload: str,
        baseline=None,
        response=None,
    ) -> Optional[Dict]:
        """Analyze response for SQL injection indicators (error-based or boolean-based)."""
        response_lower = response_text.lower()
        baseline_lower = (baseline.text.lower() if baseline is not None else "")

        for pattern in self.sql_error_patterns:
            if re.search(pattern, response_lower, re.IGNORECASE) and not re.search(pattern, baseline_lower, re.IGNORECASE):
                return {"type": "error_based", "reason": "SQL error message detected in response."}

        if "1'='1" in payload and status_code == 200 and baseline is not None and response is not None:
            if baseline.status_code >= 400 or self._result_size(response) > self._result_size(baseline):
                return {
                    "type": "boolean_based",
                    "reason": "An always-true condition returned more data than a benign value.",
                }
        return None

    def _is_nosql_vulnerable(self, response, baseline=None) -> bool:
        """Operator payload returned data where a benign value did not (or returned more)."""
        if response.status_code != 200 or baseline is None:
            return False
        if baseline.status_code >= 400:
            return True
        return self._result_size(response) > self._result_size(baseline)

    def _is_command_injection_vulnerable(self, response, payload: str) -> bool:
        """The arithmetic marker (48271*3) only appears if a shell evaluated the payload."""
        text = response.text.replace(payload, "")
        if "144813" in text:
            return True
        return "command not found" in text.lower()
