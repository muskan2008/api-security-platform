"""
Rate Limiting Detector
API4:2023 - Unrestricted Resource Consumption

Detects lack of rate limiting which could lead to:
- Denial of Service (DoS)
- Brute force attacks
- Resource exhaustion
"""
import asyncio
import time
from typing import List, Dict, Any, Optional
from ..core.outbound import ResponseLimitExceeded
from .base import BaseDetector, DetectorResult, TestContext


class RateLimitDetector(BaseDetector):
    """
    Detects missing or inadequate rate limiting.

    Performs controlled request bursts to test for rate limiting.
    """

    def __init__(self, burst_size: int = 20, burst_delay: float = 0.1):
        super().__init__(
            name="Rate Limit Detector",
            owasp_category="API4:2023 Unrestricted Resource Consumption"
        )
        self.burst_size = burst_size
        self.burst_delay = burst_delay

    async def detect(self, context: TestContext) -> List[DetectorResult]:
        """
        Run rate limiting detection tests.

        Tests:
        1. Burst request test
        2. Check for rate limit headers
        3. Resource exhaustion indicators
        """
        results = []

        # Test 1: Burst request test
        burst_result = await self._test_rate_limiting(context)
        if burst_result:
            results.append(burst_result)

        # Test 2: Check for rate limit headers
        header_result = await self._check_rate_limit_headers(context)
        if header_result:
            results.append(header_result)

        # Test 3: Maximum page size for list operations
        page_result = await self._check_page_size(context)
        if page_result:
            results.append(page_result)

        # Test 4: Maximum request body size
        size_result = await self._check_request_size(context)
        if size_result:
            results.append(size_result)

        return results

    PAGE_SIZE_PARAMS = {"limit", "size", "page_size", "pagesize", "per_page", "perpage", "count",
                        "max", "top", "take", "max_results", "maxresults"}
    LARGE_PAGE = 100000
    LARGE_BODY_BYTES = 1024 * 1024

    async def _check_page_size(self, context: TestContext) -> Optional[DetectorResult]:
        """A page-size parameter must have an upper bound (e.g. ?limit=100000 should be rejected or capped)."""
        if context.method.upper() != "GET":
            return None
        names = [p.get("name") for p in context.parameters
                 if p.get("location") == "query" and str(p.get("name", "")).lower() in self.PAGE_SIZE_PARAMS]
        for name in names:
            try:
                response = await self.make_request(
                    method="GET", url=self.build_url(context.base_url, context.endpoint_path),
                    headers=self.auth_headers(context), params={name: self.LARGE_PAGE},
                )
            except Exception:
                continue
            if 200 <= response.status_code < 300:
                return self.create_result(
                    severity="medium",
                    title="No Maximum Page Size",
                    description=(
                        f"{context.endpoint_path} accepted {name}={self.LARGE_PAGE}. Without an upper bound, "
                        "a single request can make the API load and return huge result sets."
                    ),
                    endpoint_path=context.endpoint_path,
                    endpoint_method=context.method,
                    evidence={"parameter": name, "requested_value": self.LARGE_PAGE,
                              "status_code": response.status_code},
                    remediation=(
                        f"Validate '{name}' with a maximum (e.g. 100) and reject or cap larger values; "
                        "use pagination for large result sets."
                    ),
                    cwe_id="CWE-770",
                    cvss_score="5.3",
                    confidence="medium",
                )
        return None

    async def _check_request_size(self, context: TestContext) -> Optional[DetectorResult]:
        """The API should reject very large request bodies (HTTP 413) before processing them."""
        if context.method.upper() not in ("POST", "PUT", "PATCH") or not context.request_body:
            return None
        # Only an unknown padding property: valid handlers ignore it, so no data is changed.
        body = {"asp_padding": "A" * self.LARGE_BODY_BYTES}
        try:
            response = await self.make_request(
                method=context.method, url=self.build_url(context.base_url, context.endpoint_path),
                headers=self.auth_headers(context), json_data=body,
                unreported_errors=(ResponseLimitExceeded,),
            )
            status = response.status_code
        except ConnectionError as e:
            # An oversized reply means the server parsed the body and echoed it back.
            if not isinstance(e.__cause__, ResponseLimitExceeded):
                return None
            status = "response larger than the scanner limit (body echoed)"
        # 2xx = processed; 422 = the whole body was parsed before validation failed.
        if isinstance(status, str) or status < 400 or status == 422:
            return self.create_result(
                severity="medium",
                title="No Request Size Limit",
                description=(
                    f"{context.method} {context.endpoint_path} read and processed a 1 MiB request body "
                    f"({status if isinstance(status, str) else f'HTTP {status}'}) instead of rejecting it. Large bodies can exhaust memory "
                    "and CPU."
                ),
                endpoint_path=context.endpoint_path,
                endpoint_method=context.method,
                evidence={"payload_bytes": self.LARGE_BODY_BYTES, "status_code": status},
                remediation=(
                    "Limit the request body size in the web server, gateway or framework (e.g. 100 KB for JSON) "
                    "and return 413 Payload Too Large for bigger requests."
                ),
                cwe_id="CWE-770",
                cvss_score="5.3",
                confidence="medium",
            )
        return None

    async def _test_rate_limiting(
        self,
        context: TestContext
    ) -> Optional[DetectorResult]:
        """Test if rate limiting is enforced."""
        url = self.build_url(context.base_url, context.endpoint_path)

        headers = dict(context.headers)
        if context.auth_token:
            headers["Authorization"] = f"Bearer {context.auth_token}"

        # Track responses
        responses = []
        rate_limited = False
        start_time = time.time()

        # Send burst of requests
        for i in range(self.burst_size):
            try:
                response = await self.make_request(
                    method=context.method,
                    url=url,
                    headers=headers
                )
                responses.append({
                    "status": response.status_code,
                    "time": time.time() - start_time
                })

                # Check if rate limited
                if response.status_code == 429:
                    rate_limited = True
                    break

                # Small delay between requests
                await asyncio.sleep(self.burst_delay)

            except Exception as e:
                responses.append({
                    "status": "error",
                    "error": str(e),
                    "time": time.time() - start_time
                })

        elapsed_time = time.time() - start_time

        # Analyze results
        success_count = sum(1 for r in responses if r.get("status") == 200)
        error_count = sum(1 for r in responses if r.get("status") == "error")
        rate_limit_count = sum(1 for r in responses if r.get("status") == 429)

        # If all requests succeeded without rate limiting, it's a finding
        if success_count == self.burst_size and not rate_limited:
            return self.create_result(
                severity="high",
                title="Missing Rate Limiting",
                description=(
                    f"The endpoint {context.endpoint_path} does not implement "
                    f"rate limiting. Successfully sent {self.burst_size} requests "
                    f"in {elapsed_time:.2f} seconds without being throttled. "
                    "This could allow DoS attacks or brute-force attempts."
                ),
                endpoint_path=context.endpoint_path,
                endpoint_method=context.method,
                evidence={
                    "requests_sent": self.burst_size,
                    "successful_requests": success_count,
                    "rate_limited_requests": rate_limit_count,
                    "elapsed_time_seconds": round(elapsed_time, 2),
                    "requests_per_second": round(success_count / elapsed_time, 2)
                },
                remediation=(
                    "Implement rate limiting to protect against abuse. Consider:\n"
                    "- Request rate limits per IP/user (e.g., 100 requests/minute)\n"
                    "- Implement exponential backoff for repeated requests\n"
                    "- Use rate limiting middleware or API gateway features\n"
                    "- Return 429 Too Many Requests with Retry-After header"
                ),
                cwe_id="CWE-770",
                cvss_score="7.5"
            )

        # If rate limiting kicked in but very late
        elif rate_limited and success_count > 10:
            return self.create_result(
                severity="medium",
                title="Weak Rate Limiting",
                description=(
                    f"The endpoint {context.endpoint_path} has rate limiting, "
                    f"but it allows {success_count} requests before triggering. "
                    "Consider implementing stricter limits."
                ),
                endpoint_path=context.endpoint_path,
                endpoint_method=context.method,
                evidence={
                    "requests_before_limit": success_count,
                    "elapsed_time_seconds": round(elapsed_time, 2)
                },
                remediation=(
                    "Strengthen rate limiting thresholds. For sensitive endpoints "
                    "like login or password reset, consider stricter limits "
                    "(e.g., 5-10 requests per minute)."
                ),
                cwe_id="CWE-770",
                cvss_score="5.3"
            )

        return None

    async def _check_rate_limit_headers(
        self,
        context: TestContext
    ) -> Optional[DetectorResult]:
        """Check if API returns rate limit headers."""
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

            # Check for standard rate limit headers
            rate_limit_headers = [
                'x-ratelimit-limit',
                'x-ratelimit-remaining',
                'x-ratelimit-reset',
                'x-rate-limit-limit',
                'x-rate-limit-remaining',
                'ratelimit-limit',
                'ratelimit-remaining',
                'retry-after'
            ]

            found_headers = {
                h: response.headers.get(h)
                for h in rate_limit_headers
                if response.headers.get(h)
            }

            if not found_headers:
                return self.create_result(
                    severity="low",
                    title="Missing Rate Limit Headers",
                    description=(
                        f"The endpoint {context.endpoint_path} does not return "
                        "rate limit headers. While this doesn't confirm missing "
                        "rate limiting, it's a best practice to inform clients "
                        "of their rate limit status."
                    ),
                    endpoint_path=context.endpoint_path,
                    endpoint_method=context.method,
                    evidence={
                        "checked_headers": rate_limit_headers,
                        "found_headers": {}
                    },
                    remediation=(
                        "Include rate limit headers in API responses:\n"
                        "- X-RateLimit-Limit: Maximum requests allowed\n"
                        "- X-RateLimit-Remaining: Requests remaining\n"
                        "- X-RateLimit-Reset: Time when limit resets"
                    ),
                    cwe_id="CWE-770",
                    cvss_score="3.7",
                    confidence="low"
                )

        except Exception:
            pass
        return None
