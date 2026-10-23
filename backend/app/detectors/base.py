"""
Base detector class for security testing.
All specific detectors inherit from this base class.
"""
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Dict, List, Any, Optional
from datetime import datetime
import httpx

from ..core.security import redact_evidence
from ..core.outbound import outbound_client
from ..core.config import settings


@dataclass
class DetectorResult:
    """Represents a vulnerability finding from a detector."""
    detector_name: str
    owasp_category: str
    severity: str  # critical, high, medium, low, info
    title: str
    description: str
    endpoint_path: str
    endpoint_method: str
    evidence: Dict[str, Any]
    remediation: str
    cwe_id: Optional[str] = None
    cvss_score: Optional[str] = None
    is_vulnerable: bool = True
    confidence: str = "high"  # high, medium, low
    detected_at: datetime = field(default_factory=datetime.utcnow)


@dataclass
class TestContext:
    """Context for test execution."""
    base_url: str
    endpoint_path: str
    method: str
    parameters: List[Dict]
    request_body: Optional[Dict]
    headers: Dict[str, str] = field(default_factory=dict)
    auth_token: Optional[str] = None
    auth_token_secondary: Optional[str] = None  # For BOLA tests
    timeout: int = 30
    # Security requirements declared in the spec for this operation ([] = public)
    security: Optional[List[Dict]] = None


class BaseDetector(ABC):
    """
    Abstract base class for security detectors.

    Each detector implements specific OWASP API Security checks.
    """

    DEFAULT_PATH_VALUE = "1"

    def __init__(self, name: str, owasp_category: str):
        self.name = name
        self.owasp_category = owasp_category
        self.results: List[DetectorResult] = []
        self.client: Optional[httpx.AsyncClient] = None
        self.timeout: float = 30.0
        self.verify_tls: bool = True
        # Optional custom transport (used by unit tests to mock HTTP traffic)
        self.transport: Optional[httpx.AsyncBaseTransport] = None
        # Number of HTTP probes sent; used for the scan's "tests executed" metric
        self.request_count: int = 0
        # Transport-level failures (connection refused, timeouts) surfaced in scan errors
        self.errors: List[str] = []

    def configure(self, timeout: float, verify_tls: bool, transport=None) -> "BaseDetector":
        self.timeout = timeout
        self.verify_tls = verify_tls
        self.transport = transport
        return self

    def _new_client(self) -> httpx.AsyncClient:
        return outbound_client(timeout=self.timeout, verify=self.verify_tls, transport=self.transport)

    async def __aenter__(self):
        """Async context manager entry."""
        self.client = self._new_client()
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Async context manager exit."""
        if self.client:
            await self.client.aclose()
            self.client = None

    @abstractmethod
    async def detect(self, context: TestContext) -> List[DetectorResult]:
        """
        Run detection logic against the target endpoint.

        Args:
            context: Test execution context

        Returns:
            List of DetectorResult findings
        """
        pass

    async def make_request(
        self,
        method: str,
        url: str,
        headers: Optional[Dict] = None,
        params: Optional[Dict] = None,
        json_data: Optional[Dict] = None,
        data: Optional[str] = None
    ) -> httpx.Response:
        """
        Make an HTTP request to the target API.

        Args:
            method: HTTP method
            url: Target URL
            headers: Request headers
            params: Query parameters
            json_data: JSON body
            data: Raw body data

        Returns:
            HTTP response
        """
        if not self.client:
            self.client = self._new_client()

        try:
            if settings.HARDENED_DEPLOYMENT and method.upper() not in {
                value.strip().upper() for value in settings.SCAN_ALLOWED_METHODS.split(",")
            }:
                raise httpx.UnsupportedProtocol("Probe HTTP method is not authorized by SCAN_ALLOWED_METHODS")
            self.request_count += 1
            response = await self.client.request(
                method=method,
                url=url,
                headers=headers,
                params=params,
                json=json_data,
                content=data
            )
            return response
        except httpx.RequestError as e:
            message = f"{type(e).__name__} contacting {method} {url}: {e}"
            if message not in self.errors and len(self.errors) < 20:
                self.errors.append(message)
            raise ConnectionError(message) from e

    def create_result(
        self,
        severity: str,
        title: str,
        description: str,
        endpoint_path: str,
        endpoint_method: str,
        evidence: Dict[str, Any],
        remediation: str,
        cwe_id: Optional[str] = None,
        cvss_score: Optional[str] = None,
        confidence: str = "high"
    ) -> DetectorResult:
        """Create a standardized detector result."""
        return DetectorResult(
            detector_name=self.name,
            owasp_category=self.owasp_category,
            severity=severity,
            title=title,
            description=description,
            endpoint_path=endpoint_path,
            endpoint_method=endpoint_method,
            evidence=redact_evidence(evidence),
            remediation=remediation,
            cwe_id=cwe_id,
            cvss_score=cvss_score,
            confidence=confidence
        )

    def build_url(self, base_url: str, path: str, path_params: Optional[Dict] = None) -> str:
        """Build full URL with path parameters substituted."""
        url = base_url.rstrip("/") + path

        if path_params:
            for key, value in path_params.items():
                url = url.replace(f"{{{key}}}", str(value))

        # Any path parameter not supplied gets a representative sample value,
        # so probes reach the handler instead of failing route validation.
        return re.sub(r"\{[^{}/]+\}", self.DEFAULT_PATH_VALUE, url)
