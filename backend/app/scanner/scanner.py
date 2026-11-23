"""
Security Scanner - Core scanning engine.
Orchestrates detectors and manages scan execution.
"""
import asyncio
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional

from ..core.config import settings
from ..detectors import (
    AuthenticationDetector,
    BaseDetector,
    BOLADetector,
    DataExposureDetector,
    DetectorResult,
    InjectionDetector,
    MisconfigurationDetector,
    RateLimitDetector,
)
from ..detectors.base import TestContext
from ..parsers.openapi_parser import OpenAPIParser, ParsedEndpoint

logger = logging.getLogger(__name__)

ALL_DETECTORS = ["bola", "auth", "data_exposure", "rate_limit", "injection", "misconfig"]


@dataclass
class ScanConfig:
    """Configuration for a security scan."""
    target_url: str
    auth_token: Optional[str] = None
    auth_token_secondary: Optional[str] = None  # second identity for cross-user BOLA tests
    enabled_detectors: List[str] = field(default_factory=lambda: list(ALL_DETECTORS))
    max_concurrent: int = field(default_factory=lambda: settings.DEFAULT_CONCURRENCY)
    timeout: int = field(default_factory=lambda: settings.REQUEST_TIMEOUT)
    custom_headers: Dict[str, str] = field(default_factory=dict)
    verify_tls: bool = field(default_factory=lambda: settings.SCAN_VERIFY_TLS)
    rate_limit_burst: int = field(default_factory=lambda: settings.RATE_LIMIT_TEST_REQUESTS)
    rate_limit_delay: float = field(default_factory=lambda: settings.RATE_LIMIT_TEST_DELAY)
    # Optional httpx transport, used by tests to mock the target API
    transport: Any = None

    def public_dict(self) -> Dict[str, Any]:
        """Configuration safe to persist (never includes credentials)."""
        return {
            "enabled_detectors": list(self.enabled_detectors),
            "max_concurrent": self.max_concurrent,
            "timeout": self.timeout,
            "verify_tls": self.verify_tls,
            "custom_header_names": sorted(self.custom_headers.keys()),
            "auth_token_provided": bool(self.auth_token),
            "secondary_token_provided": bool(self.auth_token_secondary),
        }


@dataclass
class ScanResult:
    """Results from a security scan."""
    scan_id: str
    target_url: str
    started_at: datetime
    completed_at: Optional[datetime] = None
    status: str = "running"
    total_endpoints: int = 0
    total_tests: int = 0
    vulnerabilities: List[DetectorResult] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    @property
    def vulnerability_count(self) -> int:
        return len(self.vulnerabilities)

    def _count(self, severity: str) -> int:
        return sum(1 for v in self.vulnerabilities if v.severity == severity)

    @property
    def critical_count(self) -> int:
        return self._count("critical")

    @property
    def high_count(self) -> int:
        return self._count("high")

    @property
    def medium_count(self) -> int:
        return self._count("medium")

    @property
    def low_count(self) -> int:
        return self._count("low")

    @property
    def duration_seconds(self) -> Optional[float]:
        if self.completed_at and self.started_at:
            return round((self.completed_at - self.started_at).total_seconds(), 3)
        return None

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization."""
        return {
            "scan_id": self.scan_id,
            "target_url": self.target_url,
            "status": self.status,
            "started_at": self.started_at.isoformat(),
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "duration_seconds": self.duration_seconds,
            "total_endpoints": self.total_endpoints,
            "total_tests": self.total_tests,
            "summary": {
                "total_vulnerabilities": self.vulnerability_count,
                "critical": self.critical_count,
                "high": self.high_count,
                "medium": self.medium_count,
                "low": self.low_count,
            },
            "vulnerabilities": [
                {
                    "detector": v.detector_name,
                    "owasp_category": v.owasp_category,
                    "severity": v.severity,
                    "confidence": v.confidence,
                    "title": v.title,
                    "description": v.description,
                    "endpoint": f"{v.endpoint_method} {v.endpoint_path}",
                    "endpoint_method": v.endpoint_method,
                    "endpoint_path": v.endpoint_path,
                    "remediation": v.remediation,
                    "cwe_id": v.cwe_id,
                    "cvss_score": v.cvss_score,
                    "evidence": v.evidence,
                }
                for v in self.vulnerabilities
            ],
            "errors": self.errors,
        }


DETECTOR_FACTORIES: Dict[str, Callable[[ScanConfig], BaseDetector]] = {
    "bola": lambda cfg: BOLADetector(),
    "auth": lambda cfg: AuthenticationDetector(),
    "data_exposure": lambda cfg: DataExposureDetector(),
    "rate_limit": lambda cfg: RateLimitDetector(burst_size=cfg.rate_limit_burst, burst_delay=cfg.rate_limit_delay),
    "injection": lambda cfg: InjectionDetector(),
    "misconfig": lambda cfg: MisconfigurationDetector(),
}


class SecurityScanner:
    """
    Main security scanner that orchestrates API security testing.

    Parses OpenAPI specifications and runs detectors against endpoints.
    Each endpoint task gets its own detector instances (and HTTP client), so
    concurrent endpoint scans never share mutable state.
    """

    def __init__(self):
        self.parser = OpenAPIParser()

    async def scan(self, spec_content: str, config: ScanConfig, scan_id: Optional[str] = None) -> ScanResult:
        """Execute a security scan against an API and return all findings."""
        scan_id = scan_id or uuid.uuid4().hex[:12]
        result = ScanResult(scan_id=scan_id, target_url=config.target_url, started_at=datetime.utcnow())

        try:
            parsed_spec = OpenAPIParser().parse(spec_content)
            result.total_endpoints = len(parsed_spec.endpoints)

            base_url = config.target_url or parsed_spec.base_url
            if not base_url:
                raise ValueError("No target URL specified and none found in spec")

            unknown = [d for d in config.enabled_detectors if d not in DETECTOR_FACTORIES]
            if unknown:
                result.errors.append(f"Unknown detectors ignored: {', '.join(unknown)}")
            detector_names = [d for d in config.enabled_detectors if d in DETECTOR_FACTORIES]

            concurrency = max(1, min(config.max_concurrent, settings.MAX_CONCURRENT_REQUESTS))
            semaphore = asyncio.Semaphore(concurrency)

            async def scan_endpoint(endpoint: ParsedEndpoint):
                async with semaphore:
                    return await self._scan_single_endpoint(endpoint, detector_names, base_url, config, result)

            endpoint_results = await asyncio.gather(
                *(scan_endpoint(ep) for ep in parsed_spec.endpoints), return_exceptions=True
            )

            findings: List[DetectorResult] = []
            for res in endpoint_results:
                if isinstance(res, BaseException):
                    result.errors.append(f"{type(res).__name__}: {res}")
                else:
                    findings.extend(res)

            # Stable ordering makes repeated scans directly comparable
            findings.sort(key=lambda v: (v.endpoint_path, v.endpoint_method, v.detector_name, v.title))
            result.vulnerabilities = findings
            result.status = "completed"
        except Exception as e:
            result.status = "failed"
            result.errors.append(str(e))

        result.completed_at = datetime.utcnow()
        return result

    async def _scan_single_endpoint(
        self,
        endpoint: ParsedEndpoint,
        detector_names: List[str],
        base_url: str,
        config: ScanConfig,
        result: ScanResult,
    ) -> List[DetectorResult]:
        """Run all enabled detectors against a single endpoint."""
        findings: List[DetectorResult] = []
        context = TestContext(
            base_url=base_url,
            endpoint_path=endpoint.path,
            method=endpoint.method,
            parameters=[
                {
                    "name": p.name,
                    "location": p.location,
                    "required": p.required,
                    "param_type": p.param_type,
                    "schema": p.schema,
                }
                for p in endpoint.parameters
            ],
            request_body=endpoint.request_body,
            headers={"Content-Type": "application/json", **config.custom_headers},
            auth_token=config.auth_token,
            auth_token_secondary=config.auth_token_secondary,
            timeout=config.timeout,
            security=endpoint.security,
        )

        for name in detector_names:
            detector = DETECTOR_FACTORIES[name](config).configure(
                timeout=config.timeout, verify_tls=config.verify_tls, transport=config.transport
            )
            try:
                async with detector:
                    findings.extend(await detector.detect(context))
            except Exception as e:
                message = f"{detector.name} failed for {endpoint.method} {endpoint.path}: {e}"
                logger.warning(message)
                result.errors.append(message)
            finally:
                result.total_tests += detector.request_count
                for err in detector.errors:
                    message = f"{detector.name}: {err}"
                    if message not in result.errors and len(result.errors) < 100:
                        result.errors.append(message)

        return findings

    async def quick_scan(self, spec_content: str, target_url: str, auth_token: Optional[str] = None) -> ScanResult:
        """Perform a quick scan with default settings."""
        return await self.scan(spec_content, ScanConfig(target_url=target_url, auth_token=auth_token))
