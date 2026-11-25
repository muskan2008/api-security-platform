"""
Scan persistence and execution service.

Single place that creates scan records, executes scans in the background,
stores findings and reports, and enforces per-user visibility.
"""
import logging
import os
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional

import httpx
from fastapi import HTTPException
from sqlalchemy import or_
from sqlalchemy.orm import Query, Session

from ..core.database import session_scope
from ..core.security import TargetNotAllowedError, redact_evidence, validate_outbound_url
from ..detectors.base import DetectorResult
from ..models.models import ApiSpecification, Endpoint, Report, Scan, ScanStatus, User, Vulnerability
from ..models.tenancy import Membership, Project
from ..parsers.openapi_parser import ParsedSpec
from ..reporters import ReportGenerator
from ..scanner.scanner import ScanConfig, ScanResult, SecurityScanner

logger = logging.getLogger(__name__)


def new_scan_id() -> str:
    return uuid.uuid4().hex[:12]


def safe_metadata(value: Dict[str, Any], config: Optional[ScanConfig]) -> Dict[str, Any]:
    secrets = [] if config is None else [
        config.auth_token, config.auth_token_secondary, *config.custom_headers.values(),
    ]

    def scrub(item):
        if isinstance(item, dict):
            return {scrub(k): scrub(v) for k, v in item.items()}
        if isinstance(item, list):
            return [scrub(v) for v in item]
        if isinstance(item, str):
            for secret in sorted(set(filter(None, secrets)), key=len, reverse=True):
                item = item.replace(secret, "[REDACTED]")
        return item

    return scrub(redact_evidence(value))


def _specification(spec_content: str, parsed: ParsedSpec) -> ApiSpecification:
    spec_row = ApiSpecification(
        name=parsed.title, version=parsed.version, format=parsed.format,
        content=spec_content, base_url=parsed.base_url,
    )
    spec_row.endpoints = [
        Endpoint(
            path=ep.path, method=ep.method, operation_id=ep.operation_id,
            summary=ep.summary,
            parameters=[{"name": p.name, "in": p.location, "required": p.required} for p in ep.parameters],
            request_body=ep.request_body, security=ep.security,
        )
        for ep in parsed.endpoints
    ]
    return spec_row


def create_scan_record(
    db: Session,
    *,
    target_url: str,
    user: Optional[User],
    source: str,
    config: Optional[ScanConfig] = None,
    spec_content: Optional[str] = None,
    parsed: Optional[ParsedSpec] = None,
    source_metadata: Optional[Dict[str, Any]] = None,
    callback_url: Optional[str] = None,
    status: str = ScanStatus.PENDING.value,
    commit: bool = True,
    project_id: Optional[int] = None,
) -> Scan:
    spec_row = None
    if spec_content is not None and parsed is not None:
        spec_row = _specification(spec_content, parsed)
        db.add(spec_row)

    scan = Scan(
        id=new_scan_id(),
        user_id=user.id if user else None,
        project_id=project_id,
        specification=spec_row,
        status=status,
        target_url=target_url,
        source=source,
        source_metadata=safe_metadata(source_metadata or {}, config),
        config=config.public_dict() if config else {},
        callback_url=callback_url,
        total_endpoints=len(parsed.endpoints) if parsed else 0,
        errors=[],
    )
    db.add(scan)
    if commit:
        db.commit()
        db.refresh(scan)
    else:
        db.flush()
    return scan


def visible_scans(db: Session, user: User) -> Query:
    query = db.query(Scan)
    if not user.is_admin:
        # Own scans plus every scan of a project in an organization the user belongs to.
        member_projects = (
            db.query(Project.id)
            .join(Membership, Membership.organization_id == Project.organization_id)
            .filter(Membership.user_id == user.id)
        )
        query = query.filter(or_(Scan.user_id == user.id, Scan.project_id.in_(member_projects)))
    return query


def get_visible_scan(db: Session, user: User, scan_id: str) -> Scan:
    scan = visible_scans(db, user).filter(Scan.id == scan_id).first()
    if scan is None:
        # 404 (not 403) so scan IDs owned by other users are not disclosed
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan


def scan_summary(scan: Scan) -> Dict[str, Any]:
    return {
        "scan_id": scan.id,
        "status": scan.status,
        "target_url": scan.target_url,
        "source": scan.source,
        "created_at": _iso(scan.created_at),
        "started_at": _iso(scan.started_at),
        "completed_at": _iso(scan.completed_at),
        "duration_seconds": scan.duration_seconds,
        "total_endpoints": scan.total_endpoints or 0,
        "total_tests": scan.total_tests or 0,
        "total_vulnerabilities": scan.vulnerabilities_found or 0,
        "critical_count": scan.critical_count or 0,
        "high_count": scan.high_count or 0,
        "medium_count": scan.medium_count or 0,
        "low_count": scan.low_count or 0,
        "owner_id": scan.user_id,
        "project_id": scan.project_id,
    }


def result_from_scan(scan: Scan) -> ScanResult:
    """Rebuild a ScanResult (used by report generators) from persisted rows."""
    return ScanResult(
        scan_id=scan.id,
        target_url=scan.target_url,
        started_at=scan.started_at or scan.created_at,
        completed_at=scan.completed_at,
        status=scan.status,
        total_endpoints=scan.total_endpoints or 0,
        total_tests=scan.total_tests or 0,
        vulnerabilities=[
            DetectorResult(
                detector_name=v.detector or "",
                owasp_category=v.owasp_category,
                severity=v.severity,
                title=v.title,
                description=v.description,
                endpoint_path=v.endpoint_path or "",
                endpoint_method=v.endpoint_method or "",
                evidence=v.evidence or {},
                remediation=v.remediation or "",
                cwe_id=v.cwe_id,
                cvss_score=v.cvss_score,
                confidence=v.confidence or "high",
                detected_at=v.detected_at or datetime.utcnow(),
            )
            for v in scan.vulnerabilities
            if not v.is_false_positive
        ],
        errors=list(scan.errors or []),
    )


def vulnerability_dict(v: Vulnerability) -> Dict[str, Any]:
    return {
        "id": v.id,
        "is_false_positive": bool(v.is_false_positive),
        "detector": v.detector or "",
        "owasp_category": v.owasp_category,
        "severity": v.severity,
        "confidence": v.confidence or "high",
        "title": v.title,
        "description": v.description,
        "endpoint": f"{v.endpoint_method or ''} {v.endpoint_path or ''}",
        "endpoint_method": v.endpoint_method or "",
        "endpoint_path": v.endpoint_path or "",
        "remediation": v.remediation or "",
        "cwe_id": v.cwe_id,
        "cvss_score": v.cvss_score,
        "evidence": v.evidence or {},
    }


def scan_detail(scan: Scan) -> Dict[str, Any]:
    detail = scan_summary(scan)
    detail["config"] = scan.config or {}
    detail["source_metadata"] = scan.source_metadata or {}
    detail["reports"] = sorted({r.format for r in scan.reports})
    if scan.status in (ScanStatus.COMPLETED.value, ScanStatus.FAILED.value):
        results = result_from_scan(scan).to_dict()
        # The summary counts only open findings; the list also shows flagged ones so they can be restored.
        results["vulnerabilities"] = [vulnerability_dict(v) for v in scan.vulnerabilities]
        detail["results"] = results
    return detail


def set_false_positive(db: Session, scan: Scan, vuln_id: int, flag: bool) -> Dict[str, Any]:
    """Flag or unflag a finding; stored severity counts (gate, history, metrics) track open findings only."""
    vuln = next((v for v in scan.vulnerabilities if v.id == vuln_id), None)
    if vuln is None:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    vuln.is_false_positive = flag
    open_findings = [v for v in scan.vulnerabilities if not v.is_false_positive]
    scan.vulnerabilities_found = len(open_findings)
    for severity in ("critical", "high", "medium", "low"):
        setattr(scan, f"{severity}_count", sum(1 for v in open_findings if v.severity == severity))
    # Cached report files are stale now; they are regenerated on the next download.
    delete_scan_files(scan)
    scan.reports = []
    db.commit()
    return vulnerability_dict(vuln)


def _store_result(db: Session, scan: Scan, result: ScanResult) -> None:
    scan.status = result.status
    scan.started_at = result.started_at
    scan.completed_at = result.completed_at
    scan.duration_seconds = result.duration_seconds
    scan.total_endpoints = result.total_endpoints
    scan.total_tests = result.total_tests
    scan.vulnerabilities_found = result.vulnerability_count
    scan.critical_count = result.critical_count
    scan.high_count = result.high_count
    scan.medium_count = result.medium_count
    scan.low_count = result.low_count
    scan.errors = list(result.errors)
    scan.vulnerabilities = [
        Vulnerability(
            detector=v.detector_name,
            owasp_category=v.owasp_category,
            severity=v.severity,
            confidence=v.confidence,
            title=v.title[:255],
            description=v.description,
            endpoint_path=v.endpoint_path,
            endpoint_method=v.endpoint_method,
            evidence=v.evidence,
            remediation=v.remediation,
            cwe_id=v.cwe_id,
            cvss_score=v.cvss_score,
            detected_at=v.detected_at,
        )
        for v in result.vulnerabilities
    ]


def generate_reports(
    db: Session, scan: Scan, reporter: Optional[ReportGenerator] = None, *, commit: bool = True,
) -> Dict[str, str]:
    reporter = reporter or ReportGenerator()
    paths = reporter.generate_all(result_from_scan(scan))
    scan.reports = [Report(format=fmt, file_path=path) for fmt, path in paths.items()]
    if commit:
        db.commit()
    return paths


def report_path(db: Session, scan: Scan, format: str) -> str:
    if format not in ("json", "html", "pdf"):
        raise HTTPException(status_code=400, detail="Invalid format. Use 'json', 'html', or 'pdf'")
    if scan.status not in ("completed", "failed"):
        raise HTTPException(status_code=409, detail="Scan is not finished")
    report = next((report for report in scan.reports if report.format == format), None)
    if report and os.path.isfile(report.file_path):
        return report.file_path
    try:
        return generate_reports(db, scan)[format]
    except Exception as exc:
        logger.exception("Report regeneration failed for scan %s", scan.id)
        raise HTTPException(status_code=500, detail="Report generation failed; check server logs") from exc


async def execute_scan(scan_id: str, spec_content: str, config: ScanConfig) -> Optional[ScanResult]:
    """Background task: run the scan, persist findings, generate reports, fire callback."""
    with session_scope() as db:
        scan = db.get(Scan, scan_id)
        if scan is None:
            return None
        scan.status = ScanStatus.RUNNING.value
        scan.started_at = datetime.utcnow()

    result: Optional[ScanResult] = None
    try:
        result = await SecurityScanner().scan(spec_content, config, scan_id=scan_id)
    except Exception as e:  # defensive: scanner already captures most errors
        logger.exception("Scan %s crashed", scan_id)
        result = ScanResult(
            scan_id=scan_id, target_url=config.target_url, started_at=datetime.utcnow(),
            completed_at=datetime.utcnow(), status=ScanStatus.FAILED.value, errors=[str(e)],
        )

    callback_url = None
    summary: Dict[str, Any] = {}
    with session_scope() as db:
        scan = db.get(Scan, scan_id)
        _store_result(db, scan, result)
        db.flush()
        try:
            generate_reports(db, scan)
        except Exception as e:
            logger.exception("Report generation failed for %s", scan_id)
            scan.errors = list(scan.errors or []) + [f"Report generation failed: {e}"]
        callback_url = scan.callback_url
        summary = scan_summary(scan)

    if callback_url:
        await send_callback(callback_url, summary)
    return result


async def send_callback(callback_url: str, payload: Dict[str, Any]) -> None:
    from ..core.outbound import outbound_client

    try:
        validate_outbound_url(callback_url, "callback")
        async with outbound_client(timeout=10) as client:
            response = await client.post(callback_url, json=payload)
            response.raise_for_status()
    except (TargetNotAllowedError, httpx.HTTPError) as e:
        logger.warning("Callback to %s failed: %s", callback_url, e)


async def fetch_spec(spec_url: str, max_bytes: int) -> str:
    """Download an OpenAPI spec from an authorized URL."""
    from ..core.outbound import outbound_client

    validate_outbound_url(spec_url, "spec")
    async with outbound_client(timeout=15) as client:
        async with client.stream("GET", spec_url) as resp:
            resp.raise_for_status()
            content = bytearray()
            async for chunk in resp.aiter_bytes():
                if len(content) + len(chunk) > max_bytes:
                    raise ValueError("Specification exceeds maximum allowed size")
                content.extend(chunk)
            return content.decode("utf-8")


def delete_scan_files(scan: Scan) -> List[str]:
    import os

    removed = []
    for report in scan.reports:
        try:
            os.remove(report.file_path)
            removed.append(report.file_path)
        except OSError:
            pass
    return removed


def mark_failed(scan_id: str, error: str) -> None:
    with session_scope() as db:
        scan = db.get(Scan, scan_id)
        if scan is None:
            return
        now = datetime.utcnow()
        scan.status = ScanStatus.FAILED.value
        scan.started_at = scan.started_at or now
        scan.completed_at = now
        scan.errors = list(scan.errors or []) + [error]


def attach_spec(scan_id: str, spec_content: str, parsed: ParsedSpec) -> None:
    """Attach a spec fetched after the scan record was created (CI/webhook flows)."""
    with session_scope() as db:
        scan = db.get(Scan, scan_id)
        if scan is None:
            return
        spec_row = _specification(spec_content, parsed)
        db.add(spec_row)
        scan.specification = spec_row
        scan.total_endpoints = len(parsed.endpoints)


def _iso(value: Optional[datetime]) -> Optional[str]:
    return value.isoformat() if value else None
