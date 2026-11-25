"""
API Routes for the Security Testing Platform (scan management).
"""
import json
from datetime import datetime
from typing import Dict, List, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ..auth import get_current_user_required
from ..core.config import settings
from ..core.database import get_db
from ..core.security import TargetNotAllowedError, validate_outbound_url
from ..models.models import Scan, User
from ..parsers import OpenAPIParser
from ..parsers.openapi_parser import ParsedSpec
from ..scanner.scanner import ALL_DETECTORS, ScanConfig
from ..services import job_service, scan_service

router = APIRouter()

REPORT_MEDIA_TYPES = {"json": "application/json", "html": "text/html", "pdf": "application/pdf"}


class ScanResponse(BaseModel):
    """Response model for scan status."""
    scan_id: str
    status: str
    target_url: str
    source: str = "web"
    created_at: Optional[str] = None
    started_at: Optional[str] = None
    completed_at: Optional[str] = None
    duration_seconds: Optional[float] = None
    total_endpoints: int = 0
    total_tests: int = 0
    total_vulnerabilities: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0


def _parse_detectors(value: str) -> List[str]:
    detectors = [d.strip() for d in (value or "").split(",") if d.strip()]
    if not detectors:
        raise HTTPException(status_code=400, detail="At least one detector must be enabled")
    unknown = [d for d in detectors if d not in ALL_DETECTORS]
    if unknown:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown detectors: {', '.join(unknown)}. Valid: {', '.join(ALL_DETECTORS)}",
        )
    return detectors


def _parse_headers(value: Optional[str]) -> Dict[str, str]:
    if not value:
        return {}
    try:
        headers = json.loads(value)
    except json.JSONDecodeError:
        raise HTTPException(status_code=400, detail="custom_headers must be a JSON object")
    if not isinstance(headers, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in headers.items()):
        raise HTTPException(status_code=400, detail="custom_headers must be a JSON object of string values")
    return headers


async def _read_spec(spec_file: UploadFile) -> str:
    raw = await spec_file.read(settings.MAX_SPEC_SIZE_BYTES + 1)
    if len(raw) > settings.MAX_SPEC_SIZE_BYTES:
        raise HTTPException(status_code=413, detail="Specification file is too large")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise HTTPException(status_code=400, detail="Specification must be UTF-8 encoded JSON or YAML")


def _parse_spec(spec_content: str) -> ParsedSpec:
    try:
        return OpenAPIParser().parse(spec_content)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Invalid specification: {e}")


def _authorize_target(target_url: str) -> str:
    try:
        return validate_outbound_url(target_url, "target")
    except TargetNotAllowedError as e:
        raise HTTPException(status_code=403, detail=str(e))


def _build_config(
    target_url: str,
    auth_token: Optional[str],
    auth_token_secondary: Optional[str],
    enabled_detectors: str,
    custom_headers: Optional[str],
    max_concurrent: Optional[int],
    timeout: Optional[int],
) -> ScanConfig:
    config = ScanConfig(
        target_url=target_url,
        auth_token=auth_token or None,
        auth_token_secondary=auth_token_secondary or None,
        enabled_detectors=_parse_detectors(enabled_detectors),
        custom_headers=_parse_headers(custom_headers),
    )
    if max_concurrent is not None:
        if not 1 <= max_concurrent <= settings.MAX_CONCURRENT_REQUESTS:
            raise HTTPException(
                status_code=400, detail=f"max_concurrent must be between 1 and {settings.MAX_CONCURRENT_REQUESTS}"
            )
        config.max_concurrent = max_concurrent
    if timeout is not None:
        if not 1 <= timeout <= 120:
            raise HTTPException(status_code=400, detail="timeout must be between 1 and 120 seconds")
        config.timeout = timeout
    return config


@router.get("/health")
async def health_check():
    """Health check endpoint."""
    return {"status": "healthy", "timestamp": datetime.utcnow().isoformat()}


@router.post("/scans", response_model=ScanResponse, status_code=202)
async def create_scan(
    background_tasks: BackgroundTasks,
    spec_file: UploadFile = File(..., description="OpenAPI/Swagger specification (JSON or YAML)"),
    target_url: str = Form(..., description="Base URL of the authorized API to test"),
    auth_token: Optional[str] = Form(None, description="Bearer token of test identity A"),
    auth_token_secondary: Optional[str] = Form(None, description="Bearer token of test identity B (cross-user BOLA)"),
    enabled_detectors: str = Form(",".join(ALL_DETECTORS)),
    custom_headers: Optional[str] = Form(None, description='JSON object, e.g. {"X-Tenant": "demo"}'),
    max_concurrent: Optional[int] = Form(None),
    timeout: Optional[int] = Form(None),
    current_user: User = Depends(get_current_user_required),
    db: Session = Depends(get_db),
):
    """
    Create and start a new security scan (runs in the background).

    The target host must be listed in `ALLOWED_TARGET_HOSTS`. Tokens are used
    only for scan execution; durable jobs retain them encrypted until terminal.
    """
    target_url = _authorize_target(target_url)
    spec_content = await _read_spec(spec_file)
    parsed = _parse_spec(spec_content)
    config = _build_config(
        target_url, auth_token, auth_token_secondary, enabled_detectors, custom_headers, max_concurrent, timeout
    )

    durable = job_service.durable_mode()
    create = job_service.enqueue_scan if durable else scan_service.create_scan_record
    scan = create(
        db, target_url=target_url, user=current_user, source="web",
        config=config, spec_content=spec_content, parsed=parsed,
    )
    if not durable:
        background_tasks.add_task(scan_service.execute_scan, scan.id, spec_content, config)
    return ScanResponse(**scan_service.scan_summary(scan))


@router.get("/scans", response_model=List[ScanResponse])
async def list_scans(
    limit: int = 100,
    offset: int = 0,
    current_user: User = Depends(get_current_user_required),
    db: Session = Depends(get_db),
):
    """List scans visible to the current user (admins see all scans)."""
    scans = (
        scan_service.visible_scans(db, current_user)
        .order_by(Scan.created_at.desc())
        .offset(max(offset, 0))
        .limit(min(max(limit, 1), 500))
        .all()
    )
    return [ScanResponse(**scan_service.scan_summary(s)) for s in scans]


@router.get("/scans/{scan_id}")
async def get_scan(
    scan_id: str,
    current_user: User = Depends(get_current_user_required),
    db: Session = Depends(get_db),
):
    """Get scan details and results."""
    return scan_service.scan_detail(scan_service.get_visible_scan(db, current_user, scan_id))


class FalsePositiveUpdate(BaseModel):
    is_false_positive: bool


@router.patch("/scans/{scan_id}/vulnerabilities/{vuln_id}")
async def update_vulnerability(
    scan_id: str,
    vuln_id: int,
    payload: FalsePositiveUpdate,
    current_user: User = Depends(get_current_user_required),
    db: Session = Depends(get_db),
):
    """Mark a finding as a false positive (or undo it). Flagged findings are excluded from counts, gate and reports."""
    scan = scan_service.get_visible_scan(db, current_user, scan_id)
    return scan_service.set_false_positive(db, scan, vuln_id, payload.is_false_positive)


@router.get("/scans/{scan_id}/report/{format}")
async def get_report(
    scan_id: str,
    format: str,
    current_user: User = Depends(get_current_user_required),
    db: Session = Depends(get_db),
):
    """Download the scan report in `json`, `html` or `pdf` format."""
    if format not in REPORT_MEDIA_TYPES:
        raise HTTPException(status_code=400, detail="Invalid format. Use 'json', 'html', or 'pdf'")
    scan = scan_service.get_visible_scan(db, current_user, scan_id)
    if scan.status not in ("completed", "failed"):
        raise HTTPException(status_code=409, detail=f"Scan is not finished (status: {scan.status})")

    path = scan_service.report_path(db, scan, format)

    return FileResponse(path, media_type=REPORT_MEDIA_TYPES[format], filename=f"security_report_{scan_id}.{format}")


@router.delete("/scans/{scan_id}")
async def delete_scan(
    scan_id: str,
    current_user: User = Depends(get_current_user_required),
    db: Session = Depends(get_db),
):
    """Delete a scan, its findings and report files."""
    scan = scan_service.get_visible_scan(db, current_user, scan_id)
    from ..models.scan_job import ScanJob
    job = db.get(ScanJob, scan_id)
    if job is not None and job.status in ("queued", "running"):
        raise HTTPException(status_code=409, detail="Cannot delete an active scan")
    scan_service.delete_scan_files(scan)
    db.query(ScanJob).filter(ScanJob.scan_id == scan_id).delete()
    db.delete(scan)
    db.commit()
    return {"message": "Scan deleted successfully"}


@router.post("/quick-scan")
async def quick_scan(
    spec_file: UploadFile = File(...),
    target_url: str = Form(...),
    auth_token: Optional[str] = Form(None),
    enabled_detectors: str = Form(",".join(ALL_DETECTORS)),
    current_user: User = Depends(get_current_user_required),
    db: Session = Depends(get_db),
):
    """
    Run a synchronous scan (for small APIs) and return the results immediately.
    The scan is also stored in history.
    """
    target_url = _authorize_target(target_url)
    spec_content = await _read_spec(spec_file)
    parsed = _parse_spec(spec_content)
    config = _build_config(target_url, auth_token, None, enabled_detectors, None, None, None)
    if job_service.durable_mode():
        scan = job_service.enqueue_scan(
            db, target_url=target_url, user=current_user, source="api",
            config=config, spec_content=spec_content, parsed=parsed,
        )
        return JSONResponse(status_code=202, content=scan_service.scan_summary(scan))
    scan = scan_service.create_scan_record(
        db, target_url=target_url, user=current_user, source="api",
        config=config, spec_content=spec_content, parsed=parsed,
    )
    result = await scan_service.execute_scan(scan.id, spec_content, config)
    return result.to_dict()


@router.post("/validate-spec")
async def validate_spec(
    spec_file: UploadFile = File(...),
    current_user: User = Depends(get_current_user_required),
):
    """Validate an OpenAPI/Swagger specification and return its metadata."""
    spec_content = await _read_spec(spec_file)
    try:
        parsed = OpenAPIParser().parse(spec_content)
    except Exception as e:
        return {"valid": False, "error": str(e)}

    return {
        "valid": True,
        "format": parsed.format,
        "title": parsed.title,
        "version": parsed.version,
        "base_url": parsed.base_url,
        "endpoint_count": len(parsed.endpoints),
        "endpoints": [
            {"path": ep.path, "method": ep.method, "operation_id": ep.operation_id, "summary": ep.summary}
            for ep in parsed.endpoints[:50]
        ],
        "security_schemes": list(parsed.security_schemes.keys()),
    }
