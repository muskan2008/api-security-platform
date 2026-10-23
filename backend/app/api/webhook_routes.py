"""
CI/CD Webhook Integration Routes
Webhook endpoints for GitHub, GitLab, Jenkins and generic CI pipelines.

Authentication:
- /trigger, /jenkins, /status, /result, /report: `X-API-Key` header. Either a project key
  (`asp_...`, created in the dashboard; scoped to one project and its organization's verified
  targets) or one of the legacy global CI_API_KEYS.
- /github: HMAC-SHA256 signature (`X-Hub-Signature-256`) using WEBHOOK_SECRET
- /gitlab: `X-Gitlab-Token` header equal to GITLAB_WEBHOOK_TOKEN
"""
import hashlib
import hmac
import json
import logging
from datetime import datetime
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, Header, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..core.config import settings
from ..core.database import get_db
from ..core.security import TargetNotAllowedError, validate_outbound_url
from ..models.models import Scan, ScanStatus, User
from ..parsers import OpenAPIParser
from ..reporters.junit import build_junit
from ..scanner.scanner import ALL_DETECTORS, ScanConfig
from ..services import job_service, scan_service, tenancy
from ..services.tenancy import CIContext

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/webhook", tags=["CI/CD Webhooks"])


class WebhookScanRequest(BaseModel):
    """Request body for webhook-triggered scans"""
    target_url: str
    spec_url: Optional[str] = None
    spec_content: Optional[str] = None
    callback_url: Optional[str] = None
    auth_token: Optional[str] = None
    auth_token_secondary: Optional[str] = None
    detectors: List[str] = Field(default_factory=lambda: list(ALL_DETECTORS))
    fail_on_severity: Optional[str] = Field(default=None, description="critical|high|medium|low")
    metadata: Optional[Dict[str, Any]] = None


class WebhookScanResponse(BaseModel):
    """Response for webhook scan trigger"""
    scan_id: str
    status: str
    message: str
    status_url: str
    result_url: str
    created_at: datetime
    links: Dict[str, str] = Field(default_factory=dict)


def public_base_url(request: Request) -> str:
    """Externally reachable origin used for links handed to CI users."""
    if settings.PUBLIC_BASE_URL:
        return settings.PUBLIC_BASE_URL.rstrip("/")
    return str(request.base_url).rstrip("/")


def scan_links(request: Request, scan_id: str) -> Dict[str, str]:
    """Absolute links for a scan. The dashboard needs a platform login; the API links need X-API-Key."""
    base = public_base_url(request)
    api = f"{base}/api/v1/webhook"
    return {
        "dashboard": f"{base}/?scan={scan_id}",
        "test_results": f"{api}/report/{scan_id}/junit",
        "report_html": f"{api}/report/{scan_id}/html",
        "report_pdf": f"{api}/report/{scan_id}/pdf",
        "report_json": f"{api}/report/{scan_id}/json",
        "status": f"{api}/status/{scan_id}",
        "result": f"{api}/result/{scan_id}",
    }


def verify_github_signature(payload: bytes, signature: Optional[str], secret: str) -> bool:
    """Verify a GitHub `X-Hub-Signature-256` header."""
    if not signature or not secret:
        return False
    expected = "sha256=" + hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


def require_api_key(
    x_api_key: Optional[str] = Header(None, alias="X-API-Key"), db: Session = Depends(get_db),
) -> CIContext:
    """Accept a project key (asp_...) or one of the legacy global CI_API_KEYS."""
    if x_api_key and x_api_key.startswith(tenancy.KEY_PREFIX):
        key = tenancy.resolve_key(db, x_api_key)
        if key is None:
            raise HTTPException(status_code=401, detail="Invalid or revoked project API key")
        return CIContext(project=key.project, key=key)
    keys = settings.ci_api_keys
    if not keys:
        raise HTTPException(status_code=503, detail="CI integration disabled: CI_API_KEYS is not configured")
    if not x_api_key or not any(hmac.compare_digest(x_api_key, k) for k in keys):
        raise HTTPException(status_code=401, detail="Invalid or missing X-API-Key")
    return CIContext()


def _ci_owner(db: Session, ctx: Optional[CIContext] = None) -> Optional[User]:
    if ctx and ctx.key and ctx.key.created_by:
        return db.get(User, ctx.key.created_by)
    if not settings.CI_SCAN_OWNER_EMAIL:
        return None
    return db.query(User).filter(User.email == settings.CI_SCAN_OWNER_EMAIL.lower()).first()


def _check_url(url: Optional[str], purpose: str) -> Optional[str]:
    if not url:
        return None
    try:
        return validate_outbound_url(url, purpose)
    except TargetNotAllowedError as e:
        raise HTTPException(status_code=403, detail=str(e))


def _queue_scan(
    db: Session,
    background_tasks: BackgroundTasks,
    *,
    source: str,
    target_url: str,
    spec_url: Optional[str],
    spec_content: Optional[str],
    detectors: List[str],
    metadata: Dict[str, Any],
    callback_url: Optional[str] = None,
    auth_token: Optional[str] = None,
    auth_token_secondary: Optional[str] = None,
    parsed=None,
    ctx: Optional[CIContext] = None,
) -> Scan:
    metadata = dict(metadata)
    project = ctx.project if ctx else None
    if project is not None and not metadata.get("fail_on_severity"):
        metadata["fail_on_severity"] = project.fail_on_severity
    if "fail_on_severity" in metadata:
        metadata["fail_on_severity"] = _severity(metadata["fail_on_severity"])
    unknown = [d for d in detectors if d not in ALL_DETECTORS]
    if unknown or not detectors:
        raise HTTPException(status_code=400, detail=f"Invalid detectors. Valid: {', '.join(ALL_DETECTORS)}")
    target_url = _check_url(target_url, "target")
    spec_url = _check_url(spec_url, "spec")
    callback_url = _check_url(callback_url, "callback")
    if not spec_url and not spec_content:
        raise HTTPException(status_code=400, detail="Either spec_url or spec_content is required")
    project_id = None
    if project is not None:
        tenancy.require_verified_target(db, project.organization_id, target_url)
        tenancy.enforce_quota(db, project.organization)
        project_id = project.id
    owner = _ci_owner(db, ctx)

    config = ScanConfig(
        target_url=target_url,
        enabled_detectors=detectors,
        auth_token=auth_token,
        auth_token_secondary=auth_token_secondary,
    )
    if job_service.durable_mode():
        return job_service.enqueue_scan(
            db, target_url=target_url, user=owner, source=source, config=config,
            spec_content=spec_content, spec_url=spec_url, parsed=parsed,
            source_metadata=metadata, callback_url=callback_url, project_id=project_id,
        )
    scan = scan_service.create_scan_record(
        db, target_url=target_url, user=owner, source=source, config=config,
        source_metadata=metadata, callback_url=callback_url, project_id=project_id,
    )
    background_tasks.add_task(run_webhook_scan, scan.id, spec_url, spec_content, config)
    return scan


async def run_webhook_scan(scan_id: str, spec_url: Optional[str], spec_content: Optional[str], config: ScanConfig):
    """Background task: obtain the spec, then run the standard persisted scan pipeline."""
    try:
        if not spec_content:
            spec_content = await scan_service.fetch_spec(spec_url, settings.MAX_SPEC_SIZE_BYTES)
        parsed = OpenAPIParser().parse(spec_content)
    except Exception as e:
        logger.warning("Webhook scan %s could not load spec: %s", scan_id, e)
        scan_service.mark_failed(scan_id, f"Could not load specification: {e}")
        return
    scan_service.attach_spec(scan_id, spec_content, parsed)
    await scan_service.execute_scan(scan_id, spec_content, config)


def _response(scan: Scan, message: str, http_request: Request) -> WebhookScanResponse:
    return WebhookScanResponse(
        scan_id=scan.id,
        status=scan.status,
        message=message,
        status_url=f"/api/v1/webhook/status/{scan.id}",
        result_url=f"/api/v1/webhook/result/{scan.id}",
        created_at=scan.created_at,
        links=scan_links(http_request, scan.id),
    )


@router.post("/trigger", response_model=WebhookScanResponse, status_code=202)
async def trigger_scan(
    request: WebhookScanRequest,
    http_request: Request,
    background_tasks: BackgroundTasks,
    ctx: CIContext = Depends(require_api_key),
    db: Session = Depends(get_db),
):
    """
    Trigger a security scan from any CI/CD pipeline.

    ```bash
    curl -X POST -H "Content-Type: application/json" -H "X-API-Key: $API_SECURITY_KEY" \\
      -d '{"target_url": "http://vulnerable-api:8001", "spec_url": "http://vulnerable-api:8001/openapi.yaml"}' \\
      http://localhost:8000/api/v1/webhook/trigger
    ```
    Poll `status_url` until `completed`, then read `result_url`
    (`gate.passed` is false when findings at or above `fail_on_severity` exist).
    """
    metadata = dict(request.metadata or {})
    if request.fail_on_severity is not None:
        metadata["fail_on_severity"] = _severity(request.fail_on_severity)
    scan = _queue_scan(
        db, background_tasks, source="webhook", target_url=request.target_url,
        spec_url=request.spec_url, spec_content=request.spec_content, detectors=request.detectors,
        metadata=metadata, callback_url=request.callback_url, ctx=ctx,
        auth_token=request.auth_token, auth_token_secondary=request.auth_token_secondary,
    )
    return _response(scan, "Scan has been queued. Poll the status URL to check progress.", http_request)


def _get_ci_scan(db: Session, scan_id: str, ctx: CIContext) -> Scan:
    scan = db.get(Scan, scan_id)
    # A project key only sees its own project's scans; 404 avoids disclosing other tenants' IDs.
    if scan is None or (ctx.project is not None and scan.project_id != ctx.project.id):
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan


@router.get("/status/{scan_id}")
async def get_scan_status(
    scan_id: str, http_request: Request, ctx: CIContext = Depends(require_api_key), db: Session = Depends(get_db),
):
    """Status of a scan (for CI polling)."""
    summary = scan_service.scan_summary(_get_ci_scan(db, scan_id, ctx))
    summary["links"] = scan_links(http_request, scan_id)
    return summary


SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _severity(value) -> Optional[str]:
    if value is None:
        return None
    if not isinstance(value, str) or value.strip().lower() not in SEVERITY_RANK:
        raise HTTPException(status_code=400, detail="fail_on_severity must be critical, high, medium or low")
    return value.strip().lower()


def quality_gate(scan: Scan, threshold: Optional[str]) -> Dict[str, Any]:
    threshold = _severity(threshold)
    complete = scan.status == ScanStatus.COMPLETED.value and not scan.errors
    if threshold is None:
        return {"threshold": None, "passed": complete, "blocking_findings": 0}
    limit = SEVERITY_RANK[threshold]
    blocking = sum(
        getattr(scan, f"{sev}_count") or 0 for sev, rank in SEVERITY_RANK.items() if rank >= limit
    )
    return {
        "threshold": threshold,
        "passed": complete and blocking == 0,
        "blocking_findings": blocking,
    }


@router.get("/result/{scan_id}")
async def get_scan_result(
    scan_id: str,
    http_request: Request,
    fail_on_severity: Optional[str] = None,
    ctx: CIContext = Depends(require_api_key),
    db: Session = Depends(get_db),
):
    """Full result of a finished scan, including a CI quality-gate verdict."""
    scan = _get_ci_scan(db, scan_id, ctx)
    if scan.status not in ("completed", "failed"):
        raise HTTPException(status_code=409, detail=f"Scan is not finished. Current status: {scan.status}")
    threshold = (
        fail_on_severity if fail_on_severity is not None
        else (scan.source_metadata or {}).get("fail_on_severity")
    )
    detail = scan_service.scan_detail(scan)
    detail["gate"] = quality_gate(scan, threshold)
    detail["links"] = scan_links(http_request, scan_id)
    return detail


def _defaults_from(payload_target: Optional[str], payload_spec: Optional[str]):
    target = payload_target or settings.DEFAULT_SCAN_TARGET_URL
    spec = payload_spec or settings.DEFAULT_SCAN_SPEC_URL
    return target, spec


@router.get("/report/{scan_id}/{format}")
async def ci_report(
    scan_id: str, format: str, ctx: CIContext = Depends(require_api_key), db: Session = Depends(get_db),
):
    """Download reports using the same privileged CI key as result polling.

    Formats: `json`, `html`, `pdf`, and `junit` (JUnit XML for CI "Test Results" views).
    """
    scan = _get_ci_scan(db, scan_id, ctx)
    if format == "junit":
        if scan.status not in ("completed", "failed"):
            raise HTTPException(status_code=409, detail="Scan is not finished")
        return Response(
            build_junit(scan), media_type="application/xml",
            headers={"Content-Disposition": f'attachment; filename="security_tests_{scan_id}.xml"'},
        )
    path = scan_service.report_path(db, scan, format)
    media = {"json": "application/json", "html": "text/html", "pdf": "application/pdf"}
    return FileResponse(path, media_type=media[format], filename=f"security_report_{scan_id}.{format}")


@router.post("/github", status_code=202)
async def github_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
    x_hub_signature_256: Optional[str] = Header(None, alias="X-Hub-Signature-256"),
    x_github_event: Optional[str] = Header(None, alias="X-GitHub-Event"),
    db: Session = Depends(get_db),
):
    """
    GitHub webhook (push / pull_request events).

    Configure: Payload URL `https://<server>/api/v1/webhook/github`, content type
    `application/json`, secret = WEBHOOK_SECRET. The scan target and spec come from
    DEFAULT_SCAN_TARGET_URL / DEFAULT_SCAN_SPEC_URL (or `target_url`/`spec_url` query params).
    """
    if not settings.WEBHOOK_SECRET:
        raise HTTPException(status_code=503, detail="GitHub webhook disabled: WEBHOOK_SECRET is not configured")
    body = await request.body()
    if not verify_github_signature(body, x_hub_signature_256, settings.WEBHOOK_SECRET):
        raise HTTPException(status_code=401, detail="Invalid signature")

    event = x_github_event or "unknown"
    if event == "ping":
        return {"status": "pong"}
    try:
        payload = json.loads(body or b"{}")
    except json.JSONDecodeError:
        raise HTTPException(status_code=400, detail="Body must be JSON")
    if event not in ("push", "pull_request"):
        return {"status": "ignored", "event": event}

    target_url, spec_url = _defaults_from(request.query_params.get("target_url"), request.query_params.get("spec_url"))
    if not target_url:
        raise HTTPException(status_code=400, detail="No scan target configured (DEFAULT_SCAN_TARGET_URL)")

    metadata = {
        "event": event,
        "repository": (payload.get("repository") or {}).get("full_name"),
        "ref": payload.get("ref") or ((payload.get("pull_request") or {}).get("head") or {}).get("ref"),
        "sender": (payload.get("sender") or {}).get("login"),
        "action": payload.get("action"),
    }
    scan = _queue_scan(
        db, background_tasks, source="github", target_url=target_url, spec_url=spec_url,
        spec_content=None, detectors=list(ALL_DETECTORS), metadata=metadata,
    )
    return {"status": "queued", "scan_id": scan.id, "event": event, "repository": metadata["repository"]}


@router.post("/gitlab", status_code=202)
async def gitlab_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
    x_gitlab_token: Optional[str] = Header(None, alias="X-Gitlab-Token"),
    x_gitlab_event: Optional[str] = Header(None, alias="X-Gitlab-Event"),
    db: Session = Depends(get_db),
):
    """
    GitLab webhook (push / merge request events).

    Configure: URL `https://<server>/api/v1/webhook/gitlab`, secret token = GITLAB_WEBHOOK_TOKEN.
    """
    if not settings.GITLAB_WEBHOOK_TOKEN:
        raise HTTPException(status_code=503, detail="GitLab webhook disabled: GITLAB_WEBHOOK_TOKEN is not configured")
    if not x_gitlab_token or not hmac.compare_digest(x_gitlab_token, settings.GITLAB_WEBHOOK_TOKEN):
        raise HTTPException(status_code=401, detail="Invalid GitLab token")

    try:
        payload = json.loads(await request.body() or b"{}")
    except json.JSONDecodeError:
        raise HTTPException(status_code=400, detail="Body must be JSON")
    kind = payload.get("object_kind") or x_gitlab_event or "unknown"
    if kind not in ("push", "merge_request", "Push Hook", "Merge Request Hook"):
        return {"status": "ignored", "event": kind}

    target_url, spec_url = _defaults_from(request.query_params.get("target_url"), request.query_params.get("spec_url"))
    if not target_url:
        raise HTTPException(status_code=400, detail="No scan target configured (DEFAULT_SCAN_TARGET_URL)")

    metadata = {
        "event": kind,
        "repository": (payload.get("project") or {}).get("path_with_namespace"),
        "ref": payload.get("ref"),
        "sender": payload.get("user_name") or (payload.get("user") or {}).get("username"),
    }
    scan = _queue_scan(
        db, background_tasks, source="gitlab", target_url=target_url, spec_url=spec_url,
        spec_content=None, detectors=list(ALL_DETECTORS), metadata=metadata,
    )
    return {"status": "queued", "scan_id": scan.id, "event": kind, "repository": metadata["repository"]}


class JenkinsPayload(BaseModel):
    job_name: Optional[str] = None
    build_number: Optional[Any] = None
    build_url: Optional[str] = None
    target_url: Optional[str] = None
    spec_url: Optional[str] = None
    detectors: List[str] = Field(default_factory=lambda: list(ALL_DETECTORS))
    fail_on_severity: Optional[str] = None


@router.post("/jenkins", status_code=202)
async def jenkins_webhook(
    payload: JenkinsPayload,
    http_request: Request,
    background_tasks: BackgroundTasks,
    ctx: CIContext = Depends(require_api_key),
    db: Session = Depends(get_db),
):
    """
    Jenkins webhook. POST JSON with job_name, build_number, build_url, target_url and spec_url
    (httpRequest plugin) and the `X-API-Key` header.
    """
    target_url, spec_url = _defaults_from(payload.target_url, payload.spec_url)
    if not target_url:
        raise HTTPException(status_code=400, detail="target_url is required")
    metadata = {
        "job_name": payload.job_name,
        "build_number": payload.build_number,
        "build_url": payload.build_url,
    }
    if payload.fail_on_severity:
        metadata["fail_on_severity"] = _severity(payload.fail_on_severity)
    scan = _queue_scan(
        db, background_tasks, source="jenkins", target_url=target_url, spec_url=spec_url,
        spec_content=None, detectors=payload.detectors, metadata=metadata, ctx=ctx,
    )
    return {"status": "queued", "scan_id": scan.id, "job": payload.job_name, "build": payload.build_number,
            "links": scan_links(http_request, scan.id)}


@router.post("/jenkins/upload", status_code=202)
async def jenkins_upload(
    http_request: Request,
    background_tasks: BackgroundTasks,
    spec_file: UploadFile = File(..., description="OpenAPI/Swagger YAML or JSON from the build workspace"),
    target_url: str = Form(..., description="Deployed test environment, as reachable from the scanner"),
    job_name: Optional[str] = Form(None),
    build_number: Optional[str] = Form(None),
    build_url: Optional[str] = Form(None),
    detectors: str = Form(",".join(ALL_DETECTORS)),
    fail_on_severity: Optional[str] = Form(None),
    ctx: CIContext = Depends(require_api_key),
    db: Session = Depends(get_db),
):
    """
    Jenkins pipeline stage: upload the project's OpenAPI YAML and scan the deployed test environment.

    ```bash
    curl -X POST -H "X-API-Key: $ASP_API_KEY" \\
      -F spec_file=@openapi.yaml -F target_url=http://vulnerable-api:8001 \\
      -F job_name="$JOB_NAME" -F build_number="$BUILD_NUMBER" -F fail_on_severity=high \\
      https://security.example.com/api/v1/webhook/jenkins/upload
    ```
    The response contains `links.dashboard` (platform UI, login required) and
    `links.test_results` (JUnit XML, X-API-Key required), plus report links.
    """
    raw = await spec_file.read(settings.MAX_SPEC_SIZE_BYTES + 1)
    if len(raw) > settings.MAX_SPEC_SIZE_BYTES:
        raise HTTPException(status_code=413, detail="Specification file is too large")
    try:
        spec_content = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise HTTPException(status_code=400, detail="Specification must be UTF-8 encoded YAML or JSON")
    try:
        parsed = OpenAPIParser().parse(spec_content)
    except Exception as e:
        # Reject before queuing so the Jenkins stage fails immediately with the reason.
        raise HTTPException(status_code=400, detail=f"Invalid specification: {e}")
    metadata = {"job_name": job_name, "build_number": build_number, "build_url": build_url,
                "spec_filename": spec_file.filename}
    if fail_on_severity:
        metadata["fail_on_severity"] = _severity(fail_on_severity)
    scan = _queue_scan(
        db, background_tasks, source="jenkins", target_url=target_url, spec_url=None,
        spec_content=spec_content, parsed=parsed,
        detectors=[d.strip() for d in detectors.split(",") if d.strip()], metadata=metadata, ctx=ctx,
    )
    return {"status": "queued", "scan_id": scan.id, "job": job_name, "build": build_number,
            "endpoints": len(parsed.endpoints), "links": scan_links(http_request, scan.id)}
