"""
API Security Testing Platform - Main Application

BITS Pilani MTech Dissertation Project
Student: Muskan Sabharwal (2024TM93561)
Domain: Cyber Security / Application Security

Automated API security testing based on the OWASP API Security Top 10 (2023).
"""
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware
from sqlalchemy import text
from pydantic import ValidationError

from .api import router
from .api.auth_routes import router as auth_router
from .api.history_routes import router as history_router
from .api.tenancy_routes import router as tenancy_router
from .api.webhook_routes import router as webhook_router
from .auth import seed_admin_user
from .core.config import settings, validate_production_settings
from .core.middleware import RequestSizeLimit
from .core.database import SessionLocal, init_db
from .services import job_service

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logger = logging.getLogger("api_security_platform")


@asynccontextmanager
async def lifespan(_: FastAPI):
    validate_production_settings()
    job_service.durable_mode()
    init_db()
    with SessionLocal() as db:
        try:
            admin = seed_admin_user(db)
        except (ValidationError, HTTPException) as exc:
            if settings.HARDENED_DEPLOYMENT:
                raise RuntimeError("Invalid bootstrap admin configuration") from None
            if isinstance(exc, HTTPException) and exc.status_code != 400:
                raise
            db.rollback()
            admin = None
            logger.error("Invalid bootstrap admin configuration; check SEED_ADMIN_EMAIL and SEED_ADMIN_PASSWORD")
        if admin:
            logger.info("Bootstrap admin available: %s", admin.email)
    logger.info("%s v%s started (env=%s)", settings.APP_NAME, settings.APP_VERSION, settings.APP_ENV)
    yield


app = FastAPI(
    title=settings.APP_NAME,
    description="""
## API Security Testing Platform

Cloud-based automated API security testing and vulnerability detection
using the OWASP API Security Top 10 (2023).

### Features
- **OpenAPI 3 / Swagger 2 parsing** of uploaded specifications
- **Six detectors**: BOLA, Broken Authentication, Excessive Data Exposure,
  Rate Limiting, Injection and Security Misconfiguration
- **Reports** in JSON, HTML and PDF
- **CI/CD integration** via authenticated webhooks (GitHub, GitLab, Jenkins, generic)
- **Persistent history**, trend analysis and finding-level scan comparison
- **JWT authentication** with per-user scan ownership

### OWASP categories covered
- API1:2023 Broken Object Level Authorization (BOLA)
- API2:2023 Broken Authentication
- API3:2023 Broken Object Property Level Authorization (excessive data exposure, mass assignment)
- API4:2023 Unrestricted Resource Consumption (rate limiting, page-size and request-size limits)
- API8:2023 Security Misconfiguration (CORS, security headers, debug data, verbose errors; injection probes CWE-89/CWE-943/CWE-78)

Only authorized targets (see `ALLOWED_TARGET_HOSTS`) can be scanned.
""",
    version=settings.APP_VERSION,
    docs_url=None if settings.HARDENED_DEPLOYMENT else "/docs",
    redoc_url=None if settings.HARDENED_DEPLOYMENT else "/redoc",
    openapi_url=None if settings.HARDENED_DEPLOYMENT else "/openapi.json",
    lifespan=lifespan,
)

app.add_middleware(RequestSizeLimit, limit=settings.MAX_REQUEST_BYTES)
if settings.HARDENED_DEPLOYMENT:
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=[h.strip() for h in settings.TRUSTED_HOSTS.split(",")])

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-API-Key"],
)

app.include_router(router, prefix="/api/v1", tags=["Security Scanning"])
app.include_router(auth_router)
app.include_router(webhook_router)
app.include_router(history_router)
app.include_router(tenancy_router)


@app.get("/api/v1/ready", include_in_schema=False)
async def ready():
    with SessionLocal() as db:
        try:
            db.execute(text("SELECT 1"))
        except Exception as exc:
            logger.exception("Database readiness failed")
            raise HTTPException(status_code=503, detail="Database unavailable") from exc
        if job_service.durable_mode() and not job_service.worker_is_ready(db):
            raise HTTPException(status_code=503, detail="Scan worker unavailable")
    return {"status": "ready"}


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
async def root():
    """Landing page with links to the API documentation."""
    return """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>API Security Testing Platform</title>
  <style>
    body { font-family: -apple-system, 'Segoe UI', Roboto, sans-serif; max-width: 800px; margin: 50px auto; padding: 20px; background: #f5f5f5; }
    .container { background: white; padding: 40px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }
    h1 { color: #1a237e; }
    .features { display: grid; grid-template-columns: repeat(2, 1fr); gap: 16px; margin: 24px 0; }
    .feature { background: #f5f5f5; padding: 16px; border-radius: 8px; }
    .feature h3 { color: #0d47a1; margin: 0 0 8px; }
    a.btn { display: inline-block; background: #1a237e; color: white; padding: 12px 24px; text-decoration: none; border-radius: 6px; margin-right: 10px; }
    .footer { margin-top: 32px; padding-top: 16px; border-top: 1px solid #e0e0e0; color: #666; font-size: 0.9em; }
  </style>
</head>
<body>
  <div class="container">
    <h1>API Security Testing Platform</h1>
    <p>Automated API security testing using OWASP API Security Top 10 (2023).</p>
    <div class="features">
      <div class="feature"><h3>API1 BOLA</h3><p>Object-level authorization checks incl. cross-user tests</p></div>
      <div class="feature"><h3>API2 Authentication</h3><p>Missing / invalid / weak token handling</p></div>
      <div class="feature"><h3>API3 Data Exposure</h3><p>Sensitive fields and verbose errors in responses</p></div>
      <div class="feature"><h3>API4 Rate Limiting</h3><p>Bounded bursts to detect missing throttling</p></div>
      <div class="feature"><h3>API8 Injection</h3><p>SQL, NoSQL and command injection probes</p></div>
      <div class="feature"><h3>Reports</h3><p>JSON, HTML and PDF with remediation guidance</p></div>
    </div>
    <a class="btn" href="/docs">API Documentation</a>
    <a class="btn" href="/redoc">ReDoc</a>
    <div class="footer">
      <p><strong>BITS Pilani MTech Dissertation Project</strong></p>
      <p>Student: Muskan Sabharwal (2024TM93561) | Course: SE ZG628T</p>
    </div>
  </div>
</body>
</html>"""


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=True)
