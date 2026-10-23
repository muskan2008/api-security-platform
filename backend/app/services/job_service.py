"""Encrypted, transactionally admitted, lease-fenced scan execution.

Jobs are at-least-once: after a lost lease a scan may run again, but a stale
worker cannot publish results. Use dedicated test identities on scan targets.
Each attempt has a total asynchronous execution deadline; timeouts retry with
the normal attempt bound, then fail and erase the encrypted credentials.
"""
import asyncio
import base64
import hashlib
import json
import os
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import HTTPException
from sqlalchemy import and_, or_, select, update

from ..core.config import settings
from ..core.database import session_scope
from ..core.security import redact_evidence, validate_outbound_url
from ..models.models import Scan
from ..models.scan_job import ScanJob, ScanQueueLock, ScanWorkerHeartbeat
from ..scanner.scanner import ScanConfig, SecurityScanner
from . import scan_service


@dataclass(frozen=True)
class QueueSettings:
    global_limit: int
    user_limit: int
    lease_seconds: int
    max_attempts: int
    retry_seconds: int
    poll_seconds: int
    timeout_seconds: int


def durable_mode() -> bool:
    mode = os.getenv("SCAN_EXECUTION_MODE", "inline").lower()
    if mode not in ("inline", "durable"):
        raise RuntimeError("SCAN_EXECUTION_MODE must be inline or durable")
    if mode == "durable":
        queue_settings()
        _cipher()
    return mode == "durable"


def queue_settings() -> QueueSettings:
    def number(name, default, minimum=1):
        try:
            value = int(os.getenv(name, str(default)))
            if value < minimum:
                raise ValueError
            return value
        except ValueError:
            raise RuntimeError(f"{name} must be an integer >= {minimum}") from None

    return QueueSettings(
        number("SCAN_JOB_GLOBAL_LIMIT", 100),
        number("SCAN_JOB_USER_LIMIT", 10),
        number("SCAN_JOB_LEASE_SECONDS", 60, 3),
        number("SCAN_JOB_MAX_ATTEMPTS", 3),
        number("SCAN_JOB_RETRY_SECONDS", 5),
        number("SCAN_JOB_POLL_SECONDS", 2),
        number("SCAN_JOB_TIMEOUT_SECONDS", 900),
    )


def _cipher():
    from cryptography.fernet import Fernet

    key = os.getenv("SCAN_JOB_KEY", "")
    key_file = os.getenv("SCAN_JOB_KEY_FILE")
    if key_file:
        if key:
            raise RuntimeError("Set only one of SCAN_JOB_KEY or SCAN_JOB_KEY_FILE")
        try:
            key = Path(key_file).read_text(encoding="utf-8").strip()
        except (OSError, UnicodeError):
            raise RuntimeError("SCAN_JOB_KEY_FILE must reference a readable UTF-8 secret") from None
    if len(key.encode()) < 32 or key == settings.SECRET_KEY:
        raise RuntimeError("Durable scans require a separate SCAN_JOB_KEY of at least 32 bytes")
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(key.encode()).digest()))


def _clean(value, secrets):
    if isinstance(value, dict):
        return {_clean(k, secrets): _clean(v, secrets) for k, v in value.items()}
    if isinstance(value, list):
        return [_clean(v, secrets) for v in value]
    if isinstance(value, str):
        for secret in sorted(set(filter(None, secrets)), key=len, reverse=True):
            value = value.replace(secret, "[REDACTED]")
    return value


def _secrets(config):
    return [config.auth_token, config.auth_token_secondary, *config.custom_headers.values()]


def enqueue_scan(db, *, target_url, user, source, config, spec_content=None,
                 parsed=None, spec_url=None, source_metadata=None, callback_url=None, project_id=None):
    """Commit scan and encrypted job together, or leave neither behind."""
    limits = queue_settings()
    cipher = _cipher()
    # URLs are public scan metadata. Never accept embedded credentials here.
    for url in (target_url, spec_url, callback_url):
        if url:
            parts = urlsplit(url)
            if parts.username or parts.password or parts.query or parts.fragment:
                raise HTTPException(400, "Durable scan URLs cannot contain credentials, queries or fragments")
    if spec_content and len(spec_content.encode()) > settings.MAX_SPEC_SIZE_BYTES:
        raise HTTPException(413, "Specification file is too large")
    # Do not serialize transport (which is an in-process testing facility).
    payload_config = {
        name: getattr(config, name) for name in config.__dataclass_fields__ if name != "transport"
    }
    encrypted = cipher.encrypt(json.dumps({
        "config": payload_config, "spec_content": spec_content, "spec_url": spec_url,
    }).encode()).decode()
    owner_key = str(user.id) if user else "ci"
    try:
        dialect = db.get_bind().dialect.name
        if dialect == "postgresql":
            from sqlalchemy.dialects.postgresql import insert
        elif dialect == "sqlite":
            from sqlalchemy.dialects.sqlite import insert
        else:
            raise RuntimeError("Durable scans require PostgreSQL or SQLite")
        db.execute(insert(ScanQueueLock).values(id=1, version=0).on_conflict_do_nothing())
        db.execute(update(ScanQueueLock).where(ScanQueueLock.id == 1).values(version=0))
        active = db.query(ScanJob).filter(ScanJob.status.in_(("queued", "running")))
        if active.count() >= limits.global_limit:
            raise HTTPException(429, "Global scan queue capacity reached", headers={"Retry-After": "30"})
        if active.filter(ScanJob.owner_key == owner_key).count() >= limits.user_limit:
            raise HTTPException(429, "User scan queue capacity reached", headers={"Retry-After": "30"})
        scan = scan_service.create_scan_record(
            db, target_url=target_url, user=user, source=source, config=config,
            source_metadata=_clean(redact_evidence(source_metadata or {}), _secrets(config)),
            callback_url=callback_url, commit=False, project_id=project_id,
        )
        # Raw specifications can embed credentials; keep them only in ciphertext.
        scan.total_endpoints = len(parsed.endpoints) if parsed else 0
        scan.config = _clean(config.public_dict(), _secrets(config))
        db.add(ScanJob(
            scan_id=scan.id, owner_key=owner_key, encrypted_payload=encrypted,
            max_attempts=limits.max_attempts,
        ))
        db.commit()
        return scan
    except Exception:
        db.rollback()
        raise


def _eligible(now):
    return or_(
        and_(ScanJob.status == "queued", ScanJob.available_at <= now),
        and_(ScanJob.status == "running", ScanJob.lease_until <= now),
    )


def _fence(scan_id, token, now):
    return and_(
        ScanJob.scan_id == scan_id, ScanJob.status == "running",
        ScanJob.lease_token == token, ScanJob.lease_until > now,
    )


def claim_job():
    """Atomic compare-and-swap claim; PostgreSQL workers skip locked rows."""
    limits = queue_settings()
    now = datetime.utcnow()
    with session_scope() as db:
        candidates = select(ScanJob.scan_id).where(_eligible(now)).order_by(
            ScanJob.available_at, ScanJob.scan_id,
        ).limit(1)
        if db.get_bind().dialect.name == "postgresql":
            candidates = candidates.with_for_update(skip_locked=True)
        token = str(uuid.uuid4())
        claimed = db.execute(
            update(ScanJob).where(
                ScanJob.scan_id == candidates.scalar_subquery(), _eligible(now),
            ).values(
                status="running", lease_token=token,
                lease_until=now + timedelta(seconds=limits.lease_seconds),
            ).returning(ScanJob.scan_id),
            execution_options={"synchronize_session": False},
        ).scalar_one_or_none()
        if not claimed:
            return None
        job = db.get(ScanJob, claimed)
        scan = db.get(Scan, claimed)
        if job.attempts >= job.max_attempts:
            _terminal(job, scan, "failed", "Scan retry limit exhausted")
            return None
        job.attempts += 1
        scan.status = "running"
        scan.started_at = scan.started_at or now
        return claimed, token, job.encrypted_payload


def heartbeat(scan_id, token):
    now = datetime.utcnow()
    with session_scope() as db:
        return bool(db.execute(update(ScanJob).where(_fence(scan_id, token, now)).values(
            lease_until=now + timedelta(seconds=queue_settings().lease_seconds),
        )).rowcount)


def _terminal(job, scan, status, error=None):
    job.status = scan.status = status
    job.completed_at = scan.completed_at = datetime.utcnow()
    job.encrypted_payload = job.lease_token = job.lease_until = None
    job.last_error = error
    if error:
        scan.errors = [error]


def retry_job(scan_id, token, *, timed_out=False):
    now = datetime.utcnow()
    reason = "Scan execution timed out" if timed_out else "Scan execution failed"
    with session_scope() as db:
        locked = db.execute(update(ScanJob).where(_fence(scan_id, token, now)).values(
            lease_until=ScanJob.lease_until,
        )).rowcount
        if not locked:
            return False
        job, scan = db.get(ScanJob, scan_id), db.get(Scan, scan_id)
        if job.attempts >= job.max_attempts:
            _terminal(job, scan, "failed", f"{reason}; retry limit exhausted")
        else:
            job.status = "queued"
            scan.status = "pending"
            job.available_at = now + timedelta(
                seconds=queue_settings().retry_seconds * (2 ** (job.attempts - 1)),
            )
            job.lease_token = job.lease_until = None
            job.last_error = f"{reason}; retry scheduled"
        return True


def _publish(scan_id, token, result, config):
    now = datetime.utcnow()
    with session_scope() as db:
        if not db.execute(update(ScanJob).where(_fence(scan_id, token, now)).values(
            lease_until=ScanJob.lease_until,
        )).rowcount:
            return None
        scan, job = db.get(Scan, scan_id), db.get(ScanJob, scan_id)
        # Redact exact supplied secrets everywhere, including scanner error strings.
        secrets = _secrets(config)
        result.errors = _clean(result.errors, secrets)
        for finding in result.vulnerabilities:
            for name, value in vars(finding).items():
                setattr(finding, name, _clean(value, secrets))
        scan_service._store_result(db, scan, result)
        db.flush()
        try:
            scan_service.generate_reports(db, scan, commit=False)
        except Exception:
            scan.errors = list(scan.errors or []) + ["Report generation failed"]
        _terminal(job, scan, "completed")
        return scan.callback_url, scan_service.scan_summary(scan)


async def execute_job(claim):
    """Execute with heartbeat, and discard results if ownership is lost."""
    scan_id, token, ciphertext = claim
    task = asyncio.current_task()
    loop = asyncio.get_running_loop()
    timeout = queue_settings().timeout_seconds
    deadline = loop.time() + timeout

    async def maintain_lease():
        while True:
            await asyncio.sleep(queue_settings().lease_seconds / 3)
            try:
                owned = heartbeat(scan_id, token)
            except Exception:
                owned = False
            if not owned:
                task.cancel()
                return

    async def attempt():
        payload = json.loads(_cipher().decrypt(ciphertext.encode()))
        config = ScanConfig(**payload["config"])
        validate_outbound_url(config.target_url, "target")
        spec = payload["spec_content"]
        if not spec:
            spec = await scan_service.fetch_spec(payload["spec_url"], settings.MAX_SPEC_SIZE_BYTES)
        result = await SecurityScanner().scan(spec, config, scan_id=scan_id)
        # Do not publish late results even if a dependency suppresses cancellation.
        if loop.time() >= deadline:
            raise asyncio.TimeoutError
        if result.status != "completed":
            retry_job(scan_id, token)
            return
        published = _publish(scan_id, token, result, config)
        if published and published[0]:
            await scan_service.send_callback(*published)

    pulse = asyncio.create_task(maintain_lease())
    try:
        await asyncio.wait_for(attempt(), timeout=timeout)
    except asyncio.TimeoutError:
        retry_job(scan_id, token, timed_out=True)
    except asyncio.CancelledError:
        retry_job(scan_id, token)
        raise
    except Exception:
        # Exception strings may contain credentials or spec fragments.
        retry_job(scan_id, token)
    finally:
        pulse.cancel()
        await asyncio.gather(pulse, return_exceptions=True)


def record_worker_heartbeat(worker_id):
    with session_scope() as db:
        row = db.get(ScanWorkerHeartbeat, worker_id)
        if row is None:
            db.add(ScanWorkerHeartbeat(id=worker_id, last_seen=datetime.utcnow()))
        else:
            row.last_seen = datetime.utcnow()


def worker_is_ready(db):
    cutoff = datetime.utcnow() - timedelta(seconds=queue_settings().lease_seconds)
    return db.query(ScanWorkerHeartbeat).filter(
        ScanWorkerHeartbeat.last_seen > cutoff,
    ).first() is not None
