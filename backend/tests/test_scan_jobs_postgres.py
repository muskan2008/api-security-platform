"""Live PostgreSQL queue regressions; set TEST_DATABASE_URL to a test database.

Every test uses a unique schema, leaving all pre-existing tables untouched.
"""
import os
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager

import pytest
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import sessionmaker

from app.core.database import Base
from app.models.models import Scan
from app.models.scan_job import ScanJob
from app.services import job_service, scan_service
from . import test_scan_jobs as shared


@pytest.fixture
def queue(monkeypatch):
    url = os.getenv("TEST_DATABASE_URL", "")
    if not url.startswith(("postgresql://", "postgresql+psycopg2://")):
        pytest.skip("Set TEST_DATABASE_URL to a dedicated PostgreSQL test database")
    schema = f"queue_test_{uuid.uuid4().hex}"
    root = create_engine(url, pool_pre_ping=True)
    engine = root.execution_options(schema_translate_map={None: schema})
    factory = sessionmaker(bind=engine, expire_on_commit=False)

    @contextmanager
    def scope():
        with factory() as db:
            try:
                yield db
                db.commit()
            except Exception:
                db.rollback()
                raise

    monkeypatch.setenv("SCAN_EXECUTION_MODE", "durable")
    monkeypatch.setenv("SCAN_JOB_KEY", "postgres-job-key-separate-from-jwt-123456789")
    monkeypatch.delenv("SCAN_JOB_KEY_FILE", raising=False)
    monkeypatch.setenv("SCAN_JOB_GLOBAL_LIMIT", "100")
    monkeypatch.setenv("SCAN_JOB_USER_LIMIT", "100")
    monkeypatch.setattr(job_service.settings, "OUTBOUND_POLICY_ENFORCED", False)
    monkeypatch.setattr(job_service.settings, "ALLOWED_TARGET_HOSTS", "localhost,127.0.0.1,vuln.test")
    monkeypatch.setattr(job_service, "session_scope", scope)
    monkeypatch.setattr(scan_service, "generate_reports", lambda *a, **kw: {})
    try:
        with root.begin() as conn:
            conn.execute(text(f'CREATE SCHEMA "{schema}"'))
        Base.metadata.create_all(engine)
        yield factory, None
    finally:
        with root.begin() as conn:
            conn.execute(text(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE'))
        root.dispose()


def test_postgres_concurrent_claim_is_exclusive(queue):
    shared.test_multiworker_claim_is_exclusive(queue)


def test_postgres_concurrent_admission_is_bounded(queue, monkeypatch):
    shared.test_global_admission_serializes_and_leaves_no_orphan(queue, monkeypatch)


def test_postgres_expired_lease_recovery_fences_stale_worker(queue):
    shared.test_expired_lease_reclaimed_and_stale_worker_fenced(queue)


def test_postgres_retry_limit_scrubs_terminal_credentials(queue, monkeypatch):
    shared.test_retry_bound_and_terminal_ciphertext_cleanup(queue, monkeypatch)


def test_postgres_success_scrubs_terminal_credentials(queue, monkeypatch):
    shared.test_worker_success_redacts_results_and_cleans_payload(queue, monkeypatch)


def test_postgres_claim_skips_locked_candidate(queue):
    factory, _ = queue
    first = shared.enqueue(factory)
    second = shared.enqueue(factory)
    with ThreadPoolExecutor(max_workers=1) as pool:
        with factory() as blocker:
            blocker.execute(select(ScanJob).where(ScanJob.scan_id == first).with_for_update()).scalar_one()
            try:
                claimed = pool.submit(job_service.claim_job).result(timeout=5)
                assert claimed is not None and claimed[0] == second
            finally:
                blocker.rollback()


def test_postgres_many_workers_claim_each_job_once(queue):
    factory, _ = queue
    ids = {shared.enqueue(factory) for _ in range(10)}
    with ThreadPoolExecutor(max_workers=12) as pool:
        claims = list(pool.map(lambda _: job_service.claim_job(), range(20)))
    claimed = [claim[0] for claim in claims if claim]
    assert len(claimed) == len(set(claimed)) == 10
    assert set(claimed) == ids
    with factory() as db:
        assert db.query(Scan).filter(Scan.status == "running").count() == 10
        assert all(job.attempts == 1 for job in db.query(ScanJob).all())
