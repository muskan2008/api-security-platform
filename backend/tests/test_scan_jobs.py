"""Durable queue integration tests using independent, file-backed connections."""
import asyncio
import json
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path

import pytest
import httpx
from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.database import Base
from app.detectors.base import DetectorResult
from app.models.models import ApiSpecification, Scan, User
from app.models.scan_job import ScanJob
from app.scanner.scanner import ScanConfig, ScanResult
from app.services import job_service, scan_service
from app.services.scan_service import fetch_spec as original_fetch_spec, send_callback as original_send_callback


@pytest.fixture(autouse=True)
def _isolate_outbound_test_policy(monkeypatch):
    monkeypatch.setattr(job_service.settings, "OUTBOUND_POLICY_ENFORCED", False)
    monkeypatch.setattr(job_service.settings, "ALLOWED_TARGET_HOSTS", "localhost,127.0.0.1,vuln.test")


@pytest.fixture
def queue(monkeypatch):
    path = Path.cwd() / f"queue-test-{uuid.uuid4().hex}.db"
    engine = create_engine(f"sqlite:///{path}", connect_args={"check_same_thread": False})
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    Base.metadata.create_all(engine)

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
    monkeypatch.setenv("SCAN_JOB_KEY", "test-job-encryption-key-separate-from-jwt-123456")
    monkeypatch.delenv("SCAN_JOB_KEY_FILE", raising=False)
    monkeypatch.setenv("SCAN_JOB_GLOBAL_LIMIT", "100")
    monkeypatch.setenv("SCAN_JOB_USER_LIMIT", "10")
    monkeypatch.setattr(job_service, "session_scope", scope)
    monkeypatch.setattr(scan_service, "generate_reports", lambda *a, **kw: {})
    yield factory, path
    engine.dispose()
    path.unlink(missing_ok=True)


def enqueue(factory, *, token="credential-A-never-plaintext", **kwargs):
    with factory() as db:
        return job_service.enqueue_scan(
            db, target_url="http://vuln.test", user=kwargs.pop("user", None), source="test",
            config=ScanConfig(
                target_url="http://vuln.test", auth_token=token,
                auth_token_secondary="credential-B-never-plaintext",
                custom_headers={"X-Test-Secret": "header-value-never-plaintext"},
            ),
            spec_content=kwargs.pop("spec_content", '{"embedded":"spec-secret-never-plaintext"}'),
            **kwargs,
        ).id


def test_real_persistence_and_encryption(queue):
    factory, path = queue
    scan_id = enqueue(factory, source_metadata={
        "note": "credential-A-never-plaintext",
        "api_key": "metadata-only-secret",
        "nested": [{"trace": "header-value-never-plaintext"}],
    })
    with factory() as db:
        scan, job = db.get(Scan, scan_id), db.get(ScanJob, scan_id)
        assert scan.status == "pending"
        assert scan.specification_id is None
        assert db.query(ApiSpecification).count() == 0
        assert scan.source_metadata["note"] == "[REDACTED]"
        payload = json.loads(job_service._cipher().decrypt(job.encrypted_payload.encode()))
        assert payload["config"]["auth_token"] == "credential-A-never-plaintext"
        assert payload["config"]["custom_headers"]["X-Test-Secret"] == "header-value-never-plaintext"
        assert "transport" not in payload["config"]
    persisted = path.read_bytes()
    for secret in (
        b"credential-A-never-plaintext", b"credential-B-never-plaintext",
        b"header-value-never-plaintext", b"spec-secret-never-plaintext",
        b"metadata-only-secret",
    ):
        assert secret not in persisted


def test_expired_lease_reclaimed_and_stale_worker_fenced(queue):
    factory, _ = queue
    scan_id = enqueue(factory)
    first = job_service.claim_job()
    assert first[0] == scan_id
    assert job_service.claim_job() is None
    with factory() as db:
        db.get(ScanJob, scan_id).lease_until = datetime.utcnow() - timedelta(seconds=1)
        db.commit()
    second = job_service.claim_job()
    assert second[0] == scan_id and second[1] != first[1]
    assert not job_service.heartbeat(scan_id, first[1])
    assert not job_service.retry_job(scan_id, first[1])
    result = ScanResult(scan_id, "http://vuln.test", datetime.utcnow(), status="completed")
    assert job_service._publish(scan_id, first[1], result, ScanConfig("http://vuln.test")) is None
    assert job_service.heartbeat(scan_id, second[1])
    with factory() as db:
        assert db.get(ScanJob, scan_id).attempts == 2


def test_multiworker_claim_is_exclusive(queue):
    factory, _ = queue
    enqueue(factory)
    with ThreadPoolExecutor(max_workers=6) as pool:
        claims = list(pool.map(lambda _: job_service.claim_job(), range(6)))
    assert sum(c is not None for c in claims) == 1


def test_retry_bound_and_terminal_ciphertext_cleanup(queue, monkeypatch):
    factory, _ = queue
    monkeypatch.setenv("SCAN_JOB_MAX_ATTEMPTS", "2")
    scan_id = enqueue(factory)
    first = job_service.claim_job()
    assert job_service.retry_job(*first[:2])
    with factory() as db:
        db.get(ScanJob, scan_id).available_at = datetime.utcnow() - timedelta(seconds=1)
        db.commit()
    second = job_service.claim_job()
    assert job_service.retry_job(*second[:2])
    with factory() as db:
        job, scan = db.get(ScanJob, scan_id), db.get(Scan, scan_id)
        assert job.status == scan.status == "failed"
        assert job.encrypted_payload is job.lease_token is job.lease_until is None
        assert job.attempts == 2
    assert job_service.claim_job() is None


def test_crashed_final_attempt_is_terminal_on_reclaim(queue, monkeypatch):
    factory, _ = queue
    monkeypatch.setenv("SCAN_JOB_MAX_ATTEMPTS", "1")
    scan_id = enqueue(factory)
    job_service.claim_job()
    with factory() as db:
        db.get(ScanJob, scan_id).lease_until = datetime.utcnow() - timedelta(seconds=1)
        db.commit()
    assert job_service.claim_job() is None
    with factory() as db:
        assert db.get(ScanJob, scan_id).encrypted_payload is None
        assert db.get(Scan, scan_id).status == "failed"


def test_global_admission_serializes_and_leaves_no_orphan(queue, monkeypatch):
    factory, _ = queue
    monkeypatch.setenv("SCAN_JOB_GLOBAL_LIMIT", "1")

    def attempt(_):
        try:
            return enqueue(factory)
        except HTTPException as exc:
            assert exc.status_code == 429
            return None

    with ThreadPoolExecutor(max_workers=4) as pool:
        accepted = list(pool.map(attempt, range(4)))
    assert sum(v is not None for v in accepted) == 1
    with factory() as db:
        assert db.query(Scan).count() == db.query(ScanJob).count() == 1


def test_per_user_admission(queue, monkeypatch):
    factory, _ = queue
    monkeypatch.setenv("SCAN_JOB_USER_LIMIT", "1")
    with factory() as db:
        users = [User(email=f"queue-{i}@test.example", hashed_password="unused") for i in range(2)]
        db.add_all(users)
        db.commit()
    enqueue(factory, user=users[0])
    with pytest.raises(HTTPException, match="User scan queue"):
        enqueue(factory, user=users[0])
    enqueue(factory, user=users[1])


def test_atomic_enqueue_rollback(queue, monkeypatch):
    factory, _ = queue
    with factory() as db:
        def fail():
            raise RuntimeError("simulated commit failure")
        monkeypatch.setattr(db, "commit", fail)
        with pytest.raises(RuntimeError, match="simulated"):
            job_service.enqueue_scan(
                db, target_url="http://vuln.test", user=None, source="test",
                config=ScanConfig("http://vuln.test"), spec_content="{}",
            )
    with factory() as db:
        assert db.query(Scan).count() == db.query(ScanJob).count() == 0


def test_worker_success_redacts_results_and_cleans_payload(queue, monkeypatch):
    factory, _ = queue
    scan_id = enqueue(factory)

    async def fake_scan(self, spec, config, scan_id):
        assert config.auth_token == "credential-A-never-plaintext"
        return ScanResult(
            scan_id, config.target_url, datetime.utcnow(), completed_at=datetime.utcnow(),
            status="completed", errors=["credential-A-never-plaintext"],
            vulnerabilities=[DetectorResult(
                detector_name="test", owasp_category="test", severity="low",
                title="credential-B-never-plaintext", description="test",
                endpoint_path="/", endpoint_method="GET",
                evidence={"body": "header-value-never-plaintext"},
                remediation="test",
            )],
        )

    monkeypatch.setattr(job_service.SecurityScanner, "scan", fake_scan)
    asyncio.run(job_service.execute_job(job_service.claim_job()))
    with factory() as db:
        scan, job = db.get(Scan, scan_id), db.get(ScanJob, scan_id)
        assert scan.status == job.status == "completed"
        assert job.encrypted_payload is None
        assert scan.errors == ["[REDACTED]"]
        assert scan.vulnerabilities[0].title == "[REDACTED]"
        assert scan.vulnerabilities[0].evidence["body"] == "[REDACTED]"


def test_worker_failure_does_not_persist_exception_credentials(queue, monkeypatch):
    factory, _ = queue
    scan_id = enqueue(factory)

    async def fail(*a, **kw):
        raise ValueError("credential-A-never-plaintext")

    monkeypatch.setattr(job_service.SecurityScanner, "scan", fail)
    asyncio.run(job_service.execute_job(job_service.claim_job()))
    with factory() as db:
        job = db.get(ScanJob, scan_id)
        assert job.status == "queued" and job.attempts == 1
        assert "credential-A" not in job.last_error


def test_worker_policy_rejects_target_before_mocked_scanner(queue, monkeypatch):
    from app.core.security import TargetNotAllowedError

    factory, _ = queue
    scan_id = enqueue(factory)
    monkeypatch.setattr(job_service.settings, "OUTBOUND_POLICY_ENFORCED", True)
    monkeypatch.setattr(job_service.settings, "OUTBOUND_ALLOWED_PORTS", "443")
    called = []

    async def must_not_scan(*args, **kwargs):
        called.append(True)
        raise AssertionError("Disallowed target must be rejected before scanner execution")

    monkeypatch.setattr(job_service.SecurityScanner, "scan", must_not_scan)
    with pytest.raises(TargetNotAllowedError, match="port is not permitted"):
        job_service.validate_outbound_url("http://vuln.test", "target")
    asyncio.run(job_service.execute_job(job_service.claim_job()))
    with factory() as db:
        assert db.get(Scan, scan_id).status == "pending"
        assert db.get(ScanJob, scan_id).status == "queued"
    assert called == []


def test_total_job_timeout_retries_then_fails_and_scrubs_credentials(queue, monkeypatch):
    factory, _ = queue
    monkeypatch.setenv("SCAN_JOB_TIMEOUT_SECONDS", "1")
    monkeypatch.setenv("SCAN_JOB_MAX_ATTEMPTS", "2")
    scan_id = enqueue(factory)
    cancelled = []

    async def trickle_forever(*args, **kwargs):
        try:
            while True:
                await asyncio.sleep(0.01)
        finally:
            cancelled.append(True)

    monkeypatch.setattr(job_service.SecurityScanner, "scan", trickle_forever)
    asyncio.run(job_service.execute_job(job_service.claim_job()))
    with factory() as db:
        job = db.get(ScanJob, scan_id)
        assert job.status == "queued"
        assert job.last_error == "Scan execution timed out; retry scheduled"
        assert job.encrypted_payload is not None
        job.available_at = datetime.utcnow() - timedelta(seconds=1)
        db.commit()
    asyncio.run(job_service.execute_job(job_service.claim_job()))
    with factory() as db:
        job, scan = db.get(ScanJob, scan_id), db.get(Scan, scan_id)
        assert job.status == scan.status == "failed"
        assert job.encrypted_payload is job.lease_token is job.lease_until is None
        assert scan.errors == ["Scan execution timed out; retry limit exhausted"]
    assert len(cancelled) == 2


def test_total_job_timeout_also_bounds_webhook_spec_download(queue, monkeypatch):
    factory, _ = queue
    monkeypatch.setenv("SCAN_JOB_TIMEOUT_SECONDS", "1")
    monkeypatch.setenv("SCAN_JOB_MAX_ATTEMPTS", "1")
    with factory() as db:
        scan_id = job_service.enqueue_scan(
            db, target_url="http://vuln.test", user=None, source="webhook",
            config=ScanConfig("http://vuln.test"), spec_url="http://vuln.test/openapi.yaml",
        ).id

    async def endless_download(*args, **kwargs):
        await asyncio.Event().wait()

    monkeypatch.setattr(scan_service, "fetch_spec", endless_download)
    asyncio.run(job_service.execute_job(job_service.claim_job()))
    with factory() as db:
        assert db.get(ScanJob, scan_id).encrypted_payload is None
        assert db.get(Scan, scan_id).status == "failed"


def test_timeout_cannot_finalize_job_after_lease_owner_changes(queue, monkeypatch):
    factory, _ = queue
    monkeypatch.setenv("SCAN_JOB_TIMEOUT_SECONDS", "1")
    scan_id = enqueue(factory)

    async def stolen_lease(*args, **kwargs):
        with factory() as db:
            db.get(ScanJob, scan_id).lease_token = "new-worker-lease"
            db.commit()
        await asyncio.Event().wait()

    monkeypatch.setattr(job_service.SecurityScanner, "scan", stolen_lease)
    asyncio.run(job_service.execute_job(job_service.claim_job()))
    with factory() as db:
        job = db.get(ScanJob, scan_id)
        assert job.status == "running"
        assert job.lease_token == "new-worker-lease"
        assert job.encrypted_payload is not None
        assert db.get(Scan, scan_id).status == "running"


def test_late_result_cannot_publish_when_scanner_suppresses_timeout_cancellation(queue, monkeypatch):
    factory, _ = queue
    monkeypatch.setenv("SCAN_JOB_TIMEOUT_SECONDS", "1")
    monkeypatch.setenv("SCAN_JOB_MAX_ATTEMPTS", "1")
    scan_id = enqueue(factory)

    async def suppress_cancel(self, spec, config, scan_id):
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            return ScanResult(
                scan_id, config.target_url, datetime.utcnow(),
                completed_at=datetime.utcnow(), status="completed",
            )

    monkeypatch.setattr(job_service.SecurityScanner, "scan", suppress_cancel)
    asyncio.run(job_service.execute_job(job_service.claim_job()))
    with factory() as db:
        assert db.get(Scan, scan_id).status == "failed"
        assert db.get(ScanJob, scan_id).encrypted_payload is None


def test_key_required_and_separate(queue, monkeypatch):
    monkeypatch.delenv("SCAN_JOB_KEY")
    with pytest.raises(RuntimeError, match="SCAN_JOB_KEY"):
        job_service.durable_mode()
    monkeypatch.setenv("SCAN_JOB_KEY", job_service.settings.SECRET_KEY)
    with pytest.raises(RuntimeError, match="separate"):
        job_service.durable_mode()
    monkeypatch.setenv("SCAN_EXECUTION_MODE", "inline")
    assert not job_service.durable_mode()


def test_key_file_supported_and_misconfiguration_rejected(queue, monkeypatch):
    _, database_path = queue
    secret_file = database_path.with_suffix(".key")
    secret_file.write_text("distinct-file-secret-of-at-least-thirty-two-bytes\n", encoding="utf-8")
    monkeypatch.delenv("SCAN_JOB_KEY")
    monkeypatch.setenv("SCAN_JOB_KEY_FILE", str(secret_file))
    try:
        assert job_service.durable_mode()
        monkeypatch.setenv("SCAN_JOB_KEY", "ambiguous-second-key")
        with pytest.raises(RuntimeError, match="only one"):
            job_service.durable_mode()
        monkeypatch.delenv("SCAN_JOB_KEY")
        secret_file.unlink()
        with pytest.raises(RuntimeError, match="readable"):
            job_service.durable_mode()
    finally:
        secret_file.unlink(missing_ok=True)


def test_fernet_generated_key_is_accepted(queue, monkeypatch):
    from cryptography.fernet import Fernet

    monkeypatch.setenv("SCAN_JOB_KEY", Fernet.generate_key().decode("ascii"))
    assert job_service.durable_mode()
    factory, _ = queue
    scan_id = enqueue(factory)
    with factory() as db:
        job = db.get(ScanJob, scan_id)
        payload = json.loads(job_service._cipher().decrypt(job.encrypted_payload.encode()))
        assert payload["config"]["auth_token"] == "credential-A-never-plaintext"


def test_worker_readiness_requires_fresh_database_heartbeat(queue):
    factory, _ = queue
    with factory() as db:
        assert not job_service.worker_is_ready(db)
    job_service.record_worker_heartbeat("test-worker")
    with factory() as db:
        assert job_service.worker_is_ready(db)
        from app.models.scan_job import ScanWorkerHeartbeat
        db.get(ScanWorkerHeartbeat, "test-worker").last_seen = (
            datetime.utcnow() - timedelta(seconds=job_service.queue_settings().lease_seconds + 1)
        )
        db.commit()
    with factory() as db:
        assert not job_service.worker_is_ready(db)


def test_worker_module_heartbeats_and_gracefully_stops(queue, monkeypatch):
    from app import worker
    from app.models.scan_job import ScanWorkerHeartbeat

    factory, _ = queue
    monkeypatch.setenv("SCAN_JOB_LEASE_SECONDS", "3")
    monkeypatch.setattr(worker, "session_scope", job_service.session_scope)
    scan_id = enqueue(factory)
    callbacks = {}

    async def fake_scan(self, spec, config, scan_id):
        with factory() as db:
            lease = db.get(ScanJob, scan_id).lease_until
            assert job_service.worker_is_ready(db)
        await asyncio.sleep(1.25)
        with factory() as db:
            assert db.get(ScanJob, scan_id).lease_until > lease
        next(iter(callbacks.values()))()
        return ScanResult(
            scan_id, config.target_url, datetime.utcnow(),
            completed_at=datetime.utcnow(), status="completed",
        )

    monkeypatch.setattr(job_service.SecurityScanner, "scan", fake_scan)

    async def scenario():
        loop = asyncio.get_running_loop()
        monkeypatch.setattr(loop, "add_signal_handler", lambda sig, callback: callbacks.update({sig: callback}))
        await asyncio.wait_for(worker.serve(), timeout=6)

    asyncio.run(scenario())
    with factory() as db:
        assert db.get(Scan, scan_id).status == "completed"
        assert db.query(ScanWorkerHeartbeat).count() == 0


def test_worker_healthcheck_exit_code_tracks_persistent_freshness(queue, monkeypatch):
    from app import worker

    monkeypatch.setattr(worker, "session_scope", job_service.session_scope)
    monkeypatch.setattr(worker, "init_db", lambda: None)
    monkeypatch.setattr(worker, "validate_production_settings", lambda: None)
    assert worker.main(["--healthcheck"]) == 1
    job_service.record_worker_heartbeat("healthcheck-worker")
    assert worker.main(["--healthcheck"]) == 0


def test_webhook_spec_fetch_executes_from_persisted_job(queue, monkeypatch, spec_text):
    factory, _ = queue
    with factory() as db:
        scan_id = job_service.enqueue_scan(
            db, target_url="http://vuln.test", user=None, source="webhook",
            config=ScanConfig("http://vuln.test"), spec_url="http://vuln.test/openapi.yaml",
        ).id

    async def fake_scan(self, spec, config, scan_id):
        assert spec == spec_text
        return ScanResult(
            scan_id, config.target_url, datetime.utcnow(),
            completed_at=datetime.utcnow(), status="completed",
        )

    monkeypatch.setattr(job_service.SecurityScanner, "scan", fake_scan)
    asyncio.run(job_service.execute_job(job_service.claim_job()))
    with factory() as db:
        assert db.get(Scan, scan_id).status == "completed"
        assert db.get(ScanJob, scan_id).encrypted_payload is None


def test_durable_api_upload_quick_and_webhook_all_enqueue(client, auth_headers, monkeypatch, spec_text):
    monkeypatch.setenv("SCAN_EXECUTION_MODE", "durable")
    monkeypatch.setenv("SCAN_JOB_KEY", "test-job-encryption-key-separate-from-jwt-123456")
    monkeypatch.setenv("SCAN_JOB_GLOBAL_LIMIT", "100")
    monkeypatch.setenv("SCAN_JOB_USER_LIMIT", "10")

    async def no_inline_scan(*args, **kwargs):
        raise AssertionError("Durable API must not execute scanner or fetch remote specs")

    monkeypatch.setattr(scan_service, "execute_scan", no_inline_scan)
    monkeypatch.setattr(scan_service, "fetch_spec", no_inline_scan)
    webhook_response = client.post(
        "/api/v1/webhook/trigger", headers={"X-API-Key": "ci-test-key"},
        json={"target_url": "http://vuln.test", "spec_url": "http://vuln.test/openapi.yaml"},
    )
    assert webhook_response.status_code == 202, webhook_response.text
    assert webhook_response.json()["status"] == "pending"
    for endpoint in ("/api/v1/scans", "/api/v1/quick-scan"):
        response = client.post(
            endpoint, headers=auth_headers,
            files={"spec_file": ("api.yaml", spec_text)},
            data={"target_url": "http://vuln.test", "enabled_detectors": "injection"},
        )
        assert response.status_code == 202, response.text
        assert response.json()["status"] == "pending"


def test_spec_download_is_incrementally_bounded(monkeypatch):
    from app.core import outbound

    consumed = []

    class Chunks(httpx.AsyncByteStream):
        async def __aiter__(self):
            for chunk in (b"ab", b"cd", b"ef"):
                consumed.append(chunk)
                yield chunk

    def make_client(**kwargs):
        return httpx.AsyncClient(transport=httpx.MockTransport(
            lambda request: httpx.Response(200, stream=Chunks()),
        ))

    monkeypatch.setattr(outbound, "outbound_client", make_client)
    with pytest.raises(ValueError, match="Specification exceeds"):
        asyncio.run(original_fetch_spec("http://vuln.test/openapi.yaml", 3))
    assert consumed == [b"ab", b"cd"]


def test_callback_http_failure_is_checked(monkeypatch, caplog):
    from app.core import outbound

    monkeypatch.setattr(
        outbound, "outbound_client",
        lambda **kw: httpx.AsyncClient(
            transport=httpx.MockTransport(lambda request: httpx.Response(503)),
        ),
    )
    asyncio.run(original_send_callback("http://vuln.test/callback", {"status": "completed"}))
    assert "failed" in caplog.text


def test_live_http_response_limit_stops_chunked_body(monkeypatch):
    from app.core import outbound

    monkeypatch.setattr(outbound.settings, "MAX_RESPONSE_BYTES", 5)
    monkeypatch.setattr(outbound.settings, "OUTBOUND_POLICY_ENFORCED", False)

    async def scenario():
        async def respond(reader, writer):
            try:
                await reader.readuntil(b"\r\n\r\n")
                writer.write(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                    b"4\r\nabcd\r\n4\r\nefgh\r\n4\r\nijkl\r\n0\r\n\r\n",
                )
                await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        server = await asyncio.start_server(respond, "127.0.0.1", 0)
        async with server:
            port = server.sockets[0].getsockname()[1]
            async with outbound.outbound_client(timeout=2) as client:
                with pytest.raises(outbound.ResponseLimitExceeded, match="MAX_RESPONSE_BYTES"):
                    await client.get(f"http://127.0.0.1:{port}/chunked")

    asyncio.run(scenario())


@pytest.mark.parametrize("threshold", [None, "critical", "low"])
def test_quality_gate_fails_closed_on_completed_scan_errors(threshold):
    from app.api.webhook_routes import quality_gate

    scan = Scan(status="completed", errors=["Transport or report generation failed"])
    assert quality_gate(scan, threshold)["passed"] is False
    scan.errors = []
    assert quality_gate(scan, threshold)["passed"] is True


@pytest.mark.parametrize("threshold", ["unknown", "", " ", 42])
def test_quality_gate_rejects_unknown_threshold(threshold):
    from app.api.webhook_routes import quality_gate

    with pytest.raises(HTTPException) as error:
        quality_gate(Scan(status="completed", errors=[]), threshold)
    assert error.value.status_code == 400


def test_webhook_rejects_unknown_severity_before_enqueue(client):
    for extra in ({"fail_on_severity": "typo"}, {"metadata": {"fail_on_severity": "typo"}}):
        response = client.post(
            "/api/v1/webhook/trigger", headers={"X-API-Key": "ci-test-key"},
            json={"target_url": "http://vuln.test", "spec_content": "{}", **extra},
        )
        assert response.status_code == 400, response.text


def test_result_rejects_unknown_query_severity(client):
    from app.core.database import SessionLocal

    with SessionLocal() as db:
        scan = Scan(
            id=uuid.uuid4().hex[:12], target_url="http://vuln.test",
            source="webhook", status="completed", errors=["incomplete"],
        )
        db.add(scan)
        db.commit()
        scan_id = scan.id
    try:
        response = client.get(
            f"/api/v1/webhook/result/{scan_id}?fail_on_severity=typo",
            headers={"X-API-Key": "ci-test-key"},
        )
        assert response.status_code == 400
        response = client.get(
            f"/api/v1/webhook/result/{scan_id}", headers={"X-API-Key": "ci-test-key"},
        )
        assert response.status_code == 200
        assert response.json()["gate"]["passed"] is False
    finally:
        with SessionLocal() as db:
            db.delete(db.get(Scan, scan_id))
            db.commit()


def test_inline_metadata_also_redacts_supplied_and_named_secrets(queue):
    factory, _ = queue
    with factory() as db:
        scan = scan_service.create_scan_record(
            db, target_url="http://vuln.test", user=None, source="test",
            config=ScanConfig("http://vuln.test", auth_token="inline-private-credential"),
            source_metadata={
                "trace": "saw inline-private-credential",
                "secret": "metadata-private-credential",
            },
        )
        persisted = json.dumps(scan.source_metadata)
        assert "inline-private-credential" not in persisted
        assert "metadata-private-credential" not in persisted
