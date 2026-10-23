"""Run a durable scanner worker with ``python -m app.worker``."""
import asyncio
import argparse
import logging
import signal
import uuid

from .core.config import validate_production_settings
from .core.database import init_db, session_scope
from .models.scan_job import ScanWorkerHeartbeat
from .services import job_service

logger = logging.getLogger(__name__)


async def serve():
    if not job_service.durable_mode():
        raise RuntimeError("The worker requires SCAN_EXECUTION_MODE=durable")
    stopping = asyncio.Event()
    loop = asyncio.get_running_loop()
    for name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, name, None)
        if sig is not None:
            try:
                loop.add_signal_handler(sig, stopping.set)
            except NotImplementedError:
                signal.signal(sig, lambda *_: loop.call_soon_threadsafe(stopping.set))
    worker_id = str(uuid.uuid4())
    limits = job_service.queue_settings()

    async def announce():
        while True:
            job_service.record_worker_heartbeat(worker_id)
            await asyncio.sleep(min(limits.lease_seconds / 3, limits.poll_seconds))

    beacon = asyncio.create_task(announce())
    active = None
    try:
        while not stopping.is_set():
            if beacon.done():
                await beacon
            try:
                claim = job_service.claim_job()
            except Exception:
                logger.error("Scan queue unavailable")
                claim = None
            if claim:
                active = asyncio.create_task(job_service.execute_job(claim))
                shutdown = asyncio.create_task(stopping.wait())
                done, _ = await asyncio.wait(
                    (active, shutdown, beacon), return_when=asyncio.FIRST_COMPLETED,
                )
                if beacon in done:
                    await beacon
                if shutdown in done and not active.done():
                    # Allow one lease period for a clean finish, then release/retry.
                    try:
                        await asyncio.wait_for(active, timeout=limits.lease_seconds)
                    except (asyncio.TimeoutError, asyncio.CancelledError):
                        pass
                shutdown.cancel()
                await asyncio.gather(shutdown, return_exceptions=True)
                await asyncio.gather(active, return_exceptions=True)
                active = None
            else:
                try:
                    await asyncio.wait_for(stopping.wait(), limits.poll_seconds)
                except asyncio.TimeoutError:
                    pass
    finally:
        if active and not active.done():
            active.cancel()
            await asyncio.gather(active, return_exceptions=True)
        beacon.cancel()
        await asyncio.gather(beacon, return_exceptions=True)
        with session_scope() as db:
            db.query(ScanWorkerHeartbeat).filter(ScanWorkerHeartbeat.id == worker_id).delete()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--healthcheck", action="store_true", help="Check durable worker heartbeat freshness")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO)
    try:
        validate_production_settings()
        if not job_service.durable_mode():
            raise RuntimeError("The worker requires SCAN_EXECUTION_MODE=durable")
        init_db()
        if args.healthcheck:
            with session_scope() as db:
                return 0 if job_service.worker_is_ready(db) else 1
        asyncio.run(serve())
        return 0
    except Exception:
        logger.error("Worker initialization or execution failed; check database, migration and secret configuration")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
