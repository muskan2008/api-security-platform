"""Durable queue tables, registered independently of the domain models."""
from datetime import datetime

from sqlalchemy import Column, DateTime, ForeignKey, Integer, String, Text

from ..core.database import Base


class ScanJob(Base):
    __tablename__ = "scan_jobs"

    scan_id = Column(String(36), ForeignKey("scans.id", ondelete="CASCADE"), primary_key=True)
    owner_key = Column(String(64), nullable=False, index=True)
    status = Column(String(20), nullable=False, default="queued", index=True)
    encrypted_payload = Column(Text, nullable=True)
    attempts = Column(Integer, nullable=False, default=0)
    max_attempts = Column(Integer, nullable=False, default=3)
    available_at = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    lease_token = Column(String(36), nullable=True)
    lease_until = Column(DateTime, nullable=True, index=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    completed_at = Column(DateTime, nullable=True)
    last_error = Column(String(255), nullable=True)


class ScanQueueLock(Base):
    """A singleton row serializes admission, including across API replicas."""
    __tablename__ = "scan_queue_locks"

    id = Column(Integer, primary_key=True)
    version = Column(Integer, nullable=False, default=0)


class ScanWorkerHeartbeat(Base):
    __tablename__ = "scan_worker_heartbeats"

    id = Column(String(36), primary_key=True)
    last_seen = Column(DateTime, nullable=False, index=True)
