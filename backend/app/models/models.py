"""
Database models for the API Security Testing Platform.
Based on the database design from the dissertation.
"""
import enum
from datetime import datetime

from sqlalchemy import JSON, Boolean, Column, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship

from ..core.database import Base


class ScanStatus(str, enum.Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"


class Severity(str, enum.Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class OWASPCategory(str, enum.Enum):
    API1_BOLA = "API1:2023 Broken Object Level Authorization"
    API2_BROKEN_AUTH = "API2:2023 Broken Authentication"
    API3_DATA_EXPOSURE = "API3:2023 Broken Object Property Level Authorization"
    API4_RATE_LIMITING = "API4:2023 Unrestricted Resource Consumption"
    API8_INJECTION = "API8:2023 Security Misconfiguration"


class User(Base):
    """User model for platform authentication."""
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String(255), unique=True, index=True, nullable=False)
    hashed_password = Column(String(255), nullable=False)
    full_name = Column(String(255))
    organization = Column(String(255))
    is_active = Column(Boolean, default=True, nullable=False)
    is_admin = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)

    scans = relationship("Scan", back_populates="user")


class ApiSpecification(Base):
    """Stores uploaded API specifications."""
    __tablename__ = "api_specifications"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(255), nullable=False)
    version = Column(String(50))
    format = Column(String(50))  # openapi3, swagger2
    content = Column(Text, nullable=False)
    base_url = Column(String(512))
    uploaded_at = Column(DateTime, default=datetime.utcnow)

    scans = relationship("Scan", back_populates="specification")
    endpoints = relationship("Endpoint", back_populates="specification", cascade="all, delete-orphan")


class Endpoint(Base):
    """Stores parsed API endpoints."""
    __tablename__ = "endpoints"

    id = Column(Integer, primary_key=True, index=True)
    specification_id = Column(Integer, ForeignKey("api_specifications.id", ondelete="CASCADE"))
    path = Column(String(512), nullable=False)
    method = Column(String(10), nullable=False)
    operation_id = Column(String(255))
    summary = Column(Text)
    parameters = Column(JSON)
    request_body = Column(JSON)
    security = Column(JSON)

    specification = relationship("ApiSpecification", back_populates="endpoints")


class Scan(Base):
    """Represents a security scan execution."""
    __tablename__ = "scans"

    id = Column(String(36), primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True, index=True)
    project_id = Column(Integer, ForeignKey("projects.id", ondelete="SET NULL"), nullable=True, index=True)
    specification_id = Column(Integer, ForeignKey("api_specifications.id"), nullable=True)
    status = Column(String(20), default=ScanStatus.PENDING.value, nullable=False)
    target_url = Column(String(512), nullable=False, index=True)
    source = Column(String(30), default="web", nullable=False)  # web, api, github, gitlab, jenkins, webhook
    source_metadata = Column(JSON)
    config = Column(JSON)  # non-secret scan configuration only (tokens are never stored)
    callback_url = Column(String(512))
    created_at = Column(DateTime, default=datetime.utcnow, index=True)
    started_at = Column(DateTime)
    completed_at = Column(DateTime)
    duration_seconds = Column(Float)

    total_endpoints = Column(Integer, default=0)
    total_tests = Column(Integer, default=0)
    vulnerabilities_found = Column(Integer, default=0)
    critical_count = Column(Integer, default=0)
    high_count = Column(Integer, default=0)
    medium_count = Column(Integer, default=0)
    low_count = Column(Integer, default=0)
    errors = Column(JSON)

    user = relationship("User", back_populates="scans")
    specification = relationship("ApiSpecification", back_populates="scans")
    vulnerabilities = relationship(
        "Vulnerability", back_populates="scan", cascade="all, delete-orphan", order_by="Vulnerability.id"
    )
    reports = relationship("Report", back_populates="scan", cascade="all, delete-orphan")


class Vulnerability(Base):
    """Detected vulnerabilities/findings."""
    __tablename__ = "vulnerabilities"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(String(36), ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    detector = Column(String(100))
    owasp_category = Column(String(100), nullable=False)
    severity = Column(String(20), nullable=False)
    confidence = Column(String(10))
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False)
    endpoint_path = Column(String(512))
    endpoint_method = Column(String(10))
    evidence = Column(JSON)  # redacted request/response evidence
    remediation = Column(Text)
    cwe_id = Column(String(20))
    cvss_score = Column(String(10))
    detected_at = Column(DateTime, default=datetime.utcnow)
    is_false_positive = Column(Boolean, default=False)

    scan = relationship("Scan", back_populates="vulnerabilities")


class Report(Base):
    """Generated scan reports."""
    __tablename__ = "reports"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(String(36), ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    format = Column(String(20), nullable=False)  # pdf, json, html
    file_path = Column(String(512), nullable=False)
    generated_at = Column(DateTime, default=datetime.utcnow)

    scan = relationship("Scan", back_populates="reports")
