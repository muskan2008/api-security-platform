"""
Configuration settings for the API Security Testing Platform.

All values can be overridden with environment variables (or a `.env` file).
"""
import logging
import os
import secrets
import ipaddress
from pathlib import Path
from typing import List

from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import model_validator

logger = logging.getLogger(__name__)

_DEV_SECRET_PLACEHOLDER = "change-me"


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # Application
    APP_NAME: str = "API Security Testing Platform"
    APP_VERSION: str = "1.1.0"
    APP_ENV: str = "development"
    HARDENED_DEPLOYMENT: bool = False

    # Database
    DATABASE_URL: str = "sqlite:///./api_security.db"
    DATABASE_AUTO_CREATE: bool = True

    # Security
    SECRET_KEY: str = _DEV_SECRET_PLACEHOLDER
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    PASSWORD_MIN_LENGTH: int = 8
    LOGIN_MAX_ATTEMPTS: int = 5
    LOGIN_WINDOW_SECONDS: int = 300
    REGISTRATION_ENABLED: bool = True
    TRUSTED_HOSTS: str = "localhost,127.0.0.1"
    MAX_REQUEST_BYTES: int = 6 * 1024 * 1024
    # Comma-separated list of allowed browser origins
    CORS_ORIGINS: str = "http://localhost:3000,http://127.0.0.1:3000"

    # Optional bootstrap admin (no default credentials are ever created)
    SEED_ADMIN_EMAIL: str = ""
    SEED_ADMIN_PASSWORD: str = ""

    # Scan target authorization: comma-separated host allow-list.
    # Supports exact hosts, "*.example.com" suffixes and "*" (allow any host).
    ALLOWED_TARGET_HOSTS: str = "localhost,127.0.0.1,vulnerable-api,host.containers.internal"
    OUTBOUND_POLICY_ENFORCED: bool = False
    OUTBOUND_ALLOWED_CIDRS: str = ""
    OUTBOUND_ALLOWED_PORTS: str = "80,443"
    MAX_RESPONSE_BYTES: int = 2 * 1024 * 1024
    MAX_ENDPOINTS: int = 500
    SCAN_ALLOWED_METHODS: str = "GET,HEAD,OPTIONS"

    # CI/CD integration
    CI_API_KEYS: str = ""            # comma-separated keys accepted in X-API-Key
    WEBHOOK_SECRET: str = ""         # GitHub HMAC secret
    GITLAB_WEBHOOK_TOKEN: str = ""   # GitLab X-Gitlab-Token value
    CI_SCAN_OWNER_EMAIL: str = ""    # user that owns CI-triggered scans
    DEFAULT_SCAN_TARGET_URL: str = ""
    DEFAULT_SCAN_SPEC_URL: str = ""
    # Externally reachable UI origin (e.g. https://security.example.com) used to build
    # absolute dashboard/report links returned to CI. Derived from the request if empty.
    PUBLIC_BASE_URL: str = ""

    # Scanner settings
    MAX_CONCURRENT_REQUESTS: int = 10
    DEFAULT_CONCURRENCY: int = 5
    REQUEST_TIMEOUT: int = 30
    SCAN_VERIFY_TLS: bool = True
    RATE_LIMIT_TEST_REQUESTS: int = 20
    RATE_LIMIT_TEST_DELAY: float = 0.1
    MAX_SPEC_SIZE_BYTES: int = 5 * 1024 * 1024

    # Report storage
    REPORTS_DIR: str = "./reports"

    @model_validator(mode="after")
    def deployment_defaults(self) -> "Settings":
        if "HARDENED_DEPLOYMENT" not in self.model_fields_set:
            self.HARDENED_DEPLOYMENT = self.APP_ENV.lower() == "production"
        return self

    @property
    def cors_origins(self) -> List[str]:
        return _split_csv(self.CORS_ORIGINS)

    @property
    def allowed_target_hosts(self) -> List[str]:
        return [h.lower() for h in _split_csv(self.ALLOWED_TARGET_HOSTS)]

    @property
    def ci_api_keys(self) -> List[str]:
        return _split_csv(self.CI_API_KEYS)

    @property
    def is_production(self) -> bool:
        return self.APP_ENV.lower() == "production"


def _split_csv(value: str) -> List[str]:
    return [item.strip() for item in (value or "").split(",") if item.strip()]


settings = Settings()

for _name in ("SECRET_KEY", "SEED_ADMIN_PASSWORD", "CI_API_KEYS", "DATABASE_URL",
              "WEBHOOK_SECRET", "GITLAB_WEBHOOK_TOKEN"):
    _file = os.environ.get(f"{_name}_FILE")
    if _file:
        setattr(settings, _name, Path(_file).read_text(encoding="utf-8").strip())

if settings.SECRET_KEY in ("", _DEV_SECRET_PLACEHOLDER):
    if settings.is_production:
        raise RuntimeError("SECRET_KEY must be set when APP_ENV=production")
    # Ephemeral key: tokens become invalid on restart, but no guessable key is ever used.
    settings.SECRET_KEY = secrets.token_urlsafe(48)
    logger.warning("SECRET_KEY not set; using an ephemeral random key (development only)")

os.makedirs(settings.REPORTS_DIR, exist_ok=True)


def validate_production_settings() -> None:
    if not settings.HARDENED_DEPLOYMENT:
        return
    errors = []
    if not settings.is_production:
        errors.append("APP_ENV must be production")
    if len(settings.SECRET_KEY) < 48 or settings.SECRET_KEY.startswith("CHANGE_ME"):
        errors.append("SECRET_KEY must be a generated secret of at least 48 characters")
    if not settings.DATABASE_URL.startswith("postgresql"):
        errors.append("PostgreSQL is required")
    if settings.DATABASE_AUTO_CREATE:
        errors.append("DATABASE_AUTO_CREATE must be false; use explicit migrations")
    if settings.REGISTRATION_ENABLED:
        errors.append("REGISTRATION_ENABLED must be false")
    if not settings.OUTBOUND_POLICY_ENFORCED or not settings.OUTBOUND_ALLOWED_CIDRS:
        errors.append("Explicit outbound network policy is required")
    try:
        networks = [ipaddress.ip_network(value.strip()) for value in settings.OUTBOUND_ALLOWED_CIDRS.split(",") if value.strip()]
        if any(network.prefixlen == 0 for network in networks):
            errors.append("Unrestricted outbound CIDRs are forbidden")
        ports = [int(value.strip()) for value in settings.OUTBOUND_ALLOWED_PORTS.split(",") if value.strip()]
        if not ports or any(port < 1 or port > 65535 for port in ports):
            errors.append("OUTBOUND_ALLOWED_PORTS must contain valid ports")
    except ValueError:
        errors.append("Invalid outbound network or port configuration")
    if "*" in settings.allowed_target_hosts:
        errors.append("Wildcard-all scan targets are forbidden")
    methods = {value.strip().upper() for value in settings.SCAN_ALLOWED_METHODS.split(",") if value.strip()}
    if not methods or not methods <= {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE", "TRACE"}:
        errors.append("SCAN_ALLOWED_METHODS must explicitly authorize HTTP methods")
    if not settings.SCAN_VERIFY_TLS:
        errors.append("SCAN_VERIFY_TLS must be true")
    if settings.REQUEST_TIMEOUT < 1 or settings.REQUEST_TIMEOUT > 120:
        errors.append("REQUEST_TIMEOUT must be between 1 and 120 seconds")
    if settings.MAX_CONCURRENT_REQUESTS < 1 or settings.MAX_CONCURRENT_REQUESTS > 50:
        errors.append("MAX_CONCURRENT_REQUESTS must be between 1 and 50")
    if settings.MAX_SPEC_SIZE_BYTES > settings.MAX_REQUEST_BYTES:
        errors.append("MAX_SPEC_SIZE_BYTES cannot exceed MAX_REQUEST_BYTES")
    if "*" in settings.TRUSTED_HOSTS.split(",") or not settings.TRUSTED_HOSTS:
        errors.append("Explicit TRUSTED_HOSTS are required")
    if not settings.cors_origins or any(not origin.startswith("https://") for origin in settings.cors_origins):
        errors.append("CORS_ORIGINS must contain HTTPS origins only")
    if settings.PUBLIC_BASE_URL and not settings.PUBLIC_BASE_URL.startswith("https://"):
        errors.append("PUBLIC_BASE_URL must be an HTTPS origin")
    if os.environ.get("SCAN_EXECUTION_MODE") != "durable":
        errors.append("SCAN_EXECUTION_MODE must be durable")
    if min(settings.MAX_REQUEST_BYTES, settings.MAX_RESPONSE_BYTES, settings.MAX_ENDPOINTS) <= 0:
        errors.append("Request, response and endpoint limits must be positive")
    if errors:
        raise RuntimeError("Unsafe production configuration: " + "; ".join(errors))
