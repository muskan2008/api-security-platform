"""
Security helpers shared across the platform:
target authorization (allow-list), evidence redaction, password hashing and JWT.
"""
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional
from urllib.parse import urlparse

import bcrypt
import jwt

from .config import settings

JWT_ALGORITHM = "HS256"
_BCRYPT_MAX_BYTES = 72


class TargetNotAllowedError(ValueError):
    """Raised when a URL points to a host that is not authorized for scanning."""


def host_is_allowed(host: str) -> bool:
    host = (host or "").lower().strip("[]")
    for allowed in settings.allowed_target_hosts:
        if allowed == "*" or allowed == host:
            return True
        if allowed.startswith("*.") and host.endswith(allowed[1:]):
            return True
    return False


def validate_outbound_url(url: str, purpose: str = "target") -> str:
    """
    Ensure an outbound URL (scan target, spec URL, callback URL) is http(s)
    and its host is on the authorized allow-list.
    """
    parsed = urlparse((url or "").strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise TargetNotAllowedError(f"Invalid {purpose} URL: must be an absolute http(s) URL")
    if parsed.username is not None or parsed.password is not None or parsed.fragment:
        raise TargetNotAllowedError(f"Invalid {purpose} URL: credentials and fragments are not permitted")
    try:
        port = parsed.port
    except ValueError as exc:
        raise TargetNotAllowedError(f"Invalid {purpose} URL port") from exc
    if settings.OUTBOUND_POLICY_ENFORCED:
        ports = {int(value.strip()) for value in settings.OUTBOUND_ALLOWED_PORTS.split(",") if value.strip()}
        if (port or (443 if parsed.scheme == "https" else 80)) not in ports:
            raise TargetNotAllowedError(f"{purpose.capitalize()} port is not permitted")
    if not host_is_allowed(parsed.hostname):
        raise TargetNotAllowedError(
            f"{purpose.capitalize()} host '{parsed.hostname}' is not in ALLOWED_TARGET_HOSTS. "
            "Only authorized targets may be scanned."
        )
    return url.strip()


# --- Evidence minimisation -------------------------------------------------

_SENSITIVE_KEYS = (
    r"password|passwd|pwd|secret[\w-]*|api[_-]?key|access[_-]?token|refresh[_-]?token|"
    r"token|authorization|cookie|set-cookie|ssn|social_security\w*|credit_?card\w*|card_?number|cvv|private[_-]?key"
)
_JSON_KV = re.compile(
    r'("(?:' + _SENSITIVE_KEYS + r')"\s*:\s*)("(?:[^"\\]|\\.)*"|[^,}\]\s]+)',
    re.IGNORECASE,
)
_SSN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_CARD = re.compile(r"\b(?:\d[ -]?){13,16}\b")
_BEARER = re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)
REDACTED = "***REDACTED***"


def redact_text(text: str) -> str:
    if not text:
        return text
    text = _JSON_KV.sub(lambda m: f'{m.group(1)}"{REDACTED}"', text)
    text = _SSN.sub(REDACTED, text)
    text = _CARD.sub(REDACTED, text)
    text = _BEARER.sub(lambda m: f"{m.group(1)}{REDACTED}", text)
    return text


def redact_evidence(value: Any, max_text: int = 500) -> Any:
    """Recursively redact secrets/PII in evidence and truncate long strings."""
    if isinstance(value, dict):
        out: Dict[str, Any] = {}
        for k, v in value.items():
            if isinstance(k, str) and re.fullmatch(_SENSITIVE_KEYS, k, re.IGNORECASE) and isinstance(v, str):
                out[k] = REDACTED
            else:
                out[k] = redact_evidence(v, max_text)
        return out
    if isinstance(value, list):
        return [redact_evidence(v, max_text) for v in value]
    if isinstance(value, str):
        redacted = redact_text(value)
        return redacted if len(redacted) <= max_text else redacted[:max_text] + "...[truncated]"
    return value


# --- Passwords --------------------------------------------------------------

def validate_password_policy(password: str) -> Optional[str]:
    """Return an error message if the password violates policy, else None."""
    if len(password) < settings.PASSWORD_MIN_LENGTH:
        return f"Password must be at least {settings.PASSWORD_MIN_LENGTH} characters long"
    if len(password.encode("utf-8")) > _BCRYPT_MAX_BYTES:
        return f"Password must be at most {_BCRYPT_MAX_BYTES} bytes long"
    if not re.search(r"[A-Za-z]", password) or not re.search(r"\d", password):
        return "Password must contain both letters and digits"
    return None


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(password: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8")[:_BCRYPT_MAX_BYTES], hashed.encode("utf-8"))
    except ValueError:
        return False


# --- JWT --------------------------------------------------------------------

def create_access_token(subject: str, user_id: int, expires_minutes: Optional[int] = None) -> str:
    expire = datetime.now(timezone.utc) + timedelta(
        minutes=expires_minutes or settings.ACCESS_TOKEN_EXPIRE_MINUTES
    )
    payload = {"sub": subject, "uid": user_id, "jti": uuid.uuid4().hex,
               "exp": expire, "iat": datetime.now(timezone.utc)}
    return jwt.encode(payload, settings.SECRET_KEY, algorithm=JWT_ALGORITHM)


def decode_access_token(token: str) -> Optional[Dict[str, Any]]:
    try:
        return jwt.decode(token, settings.SECRET_KEY, algorithms=[JWT_ALGORITHM],
                          options={"require": ["exp", "sub", "uid", "iat", "jti"]})
    except jwt.PyJWTError:
        return None
