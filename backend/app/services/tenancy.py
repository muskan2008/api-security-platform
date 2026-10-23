"""Tenancy rules: membership roles, project API keys, monthly quotas and scan-target ownership."""
import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass
from datetime import datetime
from typing import Optional
from urllib.parse import urlsplit

import httpx
from fastapi import HTTPException
from sqlalchemy.orm import Session

from ..core.security import TargetNotAllowedError, validate_outbound_url
from ..models.models import Scan, User
from ..models.tenancy import MANAGER_ROLES, Membership, Organization, Project, ProjectApiKey, VerifiedTarget

KEY_PREFIX = "asp_"
VERIFICATION_PATH = "/.well-known/asp-verification.txt"
DNS_RECORD_PREFIX = "_asp-verification."


@dataclass
class CIContext:
    """Who is calling a CI endpoint: a project key, or the legacy global key (project is None)."""
    project: Optional[Project] = None
    key: Optional[ProjectApiKey] = None


def slugify(value: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")[:60]
    return slug or "item"


def unique_org_slug(db: Session, name: str) -> str:
    base = slugify(name)
    slug, n = base, 2
    while db.query(Organization.id).filter(Organization.slug == slug).first():
        slug, n = f"{base}-{n}", n + 1
    return slug


def unique_project_slug(db: Session, org_id: int, name: str) -> str:
    base = slugify(name)
    slug, n = base, 2
    while db.query(Project.id).filter(Project.organization_id == org_id, Project.slug == slug).first():
        slug, n = f"{base}-{n}", n + 1
    return slug


# --- Roles -----------------------------------------------------------------

def role_in(db: Session, user: User, org_id: int) -> Optional[str]:
    if user.is_admin:
        return "owner"
    row = db.query(Membership).filter(Membership.organization_id == org_id, Membership.user_id == user.id).first()
    return row.role if row else None


def require_org(db: Session, user: User, org_id: int, manage: bool = False) -> Organization:
    """Return the organization, 404 when the user is not a member, 403 when managing without rights."""
    org = db.get(Organization, org_id)
    role = role_in(db, user, org_id) if org else None
    if org is None or role is None:
        raise HTTPException(status_code=404, detail="Organization not found")
    if manage and role not in MANAGER_ROLES:
        raise HTTPException(status_code=403, detail="Requires organization owner or admin role")
    return org


def require_project(db: Session, user: User, project_id: int, manage: bool = False) -> Project:
    project = db.get(Project, project_id)
    if project is None:
        raise HTTPException(status_code=404, detail="Project not found")
    require_org(db, user, project.organization_id, manage=manage)
    return project


# --- Project API keys --------------------------------------------------------

def _hash(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


def issue_key(db: Session, project: Project, name: str, user: User) -> tuple[ProjectApiKey, str]:
    """Create a key; the plaintext is returned once and only its hash is stored."""
    prefix = secrets.token_hex(6)
    plaintext = f"{KEY_PREFIX}{prefix}_{secrets.token_urlsafe(32)}"
    key = ProjectApiKey(project_id=project.id, name=name, prefix=prefix, key_hash=_hash(plaintext),
                        created_by=user.id)
    db.add(key)
    db.commit()
    db.refresh(key)
    return key, plaintext


def resolve_key(db: Session, presented: str) -> Optional[ProjectApiKey]:
    if not presented.startswith(KEY_PREFIX):
        return None
    prefix = presented[len(KEY_PREFIX):].split("_", 1)[0]
    key = db.query(ProjectApiKey).filter(ProjectApiKey.prefix == prefix).first()
    if key is None or key.revoked_at is not None or not hmac.compare_digest(key.key_hash, _hash(presented)):
        return None
    key.last_used_at = datetime.utcnow()
    db.commit()
    return key


# --- Quota -----------------------------------------------------------------

def month_start(now: Optional[datetime] = None) -> datetime:
    now = now or datetime.utcnow()
    return datetime(now.year, now.month, 1)


def scans_this_month(db: Session, org_id: int) -> int:
    project_ids = db.query(Project.id).filter(Project.organization_id == org_id)
    return db.query(Scan).filter(Scan.project_id.in_(project_ids), Scan.created_at >= month_start()).count()


def enforce_quota(db: Session, org: Organization) -> None:
    if scans_this_month(db, org.id) >= org.monthly_scan_limit:
        raise HTTPException(status_code=429, detail=f"Monthly scan limit of {org.monthly_scan_limit} reached "
                                                    f"for organization '{org.slug}'")


# --- Scan targets -------------------------------------------------------------

def normalize_host(value: str) -> str:
    value = (value or "").strip().lower()
    host = urlsplit(value if "://" in value else f"//{value}").hostname or ""
    if not re.fullmatch(r"[a-z0-9.-]+|[0-9a-f:]+", host) or len(host) > 253:
        raise HTTPException(status_code=400, detail="Enter a host name such as api.example.com")
    return host


def require_verified_target(db: Session, org_id: int, target_url: str) -> None:
    host = (urlsplit(target_url).hostname or "").lower()
    ok = db.query(VerifiedTarget.id).filter(
        VerifiedTarget.organization_id == org_id, VerifiedTarget.host == host,
        VerifiedTarget.verified_at.isnot(None),
    ).first()
    if not ok:
        raise HTTPException(status_code=403, detail=f"Target host '{host}' is not verified for this organization. "
                                                    "Add and verify it under Projects > Scan targets.")


def instructions(target: VerifiedTarget) -> dict:
    return {
        "dns_txt": {"name": f"{DNS_RECORD_PREFIX}{target.host}", "value": target.token},
        "http_file": {"url": f"https://{target.host}{VERIFICATION_PATH}", "content": target.token},
    }


def _http_proves(host: str, token: str) -> bool:
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}{VERIFICATION_PATH}"
        try:
            validate_outbound_url(url, "verification")
            response = httpx.get(url, timeout=5, follow_redirects=False)
        except (TargetNotAllowedError, httpx.HTTPError):
            continue
        if response.status_code == 200 and response.text.strip() == token:
            return True
    return False


def _dns_proves(host: str, token: str) -> bool:
    try:
        import dns.resolver
        answers = dns.resolver.resolve(f"{DNS_RECORD_PREFIX}{host}", "TXT", lifetime=5)
    except Exception:
        return False
    return any(b"".join(r.strings).decode(errors="ignore") == token for r in answers)


def verify_target(db: Session, target: VerifiedTarget, user: User) -> VerifiedTarget:
    if target.verified_at is None:
        if _dns_proves(target.host, target.token):
            method = "dns"
        elif _http_proves(target.host, target.token):
            method = "http"
        else:
            raise HTTPException(status_code=422, detail="Verification token not found. Publish the DNS TXT record "
                                                        "or the HTTP file, then try again.")
        mark_verified(db, target, user, method)
    return target


def mark_verified(db: Session, target: VerifiedTarget, user: User, method: str) -> VerifiedTarget:
    target.verified_at = datetime.utcnow()
    target.verified_by = user.id
    target.method = method
    db.commit()
    db.refresh(target)
    return target


def new_target(db: Session, org: Organization, host: str) -> VerifiedTarget:
    host = normalize_host(host)
    existing = db.query(VerifiedTarget).filter(
        VerifiedTarget.organization_id == org.id, VerifiedTarget.host == host).first()
    if existing:
        return existing
    target = VerifiedTarget(organization_id=org.id, host=host, token=f"asp-verify-{secrets.token_hex(16)}")
    db.add(target)
    db.commit()
    db.refresh(target)
    return target
