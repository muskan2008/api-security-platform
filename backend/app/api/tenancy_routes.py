"""Organizations, members, projects, project API keys and verified scan targets (dashboard, JWT)."""
from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from ..auth import get_current_user_required
from ..core.database import get_db
from ..models.models import Scan, User
from ..models.tenancy import ROLES, Membership, Organization, Project, ProjectApiKey, VerifiedTarget
from ..services import scan_service, tenancy

router = APIRouter(prefix="/api/v1", tags=["Organizations & Projects"])

SEVERITIES = ("critical", "high", "medium", "low")


class OrgCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)


class MemberAdd(BaseModel):
    email: str
    role: str = "member"


class ProjectCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    fail_on_severity: str = "high"


class ProjectUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=1, max_length=120)
    fail_on_severity: Optional[str] = None


class KeyCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)


class TargetCreate(BaseModel):
    host: str


def _iso(value: Optional[datetime]) -> Optional[str]:
    return value.isoformat() if value else None


def _severity(value: str) -> str:
    value = (value or "").strip().lower()
    if value not in SEVERITIES:
        raise HTTPException(status_code=400, detail="fail_on_severity must be critical, high, medium or low")
    return value


def _role(value: str) -> str:
    if value not in ROLES:
        raise HTTPException(status_code=400, detail=f"role must be one of {', '.join(ROLES)}")
    return value


def _org(org: Organization, role: str) -> dict:
    return {"id": org.id, "name": org.name, "slug": org.slug, "role": role,
            "monthly_scan_limit": org.monthly_scan_limit, "created_at": _iso(org.created_at)}


def _project(db: Session, project: Project) -> dict:
    count, last = db.query(func.count(Scan.id), func.max(Scan.created_at)).filter(
        Scan.project_id == project.id).one()
    return {"id": project.id, "org_id": project.organization_id, "name": project.name, "slug": project.slug,
            "fail_on_severity": project.fail_on_severity, "created_at": _iso(project.created_at),
            "scan_count": count, "last_scan_at": _iso(last)}


def _key(key: ProjectApiKey) -> dict:
    return {"id": key.id, "name": key.name, "prefix": key.prefix, "created_by": key.created_by,
            "created_at": _iso(key.created_at), "last_used_at": _iso(key.last_used_at),
            "revoked_at": _iso(key.revoked_at)}


def _target(target: VerifiedTarget) -> dict:
    return {"id": target.id, "host": target.host, "token": target.token, "method": target.method,
            "verified_at": _iso(target.verified_at), "verified_by": target.verified_by,
            "instructions": tenancy.instructions(target)}


# --- Organizations ------------------------------------------------------------

@router.get("/orgs")
def list_orgs(user: User = Depends(get_current_user_required), db: Session = Depends(get_db)):
    if user.is_admin:
        return [_org(o, "owner") for o in db.query(Organization).order_by(Organization.name)]
    rows = (db.query(Organization, Membership.role)
            .join(Membership, Membership.organization_id == Organization.id)
            .filter(Membership.user_id == user.id).order_by(Organization.name))
    return [_org(o, role) for o, role in rows]


@router.post("/orgs", status_code=201)
def create_org(body: OrgCreate, user: User = Depends(get_current_user_required), db: Session = Depends(get_db)):
    org = Organization(name=body.name.strip(), slug=tenancy.unique_org_slug(db, body.name))
    db.add(org)
    db.flush()
    db.add(Membership(organization_id=org.id, user_id=user.id, role="owner"))
    db.commit()
    db.refresh(org)
    return _org(org, "owner")


@router.get("/orgs/{org_id}/usage")
def org_usage(org_id: int, user: User = Depends(get_current_user_required), db: Session = Depends(get_db)):
    org = tenancy.require_org(db, user, org_id)
    return {"month": tenancy.month_start().strftime("%Y-%m"), "scans_used": tenancy.scans_this_month(db, org.id),
            "monthly_scan_limit": org.monthly_scan_limit}


@router.get("/orgs/{org_id}/members")
def list_members(org_id: int, user: User = Depends(get_current_user_required), db: Session = Depends(get_db)):
    tenancy.require_org(db, user, org_id)
    rows = (db.query(Membership, User).join(User, User.id == Membership.user_id)
            .filter(Membership.organization_id == org_id).order_by(User.email))
    return [{"user_id": u.id, "email": u.email, "full_name": u.full_name, "role": m.role} for m, u in rows]


@router.post("/orgs/{org_id}/members", status_code=201)
def add_member(org_id: int, body: MemberAdd, user: User = Depends(get_current_user_required),
               db: Session = Depends(get_db)):
    tenancy.require_org(db, user, org_id, manage=True)
    role = _role(body.role)
    if role == "owner" and tenancy.role_in(db, user, org_id) != "owner":
        raise HTTPException(status_code=403, detail="Only owners can add owners")
    member = db.query(User).filter(User.email == body.email.strip().lower()).first()
    if member is None:
        raise HTTPException(status_code=404, detail="No user with that email. Ask them to register first.")
    row = db.query(Membership).filter(Membership.organization_id == org_id, Membership.user_id == member.id).first()
    if row is None:
        row = Membership(organization_id=org_id, user_id=member.id)
        db.add(row)
    row.role = role
    db.commit()
    return {"user_id": member.id, "email": member.email, "full_name": member.full_name, "role": role}


@router.delete("/orgs/{org_id}/members/{user_id}", status_code=204)
def remove_member(org_id: int, user_id: int, user: User = Depends(get_current_user_required),
                  db: Session = Depends(get_db)):
    tenancy.require_org(db, user, org_id, manage=True)
    row = db.query(Membership).filter(Membership.organization_id == org_id, Membership.user_id == user_id).first()
    if row is None:
        raise HTTPException(status_code=404, detail="Member not found")
    owners = db.query(Membership).filter(Membership.organization_id == org_id, Membership.role == "owner").count()
    if row.role == "owner" and owners <= 1:
        raise HTTPException(status_code=400, detail="An organization needs at least one owner")
    db.delete(row)
    db.commit()


# --- Projects ---------------------------------------------------------------------

@router.get("/orgs/{org_id}/projects")
def list_projects(org_id: int, user: User = Depends(get_current_user_required), db: Session = Depends(get_db)):
    tenancy.require_org(db, user, org_id)
    projects = db.query(Project).filter(Project.organization_id == org_id).order_by(Project.name)
    return [_project(db, p) for p in projects]


@router.post("/orgs/{org_id}/projects", status_code=201)
def create_project(org_id: int, body: ProjectCreate, user: User = Depends(get_current_user_required),
                   db: Session = Depends(get_db)):
    tenancy.require_org(db, user, org_id, manage=True)
    project = Project(organization_id=org_id, name=body.name.strip(),
                      slug=tenancy.unique_project_slug(db, org_id, body.name),
                      fail_on_severity=_severity(body.fail_on_severity))
    db.add(project)
    db.commit()
    db.refresh(project)
    return _project(db, project)


@router.patch("/projects/{project_id}")
def update_project(project_id: int, body: ProjectUpdate, user: User = Depends(get_current_user_required),
                   db: Session = Depends(get_db)):
    project = tenancy.require_project(db, user, project_id, manage=True)
    if body.name is not None:
        project.name = body.name.strip()
    if body.fail_on_severity is not None:
        project.fail_on_severity = _severity(body.fail_on_severity)
    db.commit()
    db.refresh(project)
    return _project(db, project)


@router.get("/projects/{project_id}/scans")
def project_scans(project_id: int, limit: int = Query(50, ge=1, le=200),
                  user: User = Depends(get_current_user_required), db: Session = Depends(get_db)):
    tenancy.require_project(db, user, project_id)
    scans = (db.query(Scan).filter(Scan.project_id == project_id)
             .order_by(Scan.created_at.desc()).limit(limit))
    return [scan_service.scan_summary(s) for s in scans]


# --- Project API keys ----------------------------------------------------------

@router.get("/projects/{project_id}/keys")
def list_keys(project_id: int, user: User = Depends(get_current_user_required), db: Session = Depends(get_db)):
    tenancy.require_project(db, user, project_id)
    keys = db.query(ProjectApiKey).filter(ProjectApiKey.project_id == project_id).order_by(ProjectApiKey.id)
    return [_key(k) for k in keys]


@router.post("/projects/{project_id}/keys", status_code=201)
def create_key(project_id: int, body: KeyCreate, user: User = Depends(get_current_user_required),
               db: Session = Depends(get_db)):
    project = tenancy.require_project(db, user, project_id, manage=True)
    key, plaintext = tenancy.issue_key(db, project, body.name.strip(), user)
    return {**_key(key), "key": plaintext}


@router.delete("/projects/{project_id}/keys/{key_id}")
def revoke_key(project_id: int, key_id: int, user: User = Depends(get_current_user_required),
               db: Session = Depends(get_db)):
    tenancy.require_project(db, user, project_id, manage=True)
    key = db.query(ProjectApiKey).filter(ProjectApiKey.id == key_id, ProjectApiKey.project_id == project_id).first()
    if key is None:
        raise HTTPException(status_code=404, detail="Key not found")
    if key.revoked_at is None:
        key.revoked_at = datetime.utcnow()
        db.commit()
    return _key(key)


# --- Verified scan targets -------------------------------------------------------

def _get_target(db: Session, user: User, target_id: int, manage: bool) -> VerifiedTarget:
    target = db.get(VerifiedTarget, target_id)
    if target is None:
        raise HTTPException(status_code=404, detail="Target not found")
    tenancy.require_org(db, user, target.organization_id, manage=manage)
    return target


@router.get("/orgs/{org_id}/targets")
def list_targets(org_id: int, user: User = Depends(get_current_user_required), db: Session = Depends(get_db)):
    tenancy.require_org(db, user, org_id)
    targets = db.query(VerifiedTarget).filter(VerifiedTarget.organization_id == org_id).order_by(VerifiedTarget.host)
    return [_target(t) for t in targets]


@router.post("/orgs/{org_id}/targets", status_code=201)
def add_target(org_id: int, body: TargetCreate, user: User = Depends(get_current_user_required),
               db: Session = Depends(get_db)):
    org = tenancy.require_org(db, user, org_id, manage=True)
    return _target(tenancy.new_target(db, org, body.host))


@router.post("/targets/{target_id}/verify")
def verify_target(target_id: int, user: User = Depends(get_current_user_required), db: Session = Depends(get_db)):
    return _target(tenancy.verify_target(db, _get_target(db, user, target_id, manage=True), user))


@router.post("/targets/{target_id}/approve")
def approve_target(target_id: int, user: User = Depends(get_current_user_required), db: Session = Depends(get_db)):
    """Platform admins can vouch for a host (e.g. internal test environments without public DNS)."""
    if not user.is_admin:
        raise HTTPException(status_code=403, detail="Only platform administrators can approve targets")
    return _target(tenancy.mark_verified(db, _get_target(db, user, target_id, manage=True), user, "admin"))


@router.delete("/targets/{target_id}", status_code=204)
def delete_target(target_id: int, user: User = Depends(get_current_user_required), db: Session = Depends(get_db)):
    db.delete(_get_target(db, user, target_id, manage=True))
    db.commit()
