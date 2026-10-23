"""
Historical Tracking and Scan Comparison Routes
Scan history, trend analysis and finding-level comparison, backed by the database.
"""
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ..auth import get_current_user_required
from ..core.database import get_db
from ..models.models import Scan, User, Vulnerability
from ..services import scan_service

router = APIRouter(prefix="/api/v1/history", tags=["History & Analytics"])

FINISHED = ("completed", "failed")
SEVERITIES = ("critical", "high", "medium", "low")


class ScanHistoryEntry(BaseModel):
    """A single scan history entry"""
    scan_id: str
    target_url: str
    status: str
    source: str
    started_at: Optional[datetime]
    completed_at: Optional[datetime]
    total_vulnerabilities: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    total_endpoints: int
    total_tests: int
    duration_seconds: Optional[float]


class TrendData(BaseModel):
    """Trend data for a specific date"""
    date: str
    total_scans: int
    total_vulnerabilities: int
    critical: int
    high: int
    medium: int
    low: int


def _entry(scan: Scan) -> ScanHistoryEntry:
    return ScanHistoryEntry(
        scan_id=scan.id,
        target_url=scan.target_url,
        status=scan.status,
        source=scan.source,
        started_at=scan.started_at or scan.created_at,
        completed_at=scan.completed_at,
        total_vulnerabilities=scan.vulnerabilities_found or 0,
        critical_count=scan.critical_count or 0,
        high_count=scan.high_count or 0,
        medium_count=scan.medium_count or 0,
        low_count=scan.low_count or 0,
        total_endpoints=scan.total_endpoints or 0,
        total_tests=scan.total_tests or 0,
        duration_seconds=scan.duration_seconds,
    )


def _finished_scans(db: Session, user: User, target_url: Optional[str] = None):
    query = scan_service.visible_scans(db, user).filter(Scan.status.in_(FINISHED))
    if target_url:
        query = query.filter(Scan.target_url.ilike(f"%{target_url}%"))
    return query


def _history(
    target_url: Optional[str], limit: int, offset: int,
    start_date: Optional[datetime], end_date: Optional[datetime], user: User, db: Session,
) -> List[ScanHistoryEntry]:
    query = _finished_scans(db, user, target_url)
    if start_date:
        query = query.filter(Scan.created_at >= start_date)
    if end_date:
        query = query.filter(Scan.created_at <= end_date)
    scans = query.order_by(Scan.created_at.desc()).offset(offset).limit(limit).all()
    return [_entry(s) for s in scans]


@router.get("", response_model=List[ScanHistoryEntry])
@router.get("/scans", response_model=List[ScanHistoryEntry])
async def get_scan_history(
    target_url: Optional[str] = Query(None, description="Filter by target URL"),
    limit: int = Query(50, ge=1, le=500, description="Maximum number of results"),
    offset: int = Query(0, ge=0, description="Offset for pagination"),
    start_date: Optional[datetime] = Query(None, description="Filter scans after this date"),
    end_date: Optional[datetime] = Query(None, description="Filter scans before this date"),
    current_user: User = Depends(get_current_user_required),
    db: Session = Depends(get_db),
):
    """Get finished scans (newest first) with optional filtering."""
    return _history(target_url, limit, offset, start_date, end_date, current_user, db)


@router.get("/trends")
async def get_vulnerability_trends(
    days: int = Query(30, ge=1, le=365, description="Number of days to analyze"),
    target_url: Optional[str] = Query(None, description="Filter by target URL"),
    current_user: User = Depends(get_current_user_required),
    db: Session = Depends(get_db),
):
    """Daily aggregated vulnerability counts for trend charts."""
    cutoff = datetime.utcnow() - timedelta(days=days)
    scans = _finished_scans(db, current_user, target_url).filter(Scan.created_at >= cutoff).all()

    daily: Dict[str, Dict[str, int]] = defaultdict(
        lambda: {"total_scans": 0, "total_vulnerabilities": 0, "critical": 0, "high": 0, "medium": 0, "low": 0}
    )
    for scan in scans:
        day = daily[(scan.started_at or scan.created_at).strftime("%Y-%m-%d")]
        day["total_scans"] += 1
        day["total_vulnerabilities"] += scan.vulnerabilities_found or 0
        for sev in SEVERITIES:
            day[sev] += getattr(scan, f"{sev}_count") or 0

    total = len(scans)
    return {
        "period_days": days,
        "total_scans": total,
        "average_vulnerabilities_per_scan": round(sum(s.vulnerabilities_found or 0 for s in scans) / total, 2) if total else 0,
        "average_critical_per_scan": round(sum(s.critical_count or 0 for s in scans) / total, 2) if total else 0,
        "trends": [TrendData(date=d, **v) for d, v in sorted(daily.items())],
    }


FindingKey = Tuple[str, str, str, str]


def _finding_key(v: Vulnerability) -> FindingKey:
    category_id = (v.owasp_category or "").split(" ")[0]
    return (category_id, (v.endpoint_method or "").upper(), v.endpoint_path or "", v.title)


def _finding_dict(v: Vulnerability) -> dict:
    return {
        "title": v.title,
        "severity": v.severity,
        "owasp_category": v.owasp_category,
        "endpoint": f"{v.endpoint_method} {v.endpoint_path}",
        "cwe_id": v.cwe_id,
    }


def get_recommendation(changes: dict) -> str:
    """Generate recommendation based on vulnerability changes"""
    if changes["critical"] > 0:
        return "URGENT: New critical vulnerabilities detected. Immediate action required."
    if changes["high"] > 0:
        return "WARNING: New high-severity vulnerabilities detected. Review and remediate soon."
    if changes["total"] > 0:
        return "NOTICE: New vulnerabilities detected. Schedule remediation."
    if changes["total"] < 0:
        return "GOOD: Vulnerability count reduced. Continue security improvements."
    return "STABLE: No change in vulnerability count. Continue monitoring."


@router.get("/compare/{scan1_id}/{scan2_id}")
async def compare_scans(
    scan1_id: str,
    scan2_id: str,
    current_user: User = Depends(get_current_user_required),
    db: Session = Depends(get_db),
):
    """
    Compare a baseline scan (scan1) with a later scan (scan2).

    Findings are matched by (OWASP category, method, path, title) and classified
    as new, fixed or unchanged.
    """
    scan1 = scan_service.get_visible_scan(db, current_user, scan1_id)
    scan2 = scan_service.get_visible_scan(db, current_user, scan2_id)

    before = {_finding_key(v): v for v in scan1.vulnerabilities if not v.is_false_positive}
    after = {_finding_key(v): v for v in scan2.vulnerabilities if not v.is_false_positive}

    new = [_finding_dict(after[k]) for k in sorted(after.keys() - before.keys())]
    fixed = [_finding_dict(before[k]) for k in sorted(before.keys() - after.keys())]
    unchanged = [_finding_dict(after[k]) for k in sorted(after.keys() & before.keys())]

    changes = {sev: (getattr(scan2, f"{sev}_count") or 0) - (getattr(scan1, f"{sev}_count") or 0) for sev in SEVERITIES}
    changes["total"] = (scan2.vulnerabilities_found or 0) - (scan1.vulnerabilities_found or 0)

    if changes["total"] < 0:
        summary = f"Security IMPROVED: {abs(changes['total'])} fewer vulnerabilities"
    elif changes["total"] > 0:
        summary = f"Security DEGRADED: {changes['total']} more vulnerabilities"
    else:
        summary = "No change in total vulnerability count"
    summary += f" ({len(new)} new, {len(fixed)} fixed, {len(unchanged)} unchanged)"

    def side(scan: Scan) -> dict:
        return {
            "id": scan.id,
            "date": scan.started_at or scan.created_at,
            "target": scan.target_url,
            "total_vulnerabilities": scan.vulnerabilities_found or 0,
            **{sev: getattr(scan, f"{sev}_count") or 0 for sev in SEVERITIES},
        }

    return {
        "scan1": side(scan1),
        "scan2": side(scan2),
        "new_vulnerabilities": new,
        "fixed_vulnerabilities": fixed,
        "unchanged_vulnerabilities": unchanged,
        "changes": changes,
        "summary": summary,
        "recommendation": get_recommendation(changes),
    }


@router.get("/stats")
async def get_overall_stats(
    current_user: User = Depends(get_current_user_required),
    db: Session = Depends(get_db),
):
    """Aggregate metrics across all visible scans, for dashboards."""
    scans = _finished_scans(db, current_user).all()
    if not scans:
        return {
            "total_scans": 0,
            "total_vulnerabilities_found": 0,
            "by_severity": {sev: 0 for sev in SEVERITIES},
            "unique_targets": 0,
            "average_scan_duration_seconds": 0,
            "most_common_severity": "N/A",
            "last_scan_date": None,
        }

    by_severity = {sev: sum(getattr(s, f"{sev}_count") or 0 for s in scans) for sev in SEVERITIES}
    total_vulns = sum(s.vulnerabilities_found or 0 for s in scans)
    durations = [s.duration_seconds for s in scans if s.duration_seconds]
    return {
        "total_scans": len(scans),
        "total_vulnerabilities_found": total_vulns,
        "by_severity": by_severity,
        "unique_targets": len({s.target_url for s in scans}),
        "average_scan_duration_seconds": round(sum(durations) / len(durations), 2) if durations else 0,
        "most_common_severity": max(by_severity, key=by_severity.get) if total_vulns else "N/A",
        "last_scan_date": max(s.started_at or s.created_at for s in scans),
    }


@router.get("/target/{target_url:path}")
async def get_target_history(
    target_url: str,
    current_user: User = Depends(get_current_user_required),
    db: Session = Depends(get_db),
):
    """Scan history for one target URL, showing how its security evolved."""
    scans = _finished_scans(db, current_user, target_url).order_by(Scan.created_at.asc()).all()
    if not scans:
        raise HTTPException(status_code=404, detail=f"No scans found for target: {target_url}")

    if len(scans) >= 2:
        change = (scans[-1].vulnerabilities_found or 0) - (scans[0].vulnerabilities_found or 0)
        if change < 0:
            trend = f"IMPROVING: {abs(change)} fewer vulnerabilities since first scan"
        elif change > 0:
            trend = f"DEGRADING: {change} more vulnerabilities since first scan"
        else:
            trend = "STABLE: Same vulnerability count as first scan"
    else:
        trend = "INSUFFICIENT DATA: Need at least 2 scans for trend analysis"

    return {
        "target_url": target_url,
        "total_scans": len(scans),
        "first_scan": scans[0].started_at or scans[0].created_at,
        "last_scan": scans[-1].started_at or scans[-1].created_at,
        "trend": trend,
        "scans": [_entry(s) for s in scans],
    }
