"""
Shared Audit Router

Cross-family endpoints for fetching, checking status of, and deleting audit
sessions by ID — without needing to know the device family in advance.

These replace the old Cisco-only deprecated redirects so that Linux, Windows,
MongoDB, etc. sessions are handled correctly.
"""

import logging
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from typing import List, Optional
from pydantic import BaseModel

from app.core.database import get_db
from app.core.dependencies import require_permission, assert_session_access
from app.models import User, Asset, log_action
from app.models.audit import AuditSession, AuditResult, CheckStatus, DeviceType
from app.modules.audit_policy.service import is_scored


router = APIRouter(prefix="/api/audit", tags=["Audit - Shared"])



class SharedAuditSessionResponse(BaseModel):
    """An audit session of any device family, as the shared session endpoints return it."""
    session_id: int
    job_name: Optional[str] = None
    asset_id: Optional[int] = None
    asset_name: Optional[str] = None
    target_ip: str
    device_type: str
    status: str
    started_at: Optional[str] = None
    completed_at: Optional[str] = None
    duration_seconds: Optional[float] = None
    compliance: dict
    connection_error: Optional[str] = None
    # The benchmark the session was scored against, so a report never implies a host was
    # measured against its own version's benchmark when it was not.
    benchmark_version: Optional[str] = None

    class Config:
        from_attributes = True


class SharedAuditResultResponse(BaseModel):
    """One check result, as the shared session endpoints return it."""
    id: int
    check_number: str
    check_title: str
    severity: str
    level: str
    status: str
    vdom: Optional[str] = None
    needs_review: bool = False
    evidence_snippet: Optional[str] = None
    checked_at: str

    class Config:
        from_attributes = True



def _build_session_response(db: Session, session: AuditSession) -> dict:
    asset = db.query(Asset).filter(Asset.id == session.asset_id).first() if session.asset_id else None
    results = db.query(AuditResult).filter(AuditResult.session_id == session.id).all()

    passed = sum(1 for r in results if r.status == CheckStatus.PASS)
    failed = sum(1 for r in results if r.status == CheckStatus.FAIL)
    errors = sum(1 for r in results if r.status == CheckStatus.ERROR)
    # The checks the score counts (app/modules/audit_policy/service.py): the result cards show these, so
    # their percentages add up to 100 and the conformity is the score the reports and dashboards show.
    scored_passed = sum(1 for r in results if is_scored(r) and r.status == CheckStatus.PASS)
    scored_failed = sum(1 for r in results if is_scored(r) and r.status == CheckStatus.FAIL)
    scored = scored_passed + scored_failed
    pct = session.compliance_pct
    if pct is None and scored:
        pct = round(100.0 * scored_passed / scored, 2)

    duration = None
    if session.completed_at and session.started_at:
        duration = (session.completed_at - session.started_at).total_seconds()

    return {
        "session_id": session.id,
        "job_name": session.job_name,
        "asset_id": session.asset_id,
        "asset_name": asset.asset_name if asset else None,
        "target_ip": session.target_ip,
        "device_type": session.device_type.value,
        "status": session.status,
        "started_at": session.started_at.isoformat() if session.started_at else None,
        "completed_at": session.completed_at.isoformat() if session.completed_at else None,
        "duration_seconds": duration,
        "compliance": {
            "total_checks": session.total_checks,
            "passed": passed,
            "failed": failed,
            "errors": errors,
            "compliance_pct": pct,
            "weighted_compliance_pct": session.weighted_compliance_pct,
            "results": len(results),
            "scored": scored,
            "scored_passed": scored_passed,
            "scored_failed": scored_failed,
            # not in the score: not applicable, errors, informational, optional or excluded by the policy
            "not_scored": len(results) - scored,
            "not_applicable": sum(1 for r in results if r.status == CheckStatus.NOT_APPLICABLE),
            "by_policy": sum(1 for r in results if r.policy),
        },
        "connection_error": session.connection_error,
        "benchmark_version": session.benchmark_version,
    }




@router.get("/sessions/{session_id}", response_model=SharedAuditSessionResponse)
def get_audit_session(
    session_id: int,
    current_user: User = Depends(require_permission("AUDITING", "read")),
    db: Session = Depends(get_db),
):
    """Get audit session details by ID, works for any device family."""
    session = db.query(AuditSession).filter(AuditSession.id == session_id).first()
    assert_session_access(session, current_user)
    return _build_session_response(db, session)


@router.get(
    "/sessions/{session_id}/results",
    response_model=List[SharedAuditResultResponse],
)
def get_audit_results(
    session_id: int,
    current_user: User = Depends(require_permission("AUDITING", "read")),
    db: Session = Depends(get_db),
):
    """Get detailed check results for any audit session."""
    session = db.query(AuditSession).filter(AuditSession.id == session_id).first()
    assert_session_access(session, current_user)

    # In the order the audit wrote them (its rule order); without ORDER BY,
    # rows a fix has updated drift to the end of the list.
    results = (db.query(AuditResult).filter(AuditResult.session_id == session_id)
               .order_by(AuditResult.id).all())

    # FortiGate: some checks are heuristic (Manual + presence/absence rules); flag
    # those so the UI can mark their PASS/FAIL as "needs manual review".
    review_ids: set = set()
    if session and session.device_type == DeviceType.FORTINET:
        from app.modules.fortinet.audit.rules import get_fortinet_controls
        review_ids = {c.id for c in get_fortinet_controls() if c.needs_review}

    return [
        {
            "id": r.id,
            "check_number": r.check_number or "",
            "check_title": r.check_title or "",
            "severity": r.severity or "medium",
            "level": r.level or "L1",
            "status": r.status.value,
            "vdom": getattr(r, "vdom", None),
            "needs_review": (r.check_number in review_ids),
            "evidence_snippet": r.evidence_snippet,
            "checked_at": r.checked_at.isoformat() if r.checked_at else "",
        }
        for r in results
    ]


@router.delete("/sessions/{session_id}")
def delete_audit_session(
    session_id: int,
    current_user: User = Depends(require_permission("AUDITING", "write")),
    db: Session = Depends(get_db),
):
    """Delete an audit session and all its results, works for any device family."""
    session = db.query(AuditSession).filter(AuditSession.id == session_id).first()
    assert_session_access(session, current_user)

    asset = db.query(Asset).filter(Asset.id == session.asset_id).first() if session.asset_id else None
    asset_name = asset.asset_name if asset else None

    try:
        db.delete(session)
        db.commit()

        log_action(
            db=db,
            user_id=current_user.id,
            action="audit_session_deleted",
            module=f"{session.device_type.value}_audit",
            target_id=session_id,
            ip_address=session.target_ip,
            result="success",
            detail=f"Asset ID: {session.asset_id}, Asset Name: {asset_name}",
        )

        return {"message": f"Audit session {session_id} deleted successfully"}
    except Exception:
        logging.getLogger(__name__).exception("Failed to delete audit session")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to delete audit session. See the server logs for details.",
        )
