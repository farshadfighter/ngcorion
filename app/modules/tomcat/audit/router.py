"""
Apache Tomcat Audit API Router

RESTful endpoints for Apache Tomcat CIS security auditing.  The benchmark
edition is chosen from the version the host reports.
"""

import logging
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.asset_entitlement import require_licensed_asset
from app.core.database import get_db
from app.core.dependencies import (
    assert_session_access,
    owner_scope,
    require_permission,
)
from app.modules.asset_scope.enforcement import require_asset_in_scope
from app.core.ssh_exceptions import SSHConnectionError
from app.models import User, log_action
from app.models.audit import CheckStatus
from .service import TomcatAuditNotInstalledError, TomcatAuditService


class TomcatAuditRequest(BaseModel):
    """Request to execute a Tomcat CIS audit."""

    asset_id: int = Field(..., description="Target asset ID from Asset List")
    ssh_username: str = Field(..., min_length=1, description="SSH username (not stored)")
    ssh_password: str = Field(..., min_length=1, description="SSH password (not stored)")
    ssh_port: int = Field(22, ge=1, le=65535, description="SSH port (default 22)")
    sudo_password: Optional[str] = Field(None, description="Sudo password (defaults to SSH password)")
    profile: str = Field("L1", pattern="^(L1|FULL)$", description="CIS profile: L1 or FULL")
    job_name: Optional[str] = Field(None, max_length=200, description="User-friendly job name")

    class Config:
        json_schema_extra = {
            "example": {
                "asset_id": 25, "ssh_username": "tomcat", "ssh_password": "********",
                "ssh_port": 22, "profile": "L1",
            }
        }


class TomcatAuditSessionResponse(BaseModel):
    session_id: int
    job_name: Optional[str] = None
    asset_id: Optional[int]
    asset_name: Optional[str]
    target_ip: str
    device_type: str
    status: str
    benchmark_version: Optional[str] = None
    started_at: Optional[str]
    completed_at: Optional[str]
    duration_seconds: Optional[float]
    compliance: dict
    connection_error: Optional[str]


class TomcatAuditResultResponse(BaseModel):
    id: int
    check_number: str
    check_title: str
    severity: str
    level: str
    status: str
    evidence_snippet: Optional[str]
    checked_at: Optional[str]


class TomcatFailedCheckResponse(BaseModel):
    id: int
    check_number: str
    check_title: str
    severity: str
    level: str
    evidence_snippet: Optional[str]


class TomcatAuditStatisticsResponse(BaseModel):
    total_sessions: int
    by_status: dict
    success_rate: float
    average_compliance: float
    total_checks_run: int
    total_failures: int
    most_recent_session: Optional[dict]


router = APIRouter(prefix="/api/audit/tomcat", tags=["Audit - Apache Tomcat CIS"])


@router.post("/execute", response_model=TomcatAuditSessionResponse)
def execute_tomcat_audit(
    audit_request: TomcatAuditRequest,
    request: Request,
    current_user: User = Depends(require_permission("AUDITING", "write")),
    db: Session = Depends(get_db),
):
    """Run the CIS audit for the Tomcat release found on the host.

    **Workflow:** connect over SSH, discover CATALINA_HOME/CATALINA_BASE and the
    Tomcat version, read the configuration and application descriptors, pick
    the matching benchmark edition, evaluate every control and store the
    results.

    **Permissions:** AUDITING write.  SSH credentials are used for the session
    only and are never stored.
    """
    require_licensed_asset(db, audit_request.asset_id)
    from app.models import Asset

    asset = db.query(Asset).filter(Asset.id == audit_request.asset_id).first()
    asset_name = asset.asset_name if asset else None
    target_ip = asset.ip_address if asset else None

    try:
        session = TomcatAuditService.execute_tomcat_audit(
            db=db,
            asset_id=audit_request.asset_id,
            user_id=current_user.id,
            ssh_username=audit_request.ssh_username,
            ssh_password=audit_request.ssh_password,
            sudo_password=audit_request.sudo_password,
            profile=audit_request.profile,
            job_name=audit_request.job_name,
            ssh_port=audit_request.ssh_port,
        )
        summary = TomcatAuditService.get_session_summary(db, session.id)
        if not summary:
            raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                                detail="Failed to retrieve audit summary")

        log_action(
            db=db, user_id=current_user.id, action="execute_audit", module="tomcat_cis",
            target_id=session.id, result="success",
            detail=(f"Asset ID: {audit_request.asset_id}, Name: {asset_name}, "
                    f"IP: {session.target_ip}, Benchmark: {session.benchmark_version}, "
                    f"Profile: {audit_request.profile}, Compliance: {session.compliance_pct}%"),
        )
        return summary

    except TomcatAuditNotInstalledError as exc:
        log_action(db=db, user_id=current_user.id, action="execute_audit", module="tomcat_cis",
                   target_id=audit_request.asset_id, result="failed",
                   detail=f"Asset Name: {asset_name}, IP: {target_ip}. Error: {exc}")
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    except ValueError as exc:
        log_action(db=db, user_id=current_user.id, action="execute_audit", module="tomcat_cis",
                   target_id=audit_request.asset_id, result="failed",
                   detail=f"Asset Name: {asset_name}, IP: {target_ip}. Error: {exc}")
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    except SSHConnectionError as exc:
        log_action(db=db, user_id=current_user.id, action="execute_audit", module="tomcat_cis",
                   target_id=audit_request.asset_id, result="failed",
                   detail=f"Asset Name: {asset_name}, IP: {target_ip}. Error: {exc}")
        raise HTTPException(status_code=exc.http_status, detail=exc.to_dict())
    except Exception:
        log_action(db=db, user_id=current_user.id, action="execute_audit", module="tomcat_cis",
                   target_id=audit_request.asset_id, result="failed",
                   detail=f"Asset Name: {asset_name}, IP: {target_ip}.")
        logging.getLogger(__name__).exception("Tomcat audit execution failed")
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                            detail="Audit execution failed. See the server logs for details.")


@router.get("/sessions", response_model=List[TomcatAuditSessionResponse])
def list_tomcat_sessions(
    limit: int = 50,
    offset: int = 0,
    current_user: User = Depends(require_permission("AUDITING", "read")),
    db: Session = Depends(get_db),
):
    """Tomcat audit sessions the caller can see, newest first."""
    limit = min(limit, 100)
    sessions = TomcatAuditService.get_tomcat_sessions(
        db, limit, offset, owner_id=owner_scope(current_user))
    return [s for s in (TomcatAuditService.get_session_summary(db, s.id) for s in sessions) if s]


@router.get("/sessions/count")
def get_tomcat_sessions_count(
    current_user: User = Depends(require_permission("AUDITING", "read")),
    db: Session = Depends(get_db),
):
    return {"total": TomcatAuditService.get_tomcat_sessions_count(db, owner_id=owner_scope(current_user))}


@router.get("/sessions/{session_id}", response_model=TomcatAuditSessionResponse)
def get_tomcat_session(
    session_id: int,
    current_user: User = Depends(require_permission("AUDITING", "read")),
    db: Session = Depends(get_db),
):
    summary = TomcatAuditService.get_session_summary(db, session_id)
    if not summary:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND,
                            detail=f"Audit session {session_id} not found")
    session = TomcatAuditService.get_audit_session(db, session_id)
    assert_session_access(session, current_user)
    if session.device_type.value != "tomcat":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                            detail=f"Session {session_id} is not a Tomcat audit")
    return summary


@router.get("/sessions/{session_id}/results", response_model=List[TomcatAuditResultResponse])
def get_tomcat_results(
    session_id: int,
    current_user: User = Depends(require_permission("AUDITING", "read")),
    db: Session = Depends(get_db),
):
    session = TomcatAuditService.get_audit_session(db, session_id)
    assert_session_access(session, current_user)
    return [
        {
            "id": r.id,
            "check_number": r.check_number,
            "check_title": r.check_title,
            "severity": r.severity,
            "level": r.level or "L1",
            "status": ("skipped" if r.status == CheckStatus.NOT_APPLICABLE else r.status.value),
            "evidence_snippet": r.evidence_snippet,
            "checked_at": r.checked_at.isoformat() if r.checked_at else None,
        }
        for r in TomcatAuditService.get_audit_results(db, session_id)
    ]


@router.get("/sessions/{session_id}/failed", response_model=List[TomcatFailedCheckResponse])
def get_tomcat_failed_checks(
    session_id: int,
    current_user: User = Depends(require_permission("AUDITING", "read")),
    db: Session = Depends(get_db),
):
    session = TomcatAuditService.get_audit_session(db, session_id)
    assert_session_access(session, current_user)
    return TomcatAuditService.get_failed_checks(db, session_id)


@router.get("/asset/{asset_id}/history", response_model=List[TomcatAuditSessionResponse])
def get_asset_tomcat_history(
    asset_id: int,
    limit: int = 10,
    current_user: User = Depends(require_permission("AUDITING", "read")),
    db: Session = Depends(get_db),
):
    from app.models import Asset

    if not db.query(Asset).filter(Asset.id == asset_id).first():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND,
                            detail=f"Asset {asset_id} not found")
    # A limited operator must not learn that an asset outside their scope has audit
    # history; the owner filter alone would still show them their own sessions on it.
    require_asset_in_scope(db, current_user, asset_id)
    sessions = TomcatAuditService.get_asset_tomcat_history(
        db, asset_id, limit, owner_id=owner_scope(current_user))
    return [s for s in (TomcatAuditService.get_session_summary(db, x.id) for x in sessions) if s]


@router.delete("/sessions/{session_id}")
def delete_tomcat_session(
    session_id: int,
    current_user: User = Depends(require_permission("AUDITING", "write")),
    db: Session = Depends(get_db),
):
    session = TomcatAuditService.get_audit_session(db, session_id)
    assert_session_access(session, current_user)
    from app.models import Asset

    asset = db.query(Asset).filter(Asset.id == session.asset_id).first() if session.asset_id else None
    try:
        TomcatAuditService.delete_audit_session(db, session_id)
        log_action(db=db, user_id=current_user.id, action="delete_audit_session",
                   module="tomcat_cis", target_id=session_id, result="success",
                   detail=f"Deleted session for Asset ID: {session.asset_id}, "
                          f"Name: {asset.asset_name if asset else None}, IP: {session.target_ip}")
        return {"message": f"Audit session {session_id} deleted successfully"}
    except Exception:
        logging.getLogger(__name__).exception("Failed to delete Tomcat audit session")
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                            detail="Failed to delete audit session. See the server logs for details.")


@router.get("/statistics", response_model=TomcatAuditStatisticsResponse)
def get_tomcat_statistics(
    asset_id: Optional[int] = None,
    current_user: User = Depends(require_permission("AUDITING", "read")),
    db: Session = Depends(get_db),
):
    return TomcatAuditService.get_audit_statistics(
        db, asset_id, owner_id=owner_scope(current_user))


@router.get("/benchmark-info")
def get_benchmark_info(
    gate: str = "10.1",
    current_user: User = Depends(require_permission("AUDITING", "read")),
):
    """Name, version and control count of every Tomcat benchmark edition carried."""
    from .cis_benchmark_map import get_benchmark_summary

    return get_benchmark_summary(gate)


@router.get("/supported-configs")
def get_supported_configs(
    current_user: User = Depends(require_permission("AUDITING", "read")),
):
    """The Tomcat editions the audit carries and how the installation is located."""
    from .cis_benchmark_map import editions

    return {
        "product": "Apache Tomcat",
        "editions": editions(),
        "installation_discovery": [
            "the running JVM's -Dcatalina.home / -Dcatalina.base",
            "/opt/tomcat*, /usr/share/tomcat*, /usr/local/tomcat*, /var/lib/tomcat*, /srv/tomcat*",
        ],
        "notes": [
            "The benchmark edition is chosen from the version the host reports",
            "CATALINA_BASE is used for configuration when it differs from CATALINA_HOME",
            "Every deployed application's web.xml/context.xml/logging.properties is read",
        ],
    }
