"""
Linux Audit API Router

RESTful endpoints for Linux CIS security auditing.
Supports:
  Ubuntu:     20.04 LTS, 22.04 LTS, 24.04 LTS
  RHEL:       8, 9, 10
  Rocky:      8, 9, 10
"""

import logging
from fastapi import APIRouter, Depends, HTTPException, status, Request
from sqlalchemy.orm import Session
from typing import List, Optional
from pydantic import BaseModel, Field

from app.core.database import get_db
from app.core.asset_entitlement import require_licensed_asset
from app.core.dependencies import (
    require_permission,
    assert_session_access,
    owner_scope,
)

from app.core.ssh_exceptions import SSHConnectionError
from app.models import User, log_action
from .service import LinuxAuditService


# ========================= SCHEMAS =========================

class LinuxAuditRequest(BaseModel):
    """Request to execute Linux CIS audit."""

    asset_id: int = Field(..., description="Target asset ID from Asset List")
    ssh_username: str = Field(..., min_length=1, description="SSH username (not stored)")
    ssh_password: str = Field(..., min_length=1, description="SSH password (not stored)")
    ssh_port: int = Field(22, ge=1, le=65535, description="SSH port (default 22)")
    sudo_password: Optional[str] = Field(None, description="Sudo password (defaults to SSH password)")
    profile: str = Field("L1", pattern="^(L1|FULL)$", description="CIS profile: L1 or FULL")
    benchmark: str = Field(
        "cis", pattern="^(cis|stig)$",
        description="Benchmark document family: CIS (default) or the CIS STIG benchmark")
    job_name: Optional[str] = Field(None, max_length=200, description="User-friendly job name")
    sub_device_type: Optional[str] = Field(None, description="UI device type variant, e.g. linux-ubuntu-22")

    class Config:
        json_schema_extra = {
            "example": {
                "asset_id": 25,
                "ssh_username": "admin",
                "ssh_password": "********",
                "ssh_port": 22,
                "sudo_password": "********",
                "profile": "L1"
            }
        }


class LinuxAuditSessionResponse(BaseModel):
    """Audit session response."""

    session_id: int
    job_name: Optional[str] = None
    asset_id: Optional[int]
    asset_name: Optional[str]
    target_ip: str
    device_type: str
    sub_device_type: Optional[str] = None
    status: str
    started_at: Optional[str]
    completed_at: Optional[str]
    duration_seconds: Optional[float]
    compliance: dict
    connection_error: Optional[str]

    class Config:
        from_attributes = True


class LinuxAuditResultResponse(BaseModel):
    """
    Individual audit result.

    Carries both the legacy shape (check_number/check_title/evidence_snippet,
    consumed by the shared UI) and the required audit contract:
    {check_id, title, status, current_value, expected_value, severity, remediation}.
    """

    id: int
    check_number: str
    check_title: str
    severity: str
    level: str
    status: str
    evidence_snippet: Optional[str]
    checked_at: Optional[str]
    # Contract fields (enriched from the in-memory CIS rule catalog)
    check_id: str
    title: str
    current_value: Optional[str] = None
    expected_value: Optional[str] = None
    remediation: Optional[str] = None
    rationale: Optional[str] = None

    class Config:
        from_attributes = True


class LinuxFailedCheckResponse(BaseModel):
    """Failed check response."""

    id: int
    check_number: str
    check_title: str
    severity: str
    level: str
    evidence_snippet: Optional[str]

    class Config:
        from_attributes = True


class LinuxAuditStatisticsResponse(BaseModel):
    """Audit statistics response."""

    total_sessions: int
    by_status: dict
    success_rate: float
    average_compliance: float
    total_checks_run: int
    total_failures: int
    most_recent_session: Optional[dict]

    class Config:
        from_attributes = True


# ========================= ROUTER =========================

router = APIRouter(prefix="/api/audit/linux", tags=["Audit - Linux CIS"])


@router.post("/execute", response_model=LinuxAuditSessionResponse)
def execute_linux_audit(
    audit_request: LinuxAuditRequest,
    request: Request,
    current_user: User = Depends(require_permission("AUDITING", "write")),
    db: Session = Depends(get_db),
):
    """
    Execute CIS compliance audit on a Linux server.
    ...
    """
    require_licensed_asset(db, audit_request.asset_id)
    from app.models import Asset
    asset = db.query(Asset).filter(Asset.id == audit_request.asset_id).first()
    asset_name = asset.asset_name if asset else None
    target_ip = asset.ip_address if asset else None

    try:
        session = LinuxAuditService.execute_linux_audit(
            db=db,
            asset_id=audit_request.asset_id,
            user_id=current_user.id,
            ssh_username=audit_request.ssh_username,
            ssh_password=audit_request.ssh_password,
            sudo_password=audit_request.sudo_password,
            profile=audit_request.profile,
            job_name=audit_request.job_name,
            benchmark=audit_request.benchmark,
            ssh_port=audit_request.ssh_port,
            sub_device_type=audit_request.sub_device_type,
        )

        summary = LinuxAuditService.get_session_summary(db, session.id)

        if not summary:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Failed to retrieve audit summary"
            )

        log_action(
            db=db,
            user_id=current_user.id,
            action="execute_audit",
            module="linux_cis",
            target_id=session.id,
            result="success",
            detail=f"Asset ID: {audit_request.asset_id}, Name: {asset_name}, IP: {session.target_ip}, Profile: {audit_request.profile}, Compliance: {session.compliance_pct}%"
        )


        return summary

    except ValueError as e:
        log_action(
            db=db,
            user_id=current_user.id,
            action="execute_audit",
            module="linux_cis",
            target_id=audit_request.asset_id,
            result="failed",
            detail=f"Asset Name: {asset_name}, IP: {target_ip}, Profile: {audit_request.profile}. Error: {str(e)}"
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )
    except SSHConnectionError as e:
        # SSH connect/auth failure — surface the precise status (401/502/503/504)
        log_action(
            db=db,
            user_id=current_user.id,
            action="execute_audit",
            module="linux_cis",
            target_id=audit_request.asset_id,
            result="failed",
            detail=f"Asset Name: {asset_name}, IP: {target_ip}, Profile: {audit_request.profile}. Error: {str(e)}"
        )
        raise HTTPException(status_code=e.http_status, detail=e.to_dict())
    except Exception as e:
        log_action(
            db=db,
            user_id=current_user.id,
            action="execute_audit",
            module="linux_cis",
            target_id=audit_request.asset_id,
            result="failed",
            detail=f"Asset Name: {asset_name}, IP: {target_ip}, Profile: {audit_request.profile}. Error: {str(e)}"
        )
        logging.getLogger(__name__).exception("Audit execution failed")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Audit execution failed. See the server logs for details."
        )


@router.get("/sessions", response_model=List[LinuxAuditSessionResponse])
def list_linux_sessions(
    limit: int = 50,
    offset: int = 0,
    current_user: User = Depends(require_permission("AUDITING", "read")),
    db: Session = Depends(get_db)
):
    """Linux audit sessions, newest first; a non-admin sees only their own (owner_scope)."""
    limit = min(limit, 100)
    sessions = LinuxAuditService.get_linux_sessions(db, limit, offset, owner_id=owner_scope(current_user))

    summaries = []
    for s in sessions:
        summary = LinuxAuditService.get_session_summary(db, s.id)
        if summary:
            summaries.append(summary)

    return summaries


@router.get("/sessions/count")
def get_linux_sessions_count(
    current_user: User = Depends(require_permission("AUDITING", "read")),
    db: Session = Depends(get_db)
):
    """Number of Linux audit sessions the caller can see."""
    count = LinuxAuditService.get_linux_sessions_count(db, owner_id=owner_scope(current_user))
    return {"total": count}


@router.get("/sessions/{session_id}", response_model=LinuxAuditSessionResponse)
def get_linux_session(
    session_id: int,
    current_user: User = Depends(require_permission("AUDITING", "read")),
    db: Session = Depends(get_db)
):
    """One Linux audit session with its summary (404 for someone else's session)."""
    summary = LinuxAuditService.get_session_summary(db, session_id)

    if not summary:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Audit session {session_id} not found"
        )

    session = LinuxAuditService.get_audit_session(db, session_id)
    assert_session_access(session, current_user)
    if session.device_type.value != "linux":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Session {session_id} is not a Linux audit"
        )

    return summary


@router.get("/sessions/{session_id}/results", response_model=List[LinuxAuditResultResponse])
def get_linux_results(
    session_id: int,
    current_user: User = Depends(require_permission("AUDITING", "read")),
    db: Session = Depends(get_db)
):
    """The check results of a Linux audit session (404 for someone else's session)."""
    session = LinuxAuditService.get_audit_session(db, session_id)
    assert_session_access(session, current_user)

    results = LinuxAuditService.get_audit_results(db, session_id)

    from .rules import get_linux_rule_catalog
    catalog = get_linux_rule_catalog()

    enriched = []
    for r in results:
        rule = catalog.get(r.check_number)
        enriched.append({
            "id": r.id,
            "check_number": r.check_number,
            "check_title": r.check_title,
            "severity": r.severity,
            "level": r.level or "L1",
            "status": r.status.value,
            "evidence_snippet": r.evidence_snippet,
            "checked_at": r.checked_at.isoformat() if r.checked_at else None,
            # Required contract fields
            "check_id": r.check_number,
            "title": r.check_title,
            "current_value": r.evidence_snippet,
            "expected_value": (rule.expected_value or rule.remediation) if rule else None,
            "remediation": rule.remediation if rule else None,
            "rationale": rule.rationale if rule else None,
        })
    return enriched


@router.get("/sessions/{session_id}/failed", response_model=List[LinuxFailedCheckResponse])
def get_linux_failed_checks(
    session_id: int,
    current_user: User = Depends(require_permission("AUDITING", "read")),
    db: Session = Depends(get_db)
):
    """The failed checks of a Linux audit session with their remediation (404 for someone else's
    session).
    """
    session = LinuxAuditService.get_audit_session(db, session_id)
    assert_session_access(session, current_user)

    failed = LinuxAuditService.get_failed_checks(db, session_id)
    return failed


@router.get("/asset/{asset_id}/history", response_model=List[LinuxAuditSessionResponse])
def get_asset_linux_history(
    asset_id: int,
    limit: int = 10,
    current_user: User = Depends(require_permission("AUDITING", "read")),
    db: Session = Depends(get_db)
):
    """Recent Linux audit sessions of one asset that the caller can see."""
    from app.models import Asset

    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Asset {asset_id} not found"
        )

    sessions = LinuxAuditService.get_asset_linux_history(db, asset_id, limit, owner_id=owner_scope(current_user))

    summaries = []
    for s in sessions:
        summary = LinuxAuditService.get_session_summary(db, s.id)
        if summary:
            summaries.append(summary)

    return summaries


@router.delete("/sessions/{session_id}")
def delete_linux_session(
    session_id: int,
    current_user: User = Depends(require_permission("AUDITING", "write")),
    db: Session = Depends(get_db)
):
    """Delete a Linux audit session and its results (404 for someone else's session); logged."""
    session = LinuxAuditService.get_audit_session(db, session_id)
    assert_session_access(session, current_user)

    from app.models import Asset
    asset = db.query(Asset).filter(Asset.id == session.asset_id).first() if session.asset_id else None
    asset_name = asset.asset_name if asset else None

    try:
        LinuxAuditService.delete_audit_session(db, session_id)

        log_action(
            db=db,
            user_id=current_user.id,
            action="delete_audit_session",
            module="linux_cis",
            target_id=session_id,
            result="success",
            detail=f"Deleted session for Asset ID: {session.asset_id}, Name: {asset_name}, IP: {session.target_ip}"
        )

        return {"message": f"Audit session {session_id} deleted successfully"}
    except Exception:
        logging.getLogger(__name__).exception("Failed to delete audit session")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to delete audit session. See the server logs for details."
        )


@router.get("/statistics", response_model=LinuxAuditStatisticsResponse)
def get_linux_statistics(
    asset_id: Optional[int] = None,
    current_user: User = Depends(require_permission("AUDITING", "read")),
    db: Session = Depends(get_db)
):
    """Totals over the Linux audit sessions the caller can see (optionally of one asset): status
    counts, average compliance, failures.
    """
    stats = LinuxAuditService.get_audit_statistics(db, asset_id, owner_id=owner_scope(current_user))
    return stats


@router.get("/supported-distros")
def get_supported_distros(
    current_user: User = Depends(require_permission("AUDITING", "read"))
):
    """The Linux distributions and versions the Linux audit has rules for."""
    return {
        "supported_distributions": [
            {
                "id": "ubuntu",
                "name": "Ubuntu",
                "versions": ["20.04 LTS", "22.04 LTS", "24.04 LTS", "26.04 LTS"],
                "benchmark": "CIS Ubuntu Linux Benchmark",
                "mac": "AppArmor"
            },
            {
                "id": "rocky",
                "name": "Rocky Linux",
                "versions": ["8", "9", "10"],
                "benchmark": "CIS Rocky Linux Benchmark",
                "stig_benchmark": "The matching RHEL STIG document (same major version)",
                "mac": "SELinux"
            },
            {
                "id": "rhel",
                "name": "Red Hat Enterprise Linux",
                "versions": ["8", "9", "10"],
                "benchmark": "CIS Red Hat Enterprise Linux Benchmark",
                "stig_benchmark": "CIS Red Hat Enterprise Linux STIG Benchmark (8 and 9)",
                "mac": "SELinux",
                "rhel10_notes": [
                    "Crypto policies enforced (no LEGACY/SHA1)",
                    "authselect for PAM management",
                    "pam_faillock replaces deprecated pam_tally2",
                    "dnf5 as default package manager",
                    "nftables as firewalld backend"
                ]
            }
        ],
        "notes": [
            "Distribution is auto-detected during audit",
            "CIS rules are automatically adjusted for each distribution",
            "The STIG benchmark scores the controls the CIS benchmark of the same release defines identically and lists the rest for review; the session label gives the count",
            "Ubuntu uses AppArmor, Rocky/RHEL uses SELinux",
            "RHEL 10 includes additional checks: crypto-policies, authselect, SELinux enforcement, sudo hardening"
        ]
    }
