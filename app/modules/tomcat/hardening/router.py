"""
Apache Tomcat Hardening API Router

RESTful endpoints for Tomcat CIS hardening: preview a fix, execute one, list
what is supported.
"""

import logging
from typing import Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.asset_entitlement import require_licensed_asset
from app.core.database import get_db
from app.core.dependencies import require_own_session, require_permission
from app.models import User
from app.modules.shared.hardening_audit import log_session_execute_outcome

from .command_templates import get_tomcat_hardening_template, get_tomcat_template_commands
from .parameter_metadata import is_tomcat_check_auto_fixable
from .service import TomcatHardeningService


class SingleFixRequest(BaseModel):
    """Request for a single Tomcat fix."""

    asset_id: int = Field(..., description="Target asset ID")
    session_id: Optional[int] = Field(None, description="Audit session ID (updated on success)")
    ssh_username: str = Field(..., min_length=1)
    ssh_password: str = Field(..., min_length=1)
    ssh_port: int = Field(22, ge=1, le=65535, description="SSH port (default 22)")
    sudo_password: Optional[str] = None
    check_id: str = Field(..., description="CIS check ID, e.g. TOMCAT-10.1-4.12")
    parameters: Dict[str, str] = Field(default_factory=dict)
    reason: str = Field("", max_length=500)
    revert_minutes: Optional[int] = Field(
        None, ge=5, le=120,
        description="Minutes before the host undoes the change unless confirmed")
    allow_without_auto_revert: bool = Field(
        False, description="Run even though the host cannot roll the change back")


class TomcatPreviewRequest(BaseModel):
    """Body of previewing a Tomcat fix."""

    check_id: str = Field(..., description="CIS check ID, e.g. TOMCAT-10.1-4.12")
    parameters: Optional[Dict[str, str]] = Field(None)


router = APIRouter(prefix="/api/hardening/tomcat", tags=["Hardening - Apache Tomcat"])


@router.post("/preview")
def preview_tomcat_hardening(
    request: TomcatPreviewRequest,
    current_user: User = Depends(require_permission("HARDENING", "read")),
):
    """The commands a fix will run, or its manual procedure when it has no automatic fix."""
    template = get_tomcat_hardening_template(request.check_id)
    if not template:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND,
                            detail=f"No hardening template found for check {request.check_id}")

    if template.manual_only:
        return {
            "check_id": request.check_id,
            "check_title": template.description,
            "manual_only": True,
            "manual_steps": template.manual_steps,
            "commands": [],
            "warnings": ["This control has no automatic fix; apply the steps and re-run the audit."],
            "auto_fixable": False,
        }

    return {
        "check_id": request.check_id,
        "check_title": template.description,
        "manual_only": False,
        "commands": get_tomcat_template_commands(request.check_id),
        "warnings": (["Requires a Tomcat restart after execution"]
                     if template.requires_service_restart else []),
        "auto_fixable": is_tomcat_check_auto_fixable(request.check_id),
    }


@router.post("/execute-single")
async def execute_single_fix(
    http_request: Request,
    request: SingleFixRequest,
    current_user: User = Depends(require_permission("HARDENING", "write")),
    db: Session = Depends(get_db),
):
    """Execute one Tomcat fix (or return the manual procedure for a manual control)."""
    require_own_session(db, request.session_id, current_user)
    require_licensed_asset(db, request.asset_id)
    user_id = current_user.id
    try:
        result = TomcatHardeningService.execute_single_fix(
            db=db, user_id=user_id, asset_id=request.asset_id, session_id=request.session_id,
            ssh_username=request.ssh_username, ssh_password=request.ssh_password,
            ssh_port=request.ssh_port, sudo_password=request.sudo_password,
            check_id=request.check_id, parameters=request.parameters, reason=request.reason,
            revert_minutes=request.revert_minutes,
            allow_without_auto_revert=request.allow_without_auto_revert,
        )
        succeeded = isinstance(result, dict) and result.get("success") is True
        log_session_execute_outcome(
            db, device_type="tomcat", action="execute_single", session_id=None,
            asset_id=request.asset_id, user_id=user_id, check_ids=[request.check_id],
            success_count=1 if succeeded else 0, failed_count=0 if succeeded else 1,
            error=(result or {}).get("error_message") if isinstance(result, dict) else None,
        )
        return result
    except ValueError as exc:
        log_session_execute_outcome(
            db, device_type="tomcat", action="execute_single", session_id=None,
            asset_id=request.asset_id, user_id=user_id, check_ids=[request.check_id],
            failed_count=1, error=str(exc))
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    except Exception:
        log_session_execute_outcome(
            db, device_type="tomcat", action="execute_single", session_id=None,
            asset_id=request.asset_id, user_id=user_id, check_ids=[request.check_id],
            failed_count=1, error="unexpected error")
        logging.getLogger(__name__).exception("Tomcat single fix failed")
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                            detail="Single fix failed. See the server logs for details.")


@router.get("/supported-checks")
def get_supported_checks(
    current_user: User = Depends(require_permission("HARDENING", "read")),
):
    """Every control of every Tomcat edition, with its hardening state."""
    return TomcatHardeningService.get_supported_checks()


@router.get("/check/{check_id}/template")
def get_check_template(
    check_id: str,
    current_user: User = Depends(require_permission("HARDENING", "read")),
):
    template = get_tomcat_hardening_template(check_id)
    if not template:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND,
                            detail=f"No template found for check {check_id}")
    return {
        "check_id": check_id,
        "description": template.description,
        "manual_only": template.manual_only,
        "manual_steps": template.manual_steps,
        "commands": template.commands,
        "verify_commands": template.verify_commands,
        "requires_service_restart": template.requires_service_restart,
        "auto_fixable": is_tomcat_check_auto_fixable(check_id),
        "parameters": [],
        "defaults": {},
    }
