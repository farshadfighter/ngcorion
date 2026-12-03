"""
Harden All API — one plan endpoint, one execute endpoint, every device family.

    GET  /api/hardening/harden-all/session/{session_id}/plan
    POST /api/hardening/harden-all/execute
"""

import logging

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.asset_entitlement import require_licensed_asset
from app.core.dependencies import require_permission, assert_session_access
from app.modules.asset_scope.enforcement import require_asset_in_scope
from app.core.ssh_exceptions import (
    SSHAlgorithmMismatchError,
    SSHAuthenticationError,
    SSHConnectionError,
    SSHConnectionTimeoutError,
    SSHHostKeyError,
    SSHNetworkError,
)
from app.models import AuditSession, User
from app.modules.hardening_runs import GuardUnavailable
from app.modules.shared.hardening_audit import log_session_execute_outcome

from . import service
from .contract import HardenAllPlan, HardenAllRequest, HardenAllResult

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/hardening/harden-all", tags=["Hardening - Harden All"])


def _assert_session_owner(db: Session, session_id: int, current_user: User) -> None:
    """
    Object-level check on the audit session both endpoints work from.

    Harden All plans and remediates from a session id alone, and execution
    rewrites that session's results — so ownership has to be enforced here, not
    just by the module-level HARDENING permission.
    """
    session = db.query(AuditSession).filter(AuditSession.id == session_id).first()
    assert_session_access(session, current_user)


@router.get("/session/{session_id}/plan", response_model=HardenAllPlan)
def get_harden_all_plan(
    session_id: int,
    current_user: User = Depends(require_permission("HARDENING", "read")),
    db: Session = Depends(get_db),
):
    """
    Everything the Harden All wizard needs for one audit session, in one call:
    which failed checks can be remediated, which cannot and why, the parameters
    to collect, the credential fields to render, and which execution options
    (backup, dry run) this device family supports.
    """
    _assert_session_owner(db, session_id, current_user)
    try:
        return service.build_plan(db, session_id)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))
    except Exception:
        logger.exception("Harden All plan failed for session %s", session_id)
        logging.getLogger(__name__).exception("Failed to build hardening plan")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to build hardening plan. See the server logs for details.",
        )


@router.post("/execute", response_model=HardenAllResult)
def execute_harden_all(
    http_request: Request,
    request: HardenAllRequest,
    current_user: User = Depends(require_permission("HARDENING", "write")),
    db: Session = Depends(get_db)
):
    """
    Remediate every fixable failed check in the session (or the subset named by
    `result_ids`) and return one normalized result per check.

    Credentials are used for this call only and are never stored.
    """
    # Read the id up front: current_user can expire, and touching it inside an
    # exception handler after a failed flush raises PendingRollbackError, which
    # would mask the real failure.
    user_id = current_user.id

    # Resolved up front so the audit log still names the right device family when
    # execution blows up before the plan is built.
    _assert_session_owner(db, request.session_id, current_user)

    device_family, asset_id = service.describe_session(db, request.session_id)
    require_licensed_asset(db, asset_id)
    require_asset_in_scope(db, current_user, asset_id)

    def _log(*, success: int = 0, failed: int = 0, error: str = None):
        log_session_execute_outcome(
            db,
            device_type=device_family,
            action="batch_execute",
            session_id=request.session_id,
            asset_id=asset_id,
            user_id=user_id,
            check_ids=[str(i) for i in (request.result_ids or [])],
            success_count=success,
            failed_count=failed,
            error=error,
        )

    if request.credential_profile_id is not None:
        # The profile wins over typed values; a limited operator must use one.
        from app.modules.asset_groups.profiles import ProfileError, credentials_for
        try:
            request.credentials = credentials_for(db, device_family, request.credential_profile_id,
                                                  current_user, request.credentials)
        except ProfileError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    try:
        result = service.execute_plan(db, request, user_id)

        if not result.dry_run:
            _log(success=result.successful, failed=result.failed)
        return result

    except GuardUnavailable as e:
        # Nothing was changed: this family cannot undo the change and running
        # without that was not confirmed. A 409, not a 500 - the request was
        # understood and refused for a reason the operator can act on.
        _log(failed=1, error=str(e))
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"message": str(e), "code": "no_rollback"},
        )
    except ValueError as e:
        _log(failed=1, error=str(e))
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    except SSHAuthenticationError as e:
        _log(failed=1, error=str(e))
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=e.to_dict())
    except SSHConnectionTimeoutError as e:
        _log(failed=1, error=str(e))
        raise HTTPException(status_code=status.HTTP_504_GATEWAY_TIMEOUT, detail=e.to_dict())
    except SSHNetworkError as e:
        _log(failed=1, error=str(e))
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=e.to_dict())
    except (SSHAlgorithmMismatchError, SSHHostKeyError, SSHConnectionError) as e:
        _log(failed=1, error=str(e))
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=e.to_dict())
    except Exception as e:
        logger.exception("Harden All execution failed for session %s", request.session_id)
        _log(failed=1, error=str(e))
        logging.getLogger(__name__).exception("Hardening failed")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Hardening failed. See the server logs for details.",
        )
