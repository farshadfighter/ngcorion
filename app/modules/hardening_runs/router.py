"""Hardening runs: their record, and the manual revert of one that is still armed."""
import logging
from datetime import datetime
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.dependencies import require_permission
from app.models import HardeningRun, User
from app.models.hardening_run import GUARD_ARMED
from app.modules.backup.restore.drivers import Credentials
from app.modules.hardening_runs import make_guard
from app.modules.asset_scope.enforcement import require_asset_in_scope, scoped_asset_ids

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/hardening/runs", tags=["Hardening Runs"])


class RunOut(BaseModel):
    """One hardening run, as the page lists it."""
    id: int
    asset_id: int
    asset_name: Optional[str] = None
    device_type: str
    device_ip: str
    status: str
    guard: str
    guard_method: Optional[str] = None
    revert_minutes: int
    reason: str
    error: Optional[str] = None
    pre_backup_id: Optional[int] = None
    run_by: Optional[str] = None
    started_at: Optional[datetime] = None
    finished_at: Optional[datetime] = None
    confirmed_at: Optional[datetime] = None
    reverted_at: Optional[datetime] = None
    events: List[dict] = Field(default_factory=list)


class RevertRequest(BaseModel):
    """Credentials for undoing a run that has not been confirmed yet."""
    ssh_username: str = Field(..., min_length=1)
    ssh_password: str = Field(..., min_length=1)
    ssh_secret: Optional[str] = None
    ssh_port: int = Field(22, ge=1, le=65535)
    sudo_password: Optional[str] = None


def _out(row: HardeningRun, username: Optional[str] = None) -> RunOut:
    return RunOut(
        id=row.id, asset_id=row.asset_id, asset_name=row.asset_name,
        device_type=row.device_type, device_ip=row.device_ip, status=row.status,
        guard=row.guard, guard_method=row.guard_method, revert_minutes=row.revert_minutes,
        reason=row.reason, error=row.error, pre_backup_id=row.pre_backup_id,
        run_by=username, started_at=row.started_at, finished_at=row.finished_at,
        confirmed_at=row.confirmed_at, reverted_at=row.reverted_at,
        events=list(row.events or []),
    )


@router.get("", response_model=List[RunOut])
def list_runs(
    asset_id: Optional[int] = Query(None, description="Only this device"),
    status_filter: Optional[str] = Query(None, alias="status", description="Only this status"),
    limit: int = Query(50, ge=1, le=500),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("HARDENING", "read")),
):
    """Hardening runs, newest first: what was changed, and whether it was kept. A limited
    operator sees only runs on their own assets."""
    ids = scoped_asset_ids(db, current_user)
    query = db.query(HardeningRun)
    if ids is not None:
        query = query.filter(HardeningRun.asset_id.in_(ids))
    if asset_id is not None:
        query = query.filter(HardeningRun.asset_id == asset_id)
    if status_filter:
        query = query.filter(HardeningRun.status == status_filter)
    rows = query.order_by(HardeningRun.started_at.desc().nullslast(),
                          HardeningRun.id.desc()).limit(limit).all()
    return [_out(row) for row in rows]


@router.get("/{run_id}", response_model=RunOut)
def get_run(
    run_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("HARDENING", "read")),
):
    row = db.query(HardeningRun).filter(HardeningRun.id == run_id).first()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Run not found")
    require_asset_in_scope(db, current_user, row.asset_id)
    require_asset_in_scope(db, current_user, row.asset_id)
    return _out(row)


@router.post("/{run_id}/revert", response_model=RunOut)
def revert_run(
    run_id: int,
    body: RevertRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("HARDENING", "write")),
):
    """Undo a run that is still armed.

    Only a run whose rollback is still armed and unconfirmed can be undone: once the device has
    saved the change there is no session left to revert, and the backup is a restore instead.
    """
    row = db.query(HardeningRun).filter(HardeningRun.id == run_id).first()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Run not found")
    if row.confirmed_at is not None or row.status == "succeeded":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This run was kept on the device; restore its backup instead.",
        )
    if row.guard != GUARD_ARMED:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This run has no device-side rollback to release.",
        )

    creds = Credentials(
        host=row.device_ip, username=body.ssh_username, password=body.ssh_password,
        port=body.ssh_port, secret=body.ssh_secret, sudo_password=body.sudo_password,
    )
    guard = make_guard(row.device_type, creds, row.id)
    events = list(row.events or [])
    events.append({"at": datetime.utcnow().isoformat() + "Z", "step": "revert",
                   "status": "running", "message": "Reverted by an operator"})
    row.events = events
    row.status = "reverting"
    db.commit()

    ok = guard.revert_now()
    events = list(row.events or [])
    if ok:
        events.append({"at": datetime.utcnow().isoformat() + "Z", "step": "revert",
                       "status": "done",
                       "message": "The device is back on its previous configuration"})
        row.status = "reverted"
        row.reverted_at = datetime.utcnow()
        row.finished_at = row.finished_at or row.reverted_at
    else:
        events.append({"at": datetime.utcnow().isoformat() + "Z", "step": "revert",
                       "status": "info",
                       "message": (f"The device could not be reached; it reverts on its own within "
                                   f"{row.revert_minutes} min")})
        row.status = "reverted"
        row.reverted_at = datetime.utcnow()
    row.events = events
    db.commit()
    logger.info("Hardening run %s on %s reverted by user %s (direct=%s)",
                row.id, row.device_ip, current_user.id if current_user else None, ok)
    return _out(row)
