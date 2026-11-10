"""
API of software updates: /api/software-update/*. Admins only. See service.py.
"""
import os
import uuid
from datetime import datetime
from typing import Optional
from urllib.parse import unquote

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import get_db
from app.core.dependencies import require_admin
from app.core.license_state import get_license_state
from app.models import User, log_action
from app.modules.software_update import service
from app.modules.software_update.service import UpdateError

router = APIRouter(prefix="/api/software-update", tags=["Software update"])
MODULE = "software_update"


def _fail(e: UpdateError):
    raise HTTPException(status_code=e.status, detail=str(e))


def _log(db: Session, user: User, action: str, detail: str, result: str = "success") -> None:
    try:
        log_action(db, user_id=user.id, username=user.username, action=f"{MODULE}.{action}", module=MODULE,
                   detail=detail[:500], result=result)
    except Exception:
        db.rollback()


@router.get("/status")
def get_status(db: Session = Depends(get_db), _: User = Depends(require_admin)):
    installer = service.installer()
    return {
        "version": settings.VERSION,
        "appliance": service.is_appliance(),
        "license_valid": get_license_state().valid,
        "installer": {k: installer.get(k) for k in (
            "alive", "state", "step", "steps", "message", "version_from", "version_to", "at", "package",
            "started", "finished", "by", "rollback_to")},
        "pending": service.pending(),
        "history": service.history(),
        "packages": service.list_packages(),
        "available": service.available(),
        "download": service.download_state(),
        "settings": service.get_settings(db),
        "release_page": service.RELEASE_PAGE,
    }


class SettingsIn(BaseModel):
    auto_check: bool = True


@router.put("/settings")
def put_settings(body: SettingsIn, db: Session = Depends(get_db), user: User = Depends(require_admin)):
    out = service.put_settings(db, body.model_dump(), user.id)
    _log(db, user, "settings", f"Automatic check for new versions {'on' if out['auto_check'] else 'off'}")
    return out


@router.post("/check")
def check(db: Session = Depends(get_db), user: User = Depends(require_admin)):
    result = service.check_online(db)
    found = ", ".join(v["version"] for v in result["versions"]) or "none"
    _log(db, user, "check", f"Checked for new versions: {result['error'] or found}",
         result="failed" if result["error"] else "success")
    return result


class DownloadIn(BaseModel):
    version: str = Field(..., max_length=20)


@router.post("/download", status_code=202)
def download(body: DownloadIn, db: Session = Depends(get_db), user: User = Depends(require_admin)):
    try:
        state = service.start_download(body.version)
    except UpdateError as e:
        _fail(e)
    _log(db, user, "download", f"Downloading version {body.version} from the release server")
    return state


@router.post("/upload", status_code=201)
async def upload(request: Request, db: Session = Depends(get_db), user: User = Depends(require_admin)):
    """The package file as the raw request body, streamed to disk; X-Filename names it."""
    original = os.path.basename(unquote(request.headers.get("x-filename") or "package.ngcupd"))[:150]
    tmp = service.packages_dir() / f".upload-{uuid.uuid4().hex}.part"
    size = 0
    try:
        with open(tmp, "wb") as out:
            async for chunk in request.stream():
                size += len(chunk)
                if size > service.MAX_UPLOAD:
                    raise HTTPException(status_code=413, detail="The file is too large for an update package.")
                out.write(chunk)
        if size == 0:
            raise HTTPException(status_code=400, detail="The file is empty.")
        result = service.receive_upload(tmp)
    except UpdateError as e:
        tmp.unlink(missing_ok=True)
        _log(db, user, "upload", f"Upload of {original} refused: {e}", result="failed")
        _fail(e)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    _log(db, user, "upload", f"Uploaded {original}: version {result['version']}, verifying")
    return result


@router.post("/packages/{name}/verify", status_code=202)
def verify(name: str, db: Session = Depends(get_db), user: User = Depends(require_admin)):
    info = service.package_info(name)
    if info is None:
        raise HTTPException(status_code=404, detail="Unknown package")
    service.verify_in_background(service.packages_dir() / name)
    _log(db, user, "verify", f"Verifying {name}")
    return {"name": name, "state": "verifying"}


@router.delete("/packages/{name}", status_code=204)
def delete(name: str, db: Session = Depends(get_db), user: User = Depends(require_admin)):
    try:
        service.delete_package(name)
    except UpdateError as e:
        _fail(e)
    _log(db, user, "delete", f"Deleted {name}")


class InstallIn(BaseModel):
    package: str = Field(..., max_length=64)
    at: Optional[datetime] = None


@router.post("/install", status_code=202)
def install(body: InstallIn, db: Session = Depends(get_db), user: User = Depends(require_admin)):
    try:
        req = service.request_install(body.package, body.at, user, get_license_state().valid)
    except UpdateError as e:
        _log(db, user, "install", f"Install of {body.package} refused: {e}", result="failed")
        _fail(e)
    if req.get("at"):
        _log(db, user, "install", f"Install of version {req['version']} ({body.package}) scheduled for {req['at']} UTC")
    else:
        _log(db, user, "install", f"Install of version {req['version']} ({body.package}) requested now")
    return req


@router.post("/cancel", status_code=202)
def cancel(db: Session = Depends(get_db), user: User = Depends(require_admin)):
    try:
        req = service.request_cancel(user)
    except UpdateError as e:
        _fail(e)
    _log(db, user, "cancel", "Scheduled update cancelled")
    return req


@router.post("/rollback", status_code=202)
def rollback(db: Session = Depends(get_db), user: User = Depends(require_admin)):
    try:
        req = service.request_rollback(user)
    except UpdateError as e:
        _fail(e)
    _log(db, user, "rollback", f"Going back to version {req['version']} requested")
    return req
