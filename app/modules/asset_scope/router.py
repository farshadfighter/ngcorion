"""
Asset scope API (delegated operators), under /api/asset-scope.

Administrators grant a user assets - one by one, a static group, a zone, a
location or an owner - and switch the user between "all" (the default: every
asset, as before) and "limited". A network range can be granted for discovery.
Everything here is a system administrator's: handing out reach is a security
decision.

The enforcement of a limited scope (write gates and the read filter) is a later
phase; this API only records the delegation and shows what it covers, so an
administrator can check the effect before it is enforced.
"""
from datetime import datetime
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.dependencies import get_current_user, require_admin
from app.models import User
from app.modules.asset_scope import service as S

router = APIRouter(prefix="/api/asset-scope", tags=["Asset scope"])


class GrantIn(BaseModel):
    kind: str = Field(..., pattern="^(asset|group|zone|location|owner|network)$")
    asset_id: Optional[int] = None
    group_id: Optional[int] = None
    zone_name: Optional[str] = Field(None, max_length=100)
    location_id: Optional[int] = None
    owner_id: Optional[int] = None
    cidr: Optional[str] = Field(None, max_length=64)
    note: Optional[str] = Field(None, max_length=500)
    expires_at: Optional[datetime] = None


def _subject(grant: GrantIn) -> dict:
    """The subject columns of a rule. A method on the model would be compiled to a
    plain function in the production image and Pydantic would take it for a field
    without annotation (tests/test_compile_entry_points.py)."""
    return grant.model_dump(exclude={"kind", "note", "expires_at"})


class ModeIn(BaseModel):
    mode: str = Field(..., pattern="^(all|limited)$")


class PreviewIn(BaseModel):
    """The saved grants plus, optionally, rules the administrator has not saved yet."""

    extra: List[GrantIn] = Field(default_factory=list)


def _grant_out(g: S.AssetScopeGrant) -> dict:
    return {
        "id": g.id, "kind": g.kind, "asset_id": g.asset_id, "group_id": g.group_id,
        "zone_name": g.zone_name, "location_id": g.location_id, "owner_id": g.owner_id,
        "cidr": g.cidr, "note": g.note,
        "created_at": g.created_at.isoformat() if g.created_at else None,
        "expires_at": g.expires_at.isoformat() if g.expires_at else None,
    }


def _user_or_404(db: Session, user_id: int) -> User:
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    return user


@router.get("/users/{user_id}")
def get_scope(user_id: int, _admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    """The user's mode and rules, and how many assets the rules currently cover."""
    user = _user_or_404(db, user_id)
    return {
        "user_id": user.id,
        "username": user.username,
        "mode": user.asset_scope_mode,
        "grants": [_grant_out(g) for g in S.grants(db, user_id)],
        "assets": len(S.effective_ids(db, user_id)),
    }


@router.put("/users/{user_id}/mode")
def set_mode(user_id: int, body: ModeIn, _admin: User = Depends(require_admin),
             db: Session = Depends(get_db)):
    """Switch the user between every asset and only the granted ones (writes the scope at once)."""
    _user_or_404(db, user_id)
    try:
        user = S.set_mode(db, user_id, body.mode)
    except S.ScopeError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"mode": user.asset_scope_mode, "assets": len(S.effective_ids(db, user_id))}


@router.post("/users/{user_id}/grants", status_code=201)
def add_grant(user_id: int, body: GrantIn, admin: User = Depends(require_admin),
              db: Session = Depends(get_db)):
    """Add one rule; the materialised scope is rebuilt at once."""
    _user_or_404(db, user_id)
    try:
        grant = S.add_grant(db, user_id, body.kind, _subject(body), created_by=admin.id,
                            note=body.note, expires_at=body.expires_at)
    except S.ScopeError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return _grant_out(grant)


@router.delete("/users/{user_id}/grants/{grant_id}", status_code=204)
def delete_grant(user_id: int, grant_id: int, _admin: User = Depends(require_admin),
                 db: Session = Depends(get_db)):
    _user_or_404(db, user_id)
    try:
        S.delete_grant(db, user_id, grant_id)
    except S.ScopeError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.post("/users/{user_id}/preview")
def preview(user_id: int, body: PreviewIn, _admin: User = Depends(require_admin),
            db: Session = Depends(get_db)):
    """What the scope covers now, plus any unsaved rule in `extra` - the dialog's live count."""
    _user_or_404(db, user_id)
    extra = []
    for g in body.extra:
        item = _subject(g)
        item["kind"] = g.kind
        extra.append(item)
    try:
        return S.preview(db, user_id, extra)
    except S.ScopeError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/users/{user_id}/rebuild")
def rebuild(user_id: int, _admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    """Re-resolve the rules against the inventory now (a group or a zone may have changed)."""
    _user_or_404(db, user_id)
    return {"assets": S.rebuild(db, user_id)}


class ProfileGrantIn(BaseModel):
    profile_ids: List[int] = Field(default_factory=list, max_length=200)


@router.get("/users/{user_id}/credential-profiles")
def get_profile_grants(user_id: int, _admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    """The credential profiles this user may sign in with (none granted: no limit)."""
    from app.modules.asset_groups.grants import _granted_ids
    _user_or_404(db, user_id)
    return {"profile_ids": _granted_ids(db, user_id)}


@router.put("/users/{user_id}/credential-profiles")
def set_profile_grants(user_id: int, body: ProfileGrantIn, admin: User = Depends(require_admin),
                       db: Session = Depends(get_db)):
    """Replace the set of profiles the user may use. An empty list lifts the limit."""
    from app.modules.asset_groups.grants import _granted_ids, grant, revoke
    _user_or_404(db, user_id)
    wanted = set(body.profile_ids)
    have = set(_granted_ids(db, user_id))
    for pid in have - wanted:
        revoke(db, user_id, pid)
    grant(db, user_id, wanted - have, granted_by=admin.id)
    return {"profile_ids": sorted(wanted)}


@router.get("/me")
def my_scope(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """The signed-in user's own mode and reach - what the "limited access" banner shows."""
    if current_user.asset_scope_mode != "limited":
        return {"mode": "all", "assets": None}
    return {"mode": "limited", "assets": len(S.effective_ids(db, current_user.id))}
