"""
The delegated operator's asset scope: grants, resolution and materialisation.

An administrator grants a user assets (one by one, a static group, a zone, a
location, an owner) or a network range for discovery. The service resolves
those grants to asset ids and writes them to asset_scope_assets
(app/models/asset_scope.py). Enforcement - the write gates and the read filter
- is a later phase and reads that table; this module only decides what belongs
in it.

Resolution is explicit, not lazy: a dynamic group is refused here rather than
evaluated, because it would grow the delegation on its own as new assets match
its rules. A static group, a zone, a location and an owner are resolved once,
at rebuild time, and stay put until the administrator rebuilds.
"""
import ipaddress
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from app.models import Asset, User
from app.models.asset_groups import AssetGroup, AssetGroupMember
from app.models.asset_scope import (GRANT_ASSET, GRANT_GROUP, GRANT_KINDS, GRANT_LOCATION,
                                    GRANT_OWNER, GRANT_ZONE,
                                    SCOPE_MODE_ALL, SCOPE_MODE_LIMITED, AssetScopeAsset, AssetScopeGrant)


class ScopeError(ValueError):
    """A grant that cannot be stored or resolved; the message is for the administrator."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(value: Optional[datetime]) -> Optional[datetime]:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _expired(grant: AssetScopeGrant, now: Optional[datetime] = None) -> bool:
    expires = _aware(grant.expires_at)
    return expires is not None and expires <= (now or _now())


# ── grants ──────────────────────────────────────────────────────────────────

def grants(db: Session, user_id: int) -> List[AssetScopeGrant]:
    return (db.query(AssetScopeGrant).filter(AssetScopeGrant.user_id == user_id)
            .order_by(AssetScopeGrant.kind, AssetScopeGrant.id).all())


def _subject_given(kind: str, subject: Dict) -> Tuple[str, object]:
    """The one column a grant of `kind` must name, and its value, validated."""
    if kind not in GRANT_KINDS:
        raise ScopeError(f"Unknown scope kind {kind!r}")
    field = {"asset": "asset_id", "group": "group_id", "zone": "zone_name",
             "location": "location_id", "owner": "owner_id", "network": "cidr"}[kind]
    value = subject.get(field)
    if kind == "zone":
        value = (value or "").strip()
        if not value:
            raise ScopeError("Choose a zone")
    elif kind == "network":
        value = (value or "").strip()
        try:
            value = str(ipaddress.ip_network(value, strict=False))
        except ValueError:
            raise ScopeError(f"'{subject.get(field)}' is not a network, e.g. 10.20.0.0/16")
    else:
        if not value:
            raise ScopeError(f"Choose the {'asset' if kind == 'asset' else kind}")
        value = int(value)
    return field, value


def add_grant(db: Session, user_id: int, kind: str, subject: Dict,
              created_by: Optional[int] = None, note: Optional[str] = None,
              expires_at: Optional[datetime] = None) -> AssetScopeGrant:
    """Store one rule. The subject must exist; a duplicate rule is refused."""
    user = db.get(User, user_id)
    if user is None:
        raise ScopeError("User not found")
    field, value = _subject_given(kind, subject or {})

    if kind == GRANT_ASSET and db.get(Asset, value) is None:
        raise ScopeError("Asset not found")
    if kind == GRANT_GROUP:
        group = db.get(AssetGroup, value)
        if group is None:
            raise ScopeError("Group not found")
        if group.kind != "static":
            raise ScopeError("Only a static group can be delegated: a dynamic group would add new "
                             "assets to this user's reach on its own as they match its rules")
    if kind == GRANT_LOCATION:
        from app.models.asset_locations import AssetLocation
        if db.get(AssetLocation, value) is None:
            raise ScopeError("Location not found")
    if kind == GRANT_OWNER:
        from app.models.asset_owners import AssetOwner
        if db.get(AssetOwner, value) is None:
            raise ScopeError("Owner not found")
    if kind == GRANT_ZONE:
        from app.models.asset_zone import find_zone
        zone = find_zone(db, value)
        if zone is None:
            raise ScopeError(f"There is no zone called '{value}'")
        value = zone.name                      # the canonical name the assets carry

    duplicate = (db.query(AssetScopeGrant)
                 .filter(AssetScopeGrant.user_id == user_id, AssetScopeGrant.kind == kind,
                         getattr(AssetScopeGrant, field) == value).first())
    if duplicate is not None:
        raise ScopeError("This rule is already in the user's scope")

    grant = AssetScopeGrant(user_id=user_id, kind=kind, note=note,
                            created_by=created_by, expires_at=expires_at, **{field: value})
    db.add(grant)
    db.commit()
    db.refresh(grant)
    rebuild(db, user_id)
    return grant


def delete_grant(db: Session, user_id: int, grant_id: int) -> None:
    grant = db.get(AssetScopeGrant, grant_id)
    if grant is None or grant.user_id != user_id:
        raise ScopeError("Rule not found")
    db.delete(grant)
    db.commit()
    rebuild(db, user_id)


def set_mode(db: Session, user_id: int, mode: str) -> User:
    """Switch a user between "all" and "limited".

    Moving to "limited" writes the current grants into the materialised table at once; moving
    back to "all" clears it (the grants are kept, so switching back restores the same reach).
    """
    if mode not in (SCOPE_MODE_ALL, SCOPE_MODE_LIMITED):
        raise ScopeError(f"Unknown scope mode {mode!r}")
    user = db.get(User, user_id)
    if user is None:
        raise ScopeError("User not found")
    user.asset_scope_mode = mode
    db.commit()
    rebuild(db, user_id)
    return user


# ── resolution ──────────────────────────────────────────────────────────────

def resolve_grant(db: Session, grant: AssetScopeGrant) -> List[int]:
    """The asset ids one rule covers, as the inventory stands right now."""
    if grant.kind == GRANT_ASSET:
        return [grant.asset_id] if db.get(Asset, grant.asset_id) is not None else []
    if grant.kind == GRANT_GROUP:
        return [r[0] for r in db.query(AssetGroupMember.asset_id)
                .filter(AssetGroupMember.group_id == grant.group_id)]
    if grant.kind == GRANT_ZONE:
        return [r[0] for r in db.query(Asset.id).filter(Asset.asset_role == grant.zone_name)]
    if grant.kind == GRANT_LOCATION:
        return [r[0] for r in db.query(Asset.id).filter(Asset.location_id == grant.location_id)]
    if grant.kind == GRANT_OWNER:
        return [r[0] for r in db.query(Asset.id).filter(Asset.owner_id == grant.owner_id)]
    return []                                   # network: a discovery range, no assets of its own


def preview(db: Session, user_id: int, extra: Optional[List[Dict]] = None) -> Dict:
    """What the scope would cover, without writing anything.

    `extra` lets the dialog show the effect of a rule the administrator has not saved yet:
    [{"kind": ..., <subject column>: ...}, ...] is resolved on top of the saved grants.
    """
    now = _now()
    by_grant = []
    ids: set = set()
    for grant in grants(db, user_id):
        if _expired(grant, now):
            continue
        resolved = resolve_grant(db, grant)
        ids.update(resolved)
        by_grant.append({"grant_id": grant.id, "kind": grant.kind,
                         "assets": len(resolved), "sample": sorted(resolved)[:10]})
    if extra:
        for item in extra:
            field, value = _subject_given(item.get("kind", ""), item)
            probe = AssetScopeGrant(user_id=user_id, kind=item["kind"], **{field: value})
            if item["kind"] == GRANT_ZONE:
                from app.models.asset_zone import find_zone
                zone = find_zone(db, value)
                if zone is None:
                    continue
                probe.zone_name = zone.name
            resolved = resolve_grant(db, probe)
            ids.update(resolved)
            by_grant.append({"grant_id": None, "kind": item["kind"],
                             "assets": len(resolved), "sample": sorted(resolved)[:10]})
    sample_ids = sorted(ids)[:25]
    names = dict(db.query(Asset.id, Asset.asset_name).filter(Asset.id.in_(sample_ids)).all()) \
        if sample_ids else {}
    return {"assets": len(ids), "by_grant": by_grant,
            "sample": [{"id": i, "name": names.get(i)} for i in sample_ids]}


# ── materialisation ─────────────────────────────────────────────────────────

def rebuild(db: Session, user_id: int) -> int:
    """Write the user's current grants into asset_scope_assets; returns the row count.

    A user in "all" mode keeps no rows: the table is only consulted for limited users, and
    leaving stale rows behind would make a switch back to "limited" resurrect an old delegation.
    """
    db.query(AssetScopeAsset).filter(AssetScopeAsset.user_id == user_id).delete(synchronize_session=False)
    user = db.get(User, user_id)
    if user is None or user.asset_scope_mode != SCOPE_MODE_LIMITED:
        db.commit()
        return 0

    now = _now()
    rows: Dict[int, AssetScopeAsset] = {}
    for grant in grants(db, user_id):
        if _expired(grant, now):
            continue
        for asset_id in resolve_grant(db, grant):
            # First grant wins for source_*: it explains the row; later duplicates add nothing.
            rows.setdefault(asset_id, AssetScopeAsset(
                user_id=user_id, asset_id=asset_id, granted_at=now,
                expires_at=grant.expires_at, source_kind=grant.kind, source_id=grant.id))
    if rows:
        db.add_all(rows.values())
    db.commit()
    return len(rows)


def rebuild_all_limited(db: Session) -> int:
    """Rebuild every limited user's scope (the periodic sweep, and after bulk inventory changes)."""
    users = db.query(User.id).filter(User.asset_scope_mode == SCOPE_MODE_LIMITED).all()
    total = 0
    for (user_id,) in users:
        total += rebuild(db, user_id)
    return total


def effective_ids(db: Session, user_id: int) -> List[int]:
    """The assets a limited user may reach, from the materialised table (expired rows skipped)."""
    now = _now()
    rows = (db.query(AssetScopeAsset.asset_id, AssetScopeAsset.expires_at)
            .filter(AssetScopeAsset.user_id == user_id).all())
    return [asset_id for asset_id, expires in rows
            if _aware(expires) is None or _aware(expires) > now]
