"""
Enforcement of a limited user's asset scope.

The rules and the materialised scope are in app/modules/asset_scope/service.py;
this module is the gate the routes call. It is deliberately small and explicit:
a route that acts on one asset calls require_asset_in_scope, and a route that
lists or exports calls scoped_asset_ids (or scope_query) before it reads.

A user in "all" mode (every account that existed before delegation) passes
through both without a query. Admin always passes: the scope is for delegated
operators, not a limit on system administrators.

A route that does not call these is not protected. tests/test_asset_scope_routes
reads the application's routes and fails when an asset-taking route is added
without being listed there.
"""
from typing import Iterable, List, Optional

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.models import User
from app.modules.asset_scope import service


def _is_admin(user) -> bool:
    """Admins bypass the scope. Tolerant of a stand-in user (tests, service accounts
    without a role): only an explicit admin is an admin."""
    role = getattr(user, "role", None)
    return getattr(role, "value", role) == "admin"


def is_limited(user: Optional[User]) -> bool:
    """Whether this user is restricted to granted assets. An admin never is: the scope
    is for delegated operators, not a limit on system administrators."""
    return (user is not None and not _is_admin(user)
            and getattr(user, "asset_scope_mode", "all") == "limited")


def scoped_asset_ids(db: Session, user: User) -> Optional[List[int]]:
    """The asset ids this user may reach, or None when there is no limit (all mode, admin)."""
    if user is None or _is_admin(user) or not is_limited(user):
        return None
    return service.effective_ids(db, user.id)


def require_asset_in_scope(db: Session, user: User, asset_id: Optional[int]) -> None:
    """404 when the asset is outside the caller's scope.

    404 rather than 403: a 403 would say the asset exists and is merely off limits,
    which is the one thing a limited operator must not learn. The same rule the
    audit-session check already follows (app/core/dependencies.assert_session_access).
    """
    if asset_id is None:
        return
    ids = scoped_asset_ids(db, user)
    if ids is None:
        return
    if asset_id not in set(ids):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")


def require_assets_in_scope(db: Session, user: User, asset_ids: Iterable[Optional[int]]) -> None:
    """404 when any of the assets is outside the caller's scope (a batch request)."""
    ids = scoped_asset_ids(db, user)
    if ids is None:
        return
    allowed = set(ids)
    for asset_id in asset_ids:
        if asset_id is not None and asset_id not in allowed:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")


def scope_query(query, column, ids: Optional[List[int]]):
    """Restrict a query to the given asset ids; None leaves it unrestricted."""
    if ids is None:
        return query
    return query.filter(column.in_(ids))


def network_ranges(db: Session, user: User) -> Optional[List[str]]:
    """The network ranges a limited user may scan, or None when discovery is not limited.

    Discovery does not name an asset: it scans a CIDR. A limited operator may scan
    only inside the ranges granted to them, or nothing at all.
    """
    if user is None or _is_admin(user) or not is_limited(user):
        return None
    return [g.cidr for g in service.grants(db, user.id) if g.kind == "network" and g.cidr]


def require_target_in_scope(db: Session, user: User, target: str) -> None:
    """Refuse a discovery target that is not inside one of the user's granted ranges.

    Discovery scans a CIDR, not an asset, so the asset scope cannot cover it: a limited
    operator without a network grant may not scan at all, and with one may scan only
    inside it. The whole target must be contained - scanning a /8 that merely overlaps a
    granted /24 would still reach every other address in it.
    """
    ranges = network_ranges(db, user)
    if ranges is None:
        return
    if not ranges:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail="No network range is in your scope")
    import ipaddress
    try:
        wanted = ipaddress.ip_network(target, strict=False)
    except ValueError:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                            detail=f"'{target}' is not a network")
    for r in ranges:
        try:
            granted = ipaddress.ip_network(r, strict=False)
        except ValueError:
            continue
        if wanted.version == granted.version and wanted.subnet_of(granted):
            return
    raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                        detail="This target is outside the network ranges in your scope")
