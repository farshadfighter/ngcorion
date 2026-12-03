"""Refuse organization-wide pages to a limited operator.

Some modules are not about one asset at a time - hypervisor inventory, IP
planning, capacity design - so their data cannot be cut to an asset scope
without changing what the page means. A limited operator does not get them:
a whole-estate list of machines, subnets or design suggestions would show
exactly what the scope is meant to hide.

Used as a router-level dependency: `APIRouter(dependencies=[Depends(require_unlimited)])`.
"""
from fastapi import Depends, HTTPException, status

from app.core.dependencies import get_current_user
from app.models import User
from app.modules.asset_scope.enforcement import is_limited


def require_unlimited(current_user: User = Depends(get_current_user)) -> User:
    if is_limited(current_user):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This page covers the whole organization and is not available to a limited operator",
        )
    return current_user
