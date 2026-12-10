"""
GET /api/targets/catalog - what the Auditing and Hardening forms can run
against, grouped by category, with how many assets of each the inventory
holds (so the picker can show "In my inventory" first).
"""
from collections import Counter
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session, joinedload

from app.core.database import get_db
from app.core.dependencies import get_current_user, require_permission
from app.core.target_catalog import CATEGORIES, MODES, targets_for
from app.models import Asset, User
from app.modules.assets.hosting import is_virtual_asset
from app.utils.device_classification import (
    LINUX_ROLE_FAMILIES, WINDOWS_ROLE_FAMILIES, infer_device_family, infer_device_variant,
)

router = APIRouter(prefix="/api/targets", tags=["Targets"])


def _editions_of(family: str) -> List[str]:
    """The releases the family's benchmark covers, from the module's own declaration."""
    from app.modules.benchmark.registry import spec_map
    spec = spec_map().get(family)
    return [e.key for e in spec.editions] if spec and spec.editions else []


class CatalogVersion(BaseModel):
    """A version (device type) of a target, with how many assets match it."""
    device_type: str
    label: str
    group: Optional[str] = None
    asset_count: int


class CatalogTarget(BaseModel):
    """A target the audit or hardening forms offer, with its versions."""
    id: str
    label: str
    description: str
    category: str
    family: str
    icon: str
    monogram: str
    connects_via: str
    device_type: Optional[str] = None
    versions: List[CatalogVersion]
    keywords: List[str]
    asset_count: int
    # The releases the audit covers, as the module declares them ("8.0", "8.4").
    # Empty for a family that does not declare editions (its benchmark covers the
    # family as a whole).
    editions: List[str] = []
    # "any" (every asset of the family) or "virtual" (virtual machines only) -
    # the picker narrows the asset list by it.
    scope: str = "any"


class CatalogCategory(BaseModel):
    """A group of targets in the picker."""
    id: str
    label: str


class Catalog(BaseModel):
    """The target picker's content for audit or hardening."""
    mode: str
    categories: List[CatalogCategory]
    targets: List[CatalogTarget]


@router.get("/catalog", response_model=Catalog)
def get_catalog(
    mode: str = Query("audit", description="audit | hardening"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """The targets for the audit or hardening picker, with asset counts; needs the same read permission
    as the form that shows it.
    """
    if mode not in MODES:
        raise HTTPException(status_code=400, detail="mode must be 'audit' or 'hardening'")
    # Same gate as the form that shows the picker (raises 403 otherwise).
    require_permission("AUDITING" if mode == "audit" else "HARDENING", "read")(current_user=current_user, db=db)

    families, variants = Counter(), Counter()
    virtual_families, virtual_variants = Counter(), Counter()
    for asset in db.query(Asset).options(joinedload(Asset.asset_type)).all():
        family = infer_device_family(asset)
        variant = infer_device_variant(asset)
        virtual = is_virtual_asset(asset)
        families[family] += 1
        variants[variant] += 1
        if virtual:
            virtual_families[family] += 1
            virtual_variants[variant] += 1
        # A domain controller (or another Windows role) is a Windows Server too.
        if family in WINDOWS_ROLE_FAMILIES:
            families["windows"] += 1
            if virtual:
                virtual_families["windows"] += 1
        # A Docker host or Kubernetes node is a Linux server too.
        if family in LINUX_ROLE_FAMILIES:
            families["linux"] += 1
            if virtual:
                virtual_families["linux"] += 1

    targets = targets_for(mode)
    return Catalog(
        mode=mode,
        categories=[CatalogCategory(id=c, label=label) for c, label in CATEGORIES
                    if any(t.category == c for t in targets)],
        targets=[
            CatalogTarget(
                id=t.id, label=t.label, description=t.description, category=t.category, family=t.family,
                icon=t.icon, monogram=t.monogram, connects_via=t.connects_via, device_type=t.device_type,
                versions=[CatalogVersion(device_type=v.device_type, label=v.label, group=v.group,
                                         asset_count=(virtual_variants if t.scope == "virtual"
                                                      else variants)[v.device_type])
                          for v in t.versions],
                keywords=list(t.keywords),
                asset_count=(virtual_families if t.scope == "virtual" else families)[t.family],
                editions=_editions_of(t.family),
                scope=t.scope,
            )
            for t in targets
        ],
    )
