"""
Which assets a user may work on (delegated operators).

Permissions (app/models/user_permission.py) say *what* a user may do - read,
write, delete, in a module. They say nothing about *which* assets, so a user
with AUDITING write may audit every asset in the inventory. Handing audit and
hardening work to someone outside the central team needs that second
dimension.

Two tables, deliberately separate:

- AssetScopeGrant: the rules an administrator chooses (a single asset, a static
  group, a zone, a location, an owner, or a network range for discovery).
- AssetScopeAsset: the assets those rules resolve to, written out (materialised)
  rather than evaluated live.

Materialising is a decision, not an optimisation. A dynamic group is evaluated
against its rules every time it is used, so a new asset that matches would
silently enter the operator's scope - a delegation that grows by itself. A
materialised scope stays exactly what the administrator handed over until it is
rebuilt on purpose (service.rebuild), and lets the read filter join a small
indexed table instead of an IN list of thousands of ids.

A user with asset_scope_mode "all" (the default for every existing account) is
not limited at all; these tables are only consulted for "limited" users.
"""
from datetime import datetime, timezone

from sqlalchemy import CheckConstraint, Column, DateTime, ForeignKey, Index, Integer, String, Text

from app.core.database import Base

SCOPE_MODE_ALL = "all"
SCOPE_MODE_LIMITED = "limited"
SCOPE_MODES = (SCOPE_MODE_ALL, SCOPE_MODE_LIMITED)

GRANT_ASSET = "asset"
GRANT_GROUP = "group"
GRANT_ZONE = "zone"
GRANT_LOCATION = "location"
GRANT_OWNER = "owner"
GRANT_NETWORK = "network"
GRANT_KINDS = (GRANT_ASSET, GRANT_GROUP, GRANT_ZONE, GRANT_LOCATION, GRANT_OWNER, GRANT_NETWORK)

# Kinds that resolve to assets; "network" is a discovery range and has no assets of its own.
ASSET_GRANT_KINDS = (GRANT_ASSET, GRANT_GROUP, GRANT_ZONE, GRANT_LOCATION, GRANT_OWNER)


def utcnow():
    return datetime.now(timezone.utc)


_ONE_SUBJECT = (
    "(kind = 'asset'    AND asset_id IS NOT NULL AND group_id IS NULL AND zone_name IS NULL"
    " AND location_id IS NULL AND owner_id IS NULL AND cidr IS NULL)"
    " OR (kind = 'group'    AND group_id IS NOT NULL AND asset_id IS NULL AND zone_name IS NULL"
    " AND location_id IS NULL AND owner_id IS NULL AND cidr IS NULL)"
    " OR (kind = 'zone'     AND zone_name IS NOT NULL AND asset_id IS NULL AND group_id IS NULL"
    " AND location_id IS NULL AND owner_id IS NULL AND cidr IS NULL)"
    " OR (kind = 'location' AND location_id IS NOT NULL AND asset_id IS NULL AND group_id IS NULL"
    " AND zone_name IS NULL AND owner_id IS NULL AND cidr IS NULL)"
    " OR (kind = 'owner'    AND owner_id IS NOT NULL AND asset_id IS NULL AND group_id IS NULL"
    " AND zone_name IS NULL AND location_id IS NULL AND cidr IS NULL)"
    " OR (kind = 'network'  AND cidr IS NOT NULL AND asset_id IS NULL AND group_id IS NULL"
    " AND zone_name IS NULL AND location_id IS NULL AND owner_id IS NULL)"
)


class AssetScopeGrant(Base):
    """One rule of a limited user's scope, as the administrator chose it."""

    __tablename__ = "asset_scope_grants"
    __table_args__ = (CheckConstraint(_ONE_SUBJECT, name="ck_asset_scope_grant_subject"),)

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    kind = Column(String(12), nullable=False)          # one of GRANT_KINDS

    # Exactly the column for `kind` is set; the others stay NULL.
    asset_id = Column(Integer, ForeignKey("asset_inventory.id", ondelete="CASCADE"), nullable=True)
    group_id = Column(Integer, ForeignKey("asset_groups.id", ondelete="CASCADE"), nullable=True)
    zone_name = Column(String(100), nullable=True)     # matched as app/models/asset_zone.zone_key does
    location_id = Column(Integer, ForeignKey("asset_locations.id", ondelete="CASCADE"), nullable=True)
    owner_id = Column(Integer, ForeignKey("asset_owners.id", ondelete="CASCADE"), nullable=True)
    cidr = Column(String(64), nullable=True)           # kind=network: the only range discovery may scan

    note = Column(Text, nullable=True)
    created_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    expires_at = Column(DateTime(timezone=True), nullable=True)   # a contractor's delegation ends by itself


class AssetScopeAsset(Base):
    """The materialised scope: one row per (user, asset) that user may work on."""

    __tablename__ = "asset_scope_assets"
    __table_args__ = (Index("ix_asset_scope_assets_asset", "asset_id"),)

    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    asset_id = Column(Integer, ForeignKey("asset_inventory.id", ondelete="CASCADE"), primary_key=True)
    granted_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    expires_at = Column(DateTime(timezone=True), nullable=True)
    # Which grant put this asset here, for explaining the scope and for revoking one rule's effect.
    source_kind = Column(String(12), nullable=True)
    source_id = Column(Integer, nullable=True)
