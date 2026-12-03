"""Delegated operator scope: which assets a user may work on

Revision ID: f2c9a1d7b4e8
Revises: e4b8d1c6a2f7
Create Date: 2026-12-03

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "f2c9a1d7b4e8"
down_revision: Union[str, Sequence[str], None] = "e4b8d1c6a2f7"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Every existing account keeps full reach: only an administrator switching a user to
    # "limited" makes the scope tables matter.
    op.add_column("users", sa.Column("asset_scope_mode", sa.String(10), nullable=False,
                                     server_default="all"))

    op.create_table(
        "asset_scope_grants",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("user_id", sa.Integer(),
                  sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("kind", sa.String(12), nullable=False),
        sa.Column("asset_id", sa.Integer(),
                  sa.ForeignKey("asset_inventory.id", ondelete="CASCADE"), nullable=True),
        sa.Column("group_id", sa.Integer(),
                  sa.ForeignKey("asset_groups.id", ondelete="CASCADE"), nullable=True),
        sa.Column("zone_name", sa.String(100), nullable=True),
        sa.Column("location_id", sa.Integer(),
                  sa.ForeignKey("asset_locations.id", ondelete="CASCADE"), nullable=True),
        sa.Column("owner_id", sa.Integer(),
                  sa.ForeignKey("asset_owners.id", ondelete="CASCADE"), nullable=True),
        sa.Column("cidr", sa.String(64), nullable=True),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("created_by", sa.Integer(),
                  sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_asset_scope_grants_user_id", "asset_scope_grants", ["user_id"])
    # The check constraint keeps one rule from naming two subjects at once: a grant whose kind
    # says "group" but also carries an asset id would resolve twice, differently.
    op.create_check_constraint(
        "ck_asset_scope_grant_subject", "asset_scope_grants",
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
        " AND zone_name IS NULL AND location_id IS NULL AND owner_id IS NULL)",
    )

    op.create_table(
        "asset_scope_assets",
        sa.Column("user_id", sa.Integer(),
                  sa.ForeignKey("users.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("asset_id", sa.Integer(),
                  sa.ForeignKey("asset_inventory.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("granted_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("source_kind", sa.String(12), nullable=True),
        sa.Column("source_id", sa.Integer(), nullable=True),
    )
    # The read filter joins this table by user and looks an asset up by id; the primary key
    # already covers (user_id, asset_id). The reverse lookup serves "who may see this asset".
    op.create_index("ix_asset_scope_assets_asset", "asset_scope_assets", ["asset_id"])


def downgrade() -> None:
    op.drop_index("ix_asset_scope_assets_asset", table_name="asset_scope_assets")
    op.drop_table("asset_scope_assets")
    op.drop_constraint("ck_asset_scope_grant_subject", "asset_scope_grants", type_="check")
    op.drop_index("ix_asset_scope_grants_user_id", table_name="asset_scope_grants")
    op.drop_table("asset_scope_grants")
    op.drop_column("users", "asset_scope_mode")
