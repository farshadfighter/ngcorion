"""IPAM: the address register (networks and reservations)

Revision ID: d3a7c5f0e4b9
Revises: c2f6b4e9d3a8
Create Date: 2026-11-30

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "d3a7c5f0e4b9"
down_revision: Union[str, Sequence[str], None] = "c2f6b4e9d3a8"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.get_context().autocommit_block():
        op.execute("ALTER TYPE moduleenum ADD VALUE IF NOT EXISTS 'IPAM'")

    op.create_table(
        "ip_subnets",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("cidr", sa.String(64), nullable=False, unique=True),
        sa.Column("vlan", sa.String(20), nullable=True),
        sa.Column("location_id", sa.Integer(),
                  sa.ForeignKey("asset_locations.id", ondelete="SET NULL"), nullable=True),
        sa.Column("gateway", sa.String(64), nullable=True),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("dhcp_start", sa.String(64), nullable=True),
        sa.Column("dhcp_end", sa.String(64), nullable=True),
        sa.Column("created_by", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"),
                  nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=True),
        sa.Column("updated_at", sa.DateTime(), nullable=True),
    )
    op.create_index("ix_ip_subnets_cidr", "ip_subnets", ["cidr"], unique=True)
    op.create_index("ix_ip_subnets_location_id", "ip_subnets", ["location_id"])

    op.create_table(
        "ip_reservations",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("subnet_id", sa.Integer(),
                  sa.ForeignKey("ip_subnets.id", ondelete="CASCADE"), nullable=False),
        sa.Column("ip_address", sa.String(64), nullable=False),
        sa.Column("label", sa.String(200), nullable=False),
        sa.Column("note", sa.String(500), nullable=True),
        sa.Column("created_by", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"),
                  nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=True),
        sa.UniqueConstraint("subnet_id", "ip_address", name="uq_ip_reservation"),
    )
    op.create_index("ix_ip_reservations_subnet_id", "ip_reservations", ["subnet_id"])
    op.create_index("ix_ip_reservations_ip_address", "ip_reservations", ["ip_address"])


def downgrade() -> None:
    op.drop_table("ip_reservations")
    op.drop_table("ip_subnets")
    # PostgreSQL cannot drop an enum value (see a7d1c3e5b9f2).
