"""Topology: differences between the drawn map and the discovered network that were ignored

- topology_compare_ignores: one row per ignored difference of Topology > Map > Compare (a link drawn
  but not reported, found but not drawn, with other ports, or an unknown neighbour), by its key.

Revision ID: c2e4a6b8d0f1
Revises: a7c9e2f4b6d8
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "c2e4a6b8d0f1"
down_revision: Union[str, Sequence[str], None] = "a7c9e2f4b6d8"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "topology_compare_ignores",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("key", sa.String(length=300), nullable=False),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("created_by", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=True),
    )
    op.create_index("ix_topology_compare_ignores_key", "topology_compare_ignores", ["key"], unique=True)


def downgrade() -> None:
    op.drop_index("ix_topology_compare_ignores_key", table_name="topology_compare_ignores")
    op.drop_table("topology_compare_ignores")
