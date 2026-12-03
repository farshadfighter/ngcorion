"""VMware vCenter as a device family

Revision ID: f8a0b2d4c6e7
Revises: e7f9a1c3d5b6
Create Date: 2026-12-03

"""
from typing import Sequence, Union

from alembic import op

revision: str = "f8a0b2d4c6e7"
down_revision: Union[str, Sequence[str], None] = "e7f9a1c3d5b6"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute("ALTER TYPE devicetype ADD VALUE IF NOT EXISTS 'VCENTER'")


def downgrade() -> None:
    # A value cannot be removed from an enum in place; it is harmless to keep.
    pass
