"""Redis as a device family

Revision ID: e1f3a7c9b2d4
Revises: d9e2b4c6f8a1
Create Date: 2026-12-03

"""
from typing import Sequence, Union

from alembic import op

revision: str = "e1f3a7c9b2d4"
down_revision: Union[str, Sequence[str], None] = "d9e2b4c6f8a1"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute("ALTER TYPE devicetype ADD VALUE IF NOT EXISTS 'REDIS'")


def downgrade() -> None:
    # A value cannot be removed from an enum in place; it is harmless to keep.
    pass
