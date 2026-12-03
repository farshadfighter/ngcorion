"""Oracle Database as a device family

Revision ID: a3b5d7e9c1f2
Revises: f2a4c8d1e3b5
Create Date: 2026-12-03

"""
from typing import Sequence, Union

from alembic import op

revision: str = "a3b5d7e9c1f2"
down_revision: Union[str, Sequence[str], None] = "f2a4c8d1e3b5"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute("ALTER TYPE devicetype ADD VALUE IF NOT EXISTS 'ORACLE'")


def downgrade() -> None:
    # A value cannot be removed from an enum in place; it is harmless to keep.
    pass
