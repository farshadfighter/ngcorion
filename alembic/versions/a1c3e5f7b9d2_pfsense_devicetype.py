"""pfSense as a device family

Revision ID: a1c3e5f7b9d2
Revises: f8a0b2d4c6e7, f9c2d4e6a8b0
Create Date: 2026-12-04

"""
from typing import Sequence, Union

from alembic import op

revision: str = "a1c3e5f7b9d2"
down_revision: Union[str, Sequence[str], None] = ("f8a0b2d4c6e7", "f9c2d4e6a8b0")
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute("ALTER TYPE devicetype ADD VALUE IF NOT EXISTS 'PFSENSE'")


def downgrade() -> None:
    # A value cannot be removed from an enum in place; it is harmless to keep.
    pass
