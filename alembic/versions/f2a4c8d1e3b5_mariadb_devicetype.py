"""MariaDB as a device family

Revision ID: f2a4c8d1e3b5
Revises: e1f3a7c9b2d4
Create Date: 2026-12-03

"""
from typing import Sequence, Union

from alembic import op

revision: str = "f2a4c8d1e3b5"
down_revision: Union[str, Sequence[str], None] = "e1f3a7c9b2d4"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute("ALTER TYPE devicetype ADD VALUE IF NOT EXISTS 'MARIADB'")


def downgrade() -> None:
    # A value cannot be removed from an enum in place; it is harmless to keep.
    pass
