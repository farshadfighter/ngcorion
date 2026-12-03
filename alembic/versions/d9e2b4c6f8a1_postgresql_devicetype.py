"""PostgreSQL as a device family

Revision ID: d9e2b4c6f8a1
Revises: c8d1f3a5b7e2
Create Date: 2026-12-03

"""
from typing import Sequence, Union

from alembic import op

revision: str = "d9e2b4c6f8a1"
down_revision: Union[str, Sequence[str], None] = "c8d1f3a5b7e2"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute("ALTER TYPE devicetype ADD VALUE IF NOT EXISTS 'POSTGRESQL'")


def downgrade() -> None:
    # A PostgreSQL value cannot be removed from an enum in place; it is harmless to keep.
    pass
