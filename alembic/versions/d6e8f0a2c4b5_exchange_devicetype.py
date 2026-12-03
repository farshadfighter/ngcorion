"""Microsoft Exchange Server as a device family

Revision ID: d6e8f0a2c4b5
Revises: c5d7e9f1a3b4
Create Date: 2026-12-03

"""
from typing import Sequence, Union

from alembic import op

revision: str = "d6e8f0a2c4b5"
down_revision: Union[str, Sequence[str], None] = "c5d7e9f1a3b4"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute("ALTER TYPE devicetype ADD VALUE IF NOT EXISTS 'EXCHANGE'")


def downgrade() -> None:
    # A value cannot be removed from an enum in place; it is harmless to keep.
    pass
