"""SharePoint audits: devicetype enum value

Revision ID: d4f8b2c6e1a9
Revises: c3e7a9b1d5f2
Create Date: 2026-12-05 00:00:00.000000

"""
from typing import Sequence, Union

from alembic import op

revision: str = 'd4f8b2c6e1a9'
down_revision: Union[str, Sequence[str], None] = 'c3e7a9b1d5f2'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.get_context().autocommit_block():
        op.execute("ALTER TYPE devicetype ADD VALUE IF NOT EXISTS 'SHAREPOINT'")


def downgrade() -> None:
    # PostgreSQL cannot drop an enum value (see a7d1c3e5b9f2).
    pass
