"""Apache Tomcat audits: devicetype enum value

Revision ID: c3e7a9b1d5f2
Revises: a1c3e5f7b9d2
Create Date: 2026-12-05 00:00:00.000000

"""
from typing import Sequence, Union

from alembic import op

revision: str = 'c3e7a9b1d5f2'
down_revision: Union[str, Sequence[str], None] = 'a1c3e5f7b9d2'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.get_context().autocommit_block():
        op.execute("ALTER TYPE devicetype ADD VALUE IF NOT EXISTS 'TOMCAT'")


def downgrade() -> None:
    # PostgreSQL cannot drop an enum value (see a7d1c3e5b9f2).
    pass
