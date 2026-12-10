"""Room for the guard description of every family

A hardening run records how the device can put a change back. The column was
80 characters wide, and the Active Directory guard's description ("security
policy, registry and directory object snapshot with a revert process on the
host", 92) did not fit, so arming that family's rollback failed on the
database before the run could start.

Revision ID: c8e2f4a6b1d3
Revises: b7c1e4f8a2d6
Create Date: 2026-12-10 00:00:01.000000

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = 'c8e2f4a6b1d3'
down_revision: Union[str, Sequence[str], None] = 'b7c1e4f8a2d6'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.alter_column('hardening_runs', 'guard_method',
                    existing_type=sa.String(length=80), type_=sa.String(length=255),
                    existing_nullable=True)


def downgrade() -> None:
    # The descriptions in use are shorter than 255, but one of them is longer
    # than 80, so shrinking cannot be safe; the column keeps its room.
    pass
