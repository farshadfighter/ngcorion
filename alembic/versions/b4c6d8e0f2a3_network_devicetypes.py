"""Network operating systems as device families

Adds NX-OS and IOS XR. Kept in one migration because they arrive together and
neither has data to backfill.

Revision ID: b4c6d8e0f2a3
Revises: a3b5d7e9c1f2
Create Date: 2026-12-03

"""
from typing import Sequence, Union

from alembic import op

revision: str = "b4c6d8e0f2a3"
down_revision: Union[str, Sequence[str], None] = "a3b5d7e9c1f2"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    for value in ("CISCO_NXOS", "CISCO_IOSXR"):
        op.execute(f"ALTER TYPE devicetype ADD VALUE IF NOT EXISTS '{value}'")


def downgrade() -> None:
    # A value cannot be removed from an enum in place; it is harmless to keep.
    pass
