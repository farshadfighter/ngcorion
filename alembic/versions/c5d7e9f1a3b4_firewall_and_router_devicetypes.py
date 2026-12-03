"""More network operating systems as device families

Adds Junos, PAN-OS, BIG-IP, Gaia, VRP, Comware and RouterOS. One migration
because they arrive together and none has data to backfill.

Revision ID: c5d7e9f1a3b4
Revises: b4c6d8e0f2a3
Create Date: 2026-12-03

"""
from typing import Sequence, Union

from alembic import op

revision: str = "c5d7e9f1a3b4"
down_revision: Union[str, Sequence[str], None] = "b4c6d8e0f2a3"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    for value in ("JUNOS", "PANOS", "BIGIP", "GAIA", "HUAWEI", "H3C", "MIKROTIK"):
        op.execute(f"ALTER TYPE devicetype ADD VALUE IF NOT EXISTS '{value}'")


def downgrade() -> None:
    # A value cannot be removed from an enum in place; it is harmless to keep.
    pass
