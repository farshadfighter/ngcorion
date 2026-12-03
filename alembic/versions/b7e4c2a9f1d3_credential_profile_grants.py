"""Credential profiles granted to a delegated operator

Revision ID: b7e4c2a9f1d3
Revises: f2c9a1d7b4e8
Create Date: 2026-12-03

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "b7e4c2a9f1d3"
down_revision: Union[str, Sequence[str], None] = "f2c9a1d7b4e8"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "credential_profile_grants",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("user_id", sa.Integer(),
                  sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("profile_id", sa.Integer(),
                  sa.ForeignKey("credential_profiles.id", ondelete="CASCADE"), nullable=False),
        sa.Column("granted_by", sa.Integer(),
                  sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("granted_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("user_id", "profile_id", name="uq_credential_profile_grant"),
    )
    op.create_index("ix_credential_profile_grants_user_id", "credential_profile_grants", ["user_id"])
    op.create_index("ix_credential_profile_grants_profile_id", "credential_profile_grants", ["profile_id"])


def downgrade() -> None:
    op.drop_index("ix_credential_profile_grants_profile_id", table_name="credential_profile_grants")
    op.drop_index("ix_credential_profile_grants_user_id", table_name="credential_profile_grants")
    op.drop_table("credential_profile_grants")
