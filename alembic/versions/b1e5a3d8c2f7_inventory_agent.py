"""Inventory agents: enrolled machines, their enrolment tokens and the settings

Revision ID: b1e5a3d8c2f7
Revises: a9d4f2c7b1e6
Create Date: 2026-11-30

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "b1e5a3d8c2f7"
down_revision: Union[str, Sequence[str], None] = "a9d4f2c7b1e6"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # The permission module enum carries the new module's value; PostgreSQL needs
    # it in its own transaction (see 20260830_add_backup_module_permission.py).
    with op.get_context().autocommit_block():
        op.execute("ALTER TYPE moduleenum ADD VALUE IF NOT EXISTS 'AGENT'")

    op.create_table(
        "agents",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("agent_uid", sa.String(36), nullable=False, unique=True),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("asset_id", sa.Integer(), sa.ForeignKey("asset_inventory.id", ondelete="SET NULL"),
                  nullable=True),
        sa.Column("public_key", sa.Text(), nullable=False),
        sa.Column("key_fingerprint", sa.String(64), nullable=False, unique=True),
        sa.Column("status", sa.String(20), nullable=False, server_default="active"),
        sa.Column("version", sa.String(40), nullable=True),
        sa.Column("hostname", sa.String(255), nullable=True),
        sa.Column("os_name", sa.String(200), nullable=True),
        sa.Column("os_family", sa.String(40), nullable=True),
        sa.Column("kernel", sa.String(200), nullable=True),
        sa.Column("arch", sa.String(40), nullable=True),
        sa.Column("bios_uuid", sa.String(64), nullable=True),
        sa.Column("mac_addresses", sa.Text(), nullable=True),
        sa.Column("ip_addresses", sa.Text(), nullable=True),
        sa.Column("cpu_count", sa.Integer(), nullable=True),
        sa.Column("memory_mb", sa.Integer(), nullable=True),
        sa.Column("disk_gb", sa.Integer(), nullable=True),
        sa.Column("cpu_percent", sa.Integer(), nullable=True),
        sa.Column("memory_percent", sa.Integer(), nullable=True),
        sa.Column("disk_percent", sa.Integer(), nullable=True),
        sa.Column("uptime_seconds", sa.Integer(), nullable=True),
        sa.Column("enrolled_at", sa.DateTime(), nullable=True),
        sa.Column("enrolled_by", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"),
                  nullable=True),
        sa.Column("token_id", sa.Integer(), nullable=True),
        sa.Column("last_seen_at", sa.DateTime(), nullable=True),
        sa.Column("last_report_at", sa.DateTime(), nullable=True),
        sa.Column("revoked_at", sa.DateTime(), nullable=True),
        sa.Column("revoked_by", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"),
                  nullable=True),
        sa.Column("revoke_reason", sa.String(500), nullable=True),
    )
    op.create_index("ix_agents_agent_uid", "agents", ["agent_uid"], unique=True)
    op.create_index("ix_agents_key_fingerprint", "agents", ["key_fingerprint"], unique=True)
    op.create_index("ix_agents_asset_id", "agents", ["asset_id"])
    op.create_index("ix_agents_bios_uuid", "agents", ["bios_uuid"])
    op.create_index("ix_agents_status", "agents", ["status"])

    op.create_table(
        "agent_enrollment_tokens",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("token_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("label", sa.String(200), nullable=True),
        sa.Column("created_by", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"),
                  nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=True),
        sa.Column("expires_at", sa.DateTime(), nullable=False),
        sa.Column("used_at", sa.DateTime(), nullable=True),
        sa.Column("used_by_agent_id", sa.Integer(),
                  sa.ForeignKey("agents.id", ondelete="SET NULL"), nullable=True),
    )
    op.create_index("ix_agent_enrollment_tokens_token_hash", "agent_enrollment_tokens",
                    ["token_hash"], unique=True)

    # The agent row points at the token that created it; declared after both
    # tables exist.
    op.create_foreign_key("fk_agents_token_id", "agents", "agent_enrollment_tokens",
                          ["token_id"], ["id"], ondelete="SET NULL")

    op.create_table(
        "agent_settings",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("auto_create_assets", sa.Boolean(), nullable=False, server_default="false"),
        sa.Column("default_asset_type_id", sa.Integer(),
                  sa.ForeignKey("asset_types.id", ondelete="RESTRICT"), nullable=True),
        sa.Column("updated_at", sa.DateTime(), nullable=True),
    )


def downgrade() -> None:
    op.drop_table("agent_settings")
    op.drop_constraint("fk_agents_token_id", "agents", type_="foreignkey")
    op.drop_table("agent_enrollment_tokens")
    op.drop_table("agents")
    # PostgreSQL cannot drop an enum value (see a7d1c3e5b9f2).
