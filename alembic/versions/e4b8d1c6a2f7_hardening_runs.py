"""Hardening runs: the dead-man switch around every hardening change

Revision ID: e4b8d1c6a2f7
Revises: d3a7c5f0e4b9
Create Date: 2026-11-30

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "e4b8d1c6a2f7"
down_revision: Union[str, Sequence[str], None] = "d3a7c5f0e4b9"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "hardening_runs",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("asset_id", sa.Integer(),
                  sa.ForeignKey("asset_inventory.id", ondelete="CASCADE"), nullable=False),
        sa.Column("asset_name", sa.String(255), nullable=True),
        sa.Column("device_type", sa.String(30), nullable=False),
        sa.Column("device_ip", sa.String(50), nullable=False),
        sa.Column("requested_by", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"),
                  nullable=True),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("status", sa.String(20), nullable=False, server_default="queued"),
        sa.Column("revert_minutes", sa.Integer(), nullable=False, server_default="10"),
        sa.Column("guard", sa.String(20), nullable=False, server_default="unavailable"),
        sa.Column("guard_method", sa.String(80), nullable=True),
        sa.Column("pre_backup_id", sa.Integer(),
                  sa.ForeignKey("device_backups.id", ondelete="SET NULL"), nullable=True),
        sa.Column("fingerprint_before", sa.String(64), nullable=True),
        sa.Column("events", sa.JSON(), nullable=False),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("started_at", sa.DateTime(), nullable=True),
        sa.Column("finished_at", sa.DateTime(), nullable=True),
        sa.Column("confirmed_at", sa.DateTime(), nullable=True),
        sa.Column("reverted_at", sa.DateTime(), nullable=True),
        sa.Column("runner", sa.String(160), nullable=True),
    )
    op.create_index("ix_hardening_runs_asset_id", "hardening_runs", ["asset_id"])
    op.create_index("ix_hardening_runs_status", "hardening_runs", ["status"])
    op.create_index("ix_hardening_runs_started_at", "hardening_runs", ["started_at"])

    # Which run a control belongs to. Older rows keep NULL: they were applied
    # before runs existed, so there is no guard behind them to record.
    op.add_column("hardening_actions", sa.Column("run_id", sa.Integer(), nullable=True))
    op.create_foreign_key(
        "fk_hardening_actions_run_id", "hardening_actions", "hardening_runs",
        ["run_id"], ["id"], ondelete="SET NULL",
    )
    op.create_index("ix_hardening_actions_run_id", "hardening_actions", ["run_id"])


def downgrade() -> None:
    op.drop_index("ix_hardening_actions_run_id", table_name="hardening_actions")
    op.drop_constraint("fk_hardening_actions_run_id", "hardening_actions", type_="foreignkey")
    op.drop_column("hardening_actions", "run_id")

    op.drop_index("ix_hardening_runs_started_at", table_name="hardening_runs")
    op.drop_index("ix_hardening_runs_status", table_name="hardening_runs")
    op.drop_index("ix_hardening_runs_asset_id", table_name="hardening_runs")
    op.drop_table("hardening_runs")
