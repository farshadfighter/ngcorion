"""Organisation-defined benchmarks

Revision ID: e7f9a1c3d5b6
Revises: d6e8f0a2c4b5
Create Date: 2026-12-03

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "e7f9a1c3d5b6"
down_revision: Union[str, Sequence[str], None] = "d6e8f0a2c4b5"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "custom_benchmarks",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.String(length=160), nullable=False),
        sa.Column("version", sa.String(length=60), nullable=True),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("device_type", sa.String(length=40), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_by", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=True),
    )
    op.create_index("ix_custom_benchmarks_device_type", "custom_benchmarks", ["device_type"])
    op.create_index("ix_custom_benchmarks_is_active", "custom_benchmarks", ["is_active"])
    op.create_table(
        "custom_benchmark_checks",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("benchmark_id", sa.Integer(),
                  sa.ForeignKey("custom_benchmarks.id", ondelete="CASCADE"), nullable=False),
        sa.Column("check_id", sa.String(length=60), nullable=False),
        sa.Column("title", sa.String(length=500), nullable=False),
        sa.Column("section", sa.String(length=30), nullable=True),
        sa.Column("severity", sa.String(length=20), nullable=False, server_default="medium"),
        sa.Column("level", sa.String(length=10), nullable=False, server_default="L1"),
        sa.Column("section_name", sa.String(length=60), nullable=False),
        sa.Column("pattern", sa.Text(), nullable=False),
        sa.Column("expectation", sa.String(length=12), nullable=False, server_default="present"),
        sa.Column("remediation", sa.Text(), nullable=True),
        sa.Column("manual", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.UniqueConstraint("benchmark_id", "check_id", name="uq_custom_check_id"),
    )
    op.create_index("ix_custom_benchmark_checks_benchmark_id", "custom_benchmark_checks", ["benchmark_id"])


def downgrade() -> None:
    op.drop_index("ix_custom_benchmark_checks_benchmark_id", table_name="custom_benchmark_checks")
    op.drop_table("custom_benchmark_checks")
    op.drop_index("ix_custom_benchmarks_is_active", table_name="custom_benchmarks")
    op.drop_index("ix_custom_benchmarks_device_type", table_name="custom_benchmarks")
    op.drop_table("custom_benchmarks")
