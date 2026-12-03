"""The benchmark an audit session was scored against

Revision ID: c8d1f3a5b7e2
Revises: b7e4c2a9f1d3
Create Date: 2026-12-03

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "c8d1f3a5b7e2"
down_revision: Union[str, Sequence[str], None] = "b7e4c2a9f1d3"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("audit_sessions", sa.Column("benchmark_version", sa.String(200), nullable=True))


def downgrade() -> None:
    op.drop_column("audit_sessions", "benchmark_version")
