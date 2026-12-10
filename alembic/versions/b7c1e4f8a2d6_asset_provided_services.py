"""Asset provided services

An asset records the services it provides (IIS, DNS, Active Directory, a
database, a container platform) as the audit/hardening target ids, so the
pickers list it under each of them instead of guessing from free text.

Revision ID: b7c1e4f8a2d6
Revises: d4f8b2c6e1a9
Create Date: 2026-12-10 00:00:00.000000

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = 'b7c1e4f8a2d6'
down_revision: Union[str, Sequence[str], None] = 'd4f8b2c6e1a9'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        'asset_inventory',
        sa.Column(
            'provided_services',
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
            comment='Services this asset provides, as audit/hardening target ids '
                    '(iis, active_directory, dns_server, mssql, ...)',
        ),
    )
    # "Which assets provide IIS?" is asked by the picker on every load; a GIN
    # index answers it without reading every row. (jsonb, not json: the json
    # type has no GIN operator class.)
    op.create_index(
        'ix_asset_inventory_provided_services',
        'asset_inventory',
        ['provided_services'],
        postgresql_using='gin',
    )


def downgrade() -> None:
    op.drop_index('ix_asset_inventory_provided_services', table_name='asset_inventory')
    op.drop_column('asset_inventory', 'provided_services')
