"""VMware sync phase 2: the folder and cluster a machine sits in

Revision ID: c2f6b4e9d3a8
Revises: b1e5a3d8c2f7
Create Date: 2026-11-30

Two machines can carry the same name in different folders, so the queue needs
the folder to tell them apart; the cluster is how a site usually decides what to
approve first. Both are read from the folder tree the sync already walks.
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "c2f6b4e9d3a8"
down_revision: Union[str, Sequence[str], None] = "b1e5a3d8c2f7"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    for column in (
        sa.Column("cluster_name", sa.String(255), nullable=True),
        sa.Column("datacenter", sa.String(255), nullable=True),
        sa.Column("folder_path", sa.String(512), nullable=True),
    ):
        op.add_column("vmware_pending_vms", column)
    for index, column in (("ix_vmware_pending_vms_cluster_name", "cluster_name"),
                          ("ix_vmware_pending_vms_datacenter", "datacenter"),
                          ("ix_vmware_pending_vms_folder_path", "folder_path")):
        op.create_index(index, "vmware_pending_vms", [column])

    for column in (
        sa.Column("cluster_name", sa.String(255), nullable=True),
        sa.Column("datacenter", sa.String(255), nullable=True),
        sa.Column("folder_path", sa.String(512), nullable=True),
    ):
        op.add_column("vmware_vm_links", column)


def downgrade() -> None:
    for index in ("ix_vmware_pending_vms_cluster_name",
                  "ix_vmware_pending_vms_datacenter",
                  "ix_vmware_pending_vms_folder_path"):
        op.drop_index(index, table_name="vmware_pending_vms")
    for table in ("vmware_pending_vms", "vmware_vm_links"):
        for column in ("cluster_name", "datacenter", "folder_path"):
            op.drop_column(table, column)
