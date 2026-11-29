"""VMware inventory sync: connections, the approval queue and the VM-to-asset links

Revision ID: a9d4f2c7b1e6
Revises: c2e4a6b8d0f1
Create Date: 2026-11-29

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "a9d4f2c7b1e6"
down_revision: Union[str, Sequence[str], None] = "c2e4a6b8d0f1"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # The permission module enum carries the new module's value. PostgreSQL
    # cannot add an enum value inside a transaction that also uses it, so it
    # goes in its own block (see 20260830_add_backup_module_permission.py).
    with op.get_context().autocommit_block():
        op.execute("ALTER TYPE moduleenum ADD VALUE IF NOT EXISTS 'VMWARE'")

    # The identifier a vCenter and a guest both report: the matching key that
    # survives a rename or a move to another host, unlike the name or the IP.
    op.add_column("asset_inventory", sa.Column("vm_bios_uuid", sa.String(64), nullable=True))
    op.create_index("ix_asset_inventory_vm_bios_uuid", "asset_inventory", ["vm_bios_uuid"], unique=True)

    op.create_table(
        "vmware_connections",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.String(100), nullable=False, unique=True),
        sa.Column("kind", sa.String(10), nullable=False, server_default="vcenter"),
        sa.Column("address", sa.String(255), nullable=False),
        sa.Column("port", sa.Integer(), nullable=False, server_default="443"),
        sa.Column("username", sa.String(200), nullable=False),
        sa.Column("password_encrypted", sa.Text(), nullable=False),
        sa.Column("verify_tls", sa.Boolean(), nullable=False, server_default="false"),
        sa.Column("tls_fingerprint", sa.String(64), nullable=True),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default="true"),
        sa.Column("sync_interval_minutes", sa.Integer(), nullable=False, server_default="60"),
        sa.Column("auto_approve", sa.Boolean(), nullable=False, server_default="false"),
        sa.Column("create_host_assets", sa.Boolean(), nullable=False, server_default="false"),
        sa.Column("default_asset_type_id", sa.Integer(),
                  sa.ForeignKey("asset_types.id", ondelete="RESTRICT"), nullable=True),
        sa.Column("host_asset_type_id", sa.Integer(),
                  sa.ForeignKey("asset_types.id", ondelete="RESTRICT"), nullable=True),
        sa.Column("last_sync_at", sa.DateTime(), nullable=True),
        sa.Column("last_sync_status", sa.String(20), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("last_sync_seconds", sa.Integer(), nullable=True),
        sa.Column("last_sync_found", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=True),
        sa.Column("updated_at", sa.DateTime(), nullable=True),
    )

    op.create_table(
        "vmware_vm_links",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("connection_id", sa.Integer(),
                  sa.ForeignKey("vmware_connections.id", ondelete="CASCADE"), nullable=False),
        sa.Column("vm_moid", sa.String(64), nullable=False),
        sa.Column("asset_id", sa.Integer(),
                  sa.ForeignKey("asset_inventory.id", ondelete="CASCADE"), nullable=False),
        sa.Column("bios_uuid", sa.String(64), nullable=True),
        sa.Column("host_asset_id", sa.Integer(),
                  sa.ForeignKey("asset_inventory.id", ondelete="SET NULL"), nullable=True),
        sa.Column("last_seen_at", sa.DateTime(), nullable=True),
        sa.Column("missing_since", sa.DateTime(), nullable=True),
        sa.UniqueConstraint("connection_id", "vm_moid", name="uq_vmware_vm_link"),
    )
    op.create_index("ix_vmware_vm_links_connection_id", "vmware_vm_links", ["connection_id"])
    op.create_index("ix_vmware_vm_links_asset_id", "vmware_vm_links", ["asset_id"])
    op.create_index("ix_vmware_vm_links_bios_uuid", "vmware_vm_links", ["bios_uuid"])
    op.create_index("ix_vmware_vm_links_host_asset_id", "vmware_vm_links", ["host_asset_id"])

    op.create_table(
        "vmware_pending_vms",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("connection_id", sa.Integer(),
                  sa.ForeignKey("vmware_connections.id", ondelete="CASCADE"), nullable=False),
        sa.Column("vm_moid", sa.String(64), nullable=False),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("bios_uuid", sa.String(64), nullable=True),
        sa.Column("instance_uuid", sa.String(64), nullable=True),
        sa.Column("power_state", sa.String(20), nullable=True),
        sa.Column("guest_os", sa.String(255), nullable=True),
        sa.Column("guest_hostname", sa.String(255), nullable=True),
        sa.Column("primary_ip", sa.String(64), nullable=True),
        sa.Column("mac_address", sa.String(64), nullable=True),
        sa.Column("host_name", sa.String(255), nullable=True),
        sa.Column("host_moid", sa.String(64), nullable=True),
        sa.Column("host_asset_id", sa.Integer(),
                  sa.ForeignKey("asset_inventory.id", ondelete="SET NULL"), nullable=True),
        sa.Column("num_cpu", sa.Integer(), nullable=True),
        sa.Column("memory_mb", sa.Integer(), nullable=True),
        sa.Column("data", sa.Text(), nullable=True),
        sa.Column("status", sa.String(20), nullable=False, server_default="pending"),
        sa.Column("asset_id", sa.Integer(),
                  sa.ForeignKey("asset_inventory.id", ondelete="SET NULL"), nullable=True),
        sa.Column("decided_by", sa.Integer(),
                  sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("decided_at", sa.DateTime(), nullable=True),
        sa.Column("decision_note", sa.String(500), nullable=True),
        sa.Column("first_seen_at", sa.DateTime(), nullable=True),
        sa.Column("last_seen_at", sa.DateTime(), nullable=True),
        sa.UniqueConstraint("connection_id", "vm_moid", name="uq_vmware_pending_vm"),
    )
    op.create_index("ix_vmware_pending_vms_connection_id", "vmware_pending_vms", ["connection_id"])
    op.create_index("ix_vmware_pending_vms_status", "vmware_pending_vms", ["status"])
    op.create_index("ix_vmware_pending_vms_bios_uuid", "vmware_pending_vms", ["bios_uuid"])
    op.create_index("ix_vmware_pending_vms_host_asset_id", "vmware_pending_vms", ["host_asset_id"])


def downgrade() -> None:
    op.drop_table("vmware_pending_vms")
    op.drop_table("vmware_vm_links")
    op.drop_table("vmware_connections")
    op.drop_index("ix_asset_inventory_vm_bios_uuid", table_name="asset_inventory")
    op.drop_column("asset_inventory", "vm_bios_uuid")
