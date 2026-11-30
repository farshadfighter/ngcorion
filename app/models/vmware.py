"""
VMware inventory: the connections to sync from, and what the sync found.

An organisation usually runs several vCenters and, separately, ESXi hosts that
no vCenter manages at all, so a "connection" is one of those - any number of
each. Both speak the same vSphere SOAP API; they differ only in what sits under
the root folder (a vCenter has datacenters and clusters above the hosts, an
ESXi host has itself and its virtual machines), so one collector reads both.

Nothing here writes to VMware: every operation is a read.
"""
from datetime import datetime

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)

from app.core.database import Base


class VmwareConnection(Base):
    """One vCenter or standalone ESXi host to read the virtual machines from.

    The password is needed by the background sync, with no user in the loop, so
    it is stored encrypted (app/core/vmware_crypto.py) exactly like the NOC
    SNMP credentials.
    """

    __tablename__ = "vmware_connections"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(100), nullable=False, unique=True,
                  comment="Operator's label for this connection")
    kind = Column(String(10), nullable=False, default="vcenter",
                  comment="vcenter | esxi - which of the two this address is")
    address = Column(String(255), nullable=False,
                     comment="Host name or IP of the vCenter or ESXi host")
    port = Column(Integer, nullable=False, default=443)
    username = Column(String(200), nullable=False,
                      comment="e.g. svc-ngcorion@vsphere.local")
    password_encrypted = Column(Text, nullable=False)

    # Self-signed certificates are the norm on vCenter and ESXi, so accepting
    # the certificate is the default - but the first one seen is remembered and
    # a later change stops the sync until an operator confirms it, the same
    # trust-on-first-use rule as app/core/ssh_host_keys.py.
    verify_tls = Column(Boolean, nullable=False, default=False, server_default="false",
                        comment="Verify the certificate against the system's CAs")
    tls_fingerprint = Column(String(64), nullable=True,
                             comment="SHA-256 of the certificate accepted on first use")

    enabled = Column(Boolean, nullable=False, default=True, server_default="true")
    sync_interval_minutes = Column(Integer, nullable=False, default=60, server_default="60",
                                   comment="0 = only by hand")

    # The approval queue is the default: a new virtual machine waits for an
    # operator. A site that trusts the inventory to be clean can let it in.
    auto_approve = Column(Boolean, nullable=False, default=False, server_default="false",
                          comment="Add a newly found virtual machine without waiting for approval")
    create_host_assets = Column(Boolean, nullable=False, default=False, server_default="false",
                                comment="Create the ESXi host's asset when it is not in the inventory")

    default_asset_type_id = Column(Integer, ForeignKey("asset_types.id", ondelete="RESTRICT"),
                                   nullable=True,
                                   comment="Asset type given to a virtual machine taken from this "
                                           "connection; the approval screen can pick another")
    host_asset_type_id = Column(Integer, ForeignKey("asset_types.id", ondelete="RESTRICT"),
                                nullable=True,
                                comment="Asset type for an ESXi host asset this sync creates "
                                        "(only with create_host_assets)")

    last_sync_at = Column(DateTime, nullable=True)
    last_sync_status = Column(String(20), nullable=True, comment="ok | failed | blocked | running")
    last_error = Column(Text, nullable=True)
    last_sync_seconds = Column(Integer, nullable=True)
    last_sync_found = Column(Integer, nullable=True, comment="Virtual machines the last sync read")

    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    @property
    def target(self) -> str:
        return f"{self.address}:{self.port or 443}"


class VmwareVmLink(Base):
    """One virtual machine, as seen by one connection, and the asset it maps to.

    A separate row per connection on purpose: the same virtual machine is
    usually visible twice - through its vCenter and through the ESXi host it
    runs on - and both must resolve to the same asset without fighting over it.
    """

    __tablename__ = "vmware_vm_links"
    __table_args__ = (
        UniqueConstraint("connection_id", "vm_moid", name="uq_vmware_vm_link"),
    )

    id = Column(Integer, primary_key=True, index=True)
    connection_id = Column(Integer, ForeignKey("vmware_connections.id", ondelete="CASCADE"),
                           nullable=False, index=True)
    vm_moid = Column(String(64), nullable=False, comment="vSphere managed object id")
    asset_id = Column(Integer, ForeignKey("asset_inventory.id", ondelete="CASCADE"),
                      nullable=False, index=True)

    bios_uuid = Column(String(64), nullable=True, index=True,
                       comment="The virtual machine's BIOS uuid (guest product_uuid)")
    host_asset_id = Column(Integer, ForeignKey("asset_inventory.id", ondelete="SET NULL"),
                           nullable=True, index=True)

    # Carried over from the queue: an approved machine still belongs to a folder
    # and a cluster, and the next sync refreshes them.
    cluster_name = Column(String(255), nullable=True)
    datacenter = Column(String(255), nullable=True)
    folder_path = Column(String(512), nullable=True)

    last_seen_at = Column(DateTime, nullable=True)
    missing_since = Column(DateTime, nullable=True,
                           comment="Set when a sync no longer found it; the asset is kept")


class VmwarePendingVm(Base):
    """A virtual machine a sync found that is not in the inventory yet.

    The staging row Discovery uses for a scanned host, for the same reason: a
    thousand virtual machines arriving unreviewed would fill the inventory with
    test and powered-off machines.
    """

    __tablename__ = "vmware_pending_vms"
    __table_args__ = (
        UniqueConstraint("connection_id", "vm_moid", name="uq_vmware_pending_vm"),
    )

    id = Column(Integer, primary_key=True, index=True)
    connection_id = Column(Integer, ForeignKey("vmware_connections.id", ondelete="CASCADE"),
                           nullable=False, index=True)
    vm_moid = Column(String(64), nullable=False)

    name = Column(String(255), nullable=False)
    bios_uuid = Column(String(64), nullable=True, index=True)
    instance_uuid = Column(String(64), nullable=True)
    power_state = Column(String(20), nullable=True, comment="poweredOn | poweredOff | suspended")
    guest_os = Column(String(255), nullable=True)
    guest_hostname = Column(String(255), nullable=True)

    primary_ip = Column(String(64), nullable=True)
    mac_address = Column(String(64), nullable=True)

    host_name = Column(String(255), nullable=True, comment="The ESXi host it runs on")
    host_moid = Column(String(64), nullable=True)

    # Where it sits in vCenter's own tree, so two machines with the same name in
    # different folders are told apart, and the queue can be filtered by either.
    cluster_name = Column(String(255), nullable=True, index=True)
    datacenter = Column(String(255), nullable=True, index=True)
    folder_path = Column(String(512), nullable=True, index=True)
    host_asset_id = Column(Integer, ForeignKey("asset_inventory.id", ondelete="SET NULL"),
                           nullable=True,
                           comment="The host's asset, when it is in the inventory")

    num_cpu = Column(Integer, nullable=True)
    memory_mb = Column(Integer, nullable=True)

    # Everything the collector read, so the approval screen can show it without
    # going back to vCenter (and after the virtual machine is gone).
    data = Column(Text, nullable=True, comment="JSON snapshot of the collected fields")

    status = Column(String(20), nullable=False, default="pending", index=True,
                    comment="pending | approved | rejected | gone")
    asset_id = Column(Integer, ForeignKey("asset_inventory.id", ondelete="SET NULL"), nullable=True)
    decided_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    decided_at = Column(DateTime, nullable=True)
    decision_note = Column(String(500), nullable=True)

    first_seen_at = Column(DateTime, default=datetime.utcnow)
    last_seen_at = Column(DateTime, default=datetime.utcnow)
