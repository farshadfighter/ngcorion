"""Tests for the VMware inventory sync: matching, the approval queue, the
license check that runs before a sync writes anything, and the collector's
parsing of what vSphere returns.

No vCenter is reachable from here, so the two sides are tested separately: the
collector against objects shaped like the SOAP response, and the rest against a
real (migrated) PostgreSQL database, each test in a transaction that is rolled
back (the same pattern as test_noc.py).
"""

import sys
from pathlib import Path
from types import SimpleNamespace

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest
from sqlalchemy import event
from sqlalchemy.orm import Session

from app.core.database import engine
from app.models.asset import Asset
from app.models.asset_types import AssetType
from app.models.user import User
from app.models.vmware import VmwareConnection, VmwarePendingVm, VmwareVmLink
from app.modules.vmware import client
from app.modules.vmware.client import Inventory, VmInfo
from app.modules.vmware.schemas import PendingVmOut
from app.modules.vmware.service import SyncBlocked, VmwareService


@pytest.fixture
def db():
    connection = engine.connect()
    trans = connection.begin()
    session = Session(bind=connection)
    session.begin_nested()

    @event.listens_for(session, "after_transaction_end")
    def _restart_savepoint(sess, transaction):
        if transaction.nested and not transaction._parent.nested:
            sess.begin_nested()

    try:
        yield session
    finally:
        event.remove(session, "after_transaction_end", _restart_savepoint)
        session.close()
        trans.rollback()
        connection.close()


_seq = [0]


def _next() -> int:
    _seq[0] += 1
    return _seq[0]


@pytest.fixture
def user(db) -> User:
    row = User(username=f"vmware_test_user_{_next()}", hashed_password="x")
    db.add(row)
    db.flush()
    return row


def _type(db, name="Appliance", virtual=False) -> AssetType:
    """An asset type. The default is a physical one on purpose: a name like "VM"
    or a virtual flag makes the type require a host (app/modules/assets/hosting.py),
    which every test that approves a machine would then have to arrange."""
    row = AssetType(type_name=f"{name}_{_next()}", category="server", is_virtual=virtual)
    db.add(row)
    db.flush()
    return row


def _connection(db, **kwargs) -> VmwareConnection:
    data = {
        "name": f"conn-{_next()}",
        "kind": "vcenter",
        "address": "10.0.0.1",
        "port": 443,
        "username": "svc@vsphere.local",
        "password": "secret",
    }
    data.update(kwargs)
    return VmwareService.create_connection(db, data)


def _vm(**kwargs) -> VmInfo:
    data = {
        "moid": "vm-1", "name": "app-01", "bios_uuid": "1234-5678",
        "power_state": "poweredOn", "guest_hostname": "app-01.corp",
        "primary_ip": "10.20.30.40", "ips": ["10.20.30.40"],
        "macs": ["00:50:56:AA:BB:CC"], "host_moid": "host-1", "host_name": "esxi-01.corp",
    }
    data.update(kwargs)
    return VmInfo(**data)


# ======================================================================
# Encryption and connection storage
# ======================================================================

def test_password_is_encrypted_at_rest_and_reads_back(db):
    connection = _connection(db)
    assert "secret" not in connection.password_encrypted
    assert VmwareService.password_of(connection) == "secret"


def test_a_connection_kind_must_be_vcenter_or_esxi(db):
    with pytest.raises(ValueError):
        _connection(db, kind="hyperv")


def test_changing_the_address_forgets_the_accepted_certificate(db):
    connection = _connection(db)
    connection.tls_fingerprint = "abc"
    db.flush()
    VmwareService.update_connection(db, connection, {"address": "10.0.0.2"})
    assert connection.tls_fingerprint is None


# ======================================================================
# Matching
# ======================================================================

def test_a_virtual_machine_matches_on_its_bios_uuid_first(db):
    """The uuid survives a rename, a new address and a move to another host, so
    it has to win over the fields that do not."""
    asset_type = _type(db)
    asset = Asset(asset_name="renamed-long-ago", asset_type_id=asset_type.id,
                  ip_address="10.99.99.99", vm_bios_uuid="abcd-ef01")
    db.add(asset)
    db.flush()

    index = VmwareService._assets_index(db)
    found = VmwareService._match(_vm(bios_uuid="ABCD-EF01"), index, {}, {})
    assert found == asset.id


def test_a_link_beats_every_inventory_field(db):
    connection = _connection(db)
    asset_type = _type(db)
    asset = Asset(asset_name="linked", asset_type_id=asset_type.id)
    db.add(asset)
    db.flush()
    link = VmwareVmLink(connection_id=connection.id, vm_moid="vm-1", asset_id=asset.id)
    db.add(link)
    db.flush()

    found = VmwareService._match(_vm(), {"bios": {}, "mac": {}, "ip": {}, "name": {}},
                                 {"vm-1": link}, {})
    assert found == asset.id


def test_a_machine_matches_an_asset_added_by_hand_on_its_mac(db):
    asset_type = _type(db)
    asset = Asset(asset_name="by-hand", asset_type_id=asset_type.id,
                  mac_address="00:50:56:aa:bb:cc")
    db.add(asset)
    db.flush()
    index = VmwareService._assets_index(db)
    assert VmwareService._match(_vm(bios_uuid=None), index, {}, {}) == asset.id


def test_an_unknown_machine_matches_nothing(db):
    index = VmwareService._assets_index(db)
    assert VmwareService._match(_vm(bios_uuid=None), index, {}, {}) is None


# ======================================================================
# The license check, before anything is written
# ======================================================================

def test_a_sync_stops_with_a_clear_message_when_the_license_cannot_take_it(db, user, monkeypatch):
    """The operator's choice: count first, stop with the reason, change nothing -
    rather than fill the inventory until the guard refuses it halfway."""
    from app.core import license_state
    from app.modules.vmware.service import _require_capacity

    license_state.set_license_state({
        "valid": True, "message": "test", "plan_code": "small", "plan_name": "Small",
        "is_pilot_mode": False, "limits": {"max_assets": 2, "addon_packs": 0},
    })

    asset_type = _type(db)
    asset = Asset(asset_name="one", asset_type_id=asset_type.id)
    db.add(asset)
    db.flush()

    with pytest.raises(SyncBlocked) as raised:
        _require_capacity(db, _connection(db), adding=5, machines=4, hosts=1)
    message = raised.value.reason
    assert "2" in message and "5" in message
    assert "Nothing was changed" in message


def test_a_sync_that_fits_is_not_blocked(db):
    from app.core import license_state
    from app.modules.vmware.service import _require_capacity

    license_state.set_license_state({
        "valid": True, "message": "test", "plan_code": "big", "plan_name": "Big",
        "is_pilot_mode": False, "limits": {"max_assets": 500, "addon_packs": 0},
    })
    _require_capacity(db, _connection(db), adding=10, machines=10, hosts=0)


# ======================================================================
# Approval
# ======================================================================

def test_approving_a_machine_creates_its_asset_and_link(db, user):
    connection = _connection(db)
    asset_type = _type(db)
    row = VmwarePendingVm(connection_id=connection.id, vm_moid="vm-9", name="db-01",
                          bios_uuid="uuid-9", primary_ip="10.0.0.9", mac_address="00:11:22:33:44:55",
                          status="pending")
    db.add(row)
    db.flush()

    asset = VmwareService.approve(db, row, user.id, asset_type_id=asset_type.id)

    assert asset.asset_name == "db-01"
    assert asset.vm_bios_uuid == "uuid-9"
    assert row.status == "approved" and row.asset_id == asset.id
    link = db.query(VmwareVmLink).filter(VmwareVmLink.vm_moid == "vm-9").first()
    assert link is not None and link.asset_id == asset.id


def test_approving_a_virtual_type_without_a_host_says_what_is_missing(db, user):
    """A virtual asset has to name the server it runs on (the rule in
    app/modules/assets/hosting.py). When the ESXi host is not in the inventory the
    refusal has to say so, not fail in the middle of a bulk approval."""
    connection = _connection(db)
    asset_type = _type(db, "Virtual Machine", virtual=True)
    row = VmwarePendingVm(connection_id=connection.id, vm_moid="vm-x", name="app-02",
                          host_name="esxi-07.corp", status="pending")
    db.add(row)
    db.flush()

    with pytest.raises(ValueError) as raised:
        VmwareService.approve(db, row, user.id, asset_type_id=asset_type.id)
    assert "esxi-07.corp" in str(raised.value)


def test_approving_a_physical_type_needs_no_host(db, user):
    connection = _connection(db)
    asset_type = _type(db, "Appliance", virtual=False)
    row = VmwarePendingVm(connection_id=connection.id, vm_moid="vm-y", name="fw-01", status="pending")
    db.add(row)
    db.flush()
    asset = VmwareService.approve(db, row, user.id, asset_type_id=asset_type.id)
    assert asset.hosted_on_asset_id is None


def test_a_rejected_machine_is_not_approved_by_a_bulk_run(db, user):
    connection = _connection(db)
    asset_type = _type(db)
    rejected = VmwarePendingVm(connection_id=connection.id, vm_moid="vm-r", name="test-vm",
                               status="pending")
    db.add(rejected)
    db.flush()
    VmwareService.reject(db, rejected, user.id, "a test machine")

    result = VmwareService.bulk_approve(db, [rejected], user.id, asset_type.id)
    assert result["approved"] == 0
    assert result["failed"][0]["name"] == "test-vm"


def test_bulk_approve_reports_every_refusal_instead_of_stopping(db, user):
    connection = _connection(db)
    virtual = _type(db, "Virtual Machine", virtual=True)
    orphan = VmwarePendingVm(connection_id=connection.id, vm_moid="vm-a", name="orphan",
                             host_name="missing-esxi", status="pending")
    fine = VmwarePendingVm(connection_id=connection.id, vm_moid="vm-b", name="fine",
                           status="pending")
    db.add_all([orphan, fine])
    db.flush()

    result = VmwareService.bulk_approve(db, [orphan, fine], user.id, virtual.id)
    # Neither has a host, so both are refused - and both are reported rather
    # than the first one ending the run.
    assert result["approved"] == 0
    assert {f["name"] for f in result["failed"]} == {"orphan", "fine"}


def test_bulk_approve_keeps_going_after_a_refusal(db, user):
    connection = _connection(db)
    physical = _type(db, "Appliance", virtual=False)
    orphan = VmwarePendingVm(connection_id=connection.id, vm_moid="vm-c", name="orphan2",
                             host_name="missing-esxi", status="pending")
    fine = VmwarePendingVm(connection_id=connection.id, vm_moid="vm-d", name="fine2",
                           status="pending")
    db.add_all([orphan, fine])
    db.flush()

    result = VmwareService.bulk_approve(db, [orphan, fine], user.id, physical.id)
    assert result["approved"] == 2


# ======================================================================
# The collector's parsing
# ======================================================================

def _prop(name, val):
    return SimpleNamespace(name=name, val=val)


def _obj(moid, props):
    """A retrieved object: `obj.obj` is the managed object, `obj.propSet` the values."""
    return SimpleNamespace(obj=SimpleNamespace(_moId=moid),
                           propSet=[_prop(k, v) for k, v in props.items()])


def test_the_collector_reads_ips_and_macs_from_the_guest(monkeypatch):
    """The properties arrive under the full dotted path that was asked for -
    "config.hardware.numCPU", not a `config` object. Reading them by the short
    name is what left every machine with nothing but its name in the queue."""
    nic = SimpleNamespace(macAddress="00:50:56:11:22:33",
                          ipAddress=["10.1.1.5", "fe80::1"])
    vm_obj = _obj("vm-1", {
        "name": "app-01",
        "config.uuid": "uuid-1",
        "config.instanceUuid": "inst-1",
        "config.template": False,
        "config.guestFullName": "Ubuntu 22.04",
        "config.hardware.numCPU": 4,
        "config.hardware.memoryMB": 8192,
        "config.changeVersion": "2026-01-01",
        "runtime.powerState": "poweredOn",
        "runtime.connectionState": "connected",
        "runtime.host": SimpleNamespace(_moId="host-1"),
        "guest.hostName": "app-01.corp",
        "guest.ipAddress": "10.1.1.5",
        "guest.net": [nic],
        "guest.toolsRunningStatus": "guestToolsRunning",
        "summary.storage.committed": 53687091200,
        "parent": None,
    })
    host_obj = _obj("host-1", {
        "name": "esxi-01.corp",
        "config.network.vnic": [SimpleNamespace(spec=SimpleNamespace(ip="10.1.1.1"))],
        "config.product.version": "8.0.3",
        "config.product.build": "24022510",
        "summary.hardware.uuid": "hw-1",
        "parent": None,
    })
    content = SimpleNamespace(about=SimpleNamespace(fullName="VMware vCenter", version="8.0.3"))

    def fake_retrieve(_content, obj_type, paths, view=None):
        name = getattr(obj_type, "_wsdlName", "")
        if name == "VirtualMachine":
            return [vm_obj]
        if name == "HostSystem":
            return [host_obj]
        return []  # no folders: the machine's path stays unknown, which is allowed

    monkeypatch.setattr(client, "_retrieve", fake_retrieve)
    inventory = client.collect(content)

    assert len(inventory.hosts) == 1
    assert inventory.hosts[0].version == "8.0.3"
    assert inventory.hosts[0].build == "24022510"
    assert inventory.hosts[0].hardware_uuid == "hw-1"
    vm = inventory.vms[0]
    assert vm.bios_uuid == "uuid-1"
    assert vm.instance_uuid == "inst-1"
    assert vm.power_state == "poweredOn"
    assert vm.connection_state == "connected"
    assert vm.guest_os == "Ubuntu 22.04"
    assert vm.primary_ip == "10.1.1.5"
    assert set(vm.macs) == {"00:50:56:11:22:33"}
    assert vm.host_name == "esxi-01.corp"
    assert vm.host_version == "8.0.3"
    assert vm.num_cpu == 4 and vm.memory_mb == 8192
    assert vm.disk_committed_bytes == 53687091200
    assert vm.tools_status == "guestToolsRunning"
    assert inventory.version == "8.0.3"


def test_a_template_is_not_a_virtual_machine_to_manage(monkeypatch):
    template = _obj("vm-t", {
        "name": "ubuntu-template",
        "config.template": True,
        "config.uuid": "u",
        "runtime.host": None,
        "guest.net": None,
        "parent": None,
    })
    content = SimpleNamespace(about=None)

    monkeypatch.setattr(client, "_retrieve",
                        lambda _c, obj_type, paths, view=None: [template]
                        if getattr(obj_type, "_wsdlName", "") == "VirtualMachine" else [])
    inventory = client.collect(content)
    assert inventory.vms == []
    assert inventory.templates_skipped == 1


def test_a_machine_without_guest_data_still_arrives_with_its_name(monkeypatch):
    """A powered-off machine with no VMware Tools answers `guest` with nulls and
    may omit properties outright. It is still a machine to approve, and its name
    and power state must not be lost to the missing ones."""
    vm_obj = _obj("vm-off", {
        "name": "legacy-01",
        "runtime.powerState": "poweredOff",
        "guest.ipAddress": None,
        "guest.net": None,
        "parent": None,
    })
    monkeypatch.setattr(client, "_retrieve",
                        lambda _c, obj_type, paths, view=None: [vm_obj]
                        if getattr(obj_type, "_wsdlName", "") == "VirtualMachine" else [])
    inventory = client.collect(SimpleNamespace(about=None))
    vm = inventory.vms[0]
    assert vm.name == "legacy-01"
    assert vm.power_state == "poweredOff"
    assert vm.primary_ip is None and vm.ips == []
    assert vm.num_cpu is None and vm.memory_mb is None


def test_a_changed_certificate_stops_the_connection(monkeypatch):
    connection = SimpleNamespace(address="10.0.0.1", port=443, username="u",
                                 verify_tls=False, tls_fingerprint="old")
    monkeypatch.setattr(client, "probe_fingerprint", lambda *a, **k: "new")
    with pytest.raises(client.CertificateChanged) as raised:
        client.connect(connection, "pw")
    assert "old" in str(raised.value) and "new" in str(raised.value)


def test_the_first_certificate_seen_is_remembered(monkeypatch):
    connection = SimpleNamespace(address="10.0.0.1", port=443, username="u",
                                 verify_tls=False, tls_fingerprint=None)
    monkeypatch.setattr(client, "probe_fingerprint", lambda *a, **k: "first")

    def refuse(**kwargs):
        raise OSError("connection refused")

    import pyVim.connect
    monkeypatch.setattr(pyVim.connect, "SmartConnect", refuse)

    with pytest.raises(client.VmwareError):
        client.connect(connection, "pw")
    assert connection.tls_fingerprint == "first"


# ======================================================================
# The record of what a sweep found
# ======================================================================

def test_a_machine_missing_from_the_next_sync_is_marked_not_deleted(db):
    connection = _connection(db)
    asset_type = _type(db)
    asset = Asset(asset_name="kept", asset_type_id=asset_type.id)
    db.add(asset)
    db.flush()
    link = VmwareVmLink(connection_id=connection.id, vm_moid="vm-1", asset_id=asset.id)
    db.add(link)
    db.commit()

    inventory = Inventory(vms=[], hosts=[])
    VmwareService._apply(db, connection, inventory, None)

    db.refresh(link)
    assert link.missing_since is not None
    assert db.query(Asset).filter(Asset.id == asset.id).first() is not None


# ======================================================================
# Phase 2: the folder and cluster a machine sits in
# ======================================================================

def test_the_folder_path_is_built_from_the_tree(tmp_path, monkeypatch):
    """Two machines can share a name in different folders, so the queue carries
    the path vCenter itself shows: Datacenter/vm/<folders...>."""
    folders = {
        "group-v1": ("vm", "datacenter-1"),      # the datacenter's vm folder
        "group-v2": ("Production", "group-v1"),
        "group-v3": ("Web", "group-v2"),
    }
    datacenters = {"datacenter-1": "DC-Prod"}
    assert client._folder_path("group-v3", folders, datacenters) == ("DC-Prod", "DC-Prod/vm/Production/Web")
    assert client._folder_path("group-v1", folders, datacenters) == ("DC-Prod", "DC-Prod/vm")


def test_a_folder_chain_that_is_not_a_tree_ends_quietly():
    """A standalone ESXi answers differently. An unknown parent must stop the walk,
    not loop or raise: the sync still has to finish."""
    assert client._folder_path("nothing-here", {}, {}) == (None, None)
    assert client._folder_path(None, {"a": ("x", "a")}, {}) == (None, None)


def test_a_cycle_in_the_folder_tree_does_not_hang():
    """A broken answer must not become an infinite loop in a background sync."""
    cyclic = {"a": ("A", "b"), "b": ("B", "a")}
    datacenter, path = client._folder_path("a", cyclic, {})
    assert datacenter is None and path is not None


def test_the_collector_reads_the_folder_of_each_machine(monkeypatch):
    vm_obj = _obj("vm-1", {
        "name": "app-01",
        "config.uuid": "u1",
        "config.instanceUuid": "i1",
        "config.template": False,
        "config.guestFullName": "Ubuntu",
        "config.hardware.numCPU": 2,
        "config.hardware.memoryMB": 4096,
        "config.changeVersion": "1",
        "runtime.powerState": "poweredOn",
        "runtime.connectionState": "connected",
        "runtime.host": None,
        "guest.hostName": "app-01.corp",
        "guest.ipAddress": "10.0.0.5",
        "guest.net": [],
        "parent": SimpleNamespace(_moId="group-v2"),
    })
    folder_objs = [
        _obj("group-v1", {"name": "vm", "parent": SimpleNamespace(_moId="datacenter-1")}),
        _obj("group-v2", {"name": "Production", "parent": SimpleNamespace(_moId="group-v1")}),
    ]
    dc_obj = _obj("datacenter-1", {"name": "DC-Prod", "parent": None})

    def fake_retrieve(_content, obj_type, paths, view=None):
        name = getattr(obj_type, "_wsdlName", "")
        if name == "VirtualMachine":
            return [vm_obj]
        if name == "Folder":
            return folder_objs
        if name == "Datacenter":
            return [dc_obj]
        return []

    monkeypatch.setattr(client, "_retrieve", fake_retrieve)
    inventory = client.collect(SimpleNamespace(about=None))
    vm = inventory.vms[0]
    assert vm.datacenter == "DC-Prod"
    assert vm.folder_path == "DC-Prod/vm/Production"


def test_a_new_machine_carries_its_folder_and_cluster_into_the_queue(db):
    connection = _connection(db)
    vm = _vm(moid="vm-f1", bios_uuid="uuid-f1", cluster="Cluster-A", datacenter="DC-1",
             folder_path="DC-1/vm/Prod/Web")
    VmwareService._apply(db, connection, Inventory(vms=[vm], hosts=[]), None)

    row = db.query(VmwarePendingVm).filter(VmwarePendingVm.vm_moid == "vm-f1").first()
    assert row is not None
    assert row.cluster_name == "Cluster-A"
    assert row.datacenter == "DC-1"
    assert row.folder_path == "DC-1/vm/Prod/Web"


def test_a_queued_machine_keeps_the_facts_the_operator_decides_on(db):
    """The queue exists so an operator can tell one machine from another: its
    address, its system, its processors and its memory. A row that carries only
    the name cannot be approved with any confidence."""
    connection = _connection(db)
    vm = _vm(moid="vm-full", guest_os="Red Hat Enterprise Linux 9 (64-bit)",
             primary_ip="10.20.30.40", ips=["10.20.30.40", "10.20.30.41"],
             num_cpu=8, memory_mb=32768, tools_status="guestToolsRunning",
             disk_committed_bytes=214748364800, host_version="8.0.3")
    VmwareService._apply(db, connection, Inventory(vms=[vm], hosts=[]), None)

    row = db.query(VmwarePendingVm).filter(VmwarePendingVm.vm_moid == "vm-full").first()
    assert row.guest_os == "Red Hat Enterprise Linux 9 (64-bit)"
    assert row.primary_ip == "10.20.30.40"
    assert row.num_cpu == 8
    assert row.memory_mb == 32768
    assert row.mac_address == "00:50:56:AA:BB:CC"

    snapshot = PendingVmOut.model_validate(row).data
    assert snapshot["ips"] == ["10.20.30.40", "10.20.30.41"]
    assert snapshot["disk_committed_bytes"] == 214748364800
    assert snapshot["tools_status"] == "guestToolsRunning"
    assert snapshot["host_version"] == "8.0.3"


# ======================================================================
# The queue's response shape
# ======================================================================

def test_a_queued_machine_serialises_with_its_snapshot(db):
    """`data` is stored as JSON text, but the queue's shape wants an object.

    Every row a real sync writes carries that text, so validating it as a dict
    made the whole queue answer 500 while the count beside it stayed right -
    exactly the way it looked on a live vCenter. Rows in the tests never set
    `data`, which is why this was not seen before.
    """
    connection = _connection(db)
    VmwareService._apply(db, connection,
                         Inventory(vms=[_vm(moid="vm-d1", bios_uuid="uuid-d1")], hosts=[]), None)
    row = db.query(VmwarePendingVm).filter(VmwarePendingVm.vm_moid == "vm-d1").first()
    assert row.data and isinstance(row.data, str)

    out = PendingVmOut.model_validate(row)
    assert out.name == "app-01"
    assert isinstance(out.data, dict)
    assert out.data["ips"] == ["10.20.30.40"]


def test_a_row_with_unreadable_snapshot_text_still_opens_the_queue(db):
    connection = _connection(db)
    row = VmwarePendingVm(connection_id=connection.id, vm_moid="vm-b1", name="broken",
                          status="pending", data="{not json")
    db.add(row)
    db.flush()

    assert PendingVmOut.model_validate(row).data is None


def test_a_port_typed_into_the_address_is_separated():
    assert client.split_address("10.0.0.5:443", 443) == ("10.0.0.5", 443)
    assert client.split_address("10.0.0.5:8443", 443) == ("10.0.0.5", 8443)
    assert client.split_address("vcenter.corp.local", 443) == ("vcenter.corp.local", 443)
    # An IPv6 literal is a host, not a host and a port.
    assert client.split_address("fd00::10", 443) == ("fd00::10", 443)
    assert client.split_address(" 10.0.0.5:443 ", 443) == ("10.0.0.5", 443)
