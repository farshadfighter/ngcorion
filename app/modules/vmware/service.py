"""
The VMware inventory sync: what a sync does, and what approval does.

A sync reads the virtual machines from one connection and, for each, decides:

* it is already in the inventory - refresh the fields the connection owns;
* it is not - put it in the approval queue (or add it straight away, when the
  connection is set to auto-approve).

The license's asset limit is counted **before** anything is written. When the
machines a sync would add do not fit, the sync stops having written nothing and
says so, rather than filling the inventory until the guard refuses it midway.
"""
import json
import logging
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Tuple

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.asset_entitlement import (
    AssetLimitExceeded,
    check_asset_capacity,
    entitlement,
    remaining_capacity,
)
from app.core.vmware_crypto import decrypt_secret, encrypt_secret
from app.models.asset import Asset
from app.models.asset_types import AssetType
from app.models.enums import StatusEnum
from app.models.vmware import VmwareConnection, VmwarePendingVm, VmwareVmLink
from app.modules.assets.hosting import requires_hosting

logger = logging.getLogger(__name__)

KINDS = ("vcenter", "esxi")

# How many rows one sync writes before committing. Bounds the transaction so a
# thousand machines do not sit in one uncommitted unit of work.
COMMIT_EVERY = 200


class SyncBlocked(Exception):
    """The sync did not start: the license does not cover what it would add.

    Not an HTTPException: the API also runs a sync by hand and has to show this
    as a normal refusal, with `reason` for the screen.
    """

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class VmwareService:

    # ==========================================
    # Connections
    # ==========================================

    @staticmethod
    def list_connections(db: Session) -> List[VmwareConnection]:
        return db.query(VmwareConnection).order_by(VmwareConnection.name).all()

    @staticmethod
    def get_connection(db: Session, connection_id: int) -> Optional[VmwareConnection]:
        return db.query(VmwareConnection).filter(VmwareConnection.id == connection_id).first()

    @staticmethod
    def create_connection(db: Session, data: Dict[str, Any]) -> VmwareConnection:
        connection = VmwareConnection(
            name=data["name"].strip(),
            kind=(data.get("kind") or "vcenter").lower(),
            address=data["address"].strip(),
            port=int(data.get("port") or 443),
            username=data["username"].strip(),
            password_encrypted=encrypt_secret(data["password"]),
            verify_tls=bool(data.get("verify_tls", False)),
            enabled=bool(data.get("enabled", True)),
            sync_interval_minutes=int(data.get("sync_interval_minutes", 60)),
            auto_approve=bool(data.get("auto_approve", False)),
            create_host_assets=bool(data.get("create_host_assets", False)),
            default_asset_type_id=data.get("default_asset_type_id"),
            host_asset_type_id=data.get("host_asset_type_id"),
        )
        if connection.kind not in KINDS:
            raise ValueError(f"kind must be one of {', '.join(KINDS)}")
        db.add(connection)
        db.commit()
        db.refresh(connection)
        return connection

    @staticmethod
    def update_connection(db: Session, connection: VmwareConnection,
                          data: Dict[str, Any]) -> VmwareConnection:
        # Read before the assignment below: a new address is a new server, whose
        # certificate has to be accepted again.
        previous_address = connection.address
        for field in ("name", "address", "username"):
            if data.get(field) is not None:
                setattr(connection, field, data[field].strip())
        if data.get("kind") is not None:
            kind = data["kind"].lower()
            if kind not in KINDS:
                raise ValueError(f"kind must be one of {', '.join(KINDS)}")
            connection.kind = kind
        for field in ("port", "sync_interval_minutes"):
            if data.get(field) is not None:
                setattr(connection, field, int(data[field]))
        for field in ("verify_tls", "enabled", "auto_approve", "create_host_assets"):
            if data.get(field) is not None:
                setattr(connection, field, bool(data[field]))
        for field in ("default_asset_type_id", "host_asset_type_id"):
            if field in data:
                setattr(connection, field, data[field])
        if data.get("password"):
            connection.password_encrypted = encrypt_secret(data["password"])
        if connection.address != previous_address:
            connection.tls_fingerprint = None
        db.commit()
        db.refresh(connection)
        return connection

    @staticmethod
    def delete_connection(db: Session, connection: VmwareConnection) -> None:
        """The assets the connection brought in stay: they are the inventory.
        Only the link, the queue and the connection itself go."""
        db.delete(connection)
        db.commit()

    @staticmethod
    def password_of(connection: VmwareConnection) -> str:
        return decrypt_secret(connection.password_encrypted)

    @staticmethod
    def test(connection: VmwareConnection) -> Dict[str, Any]:
        """Sign in and read the server's version. Blocking: run it in a thread."""
        from app.modules.vmware import client

        product, version, fingerprint = client.probe(connection,
                                                     VmwareService.password_of(connection))
        return {"product": product, "version": version, "fingerprint": fingerprint}

    # ==========================================
    # Sync
    # ==========================================

    @staticmethod
    def sync(db: Session, connection: VmwareConnection, user_id: Optional[int] = None) -> Dict[str, Any]:
        """Read the connection and reconcile the inventory with it.

        Blocking: the caller runs it in a thread (the SOAP calls are blocking).
        """
        from app.modules.vmware import client

        started = datetime.utcnow()
        connection.last_sync_status = "running"
        connection.last_error = None
        db.commit()

        try:
            # connect() remembers the certificate on first use and raises before
            # touching it when the one presented differs, so nothing is saved here.
            inventory, _fingerprint = client.read(connection,
                                                  VmwareService.password_of(connection))
        except client.CertificateChanged as exc:
            connection.last_sync_status = "failed"
            connection.last_error = str(exc)
            connection.last_sync_at = datetime.utcnow()
            db.commit()
            raise
        except Exception as exc:  # noqa: BLE001
            connection.last_sync_status = "failed"
            connection.last_error = str(exc)
            connection.last_sync_at = datetime.utcnow()
            db.commit()
            raise

        try:
            result = VmwareService._apply(db, connection, inventory, user_id)
        except SyncBlocked as exc:
            db.rollback()
            connection.last_sync_status = "blocked"
            connection.last_error = exc.reason
            connection.last_sync_at = datetime.utcnow()
            connection.last_sync_seconds = int((datetime.utcnow() - started).total_seconds())
            connection.last_sync_found = len(inventory.vms)
            db.commit()
            raise

        connection.last_sync_status = "ok"
        connection.last_error = None
        connection.last_sync_at = datetime.utcnow()
        connection.last_sync_seconds = int((datetime.utcnow() - started).total_seconds())
        connection.last_sync_found = len(inventory.vms)
        db.commit()
        result["templates_skipped"] = inventory.templates_skipped
        result["version"] = inventory.version
        return result

    @staticmethod
    def _assets_index(db: Session) -> Dict[str, Dict[str, int]]:
        """Lookups for matching, loaded once: a sync must not query per machine."""
        rows = db.query(Asset.id, Asset.asset_name, Asset.hostname, Asset.ip_address,
                        Asset.mac_address, Asset.vm_bios_uuid).all()
        by_bios, by_mac, by_ip, by_name = {}, {}, {}, {}
        for asset_id, name, hostname, ip, mac, bios in rows:
            if bios:
                by_bios[bios.lower()] = asset_id
            if mac:
                by_mac[mac.strip().upper()] = asset_id
            if ip:
                by_ip[ip.strip()] = asset_id
            for label in (hostname, name):
                if label:
                    by_name[label.strip().lower()] = asset_id
        return {"bios": by_bios, "mac": by_mac, "ip": by_ip, "name": by_name}

    @staticmethod
    def _match(vm, index, links_by_moid, links_by_bios) -> Optional[int]:
        """The asset this virtual machine already is, if any.

        The BIOS uuid first - the one identifier a rename, a new IP or a move to
        another host does not change - then the ones that survive less.
        """
        link = links_by_moid.get(vm.moid)
        if link is not None and link.asset_id:
            return link.asset_id
        if vm.bios_uuid:
            found = index["bios"].get(vm.bios_uuid.lower()) or links_by_bios.get(vm.bios_uuid.lower())
            if found:
                return found
        if vm.mac_address:
            found = index["mac"].get(vm.mac_address.strip().upper())
            if found:
                return found
        for ip in vm.ips:
            found = index["ip"].get(ip.strip())
            if found:
                return found
        for label in (vm.guest_hostname, vm.name):
            if label:
                found = index["name"].get(label.strip().lower())
                if found:
                    return found
        return None

    @staticmethod
    def _host_assets(db: Session, connection: VmwareConnection,
                     inventory) -> Dict[str, Asset]:
        """The host of each machine, resolved to an inventory asset.

        Matched by name and by address against the inventory. Created when the
        connection is set to create them and names a type for it - and, like
        every other asset, that creation counts against the license.
        """
        found: Dict[str, Asset] = {}
        for host in inventory.hosts:
            candidates = {host.name.lower()}
            candidates.update(ip.strip() for ip in host.ips)
            # A physical server only: a virtual asset cannot host a virtual
            # machine, the same rule app/modules/assets/hosting.py enforces.
            physical = (db.query(Asset).join(AssetType, AssetType.id == Asset.asset_type_id)
                        .filter(AssetType.is_virtual.is_(False)))
            asset = (physical.filter(func.lower(Asset.hostname).in_(list(candidates))).first()
                     or physical.filter(Asset.ip_address.in_([ip for ip in host.ips] or [""])).first()
                     or physical.filter(func.lower(Asset.asset_name) == host.name.lower()).first())
            if asset is not None:
                found[host.moid] = asset
        return found

    @staticmethod
    def _apply(db: Session, connection: VmwareConnection, inventory, user_id: Optional[int]) -> Dict[str, Any]:
        now = datetime.utcnow()
        index = VmwareService._assets_index(db)
        host_assets = VmwareService._host_assets(db, connection, inventory)

        links = db.query(VmwareVmLink).filter(VmwareVmLink.connection_id == connection.id).all()
        links_by_moid = {link.vm_moid: link for link in links}
        links_by_bios = {link.bios_uuid.lower(): link.asset_id
                         for link in links if link.bios_uuid}

        matched: List[Tuple[Any, int]] = []
        new_vms = []
        for vm in inventory.vms:
            asset_id = VmwareService._match(vm, index, links_by_moid, links_by_bios)
            if asset_id:
                matched.append((vm, asset_id))
            else:
                new_vms.append(vm)

        # ---- the license, before anything is written -----------------------------
        hosts_to_create = []
        if connection.create_host_assets and connection.host_asset_type_id:
            for host in inventory.hosts:
                if host.moid in host_assets:
                    continue
                if any(vm.host_moid == host.moid for vm in new_vms):
                    hosts_to_create.append(host)

        adding = len(new_vms) + len(hosts_to_create)
        _require_capacity(db, connection, adding, len(new_vms), len(hosts_to_create))

        # ---- hosts ---------------------------------------------------------------
        for host in hosts_to_create:
            asset = Asset(
                asset_name=host.name,
                asset_type_id=connection.host_asset_type_id,
                user_id=user_id,
                hostname=host.name,
                ip_address=host.ips[0] if host.ips else None,
                status=StatusEnum.ACTIVE,
            )
            db.add(asset)
            db.flush()
            host_assets[host.moid] = asset

        # ---- machines already in the inventory -----------------------------------
        updated = 0
        for i, (vm, asset_id) in enumerate(matched, start=1):
            asset = db.query(Asset).filter(Asset.id == asset_id).first()
            if asset is None:
                continue
            existing = links_by_moid.get(vm.moid)
            managed = existing is not None and existing.asset_id == asset_id
            VmwareService._refresh_asset(asset, vm, host_assets.get(vm.host_moid), managed)
            VmwareService._upsert_link(db, connection, vm, asset, host_assets.get(vm.host_moid),
                                       now, existing=existing)
            updated += 1
            if i % COMMIT_EVERY == 0:
                db.commit()

        # ---- machines that are new -----------------------------------------------
        queued = 0
        added = 0
        skipped = 0
        for i, vm in enumerate(new_vms, start=1):
            host_asset = host_assets.get(vm.host_moid)
            if connection.auto_approve and connection.default_asset_type_id:
                try:
                    VmwareService._create_asset_from_vm(db, connection, vm, host_asset,
                                                        connection.default_asset_type_id, user_id)
                    added += 1
                except ValueError as exc:
                    row = VmwareService._upsert_pending(db, connection, vm, host_asset, now)
                    row.decision_note = str(exc)
                    skipped += 1
            else:
                VmwareService._upsert_pending(db, connection, vm, host_asset, now)
                queued += 1
            if i % COMMIT_EVERY == 0:
                db.commit()

        # ---- machines the connection no longer has -------------------------------
        seen = {vm.moid for vm in inventory.vms}
        gone = 0
        for link in links:
            if link.vm_moid not in seen:
                if link.missing_since is None:
                    link.missing_since = now
                    gone += 1
        # A queued machine that disappeared before anyone decided on it.
        stale = db.query(VmwarePendingVm).filter(
            VmwarePendingVm.connection_id == connection.id,
            VmwarePendingVm.status == "pending").all()
        for row in stale:
            if row.vm_moid not in seen:
                row.status = "gone"

        db.commit()
        return {
            "found": len(inventory.vms),
            "matched": updated,
            "queued": queued,
            "added": added,
            "skipped": skipped,
            "missing": gone,
            "hosts_created": len(hosts_to_create),
            "hosts_unresolved": sum(1 for h in inventory.hosts if h.moid not in host_assets),
        }

    @staticmethod
    def _refresh_asset(asset: Asset, vm, host_asset: Optional[Asset], managed: bool) -> None:
        """Write the fields the connection owns. A machine the connection brought
        in (managed) follows vCenter; one an operator added and the sync merely
        matched only has its empty fields filled, so a hand-entered address or
        name is never overwritten."""
        if managed or not asset.ip_address:
            asset.ip_address = vm.primary_ip or asset.ip_address
        if managed or not asset.hostname:
            asset.hostname = vm.guest_hostname or asset.hostname
        if managed or not asset.mac_address:
            asset.mac_address = vm.mac_address or asset.mac_address
        if managed or not asset.os_name:
            asset.os_name = vm.guest_os or asset.os_name
        if vm.bios_uuid and not asset.vm_bios_uuid:
            asset.vm_bios_uuid = vm.bios_uuid
        if host_asset is not None and (managed or not asset.hosted_on_asset_id):
            asset.hosted_on_asset_id = host_asset.id

    @staticmethod
    def _upsert_link(db: Session, connection: VmwareConnection, vm, asset: Asset,
                     host_asset: Optional[Asset], now: datetime,
                     existing: Optional[VmwareVmLink] = None) -> VmwareVmLink:
        """Record (or refresh) the mapping. `existing` is the row already loaded for
        this machine when the caller has it - a sweep over a thousand machines must
        not issue a query per machine."""
        link = existing if existing is not None else db.query(VmwareVmLink).filter(
            VmwareVmLink.connection_id == connection.id,
            VmwareVmLink.vm_moid == vm.moid).first()
        if link is None:
            link = VmwareVmLink(connection_id=connection.id, vm_moid=vm.moid, asset_id=asset.id)
            db.add(link)
        link.asset_id = asset.id
        link.bios_uuid = vm.bios_uuid
        link.host_asset_id = host_asset.id if host_asset is not None else link.host_asset_id
        link.cluster_name = vm.cluster or link.cluster_name
        link.datacenter = vm.datacenter or link.datacenter
        link.folder_path = vm.folder_path or link.folder_path
        link.last_seen_at = now
        link.missing_since = None
        return link

    @staticmethod
    def _upsert_pending(db: Session, connection: VmwareConnection, vm,
                        host_asset: Optional[Asset], now: datetime) -> VmwarePendingVm:
        row = db.query(VmwarePendingVm).filter(
            VmwarePendingVm.connection_id == connection.id,
            VmwarePendingVm.vm_moid == vm.moid).first()
        if row is None:
            row = VmwarePendingVm(connection_id=connection.id, vm_moid=vm.moid,
                                  first_seen_at=now, status="pending")
            db.add(row)
        elif row.status == "approved":
            # Seen again after it was approved: it is in the inventory again under
            # the same object, so it stays settled - the link handles the update.
            row.last_seen_at = now
            return row
        elif row.status == "rejected":
            # The operator said no. A later sync must not put it back in the queue.
            row.last_seen_at = now
            return row
        elif row.status == "gone":
            # It was queued, disappeared before anyone decided, and is back: the
            # decision is still open, so it goes back to the queue.
            row.status = "pending"
        row.name = vm.name
        row.bios_uuid = vm.bios_uuid
        row.instance_uuid = vm.instance_uuid
        row.power_state = vm.power_state
        row.guest_os = vm.guest_os
        row.guest_hostname = vm.guest_hostname
        row.primary_ip = vm.primary_ip
        row.mac_address = vm.mac_address
        row.host_name = vm.host_name
        row.host_moid = vm.host_moid
        row.host_asset_id = host_asset.id if host_asset is not None else None
        row.cluster_name = vm.cluster or row.cluster_name
        row.datacenter = vm.datacenter or row.datacenter
        row.folder_path = vm.folder_path or row.folder_path
        row.num_cpu = vm.num_cpu
        row.memory_mb = vm.memory_mb
        row.data = json.dumps({
            "ips": vm.ips, "macs": vm.macs, "cluster": vm.cluster,
            "connection_state": vm.connection_state, "change_version": vm.change_version,
            "disk_committed_bytes": vm.disk_committed_bytes,
            "tools_status": vm.tools_status,
            "host_version": vm.host_version,
        })
        row.last_seen_at = now
        return row

    # ==========================================
    # Approval
    # ==========================================

    @staticmethod
    def _create_asset_from_vm(db: Session, connection: VmwareConnection, vm,
                              host_asset: Optional[Asset], asset_type_id: int,
                              user_id: Optional[int]) -> Asset:
        """Create the asset for a virtual machine and its link. Raises ValueError
        when the asset type needs a host and there is none."""
        asset_type = db.query(AssetType).filter(AssetType.id == asset_type_id).first()
        if asset_type is None:
            raise ValueError("Choose the asset type this virtual machine becomes")
        if host_asset is None and requires_hosting(asset_type.type_name, asset_type.is_virtual):
            raise ValueError(
                f"'{asset_type.type_name}' must name the server it runs on, and "
                f"'{vm.host_name or 'the ESXi host'}' is not in the inventory. Add that host, "
                f"or choose another asset type.")

        check_asset_capacity(db)
        asset = Asset(
            asset_name=vm.name,
            asset_type_id=asset_type_id,
            user_id=user_id,
            hostname=vm.guest_hostname or vm.name,
            ip_address=vm.primary_ip,
            mac_address=vm.mac_address,
            os_name=vm.guest_os,
            vm_bios_uuid=vm.bios_uuid,
            hosted_on_asset_id=host_asset.id if host_asset is not None else None,
            status=StatusEnum.ACTIVE,
        )
        db.add(asset)
        db.flush()
        VmwareService._upsert_link(db, connection, vm, asset, host_asset, datetime.utcnow())
        return asset

    @staticmethod
    def approve(db: Session, row: VmwarePendingVm, user_id: int,
                asset_type_id: Optional[int] = None,
                host_asset_id: Optional[int] = None) -> Asset:
        if row.status != "pending" and row.status != "gone":
            raise ValueError("This machine was already decided")
        connection = db.query(VmwareConnection).filter(
            VmwareConnection.id == row.connection_id).first()
        if connection is None:
            raise ValueError("The connection this machine came from no longer exists")

        asset_type_id = asset_type_id or connection.default_asset_type_id
        if asset_type_id is None:
            raise ValueError("Choose the asset type this virtual machine becomes")

        host_asset = None
        if host_asset_id:
            host_asset = db.query(Asset).filter(Asset.id == host_asset_id).first()
            if host_asset is None:
                raise ValueError("The host asset chosen does not exist")
        elif row.host_asset_id:
            host_asset = db.query(Asset).filter(Asset.id == row.host_asset_id).first()

        from app.modules.vmware.client import VmInfo
        vm = VmInfo(
            moid=row.vm_moid, name=row.name, bios_uuid=row.bios_uuid,
            instance_uuid=row.instance_uuid, power_state=row.power_state,
            guest_os=row.guest_os, guest_hostname=row.guest_hostname,
            primary_ip=row.primary_ip, macs=[row.mac_address] if row.mac_address else [],
            ips=[row.primary_ip] if row.primary_ip else [],
            host_moid=row.host_moid, host_name=row.host_name,
            cluster=row.cluster_name, datacenter=row.datacenter,
            folder_path=row.folder_path,
            num_cpu=row.num_cpu, memory_mb=row.memory_mb,
        )
        asset = VmwareService._create_asset_from_vm(db, connection, vm, host_asset,
                                                    asset_type_id, user_id)
        row.status = "approved"
        row.asset_id = asset.id
        row.decided_by = user_id
        row.decided_at = datetime.utcnow()
        db.commit()
        return asset

    @staticmethod
    def reject(db: Session, row: VmwarePendingVm, user_id: int, note: Optional[str] = None) -> None:
        if row.status not in ("pending", "gone"):
            raise ValueError("This machine was already decided")
        row.status = "rejected"
        row.decided_by = user_id
        row.decided_at = datetime.utcnow()
        row.decision_note = (note or "")[:500] or None
        db.commit()

    @staticmethod
    def bulk_approve(db: Session, rows: Iterable[VmwarePendingVm], user_id: int,
                     asset_type_id: Optional[int] = None) -> Dict[str, Any]:
        """Approve what fits. One machine's refusal (no host, license reached) does
        not stop the others; every refusal is reported."""
        approved, failed = 0, []
        # The name is read before the attempt: the rollback in the except below
        # expires every instance in the session, so reading it there would issue
        # a SELECT for each refused machine - and one that fails would end the
        # run that exists to report the refusals.
        pending = [(row, row.name) for row in rows]
        for row, name in pending:
            try:
                VmwareService.approve(db, row, user_id, asset_type_id=asset_type_id)
                approved += 1
            except (ValueError, AssetLimitExceeded) as exc:
                db.rollback()
                failed.append({"name": name, "reason": str(exc)})
        return {"approved": approved, "failed": failed}


def _require_capacity(db: Session, connection: VmwareConnection, adding: int,
                      machines: int, hosts: int) -> None:
    """Refuse the whole sync before anything is written when the license does not
    cover what it would add - the operator's choice over filling the inventory
    until the guard stops it halfway."""
    if adding <= 0:
        return
    licensed, limit = entitlement()
    if not licensed:
        raise SyncBlocked("No valid license: the inventory cannot take new assets.")
    if limit is None:
        return
    room = remaining_capacity(db)
    used = int(db.query(func.count(Asset.id)).scalar() or 0)
    if room is not None and adding > room:
        parts = [f"{machines} virtual machine(s)"]
        if hosts:
            parts.append(f"{hosts} ESXi host(s)")
        raise SyncBlocked(
            f"The license covers {limit} assets and the inventory has {used}: "
            f"{room} more can be added, and this sync would add {adding} "
            f"({' and '.join(parts)}). Nothing was changed. Extend the license with "
            f"add-on packs (50 assets each), or narrow what this connection reads.")
