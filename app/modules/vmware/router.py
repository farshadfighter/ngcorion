"""
VMware inventory sync endpoints.

Connections to a vCenter or an ESXi host, the sync that reads the virtual
machines from one, and the queue an operator approves them from.

A sync runs in the background (see app/modules/vmware/sync.py): reading a
thousand machines takes longer than a request should wait. `last_sync_status`
on the connection is the progress, so the screen can follow it whichever worker
the request lands on.
"""
import asyncio
import json
import logging
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.core.asset_entitlement import AssetLimitExceeded
from app.core.database import get_db
from app.core.dependencies import require_permission
from app.models import User
from app.models.asset import Asset
from app.models.vmware import VmwareConnection, VmwarePendingVm
from app.modules.vmware import sync as sync_jobs
from app.modules.vmware.schemas import (
    ApprovalIn,
    BulkApproveIn,
    BulkApproveOut,
    ConnectionIn,
    ConnectionOut,
    ConnectionTest,
    ConnectionUpdate,
    FacetCount,
    PendingCount,
    PendingVmOut,
    QueueFacets,
    RejectIn,
    SyncBlockedOut,
    SyncResult,
)
from app.modules.vmware.service import SyncBlocked, VmwareService
from app.modules.asset_scope.org_only import require_unlimited

logger = logging.getLogger(__name__)

router = APIRouter(
    dependencies=[Depends(require_unlimited)], prefix="/api/vmware", tags=["VMware"])


def _pending_counts(db: Session) -> dict:
    rows = (db.query(VmwarePendingVm.connection_id, VmwarePendingVm.status)
            .filter(VmwarePendingVm.status == "pending").all())
    counts = {}
    for connection_id, _ in rows:
        counts[connection_id] = counts.get(connection_id, 0) + 1
    return counts


def _connection_out(connection: VmwareConnection, pending: dict) -> ConnectionOut:
    out = ConnectionOut.model_validate(connection)
    out.pending_count = pending.get(connection.id, 0)
    out.syncing = sync_jobs.is_running(connection.id)
    # A sync that died with its process left the row saying "running". The lock
    # is the truth about whether anything is working on it now; saying where it
    # stopped is better than a spinner that never ends.
    if out.last_sync_status == "running" and not out.syncing:
        out.last_sync_status = "interrupted"
    return out


def _connection_or_404(db: Session, connection_id: int) -> VmwareConnection:
    connection = VmwareService.get_connection(db, connection_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="Connection not found")
    return connection


# ==========================================
# Connections
# ==========================================

@router.get("/connections", response_model=list[ConnectionOut])
def list_connections(db: Session = Depends(get_db),
                     current_user: User = Depends(require_permission("vmware", "read"))):
    pending = _pending_counts(db)
    return [_connection_out(c, pending) for c in VmwareService.list_connections(db)]


@router.post("/connections", response_model=ConnectionOut, status_code=201)
def create_connection(data: ConnectionIn, db: Session = Depends(get_db),
                      current_user: User = Depends(require_permission("vmware", "write"))):
    if not data.password:
        raise HTTPException(status_code=400, detail="A password is required")
    if db.query(VmwareConnection).filter(VmwareConnection.name == data.name.strip()).first():
        raise HTTPException(status_code=409, detail="A connection with this name already exists")
    try:
        connection = VmwareService.create_connection(db, data.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _connection_out(connection, {})


@router.put("/connections/{connection_id}", response_model=ConnectionOut)
def update_connection(connection_id: int, data: ConnectionUpdate,
                      db: Session = Depends(get_db),
                      current_user: User = Depends(require_permission("vmware", "write"))):
    connection = _connection_or_404(db, connection_id)
    duplicate = (db.query(VmwareConnection)
                 .filter(VmwareConnection.name == (data.name or "").strip(),
                         VmwareConnection.id != connection_id).first())
    if data.name and duplicate:
        raise HTTPException(status_code=409, detail="A connection with this name already exists")
    try:
        connection = VmwareService.update_connection(db, connection, data.model_dump(exclude_unset=True))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _connection_out(connection, _pending_counts(db))


@router.delete("/connections/{connection_id}", status_code=204)
def delete_connection(connection_id: int, db: Session = Depends(get_db),
                      current_user: User = Depends(require_permission("vmware", "delete"))):
    connection = _connection_or_404(db, connection_id)
    VmwareService.delete_connection(db, connection)


@router.post("/connections/{connection_id}/test", response_model=ConnectionTest)
async def test_connection(connection_id: int, db: Session = Depends(get_db),
                          current_user: User = Depends(require_permission("vmware", "write"))):
    """Sign in and read the server's version. Reads no inventory, writes nothing."""
    from app.modules.vmware import client

    connection = _connection_or_404(db, connection_id)
    try:
        info = await asyncio.to_thread(VmwareService.test, connection)
    except client.VmwareError as exc:
        return ConnectionTest(ok=False, reason=str(exc))
    except Exception as exc:  # noqa: BLE001
        return ConnectionTest(ok=False, reason=f"{type(exc).__name__}: {exc}")
    if info["fingerprint"] and connection.tls_fingerprint != info["fingerprint"]:
        connection.tls_fingerprint = info["fingerprint"]
        db.commit()
    return ConnectionTest(ok=True, product=info["product"], version=info["version"])


@router.post("/connections/{connection_id}/sync", response_model=SyncResult | SyncBlockedOut)
async def sync_now(connection_id: int, db: Session = Depends(get_db),
                   current_user: User = Depends(require_permission("vmware", "write"))):
    """Start a sync now and wait for it.

    Kept a request (rather than fire-and-forget) because a single connection's
    read is bounded and the operator asked for it: they get the numbers back,
    or the reason the license stopped it. The scheduled loop uses the same work
    in the background (app/modules/vmware/worker.py).
    """
    connection = _connection_or_404(db, connection_id)
    if sync_jobs.is_running(connection_id):
        raise HTTPException(status_code=409, detail="This connection is already syncing")
    try:
        result = await asyncio.to_thread(VmwareService.sync, db, connection, current_user.id)
    except SyncBlocked as exc:
        return SyncBlockedOut(reason=exc.reason)
    except Exception as exc:  # noqa: BLE001
        from app.modules.vmware import client
        if isinstance(exc, client.CertificateChanged):
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    db.refresh(connection)
    return SyncResult(connection_id=connection.id,
                      version=result.pop("version", None), **result)


@router.post("/connections/{connection_id}/trust-certificate", response_model=ConnectionOut)
def trust_certificate(connection_id: int, db: Session = Depends(get_db),
                      current_user: User = Depends(require_permission("vmware", "write"))):
    """Accept the certificate the server presents now, after an operator has
    confirmed a replacement (the fingerprint is shown on the screen)."""
    from app.modules.vmware import client

    connection = _connection_or_404(db, connection_id)
    observed = client.probe_fingerprint(connection.address, int(connection.port or 443))
    if not observed:
        raise HTTPException(status_code=502, detail="Could not read the server's certificate")
    connection.tls_fingerprint = observed
    db.commit()
    db.refresh(connection)
    return _connection_out(connection, _pending_counts(db))


@router.post("/sync-all")
async def sync_all(current_user: User = Depends(require_permission("vmware", "write"))):
    """Sync every enabled connection that is due, in the background."""
    started = await sync_jobs.start_due(limit=100)
    return {"started": started}


# ==========================================
# The approval queue
# ==========================================

def _queue_query(db: Session, status: str, connection_id: Optional[int],
                 cluster: Optional[str], datacenter: Optional[str],
                 folder: Optional[str], power_state: Optional[str],
                 q: Optional[str]):
    """The approval queue, narrowed by whatever the screen asked for.

    `folder` matches that folder and everything under it: at a site with a
    Production tree, picking "Production" has to mean its subfolders too, or the
    filter is useless.
    """
    query = db.query(VmwarePendingVm)
    if status != "all":
        query = query.filter(VmwarePendingVm.status == status)
    if connection_id:
        query = query.filter(VmwarePendingVm.connection_id == connection_id)
    if cluster:
        query = query.filter(VmwarePendingVm.cluster_name == cluster)
    if datacenter:
        query = query.filter(VmwarePendingVm.datacenter == datacenter)
    if folder:
        query = query.filter(or_(VmwarePendingVm.folder_path == folder,
                                 VmwarePendingVm.folder_path.like(f"{folder}/%")))
    if power_state:
        query = query.filter(VmwarePendingVm.power_state == power_state)
    if q:
        needle = f"%{q.strip()}%"
        query = query.filter(or_(VmwarePendingVm.name.ilike(needle),
                                 VmwarePendingVm.guest_hostname.ilike(needle),
                                 VmwarePendingVm.primary_ip.ilike(needle),
                                 VmwarePendingVm.host_name.ilike(needle),
                                 VmwarePendingVm.guest_os.ilike(needle)))
    return query


@router.get("/pending", response_model=list[PendingVmOut])
def list_pending(status: str = Query("pending", pattern="^(pending|gone|rejected|approved|all)$"),
                 connection_id: Optional[int] = None,
                 cluster: Optional[str] = Query(None, description="A cluster, exactly"),
                 datacenter: Optional[str] = None,
                 folder: Optional[str] = Query(None, description="A folder path, and everything under it"),
                 power_state: Optional[str] = Query(None, pattern="^(poweredOn|poweredOff|suspended)$"),
                 q: Optional[str] = Query(None, description="Name, hostname, address, host or guest OS"),
                 limit: int = Query(200, ge=1, le=1000),
                 offset: int = Query(0, ge=0),
                 db: Session = Depends(get_db),
                 current_user: User = Depends(require_permission("vmware", "read"))):
    query = _queue_query(db, status, connection_id, cluster, datacenter, folder, power_state, q)
    rows = (query.order_by(VmwarePendingVm.name)
            .offset(offset).limit(limit).all())

    names = {c.id: c.name for c in VmwareService.list_connections(db)}
    host_ids = {row.host_asset_id for row in rows if row.host_asset_id}
    host_names = {a.id: a.asset_name for a in
                  db.query(Asset).filter(Asset.id.in_(host_ids)).all()} if host_ids else {}

    out = []
    for row in rows:
        item = PendingVmOut.model_validate(row)
        item.connection_name = names.get(row.connection_id)
        item.host_asset_name = host_names.get(row.host_asset_id)
        item.data = json.loads(row.data) if row.data else None
        out.append(item)
    return out


@router.get("/pending/facets", response_model=QueueFacets)
def queue_facets(status: str = Query("pending", pattern="^(pending|gone|rejected|approved|all)$"),
                 connection_id: Optional[int] = None,
                 db: Session = Depends(get_db),
                 current_user: User = Depends(require_permission("vmware", "read"))):
    """The values the queue's filters can take, with their counts.

    Taken from the rows in the queue, so a filter never offers something that
    would come back empty - and a site with five hundred folders sees the ones
    it is actually deciding about.
    """
    base = db.query(VmwarePendingVm)
    if status != "all":
        base = base.filter(VmwarePendingVm.status == status)
    if connection_id:
        base = base.filter(VmwarePendingVm.connection_id == connection_id)

    def facets(column) -> list:
        rows = (base.with_entities(column, func.count(VmwarePendingVm.id))
                .filter(column.isnot(None), column != "")
                .group_by(column).order_by(func.count(VmwarePendingVm.id).desc())
                .limit(100).all())
        return [FacetCount(value=value, count=count) for value, count in rows]

    return QueueFacets(
        clusters=facets(VmwarePendingVm.cluster_name),
        datacenters=facets(VmwarePendingVm.datacenter),
        folders=facets(VmwarePendingVm.folder_path),
        power_states=facets(VmwarePendingVm.power_state),
    )


@router.get("/pending/count", response_model=PendingCount)
def pending_count(db: Session = Depends(get_db),
                  current_user: User = Depends(require_permission("vmware", "read"))):
    return PendingCount(
        pending=db.query(VmwarePendingVm).filter(VmwarePendingVm.status == "pending").count(),
        gone=db.query(VmwarePendingVm).filter(VmwarePendingVm.status == "gone").count())


def _pending_or_404(db: Session, row_id: int) -> VmwarePendingVm:
    row = db.query(VmwarePendingVm).filter(VmwarePendingVm.id == row_id).first()
    if row is None:
        raise HTTPException(status_code=404, detail="Not in the queue")
    return row


@router.post("/pending/{row_id}/approve")
def approve(row_id: int, data: ApprovalIn, db: Session = Depends(get_db),
            current_user: User = Depends(require_permission("vmware", "write"))):
    row = _pending_or_404(db, row_id)
    try:
        asset = VmwareService.approve(db, row, current_user.id,
                                      asset_type_id=data.asset_type_id,
                                      host_asset_id=data.host_asset_id)
    except AssetLimitExceeded as exc:
        raise HTTPException(status_code=403, detail=str(exc),
                            headers={"X-Asset-Limit": "true"}) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"asset_id": asset.id, "asset_name": asset.asset_name}


@router.post("/pending/{row_id}/reject")
def reject(row_id: int, data: RejectIn, db: Session = Depends(get_db),
           current_user: User = Depends(require_permission("vmware", "write"))):
    row = _pending_or_404(db, row_id)
    try:
        VmwareService.reject(db, row, current_user.id, data.note)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"rejected": row.name}


@router.post("/pending/bulk-approve", response_model=BulkApproveOut)
def bulk_approve(data: BulkApproveIn, db: Session = Depends(get_db),
                 current_user: User = Depends(require_permission("vmware", "write"))):
    rows = (db.query(VmwarePendingVm)
            .filter(VmwarePendingVm.id.in_(data.ids))
            .order_by(VmwarePendingVm.name).all())
    if not rows:
        raise HTTPException(status_code=404, detail="None of these are in the queue")
    result = VmwareService.bulk_approve(db, rows, current_user.id, data.asset_type_id)
    return BulkApproveOut(**result)
