"""
The address register: which networks exist, what is inside them, and what does
not add up.

A record, not an allocator: NGCorion never hands out an address, and the page
says "not in the inventory" rather than "free" for exactly that reason.
"""
import logging
from typing import List

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.dependencies import require_permission
from app.models import User
from app.models.ipam import IpReservation, IpSubnet
from app.modules.ipam.schemas import (
    FindingOut,
    ReservationIn,
    ReservationOut,
    SubnetDetailOut,
    SubnetIn,
    SubnetOut,
    SubnetUpdate,
    SummaryOut,
)
from app.modules.ipam.service import IpamError, IpamService, summary
from app.modules.asset_scope.org_only import require_unlimited

logger = logging.getLogger(__name__)

router = APIRouter(
    dependencies=[Depends(require_unlimited)], prefix="/api/ipam", tags=["IPAM"])


def _subnet_or_404(db: Session, subnet_id: int) -> IpSubnet:
    subnet = IpamService.get_subnet(db, subnet_id)
    if subnet is None:
        raise HTTPException(status_code=404, detail="Network not found")
    return subnet


def _bad_request(exc: IpamError) -> HTTPException:
    """Every IpamError already reads as a sentence the operator can act on."""
    return HTTPException(status_code=400, detail=str(exc))


# ==========================================
# The picture
# ==========================================

@router.get("/summary", response_model=SummaryOut)
def get_summary(db: Session = Depends(get_db),
                current_user: User = Depends(require_permission("ipam", "read"))):
    return summary(db)


@router.get("/networks", response_model=List[SubnetOut])
def list_networks(db: Session = Depends(get_db),
                  current_user: User = Depends(require_permission("ipam", "read"))):
    """Every network with how much of it is spoken for."""
    out = []
    for usage in IpamService.usage(db):
        item = SubnetOut.model_validate(usage.subnet)
        item.total = usage.total
        item.in_inventory = usage.in_inventory
        item.reserved = usage.reserved
        item.dhcp_pool = usage.dhcp_pool
        item.not_in_inventory = usage.not_in_inventory
        item.used_percent = usage.used_percent
        out.append(item)
    return out


@router.get("/networks/{subnet_id}", response_model=SubnetDetailOut)
def get_network(subnet_id: int, db: Session = Depends(get_db),
                current_user: User = Depends(require_permission("ipam", "read"))):
    subnet = _subnet_or_404(db, subnet_id)
    detail = IpamService.subnet_detail(db, subnet)
    usage = next((u for u in IpamService.usage(db) if u.subnet.id == subnet.id), None)
    item = SubnetOut.model_validate(subnet)
    if usage is not None:
        item.total, item.in_inventory, item.reserved = usage.total, usage.in_inventory, usage.reserved
        item.dhcp_pool, item.not_in_inventory = usage.dhcp_pool, usage.not_in_inventory
        item.used_percent = usage.used_percent
    return SubnetDetailOut(
        subnet=item,
        reservations=[ReservationOut.model_validate(r) for r in detail["reservations"]],
        members=detail["members"],
        members_total=detail["members_total"],
    )


@router.get("/findings", response_model=List[FindingOut])
def get_findings(db: Session = Depends(get_db),
                 current_user: User = Depends(require_permission("ipam", "read"))):
    """What does not add up: one address on two assets, an address in no
    network, two networks that overlap."""
    return [FindingOut(**finding.__dict__) for finding in IpamService.findings(db)]


# ==========================================
# Networks
# ==========================================

@router.post("/networks", response_model=SubnetOut, status_code=201)
def create_network(data: SubnetIn, db: Session = Depends(get_db),
                   current_user: User = Depends(require_permission("ipam", "write"))):
    try:
        subnet = IpamService.create_subnet(db, data.model_dump(), current_user.id)
    except IpamError as exc:
        raise _bad_request(exc) from exc
    return SubnetOut.model_validate(subnet)


@router.put("/networks/{subnet_id}", response_model=SubnetOut)
def update_network(subnet_id: int, data: SubnetUpdate, db: Session = Depends(get_db),
                   current_user: User = Depends(require_permission("ipam", "write"))):
    subnet = _subnet_or_404(db, subnet_id)
    try:
        subnet = IpamService.update_subnet(db, subnet, data.model_dump(exclude_unset=True))
    except IpamError as exc:
        raise _bad_request(exc) from exc
    return SubnetOut.model_validate(subnet)


@router.delete("/networks/{subnet_id}", status_code=204)
def delete_network(subnet_id: int, db: Session = Depends(get_db),
                   current_user: User = Depends(require_permission("ipam", "delete"))):
    """The network and its reservations go. The assets are untouched: they were
    never owned by the network."""
    subnet = _subnet_or_404(db, subnet_id)
    IpamService.delete_subnet(db, subnet)


# ==========================================
# Reservations
# ==========================================

@router.post("/networks/{subnet_id}/reservations", response_model=ReservationOut, status_code=201)
def add_reservation(subnet_id: int, data: ReservationIn, db: Session = Depends(get_db),
                    current_user: User = Depends(require_permission("ipam", "write"))):
    """Record an address something outside the inventory holds: the gateway, a
    printer, a camera. Without it the page would read it as unaccounted for."""
    subnet = _subnet_or_404(db, subnet_id)
    try:
        row = IpamService.add_reservation(db, subnet, data.ip_address, data.label,
                                          data.note, current_user.id)
    except IpamError as exc:
        raise _bad_request(exc) from exc
    return ReservationOut.model_validate(row)


@router.delete("/reservations/{reservation_id}", status_code=204)
def delete_reservation(reservation_id: int, db: Session = Depends(get_db),
                       current_user: User = Depends(require_permission("ipam", "delete"))):
    row = db.query(IpReservation).filter(IpReservation.id == reservation_id).first()
    if row is None:
        raise HTTPException(status_code=404, detail="Reservation not found")
    IpamService.delete_reservation(db, row)
