"""
Request and response shapes of the address register.
"""
from typing import List, Optional

from pydantic import BaseModel, Field


class SubnetIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    cidr: str = Field(min_length=1, max_length=64, description="e.g. 10.20.30.0/24")
    vlan: Optional[str] = Field(default=None, max_length=20)
    location_id: Optional[int] = None
    gateway: Optional[str] = Field(default=None, max_length=64)
    description: Optional[str] = None
    dhcp_start: Optional[str] = Field(default=None, max_length=64)
    dhcp_end: Optional[str] = Field(default=None, max_length=64)


class SubnetUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=1, max_length=120)
    cidr: Optional[str] = Field(default=None, min_length=1, max_length=64)
    vlan: Optional[str] = Field(default=None, max_length=20)
    location_id: Optional[int] = None
    gateway: Optional[str] = Field(default=None, max_length=64)
    description: Optional[str] = None
    dhcp_start: Optional[str] = Field(default=None, max_length=64)
    dhcp_end: Optional[str] = Field(default=None, max_length=64)


class SubnetOut(BaseModel):
    id: int
    name: str
    cidr: str
    vlan: Optional[str] = None
    location_id: Optional[int] = None
    gateway: Optional[str] = None
    description: Optional[str] = None
    dhcp_start: Optional[str] = None
    dhcp_end: Optional[str] = None

    # Derived, not stored: they change with the inventory, and storing them
    # would mean a number on the screen disagreeing with the assets.
    total: int = 0
    in_inventory: int = 0
    reserved: int = 0
    dhcp_pool: int = 0
    not_in_inventory: int = 0
    used_percent: int = 0

    model_config = {"from_attributes": True}


class ReservationIn(BaseModel):
    ip_address: str = Field(min_length=1, max_length=64)
    label: str = Field(min_length=1, max_length=200)
    note: Optional[str] = Field(default=None, max_length=500)


class ReservationOut(BaseModel):
    id: int
    subnet_id: int
    ip_address: str
    label: str
    note: Optional[str] = None

    model_config = {"from_attributes": True}


class MemberOut(BaseModel):
    asset_id: int
    asset_name: str
    ip_address: str
    state: str = Field(description="in_inventory or reserved")
    reservation_label: Optional[str] = None
    in_dhcp_pool: bool = False


class SubnetDetailOut(BaseModel):
    subnet: SubnetOut
    reservations: List[ReservationOut] = []
    members: List[MemberOut] = []
    members_total: int = 0


class FindingOut(BaseModel):
    kind: str = Field(description="duplicate_address | outside_every_network | overlaps_network")
    detail: str
    addresses: List[str] = []
    asset_ids: List[int] = []


class SummaryOut(BaseModel):
    """The numbers at the top of the page."""
    subnets: int
    addresses_in_inventory: int
    addresses_outside_every_network: int
    duplicate_addresses: int
    unreadable_addresses: int = Field(
        default=0,
        description="Inventory addresses that are not an address at all - a typo, a range, a name")
