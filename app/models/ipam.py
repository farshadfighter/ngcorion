"""
The address space: which networks exist, and what sits in them.

This is a record, not an allocator. NGCorion never hands out an address and
never claims one is free in the sense a DHCP server would; "not in the inventory"
is what it can honestly say, and every number here is derived from addresses
that some source actually reported (a person, a scan, vCenter or the agent).

Several networks are normal: a site has its own ranges, they can be nested (a
/16 with several /24s inside), and an address belongs to whichever of them is
the most specific.
"""
from datetime import datetime

from sqlalchemy import Column, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint

from app.core.database import Base


class IpSubnet(Base):
    """One network: a range, the VLAN and site it lives on, and what it is for."""

    __tablename__ = "ip_subnets"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(120), nullable=False)
    cidr = Column(String(64), nullable=False, unique=True, index=True,
                  comment="e.g. 10.20.30.0/24, 2001:db8::/64")
    vlan = Column(String(20), nullable=True, comment="VLAN id or label, as the site writes it")
    location_id = Column(Integer, ForeignKey("asset_locations.id", ondelete="SET NULL"),
                         nullable=True, index=True, comment="The site this network is at")
    gateway = Column(String(64), nullable=True)
    description = Column(Text, nullable=True)

    # A DHCP pool, when the site has one here. Addresses inside it are counted as
    # dynamic rather than free: NGCorion does not know which of them are in use,
    # and saying "free" would be a guess.
    dhcp_start = Column(String(64), nullable=True)
    dhcp_end = Column(String(64), nullable=True)

    created_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class IpReservation(Base):
    """An address inside a network that something other than an inventory asset
    holds: the gateway, a printer, a camera, the hypervisor's own management
    address. Without it every such address would read as "free", which is the
    one thing this page must not get wrong."""

    __tablename__ = "ip_reservations"
    __table_args__ = (
        UniqueConstraint("subnet_id", "ip_address", name="uq_ip_reservation"),
    )

    id = Column(Integer, primary_key=True, index=True)
    subnet_id = Column(Integer, ForeignKey("ip_subnets.id", ondelete="CASCADE"),
                       nullable=False, index=True)
    ip_address = Column(String(64), nullable=False, index=True)
    label = Column(String(200), nullable=False)
    note = Column(String(500), nullable=True)
    created_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
