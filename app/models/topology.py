"""
Topology Link Model

Physical/logical cabling between two assets. Nodes are Asset rows directly
(asset_inventory), and the external networks a site joins (TopologyCloud: the
Internet, MPLS, a WAN, a public cloud ...) - those are not assets, so they are
not inventory and do not count against the license. Node canvas
position is optional per-asset layout data (TopologyNodePosition, below),
kept separate from Asset itself since it's presentation state, not inventory
data.
"""
from sqlalchemy import Column, Integer, Float, String, DateTime, ForeignKey, Text
from sqlalchemy.orm import relationship
from datetime import datetime
from app.core.database import Base


class TopologyLink(Base):
    """A cable/link between two assets, with the specific ports it connects."""

    __tablename__ = "topology_links"

    id = Column(Integer, primary_key=True, index=True)
    source_asset_id = Column(
        Integer,
        ForeignKey("asset_inventory.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    destination_asset_id = Column(
        Integer,
        ForeignKey("asset_inventory.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    source_interface = Column(String(100), nullable=True)
    destination_interface = Column(String(100), nullable=True)
    link_type = Column(String(30), nullable=False, default="ethernet")  # ethernet | fiber | wireless | logical
    speed_mbps = Column(Integer, nullable=True)
    vlan = Column(String(20), nullable=True)
    subnet = Column(String(50), nullable=True)
    status = Column(String(20), nullable=False, default="active")  # active | planned | down
    # Drawn by hand, or found in the devices' own LLDP / CDP neighbour tables
    # (app/modules/noc/topology_discovery.py). last_seen_at: when the neighbour tables last showed
    # it (a hand-drawn link too, as confirmation); missing_since: a found link the devices no
    # longer report.
    origin = Column(String(10), nullable=False, default="manual")  # manual | lldp | cdp
    last_seen_at = Column(DateTime, nullable=True)
    missing_since = Column(DateTime, nullable=True)
    created_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, index=True)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    source_asset = relationship("Asset", foreign_keys=[source_asset_id])
    destination_asset = relationship("Asset", foreign_keys=[destination_asset_id])
    user = relationship("User", backref="topology_links")


class TopologyNodePosition(Base):
    """Where an asset's node was last dragged to on the Topology canvas.

    One row per asset, upserted on drag-stop (see TopologyService.save_position).
    An asset with no row here falls back to the grid layout on the frontend.
    """

    __tablename__ = "topology_node_positions"

    id = Column(Integer, primary_key=True, index=True)
    asset_id = Column(
        Integer,
        ForeignKey("asset_inventory.id", ondelete="CASCADE"),
        nullable=False,
        unique=True,
        index=True,
    )
    pos_x = Column(Float, nullable=False)
    pos_y = Column(Float, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    asset = relationship("Asset")


CLOUD_KINDS = ("internet", "mpls", "wan", "sdwan", "lte", "public_cloud", "partner")


class TopologyCloud(Base):
    """An external network on the Topology canvas: the Internet, an MPLS or WAN service, SD-WAN, an
    LTE/4G backup, a public cloud or a partner's network. Linked to the devices that connect to it
    (TopologyCloudLink); Architecture Validation reads it as a place in the network (Cisco SAFE)."""

    __tablename__ = "topology_clouds"

    id = Column(Integer, primary_key=True, index=True)
    kind = Column(String(20), nullable=False)               # CLOUD_KINDS
    label = Column(String(120), nullable=False)
    provider = Column(String(120), nullable=True)           # "Shatel", "AWS eu-central-1"
    notes = Column(Text, nullable=True)
    pos_x = Column(Float, nullable=True)
    pos_y = Column(Float, nullable=True)
    created_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class TopologyCloudLink(Base):
    """A connection of a device to an external network: its interface, the circuit and its speed."""

    __tablename__ = "topology_cloud_links"

    id = Column(Integer, primary_key=True, index=True)
    cloud_id = Column(Integer, ForeignKey("topology_clouds.id", ondelete="CASCADE"), nullable=False, index=True)
    asset_id = Column(Integer, ForeignKey("asset_inventory.id", ondelete="CASCADE"), nullable=False, index=True)
    interface = Column(String(100), nullable=True)
    circuit_id = Column(String(100), nullable=True)
    speed_mbps = Column(Integer, nullable=True)
    status = Column(String(20), nullable=False, default="active")   # active | planned | down
    created_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    cloud = relationship("TopologyCloud")
    asset = relationship("Asset")


class TopologyCompareIgnore(Base):
    """A difference between the drawn map and the discovered network that the organisation decided
    to ignore (app/modules/noc/topology_compare.py), by its key."""
    __tablename__ = "topology_compare_ignores"

    id = Column(Integer, primary_key=True)
    key = Column(String(300), nullable=False, unique=True, index=True)
    note = Column(Text, nullable=True)
    created_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
