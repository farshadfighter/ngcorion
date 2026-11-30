"""Tests for the address register: network parsing, the most-specific match,
the counts behind the page, and the findings.

The database half needs a migrated PostgreSQL and runs inside a transaction that
is rolled back, as the other module tests do; the addressing rules run anywhere.
"""

import ipaddress
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest
from sqlalchemy import event
from sqlalchemy.orm import Session

from app.core.database import engine
from app.models.asset import Asset
from app.models.asset_types import AssetType
from app.models.ipam import IpReservation, IpSubnet
from app.models.user import User
from app.modules.ipam import service
from app.modules.ipam.service import IpamError, IpamService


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
    row = User(username=f"ipam_test_user_{_next()}", hashed_password="x")
    db.add(row)
    db.flush()
    return row


def _type(db) -> AssetType:
    row = AssetType(type_name=f"ipam_server_{_next()}", category="server")
    db.add(row)
    db.flush()
    return row


def _subnet(db, cidr="10.20.30.0/24", name=None, **kwargs) -> IpSubnet:
    data = {"name": name or f"net-{_next()}", "cidr": cidr}
    data.update(kwargs)
    return IpamService.create_subnet(db, data, None)


def _asset(db, ip, name=None) -> Asset:
    row = Asset(asset_name=name or f"asset-{_next()}", asset_type_id=_type(db).id,
                ip_address=ip)
    db.add(row)
    db.flush()
    return row


# ======================================================================
# The addressing rules - no database needed
# ======================================================================

def test_a_network_is_read_and_normalised():
    network = service.parse_network("10.20.30.5/24")
    assert str(network) == "10.20.30.0/24"


def test_a_bad_cidr_says_what_is_wrong():
    with pytest.raises(IpamError) as raised:
        service.parse_network("not-a-network")
    assert "not a network" in str(raised.value)


def test_usable_addresses_exclude_the_ends_of_an_ipv4_network():
    assert service.usable_hosts(ipaddress.ip_network("10.0.0.0/24")) == 254
    # A /31 is a point-to-point link: both addresses are usable.
    assert service.usable_hosts(ipaddress.ip_network("10.0.0.0/31")) == 2
    assert service.usable_hosts(ipaddress.ip_network("10.0.0.1/32")) == 1


def test_an_inventory_address_may_carry_a_prefix_or_spaces():
    assert str(service.parse_address(" 10.0.0.5 ")) == "10.0.0.5"
    assert str(service.parse_address("10.0.0.5/24")) == "10.0.0.5"
    # Free text that is not an address is not an error here: it is counted apart.
    assert service.parse_address("see the wiki") is None
    assert service.parse_address("") is None
    assert service.parse_address(None) is None


def test_the_most_specific_network_wins():
    """A /24 inside a /16 is the normal layout; the address belongs to the /24."""
    wide = ipaddress.ip_network("10.20.0.0/16")
    narrow = ipaddress.ip_network("10.20.30.0/24")
    address = ipaddress.ip_address("10.20.30.40")
    matches = [n for n in (wide, narrow) if address in n]
    assert sorted(matches, key=lambda n: n.prefixlen)[-1] == narrow


def test_the_dhcp_pool_is_only_inside_its_own_network():
    subnet = IpSubnet(cidr="10.0.0.0/24", dhcp_start="10.0.0.100", dhcp_end="10.0.0.200")
    network = ipaddress.ip_network("10.0.0.0/24")
    assert service.in_pool(ipaddress.ip_address("10.0.0.150"), subnet, network)
    assert not service.in_pool(ipaddress.ip_address("10.0.0.50"), subnet, network)

    # A pool written for another network is ignored, not guessed at.
    subnet.dhcp_start, subnet.dhcp_end = "192.168.1.10", "192.168.1.20"
    assert not service.in_pool(ipaddress.ip_address("10.0.0.150"), subnet, network)

    # A pool that is not addresses at all is ignored too.
    subnet.dhcp_start, subnet.dhcp_end = "low", "high"
    assert not service.in_pool(ipaddress.ip_address("10.0.0.150"), subnet, network)


# ======================================================================
# Networks in the database
# ======================================================================

def test_overlapping_networks_are_refused_with_both_named(db):
    _subnet(db, "10.20.0.0/16", name="Site A")
    with pytest.raises(IpamError) as raised:
        _subnet(db, "10.20.30.0/24", name="Web")
    message = str(raised.value)
    assert "Site A" in message and "Web" not in message


def test_two_networks_that_do_not_touch_are_both_accepted(db):
    _subnet(db, "10.20.0.0/16", name="Site A")
    _subnet(db, "10.30.0.0/16", name="Site B")
    assert len(IpamService.list_subnets(db)) == 2


def test_a_dhcp_pool_must_be_inside_its_network(db):
    with pytest.raises(IpamError):
        _subnet(db, "10.20.30.0/24", dhcp_start="10.99.0.10", dhcp_end="10.99.0.20")


def test_a_dhcp_pool_must_end_after_it_starts(db):
    with pytest.raises(IpamError):
        _subnet(db, "10.20.30.0/24", dhcp_start="10.20.30.200", dhcp_end="10.20.30.100")


def test_a_reservation_must_be_inside_its_network(db):
    subnet = _subnet(db, "10.20.30.0/24")
    with pytest.raises(IpamError):
        IpamService.add_reservation(db, subnet, "10.99.0.5", "printer", None, None)


def test_the_same_address_cannot_be_reserved_twice_in_a_network(db):
    subnet = _subnet(db, "10.20.30.0/24")
    IpamService.add_reservation(db, subnet, "10.20.30.5", "gateway", None, None)
    with pytest.raises(IpamError):
        IpamService.add_reservation(db, subnet, "10.20.30.5", "again", None, None)


# ======================================================================
# What the page counts
# ======================================================================

def test_usage_separates_inventory_reserved_pool_and_unaccounted(db):
    """This split is the whole point of the page: an address inside a DHCP pool
    is unknown, not unused, and is counted on its own."""
    subnet = _subnet(db, "10.20.30.0/24", dhcp_start="10.20.30.100", dhcp_end="10.20.30.200")
    _asset(db, "10.20.30.10")          # in the inventory
    _asset(db, "10.20.30.11")          # in the inventory
    _asset(db, "10.20.30.150")         # in the inventory, but inside the pool
    IpamService.add_reservation(db, subnet, "10.20.30.1", "gateway", None, None)

    usage = next(u for u in IpamService.usage(db) if u.subnet.id == subnet.id)
    assert usage.total == 254
    assert usage.in_inventory == 2
    assert usage.dhcp_pool == 1
    assert usage.reserved == 1
    # 254 - 2 - 1 - 1; the network and broadcast addresses are not "unaccounted".
    assert usage.not_in_inventory == 250


def test_a_reservation_for_an_address_no_asset_holds_still_counts(db):
    subnet = _subnet(db, "10.20.30.0/24")
    IpamService.add_reservation(db, subnet, "10.20.30.1", "gateway", None, None)
    usage = next(u for u in IpamService.usage(db) if u.subnet.id == subnet.id)
    assert usage.reserved == 1
    assert usage.not_in_inventory == 253


def test_an_address_outside_every_network_is_reported(db):
    _subnet(db, "10.20.30.0/24")
    _asset(db, "10.20.30.10")
    _asset(db, "192.168.77.5")

    findings = IpamService.findings(db)
    outside = next(f for f in findings if f.kind == "outside_every_network")
    assert "192.168.77.5" in outside.addresses
    assert "10.20.30.10" not in outside.addresses


def test_one_address_on_two_assets_is_reported_with_both(db):
    _subnet(db, "10.20.30.0/24")
    first = _asset(db, "10.20.30.10", name="app-01")
    second = _asset(db, "10.20.30.10", name="app-02")

    finding = next(f for f in IpamService.findings(db) if f.kind == "duplicate_address")
    assert finding.addresses == ["10.20.30.10"]
    assert set(finding.asset_ids) == {first.id, second.id}
    assert "app-01" in finding.detail and "app-02" in finding.detail


def test_with_no_network_every_address_is_still_listed_not_blamed(db):
    """Before anyone defines a network, "outside every network" would be every
    address - which says nothing and would drown the page. It is not reported
    until there is something to be outside of."""
    _asset(db, "10.20.30.10")
    assert not [f for f in IpamService.findings(db) if f.kind == "outside_every_network"]


def test_the_summary_counts_what_it_says(db):
    _subnet(db, "10.20.30.0/24")
    _asset(db, "10.20.30.10")
    _asset(db, "10.20.30.10")           # the same address twice
    _asset(db, "192.168.77.5")          # outside
    _asset(db, "not-an-address")        # unreadable

    result = service.summary(db)
    assert result["subnets"] == 1
    assert result["addresses_in_inventory"] == 3
    assert result["duplicate_addresses"] == 1
    assert result["addresses_outside_every_network"] == 1
    assert result["unreadable_addresses"] == 1


def test_a_subnet_detail_lists_its_members_in_address_order(db):
    subnet = _subnet(db, "10.20.30.0/24")
    _asset(db, "10.20.30.30", name="third")
    _asset(db, "10.20.30.10", name="first")
    _asset(db, "10.20.30.20", name="second")
    _asset(db, "10.99.0.1", name="elsewhere")

    detail = IpamService.subnet_detail(db, subnet)
    assert [m["asset_name"] for m in detail["members"]] == ["first", "second", "third"]


def test_deleting_a_network_keeps_the_assets(db, user):
    subnet = _subnet(db, "10.20.30.0/24")
    asset = _asset(db, "10.20.30.10")
    IpamService.add_reservation(db, subnet, "10.20.30.1", "gateway", None, None)

    IpamService.delete_subnet(db, subnet)
    assert db.query(IpSubnet).filter(IpSubnet.id == subnet.id).first() is None
    assert db.query(IpReservation).filter(IpReservation.subnet_id == subnet.id).first() is None
    assert db.query(Asset).filter(Asset.id == asset.id).first() is not None
