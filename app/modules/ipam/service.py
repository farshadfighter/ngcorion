"""
Working out what is in the address space.

Three questions this answers, each from data that already exists:

* Which network does an address belong to? The **most specific** one when the
  site has nested ranges (a /24 inside a /16), which is the only answer that
  matches how the network is actually laid out.
* Which addresses in the inventory are in no network at all? Either a network is
  missing from the register or the address is wrong; both need a person.
* Which address is held by more than one asset? Two sources disagreeing is
  exactly the case nobody notices until something breaks.

The vocabulary matters. This module never says an address is "free": it says it
is **not in the inventory**, because NGCorion has no way to know what a DHCP
server has leased or what a person plugged in this morning. The screen uses the
same words.
"""
import ipaddress
import logging
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from sqlalchemy.orm import Session

from app.models.asset import Asset
from app.models.ipam import IpReservation, IpSubnet

logger = logging.getLogger(__name__)

# What an address in a network can be. The names are what the screen shows.
IN_INVENTORY = "in_inventory"      # an asset holds it
RESERVED = "reserved"              # a reservation row holds it (gateway, printer, ...)
DHCP_POOL = "dhcp_pool"            # inside the network's DHCP pool: unknown, not free
NOT_IN_INVENTORY = "not_in_inventory"   # nothing in the register holds it


class IpamError(ValueError):
    """Something the operator has to fix: a bad CIDR, an overlapping network."""


@dataclass
class SubnetUsage:
    subnet: IpSubnet
    network: ipaddress._BaseNetwork
    total: int                       # usable addresses
    in_inventory: int = 0
    reserved: int = 0
    dhcp_pool: int = 0
    not_in_inventory: int = 0

    @property
    def used_percent(self) -> int:
        """How much of the network is spoken for: the inventory and the
        reservations. The DHCP pool is reported apart, because how much of it is
        in use is not known here."""
        if not self.total:
            return 0
        return int(round((self.in_inventory + self.reserved) * 100 / self.total))


@dataclass
class Finding:
    """One thing a person should look at."""
    kind: str                        # duplicate_address | outside_every_network | overlaps_network
    detail: str
    addresses: List[str] = field(default_factory=list)
    asset_ids: List[int] = field(default_factory=list)


def parse_network(cidr: str) -> ipaddress._BaseNetwork:
    """A CIDR, with the obvious mistakes reported as a sentence."""
    try:
        return ipaddress.ip_network((cidr or "").strip(), strict=False)
    except ValueError as exc:
        raise IpamError(f"'{cidr}' is not a network: {exc}") from exc


def usable_hosts(network: ipaddress._BaseNetwork) -> int:
    """Addresses a device can take: the network and broadcast addresses excluded
    for IPv4 (/31 and /32 have none), every address for IPv6 except the prefix's
    own anycast address, which nothing assigns."""
    if network.version == 6:
        return max(network.num_addresses - 1, 0)
    if network.prefixlen >= 31:
        return network.num_addresses
    return max(network.num_addresses - 2, 0)


def in_pool(address: ipaddress._BaseAddress, subnet: IpSubnet,
            network: ipaddress._BaseNetwork) -> bool:
    """Whether the address sits in the network's DHCP pool, when it has one.

    A pool that is not a valid address, or not inside this network, is ignored
    rather than guessed at: a wrong pool would mark real devices "unknown".
    """
    if not subnet.dhcp_start or not subnet.dhcp_end:
        return False
    try:
        start = ipaddress.ip_address(subnet.dhcp_start.strip())
        end = ipaddress.ip_address(subnet.dhcp_end.strip())
    except ValueError:
        return False
    if start.version != network.version or end.version != network.version:
        return False
    if start not in network or end not in network:
        return False
    return int(start) <= int(address) <= int(end)


def parse_address(value: Optional[str]) -> Optional[ipaddress._BaseAddress]:
    """An address from any of the places that store one, or None.

    The inventory's address field is free text: "10.0.0.5", "10.0.0.5/24" and
    " 10.0.0.5 " all appear in the wild. Anything unparseable is not an error
    here - the address simply does not belong to a network, and the screen says
    so under "in no network" rather than dropping it silently.
    """
    text = (value or "").strip()
    if not text:
        return None
    if "/" in text:
        text = text.split("/", 1)[0].strip()
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


class IpamService:

    # ==========================================
    # Networks
    # ==========================================

    @staticmethod
    def list_subnets(db: Session) -> List[IpSubnet]:
        return db.query(IpSubnet).order_by(IpSubnet.cidr).all()

    @staticmethod
    def get_subnet(db: Session, subnet_id: int) -> Optional[IpSubnet]:
        return db.query(IpSubnet).filter(IpSubnet.id == subnet_id).first()

    @staticmethod
    def create_subnet(db: Session, data: dict, user_id: Optional[int]) -> IpSubnet:
        network = parse_network(data.get("cidr"))
        IpamService._check_overlap(db, network, exclude_id=None)
        subnet = IpSubnet(
            name=(data.get("name") or str(network)).strip()[:120],
            cidr=str(network),
            vlan=(data.get("vlan") or None),
            location_id=data.get("location_id"),
            gateway=(data.get("gateway") or None),
            description=(data.get("description") or None),
            dhcp_start=(data.get("dhcp_start") or None),
            dhcp_end=(data.get("dhcp_end") or None),
            created_by=user_id,
        )
        IpamService._check_pool(subnet, network)
        db.add(subnet)
        db.commit()
        db.refresh(subnet)
        return subnet

    @staticmethod
    def update_subnet(db: Session, subnet: IpSubnet, data: dict) -> IpSubnet:
        if data.get("cidr") is not None:
            network = parse_network(data["cidr"])
            IpamService._check_overlap(db, network, exclude_id=subnet.id)
            subnet.cidr = str(network)
        for attribute in ("name", "vlan", "gateway", "description", "dhcp_start", "dhcp_end"):
            if attribute in data:
                value = data[attribute]
                setattr(subnet, attribute,
                        (value or subnet.name) if attribute == "name" else (value or None))
        if "location_id" in data:
            subnet.location_id = data["location_id"]
        IpamService._check_pool(subnet, parse_network(subnet.cidr))
        db.commit()
        db.refresh(subnet)
        return subnet

    @staticmethod
    def delete_subnet(db: Session, subnet: IpSubnet) -> None:
        """The reservations go with it: they belong to the network. The assets
        themselves are untouched - they were never owned by it."""
        db.delete(subnet)
        db.commit()

    @staticmethod
    def _check_overlap(db: Session, network, exclude_id: Optional[int]) -> None:
        """Two networks that overlap make every count below a guess, so they are
        refused at the door with the pair named."""
        query = db.query(IpSubnet)
        if exclude_id is not None:
            query = query.filter(IpSubnet.id != exclude_id)
        for existing in query.all():
            try:
                other = ipaddress.ip_network(existing.cidr, strict=False)
            except ValueError:
                continue
            if other.version != network.version:
                continue
            if other.overlaps(network):
                raise IpamError(
                    f"{network} overlaps '{existing.name}' ({existing.cidr}). "
                    f"Two overlapping networks would make every count on this page ambiguous; "
                    f"remove it first, or record the wider range only once.")

    @staticmethod
    def _check_pool(subnet: IpSubnet, network) -> None:
        if not subnet.dhcp_start and not subnet.dhcp_end:
            return
        if not subnet.dhcp_start or not subnet.dhcp_end:
            raise IpamError("A DHCP pool needs both a start and an end address")
        start = parse_address(subnet.dhcp_start)
        end = parse_address(subnet.dhcp_end)
        if start is None or end is None:
            raise IpamError("The DHCP pool's start or end is not an address")
        if start.version != network.version or end.version != network.version:
            raise IpamError("The DHCP pool is not the same kind of address as the network")
        if start not in network or end not in network:
            raise IpamError(f"The DHCP pool must be inside {network}")
        if int(start) > int(end):
            raise IpamError("The DHCP pool ends before it starts")

    # ==========================================
    # Reservations
    # ==========================================

    @staticmethod
    def list_reservations(db: Session, subnet_id: Optional[int] = None) -> List[IpReservation]:
        query = db.query(IpReservation)
        if subnet_id is not None:
            query = query.filter(IpReservation.subnet_id == subnet_id)
        return query.order_by(IpReservation.ip_address).all()

    @staticmethod
    def add_reservation(db: Session, subnet: IpSubnet, address: str, label: str,
                        note: Optional[str], user_id: Optional[int]) -> IpReservation:
        network = parse_network(subnet.cidr)
        parsed = parse_address(address)
        if parsed is None:
            raise IpamError(f"'{address}' is not an address")
        if parsed not in network:
            raise IpamError(f"{parsed} is not inside {network}")
        if db.query(IpReservation).filter(IpReservation.subnet_id == subnet.id,
                                          IpReservation.ip_address == str(parsed)).first():
            raise IpamError(f"{parsed} is already reserved in this network")
        row = IpReservation(subnet_id=subnet.id, ip_address=str(parsed),
                            label=(label or "").strip()[:200] or str(parsed),
                            note=(note or None), created_by=user_id)
        db.add(row)
        db.commit()
        db.refresh(row)
        return row

    @staticmethod
    def delete_reservation(db: Session, row: IpReservation) -> None:
        db.delete(row)
        db.commit()

    # ==========================================
    # The picture
    # ==========================================

    @staticmethod
    def _inventory_addresses(db: Session) -> Dict[str, List[int]]:
        """address -> asset ids. One query for the whole inventory; the same
        address on two assets is kept, because that is exactly what the
        duplicate finding below is for."""
        found: Dict[str, List[int]] = defaultdict(list)
        for asset_id, ip in db.query(Asset.id, Asset.ip_address).all():
            parsed = parse_address(ip)
            if parsed is not None:
                found[str(parsed)].append(asset_id)
        return found

    @staticmethod
    def usage(db: Session) -> List[SubnetUsage]:
        """Every network, its size, and how much of it is spoken for."""
        subnets = IpamService.list_subnets(db)
        inventory = IpamService._inventory_addresses(db)
        reservations = defaultdict(set)
        for row in db.query(IpReservation.subnet_id, IpReservation.ip_address).all():
            reservations[row[0]].add(row[1])

        out: List[SubnetUsage] = []
        for subnet in subnets:
            network = parse_network(subnet.cidr)
            usage = SubnetUsage(subnet=subnet, network=network, total=usable_hosts(network))
            reserved_here = reservations.get(subnet.id, set())
            pool = 0
            for address_text, _asset_ids in inventory.items():
                address = parse_address(address_text)
                if address is None or address.version != network.version or address not in network:
                    continue
                if in_pool(address, subnet, network):
                    pool += 1
                elif address_text in reserved_here:
                    usage.reserved += 1
                else:
                    usage.in_inventory += 1
            # A reservation for an address no asset holds still speaks for it.
            usage.reserved += len(reserved_here - set(inventory))
            usage.dhcp_pool = pool
            usage.not_in_inventory = max(
                usage.total - usage.in_inventory - usage.reserved - usage.dhcp_pool, 0)
            out.append(usage)
        return out

    @staticmethod
    def findings(db: Session) -> List[Finding]:
        """The three things worth a person's attention, computed now."""
        out: List[Finding] = []
        subnets = IpamService.list_subnets(db)
        networks = []
        for subnet in subnets:
            try:
                networks.append((subnet, ipaddress.ip_network(subnet.cidr, strict=False)))
            except ValueError:
                continue

        inventory = IpamService._inventory_addresses(db)

        # 1. One address, more than one asset. Only the duplicated ids are
        # looked up by name: on a site with a thousand machines sending every id
        # in one IN would be a large query for a handful of names.
        duplicates = {address_text: asset_ids
                      for address_text, asset_ids in inventory.items() if len(asset_ids) > 1}
        names = {}
        if duplicates:
            wanted = [i for ids in duplicates.values() for i in ids]
            names = {asset_id: name for asset_id, name in
                     db.query(Asset.id, Asset.asset_name).filter(Asset.id.in_(wanted)).all()}
        for address_text, asset_ids in sorted(duplicates.items()):
            out.append(Finding(
                kind="duplicate_address",
                detail=f"{address_text} is recorded on {len(asset_ids)} assets: "
                       + ", ".join(sorted(names.get(i, f"#{i}") for i in asset_ids)),
                addresses=[address_text],
                asset_ids=sorted(asset_ids),
            ))

        # 2. An address no network covers.
        if networks:
            outside = []
            for address_text in inventory:
                address = parse_address(address_text)
                if address is None:
                    continue
                if not any(address.version == network.version and address in network
                           for _subnet, network in networks):
                    outside.append(address_text)
            if outside:
                outside.sort(key=lambda t: ipaddress.ip_address(t))
                out.append(Finding(
                    kind="outside_every_network",
                    detail=f"{len(outside)} address(es) in the inventory belong to no network in the register",
                    addresses=outside,
                ))

        # 3. Networks that overlap each other (only possible for rows written
        # before the overlap check, or restored from a backup).
        for i, (first, first_net) in enumerate(networks):
            for second, second_net in networks[i + 1:]:
                if first_net.version == second_net.version and first_net.overlaps(second_net):
                    out.append(Finding(
                        kind="overlaps_network",
                        detail=f"'{first.name}' ({first.cidr}) and '{second.name}' ({second.cidr}) overlap",
                        addresses=[first.cidr, second.cidr],
                    ))
        return out

    @staticmethod
    def subnet_detail(db: Session, subnet: IpSubnet, limit: int = 500) -> dict:
        """What is inside one network: the reserved addresses with their labels,
        and the assets that hold an address in it."""
        network = parse_network(subnet.cidr)
        reservations = IpamService.list_reservations(db, subnet.id)
        reserved = {row.ip_address: row for row in reservations}

        members = []
        # Only the four columns the page shows: an inventory of a few thousand
        # machines must not be loaded whole just to read an address out of it.
        rows = (
            db.query(Asset.id, Asset.asset_name, Asset.asset_type_id, Asset.ip_address)
            .filter(Asset.ip_address.isnot(None))
            .all()
        )
        for asset_id, asset_name, asset_type_id, raw_address in rows:
            address = parse_address(raw_address)
            if address is None or address.version != network.version or address not in network:
                continue
            reservation = reserved.get(str(address))
            members.append({
                "asset_id": asset_id,
                "asset_name": asset_name,
                "ip_address": str(address),
                "asset_type_id": asset_type_id,
                "state": RESERVED if reservation else IN_INVENTORY,
                "reservation_label": reservation.label if reservation else None,
                "in_dhcp_pool": in_pool(address, subnet, network),
            })
        members.sort(key=lambda m: ipaddress.ip_address(m["ip_address"]))
        return {
            "subnet": subnet,
            "network": network,
            "reservations": reservations,
            "members": members[:limit],
            "members_total": len(members),
        }


def summary(db: Session) -> dict:
    """The numbers at the top of the page, over the whole inventory."""
    subnets = IpamService.list_subnets(db)
    networks = []
    for subnet in subnets:
        try:
            networks.append(ipaddress.ip_network(subnet.cidr, strict=False))
        except ValueError:
            continue

    in_inventory = 0
    unreadable = 0
    per_address = defaultdict(int)
    outside = 0
    for asset_id, ip in db.query(Asset.id, Asset.ip_address).all():
        text = (ip or "").strip()
        if not text:
            continue
        address = parse_address(text)
        if address is None:
            unreadable += 1
            continue
        in_inventory += 1
        per_address[str(address)] += 1
        if networks and not any(address.version == n.version and address in n for n in networks):
            outside += 1

    return {
        "subnets": len(subnets),
        "addresses_in_inventory": in_inventory,
        "addresses_outside_every_network": outside,
        "duplicate_addresses": sum(1 for count in per_address.values() if count > 1),
        "unreadable_addresses": unreadable,
    }
