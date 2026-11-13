"""
The networks NGCorion's own container is attached to, and targets that fall inside them.

NGCorion runs in Docker. A device whose address lies in the container's own network (Docker's
default 172.18.0.0/16 for the "app" network, for example) can never be reached: the packets stay on
the internal bridge. A discovery scan of it then reports no open port and an audit cannot connect,
with nothing saying why. Callers check a target first and say so instead (conflict()).

The networks are read from the kernel's routing table of the container (/proc/net/route): the
directly attached ones, i.e. routes without a gateway. Nothing is configured; outside a container
(development) these are the host's own LANs, and a target there is reachable, so the check is only
made when NGCorion runs in a container.
"""
import ipaddress
import os
import socket
import struct
from typing import List, Optional

ROUTE_FILE = "/proc/net/route"
_IN_CONTAINER_MARKERS = ("/.dockerenv", "/run/.containerenv")

ADVICE = ("On the appliance, restart it once after "
          "updating to 2.5.1 (Docker then moves to 100.127.248.0/21), or choose another range on its "
          "console: Docker's internal address range. On another Docker host, set Docker's \"bip\" and "
          "\"default-address-pools\" to a range your network does not use.")


def in_container() -> bool:
    return any(os.path.exists(p) for p in _IN_CONTAINER_MARKERS) or bool(os.environ.get("NGCORION_APPLIANCE"))


def attached_networks(route_file: str = ROUTE_FILE) -> List[ipaddress.IPv4Network]:
    """The IPv4 networks directly attached to this machine (no gateway), loopback excluded."""
    nets = []
    try:
        with open(route_file) as fh:
            lines = fh.read().splitlines()[1:]
    except OSError:
        return []
    for line in lines:
        fields = line.split()
        if len(fields) < 8:
            continue
        try:
            dest, gateway, mask = (int(fields[1], 16), int(fields[2], 16), int(fields[7], 16))
        except ValueError:
            continue
        if gateway or not mask or not dest:
            continue                                # a route via a router, or the default route
        address = socket.inet_ntoa(struct.pack("<I", dest))
        netmask = socket.inet_ntoa(struct.pack("<I", mask))
        try:
            net = ipaddress.ip_network(f"{address}/{netmask}", strict=False)
        except ValueError:
            continue
        if not net.is_loopback and net not in nets:
            nets.append(net)
    return nets


def _target_networks(target: str) -> List[ipaddress.IPv4Network]:
    """A single address, a CIDR or a range ("a.b.c.d-e" or "a.b.c.d-a.b.c.e") as networks."""
    target = (target or "").strip()
    try:
        if "-" in target:
            start, end = target.split("-", 1)
            first = ipaddress.IPv4Address(start)
            last = ipaddress.IPv4Address(end if "." in end else start.rsplit(".", 1)[0] + "." + end)
            return list(ipaddress.summarize_address_range(first, last)) if first <= last else []
        net = ipaddress.ip_network(target, strict=False)
        return [net] if net.version == 4 else []
    except ValueError:
        return []


def conflict(target: str, networks: Optional[List[ipaddress.IPv4Network]] = None) -> Optional[str]:
    """The internal network (as text) that `target` overlaps, or None. Only inside a container,
    unless the networks are given."""
    if networks is None:
        if not in_container():
            return None
        networks = attached_networks()
    for net in _target_networks(target):
        for own in networks:
            if own.overlaps(net):
                return str(own)
    return None


class InternalNetworkConflict(ConnectionError, ValueError):
    """The target lies in NGCorion's own internal network; its text is for the user. Also a
    ValueError, so the routers that answer a ValueError with its text (400) say it as it is."""


def check(target: str) -> None:
    """Raise InternalNetworkConflict when `target` cannot be reached for that reason."""
    network = conflict(target)
    if network:
        raise InternalNetworkConflict(message(target, network))


def message(target: str, network: str) -> str:
    return (f"{target} is inside NGCorion's own internal Docker network ({network}), so it cannot be "
            f"reached. {ADVICE}")
