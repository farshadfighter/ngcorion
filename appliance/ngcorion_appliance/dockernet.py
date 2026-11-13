"""
The address range Docker uses inside the appliance.

Docker's own defaults are 172.17.0.0/16 (docker0) and 172.18.0.0/16 onwards (the NGCorion network
"app"). Those are ordinary company addresses: a device at 172.18.5.10 was unreachable from the
appliance, because the packets went to the internal bridge instead of the network. A discovery scan
then found no open port on it and a WinRM audit could not connect.

The appliance therefore gives Docker one block of its own, by default DEFAULT_BLOCK out of the
shared address space of RFC 6598 (100.64.0.0/10), which companies do not use for their own networks:

    first /24        docker0 ("bip")                                100.127.248.0/24
    the rest         networks Docker creates ("default-address-pools"), the first one being
                     NGCorion's "app"                               100.127.249.0/24, ...

The block is kept in SETTING_FILE and can be changed on the console (Internal Docker network) when
it still collides with a network of the site.

    ensure_daemon_config()   at every start, before Docker (ngcorion-docker-net.service)
    recreate_if_outside()    before NGCorion starts (ngcorion.service): an "app" network made before
                             the block was set (an appliance updated from 2.5.0 or earlier) is
                             removed with the containers, and made again inside the block
"""
import ipaddress
import json
from typing import List, Optional

from .system import COMPOSE, CommandFailed, System

DEFAULT_BLOCK = "100.127.248.0/21"
SETTING_FILE = "/etc/ngcorion/docker-network"
DAEMON_JSON = "/etc/docker/daemon.json"
APP_NETWORK = "app"
# At least 4 /24: docker0, NGCorion's network and room for Docker's own; at most a /16.
MIN_PREFIX, MAX_PREFIX = 16, 22


def validate_block(value: str, own_addresses: Optional[List[str]] = None) -> str:
    """The block as a network ("a.b.c.d/n"), or ValueError with a sentence for the operator."""
    try:
        net = ipaddress.ip_network(str(value).strip(), strict=True)
    except ValueError:
        raise ValueError("Write a network such as 100.127.248.0/21 (the address must be the first of the block).")
    if net.version != 4:
        raise ValueError("Docker's internal range must be IPv4.")
    if not MIN_PREFIX <= net.prefixlen <= MAX_PREFIX:
        raise ValueError(f"The block must be between /{MIN_PREFIX} and /{MAX_PREFIX} (at least four /24).")
    shared = ipaddress.ip_network("100.64.0.0/10")
    if not (net.is_private or net.subnet_of(shared)):
        raise ValueError("Use a private range (10/8, 172.16/12, 192.168/16) or 100.64.0.0/10, never public addresses.")
    if net.subnet_of(ipaddress.ip_network("127.0.0.0/8")) or net.is_link_local:
        raise ValueError("Loopback and link-local addresses cannot be used.")
    for addr in own_addresses or []:
        if ipaddress.ip_interface(addr).network.overlaps(net):
            raise ValueError(f"The block overlaps the appliance's own network ({addr}).")
    return str(net)


def plan(block: str) -> dict:
    """What Docker is told for a block: docker0's address and the pools of new networks."""
    net = ipaddress.ip_network(block)
    first = next(net.subnets(new_prefix=24))
    rest = sorted(net.address_exclude(first))
    return {
        "bip": f"{first.network_address + 1}/24",
        "default-address-pools": [{"base": str(n), "size": 24} for n in rest],
    }


def current_block(system: System) -> str:
    """The block set on this appliance (DEFAULT_BLOCK when none is)."""
    value = (system.read(SETTING_FILE) or "").strip()
    try:
        return validate_block(value) if value else DEFAULT_BLOCK
    except ValueError:
        return DEFAULT_BLOCK


def ensure_daemon_config(system: System, block: Optional[str] = None) -> bool:
    """Write the block into Docker's daemon.json, keeping any other setting there. True when the
    file changed (Docker must then be (re)started to use it)."""
    block = block or current_block(system)
    try:
        config = json.loads(system.read(DAEMON_JSON) or "{}")
        if not isinstance(config, dict):
            config = {}
    except ValueError:
        config = {}
    wanted = dict(config, **plan(block))
    if wanted == config:
        return False
    system.write(DAEMON_JSON, json.dumps(wanted, indent=2) + "\n")
    return True


def app_subnets(system: System) -> List[str]:
    """The subnets of NGCorion's Docker network now ([] when it does not exist)."""
    out = system.run(["docker", "network", "inspect", APP_NETWORK, "-f",
                      "{{range .IPAM.Config}}{{.Subnet}} {{end}}"], check=False)
    if out.returncode != 0:
        return []
    return [s for s in (out.stdout or "").split() if s]


def bridge_subnets(system: System) -> List[str]:
    """docker0's subnets now."""
    out = system.run(["docker", "network", "inspect", "bridge", "-f",
                      "{{range .IPAM.Config}}{{.Subnet}} {{end}}"], check=False)
    return [s for s in (out.stdout or "").split() if s] if out.returncode == 0 else []


def outside(subnets: List[str], block: str) -> List[str]:
    net = ipaddress.ip_network(block)
    bad = []
    for s in subnets:
        try:
            if not ipaddress.ip_network(s, strict=False).subnet_of(net):
                bad.append(s)
        except ValueError:
            bad.append(s)
    return bad


def recreate_if_outside(system: System) -> Optional[str]:
    """Before NGCorion starts: when its network lies outside the block, take the stack down (the
    containers and the network; data volumes stay) so that starting it makes the network again
    inside the block. Returns what was done, or None."""
    block = current_block(system)
    bad = outside(app_subnets(system), block)
    if not bad:
        return None
    system.run(COMPOSE + ["down", "--remove-orphans"], timeout=900)
    system.run(["docker", "network", "rm", APP_NETWORK], check=False)
    return f"NGCorion's Docker network was on {', '.join(bad)}; it is made again inside {block}."


def apply_block(system: System, block: str, say=print) -> None:
    """Console: use another block now. NGCorion stops for a minute or two."""
    block = validate_block(block, [cidr for _, cidr in system.addresses()])
    system.write(SETTING_FILE, block + "\n")
    ensure_daemon_config(system, block)
    say("Stopping NGCorion...")
    system.run(["systemctl", "stop", "ngcorion.service"], timeout=900)
    system.run(["docker", "network", "rm", APP_NETWORK], check=False)
    say("Restarting Docker with the new range...")
    system.run(["systemctl", "restart", "docker.service"], timeout=300)
    say("Starting NGCorion...")
    try:
        system.run(["systemctl", "start", "ngcorion.service"], timeout=1800)
    except CommandFailed as exc:
        raise CommandFailed(f"NGCorion did not start on the new range: {exc}")
