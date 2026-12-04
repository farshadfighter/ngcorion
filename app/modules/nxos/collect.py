"""
Read-only collection for a Cisco NX-OS audit.

Commands run on the switch over SSH through netmiko; the audit account needs no
more than the network-operator role for these show commands (enable mode for the
running-config slices).

The running configuration is read in narrow slices rather than whole: a Nexus
configuration can be tens of thousands of lines, and each control in the CIS
Cisco NX-OS Benchmark only needs its own directives. Nothing secret is kept: a
username line keeps whether it has a password or an SSH key but never the value,
SNMP community strings and authentication hashes are masked, and a TACACS+ or
RADIUS key is never stored.

Sections follow the benchmark's own numbering (1.x accounts and management,
2.x control plane, 3.x routing and switching, 4.x backup).
"""

import re
from typing import Dict

from app.modules.benchmark.rules import assemble

COMMANDS: Dict[str, str] = {
    # 1.1 authentication
    "NXOS_VERSION": "show version",
    "NXOS_FEATURES": 'show running-config | include "^feature"',
    "NXOS_TACACS": 'show running-config | section "tacacs"',
    "NXOS_RADIUS": 'show running-config | section "radius"',
    "NXOS_AAA": 'show running-config | include "^aaa"',
    "NXOS_USERS": 'show running-config | include "^username"',
    "NXOS_SSHKEYS": 'show running-config | include "sshkey"',
    # 1.2 administrative access
    "NXOS_LINES": 'show running-config | section "line "',
    "NXOS_LOGIN": "show login",
    "NXOS_SSH": 'show running-config | include "^ssh"',
    "NXOS_TELNET": 'show running-config | include "telnet"',
    # 1.3 banners
    "NXOS_BANNER": 'show running-config | include "^banner"',
    # 1.4 local credentials
    "NXOS_PWSTRENGTH": "show password strength-check",
    "NXOS_ENCRYPT": "show encryption service stat",
    "NXOS_PASSLIFE": 'show running-config | include "passphrase"',
    "NXOS_PASSLEN": "show userpassphrase length",
    # 1.5 logging
    "NXOS_LOGGING": 'show running-config | include "^logging"',
    "NXOS_LOGGING_SERVER": "show logging server",
    "NXOS_AUTHPRIV": "show logging level authpriv",
    "NXOS_NETFLOW": "show running-config netflow",
    "NXOS_LOGGING_TS": "show logging timestamp",
    # 1.6 time
    "NXOS_NTP": 'show running-config | include "^ntp"',
    "NXOS_CLOCK": 'show running-config | include "^clock "',
    # 1.7 boot
    "NXOS_BOOT": "show boot",
    "NXOS_BOOT_ORDER": "show boot order",
    "NXOS_SSH_KEY": "show ssh key",
    # 1.8 FIPS
    "NXOS_FIPS": "show fips status",
    # 1.9 SNMP
    "NXOS_SNMP": 'show running-config | include "^snmp-server"',
    "NXOS_SNMP_TRAPS": "show snmp traps",
    "NXOS_SNMP_SRC": "show snmp source-interface",
    "NXOS_SNMP_GROUPS": "show snmp groups",
    # 1.10 management plane
    "NXOS_SRCINT": 'show running-config | include "source-interface"',
    "NXOS_MGMT": 'show running-config | section "mgmt"',
    # 2 control plane
    "NXOS_COPP": "show copp status",
    # 3.1 routing protocols
    "NXOS_EIGRP": "show running-config eigrp",
    "NXOS_BGP": "show running-config bgp",
    "NXOS_OSPF": "show running-config ospf",
    "NXOS_L3": 'show running-config | include "^interface |redirects|proxy-arp|directed-broadcast|source-route"',
    "NXOS_IP_INT": "show ip interface brief",
    "NXOS_ROUTING": 'show running-config | include "multicast"',
    "NXOS_HSRP": "show running-config hsrp",
    # 3.2 layer 3 hardening
    "NXOS_RAGUARD": "show ipv6 nd raguard policy",
    # 3.3 layer 2
    "NXOS_DHCP": "show running-config dhcp",
    "NXOS_STORM": 'show running-config | include "storm-control"',
    # 3.4 discovery
    "NXOS_LLDP": "show running-config lldp",
    "NXOS_CDP": 'show running-config | include "cdp"',
    # 3.5 fibre channel
    "NXOS_FCOE": "show interface fcoe",
    "NXOS_VSAN": "show vsan",
    # 4 configuration backup
    "NXOS_SCHEDULER": "show scheduler config",
    "NXOS_SCHEDULER_JOB": "show scheduler job",
    # device inventory (not a CIS control)
    "NXOS_INTERFACES": "show interface status",
}

# Show commands that report a state rather than a configuration slice. A
# hardening run backs up the configuration, so these are left out of it.
OPERATIONAL = frozenset({
    "NXOS_VERSION", "NXOS_LOGIN", "NXOS_PWSTRENGTH", "NXOS_ENCRYPT", "NXOS_PASSLEN",
    "NXOS_LOGGING_SERVER", "NXOS_AUTHPRIV", "NXOS_LOGGING_TS", "NXOS_BOOT", "NXOS_BOOT_ORDER",
    "NXOS_SSH_KEY", "NXOS_FIPS", "NXOS_SNMP_TRAPS", "NXOS_SNMP_SRC", "NXOS_SNMP_GROUPS",
    "NXOS_COPP", "NXOS_IP_INT", "NXOS_RAGUARD", "NXOS_FCOE", "NXOS_VSAN",
    "NXOS_SCHEDULER", "NXOS_SCHEDULER_JOB", "NXOS_INTERFACES",
})

CONFIG_COMMANDS: Dict[str, str] = {
    name: command for name, command in COMMANDS.items() if name not in OPERATIONAL
}

_USERNAME = re.compile(r"^(username\s+\S+)(.*)$", re.M)
_COMMUNITY = re.compile(r"^(snmp-server\s+community)\s+\S+(.*)$", re.M)
_SNMP_SECRET = re.compile(r"\b(auth|priv)\s+(\w+)\s+\S+", re.I)
_KEY = re.compile(r"\bkey\s+\d+\s+\S+", re.I)


def _user(m: "re.Match") -> str:
    """A username line keeps its name, whether it carries a password or an SSH
    key, and its role - never the hash."""
    rest = m.group(2)
    kept = []
    if re.search(r"\bpassword\b", rest, re.I):
        kept.append("password ***")
    if re.search(r"\bsshkey\b", rest, re.I):
        kept.append("sshkey ***")
    role = re.search(r"\brole\s+(\S+)", rest)
    if role:
        kept.append(f"role {role.group(1)}")
    return " ".join([m.group(1)] + kept)


def redact(dump: str) -> str:
    """Mask every secret while keeping what the checks need to see: that a
    password or key exists, that a community string exists, which hash
    algorithm an SNMPv3 user chose."""
    out = _USERNAME.sub(_user, dump)
    out = _COMMUNITY.sub(lambda m: f"{m.group(1)} ***{m.group(2)}", out)
    out = _SNMP_SECRET.sub(lambda m: f"{m.group(1)} {m.group(2)} ***", out)
    return _KEY.sub("key ***", out)


def collect(conn) -> str:
    version = conn.run(COMMANDS["NXOS_VERSION"])
    out = {"NXOS_VERSION": version}
    for name, command in COMMANDS.items():
        if name != "NXOS_VERSION":
            out[name] = conn.run(command)
    return assemble(out)
