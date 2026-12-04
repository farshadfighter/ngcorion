"""
Read-only collection for a Cisco IOS XR audit.

`show running-config <keyword>` prints only the block a rule needs, which keeps
the audit small on a router whose full configuration is large. Nothing secret is
kept: a username line keeps the account name and its secret type, never the
hash; a key-chain key-string, a TACACS+/RADIUS key and an SNMP authentication
secret are masked. An SNMP community string is masked too, except the two
defaults the benchmark names (public, private) which the checks have to see.

Sections follow the CIS Cisco IOS XR Benchmark v1.0.1: 1.x the local device and
its management surface, 2.x the routing protocol authentications, 3.x unicast
reverse-path forwarding.
"""

import re
from typing import Dict

from app.modules.benchmark.rules import assemble

COMMANDS: Dict[str, str] = {
    # 1.1 authentication
    "IOSXR_VERSION": "show version",
    "IOSXR_AAA": "show running-config aaa",
    "IOSXR_USERS": "show running-config username",
    # 1.2 the device name and SSH
    "IOSXR_HOSTNAME": "show running-config hostname",
    "IOSXR_SSH": "show running-config ssh",
    # 1.3 discovery and small servers
    "IOSXR_CDP": "show running-config cdp",
    "IOSXR_SMALL_SERVERS": 'show running-config | include "small-servers"',
    # 1.4 logging
    "IOSXR_LOGGING": "show running-config logging",
    "IOSXR_LOGGING_STATE": "show logging",
    "IOSXR_TIMESTAMPS": 'show running-config | include "timestamps"',
    # 1.5 SNMP
    "IOSXR_SNMP": "show running-config snmp-server",
    "IOSXR_SNMP_USER": "show snmp user",
    # 1.6 administrative access
    "IOSXR_TELNET": "show running-config telnet",
    "IOSXR_VTY": "show running-config vty-pool",
    "IOSXR_LINES": "show running-config line",
    # 1.7 banners
    "IOSXR_BANNER": "show running-config banner",
    # 1.8 local credentials
    "IOSXR_PWDENC": 'show running-config | include "password-policy|password encryption"',
    # 1.9 management plane
    "IOSXR_CONTROL": "show running-config control-plane",
    # 2 routing protocol authentication
    "IOSXR_KEYCHAIN": "show running-config key chain",
    "IOSXR_EIGRP": "show running-config router eigrp",
    "IOSXR_OSPF": "show running-config router ospf",
    "IOSXR_ISIS": "show running-config router isis",
    "IOSXR_RIP": "show running-config router rip",
    "IOSXR_NTP": "show running-config ntp",
    "IOSXR_VRRP": "show running-config router vrrp",
    "IOSXR_HSRP": "show running-config router hsrp",
    # 3 forwarding plane
    "IOSXR_URPF": 'show running-config | include "verify unicast"',
    # device inventory (not a CIS control)
    "IOSXR_INTERFACES": "show interfaces brief",
    "IOSXR_SESSIONS": "show users",
}

# Show commands that report a state rather than a configuration slice.
OPERATIONAL = frozenset({
    "IOSXR_VERSION", "IOSXR_LOGGING_STATE", "IOSXR_SNMP_USER", "IOSXR_INTERFACES",
    "IOSXR_SESSIONS",
})

CONFIG_COMMANDS: Dict[str, str] = {
    name: command for name, command in COMMANDS.items() if name not in OPERATIONAL
}

_SECRET = re.compile(r"^([ \t]*(?:username\s+\S+\s+)?secret)[ \t]+(\d+)[ \t]+\S+", re.M)
_COMMUNITY = re.compile(r"^(snmp-server\s+community)\s+(\S+)(.*)$", re.M)
_KEY_STRING = re.compile(r"^([ \t]*key-string[ \t]+\d+[ \t]+)\S+", re.M)
_SERVER_KEY = re.compile(r"^([ \t]*(?:tacacs|radius)-server[ \t]+host[ \t]+\S+[ \t]+)?([ \t]*key[ \t]+\d+[ \t]+)\S+", re.M)
_SNMP_SECRET = re.compile(r"\b(auth|priv)\s+(\w+)(\s+\d+)?\s+\S+", re.I)

DEFAULT_COMMUNITIES = ("public", "private")


def redact(dump: str) -> str:
    """Mask every secret while keeping what the checks need to see: the secret
    type, that a key exists, which hash an SNMPv3 user chose, and whether a
    community is one of the two defaults the benchmark names."""
    out = _SECRET.sub(lambda m: f"{m.group(1)} secret {m.group(2)} ***", dump)
    out = _COMMUNITY.sub(
        lambda m: f"{m.group(1)} "
                  f"{m.group(2) if m.group(2).lower() in DEFAULT_COMMUNITIES else '***'}"
                  f"{m.group(3)}", out)
    out = _KEY_STRING.sub(lambda m: f"{m.group(1)}***", out)
    out = _SERVER_KEY.sub(lambda m: f"{m.group(1) or ''}{m.group(2)}***", out)
    return _SNMP_SECRET.sub(
        lambda m: f"{m.group(1)} {m.group(2)}{m.group(3) or ''} ***", out)


def collect(conn) -> str:
    version = conn.run(COMMANDS["IOSXR_VERSION"])
    out = {"IOSXR_VERSION": version}
    for name, command in COMMANDS.items():
        if name != "IOSXR_VERSION":
            out[name] = conn.run(command)
    return assemble(out)
