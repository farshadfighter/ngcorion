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
    "NXOS_TACACS": "show running-config tacacs+",
    "NXOS_RADIUS": "show running-config radius",
    "NXOS_AAA": 'show running-config | include "^aaa"',
    "NXOS_USERS": 'show running-config | include "^username"',
    "NXOS_SSHKEYS": 'show running-config | include "sshkey"',
    # 1.2 administrative access
    "NXOS_LINES": 'show running-config | section "line "',
    "NXOS_LOGIN": "show login",
    "NXOS_SSH": 'show running-config security all | include "^ssh login-attempts"',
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
    "NXOS_L3": 'show running-config | include "^interface |ip address|ip unnumbered|no switchport|redirects|proxy-arp|directed-broadcast|source-route"',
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

# NX-OS can print cleartext, typed hashes and quoted values with spaces.
_VALUE = r'"[^"\r\n]*"|\S+'
_SECRET = rf'(?:{_VALUE})'
_USERNAME = re.compile(r"^([ \t]*username[ \t]+\S+)([^\r\n]*)", re.M | re.I)
_USER_SECRET = re.compile(rf"\b(password|secret|sshkey)[ \t]+(?:(?:[0-9]+|ssh-\S+|file)[ \t]+)?{_SECRET}", re.I)
_CREDENTIAL = re.compile(rf"\b(key-string|password|key)[ \t]+(?:[0-9]+[ \t]+)?{_SECRET}", re.I)
_SNMP_SECRET = re.compile(rf"\b(auth|priv)[ \t]+([\w-]+)[ \t]+{_SECRET}", re.I)


def _redact_line(line: str) -> str:
    directive = line.lstrip().lower()
    user = _USERNAME.match(line)
    if user:
        return user[1] + _USER_SECRET.sub(lambda m: f"{m[1]} ***", user[2])
    if directive.startswith("snmp-server community "):
        return re.sub(rf"^(\s*snmp-server community)[ \t]+{_SECRET}", r"\1 ***", line, flags=re.I)
    if directive.startswith("snmp-server user "):
        return _SNMP_SECRET.sub(lambda m: f"{m[1]} {m[2]} ***", line)
    if directive.startswith("snmp-server host "):
        return re.sub(rf"(\bversion[ \t]+[12]c?)[ \t]+{_SECRET}", r"\1 ***", line, flags=re.I)
    if directive.startswith("ntp authentication-key "):
        return re.sub(rf"(\bntp authentication-key[ \t]+\d+[ \t]+\S+)[ \t]+{_SECRET}", r"\1 ***", line, flags=re.I)
    if directive.startswith("ip ospf message-digest-key "):
        return re.sub(rf"(\bmd5)[ \t]+(?:[0-9]+[ \t]+)?{_SECRET}", r"\1 ***", line, flags=re.I)
    if directive.startswith(("tacacs-server ", "radius-server ", "password ", "neighbor ",
                             "key-string ", "authentication md5 ")):
        return _CREDENTIAL.sub(lambda m: f"{m[1]} ***", line)
    return line


def redact(dump: str) -> str:
    """Mask credential material without removing evidence such as per-user timers."""
    return "\n".join(_redact_line(line) for line in dump.split("\n"))


def collect(conn) -> str:
    return assemble({name: redact(conn.run(command)) for name, command in COMMANDS.items()})
