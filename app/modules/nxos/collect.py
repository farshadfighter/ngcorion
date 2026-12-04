"""
Read-only collection for a Cisco NX-OS audit.

Commands run on the switch over SSH through netmiko; the audit account needs no
more than the network-operator role for these show commands (enable mode for the
running-config slices).

The running configuration is read in narrow slices rather than whole: a Nexus
configuration can be tens of thousands of lines, and each rule only needs its own
directives. Nothing secret is collected: a username line is kept as "username
<name>" only, and SNMP community strings are never read (their absence is what
the check judges).

Sections
  NXOS_VERSION     show version (release and platform)
  NXOS_SSH         ssh directives
  NXOS_TELNET      telnet directives
  NXOS_FEATURES    enabled features
  NXOS_AAA         aaa authentication / authorization / accounting
  NXOS_USERS       local user accounts
  NXOS_SNMP        snmp-server directives (community strings removed)
  NXOS_LOGGING     logging directives
  NXOS_NTP         ntp directives and status
  NXOS_HTTP        ip http directives
  NXOS_LINES       line console / line vty
  NXOS_BANNER      banner motd
  NXOS_CDP         cdp directives
  NXOS_ACL         access-list and access-group directives
  NXOS_COPP        control-plane / copp policy
  NXOS_BOOT        boot variables
  NXOS_SESSIONS    show users
  NXOS_INTERFACES  interface status (shutdown/notconnect)
"""

import re
from typing import Dict

from app.modules.benchmark.rules import assemble

COMMANDS: Dict[str, str] = {
    "NXOS_VERSION": "show version",
    "NXOS_SSH": 'show running-config | include "^ssh"',
    "NXOS_TELNET": 'show running-config | include "^telnet"',
    "NXOS_FEATURES": 'show running-config | include "^feature"',
    "NXOS_AAA": 'show running-config | include "^aaa"',
    "NXOS_USERS": 'show running-config | include "^username"',
    "NXOS_SNMP": 'show running-config | include "^snmp-server"',
    "NXOS_LOGGING": 'show running-config | include "^logging"',
    "NXOS_NTP": 'show running-config | include "^ntp"',
    "NXOS_HTTP": 'show running-config | include "^ip http"',
    "NXOS_LINES": 'show running-config | include "^line "',
    "NXOS_BANNER": 'show running-config | include "^banner"',
    "NXOS_CDP": 'show running-config | include "^no cdp|^cdp"',
    "NXOS_ACL": 'show running-config | include "^ip access-list|^ipv6 access-list|access-group"',
    "NXOS_COPP": 'show running-config | include "^control-plane|^policy-map|^class-map"',
    "NXOS_BOOT": "show boot",
    "NXOS_SESSIONS": "show users",
    "NXOS_INTERFACES": 'show interface status | include "notconnect|disabled|shutdown"',
    "NXOS_TACACS": 'show running-config | include "^tacacs-server|^radius-server|^aaa group"',
    "NXOS_PRIV": 'show running-config | include "^privilege"',
    "NXOS_PWDENC": 'show running-config | include "^service password-encryption"',
    "NXOS_VLAN": 'show running-config | include "^vlan "',
    "NXOS_PORT": 'show running-config | include "port-security|bpduguard|storm-control|switchport port-security"',
    "NXOS_MGMT": 'show running-config | include "^vrf context management|^interface mgmt"',
    "NXOS_TRAP": 'show running-config | include "^snmp-server host|^snmp-server enable traps"',
    "NXOS_CLOCK": 'show running-config | include "^clock "',
}

# "username admin password 5 $5$... role network-admin" - the hash is never stored.
_USERNAME = re.compile(r"^(username\s+\S+).*?(\brole\s+\S+)?\s*$", re.M)
_COMMUNITY = re.compile(r"^(snmp-server\s+community)\s+\S+(.*)$", re.M)


def redact(dump: str) -> str:
    """Keep a username's existence and role, never its password hash; keep that an
    SNMP community is configured, never its value."""
    def _user(m):
        role = f" role {m.group(2).split()[-1]}" if m.group(2) else ""
        return f"{m.group(1)}{role}"

    out = _USERNAME.sub(_user, dump)
    return _COMMUNITY.sub(lambda m: f"{m.group(1)} ***{m.group(2)}", out)


def collect(conn) -> str:
    version = conn.run(COMMANDS["NXOS_VERSION"])
    out = {"NXOS_VERSION": version}
    for name, command in COMMANDS.items():
        if name != "NXOS_VERSION":
            out[name] = conn.run(command)
    return assemble(out)
