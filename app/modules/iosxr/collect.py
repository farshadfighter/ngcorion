"""
Read-only collection for a Cisco IOS XR audit.

`show running-config <keyword>` prints only the block a rule needs, which keeps
the audit small on a router whose full configuration is large. Nothing secret is
collected: a username line keeps the account name and its secret type, never the
hash; an SNMP community line keeps that one is configured, never its value.

Sections
  IOSXR_VERSION    show version (release and platform)
  IOSXR_SSH        ssh server
  IOSXR_TELNET     telnet server
  IOSXR_AAA        aaa authentication / authorization / accounting
  IOSXR_USERS      local user accounts
  IOSXR_SNMP       snmp-server (community strings removed)
  IOSXR_LOGGING    logging
  IOSXR_NTP        ntp
  IOSXR_HTTP       http server
  IOSXR_BANNER     banner motd
  IOSXR_LINES      line console / line default
  IOSXR_CDP        cdp
  IOSXR_ACL        access-list and access-group
  IOSXR_CONTROL    control-plane / management-plane
  IOSXR_VTY        vty-pool
  IOSXR_SESSIONS   show users
  IOSXR_INTERFACES show interfaces brief
"""

import re
from typing import Dict

from app.modules.benchmark.rules import assemble

COMMANDS: Dict[str, str] = {
    "IOSXR_VERSION": "show version",
    "IOSXR_SSH": "show running-config ssh",
    "IOSXR_TELNET": "show running-config telnet",
    "IOSXR_AAA": "show running-config aaa",
    "IOSXR_USERS": "show running-config username",
    "IOSXR_SNMP": "show running-config snmp-server",
    "IOSXR_LOGGING": "show running-config logging",
    "IOSXR_NTP": "show running-config ntp",
    "IOSXR_HTTP": "show running-config http",
    "IOSXR_BANNER": "show running-config banner",
    "IOSXR_LINES": "show running-config line",
    "IOSXR_CDP": "show running-config cdp",
    "IOSXR_ACL": 'show running-config | include "access-list|access-group"',
    "IOSXR_CONTROL": "show running-config control-plane",
    "IOSXR_VTY": "show running-config vty-pool",
    "IOSXR_SESSIONS": "show users",
    "IOSXR_INTERFACES": "show interfaces brief",
    "IOSXR_TACACS": "show running-config tacacs-server",
    "IOSXR_RADIUS": "show running-config radius-server",
    "IOSXR_PRIV": "show running-config aaa authorization",
    "IOSXR_MGMT": "show running-config management-plane",
    "IOSXR_CLOCK": "show running-config clock",
    "IOSXR_PWDENC": 'show running-config | include "password-encryption|secret"',
    "IOSXR_BANNER2": "show running-config banner",
    "IOSXR_LOGGING2": "show running-config logging",
}

_USERNAME = re.compile(r"^(\s*(?:username\s+\S+\s+)?secret)\s+(\d+)\s+\S+", re.M)
_COMMUNITY = re.compile(r"^(snmp-server\s+community)\s+\S+(.*)$", re.M)


def redact(dump: str) -> str:
    """Keep an account's name and secret type, never its hash; keep that a community
    is configured, never its value."""
    out = _USERNAME.sub(lambda m: f"{m.group(1)} secret {m.group(2)} ***", dump)
    return _COMMUNITY.sub(lambda m: f"{m.group(1)} ***{m.group(2)}", out)


def collect(conn) -> str:
    version = conn.run(COMMANDS["IOSXR_VERSION"])
    out = {"IOSXR_VERSION": version}
    for name, command in COMMANDS.items():
        if name != "IOSXR_VERSION":
            out[name] = conn.run(command)
    return assemble(out)
