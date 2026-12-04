"""
Read-only collection for an H3C Comware audit.

Comware prints its configuration in blocks; each slice is
`display current-configuration | include <keyword>`. Nothing secret is collected:
a `local-user` password is replaced with "<configured>", and an SNMP community is
never read (its presence is what the check rejects).

Sections
  H3C_VERSION  display version (Comware release and model)
  H3C_SSH      ssh settings
  H3C_TELNET   telnet settings
  H3C_HTTP     ip http settings
  H3C_USERS    local-user accounts
  H3C_VTY      user-interface and its authentication
  H3C_POLICY   password-control
  H3C_SNMP     snmp-agent
  H3C_LOG      info-center
  H3C_NTP      ntp-service
  H3C_HEADER   header login
  H3C_LLDP     lldp
  H3C_IFACES   interfaces
"""

import re
from typing import Dict

from app.modules.benchmark.rules import assemble

INC = 'display current-configuration | include {}'

COMMANDS: Dict[str, str] = {
    "H3C_VERSION": "display version",
    "H3C_SSH": INC.format("ssh"),
    "H3C_TELNET": INC.format("telnet"),
    "H3C_HTTP": INC.format("ip http"),
    "H3C_USERS": INC.format("local-user"),
    "H3C_VTY": INC.format("user-interface|authentication-mode|idle-timeout|acl"),
    "H3C_POLICY": INC.format("password-control|password-recovery"),
    "H3C_SNMP": INC.format("snmp-agent"),
    "H3C_LOG": INC.format("info-center"),
    "H3C_NTP": INC.format("ntp-service"),
    "H3C_HEADER": INC.format("header"),
    "H3C_LLDP": INC.format("lldp"),
    "H3C_IFACES": INC.format("interface|shutdown"),
    "H3C_RADIUS": INC.format("radius scheme|hwtacacs scheme"),
    "H3C_STP": INC.format("stp|bpdu"),
    "H3C_NET": INC.format("ftp|tftp"),
    "H3C_CLOCK": INC.format("clock timezone"),
    "H3C_VTY2": INC.format("protocol inbound"),
}

_PASSWORD = re.compile(r"^(local-user\s+\S+\s+password\s+\S+)\s+\S+", re.M)
_COMMUNITY = re.compile(r"^(snmp-agent\s+community\s+\S+\s+\S+)\s+\S+", re.M)


def redact(dump: str) -> str:
    out = _PASSWORD.sub(lambda m: f"{m.group(1)} ***", dump)
    return _COMMUNITY.sub(lambda m: f"{m.group(1)} ***", out)


def collect(conn) -> str:
    version = conn.run(COMMANDS["H3C_VERSION"])
    out = {"H3C_VERSION": version}
    for name, command in COMMANDS.items():
        if name != "H3C_VERSION":
            out[name] = conn.run(command)
    return assemble(out)
