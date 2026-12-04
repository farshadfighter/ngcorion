"""
Read-only collection for a Huawei VRP audit.

VRP prints its configuration in blocks; each slice is
`display current-configuration | include <keyword>`, which is enough for a rule
and keeps the audit small on a large configuration. Nothing secret is collected:
a `local-user` password line is replaced with "<configured>", and an SNMP
community is never read (its presence is what the check rejects).

Sections
  HUAWEI_VERSION  display version (VRP release and model)
  HUAWEI_SSH      stelnet / ssh settings
  HUAWEI_TELNET   telnet settings
  HUAWEI_HTTP     http settings
  HUAWEI_AAA      aaa and local-aaa-user policy
  HUAWEI_USERS    local-user accounts
  HUAWEI_SNMP     snmp-agent
  HUAWEI_LOG      info-center
  HUAWEI_NTP      ntp-service
  HUAWEI_HEADER   header login
  HUAWEI_VTY      user-interface
  HUAWEI_ACL      acl
  HUAWEI_LLDP     lldp / ndp
  HUAWEI_IFACES   interfaces
"""

import re
from typing import Dict

from app.modules.benchmark.rules import assemble

INC = 'display current-configuration | include {}'

COMMANDS: Dict[str, str] = {
    "HUAWEI_VERSION": "display version",
    "HUAWEI_SSH": INC.format("ssh|stelnet"),
    "HUAWEI_TELNET": INC.format("telnet"),
    "HUAWEI_HTTP": INC.format("http"),
    "HUAWEI_AAA": INC.format("aaa|password-policy|password complexity"),
    "HUAWEI_USERS": INC.format("local-user"),
    "HUAWEI_SNMP": INC.format("snmp-agent"),
    "HUAWEI_LOG": INC.format("info-center"),
    "HUAWEI_NTP": INC.format("ntp-service"),
    "HUAWEI_HEADER": INC.format("header"),
    "HUAWEI_VTY": INC.format("user-interface|idle-timeout|authentication-mode|protocol inbound"),
    "HUAWEI_ACL": INC.format("acl|traffic-filter"),
    "HUAWEI_LLDP": INC.format("lldp|ndp"),
    "HUAWEI_IFACES": INC.format("interface|shutdown"),
    "HUAWEI_RADIUS": INC.format("radius-server|hwtacacs-server|aaa"),
    "HUAWEI_BANNER": INC.format("header"),
    "HUAWEI_STP": INC.format("stp|bpdu"),
    "HUAWEI_NET": INC.format("http|ftp|tftp"),
    "HUAWEI_VTY2": INC.format("user-interface|protocol inbound"),
    "HUAWEI_CLOCK": INC.format("clock timezone"),
}

_PASSWORD = re.compile(r"^(local-user\s+\S+\s+password\s+\S+)\s+\S+", re.M)
_COMMUNITY = re.compile(r"^(snmp-agent\s+community\s+\S+\s+\S+)\s+\S+", re.M)


def redact(dump: str) -> str:
    """Keep that a password and a community are configured, never their values."""
    out = _PASSWORD.sub(lambda m: f"{m.group(1)} ***", dump)
    return _COMMUNITY.sub(lambda m: f"{m.group(1)} ***", out)


def collect(conn) -> str:
    version = conn.run(COMMANDS["HUAWEI_VERSION"])
    out = {"HUAWEI_VERSION": version}
    for name, command in COMMANDS.items():
        if name != "HUAWEI_VERSION":
            out[name] = conn.run(command)
    return assemble(out)
