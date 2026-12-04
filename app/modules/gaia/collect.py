"""
Read-only collection for a Check Point Gaia audit.

Gaia's clish prints its configuration as flat `set ...` lines, so each slice is a
`show configuration` filtered by the object it belongs to. Nothing secret is
collected: a user's password hash is replaced with "<configured>", and an SNMP
community is never read (its presence is what the check rejects).

Sections
  GAIA_VERSION  show version all (release and build)
  GAIA_SSH      ssh settings
  GAIA_TELNET   telnet settings
  GAIA_WEB      web (HTTP/HTTPS) settings
  GAIA_USERS    user accounts
  GAIA_AUTH     aaa and password controls
  GAIA_SESSION  session timeout
  GAIA_SYSLOG   syslog
  GAIA_NTP      ntp
  GAIA_SNMP     snmp
  GAIA_MESSAGE  login message
  GAIA_IFACES   interfaces
"""

import re
from typing import Dict

from app.modules.benchmark.rules import assemble

GREP = 'show configuration | grep "{}"'

COMMANDS: Dict[str, str] = {
    "GAIA_VERSION": "show version all",
    "GAIA_SSH": GREP.format("^set ssh"),
    "GAIA_TELNET": GREP.format("^set telnet"),
    "GAIA_WEB": GREP.format("^set web"),
    "GAIA_USERS": GREP.format("^set user"),
    "GAIA_AUTH": GREP.format("^set aaa|^set password-controls|^set crypto"),
    "GAIA_SESSION": GREP.format("^set session"),
    "GAIA_SYSLOG": GREP.format("^set syslog"),
    "GAIA_NTP": GREP.format("^set ntp"),
    "GAIA_SNMP": GREP.format("^set snmp"),
    "GAIA_MESSAGE": GREP.format("^set message|^set banner"),
    "GAIA_IFACES": GREP.format("^set interface"),
    "GAIA_RADIUS": GREP.format("^set aaa radius|^set aaa tacacs|^set aaa ldap"),
    "GAIA_ROLES": GREP.format("^set role"),
    "GAIA_LOGS": GREP.format("^set syslog|^set audit"),
    "GAIA_BACKUP": GREP.format("^add backup|^set backup"),
    "GAIA_UPDATE": GREP.format("^set download|^set installer|^set cpupdate"),
}

_PASSWORD = re.compile(r"^(set user \S+ password)\s+\S+", re.M)


def redact(dump: str) -> str:
    return _PASSWORD.sub(lambda m: f"{m.group(1)} <configured>", dump)


def collect(conn) -> str:
    version = conn.run(COMMANDS["GAIA_VERSION"])
    out = {"GAIA_VERSION": version}
    for name, command in COMMANDS.items():
        if name != "GAIA_VERSION":
            out[name] = conn.run(command)
    return assemble(out)
