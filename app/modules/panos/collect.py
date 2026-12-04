"""
Read-only collection for a Palo Alto PAN-OS audit.

The CLI is put into `set` output format first, so each configuration slice is a
list of flat `set ...` lines the rules can read. Nothing secret is collected: an
administrator's password hash (`phash`) is replaced with "<configured>", and an
SNMP community is never read (its absence is the check).

Sections
  PANOS_VERSION   show system info (sw-version, model, hostname)
  PANOS_SSH       deviceconfig system ssh
  PANOS_MGMT      permitted-ip and management interface settings
  PANOS_USERS     mgt-config users
  PANOS_POLICY    password complexity and idle timeout
  PANOS_BANNER    login banner
  PANOS_SYSLOG    server profiles and log settings
  PANOS_SNMP      snmp
  PANOS_NTP       ntp servers
  PANOS_DNS       dns settings
  PANOS_RULES     security rules (the any/any check)
  PANOS_ZONES     zones and the management interface's zone
"""

import re
from typing import Dict

from app.modules.benchmark.rules import assemble

CONFIG = 'show config running | match "{}"'

COMMANDS: Dict[str, str] = {
    "PANOS_VERSION": "show system info",
    "PANOS_SSH": CONFIG.format("deviceconfig system ssh"),
    "PANOS_MGMT": CONFIG.format("permitted-ip"),
    "PANOS_USERS": CONFIG.format("mgt-config users"),
    "PANOS_POLICY": CONFIG.format("password-complexity"),
    "PANOS_BANNER": CONFIG.format("login-banner"),
    "PANOS_SYSLOG": CONFIG.format("server-profiles"),
    "PANOS_SNMP": CONFIG.format("snmp"),
    "PANOS_NTP": CONFIG.format("ntp-servers"),
    "PANOS_DNS": CONFIG.format("dns-setting"),
    "PANOS_RULES": CONFIG.format("rulebase security rules"),
    "PANOS_ZONES": CONFIG.format("zone"),
    "PANOS_ROLES": CONFIG.format("mgt-config users"),
    "PANOS_AUTH": CONFIG.format("authentication-profile"),
    "PANOS_PROFILES": CONFIG.format("profiles"),
    "PANOS_DECRYPT": CONFIG.format("decryption"),
    "PANOS_HA": CONFIG.format("high-availability"),
    "PANOS_UPDATES": CONFIG.format("deviceconfig system update-server"),
    "PANOS_LOGSET": CONFIG.format("log-settings"),
    "PANOS_SERVICE": CONFIG.format("deviceconfig system service"),
    "PANOS_CONTENT": CONFIG.format("content-id"),
}

# "set mgt-config users admin phash $1$..." -> the hash is never stored.
_PHASH = re.compile(r"^(set mgt-config users \S+ phash)\s+\S+", re.M)


def redact(dump: str) -> str:
    return _PHASH.sub(lambda m: f"{m.group(1)} <configured>", dump)


def collect(conn) -> str:
    conn.run("set cli config-output-format set")
    version = conn.run(COMMANDS["PANOS_VERSION"])
    out = {"PANOS_VERSION": version}
    for name, command in COMMANDS.items():
        if name != "PANOS_VERSION":
            out[name] = conn.run(command)
    return assemble(out)
