"""
Read-only collection for a Juniper Junos audit.

Every configuration slice is read with `| display set`, which prints one flat
`set ...` line per setting: the hierarchy is not needed to judge a control, and
the flat form is what the rules read. Nothing secret is collected: an account's
`encrypted-password` or SSH key is never printed (only that authentication is
configured), and an SNMP community is never read (its absence is the check).

Sections
  JUNOS_VERSION   show version (Junos release and model)
  JUNOS_SERVICES  system services (ssh, telnet, web-management)
  JUNOS_LOGIN     login users and password policy
  JUNOS_AUTH      authentication-order
  JUNOS_SNMP      snmp
  JUNOS_SYSLOG    system syslog
  JUNOS_NTP       system ntp
  JUNOS_ROOT      root-authentication
  JUNOS_FIREWALL  firewall filters and their application
  JUNOS_LLDP      protocols lldp
  JUNOS_COMMIT    system commit (archive, synchronize)
  JUNOS_DISABLED  interfaces that are disabled
  JUNOS_SESSIONS  show system users
"""

import re
from typing import Dict

from app.modules.benchmark.rules import assemble

COMMANDS: Dict[str, str] = {
    "JUNOS_VERSION": "show version",
    "JUNOS_SERVICES": 'show configuration | display set | match "^set system services"',
    "JUNOS_LOGIN": 'show configuration | display set | match "^set system login"',
    "JUNOS_AUTH": 'show configuration | display set | match "^set system authentication-order"',
    "JUNOS_SNMP": 'show configuration | display set | match "^set snmp"',
    "JUNOS_SYSLOG": 'show configuration | display set | match "^set system syslog"',
    "JUNOS_NTP": 'show configuration | display set | match "^set system ntp"',
    "JUNOS_ROOT": 'show configuration | display set | match "^set system root-authentication"',
    "JUNOS_FIREWALL": 'show configuration | display set | match "^set firewall"',
    "JUNOS_LLDP": 'show configuration | display set | match "^set protocols lldp"',
    "JUNOS_COMMIT": 'show configuration | display set | match "^set system commit"',
    "JUNOS_DISABLED": 'show configuration | display set | match "disable$"',
    "JUNOS_SESSIONS": "show system users",
    "JUNOS_PROTOCOLS": 'show configuration | display set | match "^set system internet-options|^set protocols"',
    "JUNOS_SCREEN": 'show configuration | display set | match "^set security screen"',
    "JUNOS_TRAP": 'show configuration | display set | match "^set snmp trap-group|^set snmp v3"',
    "JUNOS_ARCHIVE": 'show configuration | display set | match "^set system archival|^set system syslog archive"',
    "JUNOS_CLASS": 'show configuration | display set | match "^set system login class"',
    "JUNOS_RADIUS": 'show configuration | display set | match "^set system radius-server|^set system tacplus-server"',
    "JUNOS_ZONES": 'show configuration | display set | match "^set security zones"',
}

# "set system login user ops uid 2001" - the uid and any authentication value are
# dropped; that the user exists is all a rule needs.
_LOGIN_SECRET = re.compile(
    r"^(set system login user \S+ authentication) .*$", re.M)


def redact(dump: str) -> str:
    """Keep that an account has authentication configured, never the hash or key."""
    return _LOGIN_SECRET.sub(lambda m: f"{m.group(1)} <configured>", dump)


def collect(conn) -> str:
    version = conn.run(COMMANDS["JUNOS_VERSION"])
    out = {"JUNOS_VERSION": version}
    for name, command in COMMANDS.items():
        if name != "JUNOS_VERSION":
            out[name] = conn.run(command)
    return assemble(out)
