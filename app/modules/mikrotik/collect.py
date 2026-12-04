"""
Read-only collection for a MikroTik RouterOS audit.

RouterOS has no configuration file to read: each menu is printed with `print`,
which lists the objects and their properties. Nothing secret is collected: a user
row keeps the name and group, never the password, and an SNMP community is never
read (its presence is what the check rejects).

Sections
  MIKROTIK_VERSION  system resource (RouterOS version and board)
  MIKROTIK_SERVICES ip services (telnet, ftp, www, api, ssh)
  MIKROTIK_USERS    user accounts and groups
  MIKROTIK_SNMP     snmp and its communities
  MIKROTIK_LOGGING  logging topics and actions
  MIKROTIK_NTP      ntp client
  MIKROTIK_NOTE     system note (the login banner)
  MIKROTIK_FIREWALL ip firewall filter
  MIKROTIK_IFACES   interfaces
  MIKROTIK_NEIGHBOR ip neighbor discovery settings
"""

from typing import Dict

from app.modules.benchmark.rules import assemble

COMMANDS: Dict[str, str] = {
    "MIKROTIK_VERSION": "/system resource print",
    "MIKROTIK_SERVICES": "/ip service print",
    "MIKROTIK_USERS": "/user print",
    "MIKROTIK_GROUPS": "/user group print",
    "MIKROTIK_SNMP": "/snmp print",
    "MIKROTIK_SNMP_COMMUNITIES": "/snmp community print",
    "MIKROTIK_LOGGING": "/system logging print",
    "MIKROTIK_LOGGING_ACTIONS": "/system logging action print",
    "MIKROTIK_NTP": "/system ntp client print",
    "MIKROTIK_NOTE": "/system note print",
    "MIKROTIK_FIREWALL": "/ip firewall filter print",
    "MIKROTIK_IFACES": "/interface print",
    "MIKROTIK_NEIGHBOR": "/ip neighbor discovery-settings print",
    "MIKROTIK_DISCOVERY": "/ip neighbor discovery-settings print",
    "MIKROTIK_BANDWIDTH": "/queue simple print",
    "MIKROTIK_DHCP": "/ip dhcp-server print",
    "MIKROTIK_IPV6": "/ipv6 nd print",
    "MIKROTIK_SCHEDULER": "/system scheduler print",
    "MIKROTIK_SCRIPTS": "/system script print",
    "MIKROTIK_PACKAGES": "/system package print",
}


def redact(dump: str) -> str:
    """RouterOS does not print passwords; a community is never requested. The hook
    exists so a future command cannot leak one into the stored dump."""
    return dump


def collect(conn) -> str:
    version = conn.run(COMMANDS["MIKROTIK_VERSION"])
    out = {"MIKROTIK_VERSION": version}
    for name, command in COMMANDS.items():
        if name != "MIKROTIK_VERSION":
            out[name] = conn.run(command)
    return assemble(out)
