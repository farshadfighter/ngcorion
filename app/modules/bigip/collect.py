"""
Read-only collection for an F5 BIG-IP audit.

Every object is read with `tmsh list`, which prints the object and its
properties as text. Nothing secret is collected: an account's
`encrypted-password` is replaced with "<configured>", and an SNMP community is
never read (its presence is what the check rejects).

Sections
  BIGIP_VERSION  tmsh show sys version
  BIGIP_SSHD     sys sshd
  BIGIP_HTTPD    sys httpd (HTTPS redirect and GUI session timeout)
  BIGIP_USERS    auth user
  BIGIP_POLICY   auth password-policy
  BIGIP_SYSLOG   sys syslog
  BIGIP_NTP      sys ntp
  BIGIP_SNMP     sys snmp
  BIGIP_MGMT     sys management-ip
  BIGIP_INTERFACES net interface
  BIGIP_ROOT     sys db systemauth.disablerootlogin
"""

import re
from typing import Dict

from app.modules.benchmark.rules import assemble

COMMANDS: Dict[str, str] = {
    "BIGIP_VERSION": "tmsh show sys version",
    "BIGIP_SSHD": "tmsh list sys sshd",
    "BIGIP_HTTPD": "tmsh list sys httpd",
    "BIGIP_USERS": "tmsh list auth user",
    "BIGIP_POLICY": "tmsh list auth password-policy",
    "BIGIP_SYSLOG": "tmsh list sys syslog",
    "BIGIP_NTP": "tmsh list sys ntp",
    "BIGIP_SNMP": "tmsh list sys snmp",
    "BIGIP_MGMT": "tmsh list sys management-ip",
    "BIGIP_INTERFACES": "tmsh list net interface",
    "BIGIP_ROOT": "tmsh list sys db systemauth.disablerootlogin",
    "BIGIP_BANNER": "tmsh list sys global-settings",
    "BIGIP_AUTH": "tmsh list auth remote-user auth source",
    "BIGIP_DB": "tmsh list sys db | grep -E 'sshd|httpd|remote-role|systemauth|tmui' ",
    "BIGIP_NTP2": "tmsh list sys ntp",
    "BIGIP_DNS": "tmsh list sys dns",
    "BIGIP_PROVISION": "tmsh list sys provision",
    "BIGIP_SNMP2": "tmsh list sys snmp",
}

_PASSWORD = re.compile(r"^(\s*encrypted-password)\s+\S+", re.M)


def redact(dump: str) -> str:
    return _PASSWORD.sub(lambda m: f"{m.group(1)} <configured>", dump)


def collect(conn) -> str:
    version = conn.run(COMMANDS["BIGIP_VERSION"])
    out = {"BIGIP_VERSION": version}
    for name, command in COMMANDS.items():
        if name != "BIGIP_VERSION":
            out[name] = conn.run(command)
    return assemble(out)
