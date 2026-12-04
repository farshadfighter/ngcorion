"""
Read-only collection for an F5 BIG-IP audit.

Every object is read with `tmsh list`, which prints the object and its properties
as text. Nothing secret is collected: an account's `encrypted-password` is
replaced with "<configured>", and an SNMP community string is never stored.

Sections
  BIGIP_VERSION      tmsh show sys version
  BIGIP_HTTPD        sys httpd (GUI idle timeout, TLS protocol, allowed clients)
  BIGIP_REMOTE_USER  auth remote-user (external users' role, partition, terminal)
  BIGIP_AUTH_SOURCE  auth source (RADIUS / TACACS / LDAP)
  BIGIP_USERS        auth user
  BIGIP_POLICY       auth password-policy
  BIGIP_SSHD         sys sshd
  BIGIP_SYSLOG       sys syslog
  BIGIP_NTP          sys ntp
  BIGIP_SNMP         sys snmp
  BIGIP_GLOBAL       sys global-settings (pre-login banner)
  BIGIP_ROOT         sys db systemauth.disablerootlogin
  BIGIP_SELF         net self (port lockdown)
  BIGIP_PROVISION    sys provision (unused modules)
"""

import re
from typing import Dict

from app.modules.benchmark.rules import assemble

COMMANDS: Dict[str, str] = {
    "BIGIP_VERSION": "tmsh show sys version",
    "BIGIP_HTTPD": "tmsh list sys httpd",
    "BIGIP_REMOTE_USER": "tmsh list auth remote-user",
    "BIGIP_AUTH_SOURCE": "tmsh list auth source",
    "BIGIP_USERS": "tmsh list auth user",
    "BIGIP_POLICY": "tmsh list auth password-policy",
    "BIGIP_SSHD": "tmsh list sys sshd",
    "BIGIP_SYSLOG": "tmsh list sys syslog",
    "BIGIP_NTP": "tmsh list sys ntp",
    "BIGIP_SNMP": "tmsh list sys snmp",
    "BIGIP_GLOBAL": "tmsh list sys global-settings",
    "BIGIP_ROOT": "tmsh list sys db systemauth.disablerootlogin",
    "BIGIP_SELF": "tmsh list net self",
    "BIGIP_PROVISION": "tmsh list sys provision",
}

_PASSWORD = re.compile(r"^(\s*encrypted-password)\s+\S+", re.M)
_SECRET = re.compile(r"^(\s*(?:secret|community|community-name|authentication-password|"
                     r"privacy-password|shared-secret))\s+\S+", re.M | re.I)


def redact(dump: str) -> str:
    out = _PASSWORD.sub(lambda m: f"{m.group(1)} <configured>", dump)
    return _SECRET.sub(lambda m: f"{m.group(1)} <configured>", out)


def collect(conn) -> str:
    version = conn.run(COMMANDS["BIGIP_VERSION"])
    out = {"BIGIP_VERSION": version}
    for name, command in COMMANDS.items():
        if name != "BIGIP_VERSION":
            out[name] = conn.run(command)
    return assemble(out)
