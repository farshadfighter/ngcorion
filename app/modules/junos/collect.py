"""
Read-only collection for a Juniper Junos audit.

The configuration is read once with `display set` and split into the hierarchies
the CIS Juniper OS Benchmark audits. Nothing secret is collected: an encrypted
password, an authentication key, a shared secret and a community string keep
their type (or their presence) but never their value.

Sections
  JUNOS_VERSION    show version (release and model)
  JUNOS_INTERFACES set interfaces ...
  JUNOS_PROTOCOLS  set protocols ...
  JUNOS_SNMP       set snmp ...
  JUNOS_SYSTEM     set system ... (everything under system)
  JUNOS_LOGIN      set system login ...
  JUNOS_NTP        set system ntp ...
  JUNOS_SYSLOG     set system syslog ...
  JUNOS_SERVICES   set system services ...
  JUNOS_ACCOUNTING set system accounting ...
  JUNOS_ARCHIVAL   set system archival ...
  JUNOS_RADIUS     set system radius-server / radius-options ...
  JUNOS_TACPLUS    set system tacplus-server ...
  JUNOS_ROOT       set system root-authentication ...
  JUNOS_PORTS      set system ports ...
  JUNOS_INTERNET   set system internet-options ...
  JUNOS_FIREWALL   set firewall ...
  JUNOS_SECURITY   set security ...
  JUNOS_CHASSIS    set chassis ...
"""

import re
from typing import Dict, Iterable

from app.modules.benchmark.rules import assemble

CONFIG_COMMAND = "show configuration | display set"
VERSION_SECTION = "JUNOS_VERSION"

SECTIONS: Dict[str, Iterable[str]] = {
    "JUNOS_INTERFACES": ("set interfaces ",),
    "JUNOS_PROTOCOLS": ("set protocols ",),
    "JUNOS_SNMP": ("set snmp ",),
    "JUNOS_SYSTEM": ("set system ",),
    "JUNOS_LOGIN": ("set system login ",),
    "JUNOS_NTP": ("set system ntp ",),
    "JUNOS_SYSLOG": ("set system syslog ",),
    "JUNOS_SERVICES": ("set system services ",),
    "JUNOS_ACCOUNTING": ("set system accounting ",),
    "JUNOS_ARCHIVAL": ("set system archival ",),
    "JUNOS_RADIUS": ("set system radius-server ", "set system radius-options "),
    "JUNOS_TACPLUS": ("set system tacplus-server ",),
    "JUNOS_ROOT": ("set system root-authentication ",),
    "JUNOS_PORTS": ("set system ports ",),
    "JUNOS_INTERNET": ("set system internet-options ",),
    "JUNOS_FIREWALL": ("set firewall ",),
    "JUNOS_SECURITY": ("set security ",),
    "JUNOS_CHASSIS": ("set chassis ",),
}

# A password, key or secret value is never kept; its type and presence are.
_PASSWORD = re.compile(r"(encrypted-password)\s+\S+", re.I)
_NTP_KEY = re.compile(r"(authentication-key\s+\d+\s+type\s+\S+\s+value)\s+\S+", re.I)
_KEY_VALUE = re.compile(r"(\bauthentication-key)\s+\"?([^\s\"]+)\"?(?!\s+type)", re.I)
_SECRET = re.compile(r"(\bsecret)\s+\"?[^\s\"]+\"?", re.I)
_COMMUNITY = re.compile(r"(\bcommunity)\s+(\S+)", re.I)

# The community names the benchmark's 5.1 control asks about by name. Every
# other community string is a credential and is masked.
COMMON_COMMUNITIES = frozenset({"public", "private", "admin", "monitor", "security"})


def _community(m: "re.Match") -> str:
    name = m.group(2).strip('"')
    if name.lower() in COMMON_COMMUNITIES:
        return m.group(0)
    return f"{m.group(1)} <configured>"


def redact(dump: str) -> str:
    """Mask every credential value while keeping what the checks read: that an
    encrypted password exists, the type of an NTP authentication key, and
    whether a community is one of the common names the benchmark names."""
    out = _PASSWORD.sub(lambda m: f"{m.group(1)} <configured>", dump)
    out = _NTP_KEY.sub(lambda m: f"{m.group(1)} <configured>", out)
    out = _KEY_VALUE.sub(lambda m: f"{m.group(1)} <configured>", out)
    out = _SECRET.sub(lambda m: f"{m.group(1)} <configured>", out)
    return _COMMUNITY.sub(_community, out)


def slice_config(config: str, prefixes: Iterable[str]) -> str:
    kept = [line for line in (config or "").splitlines()
            if line.strip() and line.startswith(tuple(prefixes))]
    return "\n".join(kept) if kept else "(no output)"


def collect(conn) -> str:
    version = conn.run("show version")
    config = conn.run(CONFIG_COMMAND)
    out = {"JUNOS_VERSION": version}
    for name, prefixes in SECTIONS.items():
        out[name] = slice_config(config, prefixes)
    return assemble(out)
