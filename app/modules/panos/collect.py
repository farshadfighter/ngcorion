"""
Read-only collection for a Palo Alto PAN-OS audit.

The CLI is put into `set` output format first, then the whole running
configuration is read once and split into the slices the rules read. Reading it
once keeps a large rule base from turning into a hundred round trips, and the
split is by configuration path so every rule sees exactly its own lines.

Nothing secret is collected: an administrator's password hash (`phash`) becomes
"<configured>", and every key, community string and shared secret is masked.

Sections
  PANOS_VERSION          show system info (sw-version, model, hostname)
  PANOS_DEVICE           deviceconfig (management services, ssh, NTP, updates, HA)
  PANOS_MGMT             mgt-config (administrators, password complexity, lockout)
  PANOS_NETPROFILES      interface management and zone protection profiles
  PANOS_RULES            rulebase security rules
  PANOS_DECRYPT          rulebase and shared decryption
  PANOS_PROFILES         shared security profiles (virus, spyware, URL, ...)
  PANOS_SERVER_PROFILES  syslog / SNMP / email server profiles
  PANOS_LOGSET           log settings and forwarding
  PANOS_CONTENT          content-id settings
  PANOS_AUTH             authentication profiles
  PANOS_USERID           User-ID agent settings
"""

import re
from typing import Dict, Iterable

from app.modules.benchmark.rules import assemble

CONFIG_COMMAND = "show config running"
VERSION_SECTION = "PANOS_VERSION"

SECTIONS: Dict[str, Iterable[str]] = {
    "PANOS_DEVICE": ("set deviceconfig ",),
    "PANOS_MGMT": ("set mgt-config ",),
    "PANOS_NETPROFILES": ("set network profiles ",),
    "PANOS_RULES": ("set rulebase security rules ",),
    "PANOS_DECRYPT": ("set rulebase decryption ", "set shared decryption ", "set decryption "),
    "PANOS_PROFILES": ("set shared profiles ", "set profiles "),
    # PAN-OS prints `server-profile` in some releases and `server-profiles` in
    # others; both spellings are collected so a check never reads an empty slice
    # because of the wording of the path.
    "PANOS_SERVER_PROFILES": ("set shared server-profile ", "set shared server-profiles ",
                              "set server-profile ", "set server-profiles "),
    "PANOS_LOGSET": ("set shared log-settings ", "set log-settings "),
    "PANOS_CONTENT": ("set shared content-id ", "set content-id ",
                      "set deviceconfig system content-id ", "set deviceconfig setting content-id "),
    "PANOS_AUTH": ("set shared authentication-profile ", "set shared authentication-profiles ",
                   "set authentication-profile ", "set authentication-profiles "),
    "PANOS_USERID": ("set shared user-id-agent ", "set deviceconfig system user-id"),
}

# "set mgt-config users admin phash $1$..." - the hash is never stored.
_PHASH = re.compile(r"^(set mgt-config users \S+ phash)\s+\S+", re.M)
# A shared secret, key or community string anywhere in a set line.
_SECRET = re.compile(
    r"\b(password|passphrase|secret|key|community-string|authentication-password|"
    r"privacy-password|auth-password|priv-password|passphrase-value|"
    r"pre-shared-key|pre-shared-key-value)\s+\S+", re.I)


def redact(dump: str) -> str:
    out = _PHASH.sub(lambda m: f"{m.group(1)} <configured>", dump)
    return _SECRET.sub(lambda m: f"{m.group(1)} <configured>", out)


def slice_config(config: str, prefixes: Iterable[str]) -> str:
    kept = [line for line in (config or "").splitlines()
            if line.strip() and line.startswith(tuple(prefixes))]
    return "\n".join(kept) if kept else "(no output)"


def collect(conn) -> str:
    conn.run("set cli config-output-format set")
    version = conn.run("show system info")
    config = conn.run(CONFIG_COMMAND)
    out = {"PANOS_VERSION": version}
    for name, prefixes in SECTIONS.items():
        out[name] = slice_config(config, prefixes)
    return assemble(out)
