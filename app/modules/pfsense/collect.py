"""
Read-only collection for a pfSense firewall audit.

pfSense keeps its whole configuration in one XML file. The audit reads that file
once over SSH and splits it into the elements the CIS pfSense benchmark audits,
so each control reads only its own part. Nothing secret is kept: an account's
password hash, an SNMP community, a pre-shared key and a VPN secret are masked
before the dump is stored.

Sections
  PFSENSE_VERSION   the pfSense release (from /etc/version)
  PFSENSE_SYSTEM    system settings (hostname, DNS, banner, MOTD, time zone)
  PFSENSE_WEBGUI    webConfigurator settings (HTTPS, session timeout, protection)
  PFSENSE_SSH       SSH settings (enabled, banner)
  PFSENSE_USERS     local accounts (name, scope, disabled, password present)
  PFSENSE_AUTH      authentication servers (LDAP, RADIUS)
  PFSENSE_RULES     firewall rules and their logging
  PFSENSE_SNMP      the SNMP service settings and trap receivers
  PFSENSE_SYSLOG    remote syslog servers
  PFSENSE_DNS       DNS resolver settings (DNSSEC, rebind check)
  PFSENSE_VPN       OpenVPN servers (TLS, ciphers) and certificates
  PFSENSE_HA        high availability settings
  PFSENSE_BACKUP    AutoConfigBackup
  PFSENSE_PACKAGES  installed packages
"""

import re
from typing import Dict, Iterable, List
from xml.etree import ElementTree as ET

from app.modules.benchmark.rules import assemble

CONFIG_PATH = "/cf/conf/config.xml"
VERSION_COMMAND = "cat /etc/version 2>/dev/null || echo unknown"

COMMANDS: Dict[str, str] = {
    "PFSENSE_VERSION": VERSION_COMMAND,
    "PFSENSE_CONFIG": f"cat {CONFIG_PATH}",
    "PFSENSE_PACKAGES": "pkg info -q 2>/dev/null || echo none",
}

# Section -> the element path inside config.xml it carries. A path with one
# element is the element itself; a longer path is that element's children.
SECTION_PATHS: Dict[str, Iterable[str]] = {
    "PFSENSE_SYSTEM": ("system",),
    # Each of these is one child of <system>; slicing the child keeps a control
    # from reading a same-named element that belongs to another screen.
    "PFSENSE_WEBGUI": ("system", "webgui"),
    "PFSENSE_SSH": ("system", "ssh"),
    "PFSENSE_USERS": ("system",),
    "PFSENSE_AUTH": ("system",),
    "PFSENSE_RULES": ("filter",),
    "PFSENSE_SNMP": ("snmpd",),
    "PFSENSE_SYSLOG": ("syslog",),
    "PFSENSE_DNS": ("unbound",),
    "PFSENSE_VPN": ("openvpn",),
    "PFSENSE_HA": ("hasync",),
    "PFSENSE_BACKUP": ("system", "acb"),
}

_SECRET_TAGS = frozenset({
    "password", "passwordhash", "bcrypt_hash", "community", "prv", "tls_key",
    "tls-auth", "shared_key", "ipsecpsk", "pre-shared-key", "secret", "auth_pass",
    "priv_pass", "dnspass", "ldap_bindpw", "radius_secret", "acbpass",
    "private_key", "key", "ldap_bind_pw", "radius_secret",
})


def redact(dump: str) -> str:
    """Mask every credential value, keeping the element so a check can still see
    that one is configured."""
    def _mask(m: "re.Match") -> str:
        tag = m.group(1)
        if tag.lower() not in _SECRET_TAGS:
            return m.group(0)
        return f"<{tag}>***</{tag}>"
    return re.sub(r"(?is)<([A-Za-z0-9_.:-]+)(?:\s[^>]*)?>[^<]*</\1\s*>", _mask, dump)


def _parse(config: str) -> ET.Element | None:
    text = (config or "").strip()
    if not text.startswith("<"):
        return None
    if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
        return None
    try:
        return ET.fromstring(text)
    except ET.ParseError:
        return None


def _slice(root: ET.Element, path: Iterable[str]) -> str:
    node = root
    for name in path:
        found = node.find(name)
        if found is None:
            return "(no output)"
        node = found
    return ET.tostring(node, encoding="unicode")


def collect(conn) -> str:
    version = conn.run(VERSION_COMMAND)
    config = conn.run(f"cat {CONFIG_PATH}")
    packages = conn.run(COMMANDS["PFSENSE_PACKAGES"])
    out: Dict[str, str] = {"PFSENSE_VERSION": version, "PFSENSE_PACKAGES": packages}
    root = _parse(config)
    if root is None:
        out["PFSENSE_SYSTEM"] = config if config.startswith(("CMD_ERROR", "SSH_ERROR")) else "(no output)"
        for name in SECTION_PATHS:
            if name != "PFSENSE_SYSTEM":
                out[name] = "(no output)"
        return assemble(out)
    for name, path in SECTION_PATHS.items():
        out[name] = _slice(root, path)
    return assemble(out)


def sections_of(dump: str) -> List[str]:
    return [name for name in SECTION_PATHS if name in dump]
