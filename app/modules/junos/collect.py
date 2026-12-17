"""
Read-only collection for a Juniper Junos audit.

The configuration is read once with `display set` and split into the hierarchies
the CIS Juniper OS Benchmark audits. Credentials are redacted before evidence is assembled: an encrypted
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

ABSENT = "(hierarchy not configured)"
UNAVAILABLE = "COLLECTION_ERROR: Junos configuration could not be verified"
COMMON_COMMUNITIES = frozenset({"public", "private", "admin", "monitor", "security"})

_TOKEN = r'"(?:\\.|[^"\\])*"|[^\s"]+'
_COMMUNITY = re.compile(r'(^set snmp community )(' + _TOKEN + ')', re.I | re.M)
_CREDENTIAL = re.compile(
    r'(?<!\S)((?:authentication-key \d+ type \S+ value|'
    r'[\w-]+(?:password|secret)|[\w-]*(?:secret|authentication-key|privacy-key)|'
    r'(?:pic-console-authentication|diag-port-authentication) password|'
    r'pre-shared-key (?:ascii-text|hexadecimal)|ssh-(?:rsa|dsa|ed25519)|'
    r'ecdsa-sha2-nistp\d+|community-name|community-string|community-index)\s+)(?:' + _TOKEN + ')', re.I)
_ERROR = re.compile(
    r"(?im)^\s*(?:(?:error|fatal|CMD_ERROR|SSH_ERROR|COLLECTION_ERROR):|"
    r"(?:syntax error|unknown command|permission denied|access denied|authorization failed|"
    r"configuration check-out failed|commit failed)\b)"
)
_HIDDEN = re.compile(r"(?im)\b(?:ACCESS-DENIED|SECRET-DATA)\b|---\(more[^)]*\)---")
_RELEASE = re.compile(r"(?im)^Junos:\s*([^\s]+)|^JUNOS (?:Software Release|Base OS (?:boot|Software Suite))\s*\[([^\]]+)\]")


def release(text: str) -> str:
    match = _RELEASE.search(text)
    return (match.group(1) or match.group(2)) if match else ""


def rejected(text: str) -> bool:
    return bool(_ERROR.search(text or ""))


def redact(dump: str) -> str:
    """Keep the presence and type of credentials, never their values."""
    def community(match):
        name = match[2].strip('"').lower()
        return match[1] + (name if name in COMMON_COMMUNITIES else "<configured>")

    out = []
    for line in (dump or "").splitlines():
        if line.startswith(("set ", "deactivate ")):
            # Free text can contain arbitrary values and escaped quotes. Retain only presence.
            line = re.sub(r'(\s(?:description|message|announcement)\s+).*', r'\1<configured>', line)
            line = _COMMUNITY.sub(community, line)
            if line.startswith("set system archival "):
                line = re.sub(r'(\spassword\s+)(?:' + _TOKEN + ')', r'\1<configured>', line)
            line = _CREDENTIAL.sub(r"\1<configured>", line)
            line = re.sub(r'(://)[^/\s"@]+@', r'\1<configured>@', line)
        out.append(line)
    return "\n".join(out)


def read_config(conn) -> str:
    raw = conn.run(CONFIG_COMMAND) or ""
    if rejected(raw) or _HIDDEN.search(raw):
        raise ValueError(UNAVAILABLE)
    lines = [line.strip() for line in raw.splitlines() if line.strip()]
    if not any(line.startswith("set ") for line in lines) or any(
            not line.startswith(("set ", "deactivate ", "## Last commit:")) for line in lines):
        raise ValueError(UNAVAILABLE)
    # Compare complete CLI tokens: deactivating ge-0/0/1 must not affect ge-0/0/10.
    paths = [(line, re.findall(_TOKEN, line)) for line in lines]
    if any(len(tokens) < 2 or not re.fullmatch(r"(?:" + _TOKEN + r")(?:[ \t]+(?:" + _TOKEN + r"))*", line)
           for line, tokens in paths if not line.startswith("## Last commit:")):
        raise ValueError(UNAVAILABLE)
    inactive = {tuple(tokens[1:]) for _, tokens in paths if tokens[0] == "deactivate"}
    active = [(line, tokens[1:]) for line, tokens in paths if tokens[0] == "set" and not any(
        tuple(tokens[1:end]) in inactive for end in range(2, len(tokens) + 1))]
    if any((path[0] == "logical-systems" or
            any(token in {"apply-groups", "apply-groups-except"} for token in path))
           for _, path in active):
        raise ValueError("COLLECTION_ERROR: inherited or logical-system configuration requires review")
    return redact("\n".join(line for line, _ in active))


def slice_config(config: str, prefixes: Iterable[str]) -> str:
    return "\n".join(line for line in config.splitlines()
                      if line.startswith(tuple(prefixes))) or ABSENT


def collect(conn) -> str:
    version = conn.run("show version")
    out = {VERSION_SECTION: version if release(version or "") and not rejected(version)
           else "COLLECTION_ERROR: Junos version unavailable"}
    try:
        config = read_config(conn)
    except ValueError as exc:
        out.update(dict.fromkeys(SECTIONS, str(exc)))
    else:
        for name, prefixes in SECTIONS.items():
            out[name] = slice_config(config, prefixes)
        if re.search(r"(?m)^set routing-instances ", config):
            for name in ("JUNOS_PROTOCOLS", "JUNOS_INTERFACES"):
                out[name] = "COLLECTION_ERROR: routing-instance configuration requires review"
    return assemble(out)
