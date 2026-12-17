"""
Read-only collection for a Cisco IOS XR audit.

`show running-config <keyword>` prints only the block a rule needs, which keeps
the audit small on a router whose full configuration is large. Nothing secret is
kept: a username line keeps the account name, never the hash; a key-chain key-string, a TACACS+/RADIUS key and an SNMP authentication
secret are masked. An SNMP community string is masked too, except the two
defaults the benchmark names (public, private) which the checks have to see.

Sections follow the CIS Cisco IOS XR Benchmark v1.0.1: 1.x the local device and
its management surface, 2.x the routing protocol authentications, 3.x unicast
reverse-path forwarding.
"""

import re
from typing import Dict

from app.modules.benchmark.rules import FAILURE_PREFIXES, assemble

COMMANDS: Dict[str, str] = {
    # 1.1 authentication
    "IOSXR_VERSION": "show version",
    "IOSXR_AAA": "show running-config aaa",
    "IOSXR_USERS": "show running-config username",
    # 1.2 the device name and SSH
    "IOSXR_HOSTNAME": "show running-config hostname",
    "IOSXR_SSH": "show running-config ssh",
    # 1.3 discovery and small servers
    "IOSXR_CDP": "show running-config cdp",
    "IOSXR_SMALL_SERVERS": 'show running-config | include "small-servers"',
    # 1.4 logging
    "IOSXR_LOGGING": "show running-config logging",
    "IOSXR_LOGGING_STATE": "show logging",
    "IOSXR_TIMESTAMPS": 'show running-config | include "timestamps"',
    # 1.5 SNMP
    "IOSXR_SNMP": "show running-config snmp-server",
    "IOSXR_SNMP_USER": "show snmp user",
    # 1.6 administrative access
    "IOSXR_TELNET": "show running-config telnet",
    "IOSXR_VTY": "show running-config vty-pool",
    "IOSXR_LINES": "show running-config line",
    # 1.7 banners
    "IOSXR_BANNER": "show running-config banner",
    # 1.8 local credentials
    "IOSXR_PWDENC": 'show running-config | include "password-policy|password encryption"',
    # 1.9 management plane
    "IOSXR_CONTROL": "show running-config control-plane",
    # 2 routing protocol authentication
    "IOSXR_KEYCHAIN": "show running-config key chain",
    "IOSXR_EIGRP": "show running-config router eigrp",
    "IOSXR_OSPF": "show running-config router ospf",
    "IOSXR_ISIS": "show running-config router isis",
    "IOSXR_RIP": "show running-config router rip",
    "IOSXR_BGP": "show running-config router bgp",
    "IOSXR_NTP": "show running-config ntp",
    "IOSXR_VRRP": "show running-config router vrrp",
    "IOSXR_HSRP": "show running-config router hsrp",
    # 3 forwarding plane
    "IOSXR_URPF": 'show running-config | include "verify unicast"',
    # device inventory (not a CIS control)
    "IOSXR_INTERFACES": "show interfaces brief",
    "IOSXR_SESSIONS": "show users",
}

# Show commands that report a state rather than a configuration slice.
OPERATIONAL = frozenset({
    "IOSXR_VERSION", "IOSXR_LOGGING_STATE", "IOSXR_SNMP_USER", "IOSXR_INTERFACES",
    "IOSXR_SESSIONS",
})

CONFIG_COMMANDS: Dict[str, str] = {
    name: command for name, command in COMMANDS.items() if name not in OPERATIONAL
}

DEFAULT_COMMUNITIES = ("public", "private")
ABSENT = "(configuration not present)"
_ABSENT_REPLY = re.compile(r"^% No such configuration item\(s\)\.?$", re.I | re.M)
_REJECTED = re.compile(
    r"^[ \t]*%[ \t]*(?:invalid|incomplete|ambiguous|authorization|access denied|"
    r"permission denied|not authorized|unknown|error|failed|unsupported|unrecognized|not supported)", re.I | re.M)
_VALUE = r'(?:"[^"\r\n]*"|\S+)'
# Match typed and untyped values. A key chain’s numeric `key 1` is not a value.
_TYPED = rf'(?:(?:\d+|password|clear|encrypted)[ \t]+)?{_VALUE}'
_CREDENTIAL = re.compile(
    rf'^([ \t]*(?:(?:username[ \t]+\S+|neighbor[ \t]+\S+)[ \t]+)?'
    rf'(?:secret|password|key-string|text-authentication))[ \t]+{_TYPED}', re.I)
_AAA_KEY = re.compile(
    rf'^([ \t]*(?:(?:tacacs|radius)-server\b.*?[ \t]+)?key)[ \t]+(?!\d+[ \t]*$){_TYPED}', re.I)
_COMMUNITY = re.compile(rf'^([ \t]*snmp-server community)[ \t]+({_VALUE})', re.I)
_SNMP_SECRET = re.compile(
    rf'\b((?:auth|priv)[ \t]+(?:aes(?:[ \t]+(?:128|192|256))?|[\w-]+))[ \t]+{_TYPED}', re.I)
_NTP_KEY = re.compile(rf'(^[ \t]*(?:ntp[ \t]+)?authentication-key[ \t]+\d+[ \t]+\S+)[ \t]+{_TYPED}', re.I)


def _redact_line(line: str) -> str:
    directive = line.lstrip().lower()
    line = _COMMUNITY.sub(lambda m: f"{m[1]} " + (
        m[2].strip('"') if m[2].strip('"').lower() in DEFAULT_COMMUNITIES else "***"), line)
    if directive.startswith("snmp-server user "):
        return _SNMP_SECRET.sub(r"\1 ***", line)
    if directive.startswith("snmp-server host "):
        return re.sub(rf"(\bversion[ \t]+[12]c?)[ \t]+{_VALUE}", r"\1 ***", line, flags=re.I)
    if re.match(r"^[ \t]*authentication[ \t]+(?!keychain[ \t])", line, re.I):
        return re.sub(r"^([ \t]*authentication)[ \t]+.*", r"\1 ***", line, flags=re.I)
    line = _CREDENTIAL.sub(r"\1 ***", line)
    line = _AAA_KEY.sub(r"\1 ***", line)
    return _NTP_KEY.sub(r"\1 ***", line)


def redact(dump: str) -> str:
    """Mask credential material before assembling evidence or backup slices."""
    return "\n".join(_redact_line(line) for line in dump.split("\n"))


def rejected(raw: str) -> bool:
    return bool(_REJECTED.search(raw) or any(line.lstrip().startswith(FAILURE_PREFIXES)
                                             for line in raw.splitlines()))


def read_section(conn, name: str) -> str:
    try:
        raw = conn.run(COMMANDS[name]) or ""
    except Exception:
        return "COLLECTION_ERROR: IOS XR command could not be read"
    if rejected(raw):
        return "COLLECTION_ERROR: IOS XR command failed"
    if name in CONFIG_COMMANDS and (_ABSENT_REPLY.search(raw) or raw.strip() == "(no output)"):
        return ABSENT
    return redact(raw)


def collect(conn) -> str:
    return assemble({name: read_section(conn, name) for name in COMMANDS})
