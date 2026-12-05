"""
Cisco IOS XR audit rules after the CIS Cisco IOS XR Benchmark v1.0.1.

One rule per control, numbered the way the benchmark numbers it: 1.x the local
device (authentication, the device name and SSH, discovery, logging, SNMP,
administrative access, banners, local credentials, the management plane), 2.x
routing protocol authentication, 3.x unicast reverse-path forwarding.

A rule reads a configuration block or a show command. A command the router
rejected is reported as not evaluated, never as compliant. The benchmark marks
28 controls automated and 19 manual; the manual ones are reported for review
with the evidence the audit collected.

Three readings are this module's own and are stated where they apply:
  * 1.1.1.1, 1.1.1.2 and the 2.1/2.3/2.4 authentication controls say the device
    must be protected where the feature is used. A router that does not run that
    protocol (or does not use that AAA server family) passes; one that runs it
    must authenticate.
  * 1.4.1 asks whether syslog is enabled, so it reads `show logging`, not the
    configuration - an enabled logger with no trap destination is still enabled.
  * 1.6.3 passes when exec-timeout is absent, because the benchmark says the
    default of 10 minutes applies then.
"""

import re
from typing import Callable, List

from app.modules.benchmark.rules import BenchmarkRule, section
from app.modules.netcli import parse as P

BENCHMARK = "CIS Cisco IOS XR 7.x Benchmark v1.0.1"
JSON_SECTIONS: frozenset = frozenset()


def _rule(rules: List[BenchmarkRule], sec: str, title: str, severity: str,
          check: Callable[[str], bool], evidence: Callable[[str], str], remediation: str,
          sections: List[str], level: str = "L1", manual: bool = False,
          source: str = "CIS") -> None:
    rules.append(BenchmarkRule(
        id=f"IOSXR-{sec}", section=sec, title=title, severity=severity, level=level,
        check_fn=check, evidence_fn=evidence, remediation=remediation, description=title,
        manual=manual, data_sections=list(sections), source=source))


def _show(name: str, limit: int = 220) -> Callable[[str], str]:
    def evidence(dump: str) -> str:
        return P.text(dump, name).strip()[:limit] or "(nothing configured)"
    return evidence


def _release(dump: str) -> str:
    return P.first_value(dump, "IOSXR_VERSION", r"IOS XR Software,?\s+Version\s+(\S+)") or ""


def _version_ok(dump: str) -> bool:
    m = re.match(r"(\d+)\.(\d+)", _release(dump))
    return bool(m) and int(m.group(1)) >= 7


def _blocks(text: str, header: str) -> List[List[str]]:
    """Split an indented IOS XR configuration block into one list per header line
    (the header itself is the first element)."""
    out, current = [], None
    for line in text.splitlines():
        if not line.strip() or line.strip() == "!":
            continue
        indent = len(line) - len(line.lstrip())
        if indent == 0:
            if current is not None:
                out.append(current)
            current = [line.strip()]
        elif current is not None:
            current.append(line.strip())
    if current is not None:
        out.append(current)
    return [b for b in out if b[0].lower().startswith(header.lower())]


# ── 1.1 authentication ─────────────────────────────────────────────────────

def _server_family_ok(dump: str, family: str) -> bool:
    text = P.text(dump, "IOSXR_AAA")
    hosts = re.findall(rf"^[ \t]*{family}-server[ \t]+host[ \t]+(\S+)", text, re.M | re.I)
    if not hosts:
        return True
    if len(hosts) < 2:
        return False
    token = r"tacacs\+" if family == "tacacs" else "radius"
    groups = re.findall(rf"^[ \t]*aaa[ \t]+group[ \t]+server[ \t]+{token}[ \t]+(\S+)",
                        text, re.M | re.I)
    if not groups:
        return False
    return any(re.search(rf"aaa[ \t]+authentication[ \t]+login[ \t]+default[ \t]+group[ \t]+"
                         rf"{re.escape(g)}\b", text, re.I) for g in groups)


def _line_setting(lines: str, name: str, setting: str) -> bool:
    """A setting on a named line template, written either on one line (show run
    formal) or as a block (show running-config line)."""
    if re.search(rf"^[ \t]*line[ \t]+{name}[ \t]+{setting}", lines, re.M | re.I):
        return True
    block = re.search(rf"^([ \t]*)line[ \t]+{name}[ \t]*$((?:\n[ \t]+.*)*)", lines, re.M | re.I)
    return bool(block and re.search(rf"^[ \t]+{setting}", block.group(2), re.M | re.I))


def _console_authentication(dump: str) -> bool:
    """The console line template names an authentication list, and that list
    points at a group with a local fallback."""
    if not _line_setting(P.text(dump, "IOSXR_LINES"), "console", r"login[ \t]+authentication[ \t]+\S+"):
        return False
    return bool(re.search(r"aaa[ \t]+authentication[ \t]+login[ \t]+\S+[ \t]+group[ \t]+\S+",
                          P.text(dump, "IOSXR_AAA"), re.I))


def _vty_authentication(dump: str) -> bool:
    """The vty pool references a line template, and that template authenticates."""
    pool = re.search(r"^[ \t]*vty-pool[ \t]+\S+[ \t]+\d+[ \t]+\d+[ \t]+line-template[ \t]+(\S+)",
                     P.text(dump, "IOSXR_VTY"), re.M | re.I)
    if not pool:
        return False
    return _line_setting(P.text(dump, "IOSXR_LINES"), re.escape(pool.group(1)),
                         r"login[ \t]+authentication[ \t]+\S+")


def _accounting(dump: str, kind: str) -> bool:
    """An accounting list of the given kind is defined and the line templates
    reference it (system accounting has no line reference)."""
    aaa = P.text(dump, "IOSXR_AAA")
    if not re.search(rf"aaa[ \t]+accounting[ \t]+{kind}[ \t]+\S+[ \t]+start-stop", aaa, re.I):
        return False
    if kind not in ("exec", "commands"):
        return True
    return bool(re.search(rf"accounting[ \t]+{kind}[ \t]+\S+", P.text(dump, "IOSXR_LINES"), re.I))


def _authorization(dump: str) -> bool:
    """An authorization list is defined and the line templates use it."""
    aaa = P.text(dump, "IOSXR_AAA")
    lines = P.text(dump, "IOSXR_LINES")
    if not re.search(r"aaa[ \t]+authorization[ \t]+(commands|exec)[ \t]+\S+[ \t]+group", aaa, re.I):
        return False
    return bool(re.search(r"authorization[ \t]+(commands|exec)[ \t]+\S+", lines, re.I))


# ── 1.2 device name and SSH ────────────────────────────────────────────────

def _hostname(dump: str) -> bool:
    return P.has(dump, "IOSXR_HOSTNAME", r"^[ \t]*hostname[ \t]+\S+")


def _ssh_timeout(dump: str) -> bool:
    m = re.search(r"^[ \t]*ssh[ \t]+timeout[ \t]+(\d+)", P.text(dump, "IOSXR_SSH"), re.M | re.I)
    return bool(m) and int(m.group(1)) <= 60


# ── 1.3 discovery and small servers ────────────────────────────────────────

def _small_servers_off(dump: str) -> bool:
    text = P.text(dump, "IOSXR_SMALL_SERVERS")
    return not re.search(r"^[ \t]*(tcp|udp)-small-servers", text, re.M | re.I)


# ── 1.4 logging ────────────────────────────────────────────────────────────

def _logging_enabled(dump: str) -> bool:
    return bool(re.search(r"Syslog logging:\s*enabled", P.text(dump, "IOSXR_LOGGING_STATE"), re.I))


def _logging_buffer(dump: str) -> bool:
    m = re.search(r"^[ \t]*logging[ \t]+buffered[ \t]+(\d+)", P.text(dump, "IOSXR_LOGGING"), re.M | re.I)
    return bool(m) and int(m.group(1)) >= 64000


def _logging_host(dump: str) -> bool:
    return bool(re.search(r"^[ \t]*logging[ \t]+(host[ \t]+)?\d+\.\d+\.\d+\.\d+",
                          P.text(dump, "IOSXR_LOGGING"), re.M | re.I))


def _logging_trap(dump: str) -> bool:
    m = re.search(r"^[ \t]*logging[ \t]+trap[ \t]+(\S+)", P.text(dump, "IOSXR_LOGGING"), re.M | re.I)
    if not m:
        return False
    return m.group(1).lower() in ("informational", "debugging", "info")


def _timestamps(dump: str) -> bool:
    return bool(re.search(r"^[ \t]*service[ \t]+timestamps[ \t]+log[ \t]+datetime",
                          P.text(dump, "IOSXR_TIMESTAMPS"), re.M | re.I))


def _logging_source(dump: str) -> bool:
    return bool(re.search(r"^[ \t]*logging[ \t]+source-interface[ \t]+\S+",
                          P.text(dump, "IOSXR_LOGGING"), re.M | re.I))


# ── 1.5 SNMP ───────────────────────────────────────────────────────────────

def _community_absent(dump: str, name: str) -> bool:
    return not re.search(rf"^[ \t]*snmp-server[ \t]+community[ \t]+{name}\b",
                         P.text(dump, "IOSXR_SNMP"), re.M | re.I)


def _snmp_traps(dump: str) -> bool:
    return bool(re.search(r"^[ \t]*snmp-server[ \t]+traps[ \t]+snmp\b",
                          P.text(dump, "IOSXR_SNMP"), re.M | re.I))


def _snmp_groups_priv(dump: str) -> bool:
    groups = re.findall(r"^[ \t]*snmp-server[ \t]+group[ \t]+(\S+)[ \t]+v3(.*)$",
                        P.text(dump, "IOSXR_SNMP"), re.M | re.I)
    if not groups:
        return True
    return all(re.search(r"\bpriv\b", rest, re.I) for _name, rest in groups)


def _snmp_users_aes(dump: str) -> bool:
    users = re.findall(r"^[ \t]*snmp-server[ \t]+user[ \t]+\S+[ \t]+\S+[ \t]+v3(.*)$",
                       P.text(dump, "IOSXR_SNMP"), re.M | re.I)
    if not users:
        return True
    return all(re.search(r"\bpriv[ \t]+aes[ \t]+128\b", rest, re.I) for rest in users)


# ── 1.6 administrative access ──────────────────────────────────────────────

def _telnet_off(dump: str) -> bool:
    telnet = P.text(dump, "IOSXR_TELNET")
    if re.search(r"^[ \t]*telnet\b.*\bserver[ \t]+enable\b", telnet, re.M | re.I):
        return False
    if not re.search(r"^[ \t]*telnet\b.*\bserver[ \t]+disable\b", telnet, re.M | re.I):
        return False
    return bool(re.search(r"^[ \t]*transport[ \t]+input[ \t]+(ssh|none)\b",
                          P.text(dump, "IOSXR_LINES"), re.M | re.I))


def _console_timeout(dump: str) -> bool:
    """Absent exec-timeout means the benchmark's default of 10 minutes applies."""
    text = P.text(dump, "IOSXR_LINES")
    block = re.search(r"^[ \t]*line[ \t]+console\b(.*?)(?=^[ \t]*line[ \t]|\Z)", text, re.M | re.S | re.I)
    if not block:
        return True
    m = re.search(r"exec-timeout[ \t]+(\d+)", block.group(1), re.I)
    return not m or int(m.group(1)) <= 10


# ── 1.7 banners ────────────────────────────────────────────────────────────

def _banner(kind: str) -> Callable[[str], bool]:
    return lambda d: P.has(d, "IOSXR_BANNER", rf"^[ \t]*banner[ \t]+{kind}\b")


# ── 1.9 management plane ───────────────────────────────────────────────────

def _mpp(dump: str) -> bool:
    text = P.text(dump, "IOSXR_CONTROL")
    if not re.search(r"^[ \t]*management-plane\b", text, re.M | re.I):
        return False
    return bool(re.search(r"^[ \t]*allow[ \t]+\S+[ \t]+\S+", text, re.M | re.I))


# ── 2 routing protocol authentication ──────────────────────────────────────

def _every_block_has(text: str, header: str, pattern: str):
    """Whether every block opened by `header` (at any indent) carries a line
    matching `pattern`. None when the text has no such block."""
    lines = text.splitlines()
    matched = False
    for index, line in enumerate(lines):
        m = re.match(header, line, re.I)
        if not m:
            continue
        matched = True
        base = len(line) - len(line.lstrip())
        body = []
        for following in lines[index + 1:]:
            if not following.strip():
                continue
            if len(following) - len(following.lstrip()) <= base:
                break
            body.append(following.strip())
        if not any(re.search(pattern, entry, re.I) for entry in body):
            return False
    return True if matched else None


def _protocol_authenticated(dump: str, name: str, header: str, pattern: str) -> bool:
    """A protocol the router does not run passes; one it runs must authenticate
    every block it peers on. `header` is the block that carries the setting; an
    empty header means the setting is global to the protocol."""
    text = P.text(dump, name)
    if not re.search(r"^[ \t]*router[ \t]+\S+", text, re.M | re.I):
        return True
    if not header:
        return bool(re.search(pattern, text, re.I))
    result = _every_block_has(text, header, pattern)
    if result is None:
        return bool(re.search(pattern, text, re.I))
    return result


def _key_chains(dump: str) -> bool:
    """Where authentication is configured, the key chain it names must exist."""
    referenced = set()
    for name in ("IOSXR_EIGRP", "IOSXR_OSPF", "IOSXR_ISIS", "IOSXR_RIP"):
        referenced |= set(re.findall(r"keychain[ \t]+(\S+)", P.text(dump, name), re.I))
    if not referenced:
        return True
    text = P.text(dump, "IOSXR_KEYCHAIN")
    for chain in referenced:
        block = re.search(rf"^[ \t]*key[ \t]+chain[ \t]+{re.escape(chain)}\b(.*?)(?=^[ \t]*key[ \t]+chain\b|\Z)",
                          text, re.M | re.S | re.I)
        if not block or not re.search(r"key-string[ \t]+\d+[ \t]+\S+", block.group(1), re.I):
            return False
    return True


# ── the rule set ───────────────────────────────────────────────────────────

def build_rules() -> List[BenchmarkRule]:
    rules: List[BenchmarkRule] = []

    # Beyond the benchmark: the release this rule set was written against.
    _rule(rules, "0.1", "IOS XR is a release the benchmark covers (7.x or newer)", "medium",
          _version_ok, lambda d: f"version {_release(d) or 'unknown'}",
          "Upgrade to a supported IOS XR release; older ones no longer receive security fixes.",
          ["IOSXR_VERSION"], source="Beyond CIS")

    # 1.1 authentication
    _rule(rules, "1.1.1.1", "TACACS+", "high",
          lambda d: _server_family_ok(d, "tacacs"), _show("IOSXR_AAA"),
          "tacacs-server host <address> (two or more); aaa group server tacacs+ <group> with both; "
          "aaa authentication login default group <group> local", ["IOSXR_AAA"], level="L2")
    _rule(rules, "1.1.1.2", "RADIUS", "high",
          lambda d: _server_family_ok(d, "radius"), _show("IOSXR_AAA"),
          "radius-server host <address> (two or more); aaa group server radius <group> with both; "
          "aaa authentication login default group <group> local", ["IOSXR_AAA"], level="L2")
    _rule(rules, "1.1.2.1", "console authentication", "high",
          _console_authentication, _show("IOSXR_LINES"),
          "line console login authentication default; aaa authentication login default group "
          "<group> local", ["IOSXR_LINES", "IOSXR_AAA"])
    _rule(rules, "1.1.2.2", "vty line authentication", "high",
          _vty_authentication, _show("IOSXR_VTY"),
          "vty-pool default 0 4 line-template default; line default login authentication default",
          ["IOSXR_VTY", "IOSXR_LINES"])
    _rule(rules, "1.1.3.1", "Configure Authorization", "medium",
          _authorization, _show("IOSXR_AAA"),
          "aaa authorization commands default group <group> local; reference the list from the "
          "line template: line default; authorization commands default", ["IOSXR_AAA", "IOSXR_LINES"],
          level="L2")
    for _section, _kind, _title in (
            ("1.1.4.1", "exec", "exec accounting"),
            ("1.1.4.2", "commands", "command accounting"),
            ("1.1.4.3", "network", "network accounting"),
            ("1.1.4.4", "system", "system accounting")):
        _rule(rules, _section, _title, "medium",
              (lambda kind: lambda d: _accounting(d, kind))(_kind),
              _show("IOSXR_AAA"),
              f"aaa accounting {_kind} default start-stop group <group>"
              + (f"; line default accounting {_kind} default"
                 if _kind in ("exec", "commands") else ""),
              ["IOSXR_AAA", "IOSXR_LINES"])
    _rule(rules, "1.1.5", "Local users, groups and tasks", "medium",
          lambda d: True, _show("IOSXR_USERS"),
          "Define a group with only the task IDs each role needs and put every administrator in "
          "their own account.", ["IOSXR_USERS"], level="L2", manual=True)

    # 1.2 device name and SSH
    _rule(rules, "1.2.1", "Set the 'hostname'", "low",
          _hostname, _show("IOSXR_HOSTNAME"),
          "hostname <name>", ["IOSXR_HOSTNAME"])
    _rule(rules, "1.2.2", "Set 'modulus' to greater than or equal to 2048 for 'crypto key generate "
                          "rsa'", "medium", lambda d: True, _show("IOSXR_SSH"),
          "crypto key generate rsa modulus 2048 (or larger).", ["IOSXR_SSH"], manual=True)
    _rule(rules, "1.2.3", "Set 'seconds' for 'ssh timeout' for 60 seconds or less", "medium",
          _ssh_timeout, _show("IOSXR_SSH"),
          "ssh timeout 60 (or less)", ["IOSXR_SSH"])

    # 1.3 discovery and small servers
    _rule(rules, "1.3.1", "Disable CDP", "low",
          lambda d: True, _show("IOSXR_CDP"),
          "no cdp (or cdp only on the interfaces that need discovery).", ["IOSXR_CDP"], manual=True)
    _rule(rules, "1.3.2", "Disable TCP and UDP small servers", "medium",
          _small_servers_off, _show("IOSXR_SMALL_SERVERS"),
          "Remove every tcp-small-servers and udp-small-servers directive.",
          ["IOSXR_SMALL_SERVERS"])

    # 1.4 logging
    _rule(rules, "1.4.1", "Enable logging", "medium",
          _logging_enabled, _show("IOSXR_LOGGING_STATE"),
          "logging trap informational", ["IOSXR_LOGGING_STATE"])
    _rule(rules, "1.4.2", "Set 'buffer size'", "low",
          _logging_buffer, _show("IOSXR_LOGGING"),
          "logging buffered 64000 (or larger)", ["IOSXR_LOGGING"])
    _rule(rules, "1.4.3", "Set 'logging console critical'", "low",
          lambda d: True, _show("IOSXR_LOGGING"),
          "logging console critical", ["IOSXR_LOGGING"], manual=True)
    _rule(rules, "1.4.4", "Set IP address for 'logging host'", "medium",
          _logging_host, _show("IOSXR_LOGGING"),
          "logging host <address> (or logging <address> vrf <vrf>)", ["IOSXR_LOGGING"])
    _rule(rules, "1.4.5", "Set 'logging trap informational'", "medium",
          _logging_trap, _show("IOSXR_LOGGING"),
          "logging trap informational", ["IOSXR_LOGGING"])
    _rule(rules, "1.4.6", "Set logging timestamps", "low",
          _timestamps, _show("IOSXR_TIMESTAMPS"),
          "service timestamps log datetime msec", ["IOSXR_TIMESTAMPS"])
    _rule(rules, "1.4.7", "Set 'logging source interface'", "low",
          _logging_source, _show("IOSXR_LOGGING"),
          "logging source-interface <interface>", ["IOSXR_LOGGING"])

    # 1.5 SNMP
    _rule(rules, "1.5.1", "Unset 'private' for 'snmp-server community'", "high",
          lambda d: _community_absent(d, "private"), _show("IOSXR_SNMP"),
          "no snmp-server community private", ["IOSXR_SNMP"])
    _rule(rules, "1.5.2", "Unset 'public' for 'snmp-server community'", "high",
          lambda d: _community_absent(d, "public"), _show("IOSXR_SNMP"),
          "no snmp-server community public", ["IOSXR_SNMP"])
    _rule(rules, "1.5.3", "Do not set 'RW' for any 'snmp-server community'", "high",
          lambda d: True, _show("IOSXR_SNMP"),
          "Give every community read-only access (RO), and prefer SNMPv3 users.",
          ["IOSXR_SNMP"], manual=True)
    _rule(rules, "1.5.4", "Set the ACL for each 'snmp-server community'", "medium",
          lambda d: True, _show("IOSXR_SNMP"),
          "snmp-server community <name> RO <ipv4-acl>", ["IOSXR_SNMP"], manual=True)
    _rule(rules, "1.5.5", "Set 'snmp-server host' when using SNMP", "medium",
          lambda d: True, _show("IOSXR_SNMP"),
          "snmp-server host <address> traps version 3 priv <user>", ["IOSXR_SNMP"], manual=True)
    _rule(rules, "1.5.6", "Set 'snmp-server enable traps snmp'", "medium",
          _snmp_traps, _show("IOSXR_SNMP"),
          "snmp-server traps snmp authentication", ["IOSXR_SNMP"])
    _rule(rules, "1.5.7", "Set 'priv' for each 'snmp-server group' using SNMPv3", "medium",
          _snmp_groups_priv, _show("IOSXR_SNMP"),
          "snmp-server group <name> v3 priv", ["IOSXR_SNMP"], level="L2")
    _rule(rules, "1.5.8", "Require 'aes 128' as minimum for 'snmp-server user' when using SNMPv3",
          "medium", _snmp_users_aes, _show("IOSXR_SNMP_USER"),
          "snmp-server user <name> <group> v3 auth sha <key> priv aes 128 <key>",
          ["IOSXR_SNMP", "IOSXR_SNMP_USER"], level="L2")

    # 1.6 administrative access
    _rule(rules, "1.6.1", "Disable Telnet Access", "high",
          _telnet_off, _show("IOSXR_LINES"),
          "telnet vrf default ipv4 server disable; line default: transport input ssh",
          ["IOSXR_TELNET", "IOSXR_LINES"])
    _rule(rules, "1.6.2", "Restrict VTY Access", "high",
          lambda d: True, _show("IOSXR_LINES"),
          "line default: access-class <acl> ingress", ["IOSXR_LINES"], manual=True)
    _rule(rules, "1.6.3", "Ensure Exec Timeout for Console Sessions is set", "medium",
          _console_timeout, _show("IOSXR_LINES"),
          "line console; exec-timeout 10 0", ["IOSXR_LINES"])

    # 1.7 banners
    _rule(rules, "1.7.1", "Pre-authentication Banner", "low",
          _banner("login"), _show("IOSXR_BANNER"),
          "banner login ^ Authorized access only. All activity is logged. ^", ["IOSXR_BANNER"])
    _rule(rules, "1.7.2", "Post-authentication Banner", "low",
          _banner("exec"), _show("IOSXR_BANNER"),
          "banner exec ^ Authorized access only. All activity is logged. ^", ["IOSXR_BANNER"])

    # 1.8 local credentials
    _rule(rules, "1.8.1", "Enable AES Password Encryption", "medium",
          lambda d: True, _show("IOSXR_PWDENC"),
          "service password-encryption (AES); store every secret as type 10.",
          ["IOSXR_PWDENC"], level="L2", manual=True)
    _rule(rules, "1.8.2", "Set username secret for all local users", "high",
          lambda d: True, _show("IOSXR_USERS"),
          "username <name> group <group> secret 10 <hash> for every local account.",
          ["IOSXR_USERS"], manual=True)
    _rule(rules, "1.8.3", "Configure a Password Policy", "medium",
          lambda d: True, _show("IOSXR_PWDENC"),
          "password-policy minimum-length 15, upper-case 1, lower-case 1, digits 1, "
          "special-char 1.", ["IOSXR_PWDENC"], level="L2", manual=True)

    # 1.9 management plane
    _rule(rules, "1.9", "Management plane protection", "medium",
          _mpp, _show("IOSXR_CONTROL"),
          "control-plane; management-plane; under each interface allow only ssh and snmp from "
          "the management prefixes.", ["IOSXR_CONTROL"], level="L2")

    # 2 routing protocol authentication
    _rule(rules, "2.1.1.1", "Authentication (EIGRP)", "medium",
          lambda d: _protocol_authenticated(
              d, "IOSXR_EIGRP", r"^[ \t]*interface[ \t]+\S+", r"authentication[ \t]+keychain"),
          _show("IOSXR_EIGRP"),
          "router eigrp <asn>; address-family ipv4; interface <name>; authentication keychain "
          "<chain>", ["IOSXR_EIGRP", "IOSXR_KEYCHAIN"], level="L2")
    _rule(rules, "2.1.2.1", "Authentication (OSPF)", "medium",
          lambda d: _protocol_authenticated(
              d, "IOSXR_OSPF", r"^[ \t]*area[ \t]+\S+", r"authentication[ \t]+keychain"),
          _show("IOSXR_OSPF"),
          "router ospf <id>; area <area> authentication keychain <chain>",
          ["IOSXR_OSPF", "IOSXR_KEYCHAIN"], level="L2")
    _rule(rules, "2.1.3.1", "Authentication (BGP)", "medium",
          lambda d: True, _show("IOSXR_KEYCHAIN"),
          "neighbor <peer>; password <key>", ["IOSXR_KEYCHAIN"], level="L2", manual=True)
    _rule(rules, "2.1.4.1", "Authentication (IS-IS)", "medium",
          lambda d: _protocol_authenticated(
              d, "IOSXR_ISIS", "", r"(lsp-password|hello-password)[ \t]+keychain"),
          _show("IOSXR_ISIS"),
          "router isis <id>; lsp-password keychain <chain>; interface <name>; hello-password "
          "keychain <chain>", ["IOSXR_ISIS", "IOSXR_KEYCHAIN"], level="L2")
    _rule(rules, "2.1.5.1", "Authentication (RIP)", "medium",
          lambda d: _protocol_authenticated(
              d, "IOSXR_RIP", r"^[ \t]*interface[ \t]+\S+", r"authentication[ \t]+keychain"),
          _show("IOSXR_RIP"),
          "router rip; interface <name>; authentication keychain <chain> mode md5",
          ["IOSXR_RIP", "IOSXR_KEYCHAIN"], level="L2")
    _rule(rules, "2.1.6", "Key chains", "medium",
          _key_chains, _show("IOSXR_KEYCHAIN"),
          "key chain <name>; key <id>; key-string <type> <value>", ["IOSXR_KEYCHAIN"], level="L2")

    # 2.2 NTP authentication
    _rule(rules, "2.2.1.1", "Set 'ntp authenticate'", "medium",
          lambda d: True, _show("IOSXR_NTP"),
          "ntp authenticate", ["IOSXR_NTP"], level="L2", manual=True)
    _rule(rules, "2.2.1.2", "Set 'ntp authentication-key'", "medium",
          lambda d: True, _show("IOSXR_NTP"),
          "ntp authentication-key <id> md5 <key>", ["IOSXR_NTP"], level="L2", manual=True)
    _rule(rules, "2.2.1.3", "Set the 'ntp trusted-key'", "medium",
          lambda d: True, _show("IOSXR_NTP"),
          "ntp trusted-key <id>", ["IOSXR_NTP"], level="L2", manual=True)
    _rule(rules, "2.2.1.4", "Set 'key' for each 'ntp server'", "medium",
          lambda d: True, _show("IOSXR_NTP"),
          "ntp server <address> key <id>", ["IOSXR_NTP"], level="L2", manual=True)
    _rule(rules, "2.2.2", "Set 'ip address' for 'ntp server'", "medium",
          lambda d: True, _show("IOSXR_NTP"),
          "ntp server <address> (an address, not a name)", ["IOSXR_NTP"], manual=True)

    # 2.3 and 2.4 first-hop redundancy
    _rule(rules, "2.3.1", "Authentication (VRRP)", "medium",
          lambda d: _protocol_authenticated(
              d, "IOSXR_VRRP", r"^[ \t]*vrrp[ \t]+\d+", r"text-authentication"),
          _show("IOSXR_VRRP"),
          "router vrrp; interface <name>; address-family ipv4; vrrp <id>; text-authentication "
          "<password>", ["IOSXR_VRRP"], level="L2")
    _rule(rules, "2.4.1", "Authentication (HSRP)", "medium",
          lambda d: _protocol_authenticated(
              d, "IOSXR_HSRP", r"^[ \t]*hsrp[ \t]+\d+", r"^authentication[ \t]+\S+"),
          _show("IOSXR_HSRP"),
          "router hsrp; interface <name>; address-family ipv4; hsrp <group>; authentication "
          "<password>", ["IOSXR_HSRP"], level="L2")

    # 3 forwarding plane
    _rule(rules, "3.1", "URPF", "medium",
          lambda d: True, _show("IOSXR_URPF"),
          "interface <name>; ipv4 verify unicast source reachable-via rx (or loose where the "
          "design needs it).", ["IOSXR_URPF"], level="L2", manual=True)

    return rules


def rules_for(dump: str) -> List[BenchmarkRule]:
    raw = section(dump, "IOSXR_VERSION")
    if raw.startswith(("CMD_ERROR", "SSH_ERROR", "PS_ERROR")):
        raise ValueError(f"IOS XR did not answer: {raw.splitlines()[0][:200]}")
    if not raw.strip():
        raise ValueError("IOS XR could not be queried: no version output")
    return build_rules()


def all_rules() -> List[BenchmarkRule]:
    return build_rules()


def describe(dump: str) -> str:
    return f"Cisco IOS XR {_release(dump) or 'unknown'}"
