"""
Cisco IOS XR audit rules after the CIS Cisco IOS XR Benchmark v1.0.1.

One rule per control, numbered the way the benchmark numbers it: 1.x the local
device (authentication, the device name and SSH, discovery, logging, SNMP,
administrative access, banners, local credentials, the management plane), 2.x
routing protocol authentication, 3.x unicast reverse-path forwarding.

The benchmark has 34 automated and 19 manual controls. Release coverage is
reported separately. An explicit empty configuration is distinct from a
missing or rejected collection.
"""

from ipaddress import ip_address
import re
from typing import Callable, List

from app.modules.benchmark.rules import BenchmarkRule, section, section_failure
from app.modules.netcli import parse as P

from . import collect as C

BENCHMARK = "CIS Cisco IOS XR 7.x Benchmark v1.0.1"
JSON_SECTIONS: frozenset = frozenset()


def _rule(rules: List[BenchmarkRule], sec: str, title: str, severity: str,
          check: Callable[[str], bool], evidence: Callable[[str], str], remediation: str,
          sections: List[str], level: str = "L1", manual: bool = False,
          source: str = "CIS") -> None:
    rules.append(BenchmarkRule(
        id=f"IOSXR-{sec}", section=sec, title=title, severity=severity, level=level,
        check_fn=check, evidence_fn=evidence, remediation=remediation, description=title,
        manual=manual, data_sections=list(sections), source=source,
        unavailable_fn=lambda d: _unavailable(d, sections)))


def _unavailable(dump, names):
    for name in names:
        raw = section(dump, name)
        if C.rejected(raw):
            return f"{name} command failed"
        reason = section_failure(dump, name)
        if reason:
            return reason
    return None


def _show(name: str, limit: int = 220) -> Callable[[str], str]:
    def evidence(dump: str) -> str:
        return C.redact(P.text(dump, name)).strip()[:limit] or "(nothing configured)"
    return evidence


def _release(dump: str) -> str:
    return P.first_value(dump, "IOSXR_VERSION", r"IOS XR Software,?\s+Version\s+(\S+)") or ""


def _version_ok(dump: str) -> bool:
    m = re.match(r"(\d+)\.(\d+)", _release(dump))
    return bool(m) and int(m.group(1)) == 7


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
    hosts = set(re.findall(rf"^{family}-server[ \t]+host[ \t]+(\S+)", text, re.M | re.I))
    token = "tacacs+" if family == "tacacs" else "radius"
    groups = _blocks(text, f"aaa group server {token} ")
    if not hosts and not groups:
        return True  # This server family is unused.
    return bool(groups) and all(len(hosts & {line.split()[1] for line in group[1:]
                                            if re.match(r"server[ \t]+\S+", line, re.I)}) >= 2
                                for group in groups)


def _line_values(dump, name, directive):
    lines = P.text(dump, "IOSXR_LINES")
    header = rf"line[ \t]+(?:template[ \t]+)?{re.escape(name)}"
    values = re.findall(rf"^{header}[ \t]+{directive}[ \t]+(.+)$", lines, re.M | re.I)
    for block in _blocks(lines, "line "):
        if re.fullmatch(header, block[0], re.I):
            values.extend(m[1] for line in block[1:]
                          if (m := re.fullmatch(rf"{directive}[ \t]+(.+)", line, re.I)))
    return [v.strip() for v in values]


def _vty_templates(dump):
    pools = re.findall(r"^vty-pool[ \t]+(.+)$", P.text(dump, "IOSXR_VTY"), re.M | re.I)
    return [(m[1] if (m := re.search(r"\bline-template[ \t]+(\S+)", pool, re.I))
             else "default") for pool in pools] or ["default"]


def _login_ok(dump, line):
    aaa = P.text(dump, "IOSXR_AAA")
    values = _line_values(dump, line, "login authentication")
    if len(values) != 1:
        return False
    methods = re.search(rf"^aaa authentication login {re.escape(values[0])}[ \t]+(.+)$", aaa, re.M)
    if not methods:
        return False
    tokens = methods[1].split()
    if tokens == ["local"]:
        return True
    return (len(tokens) == 3 and tokens[0] == "group" and tokens[-1] == "local"
            and P.has(dump, "IOSXR_AAA", rf"^aaa group server \S+ {re.escape(tokens[1])}(?:[ \t]|$)"))


def _console_authentication(dump: str) -> bool:
    return _login_ok(dump, "console")


def _vty_authentication(dump: str) -> bool:
    return all(_login_ok(dump, name) for name in _vty_templates(dump))


def _uses_list(dump, name, directive, methods):
    values = _line_values(dump, name, directive)
    return len(values) == 1 and P.has(dump, "IOSXR_AAA", rf"^aaa {directive} {re.escape(values[0])} {methods}")


def _accounting(dump: str, kind: str) -> bool:
    if kind in ("exec", "commands"):
        return all(_uses_list(dump, name, f"accounting {kind}", r"start-stop group \S+")
                   for name in _vty_templates(dump))
    return P.has(dump, "IOSXR_AAA", rf"^aaa accounting {kind} \S+ start-stop group \S+")


def _authorization(dump: str) -> bool:
    return all(_uses_list(dump, name, "authorization commands", r"group \S+")
               for name in _vty_templates(dump))


# ── 1.2 device name and SSH ────────────────────────────────────────────────

def _hostname(dump: str) -> bool:
    return P.has(dump, "IOSXR_HOSTNAME", r"^[ \t]*hostname[ \t]+\S+")


def _ssh_timeout(dump: str) -> bool:
    m = re.search(r"^[ \t]*ssh[ \t]+timeout[ \t]+(\d+)", P.text(dump, "IOSXR_SSH"), re.M | re.I)
    return bool(m) and int(m.group(1)) <= 60


# ── 1.3 discovery and small servers ────────────────────────────────────────

# ── 1.4 logging ────────────────────────────────────────────────────────────

def _logging_enabled(dump: str) -> bool:
    return bool(re.search(r"Syslog logging:\s*enabled", P.text(dump, "IOSXR_LOGGING_STATE"), re.I))


def _logging_buffer(dump: str) -> bool:
    m = re.search(r"^[ \t]*logging[ \t]+buffered[ \t]+(\d+)", P.text(dump, "IOSXR_LOGGING"), re.M | re.I)
    return bool(m) and int(m.group(1)) >= 64000


def _logging_host(dump: str) -> bool:
    for m in P.matches(dump, "IOSXR_LOGGING", r"^logging[ \t]+(?:host[ \t]+)?(\S+)"):
        try:
            ip_address(m[1])
            return True
        except ValueError:
            continue
    return False


def _logging_trap(dump: str) -> bool:
    m = re.search(r"^[ \t]*logging[ \t]+trap[ \t]+(\S+)", P.text(dump, "IOSXR_LOGGING"), re.M | re.I)
    if not m:
        return False
    return m.group(1).lower() in ("informational", "info")


def _timestamps(dump: str) -> bool:
    return bool(re.search(r"^[ \t]*service[ \t]+timestamps[ \t]+log[ \t]+datetime[ \t]+msec\b",
                          P.text(dump, "IOSXR_TIMESTAMPS"), re.M | re.I))


def _logging_source(dump: str) -> bool:
    return bool(re.search(r"^[ \t]*logging[ \t]+source-interface[ \t]+\S+",
                          P.text(dump, "IOSXR_LOGGING"), re.M | re.I))


# ── 1.5 SNMP ───────────────────────────────────────────────────────────────

def _community_absent(dump: str, name: str) -> bool:
    return not re.search(rf"^[ \t]*snmp-server[ \t]+community[ \t]+{name}(?:[ \t]|$)",
                         P.text(dump, "IOSXR_SNMP"), re.M | re.I)


def _snmp_traps(dump: str) -> bool:
    return bool(re.search(r"^[ \t]*snmp-server[ \t]+(?:enable[ \t]+)?traps[ \t]+snmp\b",
                          P.text(dump, "IOSXR_SNMP"), re.M | re.I))


def _snmp_groups_priv(dump: str) -> bool:
    groups = re.findall(r"^[ \t]*snmp-server[ \t]+group[ \t]+(\S+)[ \t]+v3(.*)$",
                        P.text(dump, "IOSXR_SNMP"), re.M | re.I)
    if not groups:
        return True
    return all(re.search(r"\bpriv\b", rest, re.I) for _name, rest in groups)


def _snmp_users_aes(dump: str) -> bool:
    configured = P.matches(dump, "IOSXR_SNMP", r"^snmp-server user \S+ \S+ v3[ \t]*(.*)$")
    runtime = P.text(dump, "IOSXR_SNMP_USER")
    # IOS XR reports each user's privacy protocol separately from its keys.
    protocols = re.findall(r"^[ \t]*(?:privacy|priv) protocol[ \t]*:[ \t]*(.+)$", runtime, re.M | re.I)
    aes = r"aes(?:[ \t-]*(?:128|192|256))?(?:[ \t]+.*)?"
    if protocols:
        counts = [len(re.findall(rf"^[ \t]*{label}[ \t]*:", runtime, re.M | re.I))
                  for label in ("User name", "Engine ID")]
        if max(*counts, len(configured)) > len(protocols):
            return False
        return all(re.fullmatch(aes, p.strip(), re.I) for p in protocols)
    return not configured and bool(re.search(r"\bno (?:snmp(?:v3)? )?users\b", runtime, re.I))


# ── 1.6 administrative access ──────────────────────────────────────────────

def _telnet_off(dump: str) -> bool:
    telnet = P.text(dump, "IOSXR_TELNET")
    if re.search(r"^[ \t]*telnet\b.*\bserver[ \t]+enable\b", telnet, re.M | re.I):
        return False
    return all(_line_values(dump, name, "transport input") in (["ssh"], ["none"])
               for name in _vty_templates(dump))


def _console_timeout(dump: str) -> bool:
    values = _line_values(dump, "console", "exec-timeout")
    if not values:
        return True  # Documented default: ten minutes.
    if len(values) != 1 or not re.fullmatch(r"\d+(?:[ \t]+\d+)?", values[0]):
        return False
    minutes, seconds = (list(map(int, values[0].split())) + [0])[:2]
    return seconds < 60 and 0 < 60 * minutes + seconds <= 600


# ── 1.7 banners ────────────────────────────────────────────────────────────

def _banner(kind: str) -> Callable[[str], bool]:
    return lambda d: P.has(d, "IOSXR_BANNER", rf"^[ \t]*banner[ \t]+{kind}\b")


# ── 1.9 management plane ───────────────────────────────────────────────────

def _mpp(dump: str) -> bool:
    for block in _blocks(P.text(dump, "IOSXR_CONTROL"), "control-plane"):
        if "management-plane" in block[1:]:
            allows = [line for line in block[1:] if line.lower().startswith("allow ")]
            return bool(allows) and all(re.fullmatch(
                r"allow (?:ssh|snmp) peer address ipv[46] \S+", line, re.I) for line in allows)
    return False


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
        entries = [entry for entry in body if entry != "!"]
        if not entries or not any(re.search(pattern, entry, re.I) for entry in entries):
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
    return bool(result)


_ROUTING_SECTIONS = ("IOSXR_EIGRP", "IOSXR_OSPF", "IOSXR_ISIS", "IOSXR_RIP")


def _defined_chains(dump):
    return {block[0].split()[2] for block in _blocks(P.text(dump, "IOSXR_KEYCHAIN"), "key chain ")
            if any(re.match(r"key-string[ \t]+\S+", line, re.I) for line in block[1:])}


def _key_chains(dump, names):
    defined = _defined_chains(dump)
    references = {m[1] for name in names for m in P.matches(
        dump, name, r"^[ \t]*(?:authentication|lsp-password|hello-password)[ \t]+keychain[ \t]+(\S+)")}
    return references <= defined


def _routing_auth(dump, name, header, pattern):
    return _protocol_authenticated(dump, name, header, pattern) and _key_chains(dump, [name])


def _isis_auth(dump):
    text = P.text(dump, "IOSXR_ISIS")
    if not text.startswith("router isis ") and not _blocks(text, "router isis "):
        return True
    return (bool(_every_block_has(text, r"^router isis ", r"^lsp-password keychain \S+"))
            and _routing_auth(dump, "IOSXR_ISIS", r"^[ \t]+interface \S+",
                              r"^hello-password keychain \S+"))


# ── the rule set ───────────────────────────────────────────────────────────

def build_rules() -> List[BenchmarkRule]:
    rules: List[BenchmarkRule] = []

    # Beyond the benchmark: the release this rule set was written against.
    _rule(rules, "0.1", "IOS XR is a release the benchmark covers (7.x)", "medium",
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
          ["IOSXR_VTY", "IOSXR_LINES", "IOSXR_AAA"])
    _rule(rules, "1.1.3.1", "Configure Authorization", "medium",
          _authorization, _show("IOSXR_AAA"),
          "aaa authorization commands default group <group> local; reference the list from the "
          "line template: line default; authorization commands default", ["IOSXR_AAA", "IOSXR_LINES", "IOSXR_VTY"],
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
              ["IOSXR_AAA", "IOSXR_LINES", "IOSXR_VTY"]
              if _kind in ("exec", "commands") else ["IOSXR_AAA"])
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
          lambda d: True, _show("IOSXR_SMALL_SERVERS"),
          "Remove every tcp-small-servers and udp-small-servers directive.",
          ["IOSXR_SMALL_SERVERS"], manual=True)

    # 1.4 logging
    _rule(rules, "1.4.1", "Enable logging", "medium",
          _logging_enabled, _show("IOSXR_LOGGING_STATE"),
          "Review the syslog service and destination configuration; confirm syslog is enabled with show logging.",
          ["IOSXR_LOGGING_STATE"])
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
          ["IOSXR_TELNET", "IOSXR_LINES", "IOSXR_VTY"])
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
          lambda d: _routing_auth(
              d, "IOSXR_EIGRP", r"^[ \t]*interface[ \t]+\S+", r"^authentication[ \t]+keychain[ \t]+\S+"),
          _show("IOSXR_EIGRP"),
          "router eigrp <asn>; address-family ipv4; interface <name>; authentication keychain "
          "<chain>", ["IOSXR_EIGRP", "IOSXR_KEYCHAIN"], level="L2")
    _rule(rules, "2.1.2.1", "Authentication (OSPF)", "medium",
          lambda d: _routing_auth(
              d, "IOSXR_OSPF", r"^[ \t]*area[ \t]+\S+", r"^authentication[ \t]+keychain[ \t]+\S+"),
          _show("IOSXR_OSPF"),
          "router ospf <id>; area <area> authentication keychain <chain>",
          ["IOSXR_OSPF", "IOSXR_KEYCHAIN"], level="L2")
    _rule(rules, "2.1.3.1", "Authentication (BGP)", "medium",
          lambda d: True, _show("IOSXR_BGP"),
          "neighbor <peer>; password <key>", ["IOSXR_BGP"], level="L2", manual=True)
    _rule(rules, "2.1.4.1", "Authentication (IS-IS)", "medium",
          _isis_auth,
          _show("IOSXR_ISIS"),
          "router isis <id>; lsp-password keychain <chain>; interface <name>; hello-password "
          "keychain <chain>", ["IOSXR_ISIS", "IOSXR_KEYCHAIN"], level="L2")
    _rule(rules, "2.1.5.1", "Authentication (RIP)", "medium",
          lambda d: _routing_auth(
              d, "IOSXR_RIP", r"^[ \t]*interface[ \t]+\S+", r"^authentication[ \t]+keychain[ \t]+\S+[ \t]+mode[ \t]+md5\b"),
          _show("IOSXR_RIP"),
          "router rip; interface <name>; authentication keychain <chain> mode md5",
          ["IOSXR_RIP", "IOSXR_KEYCHAIN"], level="L2")
    _rule(rules, "2.1.6", "Key chains", "medium",
          lambda d: bool(_defined_chains(d)) and _key_chains(d, _ROUTING_SECTIONS), _show("IOSXR_KEYCHAIN"),
          "key chain <name>; key <id>; key-string <type> <value>", ["IOSXR_KEYCHAIN", *_ROUTING_SECTIONS], level="L2")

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
    if _unavailable(dump, ["IOSXR_VERSION"]) or not _release(dump):
        raise ValueError("IOS XR could not be queried: missing or unrecognized version output")
    return build_rules()


def all_rules() -> List[BenchmarkRule]:
    return build_rules()


def describe(dump: str) -> str:
    return f"Cisco IOS XR {_release(dump) or 'unknown'}"
