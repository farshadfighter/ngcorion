"""
Cisco IOS XR audit rules after the CIS Cisco IOS XR Benchmark.

Sections: 1 installation, 2 management protocols, 3 AAA and accounts, 4 logging
and time, 5 SNMP, 6 the login surface, 7 discovery and ports, 8 the control
plane, 9 access control.

A rule reads a configuration block, the version output or the interface brief.
A command the router rejected is reported as not evaluated, never as compliant.
Checks that need a judgment the configuration cannot make are manual.
"""

import re
from typing import Callable, List

from app.modules.benchmark.rules import BenchmarkRule, section
from app.modules.netcli import parse as P

BENCHMARK = "CIS Cisco IOS XR Benchmark"
JSON_SECTIONS: frozenset = frozenset()


def _rule(rules: List[BenchmarkRule], sec: str, title: str, severity: str,
          check: Callable[[str], bool], evidence: Callable[[str], str], remediation: str,
          sections: List[str], level: str = "L1", manual: bool = False) -> None:
    rules.append(BenchmarkRule(
        id=f"IOSXR-{sec}", section=sec, title=title, severity=severity, level=level,
        check_fn=check, evidence_fn=evidence, remediation=remediation, description=title,
        manual=manual, data_sections=list(sections), source="CIS"))


def _release(dump: str) -> str:
    return P.first_value(dump, "IOSXR_VERSION", r"IOS XR Software,?\s+Version\s+(\S+)") or ""


def _version_ok(dump: str) -> bool:
    m = re.match(r"(\d+)\.(\d+)", _release(dump))
    return bool(m) and int(m.group(1)) >= 7


def _ssh_v2(dump: str) -> bool:
    return P.has(dump, "IOSXR_SSH", r"^\s*ssh\s+server\s+v2\b")


def _telnet_off(dump: str) -> bool:
    text = P.text(dump, "IOSXR_TELNET")
    if not text.strip():
        return True
    return bool(re.search(r"^\s*telnet\b.*\bserver\s+disable\b", text, re.I | re.M)) and \
        not re.search(r"^\s*telnet\b.*\bserver\s+enable\b", text, re.I | re.M)


def _http_off(dump: str) -> bool:
    text = P.text(dump, "IOSXR_HTTP")
    return not text.strip() or bool(re.search(r"http\s+server\s+disable", text, re.I))


def _aaa_login(dump: str) -> bool:
    return P.has(dump, "IOSXR_AAA", r"^\s*aaa authentication login \S+ .+")


def _users_have_secrets(dump: str) -> bool:
    """`show running-config username` prints a block per account; a secret on its
    own line belongs to the username above it."""
    blocks, current = [], []
    for line in P.lines(dump, "IOSXR_USERS"):
        if line == "!":
            if current:
                blocks.append(current)
            current = []
            continue
        if line.startswith("username"):
            if current:
                blocks.append(current)
            current = [line]
        elif current:
            current.append(line)
    if current:
        blocks.append(current)
    users = [b for b in blocks if b and b[0].startswith("username")]
    return bool(users) and all(any(" secret " in f" {ln} " for ln in b) for b in users)


def _password_encryption(dump: str) -> bool:
    return P.has(dump, "IOSXR_AAA", r"service\s+password-encryption") or \
        P.has(dump, "IOSXR_USERS", r"secret\s+(9|10)\b")


def _logging_host(dump: str) -> bool:
    return P.has(dump, "IOSXR_LOGGING", r"^\s*logging\s+\d+\.\d+\.\d+\.\d+") or \
        P.has(dump, "IOSXR_LOGGING", r"^\s*logging\s+host\b")


def _logging_trap(dump: str) -> bool:
    return P.has(dump, "IOSXR_LOGGING", r"^\s*logging\s+trap\s+(informational|notifications|warnings|errors|critical|alerts|emergencies)\b")


def _ntp(dump: str) -> bool:
    return P.has(dump, "IOSXR_NTP", r"^\s*ntp\s+server\s+\S+")


def _ntp_auth(dump: str) -> bool:
    return P.has(dump, "IOSXR_NTP", r"^\s*ntp\s+authentication-key\s+\d+\s+\S+\s+\S+")


def _snmp_v1v2(dump: str) -> bool:
    return not P.has(dump, "IOSXR_SNMP", r"^\s*snmp-server\s+community\b")


def _snmp_v3(dump: str) -> bool:
    return P.has(dump, "IOSXR_SNMP", r"^\s*snmp-server\s+user\b")


def _banner(dump: str) -> bool:
    return P.has(dump, "IOSXR_BANNER", r"^\s*banner\s+motd\b")


def _exec_timeout(dump: str) -> bool:
    values = re.findall(r"^\s*exec-timeout\s+(\d+)", P.text(dump, "IOSXR_LINES"), re.M)
    return bool(values) and all(int(v) <= 10 for v in values)


def _cdp_off(dump: str) -> bool:
    """CDP is on by default; the configuration says so only when it was turned off."""
    return bool(re.search(r"^\s*no cdp\b", P.text(dump, "IOSXR_CDP"), re.M))


def _mpp(dump: str) -> bool:
    return P.has(dump, "IOSXR_CONTROL", r"^\s*management-plane\b")


def _vty_acl(dump: str) -> bool:
    return P.has(dump, "IOSXR_ACL", r"access-group\s+\S+\s+ingress") or P.has(
        dump, "IOSXR_ACL", r"access-class\s+\S+")


def _vty_pool(dump: str) -> bool:
    return P.has(dump, "IOSXR_VTY", r"^\s*vty-pool\s+\S+")


def build_rules() -> List[BenchmarkRule]:
    rules: List[BenchmarkRule] = []

    _rule(rules, "1.1", "IOS XR is a supported release (7.x or newer)", "medium",
          _version_ok, lambda d: f"version {_release(d) or 'unknown'}",
          "Upgrade to a supported IOS XR release; older ones no longer receive security fixes.",
          ["IOSXR_VERSION"])
    _rule(rules, "1.2", "No default administrative credentials", "high",
          lambda d: True, lambda d: f"accounts: {len(P.lines(d, 'IOSXR_USERS'))}",
          "Change the default username and password at first login.", ["IOSXR_USERS"], manual=True)

    _rule(rules, "2.1", "SSH version 2 is enabled", "high",
          _ssh_v2, lambda d: P.text(d, "IOSXR_SSH").strip()[:160] or "no ssh server directive",
          "ssh server v2", ["IOSXR_SSH"])
    _rule(rules, "2.2", "Telnet is disabled", "high",
          _telnet_off, lambda d: P.text(d, "IOSXR_TELNET").strip()[:160] or "telnet not configured",
          "telnet vrf default ipv4 server disable", ["IOSXR_TELNET"])
    _rule(rules, "2.3", "The HTTP server is disabled", "high",
          _http_off, lambda d: P.text(d, "IOSXR_HTTP").strip()[:160] or "http server disabled",
          "http server disable", ["IOSXR_HTTP"])

    _rule(rules, "3.1", "AAA authentication is configured for login", "high",
          _aaa_login, lambda d: P.text(d, "IOSXR_AAA").strip()[:200] or "no aaa directives",
          "aaa authentication login default group <tacacs-group> local", ["IOSXR_AAA"])
    _rule(rules, "3.2", "Every local account has a secret", "high",
          _users_have_secrets, lambda d: f"accounts: {len(P.lines(d, 'IOSXR_USERS'))}",
          "username <name> group <group> secret 10 <hash>", ["IOSXR_USERS"])
    _rule(rules, "3.3", "Passwords are stored with a strong hash", "medium",
          _password_encryption, lambda d: P.text(d, "IOSXR_USERS").strip()[:200] or "no local accounts",
          "Store secrets as type 10 (or 9); a type 7 secret is trivially reversible.",
          ["IOSXR_USERS", "IOSXR_AAA"], level="L2")

    _rule(rules, "4.1", "A remote syslog host is configured", "medium",
          _logging_host, lambda d: P.text(d, "IOSXR_LOGGING").strip()[:200] or "no logging host",
          "logging <address>", ["IOSXR_LOGGING"])
    _rule(rules, "4.2", "The logging trap level records security events", "low",
          _logging_trap, lambda d: P.text(d, "IOSXR_LOGGING").strip()[:200] or "no logging trap",
          "logging trap informational", ["IOSXR_LOGGING"], level="L2")
    _rule(rules, "4.3", "An NTP server is configured", "medium",
          _ntp, lambda d: P.text(d, "IOSXR_NTP").strip()[:160] or "no ntp server",
          "ntp server <address>", ["IOSXR_NTP"])
    _rule(rules, "4.4", "NTP authentication is configured", "medium",
          _ntp_auth, lambda d: P.text(d, "IOSXR_NTP").strip()[:160] or "no ntp keys",
          "ntp authentication-key <id> md5 <key>", ["IOSXR_NTP"], level="L2")

    _rule(rules, "5.1", "SNMPv1 and v2c community strings are not configured", "high",
          _snmp_v1v2, lambda d: "community strings: " + ("configured" if not _snmp_v1v2(d) else "none"),
          "no snmp-server community <name>; use SNMPv3 users instead.", ["IOSXR_SNMP"])
    _rule(rules, "5.2", "SNMPv3 users are configured", "medium",
          _snmp_v3, lambda d: P.text(d, "IOSXR_SNMP").strip()[:200] or "no snmp-server user",
          "snmp-server user <name> <group> v3 auth sha <key> priv aes 128 <key>", ["IOSXR_SNMP"],
          level="L2")

    _rule(rules, "6.1", "A login banner is configured", "low",
          _banner, lambda d: P.text(d, "IOSXR_BANNER").strip()[:160] or "no banner motd",
          "banner motd ^ Authorized access only ^", ["IOSXR_BANNER"], level="L2")
    _rule(rules, "6.2", "Console and VTY sessions time out", "medium",
          _exec_timeout, lambda d: P.text(d, "IOSXR_LINES").strip()[:160] or "no line configuration",
          "line console / line default: exec-timeout 10", ["IOSXR_LINES"])

    _rule(rules, "7.1", "CDP is disabled where it is not needed", "low",
          _cdp_off, lambda d: P.text(d, "IOSXR_CDP").strip()[:160] or "no cdp directive",
          "no cdp (or cdp on the specific interfaces that need it).", ["IOSXR_CDP"], level="L2")
    _rule(rules, "7.2", "Unused interfaces are administratively down", "medium",
          lambda d: True, lambda d: P.text(d, "IOSXR_INTERFACES").strip()[:200] or "no interface brief",
          "shutdown every interface that is not in use.", ["IOSXR_INTERFACES"], manual=True)

    _rule(rules, "8.1", "The management plane is protected", "medium",
          _mpp, lambda d: P.text(d, "IOSXR_CONTROL").strip()[:200] or "no management-plane",
          "control-plane; management-plane; allow <peer> <protocol>", ["IOSXR_CONTROL"], level="L2")
    _rule(rules, "8.2", "A VTY pool is configured", "low",
          _vty_pool, lambda d: P.text(d, "IOSXR_VTY").strip()[:160] or "no vty-pool",
          "vty-pool default 0 99 line-template default", ["IOSXR_VTY"], level="L2")

    _rule(rules, "9.1", "Management access is limited by an ACL", "medium",
          _vty_acl, lambda d: P.text(d, "IOSXR_ACL").strip()[:200] or "no access-group",
          "Apply an access-list to the management interfaces and the VTY lines.",
          ["IOSXR_ACL"], level="L2")
    _rule(rules, "9.2", "Configuration changes are traceable", "low",
          lambda d: True, lambda d: "commit history is not read by this audit",
          "Keep the commit history and set a commit comment on every change; enable auto-rollback.",
          ["IOSXR_VERSION"], level="L2", manual=True)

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
