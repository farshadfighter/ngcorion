"""
H3C Comware audit rules after the CIS H3C Comware Benchmark.

Sections: 1 installation, 2 management protocols, 3 accounts, 4 logging and time,
5 SNMP, 6 the login surface, 7 discovery and ports, 8 access control.

A rule reads the `include`d configuration lines. A command the device rejected is
reported as not evaluated, never as compliant.
"""

import re
from typing import Callable, List

from app.modules.benchmark.rules import BenchmarkRule, section
from app.modules.netcli import parse as P

BENCHMARK = "CIS H3C Comware Benchmark"
JSON_SECTIONS: frozenset = frozenset()


def _rule(rules: List[BenchmarkRule], sec: str, title: str, severity: str,
          check: Callable[[str], bool], evidence: Callable[[str], str], remediation: str,
          sections: List[str], level: str = "L1", manual: bool = False) -> None:
    rules.append(BenchmarkRule(
        id=f"H3C-{sec}", section=sec, title=title, severity=severity, level=level,
        check_fn=check, evidence_fn=evidence, remediation=remediation, description=title,
        manual=manual, data_sections=list(sections), source="CIS"))


def _version(dump: str) -> str:
    return P.first_value(dump, "H3C_VERSION", r"Version\s+(\S+)") or ""


def _version_ok(dump: str) -> bool:
    m = re.match(r"(\d+)\.", _version(dump))
    return bool(m) and int(m.group(1)) >= 7


def _ssh_on(dump: str) -> bool:
    return P.has(dump, "H3C_SSH", r"^\s*ssh\s+server\s+enable")


def _ssh_v2(dump: str) -> bool:
    return not P.has(dump, "H3C_SSH", r"compatible-ssh1x\s+enable")


def _telnet_off(dump: str) -> bool:
    return not P.has(dump, "H3C_TELNET", r"^\s*telnet\s+server\s+enable")


def _http_off(dump: str) -> bool:
    return not P.has(dump, "H3C_HTTP", r"^\s*ip\s+http\s+(enable|secure-server\s+enable)")


def _aaa_login(dump: str) -> bool:
    return P.has(dump, "H3C_VTY", r"authentication-mode\s+scheme")


def _users_have_password(dump: str) -> bool:
    users = [ln for ln in P.lines(dump, "H3C_USERS") if ln.startswith("local-user")]
    return bool(users) and all("password" in ln for ln in users)


def _password_policy(dump: str) -> bool:
    return P.has(dump, "H3C_POLICY", r"^\s*password-control\s+(enable|length)")


def _syslog(dump: str) -> bool:
    return P.has(dump, "H3C_LOG", r"info-center\s+loghost\s+\S+")


def _ntp(dump: str) -> bool:
    return P.has(dump, "H3C_NTP", r"ntp-service\s+(unicast-server|unicast-peer)\s+\S+")


def _snmp_community(dump: str) -> bool:
    return not P.has(dump, "H3C_SNMP", r"^snmp-agent\s+community\b")


def _snmp_v3(dump: str) -> bool:
    return P.has(dump, "H3C_SNMP", r"snmp-agent\s+(sys-info\s+version\s+v3|usm-user\s+v3)")


def _header(dump: str) -> bool:
    return P.has(dump, "H3C_HEADER", r"^\s*header\s+login")


def _idle_timeout(dump: str) -> bool:
    values = re.findall(r"idle-timeout\s+(\d+)", P.text(dump, "H3C_VTY"), re.M)
    return bool(values) and all(int(v) <= 10 for v in values)


def _vty_acl(dump: str) -> bool:
    return P.has(dump, "H3C_VTY", r"^\s*acl\s+\d+\s+inbound") or P.has(
        dump, "H3C_VTY", r"traffic-filter\s+\S+\s+inbound")


def _lldp_off(dump: str) -> bool:
    return P.has(dump, "H3C_LLDP", r"undo\s+lldp\s+enable") or not P.has(
        dump, "H3C_LLDP", r"^\s*lldp\s+enable")


def build_rules() -> List[BenchmarkRule]:
    rules: List[BenchmarkRule] = []

    _rule(rules, "1.1", "Comware is a supported release (7.x or newer)", "medium",
          _version_ok, lambda d: f"version {_version(d) or 'unknown'}",
          "Upgrade to a supported Comware release; older ones no longer receive security fixes.",
          ["H3C_VERSION"])
    _rule(rules, "1.2", "No default administrative credentials", "high",
          lambda d: True, lambda d: f"accounts: {len([ln for ln in P.lines(d, 'H3C_USERS') if ln.startswith('local-user')])}",
          "Remove the factory account and set an administrative password at first login.",
          ["H3C_USERS"], manual=True)

    _rule(rules, "2.1", "SSH is enabled", "high",
          _ssh_on, lambda d: P.text(d, "H3C_SSH").strip()[:160] or "no ssh settings",
          "ssh server enable", ["H3C_SSH"])
    _rule(rules, "2.2", "SSH version 1 is not accepted", "high",
          _ssh_v2, lambda d: P.text(d, "H3C_SSH").strip()[:160] or "no ssh settings",
          "undo ssh server compatible-ssh1x enable", ["H3C_SSH"])
    _rule(rules, "2.3", "Telnet is disabled", "high",
          _telnet_off, lambda d: P.text(d, "H3C_TELNET").strip()[:160] or "telnet not enabled",
          "undo telnet server enable", ["H3C_TELNET"])
    _rule(rules, "2.4", "The HTTP server is disabled", "high",
          _http_off, lambda d: P.text(d, "H3C_HTTP").strip()[:160] or "http not enabled",
          "undo ip http enable; undo ip https enable", ["H3C_HTTP"])

    _rule(rules, "3.1", "VTY access uses scheme authentication", "high",
          _aaa_login, lambda d: P.text(d, "H3C_VTY").strip()[:200] or "no user-interface settings",
          "user-interface vty 0 4; authentication-mode scheme", ["H3C_VTY"])
    _rule(rules, "3.2", "Every local account has a password", "high",
          _users_have_password, lambda d: P.text(d, "H3C_USERS").strip()[:200] or "no local accounts",
          "local-user <name> password simple|cipher <value>", ["H3C_USERS"])
    _rule(rules, "3.3", "A password control policy is enabled", "medium",
          _password_policy, lambda d: P.text(d, "H3C_POLICY").strip()[:200] or "no password control",
          "password-control enable; password-control length 12", ["H3C_POLICY"], level="L2")
    _rule(rules, "3.4", "Accounts have only the privilege they need", "medium",
          lambda d: True, lambda d: P.text(d, "H3C_USERS").strip()[:200] or "no local accounts",
          "Set network-operator (level 1-14) for operators instead of network-admin.", ["H3C_USERS"],
          level="L2", manual=True)

    _rule(rules, "4.1", "A remote syslog host is configured", "medium",
          _syslog, lambda d: P.text(d, "H3C_LOG").strip()[:200] or "no loghost",
          "info-center loghost <address>", ["H3C_LOG"])
    _rule(rules, "4.2", "An NTP server is configured", "medium",
          _ntp, lambda d: P.text(d, "H3C_NTP").strip()[:160] or "no ntp server",
          "ntp-service unicast-server <address>", ["H3C_NTP"])

    _rule(rules, "5.1", "SNMPv1 and v2c community strings are not configured", "high",
          _snmp_community, lambda d: "communities: " + ("configured" if not _snmp_community(d) else "none"),
          "undo snmp-agent community <name>; use SNMPv3 instead.", ["H3C_SNMP"])
    _rule(rules, "5.2", "SNMPv3 is configured", "medium",
          _snmp_v3, lambda d: P.text(d, "H3C_SNMP").strip()[:200] or "no snmp settings",
          "snmp-agent sys-info version v3; snmp-agent usm-user v3 ...", ["H3C_SNMP"], level="L2")

    _rule(rules, "6.1", "A login header is configured", "low",
          _header, lambda d: P.text(d, "H3C_HEADER").strip()[:160] or "no header",
          "header login \"Authorized access only\"", ["H3C_HEADER"], level="L2")
    _rule(rules, "6.2", "VTY sessions time out", "medium",
          _idle_timeout, lambda d: P.text(d, "H3C_VTY").strip()[:200] or "no idle-timeout",
          "user-interface vty 0 4; idle-timeout 10 0", ["H3C_VTY"])

    _rule(rules, "7.1", "LLDP is disabled where it is not needed", "low",
          _lldp_off, lambda d: P.text(d, "H3C_LLDP").strip()[:160] or "lldp not configured",
          "undo lldp enable globally, or on the interfaces that do not need discovery.",
          ["H3C_LLDP"], level="L2")
    _rule(rules, "7.2", "Unused interfaces are shutdown", "medium",
          lambda d: True, lambda d: P.text(d, "H3C_IFACES").strip()[:200] or "no interfaces",
          "shutdown every interface that is not in use.", ["H3C_IFACES"], manual=True)

    _rule(rules, "8.1", "Management access is limited by an ACL", "medium",
          _vty_acl, lambda d: P.text(d, "H3C_VTY").strip()[:200] or "no acl on the vty",
          "user-interface vty 0 4; acl <number> inbound", ["H3C_VTY"])

    return rules


def rules_for(dump: str) -> List[BenchmarkRule]:
    raw = section(dump, "H3C_VERSION")
    if raw.startswith(("CMD_ERROR", "SSH_ERROR", "PS_ERROR")):
        raise ValueError(f"Comware did not answer: {raw.splitlines()[0][:200]}")
    if not raw.strip():
        raise ValueError("Comware could not be queried: no version output")
    return build_rules()


def all_rules() -> List[BenchmarkRule]:
    return build_rules()


def describe(dump: str) -> str:
    return f"H3C Comware {_version(dump) or 'unknown'}"
