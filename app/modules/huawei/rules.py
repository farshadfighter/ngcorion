"""
Huawei VRP audit rules after the CIS Huawei VRP Benchmark.

Sections: 1 installation, 2 management protocols, 3 AAA and accounts, 4 logging
and time, 5 SNMP, 6 the login surface, 7 discovery and ports, 8 access control.

A rule reads the `include`d configuration lines. A command the device rejected is
reported as not evaluated, never as compliant.
"""

import re
from typing import Callable, List

from app.modules.benchmark.rules import BenchmarkRule, section
from app.modules.netcli import parse as P

BENCHMARK = "CIS Huawei VRP Benchmark"
JSON_SECTIONS: frozenset = frozenset()


def _rule(rules: List[BenchmarkRule], sec: str, title: str, severity: str,
          check: Callable[[str], bool], evidence: Callable[[str], str], remediation: str,
          sections: List[str], level: str = "L1", manual: bool = False) -> None:
    rules.append(BenchmarkRule(
        id=f"HUAWEI-{sec}", section=sec, title=title, severity=severity, level=level,
        check_fn=check, evidence_fn=evidence, remediation=remediation, description=title,
        manual=manual, data_sections=list(sections), source="CIS"))


def _version(dump: str) -> str:
    return P.first_value(dump, "HUAWEI_VERSION", r"Version\s+(\S+)") or ""


def _version_ok(dump: str) -> bool:
    m = re.match(r"(\d+)\.", _version(dump))
    return bool(m) and int(m.group(1)) >= 5


def _ssh_on(dump: str) -> bool:
    return P.has(dump, "HUAWEI_SSH", r"^\s*stelnet\s+server\s+enable")


def _ssh_v2(dump: str) -> bool:
    return not P.has(dump, "HUAWEI_SSH", r"ssh\s+server\s+version\s+1\b") and not P.has(
        dump, "HUAWEI_SSH", r"ssh\s+server\s+compatible-ssh1x\s+enable")


def _telnet_off(dump: str) -> bool:
    return not P.has(dump, "HUAWEI_TELNET", r"^\s*telnet\s+server\s+enable")


def _http_off(dump: str) -> bool:
    return not P.has(dump, "HUAWEI_HTTP", r"^\s*(http|http secure-server|http server)\s+enable") and \
        not P.has(dump, "HUAWEI_HTTP", r"^\s*(http secure-server enable|http server enable)\s*$")


def _aaa_login(dump: str) -> bool:
    return P.has(dump, "HUAWEI_VTY", r"authentication-mode\s+aaa")


def _users_have_password(dump: str) -> bool:
    users = [ln for ln in P.lines(dump, "HUAWEI_USERS") if ln.startswith("local-user")]
    return bool(users) and all("password" in ln for ln in users)


def _password_policy(dump: str) -> bool:
    return P.has(dump, "HUAWEI_AAA", r"password\s+(complexity|policy)") or P.has(
        dump, "HUAWEI_AAA", r"local-aaa-user\s+password\s+policy")


def _syslog(dump: str) -> bool:
    return P.has(dump, "HUAWEI_LOG", r"info-center\s+loghost\s+\S+")


def _ntp(dump: str) -> bool:
    return P.has(dump, "HUAWEI_NTP", r"ntp-service\s+(unicast-server|server)\s+\S+")


def _snmp_community(dump: str) -> bool:
    return not P.has(dump, "HUAWEI_SNMP", r"^snmp-agent\s+community\b")


def _snmp_v3(dump: str) -> bool:
    return P.has(dump, "HUAWEI_SNMP", r"snmp-agent\s+(sys-info\s+version\s+v3|usm-user\s+v3)")


def _header(dump: str) -> bool:
    return P.has(dump, "HUAWEI_HEADER", r"^\s*header\s+login\s+information")


def _idle_timeout(dump: str) -> bool:
    values = re.findall(r"idle-timeout\s+(\d+)", P.text(dump, "HUAWEI_VTY"), re.M)
    return bool(values) and all(int(v) <= 10 for v in values)


def _vty_acl(dump: str) -> bool:
    return P.has(dump, "HUAWEI_VTY", r"acl\s+\S+\s+inbound") or P.has(
        dump, "HUAWEI_VTY", r"traffic-filter\s+\S+\s+inbound")


def _lldp_off(dump: str) -> bool:
    return P.has(dump, "HUAWEI_LLDP", r"undo\s+lldp\s+enable") or not P.has(
        dump, "HUAWEI_LLDP", r"lldp\s+enable")


def build_rules() -> List[BenchmarkRule]:
    rules: List[BenchmarkRule] = []

    _rule(rules, "1.1", "VRP is a supported release", "medium",
          _version_ok, lambda d: f"version {_version(d) or 'unknown'}",
          "Upgrade to a supported VRP release; older ones no longer receive security fixes.",
          ["HUAWEI_VERSION"])
    _rule(rules, "1.2", "No default administrative credentials", "high",
          lambda d: True, lambda d: f"accounts: {len([ln for ln in P.lines(d, 'HUAWEI_USERS') if ln.startswith('local-user')])}",
          "Remove the factory account and set an administrative password at first login.",
          ["HUAWEI_USERS"], manual=True)

    _rule(rules, "2.1", "SSH (stelnet) is enabled", "high",
          _ssh_on, lambda d: P.text(d, "HUAWEI_SSH").strip()[:160] or "no ssh settings",
          "stelnet server enable", ["HUAWEI_SSH"])
    _rule(rules, "2.2", "SSH version 1 is not accepted", "high",
          _ssh_v2, lambda d: P.text(d, "HUAWEI_SSH").strip()[:160] or "no ssh settings",
          "undo ssh server compatible-ssh1x enable", ["HUAWEI_SSH"])
    _rule(rules, "2.3", "Telnet is disabled", "high",
          _telnet_off, lambda d: P.text(d, "HUAWEI_TELNET").strip()[:160] or "telnet not enabled",
          "undo telnet server enable", ["HUAWEI_TELNET"])
    _rule(rules, "2.4", "The HTTP server is disabled", "high",
          _http_off, lambda d: P.text(d, "HUAWEI_HTTP").strip()[:160] or "http not enabled",
          "undo http server enable; undo http secure-server enable", ["HUAWEI_HTTP"])

    _rule(rules, "3.1", "VTY access uses AAA authentication", "high",
          _aaa_login, lambda d: P.text(d, "HUAWEI_VTY").strip()[:200] or "no user-interface settings",
          "user-interface vty 0 4; authentication-mode aaa", ["HUAWEI_VTY"])
    _rule(rules, "3.2", "Every local account has a password", "high",
          _users_have_password, lambda d: P.text(d, "HUAWEI_USERS").strip()[:200] or "no local accounts",
          "local-user <name> password irreversible-cipher <value>", ["HUAWEI_USERS"])
    _rule(rules, "3.3", "A password policy is configured", "medium",
          _password_policy, lambda d: P.text(d, "HUAWEI_AAA").strip()[:200] or "no password policy",
          "local-aaa-user password policy administrator; password complexity ...", ["HUAWEI_AAA"],
          level="L2")
    _rule(rules, "3.4", "Accounts have only the privilege they need", "medium",
          lambda d: True, lambda d: P.text(d, "HUAWEI_USERS").strip()[:200] or "no local accounts",
          "Set privilege level 1-14 for operators instead of 15.", ["HUAWEI_USERS"], level="L2",
          manual=True)

    _rule(rules, "4.1", "A remote syslog host is configured", "medium",
          _syslog, lambda d: P.text(d, "HUAWEI_LOG").strip()[:200] or "no loghost",
          "info-center loghost <address>", ["HUAWEI_LOG"])
    _rule(rules, "4.2", "An NTP server is configured", "medium",
          _ntp, lambda d: P.text(d, "HUAWEI_NTP").strip()[:160] or "no ntp server",
          "ntp-service unicast-server <address>", ["HUAWEI_NTP"])

    _rule(rules, "5.1", "SNMPv1 and v2c community strings are not configured", "high",
          _snmp_community, lambda d: "communities: " + ("configured" if not _snmp_community(d) else "none"),
          "undo snmp-agent community <name>; use SNMPv3 instead.", ["HUAWEI_SNMP"])
    _rule(rules, "5.2", "SNMPv3 is configured", "medium",
          _snmp_v3, lambda d: P.text(d, "HUAWEI_SNMP").strip()[:200] or "no snmp settings",
          "snmp-agent sys-info version v3; snmp-agent usm-user v3 ...", ["HUAWEI_SNMP"], level="L2")

    _rule(rules, "6.1", "A login header is configured", "low",
          _header, lambda d: P.text(d, "HUAWEI_HEADER").strip()[:160] or "no header",
          "header login information \"Authorized access only\"", ["HUAWEI_HEADER"], level="L2")
    _rule(rules, "6.2", "VTY sessions time out", "medium",
          _idle_timeout, lambda d: P.text(d, "HUAWEI_VTY").strip()[:200] or "no idle-timeout",
          "user-interface vty 0 4; idle-timeout 10 0", ["HUAWEI_VTY"])

    _rule(rules, "7.1", "LLDP is disabled where it is not needed", "low",
          _lldp_off, lambda d: P.text(d, "HUAWEI_LLDP").strip()[:160] or "lldp not configured",
          "undo lldp enable globally, or on the interfaces that do not need discovery.",
          ["HUAWEI_LLDP"], level="L2")
    _rule(rules, "7.2", "Unused interfaces are shutdown", "medium",
          lambda d: True, lambda d: P.text(d, "HUAWEI_IFACES").strip()[:200] or "no interfaces",
          "shutdown every interface that is not in use.", ["HUAWEI_IFACES"], manual=True)

    _rule(rules, "8.1", "Management access is limited by an ACL", "medium",
          _vty_acl, lambda d: P.text(d, "HUAWEI_VTY").strip()[:200] or "no acl on the vty",
          "user-interface vty 0 4; acl <number> inbound", ["HUAWEI_VTY", "HUAWEI_ACL"])

    return rules


def rules_for(dump: str) -> List[BenchmarkRule]:
    raw = section(dump, "HUAWEI_VERSION")
    if raw.startswith(("CMD_ERROR", "SSH_ERROR", "PS_ERROR")):
        raise ValueError(f"VRP did not answer: {raw.splitlines()[0][:200]}")
    if not raw.strip():
        raise ValueError("VRP could not be queried: no version output")
    return build_rules()


def all_rules() -> List[BenchmarkRule]:
    return build_rules()


def describe(dump: str) -> str:
    return f"Huawei VRP {_version(dump) or 'unknown'}"
