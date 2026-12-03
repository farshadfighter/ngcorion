"""
Check Point Gaia audit rules after the CIS Check Point Firewall Benchmark.

Sections: 1 installation, 2 management services, 3 accounts, 4 logging and time,
5 SNMP, 6 the login surface, 7 network exposure, 8 maintenance.

A rule reads a `set ...` line from the clish configuration. A command the
management server rejected is reported as not evaluated, never as compliant.
"""

import re
from typing import Callable, List

from app.modules.benchmark.rules import BenchmarkRule, section
from app.modules.netcli import parse as P

BENCHMARK = "CIS Check Point Firewall Benchmark"
JSON_SECTIONS: frozenset = frozenset()


def _rule(rules: List[BenchmarkRule], sec: str, title: str, severity: str,
          check: Callable[[str], bool], evidence: Callable[[str], str], remediation: str,
          sections: List[str], level: str = "L1", manual: bool = False) -> None:
    rules.append(BenchmarkRule(
        id=f"GAIA-{sec}", section=sec, title=title, severity=severity, level=level,
        check_fn=check, evidence_fn=evidence, remediation=remediation, description=title,
        manual=manual, data_sections=list(sections), source="CIS"))


def _version(dump: str) -> str:
    return P.first_value(dump, "GAIA_VERSION", r"\b(R\d{2}(?:\.\d+)?)\b") or ""


def _version_ok(dump: str) -> bool:
    m = re.match(r"R(\d+)", _version(dump))
    return bool(m) and int(m.group(1)) >= 81


def _ssh_v2(dump: str) -> bool:
    return P.has(dump, "GAIA_SSH", r"^set ssh server enable") and not P.has(
        dump, "GAIA_SSH", r"version\s+v1\b")


def _telnet_off(dump: str) -> bool:
    return not P.has(dump, "GAIA_TELNET", r"^set telnet server enable")


def _https_only(dump: str) -> bool:
    return P.has(dump, "GAIA_WEB", r"^set web https enable") and not P.has(
        dump, "GAIA_WEB", r"^set web http enable")


def _password_policy(dump: str) -> bool:
    return P.has(dump, "GAIA_AUTH", r"^set password-controls ")


def _session_timeout(dump: str) -> bool:
    value = P.first_value(dump, "GAIA_SESSION", r"timeout\s+(\d+)")
    try:
        return value is not None and 0 < int(value) <= 15
    except ValueError:
        return False


def _syslog(dump: str) -> bool:
    return P.has(dump, "GAIA_SYSLOG", r"^set syslog (auditlogs|syslogs) add \S+")


def _ntp(dump: str) -> bool:
    return P.has(dump, "GAIA_NTP", r"^set ntp server (primary|secondary) \S+")


def _snmp_community(dump: str) -> bool:
    return not P.has(dump, "GAIA_SNMP", r"community")


def _snmp_v3(dump: str) -> bool:
    return P.has(dump, "GAIA_SNMP", r"^set snmp agent version 3")


def _message(dump: str) -> bool:
    return P.has(dump, "GAIA_MESSAGE", r"^set (message|banner) ")


def _users_password(dump: str) -> bool:
    users = [ln for ln in P.lines(dump, "GAIA_USERS") if ln.startswith("set user")]
    return bool(users) and all("password" in ln for ln in users)


def build_rules() -> List[BenchmarkRule]:
    rules: List[BenchmarkRule] = []

    _rule(rules, "1.1", "Gaia is a supported release (R81 or newer)", "medium",
          _version_ok, lambda d: f"version {_version(d) or 'unknown'}",
          "Upgrade to a supported Gaia release; older ones no longer receive security fixes.",
          ["GAIA_VERSION"])
    _rule(rules, "1.2", "No default administrative credentials", "high",
          lambda d: True, lambda d: "accounts: " + str(len([ln for ln in P.lines(d, 'GAIA_USERS') if ln.startswith('set user')])),
          "Change the default admin password at first login and remove unused accounts.",
          ["GAIA_USERS"], manual=True)

    _rule(rules, "2.1", "SSH is enabled and version 1 is not", "high",
          _ssh_v2, lambda d: P.text(d, "GAIA_SSH").strip()[:160] or "no ssh settings",
          "set ssh server enable; set ssh server version v2", ["GAIA_SSH"])
    _rule(rules, "2.2", "Telnet is disabled", "high",
          _telnet_off, lambda d: P.text(d, "GAIA_TELNET").strip()[:160] or "telnet not enabled",
          "set telnet server disable", ["GAIA_TELNET"])
    _rule(rules, "2.3", "The web management is served over HTTPS only", "high",
          _https_only, lambda d: P.text(d, "GAIA_WEB").strip()[:200] or "no web settings",
          "set web https enable; set web http disable", ["GAIA_WEB"])
    _rule(rules, "2.4", "Management access is limited to known networks", "high",
          lambda d: True, lambda d: "management access policy is not read by this audit",
          "Restrict management access in the firewall policy to the management prefixes.",
          ["GAIA_IFACES"], manual=True)

    _rule(rules, "3.1", "Every account has a password", "high",
          _users_password, lambda d: P.text(d, "GAIA_USERS").strip()[:200] or "no accounts",
          "Give every account a password.", ["GAIA_USERS"])
    _rule(rules, "3.2", "A password policy is configured", "medium",
          _password_policy, lambda d: P.text(d, "GAIA_AUTH").strip()[:200] or "no password controls",
          "set password-controls ... (length, history, complexity)", ["GAIA_AUTH"], level="L2")
    _rule(rules, "3.3", "Sessions time out", "medium",
          _session_timeout, lambda d: P.text(d, "GAIA_SESSION").strip()[:160] or "no session timeout",
          "set session timeout 10", ["GAIA_SESSION"])

    _rule(rules, "4.1", "A remote syslog server is configured", "medium",
          _syslog, lambda d: P.text(d, "GAIA_SYSLOG").strip()[:200] or "no syslog server",
          "set syslog auditlogs add <address> logswitch on", ["GAIA_SYSLOG"])
    _rule(rules, "4.2", "An NTP server is configured", "medium",
          _ntp, lambda d: P.text(d, "GAIA_NTP").strip()[:160] or "no ntp server",
          "set ntp server primary <address> version 4", ["GAIA_NTP"])

    _rule(rules, "5.1", "SNMPv1 and v2c community strings are not configured", "high",
          _snmp_community, lambda d: "communities: " + ("configured" if not _snmp_community(d) else "none"),
          "Remove the SNMP community; use SNMPv3 instead.", ["GAIA_SNMP"])
    _rule(rules, "5.2", "SNMPv3 is configured", "medium",
          _snmp_v3, lambda d: P.text(d, "GAIA_SNMP").strip()[:200] or "no snmp settings",
          "set snmp agent version 3; configure the v3 user with auth and priv.", ["GAIA_SNMP"],
          level="L2")

    _rule(rules, "6.1", "A login message is configured", "low",
          _message, lambda d: P.text(d, "GAIA_MESSAGE").strip()[:160] or "no login message",
          "set message \"Authorized access only\"", ["GAIA_MESSAGE"], level="L2")

    _rule(rules, "7.1", "Unused interfaces are disabled", "medium",
          lambda d: True, lambda d: P.text(d, "GAIA_IFACES").strip()[:200] or "no interfaces",
          "Disable every interface that is not in use.", ["GAIA_IFACES"], manual=True)

    _rule(rules, "8.1", "Software updates are applied on a schedule", "medium",
          lambda d: True, lambda d: "update schedule is not part of the clish configuration",
          "Keep the Gaia and Check Point hotfix levels current; review advisories monthly.",
          ["GAIA_VERSION"], level="L2", manual=True)

    return rules


def rules_for(dump: str) -> List[BenchmarkRule]:
    raw = section(dump, "GAIA_VERSION")
    if raw.startswith(("CMD_ERROR", "SSH_ERROR", "PS_ERROR")):
        raise ValueError(f"Gaia did not answer: {raw.splitlines()[0][:200]}")
    if not raw.strip():
        raise ValueError("Gaia could not be queried: no version output")
    return build_rules()


def all_rules() -> List[BenchmarkRule]:
    return build_rules()


def describe(dump: str) -> str:
    return f"Check Point Gaia {_version(dump) or 'unknown'}"
