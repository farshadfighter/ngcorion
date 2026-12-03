"""
Palo Alto PAN-OS audit rules after the CIS Palo Alto Networks Benchmark.

Sections: 1 installation, 2 management services, 3 administrators, 4 logging and
time, 5 SNMP, 6 the login surface, 7 network exposure, 8 the security policy.

The configuration is read as `set ...` lines. A command the firewall rejected is
reported as not evaluated, never as compliant.
"""

import re
from typing import Callable, List

from app.modules.benchmark.rules import BenchmarkRule, section
from app.modules.netcli import parse as P

BENCHMARK = "CIS Palo Alto Networks PAN-OS Benchmark"
JSON_SECTIONS: frozenset = frozenset()


def _rule(rules: List[BenchmarkRule], sec: str, title: str, severity: str,
          check: Callable[[str], bool], evidence: Callable[[str], str], remediation: str,
          sections: List[str], level: str = "L1", manual: bool = False) -> None:
    rules.append(BenchmarkRule(
        id=f"PANOS-{sec}", section=sec, title=title, severity=severity, level=level,
        check_fn=check, evidence_fn=evidence, remediation=remediation, description=title,
        manual=manual, data_sections=list(sections), source="CIS"))


def _version(dump: str) -> str:
    return P.first_value(dump, "PANOS_VERSION", r"sw-version:\s*(\S+)") or ""


def _version_ok(dump: str) -> bool:
    m = re.match(r"(\d+)\.", _version(dump))
    return bool(m) and int(m.group(1)) >= 10


def _ssh_v2(dump: str) -> bool:
    return not P.has(dump, "PANOS_SSH", r"version\s+1\b")


def _root_login_off(dump: str) -> bool:
    return P.has(dump, "PANOS_SSH", r"root-login\s+no\b")


def _mgmt_restricted(dump: str) -> bool:
    return P.has(dump, "PANOS_MGMT", r"^set deviceconfig system permitted-ip \S+")


def _users_have_password(dump: str) -> bool:
    users = set(re.findall(r"^set mgt-config users (\S+)", P.text(dump, "PANOS_USERS"), re.M))
    if not users:
        return False
    return all(P.has(dump, "PANOS_USERS", rf"^set mgt-config users {re.escape(u)} phash ")
               for u in users)


def _password_complexity(dump: str) -> bool:
    return P.has(dump, "PANOS_POLICY", r"^set mgt-config password-complexity ")


def _idle_timeout(dump: str) -> bool:
    value = P.first_value(dump, "PANOS_POLICY", r"idle-timeout\s+(\d+)")
    try:
        return value is not None and 0 < int(value) <= 15
    except ValueError:
        return False


def _banner(dump: str) -> bool:
    return P.has(dump, "PANOS_BANNER", r"login-banner")


def _syslog(dump: str) -> bool:
    return P.has(dump, "PANOS_SYSLOG", r"^set shared server-profiles \S+ server \S+ address \S+")


def _snmp_community(dump: str) -> bool:
    return not P.has(dump, "PANOS_SNMP", r"community-string")


def _snmp_v3(dump: str) -> bool:
    return P.has(dump, "PANOS_SNMP", r"v3-users")


def _ntp(dump: str) -> bool:
    return P.has(dump, "PANOS_NTP", r"ntp-server-address \S+")


def _dns(dump: str) -> bool:
    return P.has(dump, "PANOS_DNS", r"servers primary \S+")


def _no_any_any(dump: str) -> bool:
    """A security rule that permits any source to any destination on any
    application is the one rule a hardened firewall does not have.

    `| match` prints one line per attribute, each starting with the rule's name,
    so the lines are grouped by rule before the rule is judged.
    """
    rules = {}
    for line in P.text(dump, "PANOS_RULES").splitlines():
        m = re.match(r"set rulebase security rules (\S+) (.*)", line.strip())
        if m:
            rules.setdefault(m.group(1), []).append(m.group(2))
    for attributes in rules.values():
        joined = " ".join(attributes)
        if ("action allow" in joined and "source any" in joined
                and "destination any" in joined and "application any" in joined):
            return False
    return True


def _mgmt_zone(dump: str) -> bool:
    return P.has(dump, "PANOS_ZONES", r"^set zone \S+")


def build_rules() -> List[BenchmarkRule]:
    rules: List[BenchmarkRule] = []

    _rule(rules, "1.1", "PAN-OS is a supported release (10.x or newer)", "medium",
          _version_ok, lambda d: f"sw-version {_version(d) or 'unknown'}",
          "Upgrade to a supported PAN-OS release; older ones no longer receive security fixes.",
          ["PANOS_VERSION"])
    _rule(rules, "1.2", "The default administrator password was changed", "high",
          lambda d: True, lambda d: "administrators: " + str(len(re.findall(r'^set mgt-config users', P.text(d, 'PANOS_USERS'), re.M))),
          "Change the default admin password at first login.", ["PANOS_USERS"], manual=True)

    _rule(rules, "2.1", "SSH version 1 is not enabled", "high",
          _ssh_v2, lambda d: P.text(d, "PANOS_SSH").strip()[:160] or "no ssh settings",
          "set deviceconfig system ssh version 2", ["PANOS_SSH"])
    _rule(rules, "2.2", "Root login over SSH is disabled", "high",
          _root_login_off, lambda d: P.text(d, "PANOS_SSH").strip()[:160] or "no ssh settings",
          "set deviceconfig system ssh root-login no", ["PANOS_SSH"])
    _rule(rules, "2.3", "Management access is limited to known networks", "high",
          _mgmt_restricted, lambda d: P.text(d, "PANOS_MGMT").strip()[:200] or "no permitted-ip",
          "set deviceconfig system permitted-ip <management prefix>", ["PANOS_MGMT"])

    _rule(rules, "3.1", "Every administrator has a password", "high",
          _users_have_password, lambda d: P.text(d, "PANOS_USERS").strip()[:200] or "no administrators",
          "Give every administrator account a password.", ["PANOS_USERS"])
    _rule(rules, "3.2", "A password complexity profile is configured", "medium",
          _password_complexity, lambda d: P.text(d, "PANOS_POLICY").strip()[:200] or "no complexity profile",
          "set mgt-config password-complexity ... (length, character classes)", ["PANOS_POLICY"],
          level="L2")
    _rule(rules, "3.3", "An idle timeout is configured", "medium",
          _idle_timeout, lambda d: P.text(d, "PANOS_POLICY").strip()[:200] or "no idle timeout",
          "set deviceconfig system idle-timeout 10", ["PANOS_POLICY"])
    _rule(rules, "3.4", "Administrators have only the role they need", "medium",
          lambda d: True, lambda d: P.text(d, "PANOS_USERS").strip()[:200] or "no administrators",
          "Replace superuser with a role that fits the administrator's job.", ["PANOS_USERS"],
          level="L2", manual=True)

    _rule(rules, "4.1", "A syslog server profile is configured", "medium",
          _syslog, lambda d: P.text(d, "PANOS_SYSLOG").strip()[:200] or "no server profile",
          "Configure a syslog server profile and attach it to the log settings.", ["PANOS_SYSLOG"])
    _rule(rules, "4.2", "An NTP server is configured", "medium",
          _ntp, lambda d: P.text(d, "PANOS_NTP").strip()[:160] or "no ntp server",
          "set deviceconfig system ntp-servers primary-ntp-server ntp-server-address <address>",
          ["PANOS_NTP"])
    _rule(rules, "4.3", "DNS servers are configured", "low",
          _dns, lambda d: P.text(d, "PANOS_DNS").strip()[:160] or "no dns servers",
          "set deviceconfig system dns-setting servers primary <address>", ["PANOS_DNS"], level="L2")

    _rule(rules, "5.1", "SNMPv1 and v2c community strings are not configured", "high",
          _snmp_community, lambda d: "community strings: " + ("configured" if not _snmp_community(d) else "none"),
          "Remove the SNMP community string; use SNMPv3 users instead.", ["PANOS_SNMP"])
    _rule(rules, "5.2", "SNMPv3 users are configured", "medium",
          _snmp_v3, lambda d: P.text(d, "PANOS_SNMP").strip()[:200] or "no v3 users",
          "Configure an SNMPv3 user with auth and priv.", ["PANOS_SNMP"], level="L2")

    _rule(rules, "6.1", "A login banner is configured", "low",
          _banner, lambda d: P.text(d, "PANOS_BANNER").strip()[:160] or "no login banner",
          "set deviceconfig system login-banner \"Authorized access only\"", ["PANOS_BANNER"],
          level="L2")

    _rule(rules, "7.1", "The management interface is in a dedicated zone", "medium",
          _mgmt_zone, lambda d: P.text(d, "PANOS_ZONES").strip()[:200] or "no zones",
          "Keep the management interface in its own zone with no route to untrusted networks.",
          ["PANOS_ZONES"], level="L2", manual=True)

    _rule(rules, "8.1", "No security rule permits any source, destination and application", "high",
          _no_any_any, lambda d: P.text(d, "PANOS_RULES").strip()[:200] or "no security rules",
          "Replace any/any/any allow rules with the specific addresses and applications that "
          "are needed.", ["PANOS_RULES"])
    _rule(rules, "8.2", "The security policy is reviewed on a schedule", "low",
          lambda d: True, lambda d: "rule review dates are not part of the configuration",
          "Review the rule base at least annually and remove rules that no longer match traffic.",
          ["PANOS_RULES"], level="L2", manual=True)

    return rules


def rules_for(dump: str) -> List[BenchmarkRule]:
    raw = section(dump, "PANOS_VERSION")
    if raw.startswith(("CMD_ERROR", "SSH_ERROR", "PS_ERROR")):
        raise ValueError(f"PAN-OS did not answer: {raw.splitlines()[0][:200]}")
    if not raw.strip():
        raise ValueError("PAN-OS could not be queried: no system info")
    return build_rules()


def all_rules() -> List[BenchmarkRule]:
    return build_rules()


def describe(dump: str) -> str:
    return f"PAN-OS {_version(dump) or 'unknown'}"
