"""
Juniper Junos audit rules after the CIS Juniper Junos Benchmark.

Sections: 1 installation, 2 management services, 3 accounts and authentication,
4 time and logging, 5 SNMP, 6 the login surface, 7 discovery and ports, 8 the
control plane, 9 configuration management.

The configuration is read as `set ...` lines. A command the device rejected is
reported as not evaluated, never as compliant.
"""

import re
from typing import Callable, List

from app.modules.benchmark.rules import BenchmarkRule, section
from app.modules.netcli import parse as P

BENCHMARK = "CIS Juniper Junos Benchmark"
JSON_SECTIONS: frozenset = frozenset()


def _rule(rules: List[BenchmarkRule], sec: str, title: str, severity: str,
          check: Callable[[str], bool], evidence: Callable[[str], str], remediation: str,
          sections: List[str], level: str = "L1", manual: bool = False) -> None:
    rules.append(BenchmarkRule(
        id=f"JUNOS-{sec}", section=sec, title=title, severity=severity, level=level,
        check_fn=check, evidence_fn=evidence, remediation=remediation, description=title,
        manual=manual, data_sections=list(sections), source="CIS"))


def _release(dump: str) -> str:
    return P.first_value(dump, "JUNOS_VERSION", r"Junos:\s+(\S+)") or ""


def _version_ok(dump: str) -> bool:
    m = re.match(r"(\d+)\.", _release(dump))
    return bool(m) and int(m.group(1)) >= 20


def _ssh_on(dump: str) -> bool:
    return P.has(dump, "JUNOS_SERVICES", r"^set system services ssh\b")


def _telnet_off(dump: str) -> bool:
    return not P.has(dump, "JUNOS_SERVICES", r"^set system services telnet\b")


def _web_off(dump: str) -> bool:
    return not P.has(dump, "JUNOS_SERVICES", r"^set system services web-management\b")


def _root_login_deny(dump: str) -> bool:
    return P.has(dump, "JUNOS_SERVICES", r"^set system services ssh root-login deny\b")


def _auth_order(dump: str) -> bool:
    return P.has(dump, "JUNOS_AUTH", r"^set system authentication-order .+")


def _users_authenticated(dump: str) -> bool:
    users = re.findall(r"^set system login user (\S+)", P.text(dump, "JUNOS_LOGIN"), re.M)
    if not users:
        return False
    return all(P.has(dump, "JUNOS_LOGIN", rf"^set system login user {re.escape(u)} authentication ")
               for u in set(users))


def _password_length(dump: str) -> bool:
    value = P.first_value(dump, "JUNOS_LOGIN", r"minimum-length\s+(\d+)")
    try:
        return value is not None and int(value) >= 12
    except ValueError:
        return False


def _root_authenticated(dump: str) -> bool:
    return P.has(dump, "JUNOS_ROOT", r"^set system root-authentication (encrypted-password|ssh-)")


def _syslog_host(dump: str) -> bool:
    return P.has(dump, "JUNOS_SYSLOG", r"^set system syslog host \S+")


def _syslog_any(dump: str) -> bool:
    return P.has(dump, "JUNOS_SYSLOG", r"^set system syslog host \S+ any (any|notice|info)")


def _ntp(dump: str) -> bool:
    return P.has(dump, "JUNOS_NTP", r"^set system ntp server \S+")


def _ntp_auth(dump: str) -> bool:
    return P.has(dump, "JUNOS_NTP", r"^set system ntp authentication-key \d+")


def _snmp_community(dump: str) -> bool:
    return not P.has(dump, "JUNOS_SNMP", r"^set snmp community\b")


def _snmp_v3(dump: str) -> bool:
    return P.has(dump, "JUNOS_SNMP", r"^set snmp v3 usm local-engine user \S+")


def _login_message(dump: str) -> bool:
    return P.has(dump, "JUNOS_LOGIN", r"^set system login message ")


def _idle_timeout(dump: str) -> bool:
    """The timeout may be configured on the login class or on the ssh service; the
    audit reads both slices and accepts either."""
    return P.has(dump, "JUNOS_SERVICES", r"^set system services ssh client-alive-count-max\b") or \
        P.has(dump, "JUNOS_LOGIN", r"^set system login idle-timeout \d+") or \
        P.has(dump, "JUNOS_SERVICES", r"^set system login idle-timeout \d+")


def _lldp_off(dump: str) -> bool:
    return not P.has(dump, "JUNOS_LLDP", r"^set protocols lldp interface all\b")


def _filter_loopback(dump: str) -> bool:
    return P.has(dump, "JUNOS_FIREWALL", r"^set interfaces lo0 .* filter (input|output) \S+")


def _commit_archive(dump: str) -> bool:
    return P.has(dump, "JUNOS_COMMIT", r"^set system commit archive\b") or P.has(
        dump, "JUNOS_COMMIT", r"^set system archival configuration\b")


def build_rules() -> List[BenchmarkRule]:
    rules: List[BenchmarkRule] = []

    _rule(rules, "1.1", "Junos is a supported release (20 or newer)", "medium",
          _version_ok, lambda d: f"Junos {_release(d) or 'unknown'}",
          "Upgrade to a supported Junos release; older ones no longer receive security fixes.",
          ["JUNOS_VERSION"])
    _rule(rules, "1.2", "No default administrative credentials", "high",
          lambda d: True, lambda d: "accounts: " + str(len(re.findall(r'^set system login user', P.text(d, 'JUNOS_LOGIN'), re.M))),
          "Remove the factory account and set the root password at first login.",
          ["JUNOS_LOGIN"], manual=True)

    _rule(rules, "2.1", "SSH is enabled", "high",
          _ssh_on, lambda d: P.text(d, "JUNOS_SERVICES").strip()[:200] or "no ssh service",
          "set system services ssh", ["JUNOS_SERVICES"])
    _rule(rules, "2.2", "Telnet is disabled", "high",
          _telnet_off, lambda d: P.text(d, "JUNOS_SERVICES").strip()[:200] or "telnet not enabled",
          "delete system services telnet", ["JUNOS_SERVICES"])
    _rule(rules, "2.3", "Web management is disabled", "high",
          _web_off, lambda d: P.text(d, "JUNOS_SERVICES").strip()[:200] or "web management disabled",
          "delete system services web-management", ["JUNOS_SERVICES"])
    _rule(rules, "2.4", "Root cannot log in over SSH", "high",
          _root_login_deny, lambda d: P.text(d, "JUNOS_SERVICES").strip()[:200] or "no ssh service",
          "set system services ssh root-login deny", ["JUNOS_SERVICES"])

    _rule(rules, "3.1", "An authentication order is configured", "medium",
          _auth_order, lambda d: P.text(d, "JUNOS_AUTH").strip()[:160] or "no authentication-order",
          "set system authentication-order [ tacplus password ]", ["JUNOS_AUTH"])
    _rule(rules, "3.2", "Every account has authentication configured", "high",
          _users_authenticated, lambda d: P.text(d, "JUNOS_LOGIN").strip()[:200] or "no local accounts",
          "Give every account an encrypted password or an SSH key.", ["JUNOS_LOGIN"])
    _rule(rules, "3.3", "A minimum password length is set", "medium",
          _password_length, lambda d: P.text(d, "JUNOS_LOGIN").strip()[:200] or "no password policy",
          "set system login password minimum-length 12", ["JUNOS_LOGIN"], level="L2")
    _rule(rules, "3.4", "Root has authentication configured", "high",
          _root_authenticated, lambda d: P.text(d, "JUNOS_ROOT").strip()[:160] or "no root-authentication",
          "set system root-authentication encrypted-password <hash> (or an SSH key).", ["JUNOS_ROOT"])

    _rule(rules, "4.1", "A remote syslog host is configured", "medium",
          _syslog_host, lambda d: P.text(d, "JUNOS_SYSLOG").strip()[:200] or "no syslog host",
          "set system syslog host <address> any any", ["JUNOS_SYSLOG"])
    _rule(rules, "4.2", "All facilities are logged at notice or better", "low",
          _syslog_any, lambda d: P.text(d, "JUNOS_SYSLOG").strip()[:200] or "no syslog facility",
          "set system syslog host <address> any notice", ["JUNOS_SYSLOG"], level="L2")
    _rule(rules, "4.3", "An NTP server is configured", "medium",
          _ntp, lambda d: P.text(d, "JUNOS_NTP").strip()[:160] or "no ntp server",
          "set system ntp server <address>", ["JUNOS_NTP"])
    _rule(rules, "4.4", "NTP authentication is configured", "medium",
          _ntp_auth, lambda d: P.text(d, "JUNOS_NTP").strip()[:160] or "no ntp keys",
          "set system ntp authentication-key <id> type md5 value <key>", ["JUNOS_NTP"], level="L2")

    _rule(rules, "5.1", "SNMPv1 and v2c communities are not configured", "high",
          _snmp_community, lambda d: "communities: " + ("configured" if not _snmp_community(d) else "none"),
          "delete snmp community <name>; use SNMPv3 users instead.", ["JUNOS_SNMP"])
    _rule(rules, "5.2", "SNMPv3 users are configured", "medium",
          _snmp_v3, lambda d: P.text(d, "JUNOS_SNMP").strip()[:200] or "no snmp v3 user",
          "set snmp v3 usm local-engine user <name> authentication-sha ...", ["JUNOS_SNMP"], level="L2")

    _rule(rules, "6.1", "A login message is configured", "low",
          _login_message, lambda d: P.text(d, "JUNOS_LOGIN").strip()[:160] or "no login message",
          "set system login message \"Authorized access only\"", ["JUNOS_LOGIN"], level="L2")
    _rule(rules, "6.2", "Idle sessions time out", "medium",
          _idle_timeout, lambda d: P.text(d, "JUNOS_SERVICES").strip()[:200] or "no timeout setting",
          "set system login idle-timeout 10", ["JUNOS_SERVICES", "JUNOS_LOGIN"])

    _rule(rules, "7.1", "LLDP is not enabled on every interface", "low",
          _lldp_off, lambda d: P.text(d, "JUNOS_LLDP").strip()[:160] or "lldp not configured",
          "delete protocols lldp interface all; enable it only where discovery is needed.",
          ["JUNOS_LLDP"], level="L2")
    _rule(rules, "7.2", "Unused interfaces are disabled", "medium",
          lambda d: True, lambda d: P.text(d, "JUNOS_DISABLED").strip()[:200] or "no disabled interfaces",
          "set interfaces <name> disable on every port that is not in use.", ["JUNOS_DISABLED"],
          manual=True)

    _rule(rules, "8.1", "A firewall filter protects the loopback", "high",
          _filter_loopback, lambda d: P.text(d, "JUNOS_FIREWALL").strip()[:200] or "no firewall filter",
          "Apply an input filter to lo0 that permits management only from the management "
          "prefixes.", ["JUNOS_FIREWALL"])
    _rule(rules, "8.2", "Configuration history is archived", "low",
          _commit_archive, lambda d: P.text(d, "JUNOS_COMMIT").strip()[:160] or "no archive",
          "set system commit archive; set system archival configuration transfer-on-commit",
          ["JUNOS_COMMIT"], level="L2")

    return rules


def rules_for(dump: str) -> List[BenchmarkRule]:
    raw = section(dump, "JUNOS_VERSION")
    if raw.startswith(("CMD_ERROR", "SSH_ERROR", "PS_ERROR")):
        raise ValueError(f"Junos did not answer: {raw.splitlines()[0][:200]}")
    if not raw.strip():
        raise ValueError("Junos could not be queried: no version output")
    return build_rules()


def all_rules() -> List[BenchmarkRule]:
    return build_rules()


def describe(dump: str) -> str:
    return f"Junos {_release(dump) or 'unknown'}"
