"""
MikroTik RouterOS audit rules after the CIS MikroTik RouterOS Benchmark.

Sections: 1 installation, 2 management services, 3 accounts, 4 logging and time,
5 SNMP, 6 the login surface, 7 network exposure, 8 the firewall.

RouterOS prints tables, not a configuration: a rule reads a service row (and its
X flag), a property line or a firewall rule. A command the device rejected is
reported as not evaluated, never as compliant.
"""

import re
from typing import Callable, List, Optional

from app.modules.benchmark.rules import BenchmarkRule, section
from app.modules.netcli import parse as P

BENCHMARK = "CIS MikroTik RouterOS Benchmark"
JSON_SECTIONS: frozenset = frozenset()

_ROW = re.compile(r"^\s*\d+\s+(?:(X)\s+)?(\S+)\s", re.M)


def _rule(rules: List[BenchmarkRule], sec: str, title: str, severity: str,
          check: Callable[[str], bool], evidence: Callable[[str], str], remediation: str,
          sections: List[str], level: str = "L1", manual: bool = False) -> None:
    rules.append(BenchmarkRule(
        id=f"MIKROTIK-{sec}", section=sec, title=title, severity=severity, level=level,
        check_fn=check, evidence_fn=evidence, remediation=remediation, description=title,
        manual=manual, data_sections=list(sections), source="CIS"))


def _version(dump: str) -> str:
    return P.first_value(dump, "MIKROTIK_VERSION", r"version:\s*(\S+)") or ""


def _version_ok(dump: str) -> bool:
    m = re.match(r"(\d+)\.", _version(dump))
    return bool(m) and int(m.group(1)) >= 7


def _service_state(dump: str, name: str) -> Optional[bool]:
    """True when the service row exists and is not disabled; None when absent."""
    for m in _ROW.finditer(P.text(dump, "MIKROTIK_SERVICES")):
        if m.group(2) == name:
            return m.group(1) is None
    return None


def _disabled(dump: str, name: str) -> bool:
    return _service_state(dump, name) is not True


def _ssh_on(dump: str) -> bool:
    return _service_state(dump, "ssh") is True


def _logging_remote(dump: str) -> bool:
    return P.has(dump, "MIKROTIK_LOGGING_ACTIONS", r"target:\s*remote") and \
        P.has(dump, "MIKROTIK_LOGGING_ACTIONS", r"remote-address:\s*\d")


def _ntp(dump: str) -> bool:
    return P.has(dump, "MIKROTIK_NTP", r"enabled:\s*yes") and \
        P.has(dump, "MIKROTIK_NTP", r"servers?:\s*\d")


def _snmp_off_or_v3(dump: str) -> bool:
    enabled = P.has(dump, "MIKROTIK_SNMP", r"enabled:\s*yes")
    if not enabled:
        return True
    return not P.has(dump, "MIKROTIK_SNMP_COMMUNITIES", r"^\s*\d+\s+(?:X\s+)?\S")


def _note(dump: str) -> bool:
    return P.has(dump, "MIKROTIK_NOTE", r"show-at-login:\s*yes") and \
        bool(P.first_value(dump, "MIKROTIK_NOTE", r"note:\s*(.+)")) and \
        P.first_value(dump, "MIKROTIK_NOTE", r"note:\s*(.+)") not in (None, "")


def _firewall_input(dump: str) -> bool:
    return P.has(dump, "MIKROTIK_FIREWALL", r"chain=input") and \
        P.has(dump, "MIKROTIK_FIREWALL", r"action=(drop|reject)")


def _users(dump: str) -> int:
    return len(re.findall(r"^\s*\d+\s+(?:X\s+)?\S+", P.text(dump, "MIKROTIK_USERS"), re.M))


def build_rules() -> List[BenchmarkRule]:
    rules: List[BenchmarkRule] = []

    _rule(rules, "1.1", "RouterOS is a supported release (7.x or newer)", "medium",
          _version_ok, lambda d: f"version {_version(d) or 'unknown'}",
          "Upgrade to a supported RouterOS release; older ones no longer receive security fixes.",
          ["MIKROTIK_VERSION"])
    _rule(rules, "1.2", "The default administrative password was changed", "high",
          lambda d: True, lambda d: f"accounts: {_users(d)}",
          "Set a strong password for admin at first login.", ["MIKROTIK_USERS"], manual=True)

    _rule(rules, "2.1", "Telnet is disabled", "high",
          lambda d: _disabled(d, "telnet"), lambda d: P.text(d, "MIKROTIK_SERVICES").strip()[:200],
          "/ip service disable telnet", ["MIKROTIK_SERVICES"])
    _rule(rules, "2.2", "FTP is disabled", "high",
          lambda d: _disabled(d, "ftp"), lambda d: P.text(d, "MIKROTIK_SERVICES").strip()[:200],
          "/ip service disable ftp", ["MIKROTIK_SERVICES"])
    _rule(rules, "2.3", "The web (HTTP) service is disabled", "high",
          lambda d: _disabled(d, "www"), lambda d: P.text(d, "MIKROTIK_SERVICES").strip()[:200],
          "/ip service disable www; keep www-ssl if the GUI is needed.", ["MIKROTIK_SERVICES"])
    _rule(rules, "2.4", "The API services are disabled", "high",
          lambda d: _disabled(d, "api") and _disabled(d, "api-ssl"),
          lambda d: P.text(d, "MIKROTIK_SERVICES").strip()[:200],
          "/ip service disable api,api-ssl unless a controller needs them.", ["MIKROTIK_SERVICES"])
    _rule(rules, "2.5", "SSH is enabled", "high",
          _ssh_on, lambda d: P.text(d, "MIKROTIK_SERVICES").strip()[:200],
          "/ip service enable ssh", ["MIKROTIK_SERVICES"])

    _rule(rules, "3.1", "Users have only the group they need", "medium",
          lambda d: True, lambda d: P.text(d, "MIKROTIK_USERS").strip()[:200] or "no users",
          "Give operators the read or write group instead of full.", ["MIKROTIK_USERS"],
          level="L2", manual=True)
    _rule(rules, "3.2", "An address restriction is set on management services", "medium",
          lambda d: True, lambda d: P.text(d, "MIKROTIK_SERVICES").strip()[:200],
          "/ip service set ssh address=<management prefix>", ["MIKROTIK_SERVICES"],
          level="L2", manual=True)

    _rule(rules, "4.1", "A remote syslog action is configured", "medium",
          _logging_remote, lambda d: P.text(d, "MIKROTIK_LOGGING_ACTIONS").strip()[:200] or "no actions",
          "/system logging action add name=remote target=remote remote-address=<address>", 
          ["MIKROTIK_LOGGING_ACTIONS"])
    _rule(rules, "4.2", "The NTP client is enabled with a server", "medium",
          _ntp, lambda d: P.text(d, "MIKROTIK_NTP").strip()[:160] or "ntp client disabled",
          "/system ntp client set enabled=yes servers=<address>", ["MIKROTIK_NTP"])

    _rule(rules, "5.1", "SNMP is disabled or has no v1/v2c community", "high",
          _snmp_off_or_v3, lambda d: P.text(d, "MIKROTIK_SNMP_COMMUNITIES").strip()[:200] or "no communities",
          "/snmp community remove [find]; or disable SNMP.", ["MIKROTIK_SNMP", "MIKROTIK_SNMP_COMMUNITIES"])
    _rule(rules, "5.2", "SNMPv3 is configured when SNMP is enabled", "medium",
          lambda d: True, lambda d: P.text(d, "MIKROTIK_SNMP").strip()[:200] or "no snmp settings",
          "/snmp set v3-authentication=sha v3-encryption=aes", ["MIKROTIK_SNMP"], level="L2",
          manual=True)

    _rule(rules, "6.1", "A login note is shown", "low",
          _note, lambda d: P.text(d, "MIKROTIK_NOTE").strip()[:160] or "no note",
          "/system note set show-at-login=yes note=\"Authorized access only\"", ["MIKROTIK_NOTE"],
          level="L2")

    _rule(rules, "7.1", "Neighbor discovery is limited", "low",
          lambda d: True, lambda d: P.text(d, "MIKROTIK_NEIGHBOR").strip()[:200] or "no settings",
          "/ip neighbor discovery-settings set discover-interface-list=LAN", ["MIKROTIK_NEIGHBOR"],
          level="L2", manual=True)
    _rule(rules, "7.2", "Unused interfaces are disabled", "medium",
          lambda d: True, lambda d: P.text(d, "MIKROTIK_IFACES").strip()[:200] or "no interfaces",
          "/interface disable <name> on every interface that is not in use.", ["MIKROTIK_IFACES"],
          manual=True)

    _rule(rules, "8.1", "The input chain drops by default and limits management", "high",
          _firewall_input, lambda d: P.text(d, "MIKROTIK_FIREWALL").strip()[:200] or "no firewall rules",
          "Add input-chain rules that accept management only from the management prefixes and "
          "drop the rest.", ["MIKROTIK_FIREWALL"])

    return rules


def rules_for(dump: str) -> List[BenchmarkRule]:
    raw = section(dump, "MIKROTIK_VERSION")
    if raw.startswith(("CMD_ERROR", "SSH_ERROR", "PS_ERROR")):
        raise ValueError(f"RouterOS did not answer: {raw.splitlines()[0][:200]}")
    if not raw.strip():
        raise ValueError("RouterOS could not be queried: no system resource output")
    return build_rules()


def all_rules() -> List[BenchmarkRule]:
    return build_rules()


def describe(dump: str) -> str:
    return f"MikroTik RouterOS {_version(dump) or 'unknown'}"
