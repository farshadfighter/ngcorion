"""
Cisco NX-OS audit rules after the CIS Cisco NX-OS Benchmark.

Sections: 1 installation and accounts, 2 management protocols, 3 AAA and local
users, 4 logging and time, 5 SNMP, 6 the management plane, 7 data-plane ports,
8 control plane, 9 access control.

A rule reads a running-config slice, the version output or the interface status.
A command the device rejected comes back as a CMD_ERROR section and is reported
as not evaluated by the engine, never as compliant. Checks that need a judgment
the configuration cannot make (password strength, which ports are unused) are
manual.
"""

import re
from typing import Callable, List

from app.modules.benchmark.rules import BenchmarkRule, section
from app.modules.netcli import parse as P

BENCHMARK = "CIS Cisco NX-OS Benchmark"
JSON_SECTIONS: frozenset = frozenset()


def _rule(rules: List[BenchmarkRule], sec: str, title: str, severity: str,
          check: Callable[[str], bool], evidence: Callable[[str], str], remediation: str,
          sections: List[str], level: str = "L1", manual: bool = False) -> None:
    rules.append(BenchmarkRule(
        id=f"NXOS-{sec}", section=sec, title=title, severity=severity, level=level,
        check_fn=check, evidence_fn=evidence, remediation=remediation, description=title,
        manual=manual, data_sections=list(sections), source="CIS"))


def _release(dump: str) -> str:
    return P.first_value(dump, "NXOS_VERSION", r"system:\s+version\s+(\S+)") or ""


def _version_ok(dump: str) -> bool:
    raw = _release(dump)
    m = re.match(r"(\d+)\.(\d+)", raw)
    return bool(m) and (int(m.group(1)) > 9 or (int(m.group(1)) == 9 and int(m.group(2)) >= 3))


def _feature_on(dump: str, name: str) -> bool:
    return P.has(dump, "NXOS_FEATURES", rf"^\s*feature\s+{re.escape(name)}\s*$")


def _ssh_v2(dump: str) -> bool:
    # NX-OS only speaks SSHv2; a version directive is accepted for IOS parity.
    return _feature_on(dump, "ssh") and not P.has(dump, "NXOS_SSH", r"version\s+1\b")


def _telnet_off(dump: str) -> bool:
    return not _feature_on(dump, "telnet") and not P.has(dump, "NXOS_TELNET", r"^\s*telnet\s+server\s+enable")


def _http_off(dump: str) -> bool:
    return not P.has(dump, "NXOS_HTTP", r"^\s*(ip http server|ip http secure-server)\s*$")


def _aaa_login(dump: str) -> bool:
    return P.has(dump, "NXOS_AAA", r"^\s*aaa authentication login \S+ .+")


def _users_have_passwords(dump: str) -> bool:
    users = P.lines(dump, "NXOS_USERS")
    return bool(users) and all("password" in ln or "secret" in ln for ln in users)


def _enable_secret(dump: str) -> bool:
    return P.has(dump, "NXOS_USERS", r"^\s*username\s+admin\b") and P.has(
        dump, "NXOS_AAA", r"^\s*aaa authentication login \S+ .+")


def _ntp(dump: str) -> bool:
    return P.has(dump, "NXOS_NTP", r"^\s*ntp server \S+")


def _ntp_auth(dump: str) -> bool:
    return P.has(dump, "NXOS_NTP", r"^\s*ntp authentication-key \d+ .+")


def _logging_server(dump: str) -> bool:
    return P.has(dump, "NXOS_LOGGING", r"^\s*logging server \S+") or P.has(
        dump, "NXOS_LOGGING", r"^\s*logging \d+\.\d+\.\d+\.\d+")


def _logging_level(dump: str) -> bool:
    value = P.first_value(dump, "NXOS_LOGGING", r"^\s*logging level \S+ (\d)\s*$")
    try:
        return value is not None and int(value) <= 5
    except ValueError:
        return False


def _snmp_v1v2(dump: str) -> bool:
    return not P.has(dump, "NXOS_SNMP", r"^\s*snmp-server\s+community\b")


def _snmp_v3(dump: str) -> bool:
    return P.has(dump, "NXOS_SNMP", r"^\s*snmp-server\s+user\b")


def _banner(dump: str) -> bool:
    return P.has(dump, "NXOS_BANNER", r"^\s*banner motd\b")


def _exec_timeout(dump: str) -> bool:
    values = re.findall(r"^\s*exec-timeout\s+(\d+)", P.text(dump, "NXOS_LINES"), re.M)
    return bool(values) and all(int(v) <= 10 for v in values)


def _cdp_off(dump: str) -> bool:
    return P.has(dump, "NXOS_CDP", r"^\s*no cdp enable\s*$") or P.has(
        dump, "NXOS_CDP", r"^\s*no cdp run\s*$")


def _copp(dump: str) -> bool:
    return P.has(dump, "NXOS_COPP", r"^\s*control-plane\s*$") or P.has(
        dump, "NXOS_COPP", r"policy-map\s+\S*copp\S*")


def _boot_configured(dump: str) -> bool:
    return P.has(dump, "NXOS_BOOT", r"^\s*NXOS image file is:\s+\S+")


def _vty_acl(dump: str) -> bool:
    return P.has(dump, "NXOS_ACL", r"access-group\s+\S+\s+in")


def build_rules() -> List[BenchmarkRule]:
    rules: List[BenchmarkRule] = []

    _rule(rules, "1.1", "NX-OS is a supported release (9.3 or newer)", "medium",
          _version_ok, lambda d: f"system version {_release(d) or 'unknown'}",
          "Upgrade to a supported NX-OS release; older ones no longer receive security fixes.",
          ["NXOS_VERSION"])
    _rule(rules, "1.2", "No default administrative credentials", "high",
          lambda d: True, lambda d: "local accounts: " + str(len(P.lines(d, "NXOS_USERS"))),
          "Change the admin password from its default at first login and remove the default "
          "account where the platform allows it.", ["NXOS_USERS"], manual=True)

    _rule(rules, "2.1", "SSH is enabled and version 1 is not", "high",
          _ssh_v2, lambda d: P.text(d, "NXOS_SSH").strip()[:160] or "no ssh directives",
          "feature ssh; no ssh version 1", ["NXOS_SSH", "NXOS_FEATURES"])
    _rule(rules, "2.2", "Telnet is disabled", "high",
          _telnet_off, lambda d: P.text(d, "NXOS_TELNET").strip()[:160] or "telnet not enabled",
          "no feature telnet", ["NXOS_TELNET", "NXOS_FEATURES"])
    _rule(rules, "2.3", "The HTTP and HTTPS servers are disabled", "high",
          _http_off, lambda d: P.text(d, "NXOS_HTTP").strip()[:160] or "http servers disabled",
          "no ip http server; no ip http secure-server", ["NXOS_HTTP"])

    _rule(rules, "3.1", "AAA authentication is configured for login", "high",
          _aaa_login, lambda d: P.text(d, "NXOS_AAA").strip()[:200] or "no aaa directives",
          "aaa authentication login default group <tacacs+> local", ["NXOS_AAA"])
    _rule(rules, "3.2", "Every local account has a password", "high",
          _users_have_passwords, lambda d: f"accounts: {len(P.lines(d, 'NXOS_USERS'))}",
          "Set a password for every local account (username <name> password <type> <value>).",
          ["NXOS_USERS"])
    _rule(rules, "3.3", "Local accounts have the least role they need", "medium",
          lambda d: True, lambda d: P.text(d, "NXOS_USERS").strip()[:200] or "no local accounts",
          "Give operators role network-operator rather than network-admin.", ["NXOS_USERS"],
          level="L2", manual=True)
    _rule(rules, "3.4", "Passwords meet a strength policy", "medium",
          lambda d: True, lambda d: "password policy is not visible in the running config",
          "Configure a password strength check (feature password-strength-check) and a change "
          "policy.", ["NXOS_AAA"], level="L2", manual=True)

    _rule(rules, "4.1", "An NTP server is configured", "medium",
          _ntp, lambda d: P.text(d, "NXOS_NTP").strip()[:160] or "no ntp server",
          "ntp server <address>", ["NXOS_NTP"])
    _rule(rules, "4.2", "NTP authentication is configured", "medium",
          _ntp_auth, lambda d: P.text(d, "NXOS_NTP").strip()[:160] or "no ntp keys",
          "ntp authentication-key <id> md5 <key>; ntp trusted-key <id>", ["NXOS_NTP"], level="L2")
    _rule(rules, "4.3", "A remote syslog server is configured", "medium",
          _logging_server, lambda d: P.text(d, "NXOS_LOGGING").strip()[:200] or "no logging directives",
          "logging server <address> 6 use-vrf management", ["NXOS_LOGGING"])
    _rule(rules, "4.4", "The logging level records security events", "low",
          _logging_level, lambda d: P.text(d, "NXOS_LOGGING").strip()[:200] or "no logging level",
          "logging level local7 5 (notice) or more verbose.", ["NXOS_LOGGING"], level="L2")
    _rule(rules, "4.5", "Log timestamps are configured", "low",
          lambda d: True, lambda d: "timestamp configuration is not visible in these slices",
          "logging timestamp milliseconds (or the platform's equivalent).", ["NXOS_LOGGING"],
          level="L2", manual=True)

    _rule(rules, "5.1", "SNMPv1 and v2c community strings are not configured", "high",
          _snmp_v1v2, lambda d: "community strings: " + ("configured" if not _snmp_v1v2(d) else "none"),
          "no snmp-server community <name>; use SNMPv3 users instead.", ["NXOS_SNMP"])
    _rule(rules, "5.2", "SNMPv3 users are configured", "medium",
          _snmp_v3, lambda d: P.text(d, "NXOS_SNMP").strip()[:200] or "no snmp-server user",
          "snmp-server user <name> <group> auth sha <key> priv aes-128 <key>", ["NXOS_SNMP"], level="L2")

    _rule(rules, "6.1", "A login banner is configured", "low",
          _banner, lambda d: P.text(d, "NXOS_BANNER").strip()[:160] or "no banner motd",
          "banner motd # Authorized access only #", ["NXOS_BANNER"], level="L2")
    _rule(rules, "6.2", "Console and VTY sessions time out", "medium",
          _exec_timeout, lambda d: P.text(d, "NXOS_LINES").strip()[:160] or "no line configuration",
          "line console / line vty: exec-timeout 10", ["NXOS_LINES"])

    _rule(rules, "7.1", "CDP is disabled where it is not needed", "low",
          _cdp_off, lambda d: P.text(d, "NXOS_CDP").strip()[:160] or "cdp is running",
          "no cdp enable on interfaces that do not need discovery.", ["NXOS_CDP"], level="L2")
    _rule(rules, "7.2", "Unused ports are administratively down", "medium",
          lambda d: True, lambda d: P.text(d, "NXOS_INTERFACES").strip()[:200] or "no interface status",
          "shutdown every port that is not in use and put it in an unused VLAN.",
          ["NXOS_INTERFACES"], manual=True)

    _rule(rules, "8.1", "Control-plane policing is in place", "medium",
          _copp, lambda d: P.text(d, "NXOS_COPP").strip()[:200] or "no control-plane policy",
          "Apply the platform's default CoPP policy to the control plane.", ["NXOS_COPP"], level="L2")
    _rule(rules, "8.2", "The boot image is configured", "low",
          _boot_configured, lambda d: P.text(d, "NXOS_BOOT").strip()[:200] or "no boot information",
          "Set a boot image so a reload uses the intended release.", ["NXOS_BOOT"], level="L2")

    _rule(rules, "9.1", "Management access is limited by an ACL", "medium",
          _vty_acl, lambda d: P.text(d, "NXOS_ACL").strip()[:200] or "no access-group",
          "Apply an access-list to the management interface and to the VTY lines.",
          ["NXOS_ACL"], level="L2")
    _rule(rules, "9.2", "Management runs in its own VRF", "low",
          lambda d: True, lambda d: "vrf configuration is not visible in these slices",
          "Put the management interface in a dedicated VRF with no route to the data plane.",
          ["NXOS_ACL"], level="L2", manual=True)

    return rules


def rules_for(dump: str) -> List[BenchmarkRule]:
    raw = section(dump, "NXOS_VERSION")
    if raw.startswith(("CMD_ERROR", "SSH_ERROR", "PS_ERROR")):
        raise ValueError(f"NX-OS did not answer: {raw.splitlines()[0][:200]}")
    if not raw.strip():
        raise ValueError("NX-OS could not be queried: no version output")
    return build_rules()


def all_rules() -> List[BenchmarkRule]:
    return build_rules()


def describe(dump: str) -> str:
    return f"Cisco NX-OS {_release(dump) or 'unknown'}"
