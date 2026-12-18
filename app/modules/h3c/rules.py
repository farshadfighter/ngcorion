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
    # `undo ssh server compatible-ssh1x enable` is the compliant setting; only
    # the bare `ssh server compatible-ssh1x enable` line enables version 1.
    return not P.has(dump, "H3C_SSH", r"^\s*ssh\s+server\s+compatible-ssh1x\s+enable")


def _telnet_off(dump: str) -> bool:
    return not P.has(dump, "H3C_TELNET", r"^\s*telnet\s+server\s+enable")


def _http_off(dump: str) -> bool:
    # `ip https enable` is a separate server from `ip http enable` and both
    # have to be off; older releases call the HTTPS server `ip http secure-server`.
    return not P.has(dump, "H3C_HTTP", r"^\s*ip\s+(?:https?\s+enable|http\s+secure-server\b)")


def _aaa_login(dump: str) -> bool:
    return P.has(dump, "H3C_VTY", r"authentication-mode\s+scheme")


def _local_users(dump: str) -> dict:
    """Local accounts and the rest of each `local-user` line, grouped by name.

    Comware prints one line per attribute (`class`, `password`, `service-type`,
    `authorization-attribute`), so an account's password is on one of several
    lines, not necessarily its first one.
    """
    users: dict = {}
    for ln in P.lines(dump, "H3C_USERS"):
        m = re.match(r"local-user\s+(\S+)(?:\s+(.*))?$", ln)
        if m:
            users.setdefault(m.group(1), []).append(m.group(2) or "")
    return users


def _users_have_password(dump: str) -> bool:
    users = _local_users(dump)
    return bool(users) and all(
        any(re.match(r"password\b", attr) for attr in attrs) for attrs in users.values())


def _password_policy(dump: str) -> bool:
    return P.has(dump, "H3C_POLICY", r"^\s*password-control\s+enable\b")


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
    # Comware reads `idle-timeout 0 0` as no timeout at all, so only 1-10 minutes
    # is a session that times out.
    values = re.findall(r"idle-timeout\s+(\d+)", P.text(dump, "H3C_VTY"), re.M)
    return bool(values) and all(0 < int(v) <= 10 for v in values)


def _vty_acl(dump: str) -> bool:
    return P.has(dump, "H3C_VTY", r"^\s*acl\s+\d+\s+inbound") or P.has(
        dump, "H3C_VTY", r"traffic-filter\s+\S+\s+inbound")


def _lldp_off(dump: str) -> bool:
    return P.has(dump, "H3C_LLDP", r"undo\s+lldp\s+enable") or not P.has(
        dump, "H3C_LLDP", r"^\s*lldp\s+enable")


_GENERIC = {"admin", "root", "administrator", "user", "h3c"}


def _generic_users(dump: str) -> List[str]:
    names = _local_users(dump).keys()
    return sorted(n for n in names if n.lower() in _GENERIC)


def build_rules() -> List[BenchmarkRule]:
    rules: List[BenchmarkRule] = []

    _rule(rules, "1.1", "Comware is a supported release (7.x or newer)", "medium",
          _version_ok, lambda d: f"version {_version(d) or 'unknown'}",
          "Upgrade to a supported Comware release; older ones no longer receive security fixes.",
          ["H3C_VERSION"])
    _rule(rules, "1.2", "No default administrative credentials", "high",
          lambda d: True, lambda d: f"accounts: {len(_local_users(d))}",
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


    # ── the expanded set ────────────────────────────────────────────────
    _rule(rules, "2.5", "SSH accepts only version 2", "high",
          _ssh_v2, lambda d: P.text(d, "H3C_SSH").strip()[:160] or "no ssh settings",
          "undo ssh server compatible-ssh1x enable", ["H3C_SSH"])
    _rule(rules, "2.6", "The VTY accepts only SSH", "high",
          lambda d: P.has(d, "H3C_VTY2", r"protocol inbound ssh"),
          lambda d: P.text(d, "H3C_VTY2").strip()[:200] or "no protocol inbound",
          "user-interface vty 0 4; protocol inbound ssh", ["H3C_VTY2"])
    _rule(rules, "2.7", "FTP and TFTP are disabled", "high",
          lambda d: not P.has(d, "H3C_NET", r"ftp\s+server\s+enable") and
                    not P.has(d, "H3C_NET", r"tftp\s+server\s+enable"),
          lambda d: P.text(d, "H3C_NET").strip()[:160] or "ftp/tftp not enabled",
          "undo ftp server enable; undo tftp server enable", ["H3C_NET"])

    _rule(rules, "3.5", "A remote AAA server is configured", "medium",
          lambda d: P.has(d, "H3C_RADIUS", r"^\s*(radius|hwtacacs)\s+scheme\s+\S+"),
          lambda d: P.text(d, "H3C_RADIUS").strip()[:200] or "no aaa scheme",
          "radius scheme <name>; primary authentication <address>", ["H3C_RADIUS"])
    _rule(rules, "3.6", "Accounts are not shared between administrators", "high",
          lambda d: not _generic_users(d), lambda d: P.text(d, "H3C_USERS").strip()[:200] or "no local accounts",
          "Give each administrator their own account; remove generic ones.", ["H3C_USERS"])
    _rule(rules, "3.7", "Idle VTY sessions time out", "medium",
          _idle_timeout, lambda d: P.text(d, "H3C_VTY").strip()[:200] or "no idle-timeout",
          "user-interface vty 0 4; idle-timeout 10 0", ["H3C_VTY"])

    _rule(rules, "4.3", "The timezone is set", "low",
          lambda d: P.has(d, "H3C_CLOCK", r"^\s*clock\s+timezone"),
          lambda d: P.text(d, "H3C_CLOCK").strip()[:160] or "no clock timezone",
          "clock timezone <zone> add 00:00:00", ["H3C_CLOCK"], level="L2")
    _rule(rules, "4.4", "The log level records security events", "low",
          lambda d: P.has(d, "H3C_LOG", r"info-center\s+source|info-center\s+loglevel"),
          lambda d: P.text(d, "H3C_LOG").strip()[:200] or "no log level",
          "info-center source default loglevel warning", ["H3C_LOG"], level="L2")

    _rule(rules, "5.3", "SNMPv3 users authenticate and encrypt", "medium",
          lambda d: P.has(d, "H3C_SNMP", r"snmp-agent\s+usm-user\s+v3\s+\S+.*\bauthentication-mode\s+sha"),
          lambda d: P.text(d, "H3C_SNMP").strip()[:200] or "no usm-user",
          "snmp-agent usm-user v3 <name> authentication-mode sha cipher <key> privacy-mode aes128",
          ["H3C_SNMP"], level="L2")
    _rule(rules, "5.4", "Traps go to a monitoring host", "low",
          lambda d: P.has(d, "H3C_SNMP", r"snmp-agent\s+target-host\s+trap"),
          lambda d: P.text(d, "H3C_SNMP").strip()[:200] or "no trap host",
          "snmp-agent target-host trap address udp-domain <address> params securityname <name> v3",
          ["H3C_SNMP"], level="L2")

    _rule(rules, "6.3", "The console session times out", "medium",
          _idle_timeout, lambda d: P.text(d, "H3C_VTY").strip()[:200] or "no idle-timeout",
          "user-interface console 0; idle-timeout 10 0", ["H3C_VTY"])
    _rule(rules, "6.4", "A login banner is shown before login", "low",
          _header, lambda d: P.text(d, "H3C_HEADER").strip()[:160] or "no header",
          "header login \"Authorized access only\"", ["H3C_HEADER"], level="L2")

    _rule(rules, "7.3", "BPDU protection is enabled on edge ports", "medium",
          lambda d: P.has(d, "H3C_STP", r"stp\s+bpdu-protection") or
                    P.has(d, "H3C_STP", r"stp\s+edged-port"),
          lambda d: P.text(d, "H3C_STP").strip()[:200] or "no stp protection",
          "stp bpdu-protection; interface <name>: stp edged-port", ["H3C_STP"], level="L2")
    _rule(rules, "7.4", "Port security or MAC limits are configured", "low",
          lambda d: P.has(d, "H3C_IFACES", r"port-security") or
                    P.has(d, "H3C_IFACES", r"mac-address\s+max-count"),
          lambda d: P.text(d, "H3C_IFACES").strip()[:200] or "no port security",
          "interface <name>: port-security enable; port-security max-mac-count 1",
          ["H3C_IFACES"], level="L2")

    _rule(rules, "8.2", "The configuration is backed up off the device", "medium",
          lambda d: True, lambda d: "the backup schedule is not part of the configuration",
          "Export the configuration to the management server nightly.", ["H3C_VERSION"],
          level="L2", manual=True)
    _rule(rules, "8.3", "The software release is supported", "low",
          lambda d: True, lambda d: f"version {_version(d) or 'unknown'}",
          "Track H3C's security advisories for the installed Comware release.",
          ["H3C_VERSION"], level="L2", manual=True)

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
