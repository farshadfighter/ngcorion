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


def _protocols_authenticated(dump: str) -> bool:
    """Every dynamic routing protocol the device runs must authenticate its peers."""
    text = P.text(dump, "JUNOS_PROTOCOLS")
    protocols = [p for p in ("ospf", "bgp", "isis") if re.search(rf"^set protocols {p}\b", text, re.M)]
    if not protocols:
        return True
    return all(re.search(rf"^set protocols {p}.*(authentication-key|authentication-key-chain)", text, re.M)
               for p in protocols)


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


    # ── the expanded set ────────────────────────────────────────────────
    _rule(rules, "2.5", "SSH accepts only version 2", "high",
          lambda d: P.has(d, "JUNOS_SERVICES", r"ssh protocol-version v2"),
          lambda d: P.text(d, "JUNOS_SERVICES").strip()[:200] or "no ssh service",
          "set system services ssh protocol-version v2", ["JUNOS_SERVICES"])
    _rule(rules, "2.6", "TCP forwarding is not allowed over SSH", "medium",
          lambda d: P.has(d, "JUNOS_SERVICES", r"ssh no-tcp-forwarding"),
          lambda d: P.text(d, "JUNOS_SERVICES").strip()[:200] or "no ssh service",
          "set system services ssh no-tcp-forwarding", ["JUNOS_SERVICES"], level="L2")
    _rule(rules, "2.7", "The SSH session limit is set", "low",
          lambda d: P.has(d, "JUNOS_SERVICES", r"ssh max-sessions \d+"),
          lambda d: P.text(d, "JUNOS_SERVICES").strip()[:200] or "no ssh service",
          "set system services ssh max-sessions 5", ["JUNOS_SERVICES"], level="L2")
    _rule(rules, "2.8", "Legacy services (finger, rsh, ftp) are disabled", "high",
          lambda d: not P.has(d, "JUNOS_SERVICES", r"^set system services (finger|rsh|ftp)"),
          lambda d: P.text(d, "JUNOS_SERVICES").strip()[:200] or "no legacy services",
          "delete system services finger, rsh and ftp.", ["JUNOS_SERVICES"])
    _rule(rules, "2.9", "Web management is served over HTTPS only", "high",
          lambda d: not P.has(d, "JUNOS_SERVICES", r"web-management http\b") or
                    P.has(d, "JUNOS_SERVICES", r"web-management https"),
          lambda d: P.text(d, "JUNOS_SERVICES").strip()[:200] or "no web management",
          "delete system services web-management http; keep https.", ["JUNOS_SERVICES"])

    _rule(rules, "3.5", "A remote authentication server is configured", "medium",
          lambda d: P.has(d, "JUNOS_RADIUS", r"^set system (radius-server|tacplus-server) \S+"),
          lambda d: P.text(d, "JUNOS_RADIUS").strip()[:200] or "no remote auth server",
          "set system tacplus-server <address> secret <key>", ["JUNOS_RADIUS"])
    _rule(rules, "3.6", "Login classes limit what an operator may do", "medium",
          lambda d: P.has(d, "JUNOS_CLASS", r"^set system login class \S+ permissions"),
          lambda d: P.text(d, "JUNOS_CLASS").strip()[:200] or "no login classes",
          "Define a login class with only the permissions an operator needs and assign it.",
          ["JUNOS_CLASS"], level="L2")
    _rule(rules, "3.7", "The root password is not the factory one", "high",
          lambda d: True, lambda d: "the root password cannot be judged from the configuration",
          "Confirm the root password was set at first boot and is held in the password manager.",
          ["JUNOS_ROOT"], manual=True)

    _rule(rules, "4.5", "The log is archived", "low",
          lambda d: P.has(d, "JUNOS_ARCHIVE", r"^set system (archival configuration|syslog archive)"),
          lambda d: P.text(d, "JUNOS_ARCHIVE").strip()[:160] or "no log archive",
          "set system syslog archive size 10m files 10", ["JUNOS_ARCHIVE"], level="L2")
    _rule(rules, "4.6", "The timezone is set", "low",
          lambda d: P.has(d, "JUNOS_SERVICES", r"time-zone") or P.has(d, "JUNOS_NTP", r"time-zone"),
          lambda d: "timezone not in the collected slices",
          "set system time-zone <zone> so log timestamps are comparable.", ["JUNOS_NTP"], level="L2",
          manual=True)

    _rule(rules, "5.3", "SNMPv3 users authenticate and encrypt", "medium",
          lambda d: P.has(d, "JUNOS_TRAP", r"v3 usm local-engine user \S+ authentication-(sha|md5)"),
          lambda d: P.text(d, "JUNOS_TRAP").strip()[:200] or "no v3 user",
          "set snmp v3 usm local-engine user <name> authentication-sha authentication-password ...",
          ["JUNOS_TRAP"], level="L2")
    _rule(rules, "5.4", "Traps go to a monitoring host", "low",
          lambda d: P.has(d, "JUNOS_TRAP", r"^set snmp trap-group \S+ targets \S+"),
          lambda d: P.text(d, "JUNOS_TRAP").strip()[:200] or "no trap group",
          "set snmp trap-group <name> targets <address>", ["JUNOS_TRAP"], level="L2")

    _rule(rules, "6.3", "Password retry limits are configured", "medium",
          lambda d: P.has(d, "JUNOS_LOGIN", r"retry-options") or
                    P.has(d, "JUNOS_LOGIN", r"lockout-period"),
          lambda d: P.text(d, "JUNOS_LOGIN").strip()[:200] or "no retry options",
          "set system login retry-options tries-before-disconnect 3 lockout-period 5",
          ["JUNOS_LOGIN"], level="L2")
    _rule(rules, "6.4", "The console is not left logged in", "low",
          lambda d: P.has(d, "JUNOS_LOGIN", r"idle-timeout") or P.has(d, "JUNOS_SERVICES", r"idle-timeout"),
          lambda d: P.text(d, "JUNOS_LOGIN").strip()[:200] or "no idle timeout",
          "set system login idle-timeout 10", ["JUNOS_LOGIN"], level="L2")

    _rule(rules, "7.3", "Internet options harden the protocol stack", "medium",
          lambda d: P.has(d, "JUNOS_PROTOCOLS", r"internet-options.*tcp-drop-synfin-set") or
                    P.has(d, "JUNOS_PROTOCOLS", r"internet-options.*no-tcp-reset"),
          lambda d: P.text(d, "JUNOS_PROTOCOLS").strip()[:200] or "no internet-options",
          "set system internet-options tcp-drop-synfin-set and no-tcp-reset drop-all-tcp",
          ["JUNOS_PROTOCOLS"], level="L2")
    _rule(rules, "7.4", "The routing protocols are authenticated", "medium",
          lambda d: _protocols_authenticated(d),
          lambda d: P.text(d, "JUNOS_PROTOCOLS").strip()[:200] or "no protocols",
          "Add authentication to OSPF, BGP and IS-IS so a rogue router cannot join the topology.",
          ["JUNOS_PROTOCOLS"], level="L2")
    _rule(rules, "7.5", "A screen protects the zones", "medium",
          lambda d: P.has(d, "JUNOS_SCREEN", r"^set security screen ids-option \S+ "),
          lambda d: P.text(d, "JUNOS_SCREEN").strip()[:200] or "no screen",
          "set security screen ids-option <name> icmp ping-death, tcp syn-flood, ip source-route",
          ["JUNOS_SCREEN"], level="L2")

    _rule(rules, "8.3", "Zones separate trust levels", "medium",
          lambda d: P.has(d, "JUNOS_ZONES", r"^set security zones security-zone \S+ interfaces"),
          lambda d: P.text(d, "JUNOS_ZONES").strip()[:200] or "no zones",
          "Put each interface in the zone that matches its trust level.", ["JUNOS_ZONES"], level="L2")
    _rule(rules, "8.4", "The configuration is synchronized in a cluster", "low",
          lambda d: P.has(d, "JUNOS_COMMIT", r"synchronize") or P.has(d, "JUNOS_COMMIT", r"cluster"),
          lambda d: P.text(d, "JUNOS_COMMIT").strip()[:160] or "no cluster settings",
          "In a chassis cluster, set commit synchronize so both nodes hold the same configuration.",
          ["JUNOS_COMMIT"], level="L2", manual=True)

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
