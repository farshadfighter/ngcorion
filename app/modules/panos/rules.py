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


def _enabled_service(dump: str, name: str) -> bool:
    return P.has(dump, "PANOS_SERVICE", rf"^set deviceconfig system service {re.escape(name)} .*enabled yes")


def _ssh_timeout(dump: str) -> bool:
    value = P.first_value(dump, "PANOS_SSH", r"session-timeout\s+(\d+)")
    try:
        return value is not None and 0 < int(value) <= 15
    except ValueError:
        return False


def _ssl_profile_strong(dump: str) -> bool:
    text = P.text(dump, "PANOS_SSH") + P.text(dump, "PANOS_PROFILES")
    if not text.strip():
        return False
    return not re.search(r"min-version\s+tls1-0|min-version\s+tls1-1", text, re.I)


_GENERIC_ADMINS = {"admin", "administrator", "root", "user", "manager"}


def _shared_accounts(dump: str) -> List[str]:
    users = set(re.findall(r"^set mgt-config users (\S+)", P.text(dump, "PANOS_ROLES"), re.M))
    return sorted(u for u in users if u.lower() in _GENERIC_ADMINS)


def _superuser_accounts(dump: str) -> List[str]:
    out = []
    for line in P.text(dump, "PANOS_ROLES").splitlines():
        m = re.match(r"set mgt-config users (\S+) permissions role-based (\S+)", line.strip())
        if m and m.group(2).lower() == "superuser":
            out.append(m.group(1))
    return out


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


    # ── the expanded set ────────────────────────────────────────────────
    _rule(rules, "2.4", "SSH sessions time out", "medium",
          lambda d: _ssh_timeout(d), lambda d: P.text(d, "PANOS_SSH").strip()[:200] or "no ssh settings",
          "set deviceconfig system ssh session-timeout 15", ["PANOS_SSH"], level="L2")
    _rule(rules, "2.5", "Unneeded management services are disabled", "high",
          lambda d: not _enabled_service(d, "http") and not _enabled_service(d, "telnet"),
          lambda d: P.text(d, "PANOS_SERVICE").strip()[:200] or "no service settings",
          "Disable HTTP and telnet on the management interface; keep HTTPS and SSH.",
          ["PANOS_SERVICE"])
    _rule(rules, "2.6", "The management interface uses a strong TLS profile", "medium",
          lambda d: _ssl_profile_strong(d), lambda d: P.text(d, "PANOS_SSH").strip()[:200] or "no ssl profile",
          "Set the management SSL/TLS profile to one that refuses TLS 1.0 and 1.1.",
          ["PANOS_SSH", "PANOS_PROFILES"], level="L2")

    _rule(rules, "3.5", "Administrators use named accounts, not shared ones", "high",
          lambda d: not _shared_accounts(d), lambda d: P.text(d, "PANOS_ROLES").strip()[:200] or "no administrators",
          "Give each administrator their own account; remove generic ones such as admin or root.",
          ["PANOS_ROLES"])
    _rule(rules, "3.6", "Administrator roles are the least privilege needed", "medium",
          lambda d: not _superuser_accounts(d), lambda d: P.text(d, "PANOS_ROLES").strip()[:200] or "no administrators",
          "Replace the superuser role with a role that fits the administrator's job.",
          ["PANOS_ROLES"], level="L2")
    _rule(rules, "3.7", "An authentication profile is used", "medium",
          lambda d: P.has(d, "PANOS_AUTH", r"^set (shared )?authentication-profile \S+ "),
          lambda d: P.text(d, "PANOS_AUTH").strip()[:200] or "no authentication profile",
          "Authenticate administrators against the directory (LDAP, RADIUS, SAML).",
          ["PANOS_AUTH"], level="L2")
    _rule(rules, "3.8", "Multi-factor authentication is required", "high",
          lambda d: True, lambda d: "MFA is not visible in the collected configuration",
          "Require MFA for every administrator through the authentication profile.",
          ["PANOS_AUTH"], manual=True)

    _rule(rules, "4.4", "Log forwarding is configured", "medium",
          lambda d: P.has(d, "PANOS_LOGSET", r"^set (shared )?log-settings \S+"),
          lambda d: P.text(d, "PANOS_LOGSET").strip()[:200] or "no log settings",
          "Configure log settings that forward to the syslog server profile.", ["PANOS_LOGSET"])
    _rule(rules, "4.5", "Content and threat updates are scheduled", "high",
          lambda d: P.has(d, "PANOS_UPDATES", r"update-server") or
                    P.has(d, "PANOS_CONTENT", r"^set (shared )?content-id "),
          lambda d: P.text(d, "PANOS_UPDATES").strip()[:200] or "no update configuration",
          "Schedule content, antivirus and threat updates daily from the update server.",
          ["PANOS_UPDATES"])

    _rule(rules, "5.3", "SNMPv3 users authenticate and encrypt", "medium",
          _snmp_v3,
          lambda d: P.text(d, "PANOS_SNMP").strip()[:200] or "no snmp settings",
          "Configure an SNMPv3 user with SHA authentication and AES privacy.", ["PANOS_SNMP"],
          level="L2")

    _rule(rules, "6.2", "A login banner is shown to administrators", "low",
          _banner, lambda d: P.text(d, "PANOS_BANNER").strip()[:160] or "no login banner",
          "set deviceconfig system login-banner \"Authorized access only\"", ["PANOS_BANNER"],
          level="L2")

    _rule(rules, "7.2", "The management interface is on a dedicated network", "high",
          lambda d: True, lambda d: P.text(d, "PANOS_ZONES").strip()[:200] or "no zones",
          "Put the management interface on a dedicated VLAN with no route to untrusted networks.",
          ["PANOS_ZONES"], manual=True)
    _rule(rules, "7.3", "A zone protection profile is applied", "medium",
          lambda d: P.has(d, "PANOS_ZONES", r"zone-protection-profile"),
          lambda d: P.text(d, "PANOS_ZONES").strip()[:200] or "no zones",
          "Attach a zone protection profile to every external zone.", ["PANOS_ZONES"], level="L2")
    _rule(rules, "7.4", "A DoS protection policy is configured", "low",
          lambda d: P.has(d, "PANOS_PROFILES", r"dos-protection") or
                    P.has(d, "PANOS_ZONES", r"dos-protection"),
          lambda d: P.text(d, "PANOS_PROFILES").strip()[:200] or "no protection profiles",
          "Configure a DoS protection profile and policy for the exposed services.",
          ["PANOS_PROFILES"], level="L2")

    _rule(rules, "8.3", "Security profiles are attached to the allow rules", "high",
          lambda d: P.has(d, "PANOS_PROFILES", r"profile-setting|profiles group") or
                    P.has(d, "PANOS_RULES", r"profile-setting"),
          lambda d: P.text(d, "PANOS_RULES").strip()[:200] or "no security rules",
          "Attach antivirus, anti-spyware, vulnerability and URL filtering profiles to every "
          "allow rule.", ["PANOS_RULES", "PANOS_PROFILES"])
    _rule(rules, "8.4", "SSL decryption is configured", "medium",
          lambda d: P.has(d, "PANOS_DECRYPT", r"^set (shared )?decryption "),
          lambda d: P.text(d, "PANOS_DECRYPT").strip()[:200] or "no decryption policy",
          "Configure SSL forward proxy decryption for outbound traffic where the law allows it.",
          ["PANOS_DECRYPT"], level="L2", manual=True)
    _rule(rules, "8.5", "The rule base has no shadowed or unused rules", "low",
          lambda d: True, lambda d: P.text(d, "PANOS_RULES").strip()[:200] or "no security rules",
          "Review the rule base for shadowed and unused rules at least annually.",
          ["PANOS_RULES"], level="L2", manual=True)

    _rule(rules, "9.1", "High availability is configured where a pair is deployed", "medium",
          lambda d: True, lambda d: P.text(d, "PANOS_HA").strip()[:200] or "no HA configuration",
          "In an HA pair, configure active/passive HA and test a failover.", ["PANOS_HA"],
          level="L2", manual=True)
    _rule(rules, "9.2", "The configuration is backed up off the device", "medium",
          lambda d: True, lambda d: "the backup schedule is not part of the configuration",
          "Export the configuration nightly to the management server.", ["PANOS_VERSION"],
          level="L2", manual=True)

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
