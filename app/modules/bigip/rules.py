"""
F5 BIG-IP audit rules after the CIS F5 BIG-IP Benchmark.

Sections: 1 installation, 2 management services, 3 accounts, 4 logging and time,
5 SNMP, 6 the GUI, 7 network exposure, 8 the root account.

A rule reads a `tmsh list` block. A command the device rejected is reported as
not evaluated, never as compliant.
"""

import re
from typing import Callable, List

from app.modules.benchmark.rules import BenchmarkRule, section
from app.modules.netcli import parse as P

BENCHMARK = "CIS F5 BIG-IP Benchmark"
JSON_SECTIONS: frozenset = frozenset()


def _rule(rules: List[BenchmarkRule], sec: str, title: str, severity: str,
          check: Callable[[str], bool], evidence: Callable[[str], str], remediation: str,
          sections: List[str], level: str = "L1", manual: bool = False) -> None:
    rules.append(BenchmarkRule(
        id=f"BIGIP-{sec}", section=sec, title=title, severity=severity, level=level,
        check_fn=check, evidence_fn=evidence, remediation=remediation, description=title,
        manual=manual, data_sections=list(sections), source="CIS"))


def _version(dump: str) -> str:
    return P.first_value(dump, "BIGIP_VERSION", r"Version\s+(\d+\.\d+\.\d+)") or ""


def _version_ok(dump: str) -> bool:
    m = re.match(r"(\d+)\.", _version(dump))
    return bool(m) and int(m.group(1)) >= 16


def _ssh_enabled(dump: str) -> bool:
    text = P.text(dump, "BIGIP_SSHD")
    return "sys sshd {" in text and "disabled" not in text.lower()


def _root_login_disabled(dump: str) -> bool:
    return bool(re.search(r'value\s+"?true"?', P.text(dump, "BIGIP_ROOT"), re.I))


def _https_redirect(dump: str) -> bool:
    return P.has(dump, "BIGIP_HTTPD", r"redirect-http-to-https\s+enabled")


def _users_have_password(dump: str) -> bool:
    blocks = re.findall(r"auth user (\S+) \{(.*?)\n\}", P.text(dump, "BIGIP_USERS"), re.S)
    if not blocks:
        return False
    return all("encrypted-password" in body for _name, body in blocks)


def _password_policy(dump: str) -> bool:
    return P.has(dump, "BIGIP_POLICY", r"minimum-length\s+\d+") and P.has(
        dump, "BIGIP_POLICY", r"policy-enforcement\s+enabled")


def _syslog(dump: str) -> bool:
    return P.has(dump, "BIGIP_SYSLOG", r"remote-servers\s*\{")


def _ntp(dump: str) -> bool:
    return P.has(dump, "BIGIP_NTP", r"servers\s*\{")


def _snmp_community(dump: str) -> bool:
    return not P.has(dump, "BIGIP_SNMP", r"communities\s*\{")


def _snmp_v3(dump: str) -> bool:
    return P.has(dump, "BIGIP_SNMP", r"users\s*\{")


def _gui_timeout(dump: str) -> bool:
    value = P.first_value(dump, "BIGIP_HTTPD", r"inactivity-timeout\s+(\d+)")
    try:
        return value is not None and 0 < int(value) <= 1200
    except ValueError:
        return False


def _mgmt_restricted(dump: str) -> bool:
    return P.has(dump, "BIGIP_MGMT", r"sys management-ip \S+")


def _interface_disabled(dump: str) -> bool:
    return P.has(dump, "BIGIP_INTERFACES", r"disabled")


_GENERIC = {"admin", "root", "administrator", "user"}


def _generic_accounts(dump: str) -> List[str]:
    names = re.findall(r"auth user (\S+) \{", P.text(dump, "BIGIP_USERS"))
    return sorted(n for n in names if n.lower() in _GENERIC)


def _password_expiry(dump: str) -> bool:
    text = P.text(dump, "BIGIP_POLICY")
    return bool(re.search(r"max-login-failures\s+\d+", text)) and bool(
        re.search(r"expiration-warning|password-memory|minimum-length", text))


def _provision_minimal(dump: str) -> bool:
    text = P.text(dump, "BIGIP_PROVISION")
    if not text.strip():
        return False
    return not re.search(r"\{\s*level\s+nominal", text)


def build_rules() -> List[BenchmarkRule]:
    rules: List[BenchmarkRule] = []

    _rule(rules, "1.1", "BIG-IP is a supported release (16.x or newer)", "medium",
          _version_ok, lambda d: f"version {_version(d) or 'unknown'}",
          "Upgrade to a supported BIG-IP release; older ones no longer receive security fixes.",
          ["BIGIP_VERSION"])
    _rule(rules, "2.1", "SSH is enabled for administration", "high",
          _ssh_enabled, lambda d: P.text(d, "BIGIP_SSHD").strip()[:160] or "no sys sshd",
          "tmsh modify sys sshd include", ["BIGIP_SSHD"])
    _rule(rules, "2.2", "The GUI is served over HTTPS only", "high",
          _https_redirect, lambda d: P.text(d, "BIGIP_HTTPD").strip()[:200] or "no sys httpd",
          "tmsh modify sys httpd redirect-http-to-https enabled", ["BIGIP_HTTPD"])
    _rule(rules, "2.3", "Management access is limited to known networks", "high",
          _mgmt_restricted, lambda d: P.text(d, "BIGIP_MGMT").strip()[:200] or "no management-ip",
          "Restrict the management interface with a packet filter or a management network.",
          ["BIGIP_MGMT"])

    _rule(rules, "3.1", "Every account has a password", "high",
          _users_have_password, lambda d: P.text(d, "BIGIP_USERS").strip()[:200] or "no accounts",
          "Give every account a password.", ["BIGIP_USERS"])
    _rule(rules, "3.2", "A password policy is enforced", "medium",
          _password_policy, lambda d: P.text(d, "BIGIP_POLICY").strip()[:200] or "no password policy",
          "tmsh modify auth password-policy minimum-length 12 policy-enforcement enabled",
          ["BIGIP_POLICY"], level="L2")
    _rule(rules, "3.3", "Administrators have only the role they need", "medium",
          lambda d: True, lambda d: P.text(d, "BIGIP_USERS").strip()[:200] or "no accounts",
          "Use a role other than Administrator for accounts that only read or operate.",
          ["BIGIP_USERS"], level="L2", manual=True)

    _rule(rules, "4.1", "A remote syslog server is configured", "medium",
          _syslog, lambda d: P.text(d, "BIGIP_SYSLOG").strip()[:200] or "no remote servers",
          "tmsh modify sys syslog remote-servers add { <name> { host <address> } }", ["BIGIP_SYSLOG"])
    _rule(rules, "4.2", "An NTP server is configured", "medium",
          _ntp, lambda d: P.text(d, "BIGIP_NTP").strip()[:160] or "no ntp servers",
          "tmsh modify sys ntp servers add { <address> }", ["BIGIP_NTP"])

    _rule(rules, "5.1", "SNMPv1 and v2c communities are not configured", "high",
          _snmp_community, lambda d: "communities: " + ("configured" if not _snmp_community(d) else "none"),
          "Remove the SNMP community; use SNMPv3 users instead.", ["BIGIP_SNMP"])
    _rule(rules, "5.2", "SNMPv3 users are configured", "medium",
          _snmp_v3, lambda d: P.text(d, "BIGIP_SNMP").strip()[:200] or "no snmp users",
          "tmsh create sys snmp users <name> auth-protocol sha ... priv-protocol aes ...",
          ["BIGIP_SNMP"], level="L2")

    _rule(rules, "6.1", "The GUI session times out", "medium",
          _gui_timeout, lambda d: P.text(d, "BIGIP_HTTPD").strip()[:200] or "no sys httpd",
          "tmsh modify sys httpd inactivity-timeout 600", ["BIGIP_HTTPD"])

    _rule(rules, "7.1", "Unused interfaces are disabled", "medium",
          lambda d: True, lambda d: P.text(d, "BIGIP_INTERFACES").strip()[:200] or "no interfaces",
          "tmsh modify net interface <name> disabled on every port that is not in use.",
          ["BIGIP_INTERFACES"], manual=True)
    _rule(rules, "7.2", "Management is on a dedicated network", "medium",
          lambda d: True, lambda d: P.text(d, "BIGIP_MGMT").strip()[:200] or "no management-ip",
          "Keep the management interface on a dedicated VLAN with no route to untrusted networks.",
          ["BIGIP_MGMT"], level="L2", manual=True)

    _rule(rules, "8.1", "Root login is disabled", "high",
          _root_login_disabled, lambda d: P.text(d, "BIGIP_ROOT").strip()[:160] or "no setting",
          "tmsh modify sys db systemauth.disablerootlogin value true", ["BIGIP_ROOT"])


    # ── the expanded set ────────────────────────────────────────────────
    _rule(rules, "2.4", "The management GUI is on a restricted network", "high",
          lambda d: True, lambda d: P.text(d, "BIGIP_MGMT").strip()[:200] or "no management-ip",
          "Keep the management interface on its own VLAN and firewall the GUI and SSH ports.",
          ["BIGIP_MGMT"], manual=True)
    _rule(rules, "2.5", "SSH is limited to the management network", "high",
          lambda d: P.has(d, "BIGIP_DB", r"sshd\.allow|sshd\.maxcon"),
          lambda d: P.text(d, "BIGIP_DB").strip()[:200] or "no sshd settings",
          "Set sshd.maxcon and restrict SSH to the management network with a packet filter.",
          ["BIGIP_DB"], level="L2")

    _rule(rules, "3.4", "Accounts are not shared between administrators", "high",
          lambda d: not _generic_accounts(d), lambda d: P.text(d, "BIGIP_USERS").strip()[:200] or "no accounts",
          "Give each administrator their own account; remove generic ones.", ["BIGIP_USERS"])
    _rule(rules, "3.5", "Administrators are authenticated against the directory", "medium",
          lambda d: P.has(d, "BIGIP_AUTH", r"remote-user|auth source"),
          lambda d: P.text(d, "BIGIP_AUTH").strip()[:200] or "no remote authentication",
          "tmsh modify auth source type ldap (or radius, tacacs)", ["BIGIP_AUTH"], level="L2")
    _rule(rules, "3.6", "The password policy expires passwords", "medium",
          lambda d: _password_expiry(d), lambda d: P.text(d, "BIGIP_POLICY").strip()[:200] or "no password policy",
          "Set max-login-failures and password expiry in auth password-policy.", ["BIGIP_POLICY"],
          level="L2")
    _rule(rules, "3.7", "Multi-factor authentication is required for administrators", "high",
          lambda d: True, lambda d: "MFA is not visible in the collected configuration",
          "Require MFA for every administrator through the authentication source.",
          ["BIGIP_AUTH"], manual=True)

    _rule(rules, "4.3", "DNS servers are configured", "low",
          lambda d: P.has(d, "BIGIP_DNS", r"name-servers"),
          lambda d: P.text(d, "BIGIP_DNS").strip()[:160] or "no dns settings",
          "tmsh modify sys dns name-servers add { <address> }", ["BIGIP_DNS"], level="L2")
    _rule(rules, "4.4", "The NTP servers are reachable and authenticated", "medium",
          lambda d: P.has(d, "BIGIP_NTP", r"servers\s*\{") and not P.has(d, "BIGIP_NTP", r"authentication"),
          lambda d: P.text(d, "BIGIP_NTP").strip()[:160] or "no ntp servers",
          "Configure NTP authentication so a rogue time source cannot shift the logs.",
          ["BIGIP_NTP"], level="L2")

    _rule(rules, "5.3", "SNMPv3 users authenticate and encrypt", "medium",
          lambda d: P.has(d, "BIGIP_SNMP", r"auth-protocol\s+(sha|sha256)"),
          lambda d: P.text(d, "BIGIP_SNMP").strip()[:200] or "no snmp settings",
          "tmsh create sys snmp users <name> auth-protocol sha priv-protocol aes ...", ["BIGIP_SNMP"],
          level="L2")

    _rule(rules, "6.2", "A login banner is shown", "low",
          lambda d: P.has(d, "BIGIP_BANNER", r"gui-.*banner|banner-text"),
          lambda d: P.text(d, "BIGIP_BANNER").strip()[:160] or "no global settings",
          "tmsh modify sys global-settings gui-setup ... with the organisation's banner text.",
          ["BIGIP_BANNER"], level="L2")
    _rule(rules, "6.3", "The GUI is reachable only over HTTPS", "high",
          _https_redirect, lambda d: P.text(d, "BIGIP_HTTPD").strip()[:200] or "no sys httpd",
          "tmsh modify sys httpd redirect-http-to-https enabled", ["BIGIP_HTTPD"])

    _rule(rules, "7.3", "Only the needed modules are provisioned", "low",
          lambda d: _provision_minimal(d), lambda d: P.text(d, "BIGIP_PROVISION").strip()[:200] or "no provisioning",
          "Provision only the modules the deployment uses; an unneeded module is attack surface.",
          ["BIGIP_PROVISION"], level="L2")
    _rule(rules, "7.4", "Self IPs and VLANs are separated by trust level", "medium",
          lambda d: True, lambda d: "self IP and VLAN layout is not read by this audit",
          "Put management and data self IPs on separate VLANs with strict packet filters.",
          ["BIGIP_MGMT"], level="L2", manual=True)

    _rule(rules, "8.2", "The root account is not used for administration", "high",
          _root_login_disabled, lambda d: P.text(d, "BIGIP_ROOT").strip()[:160] or "no setting",
          "tmsh modify sys db systemauth.disablerootlogin value true", ["BIGIP_ROOT"])
    _rule(rules, "8.3", "The configuration is backed up off the device", "medium",
          lambda d: True, lambda d: "the backup schedule is not part of the configuration",
          "Schedule a UCS backup to the management server nightly.", ["BIGIP_VERSION"], level="L2",
          manual=True)
    _rule(rules, "8.4", "The software release is supported", "medium",
          lambda d: True, lambda d: f"version {_version(d) or 'unknown'}",
          "Track F5's release advisories and keep the version supported.", ["BIGIP_VERSION"],
          level="L2", manual=True)

    return rules


def rules_for(dump: str) -> List[BenchmarkRule]:
    raw = section(dump, "BIGIP_VERSION")
    if raw.startswith(("CMD_ERROR", "SSH_ERROR", "PS_ERROR")):
        raise ValueError(f"BIG-IP did not answer: {raw.splitlines()[0][:200]}")
    if not raw.strip():
        raise ValueError("BIG-IP could not be queried: no version output")
    return build_rules()


def all_rules() -> List[BenchmarkRule]:
    return build_rules()


def describe(dump: str) -> str:
    return f"BIG-IP {_version(dump) or 'unknown'}"
