"""
F5 BIG-IP audit rules after the CIS F5 Networks BIG-IP Benchmark v1.0.0.

One rule per control, numbered the way the benchmark numbers it: 1.x the
built-in accounts, 2.x remote authentication, 3.x the configuration utility,
4.x the CLI and console, 5.x the platform, 6.x SNMP and logging.

The configuration is read with `tmsh list`. A command the device rejected is
reported as not evaluated, never as compliant. The benchmark marks 8 controls
automated and 21 manual; the manual ones are reported for review with the
evidence the audit collected.

1.1.1 and 1.1.2 are reported for manual review even though the benchmark calls
them automated: their audit is a live login attempt with the default password,
which no configuration read can make. 2.1, 2.4, 2.5, 2.6, 3.1, 3.2 and 3.3 are
decided from `auth source`, `auth remote-user` and `sys httpd`.
"""

import re
from typing import Callable, List

from app.modules.benchmark.rules import BenchmarkRule, section
from app.modules.netcli import parse as P

BENCHMARK = "CIS F5 Networks BIG-IP Benchmark v1.0.0"
JSON_SECTIONS: frozenset = frozenset()


def _rule(rules: List[BenchmarkRule], sec: str, title: str, severity: str,
          check: Callable[[str], bool], evidence: Callable[[str], str], remediation: str,
          sections: List[str], level: str = "L1", manual: bool = False,
          source: str = "CIS") -> None:
    rules.append(BenchmarkRule(
        id=f"BIGIP-{sec}", section=sec, title=title, severity=severity, level=level,
        check_fn=check, evidence_fn=evidence, remediation=remediation, description=title,
        manual=manual, data_sections=list(sections), source=source))


def _show(name: str, limit: int = 240) -> Callable[[str], str]:
    def evidence(dump: str) -> str:
        return P.text(dump, name).strip()[:limit] or "(nothing configured)"
    return evidence


def _version(dump: str) -> str:
    return P.first_value(dump, "BIGIP_VERSION", r"Version\s+(\d+\.\d+\.\d+)") or ""


def _version_ok(dump: str) -> bool:
    m = re.match(r"(\d+)\.", _version(dump))
    return bool(m) and int(m.group(1)) >= 16


def _manual(_name: str) -> Callable[[str], bool]:
    return lambda d: True


# ── 2 remote authentication ────────────────────────────────────────────────

def _radius_only(dump: str) -> bool:
    return P.has(dump, "BIGIP_AUTH_SOURCE", r"\btype\s+radius\b")


def _external_no_access(dump: str) -> bool:
    return P.has(dump, "BIGIP_REMOTE_USER", r"default-role\s+no-access")


def _external_partitions(dump: str) -> bool:
    """A specific partition list, not All."""
    value = P.first_value(dump, "BIGIP_REMOTE_USER", r"default-partition-access\s+(.+)")
    if value is None:
        return True
    return value.strip() not in ("all", "All")


def _external_terminal_off(dump: str) -> bool:
    return P.has(dump, "BIGIP_REMOTE_USER", r"terminal-access\s+disabled")


# ── 3 configuration utility ────────────────────────────────────────────────

def _gui_idle(dump: str) -> bool:
    value = P.first_value(dump, "BIGIP_HTTPD", r"inactivity-timeout\s+(\d+)")
    try:
        return value is not None and 0 < int(value) <= 600
    except ValueError:
        return False


def _gui_tls(dump: str) -> bool:
    value = P.first_value(dump, "BIGIP_HTTPD", r"ssl-protocol\s+\"?([^\n\"]+)")
    if value is None:
        return False
    protocols = value.replace(",", " ").split()
    return bool(protocols) and all(p.strip('"') in ("TLSv1.2", "TLSv1.3") for p in protocols)


def _gui_allowed(dump: str) -> bool:
    text = P.text(dump, "BIGIP_HTTPD")
    block = re.search(r"allow\s*\{(.*?)\}", text, re.S)
    if not block:
        return False
    addresses = block.group(1).split()
    return bool(addresses) and "all" not in {a.lower() for a in addresses}


# ── the rule set ───────────────────────────────────────────────────────────

def build_rules() -> List[BenchmarkRule]:
    rules: List[BenchmarkRule] = []

    # Beyond the benchmark: the release this rule set was written against.
    _rule(rules, "0.1", "BIG-IP is a release the benchmark covers (16.x or newer)", "medium",
          _version_ok, lambda d: f"version {_version(d) or 'unknown'}",
          "Upgrade to a supported BIG-IP release; older ones no longer receive security fixes.",
          ["BIGIP_VERSION"], source="Beyond CIS")

    # 1 built-in accounts
    def root_login_disabled(d):
        """systemauth.disablerootlogin true: root cannot log in, so no root password is in use."""
        text = P.text(d, "BIGIP_ROOT")
        m = re.search(r"systemauth\.disablerootlogin\s*\{([^}]*)\}", text) or re.search(
            r"systemauth\.disablerootlogin\s+value\s+\"?(\w+)\"?", text)
        value = (m.group(1) if m and "{" in m.group(0) else (m.group(1) if m else "")) or ""
        return bool(re.search(r"value\s+\"?true\"?", value) or value.strip().lower() == "true")
    _rule(rules, "1.1.1", "Ensure default password of root is not allowed", "high",
          root_login_disabled,
          lambda d: ("root login is disabled (systemauth.disablerootlogin true)" if root_login_disabled(d)
                     else "root login is enabled, so the root password is still in use: "
                          + (P.text(d, "BIGIP_ROOT").strip()[:120] or "(nothing configured)")),
          "Set a unique root password from System > Platform > User Administration, and keep "
          "systemauth.disablerootlogin true.", ["BIGIP_ROOT"])
    # The document marks 1.1.2 Automated, but its own audit procedure is an attempt to log
    # in as admin with the default password - an act this product does not perform - so the
    # control is reported with the account list for the auditor.

    _rule(rules, "1.1.2", "Ensure default password of admin is not used", "high",
          _manual("BIGIP_USERS"), _show("BIGIP_USERS"),
          "Set a unique admin password from System > Platform > User Administration.",
          ["BIGIP_USERS"], manual=True)
    _rule(rules, "1.1.3", "Configure Secure Password Policy", "high",
          _manual("BIGIP_POLICY"), _show("BIGIP_POLICY"),
          "tmsh modify auth password-policy minimum-length 12 password-memory 24 "
          "max-login-failures 3", ["BIGIP_POLICY"], manual=True)

    # 2 remote authentication
    _rule(rules, "2.1", "Ensure that Remote Radius is used for Authentication Only", "medium",
          _radius_only, _show("BIGIP_AUTH_SOURCE"),
          "System > Users > Authentication: select Remote - RADIUS and enable it for "
          "authentication only.", ["BIGIP_AUTH_SOURCE"], level="L2")
    _rule(rules, "2.2", "Ensure redundant remote authentication servers are configured", "medium",
          _manual("BIGIP_AUTH_SOURCE"), _show("BIGIP_AUTH_SOURCE"),
          "Configure at least two RADIUS servers in the authentication source.", ["BIGIP_AUTH_SOURCE"],
          level="L2", manual=True)
    _rule(rules, "2.3", "Ensure that \"Fallback to local\" option is disabled for Remote "
                        "Authentication Settings", "medium", _manual("BIGIP_AUTH_SOURCE"),
          _show("BIGIP_AUTH_SOURCE"),
          "Clear Fallback to Local in the remote authentication settings.", ["BIGIP_AUTH_SOURCE"],
          level="L2", manual=True)
    _rule(rules, "2.4", "Ensure External Users' role is set to \"No Access\"", "high",
          _external_no_access, _show("BIGIP_REMOTE_USER"),
          "tmsh modify auth remote-user default-role no-access", ["BIGIP_REMOTE_USER"], level="L2")
    _rule(rules, "2.5", "Ensure External Users' has access to needed Partitions only", "high",
          _external_partitions, _show("BIGIP_REMOTE_USER"),
          "tmsh modify auth remote-user default-partition-access { <partition> }",
          ["BIGIP_REMOTE_USER"])
    _rule(rules, "2.6", "Ensure External Users' Terminal Access is Disabled", "high",
          _external_terminal_off, _show("BIGIP_REMOTE_USER"),
          "tmsh modify auth remote-user terminal-access disabled", ["BIGIP_REMOTE_USER"])

    # 3 configuration utility
    _rule(rules, "3.1", "Ensure 'Idle timeout' is less than or equal to 10 minutes for "
                        "Configuration utility sessions", "high", _gui_idle, _show("BIGIP_HTTPD"),
          "tmsh modify sys httpd inactivity-timeout 600", ["BIGIP_HTTPD"])
    _rule(rules, "3.2", "Ensure access to Configuration utility by clients using TLS version 1.2 "
                        "or later", "high", _gui_tls, _show("BIGIP_HTTPD"),
          "tmsh modify sys httpd ssl-protocol \"TLSv1.2 TLSv1.3\"", ["BIGIP_HTTPD"])
    _rule(rules, "3.3", "Ensure access to Configuration utility is restricted to needed IP "
                        "addresses only", "high", _gui_allowed, _show("BIGIP_HTTPD"),
          "tmsh modify sys httpd allow replace-all-with { <management prefix> }", ["BIGIP_HTTPD"])

    # 4 CLI and console
    _rule(rules, "4.1", "Ensure Prelogin 'Login Banner' is set", "low",
          _manual("BIGIP_GLOBAL"), _show("BIGIP_GLOBAL"),
          "System > Configuration > Device > General: set the GUI setup banner text.",
          ["BIGIP_GLOBAL"], manual=True)
    _rule(rules, "4.2", "Ensure 'Idle timeout' is less than or equal to 10 minutes for SSH "
                        "connections", "medium", _manual("BIGIP_SSHD"), _show("BIGIP_SSHD"),
          "tmsh modify sys sshd inactivity-timeout 600", ["BIGIP_SSHD"], manual=True)
    _rule(rules, "4.3", "Ensure 'Idle timeout' is less than or equal to 10 minutes for tmsh "
                        "sessions", "medium", _manual("BIGIP_GLOBAL"), _show("BIGIP_GLOBAL"),
          "System > Preferences: set Idle Time Before Automatic Logout to 600 seconds.",
          ["BIGIP_GLOBAL"], manual=True)
    _rule(rules, "4.4", "Ensure 'Idle timeout' is less than or equal to 10 minutes for serial "
                        "console sessions", "medium", _manual("BIGIP_GLOBAL"),
          _show("BIGIP_GLOBAL"),
          "Set the serial console idle timeout to 600 seconds.", ["BIGIP_GLOBAL"], manual=True)
    _rule(rules, "4.5", "Ensure minimum SSH Encryption algorithm is set to aes128-cbc", "medium",
          _manual("BIGIP_SSHD"), _show("BIGIP_SSHD"),
          "Set the SSH ciphers to the modern set that includes aes128-cbc as the minimum.",
          ["BIGIP_SSHD"], manual=True)
    _rule(rules, "4.6", "Ensure to set SSH MAC algorithm to hmac-sha2-256", "medium",
          _manual("BIGIP_SSHD"), _show("BIGIP_SSHD"),
          "Set the SSH MAC list to hmac-sha2-256 and stronger.", ["BIGIP_SSHD"], manual=True)
    _rule(rules, "4.7", "Ensure to set Strong SSH KEY Exchange algorithm", "medium",
          _manual("BIGIP_SSHD"), _show("BIGIP_SSHD"),
          "Set the SSH key exchange to the modern set (ecdh-sha2-nistp256 and stronger).",
          ["BIGIP_SSHD"], manual=True)
    _rule(rules, "4.8", "Ensure access SSH to CLI interface is restricted to needed IP addresses "
                        "only", "high", _manual("BIGIP_SSHD"), _show("BIGIP_SSHD"),
          "Restrict SSH to the management networks through the management interface firewall.",
          ["BIGIP_SSHD"], manual=True)

    # 5 platform
    _rule(rules, "5.1", "Ensure redundant NTP servers are configured appropriately", "medium",
          _manual("BIGIP_NTP"), _show("BIGIP_NTP"),
          "Configure at least two NTP servers.", ["BIGIP_NTP"], manual=True)
    _rule(rules, "5.2", "Ensure to exclude inode information from ETags HTTP Header", "low",
          _manual("BIGIP_HTTPD"), _show("BIGIP_HTTPD"),
          "Set the HTTP profile to exclude inode information from the ETag header.",
          ["BIGIP_HTTPD"], manual=True)
    _rule(rules, "5.3", "Ensure port lockdown for self IP is set", "high",
          _manual("BIGIP_SELF"), _show("BIGIP_SELF"),
          "tmsh modify net self <self> allow-service default (or the explicit service list).",
          ["BIGIP_SELF"], manual=True)
    _rule(rules, "5.4", "Ensure to disable unused services in BIG-IP configuration", "medium",
          _manual("BIGIP_PROVISION"), _show("BIGIP_PROVISION"),
          "tmsh modify sys provision <module> level none for every module the device does not "
          "use.", ["BIGIP_PROVISION"], manual=True)

    # 6 SNMP and logging
    _rule(rules, "6.1", "Ensure that SNMP access is allowed to trusted agents IPs only", "high",
          _manual("BIGIP_SNMP"), _show("BIGIP_SNMP"),
          "Set sys snmp allowed-addresses to the monitoring hosts.", ["BIGIP_SNMP"], manual=True)
    _rule(rules, "6.2", "Ensure minimum SNMP version is set to V3 for agent access", "high",
          _manual("BIGIP_SNMP"), _show("BIGIP_SNMP"),
          "Configure SNMPv3 users and remove every v1/v2c community.", ["BIGIP_SNMP"], manual=True)
    _rule(rules, "6.3", "Ensure to lockdown access logs to Administrator, Resource Administrator "
                        "and Auditor", "medium", _manual("BIGIP_SYSLOG"), _show("BIGIP_SYSLOG"),
          "Restrict the audit log to the Administrator, Resource Administrator and Auditor "
          "roles.", ["BIGIP_SYSLOG"], manual=True)
    _rule(rules, "6.4", "Ensure that audit logging for \"MCP, tmsh and GUI\" is set to enabled",
          "high", _manual("BIGIP_SYSLOG"), _show("BIGIP_SYSLOG"),
          "System > Logs > Configuration: enable MCP, tmsh and GUI audit logging.",
          ["BIGIP_SYSLOG"], manual=True)
    _rule(rules, "6.5", "Ensure that Remote Syslog Servers are configured", "medium",
          _manual("BIGIP_SYSLOG"), _show("BIGIP_SYSLOG"),
          "tmsh modify sys syslog include 'destination remote { <host>; };'", ["BIGIP_SYSLOG"],
          manual=True)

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
    return f"F5 BIG-IP {_version(dump) or 'unknown'}"
