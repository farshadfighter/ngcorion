"""
pfSense audit rules after the CIS pfSense Firewall Benchmark v1.1.1.

One rule per control, numbered the way the benchmark numbers it: 1.x device
setup, 2.x user management, 3.x login protection, 4.x firewall rules, 5.x
services, 6.x logging.

Every control in this document is marked Manual: its audit is a walk through the
webConfigurator. The XML configuration answers most of the same questions
exactly, so a control the configuration decides is scored, and one that depends
on something the file cannot hold (a live login attempt, whether a rule is still
used) is reported for review with the evidence the audit collected.
"""

import re
from typing import Callable, List

from app.modules.benchmark.rules import BenchmarkRule, section
from app.modules.netcli import parse as P

BENCHMARK = "CIS pfSense Firewall Benchmark v1.1.1"
JSON_SECTIONS: frozenset = frozenset()

DEFAULT_ACCOUNTS = ("admin", "root")
WEAK_VPN_CIPHERS = ("BF-CBC", "DES-CBC", "RC2", "none")
WEAK_VPN_DIGESTS = ("MD5", "SHA1")


def _rule(rules: List[BenchmarkRule], sec: str, title: str, severity: str,
          check: Callable[[str], bool], evidence: Callable[[str], str], remediation: str,
          sections: List[str], level: str = "L1", manual: bool = False,
          source: str = "CIS") -> None:
    rules.append(BenchmarkRule(
        id=f"PFSENSE-{sec}", section=sec, title=title, severity=severity, level=level,
        check_fn=check, evidence_fn=evidence, remediation=remediation, description=title,
        manual=manual, data_sections=list(sections), source=source))


def _show(name: str, limit: int = 240) -> Callable[[str], str]:
    def evidence(dump: str) -> str:
        return P.text(dump, name).strip()[:limit] or "(nothing configured)"
    return evidence


def _manual(_name: str) -> Callable[[str], bool]:
    return lambda d: True


def _release(dump: str) -> str:
    return P.text(dump, "PFSENSE_VERSION").strip().splitlines()[0] if P.text(dump, "PFSENSE_VERSION").strip() else ""


def _version_ok(dump: str) -> bool:
    m = re.search(r"(\d+)\.(\d+)", _release(dump))
    return bool(m) and (int(m.group(1)) > 2 or (int(m.group(1)) == 2 and int(m.group(2)) >= 5))


def _tag(dump: str, name: str, tag: str, default: str = "") -> str:
    return P.first_value(dump, name, rf"<{re.escape(tag)}>([^<]*)</{re.escape(tag)}>") or default


def _element_true(text: str, tag: str) -> bool:
    """A pfSense XML boolean, read the way pfSense writes it.

    A checked box is stored as an empty element - ``<enablesshd/>``,
    ``<trapenable/>``, ``<disabled/>`` - not as the word "on". An element that
    is absent is off; one that carries a value is off when the value says so.
    """
    match = re.search(rf"<{re.escape(tag)}\s*/>", text) or re.search(
        rf"<{re.escape(tag)}>([^<]*)</{re.escape(tag)}>", text)
    if not match:
        return False
    value = (match.group(1) if match.lastindex else "").strip().lower()
    return value not in ("0", "off", "false", "no", "disabled")


def _flag(dump: str, name: str, tag: str) -> bool:
    return _element_true(P.text(dump, name), tag)


# ── 1 device setup ─────────────────────────────────────────────────────────

def _ssh_banner(dump: str) -> bool:
    return _flag(dump, "PFSENSE_SSH", "sshbanner") or _flag(dump, "PFSENSE_SSH", "banner")


def _hostname(dump: str) -> bool:
    name = _tag(dump, "PFSENSE_SYSTEM", "hostname")
    return bool(name) and name.lower() not in ("pfsense", "firewall")


def _dns_servers(dump: str) -> bool:
    return bool(re.search(r"<dnsserver>[^<]+</dnsserver>", P.text(dump, "PFSENSE_SYSTEM")))


def _dns_rebind_off(dump: str) -> bool:
    return not _flag(dump, "PFSENSE_SYSTEM", "dnslocalhost") and not _flag(
        dump, "PFSENSE_SYSTEM", "dnsrebindcheck")


def _webgui_https(dump: str) -> bool:
    """The webConfigurator serves HTTPS only: protocol https, and plain HTTP off."""
    protocol = _tag(dump, "PFSENSE_WEBGUI", "protocol").strip().lower()
    if protocol:
        return protocol == "https"
    # The key is absent on a default 2.5+ install, where HTTPS is the default and
    # HTTP is redirected to it; disabling the redirect is what lets plain HTTP in.
    return not _flag(dump, "PFSENSE_WEBGUI", "disablehttpredirect")


def _session_timeout(dump: str) -> bool:
    # pfSense stores this as session_timeout; older exports of the benchmark
    # name the element webguisessiontimeout. Accept either so a device that
    # sets the real key is not reported as failing.
    value = _tag(dump, "PFSENSE_WEBGUI", "session_timeout") or _tag(
        dump, "PFSENSE_WEBGUI", "webguisessiontimeout")
    try:
        return value.isdigit() and 0 < int(value) <= 10
    except ValueError:
        return False


def _console_menu_password(dump: str) -> bool:
    """The serial console menu must require the administrator password (or be off)."""
    return _flag(dump, "PFSENSE_WEBGUI", "disableconsolemenu") or _flag(
        dump, "PFSENSE_WEBGUI", "enableserial")


# ── 2 user management ──────────────────────────────────────────────────────

def _auth_servers(dump: str) -> bool:
    return bool(re.search(r"<authserver>", P.text(dump, "PFSENSE_AUTH")))


def _users(dump: str) -> List[str]:
    return re.findall(r"<user>(.*?)</user>", P.text(dump, "PFSENSE_USERS"), re.S)


def _default_accounts_safe(dump: str) -> bool:
    """A default account must be disabled or carry a password."""
    for block in _users(dump):
        name = re.search(r"<name>([^<]*)</name>", block)
        if not name or name.group(1).lower() not in DEFAULT_ACCOUNTS:
            continue
        has_password = re.search(r"<(password|bcrypt_hash|passwordhash)>", block)
        if not _element_true(block, "disabled") and not has_password:
            return False
    return True


def _local_accounts_disabled(dump: str) -> bool:
    """Every account other than the named administrators must be disabled."""
    for block in _users(dump):
        scope = re.search(r"<scope>([^<]*)</scope>", block)
        if scope and scope.group(1) == "user" and not _element_true(block, "disabled"):
            return False
    return True


def _login_threshold(dump: str) -> bool:
    value = _tag(dump, "PFSENSE_WEBGUI", "loginprotectionthreshold")
    try:
        return value.isdigit() and int(value) <= 30
    except ValueError:
        return False


def _login_blocktime(dump: str) -> bool:
    value = _tag(dump, "PFSENSE_WEBGUI", "loginprotectionblocktime")
    try:
        return value.isdigit() and int(value) >= 300
    except ValueError:
        return False


# ── 4 firewall rules ───────────────────────────────────────────────────────

def _rules(dump: str) -> List[str]:
    return re.findall(r"<rule>(.*?)</rule>", P.text(dump, "PFSENSE_RULES"), re.S)


def _allow_rules(dump: str) -> List[str]:
    return [r for r in _rules(dump) if not re.search(r"<type>\s*block\s*</type>", r, re.I)]


def _no_any_destination(dump: str) -> bool:
    return not any(re.search(r"<destination>\s*any\s*</destination>", r, re.I)
                   for r in _allow_rules(dump))


def _no_any_source(dump: str) -> bool:
    return not any(re.search(r"<source>\s*any\s*</source>", r, re.I) for r in _allow_rules(dump))


def _no_any_service(dump: str) -> bool:
    return not any(re.search(r"<destination>\s*<port>\s*any\s*</port>", r, re.I)
                   or re.search(r"<destination>\s*any\s*</destination>", r, re.I)
                   for r in _allow_rules(dump))


def _all_rules_logged(dump: str) -> bool:
    return all(re.search(r"<log\s*/?>", r) for r in _rules(dump))


# ── 5 services ─────────────────────────────────────────────────────────────

def _snmp_traps_enabled(dump: str) -> bool:
    return _flag(dump, "PFSENSE_SNMP", "enable") and _flag(dump, "PFSENSE_SNMP", "trapenable")


def _snmp_receivers(dump: str) -> bool:
    return bool(re.search(r"<trap>", P.text(dump, "PFSENSE_SNMP")))


def _ntp_enabled(dump: str) -> bool:
    return _flag(dump, "PFSENSE_SYSTEM", "ntpd") or _flag(dump, "PFSENSE_SYSTEM", "enablesshd") is False


def _timezone(dump: str) -> bool:
    zone = _tag(dump, "PFSENSE_SYSTEM", "timezone")
    return bool(zone) and zone.lower() not in ("", "etc/utc", "utc")


def _dnssec(dump: str) -> bool:
    return _flag(dump, "PFSENSE_DNS", "dnssec")


def _vpn_tls(dump: str) -> bool:
    servers = re.findall(r"<openvpn-server>(.*?)</openvpn-server>", P.text(dump, "PFSENSE_VPN"), re.S)
    if not servers:
        return True
    return all(re.search(r"<tls[a-z_-]*>|<tls>", s, re.I) or re.search(r"<tls_type>", s, re.I)
               for s in servers)


def _vpn_strong_crypto(dump: str) -> bool:
    text = P.text(dump, "PFSENSE_VPN")
    for cipher in WEAK_VPN_CIPHERS:
        if re.search(rf"<data_ciphers[^>]*>[^<]*\b{re.escape(cipher)}\b", text, re.I):
            return False
    # pfSense stores the digest as <digest>; older exports of the benchmark call it
    # <auth-digest>. Either one that names a weak algorithm fails the control.
    for digest in WEAK_VPN_DIGESTS:
        if re.search(rf"<(?:auth-)?digest[^>]*>\s*{digest}\s*<", text, re.I):
            return False
    return True


def _vpn_trusted_cert(dump: str) -> bool:
    text = P.text(dump, "PFSENSE_VPN")
    return not re.search(r"<certref>\s*(webConfigurator|default)\s*</certref>", text, re.I)


# ── 6 logging ──────────────────────────────────────────────────────────────

def _syslog_remote(dump: str) -> bool:
    """Remote logging is on and a server is named.

    pfSense keeps the server in <remoteserver>; an older layout wrote it into
    <ipaddress>, so both are read rather than failing a device that has it.
    """
    text = P.text(dump, "PFSENSE_SYSLOG")
    return _flag(dump, "PFSENSE_SYSLOG", "enable") and bool(
        re.search(r"<(?:remoteserver|ipaddress)>[^<]+</(?:remoteserver|ipaddress)>", text))


# ── the rule set ───────────────────────────────────────────────────────────

def build_rules() -> List[BenchmarkRule]:
    rules: List[BenchmarkRule] = []

    # Beyond the benchmark: the release this rule set was written against.
    _rule(rules, "0.1", "pfSense is a release the benchmark covers (2.5 or newer)", "medium",
          _version_ok, lambda d: f"release {_release(d) or 'unknown'}",
          "Upgrade to a supported pfSense release; older ones no longer receive security fixes.",
          ["PFSENSE_VERSION"], source="Beyond CIS")

    _rule(rules, "1.1", "Ensure SSH warning banner is configured", "low",
          _ssh_banner, _show("PFSENSE_SSH"),
          "System > Advanced > Admin Access: set an SSH banner.", ["PFSENSE_SSH"])
    _rule(rules, "1.2", "Ensure AutoConfigBackup is enabled", "medium",
          lambda d: _flag(d, "PFSENSE_BACKUP", "enable"),
          _show("PFSENSE_BACKUP"),
          "Services > Auto Config Backup: enable it and register the device.",
          ["PFSENSE_BACKUP"])
    _rule(rules, "1.3", "Ensure 'Message Of The Day (MOTD)' is set", "low",
          lambda d: bool(_tag(d, "PFSENSE_SYSTEM", "motd")), _show("PFSENSE_SYSTEM"),
          "System > General Setup: set a login message.", ["PFSENSE_SYSTEM"])
    _rule(rules, "1.4", "Ensure Hostname is set", "low", _hostname, _show("PFSENSE_SYSTEM"),
          "System > General Setup: set a hostname that names the device's role.",
          ["PFSENSE_SYSTEM"])
    _rule(rules, "1.5", "Ensure DNS server is configured", "medium", _dns_servers,
          _show("PFSENSE_SYSTEM"),
          "System > General Setup: configure the DNS servers.", ["PFSENSE_SYSTEM"])
    _rule(rules, "1.6", "Ensure IPv6 is disabled if not used", "medium", _manual("PFSENSE_SYSTEM"),
          _show("PFSENSE_SYSTEM"),
          "System > Advanced > Networking: disable IPv6 where the network does not use it.",
          ["PFSENSE_SYSTEM"], manual=True)
    _rule(rules, "1.7", "Ensure 'DNS Rebind Check' is unchecked", "medium", _dns_rebind_off,
          _show("PFSENSE_SYSTEM"),
          "System > Advanced > Admin Access: clear DNS Rebind Check when a private resolver needs it.",
          ["PFSENSE_SYSTEM"])
    _rule(rules, "1.8", "Ensure Web Management is set to use HTTPS", "high", _webgui_https,
          _show("PFSENSE_WEBGUI"),
          "System > Advanced > Admin Access: enable HTTPS for the webConfigurator.",
          ["PFSENSE_WEBGUI"])
    _rule(rules, "1.9", "Ensure a synchronized High Availability peer is configured", "medium",
          lambda d: bool(_tag(d, "PFSENSE_HA", "synctoip")), _show("PFSENSE_HA"),
          "System > High Avail. Sync: configure the peer address.", ["PFSENSE_HA"])

    _rule(rules, "2.1", "Ensure Sessions Timeout is set to 10 minutes or less", "high",
          _session_timeout, _show("PFSENSE_WEBGUI"),
          "System > User Manager > Settings: set Session Timeout to 10 minutes or less.",
          ["PFSENSE_WEBGUI"])
    _rule(rules, "2.2", "Ensure LDAP or RADIUS server configured", "high", _auth_servers,
          _show("PFSENSE_AUTH"),
          "System > User Manager > Authentication Servers: add the directory or RADIUS server.",
          ["PFSENSE_AUTH"])
    _rule(rules, "2.3", "Ensure Console Menu is Password Protected", "medium",
          _console_menu_password, _show("PFSENSE_WEBGUI"),
          "System > Advanced > Admin Access: enable the serial console menu and disable the console.",
          ["PFSENSE_WEBGUI"])
    _rule(rules, "2.4", "Ensure all default accounts are disabled or use strong passwords", "high",
          _default_accounts_safe, _show("PFSENSE_USERS"),
          "System > User Manager: disable the default accounts or set strong passwords.",
          ["PFSENSE_USERS"])

    _rule(rules, "3.1", "Ensure 'Local Account status' is set to 'Disabled'", "medium",
          _local_accounts_disabled, _show("PFSENSE_USERS"),
          "System > User Manager: disable every account that is not an active administrator.",
          ["PFSENSE_USERS"])
    _rule(rules, "3.2", "Ensure Login Protection Threshold is set to 30 or less", "high",
          _login_threshold, _show("PFSENSE_WEBGUI"),
          "System > Advanced > Admin Access: set the login protection threshold to 30 or less.",
          ["PFSENSE_WEBGUI"])
    _rule(rules, "3.3", "Ensure 'Allow access again after time' is set to 300 seconds or more",
          "medium", _login_blocktime, _show("PFSENSE_WEBGUI"),
          "System > Advanced > Admin Access: set the login protection block time to 300 s or more.",
          ["PFSENSE_WEBGUI"], level="L2")
    _rule(rules, "3.4", "Ensure default password of admin is changed", "high",
          _manual("PFSENSE_USERS"), _show("PFSENSE_USERS"),
          "Log in to the webConfigurator with admin/pfsense; if it is accepted, the default "
          "password is still set.", ["PFSENSE_USERS"], manual=True)

    _rule(rules, "4.1.1", "Ensure no Allow Rule with Any in the Destination field is present",
          "high", _no_any_destination, _show("PFSENSE_RULES"),
          "Firewall > Rules: replace Any in the destination with the networks the rule needs.",
          ["PFSENSE_RULES"])
    _rule(rules, "4.1.2", "Ensure no Allow Rule with Any in the Source field is present", "high",
          _no_any_source, _show("PFSENSE_RULES"),
          "Firewall > Rules: replace Any in the source with the networks the rule needs.",
          ["PFSENSE_RULES"])
    _rule(rules, "4.1.3", "Ensure no Allow Rule with Any in the Services field is present", "high",
          _no_any_service, _show("PFSENSE_RULES"),
          "Firewall > Rules: replace Any in the destination port with the ports the rule needs.",
          ["PFSENSE_RULES"])
    _rule(rules, "4.1.4", "Ensure there are no unused policies", "medium",
          _manual("PFSENSE_RULES"), _show("PFSENSE_RULES"),
          "Review every rule's counters (Firewall > Rules, column States) and delete the rules "
          "that carry no traffic.", ["PFSENSE_RULES"], manual=True)
    _rule(rules, "4.1.5", "Ensure logging is enabled for all firewall rules", "medium",
          _all_rules_logged, _show("PFSENSE_RULES"),
          "Firewall > Rules: enable logging on every rule.", ["PFSENSE_RULES"])
    _rule(rules, "4.1.6", "Ensure ICMP requests are securely configured", "medium",
          _manual("PFSENSE_RULES"), _show("PFSENSE_RULES"),
          "Restrict the ICMP rules to the sources that need them and rate-limit echo requests.",
          ["PFSENSE_RULES"], manual=True)

    _rule(rules, "5.1.1", "Ensure SNMP trap receivers are set", "medium", _snmp_receivers,
          _show("PFSENSE_SNMP"),
          "Services > SNMP: add the trap receivers.", ["PFSENSE_SNMP"])
    _rule(rules, "5.1.2", "Ensure SNMP traps are enabled", "medium", _snmp_traps_enabled,
          _show("PFSENSE_SNMP"),
          "Services > SNMP: enable the trap sender.", ["PFSENSE_SNMP"])
    _rule(rules, "5.1.3", "Ensure the NET-SNMP package is installed and configured securely",
          "medium",
          lambda d: ("snmp" in P.text(d, "PFSENSE_PACKAGES").lower())
          and re.search(r"<v3>|<v3_users>", P.text(d, "PFSENSE_SNMP"), re.I) is not None
          and not re.search(r"<rocommunity>|<rwcommunity>", P.text(d, "PFSENSE_SNMP"), re.I),
          _show("PFSENSE_PACKAGES"),
          "Install NET-SNMP and configure SNMPv3 users; remove every v1/v2c community.",
          ["PFSENSE_SNMP", "PFSENSE_PACKAGES"], level="L2")
    _rule(rules, "5.2.1", "Ensure time zone is properly configured", "low", _timezone,
          _show("PFSENSE_SYSTEM"),
          "System > General Setup: set the local time zone (or UTC where the policy says so).",
          ["PFSENSE_SYSTEM"])
    _rule(rules, "5.3.1", "Ensure 'DNSSEC' is enabled on the DNS service", "medium", _dnssec,
          _show("PFSENSE_DNS"),
          "Services > DNS Resolver: enable DNSSEC.", ["PFSENSE_DNS"])
    _rule(rules, "5.4.1", "Ensure RADIUS or LDAP is used for VPN authentication", "high",
          _auth_servers, _show("PFSENSE_AUTH"),
          "System > User Manager > Authentication Servers: authenticate VPN users against the "
          "directory.", ["PFSENSE_AUTH"])
    _rule(rules, "5.4.2", "Apply a Trusted Signed Certificate for the VPN portal", "high",
          _vpn_trusted_cert, _show("PFSENSE_VPN"),
          "VPN > OpenVPN: select a CA-signed certificate instead of the default one.",
          ["PFSENSE_VPN"])
    _rule(rules, "5.4.3", "Ensure OpenVPN is configured to use TLS encryption", "medium",
          _vpn_tls, _show("PFSENSE_VPN"),
          "VPN > OpenVPN > Servers: enable TLS key and TLS crypt.", ["PFSENSE_VPN"], level="L2")
    _rule(rules, "5.5.1", "Ensure OpenVPN uses strong ciphers and hashing algorithms", "high",
          _vpn_strong_crypto, _show("PFSENSE_VPN"),
          "VPN > OpenVPN > Servers: use AES-GCM ciphers and SHA-256 or stronger digests.",
          ["PFSENSE_VPN"])

    _rule(rules, "6.1", "Ensure syslog is configured", "medium", _syslog_remote,
          _show("PFSENSE_SYSLOG"),
          "Status > System Logs > Settings: enable remote logging and set the server.",
          ["PFSENSE_SYSLOG"])

    return rules


def rules_for(dump: str) -> List[BenchmarkRule]:
    raw = section(dump, "PFSENSE_VERSION")
    if raw.startswith(("CMD_ERROR", "SSH_ERROR", "PS_ERROR")):
        raise ValueError(f"pfSense did not answer: {raw.splitlines()[0][:200]}")
    if not raw.strip():
        raise ValueError("pfSense could not be queried: no version output")
    return build_rules()


def all_rules() -> List[BenchmarkRule]:
    return build_rules()


def describe(dump: str) -> str:
    return f"pfSense {_release(dump) or 'unknown'}"


def release_of(raw: str):
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", raw or "")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)) if m else (0, 0, 0)
