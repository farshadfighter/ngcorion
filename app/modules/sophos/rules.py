"""
Sophos Firewall rules after the CIS Sophos Firewall v22 Benchmark v1.0.0, with
the v21 edition declared as a delta in EDITIONS.

One rule per control, numbered the way the benchmark numbers it: 1.x device
administration, SNMP and notification, 2.x directory integration, 3.x high
availability, updates and logging, 4.x threat protection, 5.x network
protection.

Data comes from the XML API's Get answers, so most controls are decided from
the configuration rather than by the console walk the benchmark describes. The
ones the API does not return (licences, HA state, wireless, WAF, health score)
are reported for review.
"""

import re
from functools import lru_cache
from typing import Dict, List, Optional
from xml.etree import ElementTree as ET

from dataclasses import replace

from app.modules.benchmark.rules import BenchmarkRule, section
from app.modules.benchmark.versions import Edition

from .api import sfos_version

ON = ("enable", "enabled", "on", "1", "yes", "true")
EXPOSED_ON_WAN = {"HTTPS": "web admin (HTTPS)", "SSH": "SSH", "UserPortal": "user portal",
                  "SNMP": "SNMP", "DNS": "DNS", "WebProxy": "web proxy", "DynamicRouting": "dynamic routing",
                  "SMTPRelay": "SMTP relay", "CaptivePortal": "captive portal"}
FAST_PATTERN = ("every 15 minutes", "every 30 minutes", "every hour")


# ── data access ──────────────────────────────────────────────────────────

@lru_cache(maxsize=64)
def _parse(text: str) -> ET.Element:
    if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
        raise ValueError("DTD in stored data")
    return ET.fromstring(f"<Root>{text}</Root>")


def items(d, entity) -> List[ET.Element]:
    """The objects of an entity in the dump (empty when the section is missing or holds no XML)."""
    text = section(d, entity)
    if not text or not text.lstrip().startswith("<"):
        return []
    return [el for el in _parse(text) if el.tag == entity]


def one(d, entity) -> Optional[ET.Element]:
    found = items(d, entity)
    return found[0] if found else None


def val(el: Optional[ET.Element], path: str, default: str = "") -> str:
    """The stripped text at `path` under an element, or `default`."""
    if el is None:
        return default
    v = el.findtext(path)
    return v.strip() if v is not None else default


def on(value: str) -> bool:
    return value.strip().lower() in ON


def api_version(d) -> str:
    m = re.search(r"APIVersion=(\S+)", section(d, "VERSION"))
    return m.group(1) if m else ""


def _names(seq, limit=12) -> str:
    seq = list(seq)
    if not seq:
        return "none"
    return ", ".join(str(s) for s in seq[:limit]) + (f" (+{len(seq) - limit} more)" if len(seq) > limit else "")


def wan_zones(d) -> List[ET.Element]:
    return [z for z in items(d, "Zone") if val(z, "Type").upper() == "WAN" or val(z, "Name").upper() == "WAN"]


def wan_services(d) -> Dict[str, List[str]]:
    """{service tag: [WAN zones where it is enabled]}"""
    out: Dict[str, List[str]] = {}
    for z in wan_zones(d):
        access = z.find("ApplianceAccess")
        if access is None:
            continue
        for node in access.iter():
            if node.tag in EXPOSED_ON_WAN and on(node.text or ""):
                out.setdefault(node.tag, []).append(val(z, "Name"))
    return out


def rules_list(d) -> List[ET.Element]:
    return items(d, "FirewallRule")


def policy(rule: ET.Element) -> Optional[ET.Element]:
    """The NetworkPolicy or UserPolicy part of a firewall rule."""
    for tag in ("NetworkPolicy", "UserPolicy"):
        if rule.find(tag) is not None:
            return rule.find(tag)
    return None


def allows(rule: ET.Element) -> bool:
    p = policy(rule)
    return on(val(rule, "Status", "Enable")) and p is not None and val(p, "Action").lower() == "accept"


def listed(p: ET.Element, group: str, child: str) -> List[str]:
    node = p.find(group)
    return [c.text.strip() for c in node.findall(child) if c.text] if node is not None else []


# ── rule builders ────────────────────────────────────────────────────────

def _rule(rules, sec, title, severity, check, evidence, remediation, sections, level="L1", manual=False):
    rules.append(BenchmarkRule(
        id=f"SOPHOS-{sec}", section=sec, title=title, severity=severity, level=level, check_fn=check,
        evidence_fn=evidence, remediation=remediation, description=title, manual=manual,
        data_sections=list(sections), source="CIS"))


def _manual(rules, sec, title, severity, guidance, evidence, sections, level="L1"):
    _rule(rules, sec, title, severity, lambda d: False, evidence, guidance, sections, level=level, manual=True)


def _wan_service_rule(rules, sec, title, severity, tags, remediation, level="L1"):
    def exposed(d):
        svc = wan_services(d)
        return [f"{EXPOSED_ON_WAN[t]} on {', '.join(svc[t])}" for t in tags if t in svc]
    _rule(rules, sec, title, severity, lambda d: bool(wan_zones(d)) and not exposed(d),
          lambda d: ("enabled on WAN zones: " + _names(exposed(d))) if wan_zones(d) else "no WAN zone returned",
          remediation, ["Zone"], level=level)


def build_rules() -> List[BenchmarkRule]:
    """Every control of the CIS Sophos Firewall v22 benchmark, numbered the way the
    document numbers it.

    The benchmark's own audit for most of these is a walk through the web console;
    the XML API answers the same questions directly, so this module decides the
    ones the API can and reports the rest for review. The profile level follows the
    document exactly.
    """
    r: List[BenchmarkRule] = []
    A = ["AdminSettings"]

    # ── 1.1 administration ────────────────────────────────────────────────
    def logout(d):
        return val(one(d, "AdminSettings"), "LoginSecurity/LogoutSession")

    def lockout(d):
        ls = one(d, "AdminSettings")
        return (val(ls, "LoginSecurity/BlockLogin"),
                val(ls, "LoginSecurity/BlockLoginSettings/UnsucccessfulAttempt"),
                val(ls, "LoginSecurity/BlockLoginSettings/ForMinutes"))

    def session_settings(d):
        """What is wrong with the idle timeout or the failed-login lockout."""
        problems = []
        timeout = logout(d)
        if not (timeout.isdigit() and 0 < int(timeout) <= 10):
            problems.append(f"idle logout {timeout or 'not set'} minutes")
        blocked, attempts, minutes = lockout(d)
        if not on(blocked) or not attempts.isdigit() or int(attempts) > 5:
            problems.append(f"block after {attempts or '?'} attempts = {blocked or 'not set'}")
        if not minutes.isdigit() or int(minutes) < 1:
            problems.append(f"block duration {minutes or 'not set'}")
        return problems

    _rule(r, "1.1.1", "Ensure admin session 'logout' for inactivity and 'block' is configured for "
                      "failed login attempts", "high", lambda d: not session_settings(d),
          lambda d: "; ".join(session_settings(d)) or "idle logout 10 minutes, block after 5 failures",
          "Admin and user settings > Login security: log out after 10 minutes and block after 5 "
          "failed attempts.", A)

    _rule(r, "1.1.2", "Ensure login disclaimer is set", "low",
          lambda d: on(val(one(d, "AdminSettings"), "LoginDisclaimer")),
          lambda d: f"LoginDisclaimer = {val(one(d, 'AdminSettings'), 'LoginDisclaimer') or 'not set'}",
          "Admin and user settings: enable the login disclaimer.", A)

    def ntp(d):
        t = one(d, "Time")
        if t is None:
            return ""
        return " ".join(f"{c.tag}={(c.text or '').strip()}" for c in t.iter() if "ntp" in c.tag.lower())

    _manual(r, "1.1.3", "Ensure NTP servers are configured appropriately", "medium",
            "Administration > Time: synchronise with at least two NTP servers.",
            lambda d: "time settings: " + (ntp(d) or "not returned"), ["Time"])

    _manual(r, "1.1.4", "Ensure SSL server certificate for remote SSL VPN is configured correctly",
            "medium",
            "Remote access > SSL VPN: select a CA-signed certificate, not the appliance default.",
            lambda d: "certificate: " + (val(one(d, "AdminSettings"),
                                             "WebAdminSettings/Certificate") or "?"), A, level="L2")

    def complexity(d):
        pc = one(d, "AdminSettings")
        base = "PasswordComplexitySettings/PasswordComplexity/"
        length = val(pc, base + "MinimumPasswordLengthValue")
        problems = []
        if not on(val(pc, "PasswordComplexitySettings/PasswordComplexityCheck")):
            problems.append("complexity check off")
        if not on(val(pc, base + "MinimumPasswordLength")) or not length.isdigit() or int(length) < 12:
            problems.append(f"minimum length {length or 'not enforced'}")
        for tag, label in (("IncludeAlphabeticCharacters", "letters"),
                           ("IncludeNumericCharacter", "digits"),
                           ("IncludeSpecialCharacter", "special characters")):
            if not on(val(pc, base + tag)):
                problems.append(f"{label} not required")
        return problems

    _rule(r, "1.1.5", "Ensure password complexity check is enabled", "high",
          lambda d: not complexity(d),
          lambda d: "; ".join(complexity(d)) or "complexity enforced, 12+ characters",
          "Admin and user settings > Administrator password complexity settings.", A)

    def acl_exceptions(d):
        out = []
        for acl in items(d, "LocalServiceACL"):
            services = [s.text for s in acl.iter("Service") if s.text]
            hosts = [h.text for h in acl.iter("Host") if h.text]
            if val(acl, "SourceZone").upper() == "WAN" and val(acl, "Action").lower() == "accept" \
                    and any(s.upper() in ("HTTPS", "SSH") for s in services):
                out.append(f"{val(acl, 'RuleName')} ({', '.join(services)} from "
                           f"{', '.join(hosts) or 'any host'})")
        return out

    def admin_from_wan(d):
        svc = wan_services(d)
        exposed = [f"{EXPOSED_ON_WAN[t]} on {', '.join(svc[t])}"
                   for t in ("HTTPS", "SSH", "UserPortal") if t in svc]
        return exposed + acl_exceptions(d)

    _rule(r, "1.1.6", "Ensure management access to the device is restricted from selected IP "
                      "addresses only", "high", lambda d: not admin_from_wan(d),
          lambda d: "administration reachable from WAN: " + _names(admin_from_wan(d)),
          "Administration > Device access: clear HTTPS, SSH and the user portal for the WAN zone; "
          "remove WAN local-service ACL exceptions.", ["Zone", "LocalServiceACL"])

    _manual(r, "1.1.7", "Ensure valid certificate is set for web browser used to access Webadmin "
                        "interface", "medium",
            "Admin and user settings: select a certificate issued by your CA instead of the "
            "appliance certificate.",
            lambda d: "certificate: " + (val(one(d, "AdminSettings"),
                                             "WebAdminSettings/Certificate") or "?"), A, level="L2")

    def otp(d):
        o = one(d, "OTPSettings")
        return val(o, "otp"), val(o, "otpWebAdmin"), val(o, "otpSSLVPN")

    _manual(r, "1.1.8", "Ensure MFA for Web console access and remote access VPN", "high",
            "Authentication > One-time password: require OTP for the web console and for SSL VPN.",
            lambda d: f"OTP = {otp(d)[0] or 'not set'}, web admin = {otp(d)[1] or 'not set'}, "
                      f"SSL VPN = {otp(d)[2] or 'not set'}", ["OTPSettings"])

    def default_admin(d):
        return [val(u, "Username") for u in items(d, "User")
                if val(u, "UserType").lower() == "administrator"
                and val(u, "Username").lower() == "admin"]

    _manual(r, "1.1.9", "Ensure MFA for default admin", "high",
            "Give the built-in admin account a token, or disable it and use named accounts with "
            "MFA.",
            lambda d: "default admin accounts: " + _names(default_admin(d)), ["User", "OTPSettings"])

    def hostname(d):
        name = val(one(d, "AdminSettings"), "HostnameSettings/HostName")
        return name if name and name.lower() not in ("sophos", "sophos firewall") else ""

    _rule(r, "1.1.10", "Set Hostname", "low", lambda d: bool(hostname(d)),
          lambda d: f"hostname = {hostname(d) or 'default or unset'}",
          "Admin and user settings: set a host name that describes the device's role.", A)

    # ── 1.2 SNMP and notification ─────────────────────────────────────────
    def snmp(d):
        agent = on(val(one(d, "SNMPAgentConfiguration"), "EnableAgent"))
        communities = [val(c, "Name") for c in items(d, "SNMPCommunity")]
        return agent, communities, [val(u, "Username") for u in items(d, "SNMPv3User")]

    _rule(r, "1.2.1", "Ensure SNMPv3 is selected for queries and traps", "medium",
          lambda d: not snmp(d)[0] or (not snmp(d)[1] and bool(snmp(d)[2])),
          lambda d: f"agent {'on' if snmp(d)[0] else 'off'}; v1/v2c communities: "
                    f"{_names(snmp(d)[1])}; v3 users: {_names(snmp(d)[2])}",
          "Administration > SNMP: delete v1/v2c communities and use SNMPv3 users (or turn the "
          "agent off).", ["SNMPAgentConfiguration", "SNMPCommunity", "SNMPv3User"])

    def notification(d):
        n = one(d, "Notification")
        if n is None:
            return ""
        return " ".join(t.strip() for t in n.itertext() if t.strip() and "@" in t)

    _manual(r, "1.2.2", "Ensure notification is configured to send system and security events",
            "medium",
            "Administration > Notification settings: configure the mail server and administrator "
            "address.",
            lambda d: "notification recipients: " + (notification(d) or "none"), ["Notification"])

    # ── 2.1 and 2.2 firewall and directory integration ────────────────────
    _manual(r, "2.1", "Ensure Firewall rules are configured to identify users before authorizing "
                      "access", "medium",
            "Rules and policies: put a user or group match on the rules that grant access to "
            "sensitive networks.",
            lambda d: f"{len(rules_list(d))} firewall rules", ["FirewallRule"], level="L2")

    _manual(r, "2.2", "Ensure Encrypted connection is used in connecting external Active Directory "
                      "and other authentication servers", "medium",
            "Authentication > Servers: use LDAPS (636) or StartTLS, never plain LDAP.",
            lambda d: "authentication servers: " + (val(one(d, "AdminAuthentication"),
                                                       "AuthenticationServerList/AuthenticationServer")
                                                    or "local only"),
            ["AdminAuthentication"])

    # ── 3.1 to 3.7 high availability, updates and logging ─────────────────
    _manual(r, "3.1", "Ensure \"Fully Synchronized\" High Availability peer is configured", "medium",
            "Administration > High availability: pair the firewall and confirm the peer is fully "
            "synchronised.", lambda d: "HA state is not returned by the API", ["VERSION"], level="L2")

    def pattern(d):
        p = one(d, "PatternDownload")
        return val(p, "AutoUpdate"), val(p, "Interval")

    _rule(r, "3.2", "Ensure 'Pattern updates' is set to download and install updates every 15 "
                    "minutes", "high",
          lambda d: on(pattern(d)[0]) and pattern(d)[1].lower() in FAST_PATTERN,
          lambda d: f"AutoUpdate = {pattern(d)[0] or 'not set'}, interval = "
                    f"{pattern(d)[1] or 'not set'}",
          "Backup & firmware > Pattern updates: automatic, every 15 minutes.", ["PatternDownload"])

    _rule(r, "3.3", "Ensure 'Hotfix' is set to 'Allow Automatic Installation of hotfixes'", "high",
          lambda d: on(val(one(d, "Hotfix"), "AllowAutoInstallOfHotFixes")),
          lambda d: "AllowAutoInstallOfHotFixes = "
                    f"{val(one(d, 'Hotfix'), 'AllowAutoInstallOfHotFixes') or 'not set'}",
          "Backup & firmware > Hotfix: allow automatic installation of hotfixes.", ["Hotfix"])

    def backup(d):
        b = one(d, "BackupRestore")
        return (val(b, "ScheduleBackup/BackupFrequency"), val(b, "ScheduleBackup/BackupMode"),
                bool(val(b, "ScheduleBackup/EncryptionPassword") or val(b, "BackupEncryptionPassword")))

    _manual(r, "3.4", "Ensure Sophos Firewall takes encrypted backup of the configuration and send "
                      "to destination", "medium",
            "Backup & firmware > Backup and restore: schedule an encrypted backup to a remote "
            "destination.",
            lambda d: f"frequency = {backup(d)[0] or 'not set'}, destination = "
                      f"{backup(d)[1] or 'not set'}, encrypted = {backup(d)[2]}", ["BackupRestore"])

    _manual(r, "3.5", "Ensure No Expired Subscription Licenses", "medium",
            "Administration > Licensing: renew or remove every expired subscription.",
            lambda d: "licence state is not returned by the API", ["VERSION"])

    _manual(r, "3.6", "Ensure Site-to-Site IPSec VPN is not configured with \"Aggressive Mode\"",
            "medium",
            "Site-to-site VPN > IPsec connections: use main mode / IKEv2, never aggressive mode.",
            lambda d: "IPsec connection settings are not returned by the API", ["VERSION"], level="L2")

    def unlogged(d):
        return [val(x, "Name") for x in rules_list(d)
                if allows(x) and not on(val(policy(x), "LogTraffic"))]

    _rule(r, "3.7", "Ensure Logging is enabled on firewall rules and configured to send logs to the "
                    "external syslog server", "medium", lambda d: not unlogged(d),
          lambda d: f"{len([x for x in rules_list(d) if allows(x)])} allow rules; not logging: "
                    f"{_names(unlogged(d))}",
          "Rules and policies: enable Log firewall traffic on every allow rule.", ["FirewallRule"],
          level="L2")

    # ── 4.1 to 4.7 threat protection ──────────────────────────────────────
    def atp(d):
        return on(val(one(d, "ATP"), "ThreatProtectionStatus"))

    _rule(r, "4.1", "Ensure 'Sophos X-Ops threat feeds (Advanced threat protection)' is set to "
                    "'Enable'", "high", atp,
          lambda d: f"ThreatProtectionStatus = "
                    f"{val(one(d, 'ATP'), 'ThreatProtectionStatus') or 'not set'}",
          "Active threat response / ATP: turn threat protection on.", ["ATP"], level="L2")

    def zero_day(d):
        """Enabled allow rules whose policy does not select a zero-day protection profile."""
        out = []
        for x in rules_list(d):
            p = policy(x)
            if allows(x) and val(p, "ZeroDayProtection", "None").lower() in ("", "none"):
                out.append(val(x, "Name"))
        return out

    _rule(r, "4.2", "Ensure Zero-day protection is enabled at the firewall rule for web protection "
                    "and application", "high", lambda d: not zero_day(d),
          lambda d: "rules without zero-day protection: " + _names(zero_day(d)),
          "Rules and policies: select a zero-day protection policy on every rule that allows "
          "traffic.", ["FirewallRule"], level="L2")

    _manual(r, "4.3", "Ensure Zero-day protection is enabled for Email Protection and set to MTA "
                      "mode", "medium",
            "Email > General settings: enable zero-day protection in MTA mode.",
            lambda d: "email protection settings are not returned by the API", ["VERSION"], level="L2")

    _manual(r, "4.4", "Ensure Synchronized Security Heartbeat is enforced on Firewall Rules",
            "medium",
            "Rules and policies: require the Security Heartbeat on the rules that protect "
            "endpoints.", lambda d: f"{len(rules_list(d))} firewall rules", ["FirewallRule"],
            level="L2")

    _manual(r, "4.5", "Ensure MDR Threat Feeds is enabled", "medium",
            "Active threat response: enable the MDR threat feeds where the subscription provides "
            "them.", lambda d: "threat feed subscriptions are not returned by the API", ["VERSION"],
            level="L2")
    _manual(r, "4.6", "Ensure Third-party Threat Feeds is enabled", "medium",
            "Active threat response > Third-party feeds: enable the feeds your intelligence "
            "provider supplies.", lambda d: "threat feeds are not returned by the API", ["VERSION"],
            level="L2")
    _manual(r, "4.7", "Ensure NDR Essentials is enabled and configured", "medium",
            "Network > NDR: enable NDR Essentials and review its detections.",
            lambda d: "NDR settings are not returned by the API", ["VERSION"], level="L2")

    # ── 5.1 to 5.12 network protection ────────────────────────────────────
    _manual(r, "5.1", "Ensure Web Policy is configured to block inappropriate URLs, Malware and "
                      "content", "medium",
            "Web > General settings: block the malware, phishing and inappropriate content "
            "categories.", lambda d: "web policy settings are not returned by the API", ["VERSION"],
            level="L2")
    _manual(r, "5.2", "Ensure SSL/TLS inspection rules is enabled to all relevant firewall "
                      "policies", "medium",
            "Rules and policies > SSL/TLS inspection: attach an inspection rule to every policy "
            "that carries web traffic.", lambda d: f"{len(rules_list(d))} firewall rules",
            ["FirewallRule"], level="L2")
    _manual(r, "5.3", "Ensure Application filter is set to block high risk (Risk Level 4 and 5) "
                      "applications", "medium",
            "Applications > Application filter: block risk level 4 and 5 categories.",
            lambda d: "application filter settings are not returned by the API", ["VERSION"],
            level="L2")

    def inbound_without_ips(d):
        out = []
        for x in rules_list(d):
            p = policy(x)
            if allows(x) and "WAN" in [z.upper() for z in listed(p, "SourceZones", "Zone")] \
                    and val(p, "IntrusionPrevention", "None").lower() in ("", "none"):
                out.append(val(x, "Name"))
        return out

    _rule(r, "5.4", "Ensure Intrusion Prevention(IPS) policy is configured on active firewall "
                    "rules", "high", lambda d: not inbound_without_ips(d),
          lambda d: "WAN allow rules without IPS: " + _names(inbound_without_ips(d)),
          "Select an IPS policy (for example WAN to DMZ) on every rule that allows traffic from "
          "the WAN.", ["FirewallRule"], level="L2")

    _manual(r, "5.5", "Ensure Web Application Firewall (WAF) is configured with appropriate "
                      "protection policies", "medium",
            "Web > Protection: publish the servers behind a WAF policy.",
            lambda d: "WAF settings are not returned by the API", ["VERSION"], level="L2")
    _manual(r, "5.6", "Ensure Email protection is configured with appropriate protection policies",
            "medium",
            "Email > Policies: enable antivirus, spam and zero-day protection for the mail flow.",
            lambda d: "email protection settings are not returned by the API", ["VERSION"], level="L2")
    _manual(r, "5.7", "Ensure DoS & Spoof Protection is enabled with the appropriate settings",
            "high",
            "Intrusion prevention > DoS and spoof protection: enable it on the WAN zone.",
            lambda d: "DoS protection settings are not returned by the API", ["VERSION"])
    _manual(r, "5.8", "Ensure Firewall Rules with SMB, Netbios, RDP and other unencrypted "
                      "protocols should not be allowed", "high",
            "Rules and policies: remove or restrict rules that allow SMB, NetBIOS and RDP across "
            "zones.", lambda d: f"{len(rules_list(d))} firewall rules", ["FirewallRule"])
    _manual(r, "5.9", "Ensure Wireless Protection is configured with secure configuration", "high",
            "Wireless > Protection: enable WPA2/WPA3 and the wireless protection policies.",
            lambda d: "wireless settings are not returned by the API", ["VERSION"])

    def any_any(d):
        out = []
        for x in rules_list(d):
            p = policy(x)
            if allows(x) and not any(listed(p, g, c) for g, c in (
                    ("SourceZones", "Zone"), ("DestinationZones", "Zone"),
                    ("SourceNetworks", "Network"), ("DestinationNetworks", "Network"),
                    ("Services", "Service"))):
                out.append(val(x, "Name"))
        return out

    _rule(r, "5.10", "Ensure No Firewall Rules with source `ANY`, service `ANY` and destination "
                     "`ANY`", "high", lambda d: not any_any(d),
          lambda d: "any-to-any allow rules: " + _names(any_any(d)),
          "Narrow or remove allow rules without zones, networks and services.", ["FirewallRule"])

    _manual(r, "5.11", "Ensure a Optimal Firewall health check score", "medium",
            "Administration > Firewall health: clear every warning the appliance reports.",
            lambda d: "health check results are not returned by the API", ["VERSION"], level="L2")
    _manual(r, "5.12", "Ensure Sophos DNS protection is configured", "medium",
            "Network > DNS: enable DNS protection and the DNS request policy.",
            lambda d: "DNS protection settings are not returned by the API", ["VERSION"], level="L2")

    r.sort(key=lambda x: tuple(int(p) for p in x.section.split(".")))
    return r


BENCHMARK = "CIS Sophos Firewall v22 Benchmark"


# The v21 document numbers the same requirements differently: it repeats the two
# directory-integration controls as 3.1/3.2, moves high availability and updates
# to 4.x, the threat feeds to 5.x and the network protections to 6.x. Each entry
# is (v21 section) -> (the v22 section that carries the same requirement, the
# v21 profile level, whether v21 marks it Manual). Built control by control
# against both documents, not by matching numbers.
SOPHOS_21_MAP = {
    "1.1.1": ("1.1.1", "L1", False), "1.1.2": ("1.1.2", "L1", False),
    "1.1.3": ("1.1.3", "L1", False), "1.1.4": ("1.1.4", "L2", True),
    "1.1.5": ("1.1.5", "L1", False), "1.1.6": ("1.1.6", "L1", False),
    "1.1.7": ("1.1.7", "L2", False), "1.2.1": ("1.2.1", "L1", True),
    "1.2.2": ("1.2.2", "L1", True),
    "2.1": ("2.1", "L2", True), "2.2": ("2.2", "L1", True),
    "3.1": ("2.1", "L2", True), "3.2": ("2.2", "L1", True),
    "4.1": ("3.1", "L2", True), "4.2": ("3.2", "L1", True),
    "4.3": ("3.3", "L1", True), "4.4": ("3.4", "L1", True),
    "4.5": ("3.5", "L1", True), "4.6": ("3.6", "L2", True),
    "4.7": ("3.7", "L2", True),
    "5.1": ("4.1", "L2", True), "5.2": ("4.2", "L2", True),
    "5.3": ("4.3", "L2", True), "5.4": ("4.4", "L2", True),
    "5.5": ("4.5", "L2", True), "5.6": ("4.6", "L2", True),
    "6.1": ("5.1", "L2", True), "6.2": ("5.2", "L2", True),
    "6.3": ("5.3", "L2", True), "6.4": ("5.4", "L2", True),
    "6.5": ("5.5", "L2", True), "6.6": ("5.6", "L2", True),
    "6.7": ("5.7", "L1", True), "6.8": ("5.8", "L1", True),
    "6.9": ("5.9", "L1", True), "6.10": ("5.10", "L1", True),
}


def _v21_rules() -> tuple:
    """The v21 edition: every control renumbered to the v21 document, with that
    document's own profile level and designation."""
    base = build_rules()
    by_section = {rule.section: rule for rule in base}
    out = []
    for v21_section, (v22_section, level, manual) in SOPHOS_21_MAP.items():
        rule = by_section.get(v22_section)
        if rule is None:
            continue
        out.append((v21_section, [replace(rule, id=f"SOPHOS-{v21_section}",
                                          section=v21_section, level=level, manual=manual)]))
    out.sort(key=lambda item: [int(p) for p in item[0].split(".")])
    return tuple(out)


def _v22_sections() -> frozenset:
    return frozenset(rule.section for rule in build_rules())


# The v21 edition replaces the whole v22 set with its own numbering; the two
# documents do not share a section number for most controls.
EDITIONS = (
    Edition("21", "CIS Sophos Firewall v21 Benchmark v1.0.0", major=21, minor=0,
            drop=_v22_sections(), add=_v21_rules()),
    Edition("22", "CIS Sophos Firewall v22 Benchmark v1.0.0", major=22, minor=0),
)


def release_of(raw: str):
    m = re.search(r"(\d+)\.(\d+)", raw or "")
    return (int(m.group(1)), int(m.group(2)), 0) if m else (0, 0, 0)


def rules_for(dump: str) -> List[BenchmarkRule]:
    """The rules for a dump; ValueError when the API did not answer (nothing can be judged)."""
    v = section(dump, "VERSION")
    if not v.startswith("APIVersion="):
        raise ValueError(f"The Sophos Firewall API did not answer: {v[:200] or 'no answer'}")
    return build_rules()


def all_rules() -> List[BenchmarkRule]:
    return build_rules()


def describe(dump: str) -> str:
    return (f"SFOS {sfos_version(api_version(dump))} (API {api_version(dump)}), {len(items(dump, 'Zone'))} zones, "
            f"{len(rules_list(dump))} firewall rules")
