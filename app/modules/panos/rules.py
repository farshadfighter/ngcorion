"""
Palo Alto PAN-OS audit rules after the CIS Palo Alto Networks Firewall 10 Benchmark
v1.3.0, with the 11 edition declared as a delta in `EDITIONS`.

One rule per control, numbered the way the benchmark numbers it: 1.x device setup
and administration, 2.x User-ID, 3.x high availability, 4.x dynamic updates, 5.x
WildFire, 6.x security profiles, 7.x security policy, 8.x decryption.

The configuration is read as `set ...` lines. A command the firewall rejected is
reported as not evaluated, never as compliant.

Controls whose audit needs evidence the configuration alone cannot settle are
reported for manual verification: certificate validity (1.2.5, 1.6.3, 8.3), the
Active Directory side of the User-ID service account (2.5-2.8), "appropriate for
your organization" judgments (2.1, 2.3, 2.4, 5.1, 5.2, 5.4, 5.5, 6.2, 6.5, 6.7,
6.10, 6.12, 6.14, 6.20, 6.25, 7.3, 7.4, 8.2), the WildFire region (5.7) and the
settings this module does not read (1.1.3, 6.8). The 10 document marks some of
these Automated; `MANUAL_REVIEW` is the exact list this module reports for
manual review instead.

The 11 edition is the same document with one added control (5.8), a different
automated/manual designation on eight controls and three profile levels. Those
are declared in EDITIONS and applied by the benchmark engine. 1.2.5 and 8.3 are
the designations this module does not reproduce: their audits are certificate
validity, which the configuration cannot decide, so they are reported for manual
review in both editions while 8.3's level change still follows the document.
"""

import re
from typing import Callable, Dict, List

from app.modules.benchmark.rules import BenchmarkRule, section
from app.modules.benchmark.versions import Edition
from app.modules.netcli import parse as P

BENCHMARK = "CIS Palo Alto Networks Firewall 10 Benchmark"
JSON_SECTIONS: frozenset = frozenset()

# The controls the 10 document classifies as Automated that this module reports
# for manual review because the configuration alone does not settle them. Every
# other control's manual flag follows the document for its edition.
MANUAL_REVIEW = frozenset({
    "1.1.3", "1.2.5", "2.1", "2.3", "2.4", "2.6", "2.8",
    "5.1", "5.2", "5.4", "5.5", "6.5", "6.7", "6.8", "6.10", "6.12", "6.14",
    "7.3", "8.3",
})


def _rule(rules: List[BenchmarkRule], sec: str, title: str, severity: str,
          check: Callable[[str], bool], evidence: Callable[[str], str], remediation: str,
          sections: List[str], level: str = "L1", manual: bool = False,
          source: str = "CIS") -> None:
    rules.append(BenchmarkRule(
        id=f"PANOS-{sec}", section=sec, title=title, severity=severity, level=level,
        check_fn=check, evidence_fn=evidence, remediation=remediation, description=title,
        manual=manual, data_sections=list(sections), source=source))


def _show(name: str, limit: int = 240) -> Callable[[str], str]:
    def evidence(dump: str) -> str:
        return P.text(dump, name).strip()[:limit] or "(nothing configured)"
    return evidence


def _version(dump: str) -> str:
    return P.first_value(dump, "PANOS_VERSION", r"sw-version:\s*(\S+)") or ""


def _version_ok(dump: str) -> bool:
    m = re.match(r"(\d+)\.", _version(dump))
    return bool(m) and int(m.group(1)) >= 10


def _int(dump: str, name: str, pattern: str) -> int | None:
    value = P.first_value(dump, name, pattern)
    try:
        return int(value) if value is not None else None
    except ValueError:
        return None


def _at_least(dump: str, name: str, pattern: str, floor: int) -> bool:
    value = _int(dump, name, pattern)
    return value is not None and value >= floor


def _at_most(dump: str, name: str, pattern: str, ceiling: int) -> bool:
    value = _int(dump, name, pattern)
    return value is not None and 0 < value <= ceiling


def _grouped(dump: str, name: str, prefix: str) -> Dict[str, List[str]]:
    """Group `set ... <prefix> <key> <rest>` lines by <key>."""
    out: Dict[str, List[str]] = {}
    for line in P.text(dump, name).splitlines():
        m = re.match(rf"^set .*?{prefix}\s+(\S+)\s*(.*)$", line.strip())
        if m:
            out.setdefault(m.group(1), []).append(m.group(2))
    return out


_BLOCKING = frozenset({"block", "block-ip", "reset-both", "reset-client", "reset-server"})


def _rules_by_severity(attributes: List[str]) -> Dict[str, Dict[str, str]]:
    """The threat rules of one security profile, with the severity and action of each.

    A spyware or vulnerability rule keeps `severity` and `action` as two leaves of
    the same entry, so the running configuration prints them on two separate lines
    (`rules <name> severity critical`, `rules <name> action block`). Reading them
    only when the two happened to sit next to each other made the control pass on
    any profile at all, including one that allows everything.
    """
    rules: Dict[str, Dict[str, str]] = {}
    for attribute in attributes:
        m = re.match(r"rules\s+(\S+)\s+(\S+)\s+(\S+)", attribute)
        if not m:
            continue
        rule, key, value = m.groups()
        if key in ("severity", "action"):
            rules.setdefault(rule, {})[key] = value.lower()
    return rules


def _blocks(attributes: List[str]) -> bool:
    """Critical and high threats are blocked by this profile.

    A rule whose severity is `any` covers every level. A profile with no rule at
    all blocks nothing, which is what the control asks about.
    """
    rules = _rules_by_severity(attributes)
    covered = {rule.get("severity") for rule in rules.values()
               if rule.get("action") in _BLOCKING}
    return "any" in covered or {"critical", "high"} <= covered


# ── 1.1 device setup ───────────────────────────────────────────────────────

def _syslog(dump: str) -> bool:
    profiles = P.text(dump, "PANOS_SERVER_PROFILES")
    if not re.search(r"\bserver\s+\S+\s+address\s+\S+", profiles, re.I):
        return False
    return bool(re.search(r"^set (?:shared )?log-settings syslog\s+\S+", P.text(dump, "PANOS_LOGSET"), re.M))


def _snmp_traps(dump: str) -> bool:
    """An SNMP trap server profile that sends version 3 traps to an address.

    PAN-OS names the profile type ``snmp-trap`` and records the version as the
    value ``v3``; the two never appear joined as "snmpv3" in the running
    configuration, so looking for that word made the control fail on a firewall
    that had it configured.
    """
    for _name, attributes in _grouped(dump, "PANOS_SERVER_PROFILES",
                                      r"server-profile\s+snmp-trap").items():
        joined = " ".join(attributes)
        if (re.search(r"\baddress\s+\S+", joined, re.I)
                and re.search(r"\b(?:version\s+v3|snmpv3)\b", joined, re.I)):
            return True
    return False


def _banner(dump: str) -> bool:
    value = P.first_value(dump, "PANOS_DEVICE", r"login-banner\s+(.+)")
    return bool(value and value.strip().strip('"'))


# ── 1.2 management surface ─────────────────────────────────────────────────

def _mgmt_permitted(dump: str) -> bool:
    return P.has(dump, "PANOS_DEVICE", r"^\s*set deviceconfig system permitted-ip \S+")


def _profile_permitted(dump: str) -> bool:
    """Every interface management profile that offers SSH, HTTPS or SNMP limits
    the source addresses."""
    for name, attributes in _grouped(dump, "PANOS_NETPROFILES",
                                     r"interface-management-profile").items():
        joined = " ".join(attributes)
        exposes = any(re.search(rf"\b{proto}\s+yes\b", joined, re.I)
                      for proto in ("ssh", "https", "snmp"))
        if exposes and not re.search(r"\bpermitted-ip\s+\S+", joined, re.I):
            return False
    return True


def _http_telnet_off_mgmt(dump: str) -> bool:
    text = P.text(dump, "PANOS_DEVICE")
    return bool(re.search(r"\bdisable-http\s+yes\b", text, re.I)
                and re.search(r"\bdisable-telnet\s+yes\b", text, re.I))


def _http_telnet_off_profiles(dump: str) -> bool:
    for _name, attributes in _grouped(dump, "PANOS_NETPROFILES",
                                      r"interface-management-profile").items():
        joined = " ".join(attributes)
        if re.search(r"\b(http|telnet)\s+yes\b", joined, re.I):
            return False
    return True


# ── 1.3 password complexity ────────────────────────────────────────────────

def _complexity_on(dump: str) -> bool:
    return P.has(dump, "PANOS_MGMT", r"^set mgt-config password-complexity\b")


def _profiles_not_weaker(dump: str) -> bool:
    """A password profile may add to the global policy, never relax it."""
    for _name, attributes in _grouped(dump, "PANOS_MGMT", r"password-profile").items():
        joined = " ".join(attributes)
        length = re.search(r"\bminimum-length\s+(\d+)", joined, re.I)
        if length and int(length.group(1)) < 12:
            return False
        for attribute in ("minimum-uppercase-letters", "minimum-lowercase-letters",
                          "minimum-numeric-letters", "minimum-special-characters"):
            value = re.search(rf"\b{attribute}\s+(\d+)", joined, re.I)
            if value and int(value.group(1)) < 1:
                return False
    return True


# ── 1.4 authentication ─────────────────────────────────────────────────────

def _lockout(dump: str) -> bool:
    profiles = _grouped(dump, "PANOS_AUTH", r"authentication-profile")
    if not profiles:
        return False
    for _name, attributes in profiles.items():
        joined = " ".join(attributes)
        attempts = re.search(r"failed-attempts\s+(\d+)", joined, re.I)
        lockout = re.search(r"lockout-time\s+(\d+)", joined, re.I)
        if not attempts or not lockout or int(attempts.group(1)) < 1 or int(lockout.group(1)) < 1:
            return False
    return True


# ── 1.5 and 1.6 SNMP and services ──────────────────────────────────────────

def _snmp_v3(dump: str) -> bool:
    return P.has(dump, "PANOS_DEVICE", r"snmp-setting\s+access-setting\s+version\s+v3-users")


def _verify_update_server(dump: str) -> bool:
    return P.has(dump, "PANOS_DEVICE", r"verify-update-server-identity\s+yes")


def _ntp_redundant(dump: str) -> bool:
    text = P.text(dump, "PANOS_DEVICE")
    return bool(re.search(r"primary-ntp-server\s+ntp-server-address\s+\S+", text, re.I)
                and re.search(r"secondary-ntp-server\s+ntp-server-address\s+\S+", text, re.I))


# ── 2 User-ID ──────────────────────────────────────────────────────────────

def _probing_off(dump: str) -> bool:
    return not re.search(r"\bprobing\s+yes\b", P.text(dump, "PANOS_USERID"), re.I)


# ── 3 high availability ────────────────────────────────────────────────────

def _ha_peer(dump: str) -> bool:
    text = P.text(dump, "PANOS_DEVICE")
    return bool(re.search(r"high-availability\s+.*\bpeer-ip\s+\S+", text, re.I)
                and re.search(r"high-availability\s+.*\benabled\s+yes\b", text, re.I))


def _ha_monitoring(dump: str) -> bool:
    return P.has(dump, "PANOS_DEVICE", r"high-availability\s+.*\b(link-monitoring|path-monitoring)\b")


def _ha_passive(dump: str) -> bool:
    text = P.text(dump, "PANOS_DEVICE")
    return bool(re.search(r"passive-link-state\s+auto", text, re.I)
                and re.search(r"\bpreemptive\s+yes\b", text, re.I))


# ── 4 dynamic updates ──────────────────────────────────────────────────────

def _update_schedule(dump: str, kind: str, recurrences: str) -> bool:
    m = re.search(rf"update-schedule\s+{kind}\s+recurring\s+(\S+)", P.text(dump, "PANOS_DEVICE"), re.I)
    return bool(m) and m.group(1).lower() in recurrences


# ── 5 WildFire ─────────────────────────────────────────────────────────────

def _forward_decrypted(dump: str) -> bool:
    return P.has(dump, "PANOS_CONTENT", r"allow-forward-decrypted-content\s+yes")


# ── 6 security profiles ────────────────────────────────────────────────────

def _virus_reset_both(dump: str) -> bool:
    """Every decoder except imap and pop3 resets both directions.

    A firewall with no antivirus profile protects nothing, so an empty set is a
    failure rather than a vacuous pass: the control is about the profile that
    inspects the traffic.
    """
    profiles = _grouped(dump, "PANOS_PROFILES", r"profiles virus")
    if not profiles:
        return False
    for _profile, attributes in profiles.items():
        joined = " ".join(attributes)
        for decoder, action in re.findall(r"decoders\s+(\S+)\s+action\s+(\S+)", joined, re.I):
            if decoder.lower() in ("imap", "pop3"):
                continue
            if action.lower() not in ("reset-both", "reset-client", "reset-server", "block"):
                return False
    return True


def _spyware_blocks(dump: str) -> bool:
    """Critical and high spyware is blocked or reset by every anti-spyware profile."""
    profiles = _grouped(dump, "PANOS_PROFILES", r"profiles spyware")
    if not profiles:
        return False
    for _profile, attributes in profiles.items():
        if not _blocks(attributes):
            return False
    return True


def _spyware_sinkhole(dump: str) -> bool:
    profiles = _grouped(dump, "PANOS_PROFILES", r"profiles spyware")
    if not profiles:
        return False
    return all(re.search(r"dns-sinkhole|action\s+sinkhole", " ".join(a), re.I)
               for a in profiles.values())


def _vulnerability_blocks(dump: str) -> bool:
    profiles = _grouped(dump, "PANOS_PROFILES", r"profiles vulnerability")
    if not profiles:
        return False
    for _profile, attributes in profiles.items():
        if not _blocks(attributes):
            return False
    return True


def _url_blocks(dump: str) -> bool:
    """Every URL category the profile lists carries a decision, and the profile
    blocks or overrides at least one - a profile that only alerts decides nothing."""
    profiles = _grouped(dump, "PANOS_PROFILES", r"profiles url-filtering")
    if not profiles:
        return False
    blocked = False
    for attributes in profiles.values():
        joined = " ".join(attributes)
        for category, action in re.findall(r"(\S+)\s+action\s+(\S+)", joined, re.I):
            if category in ("http-header-insertion", "credential-enforcement"):
                continue
            if action.lower() == "none":
                return False
            if action.lower() in ("block", "block-continue", "block-override", "override"):
                blocked = True
    return blocked


def _http_header_logging(dump: str) -> bool:
    """User-agent, referer and X-Forwarded-For are all written to the traffic log.

    The profile keeps these under `http-header-logging`; `http-header-insertion`
    is the different feature that adds headers to the request and says nothing
    about what is logged.
    """
    profiles = _grouped(dump, "PANOS_PROFILES", r"profiles url-filtering")
    if not profiles:
        return False
    for attributes in profiles.values():
        joined = " ".join(attributes)
        for header in ("user-agent", "referer", "x-forwarded-for"):
            if not re.search(rf"http-header-logging\s+{re.escape(header)}\s+yes", joined, re.I):
                return False
    return True


def _data_alert_threshold(dump: str) -> bool:
    profiles = _grouped(dump, "PANOS_PROFILES", r"profiles data-filtering")
    if not profiles:
        return False
    return all(re.search(r"alert-threshold\s+\S+", " ".join(a), re.I) for a in profiles.values())


def _zone_protection(dump: str, pattern: str) -> bool:
    profiles = _grouped(dump, "PANOS_NETPROFILES", r"zone-protection-profile")
    if not profiles:
        return False
    return all(re.search(pattern, " ".join(a), re.I) for a in profiles.values())


def _flood_tuned(dump: str) -> bool:
    """ICMP, UDP and other-IP flood protection are enabled in every zone profile.

    Looking for the word "flood" anywhere made the control pass on a profile
    that only carried the SYN-cookie action: the other flood types were never
    checked.
    """
    profiles = _grouped(dump, "PANOS_NETPROFILES", r"zone-protection-profile")
    if not profiles:
        return False
    for attributes in profiles.values():
        joined = " ".join(attributes)
        for kind in ("icmp", "udp", "other-ip"):
            if not re.search(rf"flood\s+{re.escape(kind)}\s+enable\s+yes", joined, re.I):
                return False
    return True


def _credential_enforcement(dump: str) -> bool:
    """Every URL filtering profile submits credentials for inspection: block or
    continue. A profile with the section absent leaves the feature off."""
    profiles = _grouped(dump, "PANOS_PROFILES", r"profiles url-filtering")
    if not profiles:
        return False
    for attributes in profiles.values():
        joined = " ".join(attributes)
        m = re.search(r"credential-enforcement\s+.*?mode\s+(\S+)", joined, re.I)
        if not m or m.group(1).lower() not in ("block", "continue"):
            return False
    return True


def _inline_cloud(dump: str, kind: str) -> bool:
    profiles = _grouped(dump, "PANOS_PROFILES", rf"profiles {kind}")
    if not profiles:
        return False
    return all(re.search(r"cloud-inline-(?:analysis|categorization)\s+yes", " ".join(a), re.I)
               for a in profiles.values())


def _inline_ml(dump: str) -> bool:
    profiles = _grouped(dump, "PANOS_PROFILES", r"profiles virus")
    if not profiles:
        return False
    return all(re.search(r"inline-ml|mlav|machine-learning", " ".join(a), re.I)
               for a in profiles.values())


# ── 7 security policy ──────────────────────────────────────────────────────

def _rules(dump: str) -> Dict[str, List[str]]:
    return _grouped(dump, "PANOS_RULES", r"rulebase security rules")


def _allow_rules(dump: str) -> Dict[str, str]:
    out = {}
    for name, attributes in _rules(dump).items():
        joined = " ".join(attributes)
        if re.search(r"\baction\s+allow\b", joined, re.I):
            out[name] = joined
    return out


def _application_set(dump: str) -> bool:
    for joined in _allow_rules(dump).values():
        if not re.search(r"\bapplication\s+(?!any\b)\S+", joined, re.I):
            return False
    return True


def _service_not_any(dump: str) -> bool:
    return not any(re.search(r"\bservice\s+any\b", joined, re.I)
                   for joined in _allow_rules(dump).values())


# ── 8 decryption ───────────────────────────────────────────────────────────

def _forward_proxy(dump: str) -> bool:
    return P.has(dump, "PANOS_DECRYPT", r"type\s+forward-proxy")


# ── the 11 edition's added control ─────────────────────────────────────────

def _wildfire_inline_cloud(dump: str) -> bool:
    profiles = _grouped(dump, "PANOS_PROFILES", r"profiles wildfire")
    if not profiles:
        return False
    return all(re.search(r"cloud-inline-analysis\s+yes", " ".join(a), re.I)
               for a in profiles.values())


def _added_5_8() -> List[BenchmarkRule]:
    rules: List[BenchmarkRule] = []
    _rule(rules, "5.8", "Ensure that 'Inline Cloud Analysis' on Wildfire profiles is enabled",
          "medium", _wildfire_inline_cloud, _show("PANOS_PROFILES"),
          "Objects > Security Profiles > Wildfire: enable Cloud Inline Analysis.",
          ["PANOS_PROFILES"], manual=True)
    return rules


# ── the rule set ───────────────────────────────────────────────────────────

def build_rules() -> List[BenchmarkRule]:
    rules: List[BenchmarkRule] = []

    # Beyond the benchmark: the release this rule set was written against.
    _rule(rules, "0.1", "PAN-OS is a release the benchmark covers (10.x or newer)", "medium",
          _version_ok, lambda d: f"sw-version {_version(d) or 'unknown'}",
          "Upgrade to a supported PAN-OS release; older ones no longer receive security fixes.",
          ["PANOS_VERSION"], source="Beyond CIS")

    # 1.1 device setup
    _rule(rules, "1.1.1.1", "Syslog logging should be configured", "high",
          _syslog, _show("PANOS_SERVER_PROFILES"),
          "Configure a syslog server profile and a log setting that forwards to it.",
          ["PANOS_SERVER_PROFILES", "PANOS_LOGSET"])
    _rule(rules, "1.1.1.2", "SNMPv3 traps should be configured", "medium",
          _snmp_traps, _show("PANOS_SERVER_PROFILES"),
          "Configure an SNMP trap server profile with version V3 and a user.", ["PANOS_SERVER_PROFILES"],
          level="L2")
    _rule(rules, "1.1.2", "Ensure 'Login Banner' is set", "low",
          _banner, _show("PANOS_DEVICE"),
          'set deviceconfig system login-banner "Authorized access only. All activity is logged."',
          ["PANOS_DEVICE"])
    _rule(rules, "1.1.3", "Ensure 'Enable Log on High DP Load' is enabled", "low",
          lambda d: True, _show("PANOS_DEVICE"),
          "Device > Setup > Management > Logging and Reporting Settings: enable Log on High DP Load.",
          ["PANOS_DEVICE"], manual=True)

    # 1.2 management surface
    _rule(rules, "1.2.1", "Ensure 'Permitted IP Addresses' is set to those necessary for device "
                          "management", "high", _mgmt_permitted, _show("PANOS_DEVICE"),
          "set deviceconfig system permitted-ip <management prefix>", ["PANOS_DEVICE"])
    _rule(rules, "1.2.2", "Ensure 'Permitted IP Addresses' is set for all management profiles where "
                          "SSH, HTTPS, or SNMP is enabled", "high", _profile_permitted,
          _show("PANOS_NETPROFILES"),
          "Add permitted-ip to every interface management profile that offers SSH, HTTPS or SNMP.",
          ["PANOS_NETPROFILES"])
    _rule(rules, "1.2.3", "Ensure HTTP and Telnet options are disabled for the management interface",
          "high", _http_telnet_off_mgmt, _show("PANOS_DEVICE"),
          "set deviceconfig system service disable-http yes; disable-telnet yes", ["PANOS_DEVICE"])
    _rule(rules, "1.2.4", "Ensure HTTP and Telnet options are disabled for all management profiles",
          "high", _http_telnet_off_profiles, _show("PANOS_NETPROFILES"),
          "In every interface management profile: http no; telnet no.", ["PANOS_NETPROFILES"])
    _rule(rules, "1.2.5", "Ensure valid certificate is set for browser-based administrator interface",
          "medium", lambda d: True, _show("PANOS_DEVICE"),
          "Apply a valid, CA-signed certificate to the management interface.", ["PANOS_DEVICE"],
          level="L2", manual=True)

    # 1.3 password complexity
    _rule(rules, "1.3.1", "Ensure 'Minimum Password Complexity' is enabled", "high",
          _complexity_on, _show("PANOS_MGMT"),
          "set mgt-config password-complexity with non-zero minimums", ["PANOS_MGMT"])
    _rule(rules, "1.3.2", "Ensure 'Minimum Length' is greater than or equal to 12", "high",
          lambda d: _at_least(d, "PANOS_MGMT", r"password-complexity\s+minimum-length\s+(\d+)", 12), _show("PANOS_MGMT"),
          "set mgt-config password-complexity minimum-length 12", ["PANOS_MGMT"])
    _rule(rules, "1.3.3", "Ensure 'Minimum Uppercase Letters' is greater than or equal to 1", "medium",
          lambda d: _at_least(d, "PANOS_MGMT", r"password-complexity\s+minimum-uppercase-letters\s+(\d+)", 1),
          _show("PANOS_MGMT"),
          "set mgt-config password-complexity minimum-uppercase-letters 1", ["PANOS_MGMT"])
    _rule(rules, "1.3.4", "Ensure 'Minimum Lowercase Letters' is greater than or equal to 1", "medium",
          lambda d: _at_least(d, "PANOS_MGMT", r"password-complexity\s+minimum-lowercase-letters\s+(\d+)", 1),
          _show("PANOS_MGMT"),
          "set mgt-config password-complexity minimum-lowercase-letters 1", ["PANOS_MGMT"])
    _rule(rules, "1.3.5", "Ensure 'Minimum Numeric Letters' is greater than or equal to 1", "medium",
          lambda d: _at_least(d, "PANOS_MGMT", r"password-complexity\s+minimum-numeric-letters\s+(\d+)", 1),
          _show("PANOS_MGMT"),
          "set mgt-config password-complexity minimum-numeric-letters 1", ["PANOS_MGMT"])
    _rule(rules, "1.3.6", "Ensure 'Minimum Special Characters' is greater than or equal to 1", "medium",
          lambda d: _at_least(d, "PANOS_MGMT", r"password-complexity\s+minimum-special-characters\s+(\d+)", 1),
          _show("PANOS_MGMT"),
          "set mgt-config password-complexity minimum-special-characters 1", ["PANOS_MGMT"])
    _rule(rules, "1.3.7", "Ensure 'Required Password Change Period' is less than or equal to 90 days",
          "medium", lambda d: _at_most(d, "PANOS_MGMT", r"password-complexity\s+password-change-period\s+(\d+)", 90),
          _show("PANOS_MGMT"),
          "set mgt-config password-complexity password-change-period 90", ["PANOS_MGMT"],
          manual=True)
    _rule(rules, "1.3.8", "Ensure 'New Password Differs By Characters' is greater than or equal to 3",
          "medium",
          lambda d: _at_least(d, "PANOS_MGMT", r"password-complexity\s+new-password-differs(?:-by-characters)?\s+(\d+)", 3),
          _show("PANOS_MGMT"),
          "set mgt-config password-complexity new-password-differs-by-characters 3", ["PANOS_MGMT"])
    _rule(rules, "1.3.9", "Ensure 'Prevent Password Reuse Limit' is set to 24 or more passwords",
          "medium",
          lambda d: _at_least(d, "PANOS_MGMT", r"password-complexity\s+(?:password-reuse|prevent-password-reuse)\S*\s+(\d+)", 24),
          _show("PANOS_MGMT"),
          "set mgt-config password-complexity password-reuse-limit 24", ["PANOS_MGMT"])
    _rule(rules, "1.3.10", "Ensure 'Password Profiles' do not exist", "high",
          _profiles_not_weaker, _show("PANOS_MGMT"),
          "Remove password profiles weaker than the global complexity policy.", ["PANOS_MGMT"])

    # 1.4 authentication
    _rule(rules, "1.4.1", "Ensure 'Idle timeout' is less than or equal to 10 minutes for device "
                          "management", "medium",
          lambda d: _at_most(d, "PANOS_DEVICE", r"idle-timeout\s+(\d+)", 10), _show("PANOS_DEVICE"),
          "set deviceconfig system idle-timeout 10", ["PANOS_DEVICE"])
    _rule(rules, "1.4.2", "Ensure 'Failed Attempts' and 'Lockout Time' for Authentication Profile are "
                          "properly configured", "high", _lockout, _show("PANOS_AUTH"),
          "In every authentication profile: lockout failed-attempts 5; lockout-time 30.",
          ["PANOS_AUTH"])

    # 1.5 and 1.6 SNMP and services
    _rule(rules, "1.5.1", "Ensure 'V3' is selected for SNMP polling", "high",
          _snmp_v3, _show("PANOS_DEVICE"),
          "set deviceconfig system snmp-setting access-setting version v3-users name <user>",
          ["PANOS_DEVICE"])
    _rule(rules, "1.6.1", "Ensure 'Verify Update Server Identity' is enabled", "medium",
          _verify_update_server, _show("PANOS_DEVICE"),
          "set deviceconfig system update-server verify-update-server-identity yes", ["PANOS_DEVICE"])
    _rule(rules, "1.6.2", "Ensure redundant NTP servers are configured appropriately", "medium",
          _ntp_redundant, _show("PANOS_DEVICE"),
          "Configure both a primary and a secondary NTP server address.", ["PANOS_DEVICE"])
    _rule(rules, "1.6.3", "Ensure that the Certificate Securing Remote Access VPNs is Valid",
          "medium", lambda d: True, _show("PANOS_DEVICE"),
          "Apply a valid, CA-signed certificate to the GlobalProtect portal and gateway.",
          ["PANOS_DEVICE"], manual=True)
    _rule(rules, "1.7.1", "Enabling Post-Quantum (PQ) on IKEv2 VPNs", "medium",
          lambda d: True, _show("PANOS_NETPROFILES"),
          "On every IKEv2 gateway enable Post-Quantum Pre-Shared Key protection.", ["PANOS_NETPROFILES"],
          level="L2", manual=True)

    # 2 User-ID
    _rule(rules, "2.1", "Ensure that IP addresses are mapped to usernames", "medium",
          lambda d: True, _show("PANOS_USERID"),
          "Confirm in the traffic logs that Source User is populated for trusted sources.",
          ["PANOS_USERID"], level="L2", manual=True)
    _rule(rules, "2.2", "Ensure that WMI probing is disabled", "medium",
          _probing_off, _show("PANOS_USERID"),
          "Device > User Identification > User Mapping: clear Enable Probing.", ["PANOS_USERID"],
          level="L2")
    _rule(rules, "2.3", "Ensure that User-ID is only enabled for internal trusted interfaces",
          "high", lambda d: True, _show("PANOS_NETPROFILES"),
          "Enable userid-service only on interface management profiles of internal trusted zones.",
          ["PANOS_NETPROFILES"], manual=True)
    _rule(rules, "2.4", "Ensure that 'Include/Exclude Networks' is used if User-ID is enabled",
          "medium", lambda d: True, _show("PANOS_USERID"),
          "Set Discovery to include for trusted networks and exclude for untrusted ones.",
          ["PANOS_USERID"], manual=True)
    _rule(rules, "2.5", "Ensure that the User-ID Agent has minimal permissions if User-ID is enabled",
          "medium", lambda d: True, _show("PANOS_USERID"),
          "Limit the User-ID service account to Event Log Readers and Distributed COM Users.",
          ["PANOS_USERID"], manual=True)
    _rule(rules, "2.6", "Ensure that the User-ID service account does not have interactive logon "
                        "rights", "medium", lambda d: True, _show("PANOS_USERID"),
          "Deny interactive logon to the User-ID service account through Group Policy.",
          ["PANOS_USERID"], manual=True)
    _rule(rules, "2.7", "Ensure remote access capabilities for the User-ID service account are "
                        "forbidden", "medium", lambda d: True, _show("PANOS_USERID"),
          "Remove the account from every VPN and wireless access group.", ["PANOS_USERID"],
          manual=True)
    _rule(rules, "2.8", "Ensure that security policies restrict User-ID Agent traffic from crossing "
                        "into untrusted zones", "high", lambda d: True, _show("PANOS_RULES"),
          "Add a deny rule for User-ID agent traffic into untrusted zones.", ["PANOS_RULES"],
          manual=True)

    # 3 high availability
    _rule(rules, "3.1", "Ensure a fully-synchronized High Availability peer is configured", "high",
          _ha_peer, _show("PANOS_DEVICE"),
          "Configure high-availability with the peer address and enable it.", ["PANOS_DEVICE"])
    _rule(rules, "3.2", "Ensure 'High Availability' requires Link Monitoring and/or Path Monitoring",
          "medium", _ha_monitoring, _show("PANOS_DEVICE"),
          "Configure link monitoring or path monitoring in the HA settings.", ["PANOS_DEVICE"])
    _rule(rules, "3.3", "Ensure 'Passive Link State' and 'Preemptive' are configured appropriately",
          "low", _ha_passive, _show("PANOS_DEVICE"),
          "Set Passive Link State to auto and Preemptive as your failback policy requires.",
          ["PANOS_DEVICE"], manual=True)

    # 4 dynamic updates
    _rule(rules, "4.1", "Ensure 'Antivirus Update Schedule' is set to download and install updates "
                        "hourly", "high",
          lambda d: _update_schedule(d, "antivirus", ("hourly", "real-time", "every-30-mins")),
          _show("PANOS_DEVICE"),
          "set deviceconfig system update-schedule antivirus recurring hourly", ["PANOS_DEVICE"])
    _rule(rules, "4.2", "Ensure 'Applications and Threats Update Schedule' is set to download and "
                        "install updates at daily or shorter intervals", "high",
          lambda d: _update_schedule(d, "threats", ("daily", "hourly", "real-time", "every-30-mins")),
          _show("PANOS_DEVICE"),
          "set deviceconfig system update-schedule threats recurring daily", ["PANOS_DEVICE"])

    # 5 WildFire
    _rule(rules, "5.1", "Ensure that WildFire file size upload limits are maximized", "low",
          lambda d: True, _show("PANOS_DEVICE"),
          "Device > Setup > WildFire: keep the maximum file size for every file type.",
          ["PANOS_DEVICE"], manual=True)
    _rule(rules, "5.2", "Ensure a WildFire Analysis profile is enabled for all security policies",
          "high", lambda d: True, _show("PANOS_PROFILES"),
          "Attach a WildFire analysis profile to every allow rule.", ["PANOS_PROFILES"],
          manual=True)
    _rule(rules, "5.3", "Ensure forwarding of decrypted content to WildFire is enabled", "medium",
          _forward_decrypted, _show("PANOS_CONTENT"),
          "Device > Setup > Content-ID: enable Allow forwarding of decrypted content.",
          ["PANOS_CONTENT"])
    _rule(rules, "5.4", "Ensure all WildFire session information settings are enabled", "low",
          lambda d: True, _show("PANOS_DEVICE"),
          "Device > Setup > WildFire > Session Information Settings: enable every option.",
          ["PANOS_DEVICE"], manual=True)
    _rule(rules, "5.5", "Ensure alerts are enabled for malicious files detected by WildFire", "medium",
          lambda d: True, _show("PANOS_LOGSET"),
          "Configure the WildFire log type to generate alerts.", ["PANOS_LOGSET"], manual=True)
    _rule(rules, "5.6", "Ensure 'WildFire Update Schedule' is set to download and install updates in "
                        "real-time", "medium",
          lambda d: _update_schedule(d, "wildfire", ("real-time",)), _show("PANOS_DEVICE"),
          "set deviceconfig system update-schedule wildfire recurring real-time", ["PANOS_DEVICE"])
    _rule(rules, "5.7", "Choosing Wildfire public cloud region", "low",
          lambda d: True, _show("PANOS_DEVICE"),
          "Choose the WildFire cloud region that matches your data-residency requirement.",
          ["PANOS_DEVICE"], level="L2", manual=True)

    # 6 security profiles
    _rule(rules, "6.1", "Ensure that antivirus profiles are set to reset-both on all decoders except "
                        "'imap' and 'pop3'", "high", _virus_reset_both, _show("PANOS_PROFILES"),
          "Set the action of every decoder except imap and pop3 to reset-both.",
          ["PANOS_PROFILES"])
    _rule(rules, "6.2", "Ensure a secure antivirus profile is applied to all relevant security "
                        "policies", "high", lambda d: True, _show("PANOS_RULES"),
          "Attach the antivirus profile to every rule that allows file transfer.",
          ["PANOS_RULES", "PANOS_PROFILES"], manual=True)
    _rule(rules, "6.3", "Ensure an anti-spyware profile is configured to block on specified spyware "
                        "severity levels, categories or threats", "high", _spyware_blocks,
          _show("PANOS_PROFILES"),
          "Set the action for critical and high spyware to block or reset-both.", ["PANOS_PROFILES"])
    _rule(rules, "6.4", "Ensure DNS sinkholing is configured on all anti-spyware profiles in use",
          "medium", _spyware_sinkhole, _show("PANOS_PROFILES"),
          "Use the sinkhole action (or DNS policies) for critical and high spyware.",
          ["PANOS_PROFILES"])
    _rule(rules, "6.5", "Ensure a secure anti-spyware profile is applied to all security policies "
                        "permitting traffic to the Internet", "high", lambda d: True,
          _show("PANOS_RULES"),
          "Attach the anti-spyware profile to every Internet-bound allow rule.",
          ["PANOS_RULES", "PANOS_PROFILES"], manual=True)
    _rule(rules, "6.6", "Ensure a Vulnerability Protection Profile is set to block attacks against "
                        "critical and high vulnerabilities", "high", _vulnerability_blocks,
          _show("PANOS_PROFILES"),
          "Set the action for critical and high vulnerabilities to block or reset-both.",
          ["PANOS_PROFILES"])
    _rule(rules, "6.7", "Ensure a secure Vulnerability Protection Profile is applied to all security "
                        "rules allowing traffic to the Internet", "high", lambda d: True,
          _show("PANOS_RULES"),
          "Attach the vulnerability protection profile to every Internet-bound allow rule.",
          ["PANOS_RULES", "PANOS_PROFILES"], manual=True)
    _rule(rules, "6.8", "Ensure that PAN-DB URL Filtering is used", "medium",
          lambda d: True, _show("PANOS_DEVICE"),
          "Device > Setup > Content-ID: select the PAN-DB URL filtering database.",
          ["PANOS_DEVICE"], manual=True)
    _rule(rules, "6.9", "Ensure that URL Filtering uses the action of \"block\" or \"override\" on "
                        "the URL categories", "high", _url_blocks, _show("PANOS_PROFILES"),
          "Set block or override on the URL categories your policy forbids.", ["PANOS_PROFILES"])
    _rule(rules, "6.10", "Ensure that access to every URL is logged", "medium",
          lambda d: True, _show("PANOS_PROFILES"),
          "Enable logging for every URL category in the URL filtering profile.",
          ["PANOS_PROFILES"], manual=True)
    _rule(rules, "6.11", "Ensure all HTTP Header Logging options are enabled", "medium",
          _http_header_logging, _show("PANOS_PROFILES"),
          "Enable user-agent, referer and X-Forwarded-For header logging in every URL filtering "
          "profile.", ["PANOS_PROFILES"])
    _rule(rules, "6.12", "Ensure secure URL filtering is enabled for all security policies allowing "
                         "traffic to the Internet", "high", lambda d: True, _show("PANOS_RULES"),
          "Attach the URL filtering profile to every Internet-bound allow rule.",
          ["PANOS_RULES", "PANOS_PROFILES"], manual=True)
    _rule(rules, "6.13", "Ensure alerting after a threshold of credit card or Social Security numbers "
                         "is detected is enabled", "medium", _data_alert_threshold,
          _show("PANOS_PROFILES"),
          "Configure an alert threshold in every data filtering profile.", ["PANOS_PROFILES"])
    _rule(rules, "6.14", "Ensure a secure Data Filtering profile is applied to all security policies "
                         "allowing traffic to the Internet", "medium", lambda d: True,
          _show("PANOS_RULES"),
          "Attach the data filtering profile to every Internet-bound allow rule.",
          ["PANOS_RULES", "PANOS_PROFILES"], manual=True)
    _rule(rules, "6.15", "Ensure that a Zone Protection Profile with an enabled SYN Flood Action of "
                         "SYN Cookies is attached", "high",
          lambda d: _zone_protection(d, r"tcp-syn.*syn-cookies"), _show("PANOS_NETPROFILES"),
          "set network profiles zone-protection-profile <name> flood tcp-syn action syn-cookies",
          ["PANOS_NETPROFILES"])
    _rule(rules, "6.16", "Ensure that a Zone Protection Profile with tuned Flood Protection settings "
                         "is enabled for all flood types", "medium", _flood_tuned,
          _show("PANOS_NETPROFILES"),
          "Enable ICMP, UDP and other-IP flood protection in every zone protection profile.",
          ["PANOS_NETPROFILES"], level="L2")
    _rule(rules, "6.17", "Ensure that all zones have Zone Protection Profiles with all Reconnaissance "
                         "Protection settings", "high",
          lambda d: _zone_protection(d, r"scan|host-sweep"), _show("PANOS_NETPROFILES"),
          "Enable scan and host-sweep reconnaissance protection in every zone protection profile.",
          ["PANOS_NETPROFILES"])
    _rule(rules, "6.18", "Ensure all zones have Zone Protection Profiles that drop specially crafted "
                         "packets", "high",
          lambda d: _zone_protection(d, r"discard-"), _show("PANOS_NETPROFILES"),
          "Enable the discard options for spoofed and malformed packets.",
          ["PANOS_NETPROFILES"])
    _rule(rules, "6.19", "Ensure that User Credential Submission uses the action of \"block\" or "
                         "\"continue\" on the URL categories", "medium", _credential_enforcement,
          _show("PANOS_PROFILES"),
          "Set credential enforcement to block or continue.", ["PANOS_PROFILES"])
    _rule(rules, "6.20", "Ensure that 'Wildfire Inline ML Action' on antivirus profiles are set to "
                         "reset-both on all decoders", "high", lambda d: True,
          _show("PANOS_PROFILES"),
          "Set the WildFire Inline ML action to reset-both on every decoder.", ["PANOS_PROFILES"],
          manual=True)
    _rule(rules, "6.21", "Ensure that 'Wildfire Inline ML' on antivirus profiles are set to enable "
                         "for all file types", "high", _inline_ml, _show("PANOS_PROFILES"),
          "Enable WildFire Inline ML for every file type.", ["PANOS_PROFILES"])
    _rule(rules, "6.22", "Ensure that 'Inline Cloud Analysis' on Vulnerability Protection profiles "
                         "are enabled", "medium", lambda d: _inline_cloud(d, "vulnerability"),
          _show("PANOS_PROFILES"),
          "Enable Inline Cloud Analysis in every vulnerability protection profile.",
          ["PANOS_PROFILES"])
    _rule(rules, "6.23", "Ensure that 'Cloud Inline Categorization' on URL Filtering profiles are "
                         "enabled", "medium", lambda d: _inline_cloud(d, "url-filtering"),
          _show("PANOS_PROFILES"),
          "Enable Cloud Inline Categorization in every URL filtering profile.", ["PANOS_PROFILES"])
    _rule(rules, "6.24", "Ensure that 'Inline Cloud Analysis' on Anti-Spyware profiles are enabled",
          "medium", lambda d: _inline_cloud(d, "spyware"), _show("PANOS_PROFILES"),
          "Enable Inline Cloud Analysis in every anti-spyware profile.", ["PANOS_PROFILES"])
    _rule(rules, "6.25", "Ensure that 'DNS Policies' is configured on Anti-Spyware profiles if 'DNS "
                         "Security' license is available", "medium", lambda d: True,
          _show("PANOS_PROFILES"),
          "Configure DNS policies on every anti-spyware profile where the DNS Security license is "
          "held.", ["PANOS_PROFILES"], manual=True)

    # 7 security policy
    _rule(rules, "7.1", "Ensure application security policies exist when allowing traffic from an "
                        "untrusted zone to a more trusted zone", "high", _application_set,
          _show("PANOS_RULES"),
          "Set the application on every allow rule instead of any.", ["PANOS_RULES"])
    _rule(rules, "7.2", "Ensure 'Service setting of ANY' in a security policy allowing traffic does "
                        "not exist", "high", _service_not_any, _show("PANOS_RULES"),
          "Replace service any with the services the application needs.", ["PANOS_RULES"])
    _rule(rules, "7.3", "Ensure 'Security Policy' denying any/all traffic to/from IP addresses on "
                        "Trusted Threat Intelligence is configured", "high", lambda d: True,
          _show("PANOS_RULES"),
          "Add a deny rule for the trusted threat-intelligence feeds.", ["PANOS_RULES"], manual=True)
    _rule(rules, "7.4", "Ensure that logging is enabled on built-in default security policies",
          "medium", lambda d: True, _show("PANOS_RULES"),
          "Enable logging at session end on the interzone and intrazone default rules.",
          ["PANOS_RULES"], manual=True)

    # 8 decryption
    _rule(rules, "8.1", "Ensure 'SSL Forward Proxy Policy' for traffic destined to the Internet is "
                        "configured", "high", _forward_proxy, _show("PANOS_DECRYPT"),
          "Add a forward-proxy decryption rule for Internet-bound traffic.", ["PANOS_DECRYPT"])
    _rule(rules, "8.2", "Ensure 'SSL Inbound Inspection' is required for all untrusted traffic "
                        "destined for servers using TLS", "high", lambda d: True,
          _show("PANOS_DECRYPT"),
          "Add inbound-inspection decryption rules for servers that terminate TLS.",
          ["PANOS_DECRYPT"], manual=True)
    _rule(rules, "8.3", "Ensure that the Certificate used for Decryption is Trusted", "high",
          lambda d: True, _show("PANOS_DECRYPT"),
          "Import the internal CA and trust it on every client that must accept the decrypted "
          "sessions.", ["PANOS_DECRYPT"], manual=True)

    return rules


# The 11 edition: the same document plus 5.8, with the eight controls whose
# automated/manual designation changed and the three whose profile level changed.
# Each value was read from the 11 document, not assumed.
EDITIONS = (
    Edition("10", "CIS Palo Alto Networks Firewall 10 Benchmark v1.3.0", major=10, minor=0),
    Edition("11", "CIS Palo Alto Networks Firewall 11 Benchmark v1.2.1", major=11, minor=0,
            add=(("5.8", _added_5_8()),),
            changes=(
                ("1.2.1", {"manual": True}),
                ("1.2.2", {"manual": True}),
                ("1.2.4", {"manual": True}),
                ("1.2.5", {"manual": True}),
                ("1.3.7", {"manual": False}),
                ("3.3", {"manual": False}),
                ("6.24", {"manual": True}),
                ("8.3", {"manual": True, "level": "L2"}),
                ("1.6.3", {"level": "L2"}),
                ("7.1", {"level": "L2"}),
            )),
)

def release_of(raw: str):
    m = re.match(r"(\d+)\.(\d+)\.(\d+)", raw or "")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else (0, 0, 0)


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
    return f"Palo Alto PAN-OS {_version(dump) or 'unknown'}"
