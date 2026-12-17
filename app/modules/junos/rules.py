"""
Juniper Junos audit rules after the CIS Juniper OS Benchmark v2.1.0.

One rule per control, numbered the way the benchmark numbers it: 1.x device
lifecycle, 2.x the protect-RE filter, 3.x interfaces, 4.x routing protocol
authentication, 5.x SNMP, 6.x the management plane (accounting, archival, AAA,
login, NTP, services, ports, logging, system hardening).

The configuration is read as `set ...` lines. A command the device rejected is
reported as not evaluated, never as compliant. The benchmark marks 148 controls
automated and 30 manual; the manual ones are reported for review with the
evidence the audit collected.

Configuration-based checks require every relevant hierarchy. A missing hierarchy
in a verified configuration is distinct from a failed collection.
"""

import re
from typing import Callable, List

from app.modules.benchmark.rules import BenchmarkRule, section, section_failure
from app.modules.netcli import parse as P

from .collect import release, redact

BENCHMARK = "CIS Juniper OS Benchmark v2.1.0"
JSON_SECTIONS: frozenset = frozenset()

PREDEFINED_CLASSES = frozenset({"superuser", "super-user", "operator", "read-only",
                                "unauthorized"})
WEAK_CIPHERS = ("3des-cbc", "arcfour", "des-cbc", "blowfish", "cast128")
WEAK_MACS = ("hmac-md5", "hmac-sha1-96", "umac-64")
WEAK_KEX = ("diffie-hellman-group1", "diffie-hellman-group14-sha1")


def _rule(rules: List[BenchmarkRule], sec: str, title: str, severity: str,
          check: Callable[[str], bool], evidence: Callable[[str], str], remediation: str,
          sections: List[str], level: str = "L1", manual: bool = False,
          source: str = "CIS") -> None:
    rules.append(BenchmarkRule(
        id=f"JUNOS-{sec}", section=sec, title=title, severity=severity, level=level,
        check_fn=check, evidence_fn=evidence, remediation=remediation, description=title,
        manual=manual, data_sections=list(sections), source=source,
        unavailable_fn=lambda d: next((reason for name in sections
                                        if (reason := section_failure(d, name))), None)))


def _show(name: str, limit: int = 240) -> Callable[[str], str]:
    def evidence(dump: str) -> str:
        return redact(P.text(dump, name)).strip()[:limit] or "(nothing configured)"
    return evidence


def _release(dump: str) -> str:
    return release(section(dump, "JUNOS_VERSION"))


def _version_ok(dump: str) -> bool:
    m = re.match(r"(\d+)\.(\d+)", _release(dump))
    return bool(m) and tuple(map(int, m.groups())) >= (15, 1)


def _int(dump: str, name: str, pattern: str):
    value = P.first_value(dump, name, pattern)
    try:
        return int(value) if value is not None else None
    except ValueError:
        return None


def _at_least(dump, name, pattern, floor) -> bool:
    value = _int(dump, name, pattern)
    return value is not None and value >= floor


def _at_most(dump, name, pattern, ceiling) -> bool:
    value = _int(dump, name, pattern)
    return value is not None and value <= ceiling


def _has(name: str, pattern: str) -> Callable[[str], bool]:
    return lambda d: P.has(d, name, pattern)


def _no(name: str, pattern: str) -> Callable[[str], bool]:
    return lambda d: not P.has(d, name, pattern)


def _both(name: str, *patterns: str) -> Callable[[str], bool]:
    return lambda d: all(P.has(d, name, p) for p in patterns)


def _manual(_name: str) -> Callable[[str], bool]:
    return lambda d: True


def _list_tokens(text: str, key: str) -> List[str]:
    """Read both singleton and list lines; do not ignore later entries."""
    return [token for value in re.findall(rf"(?m)^set [^\n]*?\b{re.escape(key)} ([^\n]+)$", text)
            for token in value.replace("[", " ").replace("]", " ").split()]


def _when(protocol: str, check: Callable[[str], bool]) -> Callable[[str], bool]:
    """A control about a protocol passes on a device that does not run it."""
    def guarded(dump: str) -> bool:
        if not P.has(dump, "JUNOS_PROTOCOLS", protocol):
            return True
        return check(dump)
    return guarded


def _dialer_field(field: str) -> Callable[[str], bool]:
    """A dialer interface, when one exists, must carry the setting."""
    def check(dump: str) -> bool:
        text = P.text(dump, "JUNOS_INTERFACES")
        dialers = re.findall(r"^set interfaces (\S*dl\d+|\S*dialer\S*)", text, re.M)
        if not dialers:
            return True
        return all(re.search(rf"^set interfaces {re.escape(i)} .*{field}", text, re.M)
                   for i in dialers)
    return check


def _vrrp_field(field: str) -> Callable[[str], bool]:
    def check(dump: str) -> bool:
        text = P.text(dump, "JUNOS_INTERFACES")
        groups = set(re.findall(r"(?m)^(set interfaces .+? vrrp-group \d+)(?: |$)", text))
        return all(re.search(rf"(?m)^{re.escape(path)} {field}(?: |$)", text) for path in groups)
    return check


# ── login classes and users ────────────────────────────────────────────────

def _users(dump: str) -> List[str]:
    return re.findall(r"^set system login user (\S+)", P.text(dump, "JUNOS_LOGIN"), re.M)


def _classes(dump: str) -> List[str]:
    return sorted(set(re.findall(r"^set system login class (\S+)",
                                 P.text(dump, "JUNOS_LOGIN"), re.M)))


def _custom_classes(dump: str) -> List[str]:
    return [c for c in _classes(dump) if c not in PREDEFINED_CLASSES]


def _password_last(dump: str) -> bool:
    """Password sits last in the authentication order, so it is used only when the
    external servers cannot be reached. Junos writes the order either as one
    bracketed list or as one line per method."""
    lines = re.findall(r"^set system authentication-order (.*)$",
                       P.text(dump, "JUNOS_SYSTEM"), re.M)
    if not lines:
        return False
    methods = []
    for line in lines:
        methods.extend(token.strip("[]") for token in line.split())
    methods = [m for m in methods if m]
    return (len(methods) > 1 and methods[-1] == "password"
            and any(m in ("radius", "tacplus") for m in methods))


def _every_user_has_class(dump: str) -> bool:
    users = _users(dump)
    if not users:
        return True
    return all(P.has(dump, "JUNOS_LOGIN", rf"^set system login user {re.escape(u)} class \S+")
               for u in users)


def _every_class_times_out(dump: str) -> bool:
    text = P.text(dump, "JUNOS_LOGIN")
    for name in _classes(dump):
        m = re.search(rf"^set system login class {re.escape(name)} idle-timeout (\d+)", text, re.M)
        if not m or not 1 <= int(m.group(1)) <= 15:
            return False
    return True


def _every_class_has_permissions(dump: str) -> bool:
    text = P.text(dump, "JUNOS_LOGIN")
    return all(re.search(rf"^set system login class {re.escape(c)} permissions ", text, re.M)
               for c in _custom_classes(dump))


def _every_class_denies_shell(dump: str) -> bool:
    text = P.text(dump, "JUNOS_LOGIN")
    for name in _custom_classes(dump):
        lines = re.findall(rf"^set system login class {re.escape(name)} (.*)$", text, re.M)
        if not any(re.match(r'deny-commands(?:-regexps)? .*start shell', line) for line in lines):
            return False
    return True


def _no_predefined_class(dump: str) -> bool:
    text = P.text(dump, "JUNOS_LOGIN")
    return not any(re.search(rf"^set system login user \S+ class {re.escape(c)}\b", text, re.M)
                   for c in PREDEFINED_CLASSES)


def _remote_class(dump: str) -> bool:
    """A class other than the predefined ones exists and a user is in it."""
    text = P.text(dump, "JUNOS_LOGIN")
    return any(re.search(rf"^set system login user \S+ class {re.escape(c)}\b", text, re.M)
               for c in _custom_classes(dump))


# ── NTP ────────────────────────────────────────────────────────────────────

def _ntp_servers(dump: str) -> List[str]:
    return re.findall(r"^set system ntp server (\S+)", P.text(dump, "JUNOS_NTP"), re.M)


def _every_ntp_server_has_key(dump: str) -> bool:
    text = P.text(dump, "JUNOS_NTP")
    servers = _ntp_servers(dump)
    if not servers:
        return False
    return all(re.search(rf"^set system ntp server {re.escape(s)} .*\bkey \d+", text, re.M)
               for s in servers)


def _distinct_ntp_keys(dump: str) -> bool:
    text = P.text(dump, "JUNOS_NTP")
    keys = [m.group(1) for m in re.finditer(r"^set system ntp server \S+ .*\bkey (\d+)", text, re.M)]
    return _every_ntp_server_has_key(dump) and len(set(keys)) == len(keys)


# ── interfaces ─────────────────────────────────────────────────────────────

def _one_loopback_address(dump: str) -> bool:
    return P.count(dump, "JUNOS_INTERFACES",
                   r"^set interfaces lo0 unit \d+ family inet6? address \S+") == 1


def _proxy_arp_off(dump: str) -> bool:
    return not P.has(dump, "JUNOS_INTERFACES", r"^set interfaces \S+ .*\bproxy-arp\b")


# ── SNMP ───────────────────────────────────────────────────────────────────

def _no_common_community(dump: str) -> bool:
    return not P.has(dump, "JUNOS_SNMP",
                     r'^set snmp community "?(public|private|admin|monitor|security)"?(?:[ \t]|$)')


def _snmp_read_only(dump: str) -> bool:
    return not P.has(dump, "JUNOS_SNMP", r"authorization read-write")


def _snmp_oob(dump: str) -> bool:
    """SNMP is bound to an out-of-band interface (fxp, em, me, mgmt)."""
    interfaces = re.findall(r"^set snmp interface (\S+)", P.text(dump, "JUNOS_SNMP"), re.M)
    return bool(interfaces) and all(re.match(r"(fxp|em|me|mgmt|vme)\d", i) for i in interfaces)


def _web_oob(dump: str) -> bool:
    interfaces = re.findall(r"^set system services web-management \S+ .*\binterface (\S+)",
                            P.text(dump, "JUNOS_SERVICES"), re.M)
    return bool(interfaces) and all(re.match(r"(fxp|em|me|mgmt|vme)\d", i) for i in interfaces)


def _rest_addresses(dump: str) -> set:
    return set(_list_tokens(P.text(dump, "JUNOS_SERVICES"), "rest https addresses"))


def _rest_oob(dump: str) -> bool:
    addresses = _rest_addresses(dump)
    configured = set(re.findall(
        r"(?m)^set interfaces (?:fxp|em|me|mgmt|vme|jmgmt)\d+ unit \d+ family inet6? address ([^/\s]+)",
        P.text(dump, "JUNOS_INTERFACES")))
    return bool(addresses) and addresses <= configured


def _bgp_keys(dump: str) -> bool:
    lines = P.text(dump, "JUNOS_PROTOCOLS")
    peers = set(re.findall(r"(?m)^set protocols bgp group (\S+) neighbor (\S+)", lines))
    return bool(peers) and all(re.search(
        rf"(?m)^set protocols bgp (?:authentication-key |group {re.escape(group)} "
        rf"(?:authentication-key |neighbor {re.escape(peer)} authentication-key ))\S+",
        lines) for group, peer in peers)


# ── the rule set ───────────────────────────────────────────────────────────

def build_rules() -> List[BenchmarkRule]:
    rules: List[BenchmarkRule] = []

    # Beyond the benchmark: the release this rule set was written against.
    _rule(rules, "0.1", "Junos is a release the benchmark covers (15.1 or newer)", "medium",
          _version_ok, lambda d: f"Junos {_release(d) or 'unknown'}",
          "Upgrade to a supported Junos release; older ones no longer receive security fixes.",
          ["JUNOS_VERSION"], source="Beyond CIS")

    # 1 device lifecycle
    for sec, title, fix in (
            ("1.1", "Ensure Device is running Current Junos Software",
             "Run a release on Juniper's Suggested Releases list and track SIRT advisories."),
            ("1.2", "Ensure End of Life JUNOS Devices are not used",
             "Replace every device whose last software version is no longer supported."),
            ("1.3", "Ensure device is physically secured",
             "Restrict physical access to the chassis and its console port."),
            ("1.4", "Ensure configuration is backed up on a regular schedule",
             "set system archival configuration transfer-on-commit with an scp archive site."),
            ("1.5", "Ensure backup data is stored and transferred securely",
             "Store archives on an encrypted repository and transfer them over scp only."),
            ("1.6", "Ensure maximum RAM is installed",
             "Install the maximum RAM the platform supports."),
            ("1.7", "Ensure logging data is monitored",
             "Forward logs to the SIEM and alert on the events the policy names."),
            ("1.8", "Ensure Retired JUNOS Devices are Disposed of Securely",
             "Zeroise the storage before disposal: request system zeroize.")):
        _rule(rules, sec, title, "medium", _manual("JUNOS_VERSION"),
              _show("JUNOS_VERSION"), fix, ["JUNOS_VERSION"], manual=True)

    # 2 the protect-RE filter
    for sec, title, level, fix in (
            ("2.1", "Ensure \"Protect RE\" Firewall Filter is set for inbound traffic to the "
                    "Routing Engine", "L1",
             "Apply a protect-RE filter as filter input on every interface that reaches the "
             "Routing Engine."),
            ("2.2", "Ensure \"Protect RE\" Firewall Filter includes explicit terms for all "
                    "Management Services", "L2",
             "Add explicit terms for SSH, NETCONF, SNMP and NTP."),
            ("2.3", "Ensure \"Protect RE\" firewall filter includes Rate-Limiting for Management "
                    "Services", "L2",
             "Add policer rate limits to the management-service terms."),
            ("2.4", "Ensure \"Protect RE\" Firewall Filter includes explicit terms for all "
                    "Protocols", "L2",
             "Add a term for every protocol the Routing Engine must answer."),
            ("2.5", "Ensure \"Protect RE\" Firewall Filter includes Flood Attack Protection "
                    "terms", "L2",
             "Add policers for ICMP, TCP SYN and UDP floods."),
            ("2.6", "Ensure firewall filters contain explicit deny and log term", "L2",
             "End every filter with a deny term that logs."),
            ("2.7", "Ensure internal sources are blocked on external networks", "L2",
             "Add a term that drops RFC1918 and internal prefixes inbound on external links.")):
        _rule(rules, sec, title, "high", _manual("JUNOS_FIREWALL"), _show("JUNOS_FIREWALL"),
              fix, ["JUNOS_FIREWALL"], level=level, manual=True)

    # 3 interfaces
    _rule(rules, "3.1.1", "Ensure Caller ID is set", "low",
          _dialer_field(r"\bincoming-map\b"),
          _show("JUNOS_INTERFACES"),
          "set interfaces <interface> dialer-options incoming-map caller <number>", ["JUNOS_INTERFACES"])
    _rule(rules, "3.1.2", "Ensure access profile is set to use CHAP", "low",
          _dialer_field(r"\baccess-profile\b"),
          _show("JUNOS_INTERFACES"),
          "set interfaces <interface> ppp-options chap access-profile <profile>", ["JUNOS_INTERFACES"])
    _rule(rules, "3.1.3", "Forbid Dial in Access", "medium",
          _no("JUNOS_INTERFACES", r"^set interfaces \S+ .*\bincoming-map\b"),
          _show("JUNOS_INTERFACES"),
          "delete interfaces <dialer-interface> on every interface that does not need dial-in.",
          ["JUNOS_INTERFACES"], level="L2")
    _rule(rules, "3.2.1", "Ensure VRRP authentication-key is set", "medium",
          _vrrp_field(r"authentication-key"), _show("JUNOS_INTERFACES"),
          "Set authentication-key under each interface address and VRRP group.",
          ["JUNOS_INTERFACES"], level="L2")
    _rule(rules, "3.2.2", "Ensure authentication-type is set to MD5", "medium",
          _vrrp_field(r"authentication-type md5"), _show("JUNOS_INTERFACES"),
          "Set authentication-type md5 under each interface address and VRRP group.",
          ["JUNOS_INTERFACES"], level="L2")
    _rule(rules, "3.3", "Ensure unused interfaces are set to disable", "medium",
          _manual("JUNOS_INTERFACES"), _show("JUNOS_INTERFACES"),
          "set interfaces <unused-interface> disable on every interface that carries no traffic.",
          ["JUNOS_INTERFACES"], manual=True)
    _rule(rules, "3.4", "Ensure interface description is set", "low",
          _has("JUNOS_INTERFACES", r"^set interfaces \S+ .*\bdescription\b"), _show("JUNOS_INTERFACES"),
          "set interfaces <interface> description \"<purpose>\"", ["JUNOS_INTERFACES"])
    _rule(rules, "3.5", "Ensure proxy-arp is disabled", "medium", _proxy_arp_off,
          _show("JUNOS_INTERFACES"),
          "delete interfaces <interface> proxy-arp on every interface that does not need it.",
          ["JUNOS_INTERFACES"], level="L2")
    _rule(rules, "3.6", "Ensure ICMP Redirects are set to disabled (on all untrusted IPv4 "
                        "networks)", "medium", _manual("JUNOS_INTERFACES"), _show("JUNOS_INTERFACES"),
          "set system no-redirects, and confirm every untrusted interface inherits it.",
          ["JUNOS_INTERFACES"], manual=True)
    _rule(rules, "3.7", "Ensure ICMP Redirects are set to disabled (on all untrusted IPv6 "
                        "networks)", "medium", _manual("JUNOS_INTERFACES"), _show("JUNOS_INTERFACES"),
          "set system no-redirects-ipv6, and confirm every untrusted interface inherits it.",
          ["JUNOS_INTERFACES"], manual=True)
    _rule(rules, "3.8", "Ensure Loopback interface address is set", "low",
          _has("JUNOS_INTERFACES", r"^set interfaces lo0 unit \d+ family inet address \S+"),
          _show("JUNOS_INTERFACES"),
          "set interfaces lo0 unit 0 family inet address <address>/32", ["JUNOS_INTERFACES"],
          level="L2")
    _rule(rules, "3.9", "Ensure only one loopback address is set", "low",
          _one_loopback_address, _show("JUNOS_INTERFACES"),
          "Keep a single primary address on lo0.", ["JUNOS_INTERFACES"])
    _rule(rules, "3.10", "Ensure inbound firewall filter is set for Loopback interface", "medium",
          _has("JUNOS_INTERFACES", r"^set interfaces lo0 unit \d+ family \S+ filter input"),
          _show("JUNOS_INTERFACES"),
          "set interfaces lo0 unit 0 family inet filter input <filter>", ["JUNOS_INTERFACES"],
          level="L2")

    # 4 routing protocol authentication
    _rule(rules, "4.1.1", "Ensure peer authentication is set to MD5", "high",
          _when(r"^set protocols bgp(?: |$)", _bgp_keys),
          _show("JUNOS_PROTOCOLS"),
          "set protocols bgp group <group> neighbor <peer> authentication-key <key>",
          ["JUNOS_PROTOCOLS"])
    _rule(rules, "4.1.2", "Ensure peer authentication is set to IPSEC SA", "medium",
          _manual("JUNOS_PROTOCOLS"), _show("JUNOS_PROTOCOLS"),
          "Use IPSEC SA for BGP peer authentication where the platform supports it.",
          ["JUNOS_PROTOCOLS"], level="L2", manual=True)
    _rule(rules, "4.1.3", "Ensure EBGP peers are set to use GTSM", "high",
          _when(r"^set protocols bgp ", _no("JUNOS_PROTOCOLS",
                                            r"^set protocols bgp .*\bmultihop\b")),
          _show("JUNOS_PROTOCOLS"),
          "Remove multihop from peers that are directly connected so GTSM applies.",
          ["JUNOS_PROTOCOLS"])
    _rule(rules, "4.1.4", "Ensure Bogon Filtering is set (where EBGP is used)", "medium",
          _manual("JUNOS_PROTOCOLS"), _show("JUNOS_PROTOCOLS"),
          "Apply a bogon filter inbound on every EBGP peer.", ["JUNOS_PROTOCOLS"], level="L2",
          manual=True)
    _rule(rules, "4.1.5", "Ensure Ingress Filtering is set for EBGP peers", "medium",
          _manual("JUNOS_PROTOCOLS"), _show("JUNOS_PROTOCOLS"),
          "Apply an ingress filter to every EBGP peer.", ["JUNOS_PROTOCOLS"], manual=True)
    _rule(rules, "4.1.6", "Ensure RPKI is set for Origin Validation of EBGP peers", "medium",
          _manual("JUNOS_PROTOCOLS"), _show("JUNOS_PROTOCOLS"),
          "Configure an RPKI session and validate origin on every EBGP peer.", ["JUNOS_PROTOCOLS"],
          level="L2", manual=True)
    _rule(rules, "4.2.1", "Ensure IS-IS neighbor authentication is set to MD5", "high",
          _when(r"^set protocols isis ", _has("JUNOS_PROTOCOLS",
                                              r"^set protocols isis .*\bauthentication-(key|type)\b")),
          _show("JUNOS_PROTOCOLS"),
          "set protocols isis interface <interface> hello-authentication-type md5; "
          "authentication-key <key>", ["JUNOS_PROTOCOLS"])
    _rule(rules, "4.2.2", "Ensure IS-IS neighbor authentication is set to SHA1", "medium",
          _when(r"^set protocols isis ", _has("JUNOS_PROTOCOLS",
                                              r"^set protocols isis .*authentication-type sha-?1")),
          _show("JUNOS_PROTOCOLS"),
          "set protocols isis interface <interface> hello-authentication-type sha-1",
          ["JUNOS_PROTOCOLS"], level="L2")
    _rule(rules, "4.2.3", "Ensure authentication check is not suppressed", "high",
          _no("JUNOS_PROTOCOLS", r"no-authentication-check"), _show("JUNOS_PROTOCOLS"),
          "delete protocols isis no-authentication-check", ["JUNOS_PROTOCOLS"])
    _rule(rules, "4.2.4", "Ensure loose authentication check is not configured", "high",
          _no("JUNOS_PROTOCOLS", r"loose-authentication-check"), _show("JUNOS_PROTOCOLS"),
          "delete protocols isis loose-authentication-check", ["JUNOS_PROTOCOLS"])
    _rule(rules, "4.2.5", "Ensure IS-IS Hello authentication check is not suppressed", "high",
          _no("JUNOS_PROTOCOLS", r"no-hello-authentication"), _show("JUNOS_PROTOCOLS"),
          "delete protocols isis no-hello-authentication", ["JUNOS_PROTOCOLS"])
    _rule(rules, "4.2.6", "Ensure PSNP authentication check is not set to suppressed", "high",
          _no("JUNOS_PROTOCOLS", r"no-psnp-authentication"), _show("JUNOS_PROTOCOLS"),
          "delete protocols isis no-psnp-authentication", ["JUNOS_PROTOCOLS"])
    _rule(rules, "4.2.7", "Ensure CSNP authentication check is not set to suppressed", "high",
          _no("JUNOS_PROTOCOLS", r"no-csnp-authentication"), _show("JUNOS_PROTOCOLS"),
          "delete protocols isis no-csnp-authentication", ["JUNOS_PROTOCOLS"])
    _rule(rules, "4.3.1", "Ensure OSPF authentication is set to MD5", "high",
          _when(r"^set protocols ospf ", _has(
              "JUNOS_PROTOCOLS", r"^set protocols ospf .*authentication (md5|simple-password)|"
                                 r"^set protocols ospf .*authentication-key|"
                                 r"^set protocols ospf .*ipsec[ -]sa")),
          _show("JUNOS_PROTOCOLS"),
          "set protocols ospf area <area> interface <interface> authentication md5 "
          "authentication-key <key>", ["JUNOS_PROTOCOLS"])
    _rule(rules, "4.3.2", "Ensure OSPF authentication is set to IPSEC SA with SHA", "medium",
          _when(r"^set protocols ospf ", _has("JUNOS_PROTOCOLS", r"^set protocols ospf .*ipsec[ -]sa")),
          _show("JUNOS_PROTOCOLS"),
          "set protocols ospf area <area> interface <interface> authentication ipsec sa <name>",
          ["JUNOS_PROTOCOLS"], level="L2")
    _rule(rules, "4.4.1", "Ensure OSPFv3 authentication is set to IPSEC SA", "high",
          _when(r"^set protocols ospf3 ", _has("JUNOS_PROTOCOLS", r"^set protocols ospf3 .*ipsec[ -]sa")),
          _show("JUNOS_PROTOCOLS"),
          "set protocols ospf3 area <area> interface <interface> authentication ipsec sa <name>",
          ["JUNOS_PROTOCOLS"])
    _rule(rules, "4.5.1", "Ensure RIP authentication is set to MD5", "high",
          _when(r"^set protocols rip ", _has("JUNOS_PROTOCOLS",
                                             r"^set protocols rip .*authentication-type md5")),
          _show("JUNOS_PROTOCOLS"),
          "set protocols rip group <group> neighbor <interface> authentication-type md5 "
          "authentication-key <key>", ["JUNOS_PROTOCOLS"])
    _rule(rules, "4.5.2", "Ensure RIP is set to check for zero values in reserved fields", "medium",
          _when(r"^set protocols rip ", _has("JUNOS_PROTOCOLS", r"^set protocols rip .*check-zero")),
          _show("JUNOS_PROTOCOLS"),
          "set protocols rip group <group> neighbor <interface> check-zero", ["JUNOS_PROTOCOLS"])
    _rule(rules, "4.6.1", "Ensure BFD Authentication is Set", "medium",
          _when(r"bfd-liveness-detection", _has(
              "JUNOS_PROTOCOLS", r"^set protocols .*\bbfd-liveness-detection\b.*\bauthentication\b")),
          _show("JUNOS_PROTOCOLS"),
          "Add authentication key-chain and algorithm to every bfd-liveness-detection block.",
          ["JUNOS_PROTOCOLS"], level="L2")
    _rule(rules, "4.6.2", "Ensure BFD Authentication is Not Set to Loose-Check", "medium",
          _no("JUNOS_PROTOCOLS", r"loose-check"), _show("JUNOS_PROTOCOLS"),
          "delete protocols ... bfd-liveness-detection authentication loose-check",
          ["JUNOS_PROTOCOLS"], level="L2")
    _rule(rules, "4.7.1", "Ensure LDP authentication is set to MD5", "high",
          _when(r"^set protocols ldp ", _has("JUNOS_PROTOCOLS",
                                             r"^set protocols ldp .*authentication-key|aes-128-cmac-96")),
          _show("JUNOS_PROTOCOLS"),
          "set protocols ldp interface <interface> authentication-key <key>", ["JUNOS_PROTOCOLS"])
    _rule(rules, "4.7.2", "Ensure LDP authentication is set to AES-CMAC", "medium",
          _when(r"^set protocols ldp ", _has("JUNOS_PROTOCOLS", r"aes-128-cmac-96")),
          _show("JUNOS_PROTOCOLS"),
          "set protocols ldp interface <interface> authentication-algorithm aes-128-cmac-96",
          ["JUNOS_PROTOCOLS"], level="L2")
    _rule(rules, "4.8.1", "Ensure MSDP authentication is set to MD5", "high",
          _when(r"^set protocols msdp ", _has("JUNOS_PROTOCOLS",
                                              r"^set protocols msdp .*authentication-key")),
          _show("JUNOS_PROTOCOLS"),
          "set protocols msdp peer <peer> authentication-key <key>", ["JUNOS_PROTOCOLS"])
    _rule(rules, "4.9.1", "Ensure Secure Neighbor Discovery is configured", "medium",
          _when(r"neighbor-discovery", _both("JUNOS_PROTOCOLS", r"neighbor-discovery secure",
                                             r"cryptographic-address")),
          _show("JUNOS_PROTOCOLS"),
          "set protocols neighbor-discovery secure interface <interface>", ["JUNOS_PROTOCOLS"],
          level="L2")
    _rule(rules, "4.10.1", "Ensure ICMP Router Discovery is disabled", "medium",
          _no("JUNOS_PROTOCOLS", r"^set protocols router-discovery"), _show("JUNOS_PROTOCOLS"),
          "delete protocols router-discovery", ["JUNOS_PROTOCOLS"])
    _rule(rules, "4.11.1", "Ensure RSVP authentication is set to MD5", "high",
          _when(r"^set protocols rsvp ", _has("JUNOS_PROTOCOLS",
                                              r"^set protocols rsvp .*authentication-key")),
          _show("JUNOS_PROTOCOLS"),
          "set protocols rsvp interface <interface> authentication-key <key>",
          ["JUNOS_PROTOCOLS"])
    _rule(rules, "4.12.1", "Ensure LLDP is Disabled if not Required", "low",
          _manual("JUNOS_PROTOCOLS"), _show("JUNOS_PROTOCOLS"),
          "delete protocols lldp where discovery is not needed.", ["JUNOS_PROTOCOLS"], level="L2",
          manual=True)
    _rule(rules, "4.12.2", "Ensure LLDP-MED is Disabled if not Required", "low",
          _manual("JUNOS_PROTOCOLS"), _show("JUNOS_PROTOCOLS"),
          "delete protocols lldp-med where media discovery is not needed.", ["JUNOS_PROTOCOLS"],
          level="L2", manual=True)

    # 5 SNMP
    _rule(rules, "5.1", "Ensure Common SNMP Community Strings are NOT used", "high",
          _no_common_community, _show("JUNOS_SNMP"),
          "Replace every public, private, admin, monitor and security community with SNMPv3.",
          ["JUNOS_SNMP"])
    _rule(rules, "5.2", "Ensure SNMPv1/2 are set to Read Only", "high", _snmp_read_only,
          _show("JUNOS_SNMP"),
          "Set authorization read-only on every SNMPv1/v2 community.", ["JUNOS_SNMP"])
    _rule(rules, "5.3", "Ensure a client list is set for SNMPv1/v2 communities", "high",
          lambda d: not P.has(d, "JUNOS_SNMP", r"^set snmp community ")
          or P.has(d, "JUNOS_SNMP", r"client-list-name|^set snmp community \S+ clients"),
          _show("JUNOS_SNMP"),
          "set snmp community <name> clients <prefix>; use a client list for many prefixes.",
          ["JUNOS_SNMP"])
    _rule(rules, "5.4", "Ensure \"Default Restrict\" is set in all client lists", "high",
          lambda d: not P.has(d, "JUNOS_SNMP", r"^set snmp client-list ")
          or P.has(d, "JUNOS_SNMP", r"^set snmp client-list \S+ .*\bdefault\s+restrict\b"),
          _show("JUNOS_SNMP"),
          "set snmp client-list <name> default restrict", ["JUNOS_SNMP"])
    _rule(rules, "5.5", "Ensure SNMP Write Access is not set", "high",
          _no("JUNOS_SNMP", r"read-write|write-view"), _show("JUNOS_SNMP"),
          "Remove every read-write authorization and write-view.", ["JUNOS_SNMP"], level="L2")
    _rule(rules, "5.6", "Ensure AES128 is set for all SNMPv3 users", "medium",
          lambda d: not P.has(d, "JUNOS_SNMP", r"v3 usm local-engine user ")
          or P.has(d, "JUNOS_SNMP", r"privacy-aes128"), _show("JUNOS_SNMP"),
          "set snmp v3 usm local-engine user <user> privacy-aes128 privacy-password <key>",
          ["JUNOS_SNMP"], level="L2")
    _rule(rules, "5.7", "Ensure SHA1 is set for SNMPv3 authentication", "medium",
          lambda d: not P.has(d, "JUNOS_SNMP", r"v3 usm local-engine user ")
          or P.has(d, "JUNOS_SNMP", r"authentication-sha"), _show("JUNOS_SNMP"),
          "set snmp v3 usm local-engine user <user> authentication-sha authentication-password "
          "<key>", ["JUNOS_SNMP"], level="L2")
    _rule(rules, "5.8", "Ensure interface restrictions are set for SNMP", "high",
          _has("JUNOS_SNMP", r"^set snmp interface "), _show("JUNOS_SNMP"),
          "set snmp interface <management-interface>", ["JUNOS_SNMP"])
    _rule(rules, "5.9", "Ensure SNMP is set to OOB management only", "medium", _snmp_oob,
          _show("JUNOS_SNMP"),
          "Bind SNMP to the out-of-band management interface only.", ["JUNOS_SNMP"], level="L2")

    # 6.1 accounting
    _rule(rules, "6.1.1", "Ensure Accounting Destination is configured", "high",
          _has("JUNOS_ACCOUNTING", r"^set system accounting destination \S+ server \S+"),
          _show("JUNOS_ACCOUNTING"),
          "set system accounting destination <name> server <address>", ["JUNOS_ACCOUNTING"])
    _rule(rules, "6.1.2", "Ensure Accounting of Logins", "high",
          _has("JUNOS_ACCOUNTING", r"events login"), _show("JUNOS_ACCOUNTING"),
          "set system accounting events login", ["JUNOS_ACCOUNTING"])
    _rule(rules, "6.1.3", "Ensure Accounting of Configuration Changes", "high",
          _has("JUNOS_ACCOUNTING", r"events change-log"), _show("JUNOS_ACCOUNTING"),
          "set system accounting events change-log", ["JUNOS_ACCOUNTING"])
    _rule(rules, "6.1.4", "Recommend Accounting of Interactive Commands (where External AAA is "
                          "used)", "medium", _has("JUNOS_ACCOUNTING", r"events interactive-commands"),
          _show("JUNOS_ACCOUNTING"),
          "set system accounting events interactive-commands", ["JUNOS_ACCOUNTING"], level="L2")

    # 6.2 archival
    _rule(rules, "6.2.1", "Ensure Archive on Commit", "medium",
          _has("JUNOS_ARCHIVAL", r"transfer-on-commit"), _show("JUNOS_ARCHIVAL"),
          "set system archival configuration transfer-on-commit", ["JUNOS_ARCHIVAL"], level="L2")
    _rule(rules, "6.2.2", "Ensure at least one SCP Archive Site is configured", "medium",
          _has("JUNOS_ARCHIVAL", r"archive-sites \"?scp://"), _show("JUNOS_ARCHIVAL"),
          "set system archival configuration archive-sites \"scp://<user>@<host>/<path>\"",
          ["JUNOS_ARCHIVAL"], level="L2")
    _rule(rules, "6.2.3", "Ensure NO Plain Text Archive Sites are configured", "high",
          _no("JUNOS_ARCHIVAL", r"archive-sites \"?(ftp|file|tftp|http)://"),
          _show("JUNOS_ARCHIVAL"),
          "Remove every ftp, file, tftp and http archive site.", ["JUNOS_ARCHIVAL"])

    # 6.3 authentication order
    _rule(rules, "6.3.1", "Ensure external AAA is used", "high",
          _has("JUNOS_SYSTEM", r"^set system authentication-order .*(radius|tacplus)"),
          _show("JUNOS_SYSTEM"),
          "set system authentication-order [ radius password ] (or tacplus)", ["JUNOS_SYSTEM"])
    _rule(rules, "6.3.2", "Ensure Local Accounts can ONLY be used during loss of external AAA",
          "high", _password_last, _show("JUNOS_SYSTEM"),
          "Keep password last in the authentication order: [ radius tacplus password ].",
          ["JUNOS_SYSTEM"])

    # 6.4 diagnostic ports
    _rule(rules, "6.4.1", "Ensure Authentication is configured for Diagnostic Ports", "high",
          _has("JUNOS_SYSTEM", r"diag-port-authentication"), _show("JUNOS_SYSTEM"),
          "set system diag-port-authentication encrypted-password \"<hash>\"", ["JUNOS_SYSTEM"])
    _rule(rules, "6.4.2", "Ensure Diagnostic Port Authentication uses a complex password", "medium",
          _manual("JUNOS_SYSTEM"), _show("JUNOS_SYSTEM"),
          "Confirm the diagnostic port password meets the complexity policy.",
          ["JUNOS_SYSTEM"], manual=True)

    # 6.5 internet options
    _rule(rules, "6.5.1", "Ensure ICMPv4 rate-limit is Set", "medium",
          _has("JUNOS_INTERNET", r"icmpv4-rate-limit"), _show("JUNOS_INTERNET"),
          "set system internet-options icmpv4-rate-limit packet-rate 20 bucket-size 5",
          ["JUNOS_INTERNET"], level="L2")
    _rule(rules, "6.5.2", "Ensure ICMPv6 rate-limit is Set", "medium",
          _has("JUNOS_INTERNET", r"icmpv6-rate-limit"), _show("JUNOS_INTERNET"),
          "set system internet-options icmpv6-rate-limit packet-rate 20 bucket-size 5",
          ["JUNOS_INTERNET"], level="L2")
    _rule(rules, "6.5.3", "Ensure ICMP Source-Quench is Set to Disabled", "high",
          _has("JUNOS_INTERNET", r"no-ip-source-quench"), _show("JUNOS_INTERNET"),
          "set system internet-options no-ip-source-quench", ["JUNOS_INTERNET"])
    _rule(rules, "6.5.4", "Ensure TCP SYN/FIN is Set to Drop", "high",
          _has("JUNOS_INTERNET", r"tcp-drop-synfin-set"), _show("JUNOS_INTERNET"),
          "set system internet-options tcp-drop-synfin-set", ["JUNOS_INTERNET"])
    _rule(rules, "6.5.5", "Ensure TCP RST is Set to Disabled", "high",
          _has("JUNOS_INTERNET", r"no-tcp-reset"), _show("JUNOS_INTERNET"),
          "set system internet-options no-tcp-reset drop-all-tcp", ["JUNOS_INTERNET"])

    # 6.6 login
    _rule(rules, "6.6.1.1", "Ensure Max 3 Failed Login Attempts", "high",
          lambda d: _at_most(d, "JUNOS_LOGIN", r"tries-before-disconnect (\d+)", 3),
          _show("JUNOS_LOGIN"),
          "set system login retry-options tries-before-disconnect 3", ["JUNOS_LOGIN"])
    _rule(rules, "6.6.1.2", "Ensure Max Login Backoff Threshold of 2", "high",
          lambda d: _at_most(d, "JUNOS_LOGIN", r"backoff-threshold (\d+)", 2), _show("JUNOS_LOGIN"),
          "set system login retry-options backoff-threshold 2", ["JUNOS_LOGIN"])
    _rule(rules, "6.6.1.3", "Ensure Minimum Backoff Factor of 5", "high",
          lambda d: _at_least(d, "JUNOS_LOGIN", r"backoff-factor (\d+)", 5), _show("JUNOS_LOGIN"),
          "set system login retry-options backoff-factor 5", ["JUNOS_LOGIN"])
    _rule(rules, "6.6.1.4", "Ensure Minimum Session Time of at least 20 seconds", "high",
          lambda d: _at_least(d, "JUNOS_LOGIN", r"minimum-time (\d+)", 20), _show("JUNOS_LOGIN"),
          "set system login retry-options minimum-time 20", ["JUNOS_LOGIN"])
    _rule(rules, "6.6.1.5", "Ensure Lockout-period is set to at least 30 minutes", "high",
          lambda d: _at_least(d, "JUNOS_LOGIN", r"lockout-period (\d+)", 30), _show("JUNOS_LOGIN"),
          "set system login retry-options lockout-period 30", ["JUNOS_LOGIN"])
    _rule(rules, "6.6.2", "Ensure Login Class is set for all Users Accounts", "high",
          _every_user_has_class, _show("JUNOS_LOGIN"),
          "set system login user <user> class <class>", ["JUNOS_LOGIN"])
    _rule(rules, "6.6.3", "Ensure Idle Timeout is set for all Login Classes", "high",
          _every_class_times_out, _show("JUNOS_LOGIN"),
          "set system login class <class> idle-timeout 15", ["JUNOS_LOGIN"])
    _rule(rules, "6.6.4", "Ensure Custom Login Classes have Permissions Defined", "high",
          _every_class_has_permissions, _show("JUNOS_LOGIN"),
          "set system login class <class> permissions [ view ]", ["JUNOS_LOGIN"])
    _rule(rules, "6.6.5", "Ensure all Custom Login Classes Forbid Shell Access", "high",
          _every_class_denies_shell, _show("JUNOS_LOGIN"),
          "set system login class <class> deny-commands \"start shell\"", ["JUNOS_LOGIN"])
    _rule(rules, "6.6.6", "Ensure Predefined Login Classes are not used", "high",
          _no_predefined_class, _show("JUNOS_LOGIN"),
          "Give every user a custom class instead of superuser, operator or read-only.",
          ["JUNOS_LOGIN"])
    _rule(rules, "6.6.7", "Ensure Remote Login Class for Authorization through External AAA",
          "medium", _remote_class, _show("JUNOS_LOGIN"),
          "Create a class for remote AAA users and assign every remote user to it.",
          ["JUNOS_LOGIN"], level="L2")
    _rule(rules, "6.6.8", "Ensure login message is set", "low",
          _has("JUNOS_LOGIN", r"^set system login message"), _show("JUNOS_LOGIN"),
          "set system login message \"Authorized access only. All activity is logged.\"",
          ["JUNOS_LOGIN"])
    _rule(rules, "6.6.9", "Ensure local passwords require multiple character sets", "high",
          _has("JUNOS_LOGIN", r"password change-type character-sets"), _show("JUNOS_LOGIN"),
          "set system login password change-type character-sets", ["JUNOS_LOGIN"])
    _rule(rules, "6.6.10", "Ensure at least 4 set changes in local passwords", "high",
          lambda d: _at_least(d, "JUNOS_LOGIN", r"minimum-changes (\d+)", 4), _show("JUNOS_LOGIN"),
          "set system login password minimum-changes 4", ["JUNOS_LOGIN"])
    _rule(rules, "6.6.11", "Ensure local passwords are at least 10 characters", "high",
          lambda d: _at_least(d, "JUNOS_LOGIN", r"minimum-length (\d+)", 10), _show("JUNOS_LOGIN"),
          "set system login password minimum-length 10", ["JUNOS_LOGIN"])
    _rule(rules, "6.6.12", "Ensure SHA512 is used to hash local passwords", "high",
          _has("JUNOS_LOGIN", r"password format sha512"), _show("JUNOS_LOGIN"),
          "set system login password format sha512", ["JUNOS_LOGIN"])
    _rule(rules, "6.6.13", "Ensure SSH Key Authentication is not set for User Logins", "high",
          _no("JUNOS_LOGIN", r"^set system login user \S+ authentication (ssh-rsa|ssh-dsa|"
                             r"ssh-ed25519)"), _show("JUNOS_LOGIN"),
          "Remove ssh-rsa, ssh-dsa and ssh-ed25519 from every local user.", ["JUNOS_LOGIN"])
    _rule(rules, "6.6.14", "Ensure Multi-Factor is used with External AAA", "high",
          _manual("JUNOS_LOGIN"), _show("JUNOS_LOGIN"),
          "Require a second factor through the external AAA server.", ["JUNOS_LOGIN"], level="L2",
          manual=True)

    # 6.7 NTP
    _rule(rules, "6.7.1", "Ensure External NTP Servers are set", "high",
          lambda d: bool(_ntp_servers(d)), _show("JUNOS_NTP"),
          "set system ntp server <address>", ["JUNOS_NTP"])
    _rule(rules, "6.7.2", "Ensure Multiple External NTP Servers are set", "medium",
          lambda d: len(_ntp_servers(d)) >= 2, _show("JUNOS_NTP"),
          "Configure at least two NTP servers.", ["JUNOS_NTP"], level="L2")
    _rule(rules, "6.7.3", "Ensure NTP Boot-Server is set", "medium",
          _has("JUNOS_NTP", r"^set system ntp boot-server"), _show("JUNOS_NTP"),
          "set system ntp boot-server <address>", ["JUNOS_NTP"], level="L2")
    _rule(rules, "6.7.4", "Ensure NTP uses version 4", "high",
          _no("JUNOS_NTP", r"^set system ntp server \S+ .*\bversion [1-3]\b"), _show("JUNOS_NTP"),
          "Remove every version 1-3 directive so the default of version 4 applies.",
          ["JUNOS_NTP"])
    _rule(rules, "6.7.5", "Ensure Authentication Keys are used for all NTP Servers", "medium",
          _every_ntp_server_has_key, _show("JUNOS_NTP"),
          "set system ntp server <address> key <id>", ["JUNOS_NTP"], level="L2")
    _rule(rules, "6.7.6", "Ensure Different Authentication Keys for each NTP Server", "medium",
          _distinct_ntp_keys, _show("JUNOS_NTP"),
          "Give every NTP server its own key ID.", ["JUNOS_NTP"], level="L2")
    _rule(rules, "6.7.7", "Ensure Strong Authentication Methods are used for NTP Authentication",
          "medium",
          _has("JUNOS_NTP", r"authentication-key \d+ type (sha1|sha256|hmac-sha2)"),
          _show("JUNOS_NTP"),
          "set system ntp authentication-key <id> type sha1 value <key>", ["JUNOS_NTP"], level="L2")

    # 6.8 external AAA servers
    _rule(rules, "6.8.1", "Ensure External AAA Server is set", "high",
          lambda d: bool(P.text(d, "JUNOS_RADIUS").strip() not in ("", "(no output)")
                         or P.text(d, "JUNOS_TACPLUS").strip() not in ("", "(no output)")),
          lambda d: (P.text(d, "JUNOS_RADIUS") + P.text(d, "JUNOS_TACPLUS")).strip()[:240],
          "set system radius-server <address> secret <key>", ["JUNOS_RADIUS", "JUNOS_TACPLUS"])
    _rule(rules, "6.8.2", "Ensure Share-Secret is set for External AAA Servers", "high",
          lambda d: P.has(d, "JUNOS_RADIUS", r"^set system (radius|tacplus)-server \S+ .*secret")
          or P.has(d, "JUNOS_TACPLUS", r"^set system tacplus-server \S+ .*secret"),
          lambda d: (P.text(d, "JUNOS_RADIUS") + P.text(d, "JUNOS_TACPLUS")).strip()[:240],
          "set system radius-server <address> secret <key>", ["JUNOS_RADIUS", "JUNOS_TACPLUS"])
    _rule(rules, "6.8.3", "Ensure a Different Shared Secret is Set for each External AAA Server",
          "high", _manual("JUNOS_RADIUS"),
          lambda d: (P.text(d, "JUNOS_RADIUS") + P.text(d, "JUNOS_TACPLUS")).strip()[:240],
          "Give every external AAA server its own shared secret.", ["JUNOS_RADIUS", "JUNOS_TACPLUS"],
          manual=True)
    _rule(rules, "6.8.4", "Ensure MS-CHAPv2 RADIUS Authentication", "high",
          _has("JUNOS_RADIUS", r"^set system radius-options password-protocol mschap-v2"),
          _show("JUNOS_RADIUS"),
          "set system radius-options password-protocol mschap-v2", ["JUNOS_RADIUS"])
    _rule(rules, "6.8.5", "Ensure Source-Address is set for External AAA Servers", "high",
          lambda d: P.has(d, "JUNOS_RADIUS", r"^set system (radius|tacplus)-server \S+ .*"
                                                r"source-address")
          or P.has(d, "JUNOS_TACPLUS", r"source-address"),
          lambda d: (P.text(d, "JUNOS_RADIUS") + P.text(d, "JUNOS_TACPLUS")).strip()[:240],
          "set system radius-server <address> source-address <address>",
          ["JUNOS_RADIUS", "JUNOS_TACPLUS"])

    # 6.9 root
    _rule(rules, "6.9.1", "Ensure a complex Root Password is Set", "high",
          _has("JUNOS_ROOT", r"encrypted-password"), _show("JUNOS_ROOT"),
          "set system root-authentication encrypted-password \"<hash>\"", ["JUNOS_ROOT"])
    _rule(rules, "6.9.2", "Ensure Root Password is Unique", "medium", _manual("JUNOS_ROOT"),
          _show("JUNOS_ROOT"),
          "Use a root password that is not used anywhere else.", ["JUNOS_ROOT"], manual=True)
    _rule(rules, "6.9.3", "Ensure SSH Key Authentication is not set for Root Login", "high",
          _no("JUNOS_ROOT", r"ssh-(rsa|dsa|ed25519)"), _show("JUNOS_ROOT"),
          "Remove every SSH key from root-authentication.", ["JUNOS_ROOT"])

    # 6.10 services
    _rule(rules, "6.10.1.1", "Ensure SSH Service is Configured if Remote CLI is Required", "low",
          _manual("JUNOS_SERVICES"), _show("JUNOS_SERVICES"),
          "Confirm whether remote CLI is required and that SSH is the only method.",
          ["JUNOS_SERVICES"], manual=True)
    _rule(rules, "6.10.1.2", "Ensure SSH is Restricted to Version 2", "high",
          lambda d: all(v == "v2" for v in _list_tokens(P.text(d, "JUNOS_SERVICES"), "ssh protocol-version")),
          _show("JUNOS_SERVICES"),
          "set system services ssh protocol-version v2", ["JUNOS_SERVICES"])
    _rule(rules, "6.10.1.3", "Ensure SSH Connection Limit is Set", "high",
          lambda d: _at_most(d, "JUNOS_SERVICES", r"^set system services ssh connection-limit ([1-9]\d*)$", 10),
          _show("JUNOS_SERVICES"),
          "set system services ssh connection-limit 10", ["JUNOS_SERVICES"])
    _rule(rules, "6.10.1.4", "Ensure SSH Rate Limit is Configured", "high",
          lambda d: _at_most(d, "JUNOS_SERVICES", r"^set system services ssh rate-limit ([1-9]\d*)$", 4), _show("JUNOS_SERVICES"),
          "set system services ssh rate-limit 4", ["JUNOS_SERVICES"])
    _rule(rules, "6.10.1.5", "Ensure Remote Root-Login is denied via SSH", "high",
          _has("JUNOS_SERVICES", r"^set system services ssh .*root-login deny"),
          _show("JUNOS_SERVICES"),
          "set system services ssh root-login deny", ["JUNOS_SERVICES"])
    _rule(rules, "6.10.1.6", "Ensure Strong Ciphers are set for SSH", "high",
          lambda d: P.has(d, "JUNOS_SERVICES", r"^set system services ssh .*\bciphers\b")
          and not any(weak in P.text(d, "JUNOS_SERVICES") for weak in WEAK_CIPHERS),
          _show("JUNOS_SERVICES"),
          "set system services ssh ciphers [ aes256-ctr aes192-ctr aes128-ctr ]",
          ["JUNOS_SERVICES"])
    _rule(rules, "6.10.1.7", "Ensure Only Suite B Ciphers are set for SSH", "medium",
          lambda d: (lambda tokens: bool(tokens) and all(
              token in ("aes128-gcm@openssh.com", "aes256-gcm@openssh.com") for token in tokens))(
              _list_tokens(P.text(d, "JUNOS_SERVICES"), "ssh ciphers")),
          _show("JUNOS_SERVICES"),
          "set system services ssh ciphers [ aes128-gcm@openssh.com aes256-gcm@openssh.com ]",
          ["JUNOS_SERVICES"], level="L2")
    _rule(rules, "6.10.1.8", "Ensure Strong MACs are set for SSH", "high",
          lambda d: P.has(d, "JUNOS_SERVICES", r"^set system services ssh .*\bmacs\b")
          and not any(weak in P.text(d, "JUNOS_SERVICES") for weak in WEAK_MACS),
          _show("JUNOS_SERVICES"),
          "set system services ssh macs [ hmac-sha2-256 hmac-sha2-512 ]", ["JUNOS_SERVICES"])
    _rule(rules, "6.10.1.9", "Ensure Strong Key Exchange Methods are set for SSH", "high",
          lambda d: P.has(d, "JUNOS_SERVICES", r"^set system services ssh .*key-exchange")
          and not any(weak in P.text(d, "JUNOS_SERVICES") for weak in WEAK_KEX),
          _show("JUNOS_SERVICES"),
          "set system services ssh key-exchange [ ecdh-sha2-nistp256 ecdh-sha2-nistp384 "
          "ecdh-sha2-nistp521 diffie-hellman-group14-sha256 ]", ["JUNOS_SERVICES"])
    _rule(rules, "6.10.1.10", "Ensure Only Suite B Key Exchange Methods are set for SSH", "medium",
          lambda d: (lambda tokens: bool(tokens) and all(
              token in ("ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521")
              for token in tokens))(_list_tokens(P.text(d, "JUNOS_SERVICES"), "key-exchange")),
          _show("JUNOS_SERVICES"),
          "set system services ssh key-exchange [ ecdh-sha2-nistp256 ecdh-sha2-nistp384 "
          "ecdh-sha2-nistp521 ]", ["JUNOS_SERVICES"], level="L2")
    _rule(rules, "6.10.1.11", "Ensure Strong Key Signing Algorithms are set for SSH", "high",
          lambda d: P.has(d, "JUNOS_SERVICES", r"hostkey-algorithm no-ssh-dss"),
          _show("JUNOS_SERVICES"),
          "set system services ssh hostkey-algorithm no-ssh-dss", ["JUNOS_SERVICES"])
    _rule(rules, "6.10.1.12", "Ensure Only Suite B Based Key Signing Algorithms are set for SSH",
          "medium",
          lambda d: all(P.has(d, "JUNOS_SERVICES", rf"hostkey-algorithm no-{alg}")
                        for alg in ("ssh-dss", "ssh-rsa", "ssh-ed25519")),
          _show("JUNOS_SERVICES"),
          "set system services ssh hostkey-algorithm no-ssh-dss; no-ssh-rsa; no-ssh-ed25519; "
          "and enable ecdsa-sha2-nistp256.", ["JUNOS_SERVICES"], level="L2")
    _rule(rules, "6.10.1.13", "Ensure SSH Key Authentication is Disabled", "medium",
          _manual("JUNOS_SERVICES"), _show("JUNOS_SERVICES"),
          "Disable key-based login where the policy requires password plus MFA.",
          ["JUNOS_SERVICES"], level="L2", manual=True)

    _rule(rules, "6.10.2.1", "Ensure Web-Management is not Set to HTTP", "high",
          _no("JUNOS_SERVICES", r"^set system services web-management http\b"),
          _show("JUNOS_SERVICES"),
          "delete system services web-management http", ["JUNOS_SERVICES"])
    _rule(rules, "6.10.2.2", "Ensure Web-Management is Set to use HTTPS", "high",
          _has("JUNOS_SERVICES", r"^set system services web-management https"),
          _show("JUNOS_SERVICES"),
          "set system services web-management https system-generated-certificate",
          ["JUNOS_SERVICES"])
    _rule(rules, "6.10.2.3", "Ensure Web-Management is Set to use PKI Certificate for HTTPS",
          "medium",
          _has("JUNOS_SERVICES", r"^set system services web-management https pki-local-certificate"),
          _show("JUNOS_SERVICES"),
          "set system services web-management https pki-local-certificate <certificate>",
          ["JUNOS_SERVICES"], level="L2")
    _rule(rules, "6.10.2.4", "Ensure Idle Timeout is Set for Web-Management", "high",
          _has("JUNOS_SERVICES", r"^set system services web-management .*idle-timeout"),
          _show("JUNOS_SERVICES"),
          "set system services web-management https ... idle-timeout 10", ["JUNOS_SERVICES"])
    _rule(rules, "6.10.2.5", "Ensure Session Limited is Set for Web-Management", "high",
          _has("JUNOS_SERVICES", r"^set system services web-management .*session-limit"),
          _show("JUNOS_SERVICES"),
          "set system services web-management https ... session-limit 5", ["JUNOS_SERVICES"])
    _rule(rules, "6.10.2.6", "Ensure Web-Management Interface Restriction is Set", "high",
          _has("JUNOS_SERVICES", r"^set system services web-management .*interface"),
          _show("JUNOS_SERVICES"),
          "set system services web-management https ... interface <management-interface>",
          ["JUNOS_SERVICES"])
    _rule(rules, "6.10.2.7", "Ensure Web-Management Interface Restriction is set to OOB "
                             "Management", "medium", _web_oob, _show("JUNOS_SERVICES"),
          "Restrict web-management to fxp0/em0/me0 only.", ["JUNOS_SERVICES"], level="L2")

    _rule(rules, "6.10.3.1", "Ensure XNM-Clear-Text Service is Not Set", "high",
          _no("JUNOS_SERVICES", r"^set system services xnm-clear-text"), _show("JUNOS_SERVICES"),
          "delete system services xnm-clear-text", ["JUNOS_SERVICES"])
    _rule(rules, "6.10.3.2", "Ensure XNM-SSL Connection Limit is Set", "medium",
          _has("JUNOS_SERVICES", r"^set system services xnm-ssl .*connection-limit"),
          _show("JUNOS_SERVICES"),
          "set system services xnm-ssl connection-limit 5", ["JUNOS_SERVICES"], level="L2")
    _rule(rules, "6.10.3.3", "Ensure XNM-SSL Rate Limit is Set", "medium",
          _has("JUNOS_SERVICES", r"^set system services xnm-ssl .*rate-limit"),
          _show("JUNOS_SERVICES"),
          "set system services xnm-ssl rate-limit 10", ["JUNOS_SERVICES"], level="L2")
    _rule(rules, "6.10.3.4", "Ensure XNM-SSL SSLv3 Support is Not Set", "high",
          _no("JUNOS_SERVICES", r"sslv3"), _show("JUNOS_SERVICES"),
          "delete system services xnm-ssl sslv3-support", ["JUNOS_SERVICES"])

    _rule(rules, "6.10.4.1", "Ensure NETCONF Rate Limit is Set", "high",
          _has("JUNOS_SERVICES", r"^set system services netconf .*rate-limit"),
          _show("JUNOS_SERVICES"),
          "set system services netconf rate-limit 10", ["JUNOS_SERVICES"])
    _rule(rules, "6.10.4.2", "Ensure NETCONF Connection Limit is Set", "high",
          _has("JUNOS_SERVICES", r"^set system services netconf .*connection-limit"),
          _show("JUNOS_SERVICES"),
          "set system services netconf connection-limit 5", ["JUNOS_SERVICES"])

    _rule(rules, "6.10.5.1", "Ensure REST is Not Set to HTTP", "high",
          _no("JUNOS_SERVICES", r"^set system services rest http\b"), _show("JUNOS_SERVICES"),
          "delete system services rest http", ["JUNOS_SERVICES"])
    _rule(rules, "6.10.5.2", "Ensure REST is Set to HTTPS", "high",
          _has("JUNOS_SERVICES", r"^set system services rest https"), _show("JUNOS_SERVICES"),
          "set system services rest https server-certificate <certificate>", ["JUNOS_SERVICES"])
    _rule(rules, "6.10.5.3", "Ensure REST is Set to use PKI Certificate for HTTPS", "medium",
          _has("JUNOS_SERVICES", r"^set system services rest https server-certificate"),
          _show("JUNOS_SERVICES"),
          "set system services rest https server-certificate <certificate>", ["JUNOS_SERVICES"],
          level="L2")
    _rule(rules, "6.10.5.4", "Ensure REST HTTPS is Set to use Mutual Authentication", "medium",
          _has("JUNOS_SERVICES", r"^set system services rest https .*mutual-authentication"),
          _show("JUNOS_SERVICES"),
          "set system services rest https mutual-authentication <ca-profile>", ["JUNOS_SERVICES"],
          level="L2")
    _rule(rules, "6.10.5.5", "Ensure REST HTTPS Cipher List is Set", "high",
          _has("JUNOS_SERVICES", r"^set system services rest https .*cipher-list"),
          _show("JUNOS_SERVICES"),
          "set system services rest https cipher-list [ rsa-with-aes-128-cbc-SHA256 ... ]",
          ["JUNOS_SERVICES"])
    _rule(rules, "6.10.5.6", "Ensure REST HTTPS Cipher List is Set to Suite B Only", "medium",
          lambda d: (lambda tokens: bool(tokens) and all(
              "aes-128-gcm" in token or "aes-256-gcm" in token for token in tokens))(
              _list_tokens(P.text(d, "JUNOS_SERVICES"), "cipher-list")),
          _show("JUNOS_SERVICES"),
          "Restrict the REST cipher list to the Suite B set.", ["JUNOS_SERVICES"], level="L2")
    _rule(rules, "6.10.5.7", "Ensure REST API Explorer is Not Set", "high",
          _no("JUNOS_SERVICES", r"api-explorer"), _show("JUNOS_SERVICES"),
          "delete system services rest api-explorer", ["JUNOS_SERVICES"])
    _rule(rules, "6.10.5.8", "Ensure REST Allowed Sources is Set", "high",
          _has("JUNOS_SERVICES", r"^set system services rest control allowed-sources \S+"),
          _show("JUNOS_SERVICES"),
          "set system services rest control allowed-sources <management-prefix>", ["JUNOS_SERVICES"])
    _rule(rules, "6.10.5.9", "Ensure REST Connection Limit is Set", "high",
          _has("JUNOS_SERVICES", r"^set system services rest .*connection-limit"),
          _show("JUNOS_SERVICES"),
          "set system services rest connection-limit 5", ["JUNOS_SERVICES"])
    _rule(rules, "6.10.5.10", "Ensure REST Service Address is Set", "high", lambda d: bool(_rest_addresses(d)),
          _show("JUNOS_SERVICES"),
          "Bind REST to the management address.", ["JUNOS_SERVICES"])
    _rule(rules, "6.10.5.11", "Ensure REST Service Address is Set to OOB Management Only",
          "medium", _rest_oob, _show("JUNOS_SERVICES"),
          "Bind REST to the out-of-band management address only.",
          ["JUNOS_SERVICES", "JUNOS_INTERFACES"], level="L2")

    _rule(rules, "6.10.6", "Ensure Telnet is Not Set", "high",
          _no("JUNOS_SERVICES", r"^set system services telnet"), _show("JUNOS_SERVICES"),
          "delete system services telnet", ["JUNOS_SERVICES"])
    _rule(rules, "6.10.7", "Ensure Reverse Telnet is Not Set", "high",
          _no("JUNOS_SERVICES", r"reverse-telnet"), _show("JUNOS_SERVICES"),
          "delete system services reverse-telnet", ["JUNOS_SERVICES"])
    _rule(rules, "6.10.8", "Ensure FTP Service is Not Set", "high",
          _no("JUNOS_SERVICES", r"^set system services ftp"), _show("JUNOS_SERVICES"),
          "delete system services ftp", ["JUNOS_SERVICES"])
    _rule(rules, "6.10.9", "Ensure Finger Service is Not Set", "high",
          _no("JUNOS_SERVICES", r"^set system services finger"), _show("JUNOS_SERVICES"),
          "delete system services finger", ["JUNOS_SERVICES"])
    _rule(rules, "6.10.10", "Ensure Unused DHCP Service is Not Set", "high",
          _no("JUNOS_SERVICES", r"^set system services dhcp\b"), _show("JUNOS_SERVICES"),
          "delete system services dhcp where the device is not a DHCP server.",
          ["JUNOS_SERVICES"])

    # 6.11 ports
    _rule(rules, "6.11.1", "Ensure Auxiliary Port is Set to Disabled", "high",
          _has("JUNOS_PORTS", r"^set system ports auxiliary disabl"), _show("JUNOS_PORTS"),
          "set system ports auxiliary disable", ["JUNOS_PORTS"])
    _rule(rules, "6.11.2", "Ensure Auxiliary Port is Set as Insecure If Used", "medium",
          _has("JUNOS_PORTS", r"^set system ports auxiliary (disabl|insecure)"), _show("JUNOS_PORTS"),
          "set system ports auxiliary insecure", ["JUNOS_PORTS"], level="L2")
    _rule(rules, "6.11.3", "Ensure Console Port is Set to Disabled", "medium",
          _has("JUNOS_PORTS", r"^set system ports console disabl"), _show("JUNOS_PORTS"),
          "set system ports console disabled", ["JUNOS_PORTS"], level="L2")
    _rule(rules, "6.11.4", "Ensure Console Port is Set as Insecure", "medium",
          _has("JUNOS_PORTS", r"^set system ports console (disabl|insecure)"), _show("JUNOS_PORTS"),
          "set system ports console insecure", ["JUNOS_PORTS"], level="L2")
    _rule(rules, "6.11.5", "Ensure Log-out-on-disconnect is Set for Console", "high",
          _has("JUNOS_PORTS", r"log-out-on-disconnect"), _show("JUNOS_PORTS"),
          "set system ports console log-out-on-disconnect", ["JUNOS_PORTS"])

    # 6.12 logging
    _rule(rules, "6.12.1", "Ensure External SYSLOG Host is Set with Any Facility and "
                           "Informational Severity", "high",
          _has("JUNOS_SYSLOG", r"^set system syslog host \S+ any informational"),
          _show("JUNOS_SYSLOG"),
          "set system syslog host <address> any informational", ["JUNOS_SYSLOG"])
    _rule(rules, "6.12.2", "Ensure At Least 2 External SYSLOG Hosts are Set with Any/Info",
          "medium",
          lambda d: P.count(d, "JUNOS_SYSLOG", r"^set system syslog host \S+ any informational") >= 2,
          _show("JUNOS_SYSLOG"),
          "Configure at least two syslog hosts with any informational.", ["JUNOS_SYSLOG"],
          level="L2")
    _rule(rules, "6.12.3", "Ensure Local Logging is Set for Firewall Events", "high",
          _has("JUNOS_SYSLOG", r"^set system syslog file \S+ firewall any"), _show("JUNOS_SYSLOG"),
          "set system syslog file <file> firewall any", ["JUNOS_SYSLOG"])
    _rule(rules, "6.12.4", "Ensure Local Logging is Set for Authentication and Authorization "
                           "Events", "high",
          _has("JUNOS_SYSLOG", r"^set system syslog file \S+ authorization any"),
          _show("JUNOS_SYSLOG"),
          "set system syslog file <file> authorization any", ["JUNOS_SYSLOG"])
    _rule(rules, "6.12.5", "Ensure Local Logging is Set for Interactive-Commands", "high",
          _has("JUNOS_SYSLOG", r"^set system syslog file \S+ interactive-commands any"),
          _show("JUNOS_SYSLOG"),
          "set system syslog file <file> interactive-commands any", ["JUNOS_SYSLOG"])
    _rule(rules, "6.12.6", "Ensure Local Logging is Set to Messages File", "high",
          _has("JUNOS_SYSLOG", r"^set system syslog file messages any any"), _show("JUNOS_SYSLOG"),
          "set system syslog file messages any any", ["JUNOS_SYSLOG"])

    # 6.13-6.23 system hardening
    _rule(rules, "6.13", "Ensure Autoinstallation is Set to Disabled", "high",
          _no("JUNOS_SYSTEM", r"^set system autoinstallation"), _show("JUNOS_SYSTEM"),
          "delete system autoinstallation", ["JUNOS_SYSTEM"])
    _rule(rules, "6.14", "Ensure Configuration File Encryption is Set", "medium",
          lambda d: bool(re.search(r"encrypt-configuration-files", P.text(d, "JUNOS_SYSTEM"))),
          lambda d: ("system encrypt-configuration-files is set"
                     if re.search(r"encrypt-configuration-files", P.text(d, "JUNOS_SYSTEM"))
                     else "system encrypt-configuration-files is not set"),
          "request system set-encryption-key (operational mode), then set system encrypt-configuration-files.",
          ["JUNOS_SYSTEM"], level="L2")
    _rule(rules, "6.15", "Ensure Multicast Echo is Set to Disabled", "medium",
          _has("JUNOS_INTERNET", r"no-multicast-echo"), _show("JUNOS_INTERNET"),
          "set system internet-options no-multicast-echo", ["JUNOS_INTERNET"], level="L2")
    _rule(rules, "6.16", "Ensure Ping Record Route is Set to Disabled", "high",
          _has("JUNOS_INTERNET", r"no-ping-record-route"), _show("JUNOS_INTERNET"),
          "set system internet-options no-ping-record-route", ["JUNOS_INTERNET"])
    _rule(rules, "6.17", "Ensure Ping Timestamps are Set to Disabled", "high",
          _has("JUNOS_INTERNET", r"no-ping-time-stamp"), _show("JUNOS_INTERNET"),
          "set system internet-options no-ping-time-stamp", ["JUNOS_INTERNET"])
    _rule(rules, "6.18", "Ensure Time-Zone is Set to UTC", "medium",
          _has("JUNOS_SYSTEM", r"^set system time-zone UTC"), _show("JUNOS_SYSTEM"),
          "set system time-zone UTC", ["JUNOS_SYSTEM"], level="L2")
    _rule(rules, "6.19", "Ensure Hostname is Not Set to Device Make or Model", "low",
          lambda d: not re.search(r"^set system host-name \"?(juniper|mx\d|srx\d|qfx\d|ex\d|acx\d|"
                                  r"ptx\d|m\d|t\d)", P.text(d, "JUNOS_SYSTEM"), re.M | re.I),
          _show("JUNOS_SYSTEM"),
          "set system host-name <a name that describes the role, not the hardware>",
          ["JUNOS_SYSTEM"])
    _rule(rules, "6.20", "Ensure Default Address Selection is Set", "medium",
          _has("JUNOS_SYSTEM", r"default-address-selection"), _show("JUNOS_SYSTEM"),
          "set system default-address-selection", ["JUNOS_SYSTEM"], level="L2")
    _rule(rules, "6.21", "Ensure ICMP Redirects are Disabled for IPv4", "high",
          _has("JUNOS_SYSTEM", r"^set system no-redirects$"), _show("JUNOS_SYSTEM"),
          "set system no-redirects", ["JUNOS_SYSTEM"])
    _rule(rules, "6.22", "Ensure ICMP Redirects are Disabled for IPv6", "high",
          _has("JUNOS_SYSTEM", r"^set system no-redirects-ipv6\b"), _show("JUNOS_SYSTEM"),
          "set system no-redirects-ipv6", ["JUNOS_SYSTEM"])
    _rule(rules, "6.23", "Ensure Password is Set for PIC-Console-Authentication", "medium",
          lambda d: bool(re.search(r"pic-console-authentication", P.text(d, "JUNOS_SYSTEM"))),
          lambda d: ("system pic-console-authentication is set"
                     if re.search(r"pic-console-authentication", P.text(d, "JUNOS_SYSTEM"))
                     else "system pic-console-authentication is not set"),
          "set system pic-console-authentication password <password> where the hardware provides a "
          "PIC console.", ["JUNOS_SYSTEM"])

    return rules


def rules_for(dump: str) -> List[BenchmarkRule]:
    if section_failure(dump, "JUNOS_VERSION") or not _release(dump):
        raise ValueError("Junos could not be queried: no recognizable version output")
    return build_rules()


def all_rules() -> List[BenchmarkRule]:
    return build_rules()


def describe(dump: str) -> str:
    return f"Juniper Junos {_release(dump) or 'unknown'}"
