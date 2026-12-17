"""
Cisco NX-OS audit rules after the CIS Cisco NX-OS Benchmark v1.2.1.

One rule per control, numbered the way the benchmark numbers it: 1.x
authentication, administrative access, banners, local credentials, logging,
time, boot, FIPS and SNMP; 2.x the control plane; 3.x routing, layer-3 and
layer-2 hardening, discovery and fibre channel; 4.x configuration backup.

A rule reads a running-config slice or a show command. A command the device
rejected comes back as a CMD_ERROR section and is reported as not evaluated by
the engine, never as compliant. The benchmark marks 23 controls automated and
38 manual; the manual ones are reported for review with the evidence the audit
collected, exactly as the benchmark asks an auditor to check them by hand.

Two readings are this module's own and are stated where they apply:
  * 1.1.1.1 and 1.1.1.3 say "if applicable". A device that does not use that
    server family at all passes; a device that uses it must have it complete.
  * 1.4.4 gives 20 as the example minimum passphrase length and no floor. This
    check applies 15, the floor this product uses for administrator passwords.
"""

import re
from typing import Callable, List, Tuple

from app.modules.benchmark.rules import BenchmarkRule, FAILURE_PREFIXES, section
from app.modules.netcli import parse as P

BENCHMARK = "CIS Cisco NX-OS Benchmark v1.2.1"
JSON_SECTIONS: frozenset = frozenset()


def _rule(rules: List[BenchmarkRule], sec: str, title: str, severity: str,
          check: Callable[[str], bool], evidence: Callable[[str], str], remediation: str,
          sections: List[str], level: str = "L1", manual: bool = False,
          source: str = "CIS") -> None:
    def unavailable(dump: str):
        for name in sections:
            raw = section(dump, name)
            if not raw or raw == "(empty)" or raw.startswith(FAILURE_PREFIXES):
                return f"{name} missing or collection failed"
        return None

    def checked(dump: str) -> bool:
        # The hardening re-audit also calls check_fn directly.
        return not unavailable(dump) and check(dump)

    rules.append(BenchmarkRule(
        id=f"NXOS-{sec}", section=sec, title=title, severity=severity, level=level,
        check_fn=checked, evidence_fn=evidence, remediation=remediation, description=title,
        manual=manual, data_sections=list(sections), source=source,
        unavailable_fn=unavailable))


def _show(name: str, limit: int = 200) -> Callable[[str], str]:
    def evidence(dump: str) -> str:
        return P.text(dump, name).strip()[:limit] or "(nothing configured)"
    return evidence


# ── release and account helpers ────────────────────────────────────────────

def _release(dump: str) -> str:
    return P.first_value(dump, "NXOS_VERSION", r"system:\s+version\s+(\S+)") or ""


def _version_ok(dump: str) -> bool:
    raw = _release(dump)
    m = re.match(r"(\d+)\.(\d+)", raw)
    return bool(m) and (int(m.group(1)) > 9 or (int(m.group(1)) == 9 and int(m.group(2)) >= 3))


def _feature_on(dump: str, name: str) -> bool:
    return P.has(dump, "NXOS_FEATURES", rf"^\s*feature\s+{re.escape(name)}\s*$")


def _accounts(dump: str) -> List[Tuple[str, str]]:
    """(name, rest-of-line) for every local account."""
    out = []
    for line in P.lines(dump, "NXOS_USERS"):
        m = re.match(r"^username\s+(\S+)\s*(.*)$", line, re.I)
        if m:
            out.append((m.group(1), m.group(2)))
    return out


def _line_block(dump: str, kind: str) -> str:
    text = P.text(dump, "NXOS_LINES")
    m = re.search(rf"^\s*line\s+{kind}\b(.*?)(?=^\s*line\s|\Z)", text, re.M | re.S | re.I)
    return m.group(1) if m else ""


def _timeout_within(block: str, limit: int) -> bool:
    m = re.search(r"^[ \t]+exec-timeout[ \t]+(\d+)(?:[ \t]+(\d+))?[ \t]*$", block, re.M | re.I)
    return bool(m) and 0 < int(m[1]) * 60 + int(m[2] or 0) <= limit * 60


# ── 1.1 authentication ─────────────────────────────────────────────────────

def _server_family_ok(dump: str, family: str) -> bool:
    """"If applicable": unused passes, used must be complete (two or more hosts,
    a server group, and aaa login pointing at that group)."""
    token = r"tacacs\+" if family == "tacacs" else "radius"
    text = P.text(dump, f"NXOS_{family.upper()}")
    hosts = {h.lower() for h in re.findall(rf"^{family}-server[ \t]+host[ \t]+(\S+)", text, re.M | re.I)}
    groups = re.findall(rf"^aaa group server {token}[ \t]+(\S+)[^\n]*\n((?:[ \t]+[^\n]*\n?)*)",
                        text, re.M | re.I)
    aaa = P.text(dump, "NXOS_AAA")
    feature_on = _feature_on(dump, "tacacs+" if family == "tacacs" else family)
    if not hosts and not groups and not feature_on:
        return True
    if family == "tacacs" and not feature_on:
        return False
    for group, block in groups:
        members = {h.lower() for h in re.findall(r"^[ \t]+server[ \t]+(\S+)", block, re.M | re.I)}
        if len(hosts & members) >= 2 and all(
            re.search(rf"^aaa authentication login {line} group {re.escape(group)}(?=\s|$)", aaa, re.M)
            for line in ("default", "console")
        ):
            return True
    return False


def _vty_authentication(dump: str) -> bool:
    """The default login path must name an authentication group, not local-only."""
    return bool(re.search(r"^\s*aaa\s+authentication\s+login\s+default\s+group\s+\S+",
                          P.text(dump, "NXOS_AAA"), re.M | re.I))


def _ssh_keys(dump: str) -> bool:
    accounts = {name for name, _rest in _accounts(dump)}
    keyed = {m[1] for line in P.lines(dump, "NXOS_SSHKEYS")
             if (m := re.match(r"^username\s+(\S+)\s+sshkey\s+\S+", line, re.I))}
    return bool(accounts) and accounts <= keyed


# ── 1.2 administrative access ──────────────────────────────────────────────

def _ssh_login_attempts(dump: str) -> bool:
    m = re.search(r"^\s*ssh\s+login-attempts\s+(\d+)", P.text(dump, "NXOS_SSH"), re.M | re.I)
    return bool(m) and 1 <= int(m.group(1)) <= 3


def _console_timeout(dump: str) -> bool:
    return _timeout_within(_line_block(dump, "console"), 10)


def _vty_timeout(dump: str) -> bool:
    return _timeout_within(_line_block(dump, "vty"), 10)


def _vty_session_limit(dump: str) -> bool:
    m = re.search(r"session-limit\s+(\d+)", _line_block(dump, "vty"), re.I)
    return bool(m) and 1 <= int(m.group(1)) <= 16


def _telnet_off(dump: str) -> bool:
    return not _feature_on(dump, "telnet") and not P.has(
        dump, "NXOS_TELNET", r"^\s*telnet\s+server\s+enable")


# ── 1.4 local credentials ──────────────────────────────────────────────────

def _password_strength(dump: str) -> bool:
    return bool(re.search(r"password strength check is enabled",
                          P.text(dump, "NXOS_PWSTRENGTH"), re.I))


def _passphrase_timers(dump: str) -> bool:
    text = P.text(dump, "NXOS_PASSLIFE")
    if all(re.search(rf"userpassphrase\s+default-{key}\s+\d+", text, re.I)
           for key in ("lifetime", "warntime", "gracetime")):
        return True
    accounts = _accounts(dump)
    if not accounts:
        return False
    for name, _rest in accounts:
        if not re.search(rf"username\s+{re.escape(name)}\s+passphrase\s+lifetime\s+\d+\s+"
                         rf"warntime\s+\d+\s+gracetime\s+\d+", text, re.I):
            return False
    return True


def _passphrase_length(dump: str) -> bool:
    value = P.first_value(dump, "NXOS_PASSLEN", r"minimum\s+passphrase\s+length\s*:?\s*(\d+)")
    if value is None:
        value = P.first_value(dump, "NXOS_PASSLEN", r"userpassphrase\s+min-length\s+(\d+)")
    try:
        return value is not None and int(value) >= 15
    except ValueError:
        return False


# ── 1.5 logging ────────────────────────────────────────────────────────────

def _logging_server(dump: str) -> bool:
    text = P.text(dump, "NXOS_LOGGING_SERVER")
    return bool(re.search(r"logging server\s*:\s*enabled", text, re.I)
                and re.search(r"\{[^}]+\}", text))


def _authpriv_logged(dump: str) -> bool:
    m = re.search(r"authpriv\s+(\d+)\s+(\d+)", P.text(dump, "NXOS_AUTHPRIV"), re.I)
    return bool(m) and 5 <= int(m.group(2)) <= 7


# ── 1.6 time ───────────────────────────────────────────────────────────────

def _timezone(dump: str) -> bool:
    return P.has(dump, "NXOS_CLOCK", r"^\s*clock\s+timezone\s+\S+")


# ── 1.7 boot ───────────────────────────────────────────────────────────────

def _poap_off(dump: str) -> bool:
    text = P.text(dump, "NXOS_BOOT")
    return bool(re.search(r"Boot POAP Disabled", text, re.I)) and not re.search(
        r"Boot POAP Enabled", text, re.I)


def _ipxe_off(dump: str) -> bool:
    orders = re.findall(r"^[ \t]*BootOrder[ \t]*=[ \t]*([^\n]+)$",
                        P.text(dump, "NXOS_BOOT_ORDER"), re.M | re.I)
    return bool(orders) and all(order.strip().lower() == "bootflash only" for order in orders)


# ── 1.9 SNMP ───────────────────────────────────────────────────────────────

def _snmp_v3(dump: str) -> bool:
    text = P.text(dump, "NXOS_SNMP")
    if re.search(r"^\s*snmp-server\s+community\b", text, re.M | re.I):
        return False
    if not re.search(r"^\s*snmp-server\s+user\s+\S+\s+\S+\s+auth\s+sha\s+\S+\s+priv\b",
                     text, re.M | re.I):
        return False
    if not re.search(r"snmp-server\s+globalEnforcePriv", text, re.I):
        return False
    hosts = re.findall(r"^\s*snmp-server\s+host\s+(\S+)(.*)$", text, re.M | re.I)
    return bool(hosts) and all(re.search(r"\btraps\b.*\bversion\s+3\b", rest, re.I)
                               for _addr, rest in hosts)


def _snmp_traps(dump: str) -> bool:
    return P.has(dump, "NXOS_SNMP", r"^\s*snmp-server\s+enable\s+traps\b")


# ── 3.2 layer 3 hardening ──────────────────────────────────────────────────

def _l3_blocks(dump: str) -> List[Tuple[str, str]]:
    """Interface blocks that carry an IP address."""
    text = P.text(dump, "NXOS_L3")
    blocks: List[Tuple[str, List[str]]] = []
    name, body = None, []
    for line in text.splitlines():
        m = re.match(r"^\s*interface\s+(\S+)", line)
        if m:
            if name is not None:
                blocks.append((name, body))
            name, body = m.group(1), []
        elif name is not None:
            body.append(line)
    if name is not None:
        blocks.append((name, body))
    return [(n, "\n".join(b)) for n, b in blocks if re.search(r"^[ \t]+(?:ip (?:address|unnumbered)\b|no switchport[ \t]*$)", "\n".join(b), re.M | re.I)]


def _icmp_redirects_off(dump: str) -> bool:
    blocks = _l3_blocks(dump)
    return all(re.search(r"^[ \t]+no ip redirects[ \t]*$", body, re.M | re.I) for _n, body in blocks)


def _proxy_arp_off(dump: str) -> bool:
    """NX-OS disables proxy ARP by default and only writes it to the
    configuration when it is enabled, so any enabled line is the failure."""
    return not re.search(r"^\s*ip\s+proxy-arp\s*$", P.text(dump, "NXOS_L3"), re.M | re.I)


def _source_route_off(dump: str) -> bool:
    return bool(re.search(r"^\s*no\s+ip\s+source-route", P.text(dump, "NXOS_L3"), re.M | re.I))


# ── the rule set ───────────────────────────────────────────────────────────

def build_rules() -> List[BenchmarkRule]:
    rules: List[BenchmarkRule] = []

    # Beyond the benchmark: the release this rule set was written against.
    _rule(rules, "0.1", "NX-OS is a release the benchmark covers (9.3 or newer)", "medium",
          _version_ok, lambda d: f"system version {_release(d) or 'unknown'}",
          "Upgrade to a release the benchmark covers; older ones no longer receive security "
          "fixes.", ["NXOS_VERSION"], source="Beyond CIS")

    # 1.1 authentication
    _rule(rules, "1.1.1.1", "Configure AAA Authentication - TACACS+ if applicable", "high",
          lambda d: _server_family_ok(d, "tacacs"), _show("NXOS_TACACS"),
          "feature tacacs+; tacacs-server host <address> key <key> (two or more); "
          "aaa group server tacacs+ <group>; aaa authentication login default group <group> local",
          ["NXOS_TACACS", "NXOS_AAA", "NXOS_FEATURES"])
    _rule(rules, "1.1.1.2", "Configure AAA Authentication - Local SSH keys", "high",
          _ssh_keys, _show("NXOS_SSHKEYS"),
          "Copy each administrator's public key to bootflash and bind it to their account: "
          "username <name> sshkey <algorithm> <key>",
          ["NXOS_SSHKEYS", "NXOS_USERS"])
    _rule(rules, "1.1.1.3", "Configure AAA Authentication - RADIUS if applicable", "high",
          lambda d: _server_family_ok(d, "radius"), _show("NXOS_RADIUS"),
          "radius-server host <address> key <key> authentication accounting (two or more); "
          "aaa group server radius <group>; aaa authentication login default group <group> local",
          ["NXOS_RADIUS", "NXOS_AAA", "NXOS_FEATURES"])

    _rule(rules, "1.1.2.1", "vty line authentication", "high",
          _vty_authentication, _show("NXOS_AAA"),
          "aaa authentication login default group <servergroup>", ["NXOS_AAA"], source="Beyond CIS")

    # 1.2 administrative access
    _rule(rules, "1.2.1", "Restrict Access to VTY Sessions", "high",
          lambda d: True, _show("NXOS_LINES"),
          "line vty: access-class <acl> in, and keep the ACL to the management networks.",
          ["NXOS_LINES"], manual=True)
    _rule(rules, "1.2.2", "Configure IP Blocking on Failed Logins", "medium",
          lambda d: True, _show("NXOS_LOGIN"),
          "Keep the login quiet-mode defaults (five failures in 120 seconds) or tighten them.",
          ["NXOS_LOGIN"], manual=True)
    _rule(rules, "1.2.3", "Limit SSH Login Attempts to 3 or less", "medium",
          _ssh_login_attempts, _show("NXOS_SSH"),
          "ssh login-attempts 3", ["NXOS_SSH"])
    _rule(rules, "1.2.4", "Ensure Exec Timeout for Console Sessions is set for less than 10",
          "medium", _console_timeout, _show("NXOS_LINES"),
          "line console; exec-timeout 10", ["NXOS_LINES"])
    _rule(rules, "1.2.5", "Ensure Exec Timeout for Remote Administrative Sessions (VTY) is set to "
                          "less than 10", "medium", _vty_timeout, _show("NXOS_LINES"),
          "line vty; exec-timeout 10", ["NXOS_LINES"])
    _rule(rules, "1.2.6", "Set the Maximum Number of VTY Sessions", "low",
          _vty_session_limit, _show("NXOS_LINES"),
          "line vty; session-limit 16", ["NXOS_LINES"])
    _rule(rules, "1.2.7", "Disable the Telnet Feature", "high",
          _telnet_off, _show("NXOS_TELNET"),
          "no feature telnet", ["NXOS_TELNET", "NXOS_FEATURES"])

    # 1.3 banners
    _rule(rules, "1.3.1", "Pre-authentication Banner", "low",
          lambda d: P.has(d, "NXOS_BANNER", r"^\s*banner\s+motd\b"), _show("NXOS_BANNER"),
          "banner motd # Authorized access only. All activity is logged. #", ["NXOS_BANNER"])
    _rule(rules, "1.3.2", "Post-authentication Banner", "low",
          lambda d: P.has(d, "NXOS_BANNER", r"^\s*banner\s+exec\b"), _show("NXOS_BANNER"),
          "banner exec # Authorized access only. All activity is logged. #", ["NXOS_BANNER"])

    # 1.4 local credentials
    _rule(rules, "1.4.1", "Enable Password Complexity Requirements for Local Credentials", "high",
          _password_strength, _show("NXOS_PWSTRENGTH"),
          "password strength-check", ["NXOS_PWSTRENGTH"])
    _rule(rules, "1.4.2", "Configure Password Encryption", "medium",
          lambda d: True, _show("NXOS_ENCRYPT"),
          "Provision the AES master key securely, then enable feature password encryption aes.", ["NXOS_ENCRYPT"], level="L2", manual=True)
    _rule(rules, "1.4.3", "Set password lifetime, warning time and grace time for local "
                          "credentials", "medium", _passphrase_timers, _show("NXOS_PASSLIFE"),
          "userpassphrase default-lifetime 365; default-warntime 10; default-gracetime 10",
          ["NXOS_PASSLIFE", "NXOS_USERS"])
    _rule(rules, "1.4.4", "Set password length for local credentials", "high",
          _passphrase_length, _show("NXOS_PASSLEN"),
          "userpassphrase min-length 20 max-length 127", ["NXOS_PASSLEN"])

    # 1.5 logging
    _rule(rules, "1.5.1", "Ensure Syslog Logging is configured", "medium",
          _logging_server, _show("NXOS_LOGGING_SERVER"),
          "logging server <address>; logging source-interface mgmt0", ["NXOS_LOGGING_SERVER"],
          level="L2")
    _rule(rules, "1.5.2", "Log all Successful and Failed Administrative Logins", "medium",
          _authpriv_logged, _show("NXOS_AUTHPRIV"),
          "logging level authpriv 5", ["NXOS_AUTHPRIV"], level="L2")
    _rule(rules, "1.5.3", "Configure Netflow on Strategic Ports", "low",
          lambda d: True, _show("NXOS_NETFLOW"),
          "flow exporter / flow record / flow monitor applied to the uplinks and strategic ports.",
          ["NXOS_NETFLOW"], level="L2", manual=True)
    _rule(rules, "1.5.4", "Configure Logging Timestamps", "low",
          lambda d: True, _show("NXOS_LOGGING_TS"),
          "logging timestamp milliseconds", ["NXOS_LOGGING_TS"], manual=True)

    # 1.6 time
    _rule(rules, "1.6.1", "Configure at least 2 external NTP Servers", "medium",
          lambda d: True, _show("NXOS_NTP"),
          "ntp server <address> use-vrf management (two or more).", ["NXOS_NTP"], manual=True)
    _rule(rules, "1.6.2", "Configure a Time Zone", "low",
          _timezone, _show("NXOS_CLOCK"),
          "clock timezone <name> <hours> <minutes>", ["NXOS_CLOCK"])
    _rule(rules, "1.6.3", "If a Local Time Zone is used, Configure Daylight Savings", "low",
          lambda d: True, _show("NXOS_CLOCK"),
          "clock summer-time <name> <offset> ... on the dates your region uses.",
          ["NXOS_CLOCK"], manual=True)
    _rule(rules, "1.6.4", "Configure NTP Authentication", "medium",
          lambda d: True, _show("NXOS_NTP"),
          "ntp authentication-key <id> md5 <key>; ntp trusted-key <id>; ntp authenticate",
          ["NXOS_NTP"], level="L2", manual=True)

    # 1.7 boot
    _rule(rules, "1.7.1", "Disable Power on Auto Provisioning (POAP)", "high",
          _poap_off, _show("NXOS_BOOT"),
          "no boot poap enable", ["NXOS_BOOT"], level="L2")
    _rule(rules, "1.7.2", "Disable iPXE (Pre-boot eXecution Environment)", "medium",
          _ipxe_off, _show("NXOS_BOOT_ORDER"),
          "boot order bootflash (or no boot order pxe bootflash)", ["NXOS_BOOT_ORDER"], level="L2")
    _rule(rules, "1.7.3", "Set SSH Key Modulus Length", "medium",
          lambda d: True, _show("NXOS_SSH_KEY"),
          "ssh key rsa 2048 (or larger); replace any key below 2048 bits.",
          ["NXOS_SSH_KEY"], level="L2", manual=True)
    _rule(rules, "1.8.1", "Enable FIPS Mode", "medium",
          lambda d: True, _show("NXOS_FIPS"),
          "Enable FIPS mode where the release supports it and the compliance regime requires it.",
          ["NXOS_FIPS"], level="L2", manual=True)

    # 1.9 SNMP
    _rule(rules, "1.9.1", "Configure SNMPv3", "high",
          _snmp_v3, _show("NXOS_SNMP"),
          "snmp-server user <name> <group> auth sha <key> priv aes-128 <key> localizedkey; "
          "snmp-server globalEnforcePriv; remove every snmp-server community.",
          ["NXOS_SNMP"])
    _rule(rules, "1.9.2", "Configure SNMP Traps", "medium",
          _snmp_traps, _show("NXOS_SNMP_TRAPS"),
          "snmp-server enable traps <feature> for the events your monitoring needs.",
          ["NXOS_SNMP", "NXOS_SNMP_TRAPS"])
    _rule(rules, "1.9.3", "Configure source interface for SNMP Traps", "low",
          lambda d: True, _show("NXOS_SNMP_SRC"),
          "snmp-server source-interface traps mgmt0", ["NXOS_SNMP_SRC"], manual=True)
    _rule(rules, "1.9.4", "Ensure Read Write privileges are not configured for SNMP", "high",
          lambda d: True, _show("NXOS_SNMP_GROUPS"),
          "Use read-only SNMP groups (network-operator) only.", ["NXOS_SNMP_GROUPS"], manual=True)

    # 1.10 management plane
    _rule(rules, "1.10", "Use a Dedicated \"mgmt\" Interface and VRF for Administrative Functions",
          "medium", lambda d: True, lambda d: _show("NXOS_SRCINT")(d) + "\n" + _show("NXOS_MGMT")(d),
          "vrf context management; interface mgmt0: vrf member management; point snmp, ntp and "
          "logging at mgmt0.", ["NXOS_SRCINT", "NXOS_MGMT"], level="L2", manual=True)

    # 2 control plane
    _rule(rules, "2.1.1", "Configure Control Plane Policing", "medium",
          lambda d: True, _show("NXOS_COPP"),
          "Apply the platform's default CoPP policy and confirm SSH, SNMP and NTP are policed.",
          ["NXOS_COPP"], manual=True)

    # 3.1 routing protocols
    _rule(rules, "3.1.1.1", "Configure EIGRP Authentication on all EIGRP Routing Devices",
          "medium", lambda d: True, _show("NXOS_EIGRP"),
          "Under the EIGRP address family: authentication mode md5 and a key-chain.",
          ["NXOS_EIGRP"], level="L2", manual=True)
    _rule(rules, "3.1.1.2", "Configure EIGRP Passive interfaces for interfaces that do not have "
                            "peers", "medium", lambda d: True, _show("NXOS_EIGRP"),
          "interface <name>: ip passive-interface eigrp <instance>", ["NXOS_EIGRP"], manual=True)
    _rule(rules, "3.1.1.3", "Configure EIGRP log-adjacency-changes", "medium",
          lambda d: True, _show("NXOS_EIGRP"),
          "EIGRP logs adjacency changes by default; confirm no log-adjacency-changes is set.",
          ["NXOS_EIGRP"], manual=True)
    _rule(rules, "3.1.2.1", "Configure BGP to Log Neighbor Changes", "medium",
          lambda d: True, _show("NXOS_BGP"),
          "router bgp <asn>: log-neighbor-changes", ["NXOS_BGP"], manual=True)
    _rule(rules, "3.1.2.2", "If Possible, Limit the BGP Routes Accepted from Peers", "medium",
          lambda d: True, _show("NXOS_BGP"),
          "neighbor <peer>: address-family <af>; route-map <name> in with a prefix limit.",
          ["NXOS_BGP"], level="L2", manual=True)
    _rule(rules, "3.1.2.3", "Configure BGP Authentication", "medium",
          lambda d: True, _show("NXOS_BGP"),
          "neighbor <peer>: password <key>", ["NXOS_BGP"], level="L2", manual=True)
    _rule(rules, "3.1.3.1", "Set Interfaces with no Peers to Passive-Interface", "medium",
          lambda d: True, _show("NXOS_OSPF"),
          "interface <name>: ip ospf passive-interface", ["NXOS_OSPF"], manual=True)
    _rule(rules, "3.1.3.2", "Authenticate OSPF peers with MD5 authentication keys", "medium",
          lambda d: True, _show("NXOS_OSPF"),
          "interface <name>: ip ospf authentication message-digest; ip ospf authentication "
          "key-chain <name>", ["NXOS_OSPF"], level="L2", manual=True)
    _rule(rules, "3.1.3.3", "Log OSPF Adjacency Changes", "medium",
          lambda d: True, _show("NXOS_OSPF"),
          "router ospf <id>: log-adjacency-changes", ["NXOS_OSPF"], manual=True)
    _rule(rules, "3.1.4.1", "If VLAN interfaces have IP addresses, configure anti spoofing / "
                            "ingress filtering", "medium", lambda d: True, _show("NXOS_IP_INT"),
          "interface <name>: ip verify unicast source reachable-via rx (or loose where needed).",
          ["NXOS_IP_INT", "NXOS_L3"], manual=True)
    _rule(rules, "3.1.4.2", "Create and use a single Loopback Address for Routing Protocol "
                            "Peering", "medium", lambda d: True, _show("NXOS_IP_INT"),
          "Create one loopback per router and peer the routing protocols over it.",
          ["NXOS_IP_INT"], level="L2", manual=True)
    _rule(rules, "3.1.4.3", "Use Unicast Routing Protocols Only", "medium",
          lambda d: True, _show("NXOS_ROUTING"),
          "Do not configure multicast groups in the routing protocols.", ["NXOS_ROUTING"],
          level="L2", manual=True)
    _rule(rules, "3.1.4.4", "Configure HSRP protections", "medium",
          lambda d: True, _show("NXOS_HSRP"),
          "interface <name>: hsrp <group>; authentication md5 key-string <key>",
          ["NXOS_HSRP"], manual=True)

    # 3.2 layer 3 hardening
    _rule(rules, "3.2.1.1", "Configure RA Guard", "medium",
          lambda d: True, _show("NXOS_RAGUARD"),
          "ipv6 nd raguard policy <name>; apply it to every routed VLAN.",
          ["NXOS_RAGUARD"], manual=True)
    _rule(rules, "3.2.2", "Disable ICMP Redirects on all Layer 3 Interfaces", "medium",
          _icmp_redirects_off, _show("NXOS_L3"),
          "interface <name>: no ip redirects", ["NXOS_L3"])
    _rule(rules, "3.2.3", "Disable Proxy ARP on all Layer 3 Interfaces", "medium",
          _proxy_arp_off, _show("NXOS_L3"),
          "interface <name>: no ip proxy-arp", ["NXOS_L3"])
    _rule(rules, "3.2.4", "Disable IP Directed Broadcasts on all Layer 3 Interfaces", "medium",
          lambda d: True, _show("NXOS_L3"),
          "interface <name>: no ip directed-broadcast", ["NXOS_L3"], manual=True)
    _rule(rules, "3.2.5", "Disable IP Source-Routing", "medium",
          _source_route_off, _show("NXOS_L3"),
          "no ip source-route", ["NXOS_L3"])

    # 3.3 layer 2
    _rule(rules, "3.3.1", "Configure DHCP Trust", "medium",
          lambda d: True, _show("NXOS_DHCP"),
          "ip dhcp snooping; ip dhcp snooping trust on the uplinks only.", ["NXOS_DHCP"],
          manual=True)
    _rule(rules, "3.3.2", "Configure Storm Control", "medium",
          lambda d: True, _show("NXOS_STORM"),
          "interface <name>: storm-control broadcast level 1; storm-control action shutdown",
          ["NXOS_STORM"], level="L2", manual=True)

    # 3.4 discovery
    _rule(rules, "3.4.1", "Configure LLDP", "low",
          lambda d: True, _show("NXOS_LLDP"),
          "feature lldp; keep it enabled only on the ports that need discovery.",
          ["NXOS_LLDP"], manual=True)
    _rule(rules, "3.4.2", "Configure CDP", "low",
          lambda d: True, _show("NXOS_CDP"),
          "no cdp enable on every port that does not need it.", ["NXOS_CDP"], level="L2",
          manual=True)

    # 3.5 fibre channel
    _rule(rules, "3.5.1", "Basic Fiber Channel Configuration", "low",
          lambda d: True, _show("NXOS_FCOE"),
          "Configure FCoE only where the SAN design needs it; keep the FCF parameters explicit.",
          ["NXOS_FCOE"], level="L2", manual=True)
    _rule(rules, "3.5.2", "Configure FCoE Zoning", "low",
          lambda d: True, _show("NXOS_VSAN"),
          "Define one VSAN per fabric and zone each host to its storage only.",
          ["NXOS_VSAN"], level="L2", manual=True)

    # 4 configuration backup
    _rule(rules, "4.1", "Configure Local Configuration Backup Schedule", "low",
          lambda d: True, _show("NXOS_SCHEDULER_JOB"),
          "scheduler job <name>; scheduler schedule <name> with a daily configuration copy.",
          ["NXOS_SCHEDULER_JOB"], manual=True)
    _rule(rules, "4.2", "Configure a Remote Backup Schedule", "low",
          lambda d: True, _show("NXOS_SCHEDULER"),
          "Schedule a copy of the running configuration to a remote repository.",
          ["NXOS_SCHEDULER"], manual=True)
    _rule(rules, "4.3", "Configure Alerts on all Configuration Changes", "low",
          lambda d: True, _show("NXOS_SCHEDULER"),
          "Alert on every configuration change from the backup host that holds the repository.",
          ["NXOS_SCHEDULER"], level="L2", manual=True)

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
