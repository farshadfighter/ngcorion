"""The network-OS modules: NX-OS and IOS XR rules, version gates and connectors.

The dumps are built by hand from the commands each module runs, so the checks are
exercised without a switch or a router. The connector test covers the one shared
piece: a CLI error is a failed collection, not an empty section.
"""
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest

from app.modules.benchmark.rules import assemble, evaluate
from app.modules.iosxr import rules as XR
from app.modules.nxos import rules as NX


def _findings(dump, rules):
    report = evaluate(dump, rules.build_rules(), rules.JSON_SECTIONS)
    return {f["id"]: f for f in report["findings"]}


# ── NX-OS ─────────────────────────────────────────────────────────────────

def _nxos_good(**overrides):
    sections = dict(
        NXOS_VERSION="Cisco Nexus Operating System (NX-OS) Software\n  system:    version 10.2(4)",
        NXOS_FEATURES="feature ssh\nfeature tacacs+\nfeature lldp",
        NXOS_TACACS="feature tacacs+\ntacacs-server host 10.0.0.7 key ***\n"
                    "tacacs-server host 10.0.0.8 key ***\naaa group server tacacs+ TACACSGROUP\n"
                    "  server 10.0.0.7\n  server 10.0.0.8",
        NXOS_RADIUS="(no output)",
        NXOS_AAA="aaa authentication login default group TACACSGROUP local\n"
                 "aaa authentication login console group TACACSGROUP local",
        NXOS_USERS="username admin password *** sshkey *** role network-admin",
        NXOS_SSHKEYS="username admin sshkey ssh-rsa AAAAB3NzaC1yc2E",
        NXOS_LINES="line console\n  exec-timeout 10\nline vty\n  access-class mgmt in\n"
                   "  exec-timeout 10\n  session-limit 16",
        NXOS_LOGIN="Switch is enabled to watch for login Attacks.",
        NXOS_SSH="ssh login-attempts 3\nssh key rsa 2048",
        NXOS_TELNET="(no output)",
        NXOS_BANNER="banner motd # Authorized access only #\nbanner exec # Authorized access only #",
        NXOS_PWSTRENGTH="Password strength check is enabled",
        NXOS_ENCRYPT="Encryption service status: enabled",
        NXOS_PASSLIFE="userpassphrase default-warntime 10\nuserpassphrase default-gracetime 10\n"
                      "userpassphrase default-lifetime 365",
        NXOS_PASSLEN="Minimum passphrase length : 20\nMaximum passphrase length : 127",
        NXOS_LOGGING="logging server 10.0.0.5 6 use-vrf management\nlogging level authpriv 5",
        NXOS_LOGGING_SERVER="Logging server:                 enabled {10.0.0.5}\n"
                            "server severity:        notifications",
        NXOS_AUTHPRIV="Facility        Default Severity           Current Session Severity\n"
                      "--------        ----------------           ------------------------\n"
                      "authpriv                3                          5",
        NXOS_NETFLOW="(no output)",
        NXOS_LOGGING_TS="Logging timestamp:                Milliseconds",
        NXOS_NTP="ntp server 10.0.0.5\nntp authentication-key 1 md5 ***\nntp trusted-key 1",
        NXOS_CLOCK="clock timezone UTC 0 0",
        NXOS_BOOT="Current Boot Variables:\n  sup-1 NXOS variable = bootflash:/nxos.10.2.4.bin\n"
                  "  Boot POAP Disabled\nBoot Variables on next reload:\n"
                  "  sup-1 NXOS variable = bootflash:/nxos.10.2.4.bin\n  Boot POAP Disabled",
        NXOS_BOOT_ORDER="Current Boot Order:\n  BootOrder = Bootflash only",
        NXOS_SSH_KEY="bitcount:2048",
        NXOS_FIPS="FIPS mode is enabled",
        NXOS_SNMP="snmp-server user monitor netmon auth sha *** priv aes-128 ***\n"
                  "snmp-server globalEnforcePriv\n"
                  "snmp-server host 10.0.0.8 traps version 3 priv monitor\n"
                  "snmp-server enable traps link",
        NXOS_SNMP_TRAPS="snmp-server enable traps link",
        NXOS_SNMP_SRC="Notification source-interface: mgmt0",
        NXOS_SNMP_GROUPS="network-operator",
        NXOS_SRCINT="snmp-server source-interface traps mgmt0",
        NXOS_MGMT="vrf context management",
        NXOS_COPP="Policy-map attached to the control-plane: copp-system-policy",
        NXOS_EIGRP="(no output)",
        NXOS_BGP="(no output)",
        NXOS_OSPF="(no output)",
        NXOS_L3="interface Vlan9\n  no ip redirects\n  ip address 10.99.99.99/24\n"
                "interface Vlan10\n  no ip redirects\n  ip address 10.99.100.1/24\n"
                "no ip source-route",
        NXOS_IP_INT="Vlan9 10.99.99.99 protocol-up/link-up/admin-up",
        NXOS_ROUTING="(no output)",
        NXOS_HSRP="(no output)",
        NXOS_RAGUARD="(no output)",
        NXOS_DHCP="(no output)",
        NXOS_STORM="storm-control broadcast level 1",
        NXOS_LLDP="feature lldp",
        NXOS_CDP="no cdp enable",
        NXOS_FCOE="(no output)",
        NXOS_VSAN="(no output)",
        NXOS_SCHEDULER="(no output)",
        NXOS_SCHEDULER_JOB="(no output)",
        NXOS_INTERFACES="Eth1/1 connected",
    )
    sections.update(overrides)
    return assemble(sections)


def test_nxos_covers_every_control_of_the_benchmark():
    """The CIS Cisco NX-OS Benchmark v1.2.1 has 61 controls; the release gate is
    this module's own and is the only rule outside that numbering."""
    from app.modules.nxos.hardening import TEMPLATES

    rules = NX.build_rules()
    assert len(rules) == 62
    assert len({r.section for r in rules}) == 62
    assert [r for r in rules if r.source == "Beyond CIS"] == [rules[0]]
    assert len([r for r in rules if not r.manual]) == 24
    assert all(r.id in TEMPLATES.templates for r in rules)


def test_nxos_a_compliant_switch_passes_every_automatic_check():
    findings = _findings(_nxos_good(), NX)
    failed = [fid for fid, f in findings.items() if not f["manual"] and not f["error"] and not f["compliant"]]
    assert not failed, failed


@pytest.mark.parametrize("section,value,rule", [
    ("NXOS_TELNET", "telnet server enable", "NXOS-1.2.7"),
    ("NXOS_FEATURES", "feature telnet", "NXOS-1.2.7"),
    ("NXOS_AAA", "(no output)", "NXOS-1.1.1.1"),
    ("NXOS_USERS", "username admin role network-admin", "NXOS-1.1.1.2"),
    ("NXOS_SSH", "(no output)", "NXOS-1.2.3"),
    ("NXOS_PASSLEN", "Minimum passphrase length : 8", "NXOS-1.4.4"),
    ("NXOS_SNMP", "snmp-server community public RO", "NXOS-1.9.1"),
    ("NXOS_AUTHPRIV", "authpriv 3 7", "NXOS-1.5.2"),
])
def test_nxos_a_weak_setting_fails_its_check(section, value, rule):
    findings = _findings(_nxos_good(**{section: value}), NX)
    assert findings[rule]["compliant"] is False


def test_nxos_an_unsupported_release_is_flagged():
    dump = _nxos_good(NXOS_VERSION="  system:    version 7.0(3)")
    assert _findings(dump, NX)["NXOS-0.1"]["compliant"] is False


@pytest.mark.parametrize("section,value,rule", [
    ("NXOS_TACACS", "tacacs-server host 10.0.0.7 key ***", "NXOS-1.1.1.1"),
    ("NXOS_CLOCK", "(no output)", "NXOS-1.6.2"),
    ("NXOS_BOOT", "Boot POAP Enabled", "NXOS-1.7.1"),
    ("NXOS_BOOT_ORDER", "BootOrder = PXE boot first, follow by Bootflash", "NXOS-1.7.2"),
    ("NXOS_L3", "interface Vlan9\n  ip proxy-arp\n  ip address 10.99.99.99/24", "NXOS-3.2.3"),
    ("NXOS_L3", "interface Vlan9\n  no ip redirects\n  ip address 10.99.99.99/24", "NXOS-3.2.5"),
    ("NXOS_L3", "interface Vlan9\n  ip address 10.99.99.99/24\nno ip source-route", "NXOS-3.2.2"),
    ("NXOS_LINES", "line console\n  exec-timeout 10\nline vty\n  exec-timeout 10", "NXOS-1.2.6"),
])
def test_nxos_an_expanded_weak_setting_fails_its_check(section, value, rule):
    findings = _findings(_nxos_good(**{section: value}), NX)
    assert findings[rule]["compliant"] is False


def test_nxos_a_rejected_command_is_not_scored():
    """A rule whose only section failed is reported as not evaluated, not as a pass."""
    findings = _findings(_nxos_good(NXOS_CLOCK="CMD_ERROR: % Invalid input"), NX)
    assert findings["NXOS-1.6.2"]["error"] is True


def test_nxos_a_device_without_radius_is_not_failed_for_it():
    """1.1.1.3 says "if applicable": no RADIUS configuration is not a finding."""
    assert _findings(_nxos_good(), NX)["NXOS-1.1.1.3"]["compliant"] is True


def test_nxos_the_username_hash_never_reaches_the_dump():
    from app.modules.nxos import collect as C

    out = C.redact("username admin password 5 $5$abc$def role network-admin\n"
                   "snmp-server community public RO\n"
                   "snmp-server user mon netmon auth sha 0xdeadbeef priv aes-128 0xcafe\n"
                   "tacacs-server host 10.0.0.7 key 7 \"secretkey\"")
    assert "$5$abc" not in out and "0xdeadbeef" not in out and "secretkey" not in out
    assert "username admin password *** role network-admin" in out
    assert "snmp-server community ***" in out


def test_nxos_the_version_gate_names_the_release():
    assert NX.describe(_nxos_good()) == "Cisco NX-OS 10.2(4)"


# ── IOS XR ────────────────────────────────────────────────────────────────

def _xr_good(**overrides):
    sections = dict(
        IOSXR_VERSION="Cisco IOS XR Software, Version 7.5.2\nCopyright (c) 2023 by Cisco Systems",
        IOSXR_SSH="ssh server v2",
        IOSXR_TELNET="telnet vrf default ipv4 server disable",
        IOSXR_AAA="aaa authentication login default group tacacs+ local",
        IOSXR_USERS="username admin\n group root-lr\n secret 10 $6$abc\n!",
        IOSXR_SNMP="snmp-server user monitor netmon v3 auth sha *** priv aes 128 ***\n"
                   "snmp-server host 10.0.0.8 traps version 3 auth monitor",
        IOSXR_LOGGING="logging 10.0.0.5\nlogging trap informational",
        IOSXR_NTP="ntp server 10.0.0.5\nntp authentication-key 1 md5 ***",
        IOSXR_HTTP="http server disable",
        IOSXR_BANNER="banner motd ^ Authorized access only ^",
        IOSXR_LINES="line console\n exec-timeout 10 0\nline default\n exec-timeout 10 0",
        IOSXR_CDP="no cdp",
        IOSXR_ACL="ipv4 access-group mgmt ingress\naccess-class mgmt ingress",
        IOSXR_CONTROL="control-plane\nmanagement-plane",
        IOSXR_VTY="vty-pool default 0 99 line-template default",
        IOSXR_SESSIONS="admin vty0 10.0.0.9",
        IOSXR_INTERFACES="Gi0/0/0/0 up up",
        IOSXR_TACACS="tacacs-server host 10.0.0.7 key 7 ***",
        IOSXR_RADIUS="radius-server host 10.0.0.8 key 7 ***",
        IOSXR_PRIV="aaa authorization commands default group tacacs+ local",
        IOSXR_MGMT="management-plane\n allow 10.0.0.0/8 ssh\n allow 10.0.0.0/8 snmp",
        IOSXR_CLOCK="clock timezone UTC",
        IOSXR_PWDENC="secret 10 $6$abc",
        IOSXR_BANNER2="banner motd ^ Authorized access only ^",
        IOSXR_LOGGING2="logging 10.0.0.5\nlogging trap informational\nlogging console informational",
    )
    sections.update(overrides)
    return assemble(sections)


def test_iosxr_a_compliant_router_passes_every_automatic_check():
    findings = _findings(_xr_good(), XR)
    failed = [fid for fid, f in findings.items() if not f["manual"] and not f["error"] and not f["compliant"]]
    assert not failed, failed


@pytest.mark.parametrize("section,value,rule", [
    ("IOSXR_SSH", "ssh server v1", "IOSXR-2.1"),
    ("IOSXR_TELNET", "telnet vrf default ipv4 server enable", "IOSXR-2.2"),
    ("IOSXR_HTTP", "http server", "IOSXR-2.3"),
    ("IOSXR_AAA", "(no output)", "IOSXR-3.1"),
    ("IOSXR_USERS", "username admin\n group root-lr\n! ", "IOSXR-3.2"),
    ("IOSXR_NTP", "(no output)", "IOSXR-4.3"),
    ("IOSXR_SNMP", "snmp-server community public RO", "IOSXR-5.1"),
    ("IOSXR_CDP", "cdp", "IOSXR-7.1"),
])
def test_iosxr_a_weak_setting_fails_its_check(section, value, rule):
    findings = _findings(_xr_good(**{section: value}), XR)
    assert findings[rule]["compliant"] is False


def test_iosxr_a_type_7_secret_is_flagged():
    dump = _xr_good(IOSXR_USERS="username admin\n secret 7 0822455D0A16\n!")
    assert _findings(dump, XR)["IOSXR-3.3"]["compliant"] is False


@pytest.mark.parametrize("section,value,rule", [
    ("IOSXR_TACACS", "(no output)", "IOSXR-3.4"),
    ("IOSXR_MGMT", "management-plane\n allow 10.0.0.0/8 telnet", "IOSXR-7.4"),
    ("IOSXR_PWDENC", "password clear secret123", "IOSXR-6.3"),
])
def test_iosxr_an_expanded_weak_setting_fails_its_check(section, value, rule):
    findings = _findings(_xr_good(**{section: value}), XR)
    assert findings[rule]["compliant"] is False


def test_iosxr_without_a_time_source_is_flagged():
    """Neither a timezone nor an NTP server: the log timestamps are the router's own
    idea of time."""
    dump = _xr_good(IOSXR_CLOCK="(no output)", IOSXR_NTP="(no output)")
    assert _findings(dump, XR)["IOSXR-4.6"]["compliant"] is False


def test_iosxr_an_unsupported_release_is_flagged():
    dump = _xr_good(IOSXR_VERSION="Cisco IOS XR Software, Version 6.5.3")
    assert _findings(dump, XR)["IOSXR-1.1"]["compliant"] is False


def test_iosxr_the_version_gate_names_the_release():
    assert XR.describe(_xr_good()) == "Cisco IOS XR 7.5.2"


# ── the shared connector ──────────────────────────────────────────────────

class _FakeConn:
    host = "10.0.0.9"

    def __init__(self, out):
        self.out = out

    def send_command(self, command, **_kwargs):
        return self.out


def test_a_cli_error_is_a_failed_collection():
    from app.modules.benchmark.connectors import NetCLIConnection

    conn = NetCLIConnection(_FakeConn("% Invalid input detected at '^' marker."), "cisco_nxos")
    assert conn.run("show bogus").startswith("CMD_ERROR")


def test_a_cli_error_raises_on_the_hardening_path():
    from app.modules.benchmark.connectors import NetCLIConnection

    conn = NetCLIConnection(_FakeConn("% Invalid input detected at '^' marker."), "cisco_nxos")
    with pytest.raises(RuntimeError):
        conn.execute("show bogus")


def test_each_network_connector_is_registered_with_its_platform():
    from app.modules.benchmark.connectors import get_connector

    expected = {"ssh_nxos": "cisco_nxos", "ssh_iosxr": "cisco_xr", "ssh_junos": "juniper_junos",
                "ssh_panos": "paloalto_panos", "ssh_bigip": "f5_linux", "ssh_gaia": "checkpoint_gaia",
                "ssh_huawei": "huawei", "ssh_h3c": "hp_comware", "ssh_mikrotik": "mikrotik_routeros"}
    for key, platform in expected.items():
        assert get_connector(key).netmiko_device == platform, key


# ── hardening coverage ────────────────────────────────────────────────────

@pytest.mark.parametrize("module", [NX, XR])
def test_every_rule_has_a_hardening_state(module):
    from importlib import import_module

    templates = import_module(f"app.modules.{module.__name__.split('.')[-2]}.hardening").TEMPLATES
    for rule in module.build_rules():
        assert rule.id in templates.templates, rule.id
