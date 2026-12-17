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
    """The CIS Cisco NX-OS Benchmark v1.2.1 has 61 controls; the module adds a release
    gate and a VTY AAA check."""
    from app.modules.nxos.hardening import TEMPLATES

    rules = NX.build_rules()
    assert len(rules) == 63
    assert len({r.section for r in rules}) == 63
    assert {r.section for r in rules if r.source == "Beyond CIS"} == {"0.1", "1.1.2.1"}
    assert len([r for r in rules if not r.manual]) == 25
    assert all(r.id in TEMPLATES.templates for r in rules)


def test_nxos_a_compliant_switch_passes_every_automatic_check():
    findings = _findings(_nxos_good(), NX)
    failed = [fid for fid, f in findings.items() if not f["manual"] and not f["compliant"]]
    assert not failed, failed


@pytest.mark.parametrize("section,value,rule", [
    ("NXOS_TELNET", "telnet server enable", "NXOS-1.2.7"),
    ("NXOS_FEATURES", "feature telnet", "NXOS-1.2.7"),
    ("NXOS_AAA", "(no output)", "NXOS-1.1.1.1"),
    ("NXOS_USERS", "username admin role network-admin\nusername other password ***", "NXOS-1.1.1.2"),
    ("NXOS_SSH", "(no output)", "NXOS-1.2.3"),
    ("NXOS_PASSLEN", "Minimum passphrase length : 8", "NXOS-1.4.4"),
    ("NXOS_SNMP", "snmp-server community public RO", "NXOS-1.9.1"),
    ("NXOS_AUTHPRIV", "authpriv 3 3", "NXOS-1.5.2"),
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
        IOSXR_AAA="tacacs-server host 10.0.0.7 port 49\n key 7 ***\n"
                  "tacacs-server host 10.0.0.8 port 49\n key 7 ***\n"
                  "aaa group server tacacs+ TACACS\n server 10.0.0.7\n server 10.0.0.8\n"
                  "aaa authentication login default group TACACS local\n"
                  "aaa authorization commands default group TACACS local\n"
                  "aaa accounting exec default start-stop group TACACS\n"
                  "aaa accounting commands default start-stop group TACACS\n"
                  "aaa accounting network default start-stop group TACACS\n"
                  "aaa accounting system default start-stop group TACACS",
        IOSXR_USERS="username admin\n group root-lr\n secret 10 $6$abc\n!",
        IOSXR_HOSTNAME="hostname edge-rtr-1",
        IOSXR_SSH="ssh server v2\nssh timeout 60",
        IOSXR_CDP="no cdp",
        IOSXR_SMALL_SERVERS="(no output)",
        IOSXR_LOGGING="logging trap informational\nlogging buffered 64000\n"
                      "logging 10.0.0.5 vrf default severity informational\n"
                      "logging source-interface Loopback0",
        IOSXR_LOGGING_STATE="Syslog logging: enabled (0 messages dropped, 0 flushes, 0 overruns)",
        IOSXR_TIMESTAMPS="service timestamps log datetime msec",
        IOSXR_SNMP="snmp-server group NMS v3 priv\n"
                   "snmp-server user monitor NMS v3 auth sha *** priv aes 128 ***\n"
                   "snmp-server host 10.0.0.8 traps version 3 priv monitor\n"
                   "snmp-server traps snmp authentication",
        IOSXR_SNMP_USER="monitor\n  Engine ID: 8000000903000A0B0C0D\n"
                        "  auth protocol: sha\n  priv protocol: aes 128",
        IOSXR_TELNET="telnet vrf default ipv4 server disable",
        IOSXR_VTY="vty-pool default 0 99 line-template default",
        IOSXR_LINES="line console\n exec-timeout 10 0\n login authentication default\n"
                    " accounting exec default\n accounting commands default\n"
                    "line default\n exec-timeout 10 0\n login authentication default\n"
                    " accounting exec default\n accounting commands default\n"
                    " transport input ssh\n authorization commands default",
        IOSXR_BANNER="banner login ^ Authorized access only ^\n"
                     "banner exec ^ Authorized access only ^",
        IOSXR_PWDENC="service password-encryption",
        IOSXR_CONTROL="control-plane\n management-plane\n  inband\n   interface Loopback0\n"
                      "    allow SSH peer\n  out-of-band\n   interface MgmtEth0/RP0/CPU0/0\n"
                      "    allow SNMP peer",
        IOSXR_KEYCHAIN="key chain CHAIN\n key 1\n  key-string 7 ***",
        IOSXR_EIGRP="router eigrp 100\n address-family ipv4\n  interface Loopback1\n"
                    "   authentication keychain CHAIN",
        IOSXR_OSPF="router ospf 1\n address-family ipv4\n  area 0\n"
                   "   authentication keychain CHAIN",
        IOSXR_ISIS="router isis 1\n lsp-password keychain CHAIN\n interface Gi0/0/0/0\n"
                   "  hello-password keychain CHAIN",
        IOSXR_RIP="router rip\n interface Gi0/0/0/0\n  authentication keychain CHAIN mode md5",
        IOSXR_NTP="ntp server 10.0.0.5\nntp authentication-key 1 md5 ***",
        IOSXR_VRRP="router vrrp\n interface Gi0/0/0/0\n  address-family ipv4\n   vrrp 1\n"
                   "    text-authentication ***",
        IOSXR_HSRP="router hsrp\n interface Gi0/0/0/0\n  address-family ipv4\n   hsrp 1\n"
                   "    authentication ***",
        IOSXR_URPF='interface Gi0/0/0/0\n ipv4 verify unicast source reachable-via rx',
        IOSXR_INTERFACES="Gi0/0/0/0 up up",
        IOSXR_SESSIONS="admin vty0 10.0.0.9",
    )
    sections.update(overrides)
    return assemble(sections)


def test_iosxr_covers_every_control_of_the_benchmark():
    """The CIS Cisco IOS XR Benchmark v1.0.1 has 53 controls; the release gate is
    this module's own and is the only rule outside that numbering."""
    from app.modules.iosxr.hardening import TEMPLATES

    rules = XR.build_rules()
    assert len(rules) == 54
    assert len({r.section for r in rules}) == 54
    assert [r for r in rules if r.source == "Beyond CIS"] == [rules[0]]
    assert len([r for r in rules if not r.manual]) == 36
    assert all(r.id in TEMPLATES.templates for r in rules)


def test_iosxr_a_compliant_router_passes_every_automatic_check():
    findings = _findings(_xr_good(), XR)
    failed = [fid for fid, f in findings.items() if not f["manual"] and not f["error"] and not f["compliant"]]
    assert not failed, failed


@pytest.mark.parametrize("section,value,rule", [
    ("IOSXR_TELNET", "telnet vrf default ipv4 server enable", "IOSXR-1.6.1"),
    ("IOSXR_AAA", "(no output)", "IOSXR-1.1.1.1"),
    ("IOSXR_SNMP", "snmp-server community public RO", "IOSXR-1.5.2"),
    ("IOSXR_SNMP", "snmp-server community private RO", "IOSXR-1.5.1"),
    ("IOSXR_HOSTNAME", "(no output)", "IOSXR-1.2.1"),
    ("IOSXR_SSH", "ssh server v2\nssh timeout 120", "IOSXR-1.2.3"),
    ("IOSXR_SMALL_SERVERS", "tcp-small-servers", "IOSXR-1.3.2"),
    ("IOSXR_LOGGING_STATE", "Syslog logging: disabled", "IOSXR-1.4.1"),
    ("IOSXR_LOGGING", "logging trap informational\nlogging buffered 4096", "IOSXR-1.4.2"),
    ("IOSXR_LOGGING", "logging trap warnings", "IOSXR-1.4.5"),
    ("IOSXR_TIMESTAMPS", "(no output)", "IOSXR-1.4.6"),
    ("IOSXR_SNMP", "snmp-server group NMS v3 auth", "IOSXR-1.5.7"),
    ("IOSXR_BANNER", "banner login ^ Authorized access only ^", "IOSXR-1.7.2"),
    ("IOSXR_CONTROL", "control-plane\n management-plane", "IOSXR-1.9"),
])
def test_iosxr_a_weak_setting_fails_its_check(section, value, rule):
    findings = _findings(_xr_good(**{section: value}), XR)
    assert findings[rule]["compliant"] is False


@pytest.mark.parametrize("section,value,rule", [
    ("IOSXR_AAA", "tacacs-server host 10.0.0.7 port 49\n key 7 ***\n"
                  "aaa group server tacacs+ TACACS\n server 10.0.0.7", "IOSXR-1.1.1.1"),
    ("IOSXR_AAA", "aaa authentication login default group TACACS local", "IOSXR-1.1.3.1"),
    ("IOSXR_LINES", "line console\n exec-timeout 30 0\nline default\n exec-timeout 10 0\n"
                    " transport input ssh\n authorization commands default", "IOSXR-1.6.3"),
    ("IOSXR_LOGGING", "logging trap informational\nlogging buffered 64000\n"
                      "logging 10.0.0.5 vrf default severity informational", "IOSXR-1.4.7"),
    ("IOSXR_EIGRP", "router eigrp 100\n address-family ipv4\n  interface Loopback1", "IOSXR-2.1.1.1"),
    ("IOSXR_KEYCHAIN", "(no output)", "IOSXR-2.1.6"),
    ("IOSXR_VRRP", "router vrrp\n interface Gi0/0/0/0\n  address-family ipv4\n   vrrp 1",
     "IOSXR-2.3.1"),
    ("IOSXR_HSRP", "router hsrp\n interface Gi0/0/0/0\n  address-family ipv4\n   hsrp 1",
     "IOSXR-2.4.1"),
])
def test_iosxr_an_expanded_weak_setting_fails_its_check(section, value, rule):
    findings = _findings(_xr_good(**{section: value}), XR)
    assert findings[rule]["compliant"] is False


def test_iosxr_a_protocol_the_router_does_not_run_is_not_a_finding():
    """2.1.1.1 is about the routers that run EIGRP; one that does not passes."""
    dump = _xr_good(IOSXR_EIGRP="% No such configuration item(s)", IOSXR_RIP="(no output)")
    findings = _findings(dump, XR)
    assert findings["IOSXR-2.1.1.1"]["compliant"] is True
    assert findings["IOSXR-2.1.5.1"]["compliant"] is True


def test_iosxr_an_unsupported_release_is_flagged():
    dump = _xr_good(IOSXR_VERSION="Cisco IOS XR Software, Version 6.5.3")
    assert _findings(dump, XR)["IOSXR-0.1"]["compliant"] is False


def test_iosxr_the_key_string_never_reaches_the_dump():
    from app.modules.iosxr import collect as C

    out = C.redact("key chain CHAIN\n key 1\n  key-string 7 045802150C2E\n"
                   "tacacs-server host 10.0.0.7\n key 7 070C285F4D06\n"
                   "username admin\n secret 10 $6$abc\n"
                   "snmp-server community s3cret RO\n"
                   "snmp-server user mon NMS v3 auth sha 0xdead priv aes 128 0xcafe")
    assert "045802150C2E" not in out and "070C285F4D06" not in out
    assert "$6$abc" not in out and "s3cret" not in out
    assert "0xdead" not in out and "0xcafe" not in out
    assert "snmp-server community public RO" not in out


def test_iosxr_a_default_community_name_stays_visible_for_its_check():
    """1.5.1 and 1.5.2 ask about public and private by name."""
    from app.modules.iosxr import collect as C

    out = C.redact("snmp-server community public RO\nsnmp-server community private RO")
    assert "snmp-server community public RO" in out
    assert "snmp-server community private RO" in out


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


@pytest.mark.parametrize('reply, expected', [
    ('ssh login-attempts 3', True),
    ('ssh login-attempts 4', False),
    ('CMD_ERROR: show rejected', False),
])
def test_nxos_hardening_sends_single_line_as_config_and_reaudits(reply, expected):
    from app.modules.benchmark.hardening_service import run_template
    from app.modules.nxos.collect import COMMANDS
    from app.modules.nxos.spec import SPEC

    class Connection:
        def execute_config(self, block):
            assert block == 'ssh login-attempts 3'
            return 'sent'

        def run(self, command):
            return {COMMANDS['NXOS_VERSION']: 'system: version 10.2(4)',
                    COMMANDS['NXOS_SSH']: reply}.get(command, '(no output)')

    result = run_template(SPEC, Connection(), 'NXOS-1.2.3')
    assert result['statements_executed'] == ['ssh login-attempts 3']
    assert result['success'] is expected
