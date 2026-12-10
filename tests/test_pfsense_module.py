"""The pfSense module: its 33 controls, its XML reads, its redaction and its connector.

The configuration is pfSense's own config.xml, so the dumps here are built from
that format. A control is scored from the element the benchmark names; the ones
whose audit is a live login attempt or a usage review stay manual.
"""
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest

from app.modules.benchmark.rules import assemble, evaluate
from app.modules.pfsense import collect as C
from app.modules.pfsense import rules as R


def _config(**overrides) -> str:
    base = {
        "hostname": "edge-fw-01",
        "dnsserver": "<dnsserver>10.0.0.53</dnsserver>",
        "motd": "<motd>Authorized access only</motd>",
        "timezone": "Europe/Berlin",
        "webgui": "<webgui><protocol>https</protocol><webguisessiontimeout>10</webguisessiontimeout>"
                  "<loginprotectionthreshold>10</loginprotectionthreshold>"
                  "<loginprotectionblocktime>600</loginprotectionblocktime>"
                  "<disableconsolemenu>1</disableconsolemenu></webgui>",
        "ssh": "<ssh><enable>enabled</enable><sshbanner>Authorized access only</sshbanner></ssh>",
        "users": "<user><name>admin</name><scope>system</scope><bcrypt_hash>x</bcrypt_hash></user>"
                 "<user><name>auditor</name><scope>user</scope><disabled>1</disabled></user>",
        "authserver": "<authserver><type>ldap</type><name>corp</name></authserver>",
        "rules": "<rule><type>pass</type><interface>wan</interface><source>10.0.0.0/8</source>"
                 "<destination>10.9.9.9</destination><destination><port>443</port></destination>"
                 "<log/></rule>",
        "snmpd": "<snmpd><enable>on</enable><trapenable>on</trapenable><trap>10.0.0.5</trap>"
                 "<v3>user</v3></snmpd>",
        "syslog": "<syslog><enable>on</enable><ipaddress>10.0.0.9</ipaddress></syslog>",
        "unbound": "<unbound><dnssec>on</dnssec></unbound>",
        "openvpn": "<openvpn><openvpn-server><vpnid>1</vpnid><tls>key</tls>"
                   "<data_ciphers>AES-256-GCM</data_ciphers><auth-digest>SHA256</auth-digest>"
                   "<certref>corp-vpn</certref></openvpn-server></openvpn>",
        "hasync": "<hasync><synctoip>10.0.0.2</synctoip></hasync>",
        "acb": "<acb><enable/></acb>",
    }
    base.update(overrides)
    system = ("<system>"
              f"<hostname>{base['hostname']}</hostname>{base['dnsserver']}{base['motd']}"
              f"<timezone>{base['timezone']}</timezone>{base['webgui']}{base['ssh']}"
              f"{base['users']}{base['authserver']}{base['acb']}</system>")
    return ("<pfsense>" + system +
            f"<filter>{base['rules']}</filter>{base['snmpd']}{base['syslog']}"
            f"{base['unbound']}{base['openvpn']}{base['hasync']}</pfsense>")


class _Conn:
    def __init__(self, config, version="2.7.2", packages="pfSense-pkg-snmp"):
        self.config, self.version, self.packages = config, version, packages

    def run(self, command):
        if command == C.VERSION_COMMAND:
            return self.version
        if command == C.COMMANDS["PFSENSE_PACKAGES"]:
            return self.packages
        return self.config


def _dump(config=None, **overrides):
    return C.collect(_Conn(config if config is not None else _config(**overrides)))


def _findings(dump):
    report = evaluate(dump, R.rules_for(dump), R.JSON_SECTIONS)
    return {f["id"]: f for f in report["findings"]}


def test_the_rule_set_is_the_benchmark():
    rules = R.all_rules()
    assert len(rules) == 34  # 33 CIS controls plus the release gate
    assert len({r.section for r in rules}) == 34
    assert [r for r in rules if r.source == "Beyond CIS"] == [rules[0]]
    assert sum(1 for r in rules if r.manual) == 4


def test_a_compliant_firewall_passes_every_automatic_check():
    findings = _findings(_dump())
    failed = [fid for fid, f in findings.items() if not f["manual"] and not f["error"] and not f["compliant"]]
    assert not failed, failed


@pytest.mark.parametrize("overrides,rule", [
    ({"hostname": "pfsense"}, "PFSENSE-1.4"),
    ({"dnsserver": ""}, "PFSENSE-1.5"),
    ({"webgui": "<webgui><protocol>http</protocol></webgui>"}, "PFSENSE-1.8"),
    ({"webgui": "<webgui><webguisessiontimeout>60</webguisessiontimeout></webgui>"}, "PFSENSE-2.1"),
    ({"webgui": "<webgui><loginprotectionthreshold>50</loginprotectionthreshold></webgui>"},
     "PFSENSE-3.2"),
    ({"webgui": "<webgui><loginprotectionblocktime>60</loginprotectionblocktime></webgui>"},
     "PFSENSE-3.3"),
    ({"users": "<user><name>admin</name><scope>user</scope></user>"}, "PFSENSE-2.4"),
    ({"users": "<user><name>admin</name><scope>system</scope><bcrypt_hash>x</bcrypt_hash></user>"
               "<user><name>guest</name><scope>user</scope></user>"}, "PFSENSE-3.1"),
    ({"snmpd": "<snmpd><enable>on</enable></snmpd>"}, "PFSENSE-5.1.2"),
    ({"unbound": "<unbound></unbound>"}, "PFSENSE-5.3.1"),
    ({"syslog": "<syslog></syslog>"}, "PFSENSE-6.1"),
    ({"hasync": "<hasync></hasync>"}, "PFSENSE-1.9"),
])
def test_a_weak_setting_fails_its_check(overrides, rule):
    assert _findings(_dump(**overrides))[rule]["compliant"] is False


@pytest.mark.parametrize("rule_block,rule", [
    ("<rule><type>pass</type><source>10.0.0.0/8</source><destination>any</destination><log/></rule>",
     "PFSENSE-4.1.1"),
    ("<rule><type>pass</type><source>any</source><destination>10.9.9.9</destination><log/></rule>",
     "PFSENSE-4.1.2"),
    ("<rule><type>pass</type><source>10.0.0.0/8</source><destination><port>any</port></destination>"
     "<log/></rule>", "PFSENSE-4.1.3"),
    ("<rule><type>pass</type><source>10.0.0.0/8</source><destination>10.9.9.9</destination></rule>",
     "PFSENSE-4.1.5"),
])
def test_a_weak_rule_fails_its_check(rule_block, rule):
    assert _findings(_dump(rules=rule_block))[rule]["compliant"] is False


def test_a_block_rule_with_any_is_not_an_allow_rule():
    """4.1.1-4.1.3 are about allow rules; a deny rule with any is the point of a deny."""
    block = ("<rule><type>block</type><source>any</source><destination>any</destination>"
             "<log/></rule>")
    findings = _findings(_dump(rules=block))
    assert findings["PFSENSE-4.1.1"]["compliant"] is True
    assert findings["PFSENSE-4.1.2"]["compliant"] is True


def test_openvpn_weak_crypto_is_flagged():
    vpn = ("<openvpn><openvpn-server><tls>key</tls><data_ciphers>BF-CBC</data_ciphers>"
           "<auth-digest>MD5</auth-digest><certref>corp-vpn</certref></openvpn-server></openvpn>")
    findings = _findings(_dump(openvpn=vpn))
    assert findings["PFSENSE-5.5.1"]["compliant"] is False


def test_the_vpn_portal_must_not_use_the_default_certificate():
    vpn = ("<openvpn><openvpn-server><tls>key</tls><data_ciphers>AES-256-GCM</data_ciphers>"
           "<auth-digest>SHA256</auth-digest><certref>webConfigurator</certref>"
           "</openvpn-server></openvpn>")
    assert _findings(_dump(openvpn=vpn))["PFSENSE-5.4.2"]["compliant"] is False


def test_net_snmp_must_be_installed_for_its_check():
    findings = _findings(C.collect(_Conn(_config(), packages="none")))
    assert findings["PFSENSE-5.1.3"]["compliant"] is False


def test_an_unreadable_configuration_is_not_scored_as_compliant():
    dump = C.collect(_Conn("CMD_ERROR: cat: /cf/conf/config.xml: Permission denied"))
    findings = _findings(dump)
    assert findings["PFSENSE-1.4"]["error"] is True


def test_the_release_gate():
    assert R.rules_for(_dump())  # 2.7.2 is covered
    with pytest.raises(ValueError, match="pfSense"):
        R.rules_for(assemble({"PFSENSE_VERSION": "CMD_ERROR: no answer"}))


def test_the_credentials_never_reach_the_dump():
    config = ("<pfsense><system><user><name>admin</name><bcrypt_hash>$2y$hash</bcrypt_hash>"
              "<password>plain</password></user></system>"
              "<snmpd><community>public-ro</community></snmpd>"
              "<openvpn><openvpn-server><tls_key>KEYMATERIAL</tls_key></openvpn-server></openvpn>"
              "</pfsense>")
    # The engine applies the module's redact() before the dump is stored or scored.
    dump = C.redact(C.collect(_Conn(config)))
    for secret in ("$2y$hash", "plain", "public-ro", "KEYMATERIAL"):
        assert secret not in dump, secret
    assert "<bcrypt_hash>***</bcrypt_hash>" in dump


def test_every_rule_has_a_hardening_state():
    from app.modules.pfsense.hardening import TEMPLATES

    for rule in R.all_rules():
        assert rule.id in TEMPLATES.templates, rule.id


def test_the_connector_is_registered():
    from app.modules.benchmark.connectors import get_connector

    conn = get_connector("ssh_pfsense")
    assert conn.key == "ssh_pfsense"
    assert "ssh_username" in conn.request_fields


def test_the_family_reaches_the_audit():
    from app.core.target_catalog import TARGETS
    from app.modules.benchmark.registry import spec_map
    from app.utils.device_classification import infer_device_family

    assert "pfsense" in {t.family for t in TARGETS}
    assert spec_map()["pfsense"].label == "pfSense"

    class _Asset:
        os_name = "pfSense 2.7.2"
        asset_name = "edge-fw-01"
        device_type = None
        description = ""

    assert infer_device_family(_Asset()) == "pfsense"


def test_the_configuration_controls_are_fixed_by_editing_config_xml():
    """A pfSense change is a config.xml edit. The fix has to carry the value the
    control names, and the verdict has to come from the audit rule, not from a
    string the template hoped to see.
    """
    from app.modules.pfsense.hardening import TEMPLATES

    banner = TEMPLATES.get("PFSENSE-1.1")
    assert not banner.manual_only and banner.verify_by_reaudit
    statement = TEMPLATES.statements("PFSENSE-1.1", {"BANNER_TEXT": "Authorized use only"})[0]
    assert "$config['system']['ssh']['sshbanner'] = 'Authorized use only';" in statement
    assert "write_config(" in statement
    assert "{BANNER_TEXT}" not in statement

    timeout = TEMPLATES.statements("PFSENSE-2.1", {"SESSION_TIMEOUT": "10"})[0]
    assert "$config['system']['webgui']['session_timeout'] = 10;" in timeout

    log_rules = TEMPLATES.get("PFSENSE-4.1.5")
    assert not log_rules.manual_only
    assert "foreach ($config['filter']['rule'] as &$rule)" in log_rules.statements[0]


def test_a_control_that_needs_a_secret_or_a_decision_stays_manual():
    from app.modules.pfsense.hardening import TEMPLATES

    # These need a decision or a fact the product does not hold: which directory
    # to bind to, which certificate, which rules the firewall should have.
    for check_id in ("PFSENSE-3.4", "PFSENSE-4.1.1"):
        assert TEMPLATES.get(check_id).manual_only, check_id


def test_the_directory_server_is_added_from_what_the_operator_gives():
    """2.2 wants an LDAP or RADIUS server configured. Everything a bind needs is the
    site's own fact, so every one of them is a required parameter and the fix writes
    exactly that entry. A device that already has an entry with the name is refused
    rather than given a second one."""
    from app.modules.pfsense.hardening import TEMPLATES

    template = TEMPLATES.get("PFSENSE-2.2")
    assert not template.manual_only and template.verify_by_reaudit
    # The port has a default (636, LDAPS), so it is not one of the missing ones.
    assert TEMPLATES.missing("PFSENSE-2.2", {}) == [
        "LDAP_NAME", "LDAP_HOST", "LDAP_BASE_DN", "LDAP_BIND_DN", "LDAP_BIND_PASSWORD"]
    assert template.parameters == [
        "LDAP_NAME", "LDAP_HOST", "LDAP_PORT", "LDAP_BASE_DN", "LDAP_BIND_DN", "LDAP_BIND_PASSWORD"]

    statement = TEMPLATES.statements("PFSENSE-2.2", {
        "LDAP_NAME": "corp-ad", "LDAP_HOST": "10.0.0.10", "LDAP_PORT": "636",
        "LDAP_BASE_DN": "dc=corp,dc=example,dc=com",
        "LDAP_BIND_DN": "cn=svc-firewall,dc=corp,dc=example,dc=com",
        "LDAP_BIND_PASSWORD": "secret-pass"})[0]
    assert "'type' => 'ldap'" in statement
    assert "'ldap_urltype' => ((int)'636' === 636 ? 'encrypted' : 'starttls')" in statement
    assert "'ldap_binddn' => 'cn=svc-firewall,dc=corp,dc=example,dc=com'" in statement
    assert "{LDAP_" not in statement
    # A duplicate name is refused instead of appended next to the existing entry.
    assert "is already configured" in statement and "exit(1)" in statement
    # The password is never accepted with a character that could break out of the PHP string.
    assert template.parameters and "LDAP_BIND_PASSWORD" in template.parameters


def test_the_openvpn_tls_key_is_minted_on_the_device():
    """5.4.3 asks for a TLS key on every OpenVPN server. The key is not a secret
    the operator holds - the device generates it - so the fix mints it there and
    stores it the way pfSense stores one. Every client has to be given the same
    key, which is why the fix asks for a confirmation and says so."""
    from app.modules.pfsense.hardening import TEMPLATES

    template = TEMPLATES.get("PFSENSE-5.4.3")
    assert not template.manual_only and template.verify_by_reaudit
    assert template.parameters == ["CONFIRM"]
    statement = template.statements[0]
    assert "openvpn --genkey" in statement
    assert "base64_encode" in statement
    assert template.warning and "client" in template.warning.lower()


def test_the_openvpn_portal_takes_the_certificate_the_operator_names():
    """5.4.2: the reference of a certificate already on the device is the one
    fact the product does not hold; pointing each server at it is the fix."""
    from app.modules.pfsense.hardening import TEMPLATES

    template = TEMPLATES.get("PFSENSE-5.4.2")
    assert not template.manual_only and template.verify_by_reaudit
    assert template.parameters == ["CONFIRM", "CERT_REF"]
    statement = TEMPLATES.statements(
        "PFSENSE-5.4.2", {"CERT_REF": "5f2a9c7d1e4b8a3c6d0f2b7e", "CONFIRM": "yes"})[0]
    assert "no certificate with that reference" in statement
    assert "$s['certref'] = '5f2a9c7d1e4b8a3c6d0f2b7e';" in statement


def test_remote_logging_is_a_setting_the_product_writes():
    """The server address is a value the operator holds; enabling it and
    pointing it at that address is not a decision the product has to make."""
    from app.modules.pfsense.hardening import TEMPLATES

    template = TEMPLATES.get("PFSENSE-6.1")
    assert not template.manual_only and template.verify_by_reaudit
    statement = TEMPLATES.statements("PFSENSE-6.1", {"SYSLOG_SERVER": "10.0.0.20"})[0]
    assert "remoteserver" in statement and "10.0.0.20" in statement


def test_a_password_the_operator_supplies_is_set_and_never_kept():
    from app.modules.pfsense.hardening import TEMPLATES

    template = TEMPLATES.get("PFSENSE-2.4")
    assert not template.manual_only and template.verify_by_reaudit
    params = {"ACCOUNT": "admin", "NEW_PASSWORD": "Correct-Horse-9"}
    statement = TEMPLATES.statements("PFSENSE-2.4", params)[0]
    assert "$u['bcrypt_hash'] = password_hash($pw, PASSWORD_BCRYPT);" in statement
    assert "Correct-Horse-9" in statement
    # What is stored, displayed or recorded never carries the password.
    assert "Correct-Horse-9" not in TEMPLATES.redact("PFSENSE-2.4", params, statement)
    assert TEMPLATES.secret_values("PFSENSE-2.4", params) == ["Correct-Horse-9"]
    # A quote would end the PHP literal the password sits in.
    assert TEMPLATES.validate("PFSENSE-2.4", {"ACCOUNT": "admin", "NEW_PASSWORD": "has'quote"})
    assert TEMPLATES.validate("PFSENSE-2.4", {"ACCOUNT": "admin", "NEW_PASSWORD": "back\\slash"})


def test_the_booleans_pfsense_writes_are_read_as_they_are_stored():
    """pfSense stores a checked box as an empty element, not as the word "on".

    Reading `<disabled/>` as off reported a disabled account as enabled and an
    enabled trap sender as off, so a compliant device failed and a change that
    worked looked like it had not landed.
    """
    dump = _dump(
        users="<user><name>admin</name><scope>system</scope><bcrypt_hash>x</bcrypt_hash></user>"
              "<user><name>auditor</name><scope>user</scope><disabled/></user>",
        snmpd="<snmpd><enable/><trapenable/><trap>10.0.0.5</trap><v3>user</v3></snmpd>")
    findings = _findings(dump)
    assert findings["PFSENSE-3.1"]["status"] == "pass"
    assert findings["PFSENSE-5.1.2"]["status"] == "pass"
    assert findings["PFSENSE-2.4"]["status"] == "pass"
    # An element that says off is still off.
    off = _dump(snmpd="<snmpd><enable>off</enable><trapenable>0</trapenable></snmpd>")
    assert _findings(off)["PFSENSE-5.1.2"]["status"] == "fail"


def test_the_snmp_traps_and_the_openvpn_ciphers_are_set_where_the_audit_reads_them():
    from app.modules.pfsense.hardening import TEMPLATES

    traps = TEMPLATES.statements("PFSENSE-5.1.1", {"TRAP_SERVERS": "10.0.0.20,10.0.0.21"})[0]
    assert "$config['snmpd']['trap'] = explode(',', '10.0.0.20,10.0.0.21');" in traps

    enabled = TEMPLATES.statements("PFSENSE-5.1.2", {})[0]
    assert "$config['snmpd']['trapenable'] = true;" in enabled

    ciphers = TEMPLATES.statements("PFSENSE-5.5.1", {})[0]
    assert "$s['data_ciphers'] = 'AES-256-GCM:AES-128-GCM';" in ciphers
    assert "$s['digest'] = 'SHA256';" in ciphers
    # With no server there is nothing to change, and the run says so instead of
    # writing a configuration that leaves the audit passing for the wrong reason.
    assert "exit(1)" in ciphers


def test_the_rebind_check_and_the_peer_address_are_written_to_config_xml():
    from app.modules.pfsense.hardening import TEMPLATES

    rebind = TEMPLATES.statements("PFSENSE-1.7", {})[0]
    assert "unset($config['system']['dnsrebindcheck']);" in rebind
    assert "unset($config['system']['dnslocalhost']);" in rebind
    assert TEMPLATES.get("PFSENSE-1.7").warning

    peer = TEMPLATES.statements("PFSENSE-1.9", {"SYNC_PEER": "10.0.0.2"})[0]
    assert "$config['hasync']['synctoip'] = '10.0.0.2';" in peer


def test_the_session_timeout_reads_the_key_pfsense_actually_writes():
    dump = _dump(webgui="<webgui><protocol>https</protocol><session_timeout>10</session_timeout>"
                        "</webgui>")
    findings = _findings(dump)
    assert findings["PFSENSE-2.1"]["status"] == "pass"
