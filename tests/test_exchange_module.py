"""The Microsoft Exchange Server module: its rules and its hardening coverage."""
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest

from app.modules.benchmark.rules import assemble, evaluate
from app.modules.exchange import rules as R

_S = r"HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols"


def _registry(tls10=0, tls11=0, tls12=1):
    return json.dumps({
        f"{_S}\\TLS 1.0\\Server": json.dumps({"Enabled": tls10, "DisabledByDefault": 1}),
        f"{_S}\\TLS 1.0\\Client": json.dumps({"Enabled": tls10}),
        f"{_S}\\TLS 1.1\\Server": json.dumps({"Enabled": tls11}),
        f"{_S}\\TLS 1.1\\Client": json.dumps({"Enabled": tls11}),
        f"{_S}\\TLS 1.2\\Server": json.dumps({"Enabled": tls12}),
        f"{_S}\\TLS 1.2\\Client": json.dumps({"Enabled": tls12}),
    })


def _directories(url="https://mail.example.com/owa", methods=("Fba",)):
    return json.dumps([{"Name": "Default Web Site", "InternalAuthenticationMethods": list(methods),
                        "ExternalAuthenticationMethods": list(methods),
                        "InternalUrl": url, "ExternalUrl": url}])


def _good_dump(**overrides):
    sections = dict(
        EX_VERSION=json.dumps({"Name": "EX01", "Edition": "Standard",
                               "AdminDisplayVersion": "Version 15.2 (Build 1544.4)",
                               "ServerRole": "Mailbox"}),
        EX_TRANSPORT=json.dumps({"InternalSMTPServers": []}),
        EX_RECEIVE=json.dumps([
            {"Name": "Default EX01", "TransportRole": "HubTransport", "AuthMechanism": "Tls",
             "PermissionGroups": "ExchangeUsers, ExchangeServers", "RequireTLS": True,
             "Fqdn": "mail.example.com"},
            {"Name": "Internal", "TransportRole": "HubTransport", "AuthMechanism": "Tls",
             "PermissionGroups": "ExchangeServers", "RequireTLS": False, "Fqdn": "ex01.internal"},
        ]),
        EX_SEND=json.dumps([{"Name": "Internet", "RequireTLS": True, "TlsAuthLevel": None,
                             "Fqdn": "mail.example.com"}]),
        EX_OWA=_directories(),
        EX_ECP=_directories("https://mail.example.com/ecp"),
        EX_EAS=_directories("https://mail.example.com/Microsoft-Server-ActiveSync"),
        EX_AGENTS=json.dumps([{"Name": "Malware Agent", "Enabled": True},
                              {"Name": "Transport Rule Agent", "Enabled": True}]),
        EX_AUDIT=json.dumps({"AdminAuditLogEnabled": True, "LogLevel": "Medium"}),
        EX_ROLES=json.dumps(["admin1", "admin2"]),
        EX_REGISTRY=_registry(),
        EX_SMB=json.dumps({"RequireSecuritySignature": True, "EnableSecuritySignature": True}),
        EX_MOBILE=json.dumps([{"Name": "Default", "AllowNonProvisionableDevices": False,
                               "PasswordEnabled": True, "MinPasswordLength": 8,
                               "RequireDeviceEncryption": True, "AllowSimplePassword": False,
                               "PasswordExpiration": "90.00:00:00"}]),
        EX_OWA_FEAT=json.dumps([{"Name": "Default", "DirectFileAccessOnPublicComputersEnabled": False,
                                 "DirectFileAccessOnPrivateComputersEnabled": True}]),
        EX_TRANSPORT_RULES=json.dumps([{"Name": "Block exe", "State": "Enabled", "Priority": 0}]),
        EX_ACCEPTED=json.dumps([{"DomainName": "example.com", "DomainType": "Authoritative"}]),
        EX_JOURNAL=json.dumps(0),
        EX_DKIM=json.dumps([{"Domain": "example.com", "Enabled": True, "Status": "Valid"}]),
    )
    sections.update(overrides)
    return assemble(sections)


def _findings(dump):
    report = evaluate(dump, R.build_rules(), R.JSON_SECTIONS)
    return {f["id"]: f for f in report["findings"]}


def test_a_compliant_server_passes_every_automatic_check():
    findings = _findings(_good_dump())
    failed = [fid for fid, f in findings.items() if not f["manual"] and not f["error"] and not f["compliant"]]
    assert not failed, failed


@pytest.mark.parametrize("section,value,rule", [
    ("EX_REGISTRY", _registry(tls10=1), "EXCH-1.2"),
    ("EX_REGISTRY", _registry(tls11=1), "EXCH-1.3"),
    ("EX_REGISTRY", _registry(tls12=0), "EXCH-1.4"),
    ("EX_SEND", json.dumps([{"Name": "Internet", "RequireTLS": False, "TlsAuthLevel": None}]), "EXCH-2.3"),
    ("EX_AUDIT", json.dumps({"AdminAuditLogEnabled": False}), "EXCH-4.2"),
    ("EX_AGENTS", json.dumps([{"Name": "Malware Agent", "Enabled": False}]), "EXCH-4.1"),
    ("EX_ROLES", json.dumps(["a", "b", "c", "d", "e", "f"]), "EXCH-5.1"),
    ("EX_SMB", json.dumps({"RequireSecuritySignature": False, "EnableSecuritySignature": False}), "EXCH-6.1"),
])
def test_a_weak_setting_fails_its_check(section, value, rule):
    findings = _findings(_good_dump(**{section: value}))
    assert findings[rule]["compliant"] is False


@pytest.mark.parametrize("section,value,rule", [
    ("EX_OWA_FEAT", json.dumps([{"Name": "Default",
                                 "DirectFileAccessOnPublicComputersEnabled": True}]), "EXCH-3.5"),
    ("EX_MOBILE", json.dumps([{"Name": "Default", "PasswordEnabled": False,
                               "RequireDeviceEncryption": True, "AllowNonProvisionableDevices": False,
                               "PasswordExpiration": "90.00:00:00"}]), "EXCH-3.6"),
    ("EX_MOBILE", json.dumps([{"Name": "Default", "PasswordEnabled": True,
                               "RequireDeviceEncryption": False, "AllowNonProvisionableDevices": False,
                               "PasswordExpiration": "90.00:00:00"}]), "EXCH-3.7"),
    ("EX_MOBILE", json.dumps([{"Name": "Default", "PasswordEnabled": True,
                               "RequireDeviceEncryption": True, "AllowNonProvisionableDevices": True,
                               "PasswordExpiration": "90.00:00:00"}]), "EXCH-3.8"),
    ("EX_TRANSPORT_RULES", json.dumps([{"Name": "Old", "State": "Disabled"}]), "EXCH-4.4"),
    ("EX_ACCEPTED", json.dumps([{"DomainName": "other.com", "DomainType": "ExternalRelay"}]), "EXCH-4.5"),
    ("EX_DKIM", json.dumps([{"Domain": "example.com", "Enabled": False}]), "EXCH-6.2"),
])
def test_an_expanded_weak_setting_fails_its_check(section, value, rule):
    findings = _findings(_good_dump(**{section: value}))
    assert findings[rule]["compliant"] is False


def test_a_receive_connector_without_tls_is_flagged():
    dump = _good_dump(EX_RECEIVE=json.dumps([
        {"Name": "Client", "TransportRole": "HubTransport", "PermissionGroups": "ExchangeUsers",
         "RequireTLS": False, "Fqdn": "mail.example.com"}]))
    assert _findings(dump)["EXCH-2.1"]["compliant"] is False


def test_an_anonymous_relay_connector_is_flagged():
    dump = _good_dump(EX_RECEIVE=json.dumps([
        {"Name": "Relay", "TransportRole": "HubTransport", "PermissionGroups": "Anonymous",
         "RequireTLS": True, "Fqdn": "mail.example.com"}]))
    assert _findings(dump)["EXCH-2.2"]["compliant"] is False


def test_owa_with_anonymous_authentication_is_flagged():
    dump = _good_dump(EX_OWA=_directories(methods=("Fba", "Anonymous")))
    assert _findings(dump)["EXCH-3.1"]["compliant"] is False


def test_an_http_virtual_directory_is_flagged():
    dump = _good_dump(EX_OWA=_directories(url="http://mail.example.com/owa"))
    assert _findings(dump)["EXCH-3.4"]["compliant"] is False


def test_a_missing_section_is_not_scored_as_compliant():
    findings = _findings(_good_dump(EX_AUDIT=""))
    assert findings["EXCH-4.2"]["error"] is True


def test_a_rejected_command_is_refused():
    with pytest.raises(ValueError, match="Exchange"):
        R.rules_for(assemble({"EX_VERSION": "PS_ERROR: cmdlet not found"}))


def test_every_rule_has_a_hardening_state():
    from app.modules.exchange.hardening import TEMPLATES

    for rule in R.build_rules():
        assert rule.id in TEMPLATES.templates, rule.id
