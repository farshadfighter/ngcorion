"""The Microsoft Exchange Server module: its rules and its hardening coverage.

The rule set is the 55 controls of the CIS Microsoft Exchange Server 2019
Benchmark v1.0.1, numbered as that document numbers them.
"""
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
MB25 = "25 MB (26,214,400 bytes)"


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
                        "InternalUrl": url, "ExternalUrl": url, "SMimeEnabled": True}])


def _receive(**overrides):
    connector = {"Name": "Default EX01", "TransportRole": "HubTransport", "AuthMechanism": "Tls, BasicAuth",
                 "PermissionGroups": "ExchangeUsers, ExchangeServers", "RequireTLS": True,
                 "Fqdn": "mail.example.com", "MaxMessageSize": MB25, "ConnectionTimeout": "00:05:00",
                 "Banner": "220 SMTP Server Ready", "ProtocolLoggingLevel": "Verbose"}
    connector.update(overrides)
    return json.dumps([connector])


def _send(**overrides):
    connector = {"Name": "Internet", "RequireTLS": True, "TlsAuthLevel": None, "Fqdn": "mail.example.com",
                 "MaxMessageSize": MB25, "ConnectionInactivityTimeOut": "00:10:00",
                 "DNSRoutingEnabled": True, "IgnoreStartTLS": False, "DomainSecureEnabled": True,
                 "ProtocolLoggingLevel": "Verbose"}
    connector.update(overrides)
    return json.dumps([connector])


def _mobile(**overrides):
    policy = {"Name": "Default", "AllowNonProvisionableDevices": False, "PasswordEnabled": True,
              "MinPasswordLength": 4, "RequireDeviceEncryption": True, "AllowSimplePassword": False,
              "PasswordExpiration": "365.00:00:00", "PasswordHistory": 4, "MaxPasswordFailedAttempts": 10,
              "AlphanumericPasswordRequired": True, "MaxInactivityTimeLock": "00:15:00",
              "DevicePolicyRefreshInterval": "1.00:00:00"}
    policy.update(overrides)
    return json.dumps([policy])


def _good_dump(**overrides):
    sections = dict(
        EX_VERSION=json.dumps({"Name": "EX01", "Edition": "Standard",
                               "AdminDisplayVersion": "Version 15.2 (Build 1544.4)",
                               "ServerRole": "Mailbox"}),
        EX_TRANSPORT=json.dumps({"InternalSMTPServers": [], "MaxSendSize": MB25, "MaxReceiveSize": MB25}),
        EX_RECEIVE=_receive(),
        EX_SEND=_send(),
        EX_OWA=_directories(),
        EX_ECP=_directories("https://mail.example.com/ecp"),
        EX_EAS=_directories("https://mail.example.com/Microsoft-Server-ActiveSync"),
        EX_AGENTS=json.dumps([{"Name": "Attachment Filtering Agent", "Enabled": True},
                              {"Name": "Malware Agent", "Enabled": True}]),
        EX_ATTACHMENT=json.dumps([{"Name": "exe", "Type": "FileExtension", "FileExtension": "exe"}]),
        EX_AUDIT=json.dumps({"AdminAuditLogEnabled": True, "LogLevel": "Medium"}),
        EX_ROLES=json.dumps(["admin1", "admin2"]),
        EX_REGISTRY=_registry(),
        EX_SMB=json.dumps({"RequireSecuritySignature": True, "EnableSecuritySignature": True}),
        EX_MOBILE=_mobile(),
        EX_SENDERID=json.dumps({"Name": "Default", "Enabled": True, "SpoofedDomainAction": "Reject"}),
        EX_SENDERFILTER=json.dumps({"Name": "Default", "Enabled": True, "Action": "Reject",
                                    "BlankSenderBlockingEnabled": True}),
        EX_SENDERREP=json.dumps({"SenderBlockingEnabled": True, "OpenProxyDetectionEnabled": True,
                                 "SrlBlockThreshold": 6}),
        EX_CONTENTFILTER=json.dumps({"Name": "Default", "QuarantineMailbox": "spam@example.com",
                                     "SCLQuarantineEnabled": True, "SCLQuarantineThreshold": 6}),
        EX_RECIPIENTFILTER=json.dumps({"Name": "Default", "Enabled": True,
                                       "RecipientValidationEnabled": True}),
        EX_MAILBOXDB=json.dumps([{"Name": "Mailbox Database", "IssueWarningQuota": "1.9 GB (2,040,109,465 bytes)",
                                  "DeletedItemRetention": "14.00:00:00",
                                  "ProhibitSendReceiveQuota": "2.3 GB (2,469,396,480 bytes)",
                                  "ProhibitSendQuota": "2 GB (2,147,483,648 bytes)",
                                  "MailboxRetention": "30.00:00:00",
                                  "RetainDeletedItemsUntilBackup": True}]),
        EX_ORG=json.dumps({"Name": "Contoso", "Identity": "Contoso", "CustomerFeedbackEnabled": False}),
        EX_REMOTEDOMAIN=json.dumps([{"Name": "Default", "NDREnabled": False, "AllowedOOFType": "None",
                                     "AutoReplyEnabled": False, "AutoForwardEnabled": False}]),
        EX_RPCCLIENT=json.dumps([{"Server": "EX01", "EncryptionRequired": True}]),
        EX_SERVICES=json.dumps([{"Name": "MSExchangePOP3", "Status": "Stopped", "StartType": "Disabled"},
                                {"Name": "MSExchangePOP3BE", "Status": "Stopped", "StartType": "Disabled"},
                                {"Name": "MSExchangeImap4", "Status": "Stopped", "StartType": "Disabled"},
                                {"Name": "MSExchangeIMAP4BE", "Status": "Stopped", "StartType": "Disabled"}]),
        EX_TSERVICE=json.dumps([{"Name": "EX01", "PickupDirectoryPath": "", "ConnectivityLogEnabled": True,
                                 "MessageTrackingLogEnabled": True}]),
    )
    sections.update(overrides)
    return assemble(sections)


def _findings(dump):
    report = evaluate(dump, R.build_rules(), R.JSON_SECTIONS)
    return {f["id"]: f for f in report["findings"]}


def test_the_rule_set_is_the_documents_55_controls():
    rules = R.build_rules()
    assert len(rules) == 55
    assert [r.section for r in rules][:3] == ["1.1", "1.2", "1.3"]
    assert rules[-1].section == "4.5"


def test_a_compliant_server_passes_every_automatic_check():
    findings = _findings(_good_dump())
    failed = [fid for fid, f in findings.items() if not f["manual"] and not f["error"] and not f["compliant"]]
    assert not failed, failed


@pytest.mark.parametrize("section,value,rule", [
    ("EX_SENDERID", json.dumps({"Enabled": True, "SpoofedDomainAction": "StampStatus"}), "EXCH-1.1"),
    ("EX_SENDERFILTER", json.dumps({"Enabled": False, "Action": "Reject",
                                    "BlankSenderBlockingEnabled": True}), "EXCH-1.2"),
    ("EX_SENDERREP", json.dumps({"SenderBlockingEnabled": True, "OpenProxyDetectionEnabled": True,
                                 "SrlBlockThreshold": 7}), "EXCH-1.3"),
    ("EX_SENDERFILTER", json.dumps({"Enabled": True, "Action": "Reject",
                                    "BlankSenderBlockingEnabled": False}), "EXCH-1.4"),
    ("EX_CONTENTFILTER", json.dumps({"SCLQuarantineEnabled": False, "SCLQuarantineThreshold": 6}), "EXCH-1.6"),
    ("EX_AGENTS", json.dumps([{"Name": "Attachment Filtering Agent", "Enabled": False}]), "EXCH-1.8"),
    ("EX_RECEIVE", _receive(MaxMessageSize="10 MB (10,485,760 bytes)"), "EXCH-1.9"),
    ("EX_TSERVICE", json.dumps([{"Name": "EX01", "PickupDirectoryPath": "C:\\Pickup"}]), "EXCH-1.10"),
    ("EX_RECIPIENTFILTER", json.dumps({"Enabled": False, "RecipientValidationEnabled": True}), "EXCH-1.11"),
    ("EX_RECEIVE", _receive(AuthMechanism="Tls"), "EXCH-1.12"),
])
def test_a_weak_setting_fails_its_check(section, value, rule):
    findings = _findings(_good_dump(**{section: value}))
    assert findings[rule]["compliant"] is False


@pytest.mark.parametrize("section,value,rule", [
    ("EX_MAILBOXDB", json.dumps([{"Name": "DB", "DeletedItemRetention": "7.00:00:00"}]), "EXCH-2.1.2"),
    ("EX_MAILBOXDB", json.dumps([{"Name": "DB", "MailboxRetention": "14.00:00:00"}]), "EXCH-2.1.5"),
    ("EX_MAILBOXDB", json.dumps([{"Name": "DB", "RetainDeletedItemsUntilBackup": False}]), "EXCH-2.1.6"),
    ("EX_TRANSPORT", json.dumps({"MaxSendSize": "10 MB (10,485,760 bytes)"}), "EXCH-2.2.2"),
    ("EX_TRANSPORT", json.dumps({"MaxReceiveSize": "10 MB (10,485,760 bytes)"}), "EXCH-2.2.3"),
    ("EX_SEND", _send(MaxMessageSize="10 MB (10,485,760 bytes)"), "EXCH-2.2.4"),
    ("EX_SEND", _send(ConnectionInactivityTimeOut="00:05:00"), "EXCH-2.2.6"),
    ("EX_RECEIVE", _receive(ConnectionTimeout="00:10:00"), "EXCH-2.2.7"),
    ("EX_SEND", _send(DNSRoutingEnabled=False), "EXCH-2.2.8"),
    ("EX_SEND", _send(IgnoreStartTLS=True), "EXCH-2.2.9"),
    ("EX_SEND", _send(DomainSecureEnabled=False), "EXCH-2.2.10"),
    ("EX_REMOTEDOMAIN", json.dumps([{"Name": "Default", "NDREnabled": True}]), "EXCH-2.3.1"),
    ("EX_REMOTEDOMAIN", json.dumps([{"Name": "Default", "AllowedOOFType": "InternalLegacy"}]), "EXCH-2.3.2"),
    ("EX_REMOTEDOMAIN", json.dumps([{"Name": "Default", "AutoReplyEnabled": True}]), "EXCH-2.3.3"),
    ("EX_REMOTEDOMAIN", json.dumps([{"Name": "Default", "AutoForwardEnabled": True}]), "EXCH-2.3.4"),
    ("EX_OWA", _directories().replace('"SMimeEnabled": true', '"SMimeEnabled": false'), "EXCH-2.3.5"),
    ("EX_RPCCLIENT", json.dumps([{"Server": "EX01", "EncryptionRequired": False}]), "EXCH-2.3.6"),
    ("EX_ORG", json.dumps({"CustomerFeedbackEnabled": True}), "EXCH-2.4.4"),
    ("EX_RECEIVE", _receive(Banner="220 mail.example.com ESMTP"), "EXCH-2.4.5"),
])
def test_an_expanded_weak_setting_fails_its_check(section, value, rule):
    findings = _findings(_good_dump(**{section: value}))
    assert findings[rule]["compliant"] is False


@pytest.mark.parametrize("override,rule", [
    ({"AllowSimplePassword": True}, "EXCH-3.1"),
    ({"AllowNonProvisionableDevices": True}, "EXCH-3.2"),
    ({"PasswordHistory": 2}, "EXCH-3.3"),
    ({"MinPasswordLength": 2}, "EXCH-3.4"),
    ({"MaxPasswordFailedAttempts": 12}, "EXCH-3.5"),
    ({"PasswordExpiration": "400.00:00:00"}, "EXCH-3.6"),
    ({"DevicePolicyRefreshInterval": "2.00:00:00"}, "EXCH-3.7"),
    ({"AlphanumericPasswordRequired": False}, "EXCH-3.8"),
    ({"RequireDeviceEncryption": False}, "EXCH-3.9"),
    ({"PasswordEnabled": False}, "EXCH-3.10"),
    ({"MaxInactivityTimeLock": "00:30:00"}, "EXCH-3.11"),
])
def test_a_weak_device_policy_fails_its_check(override, rule):
    findings = _findings(_good_dump(EX_MOBILE=_mobile(**override)))
    assert findings[rule]["compliant"] is False


@pytest.mark.parametrize("section,value,rule", [
    ("EX_RECEIVE", _receive(ProtocolLoggingLevel="None"), "EXCH-4.1"),
    ("EX_AUDIT", json.dumps({"AdminAuditLogEnabled": False}), "EXCH-4.2"),
    ("EX_TSERVICE", json.dumps([{"Name": "EX01", "ConnectivityLogEnabled": False}]), "EXCH-4.3"),
    ("EX_SEND", _send(ProtocolLoggingLevel="None"), "EXCH-4.4"),
    ("EX_TSERVICE", json.dumps([{"Name": "EX01", "MessageTrackingLogEnabled": False}]), "EXCH-4.5"),
])
def test_a_weak_logging_setting_fails_its_check(section, value, rule):
    findings = _findings(_good_dump(**{section: value}))
    assert findings[rule]["compliant"] is False


def test_a_service_that_is_not_disabled_is_flagged():
    services = json.dumps([{"Name": "MSExchangePOP3", "Status": "Running", "StartType": "Automatic"},
                           {"Name": "MSExchangePOP3BE", "Status": "Running", "StartType": "Automatic"}])
    assert _findings(_good_dump(EX_SERVICES=services))["EXCH-2.4.1"]["compliant"] is False


def test_a_missing_section_is_not_scored_as_compliant():
    findings = _findings(_good_dump(EX_AUDIT=""))
    assert findings["EXCH-4.2"]["error"] is True


def test_a_rejected_command_is_refused():
    with pytest.raises(ValueError, match="Exchange"):
        R.rules_for(assemble({"EX_VERSION": "PS_ERROR: cmdlet not found"}))


def test_an_exchange_2016_server_gets_the_2016_document():
    version = json.dumps({"AdminDisplayVersion": "Version 15.1 (Build 2507.6)"})
    rules = R.rules_for(assemble({"EX_VERSION": version}))
    assert rules and all(r.id.startswith("EXCH16-") for r in rules)


def test_every_rule_has_a_hardening_state():
    from app.modules.exchange.hardening import TEMPLATES

    for rule in R.build_rules():
        assert rule.id in TEMPLATES.templates, rule.id
