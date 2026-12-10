"""Exchange Server 2016 and 2019 are each scored against their own document.

The 2016 benchmark numbers 50 controls (1.1-1.18, 2.1-2.21, 3.1-3.11) with
settings the 2019 document does not carry (POP3/IMAP4 login type, UM dial-plan
security, the execution policy, the mailbox quota block). The module used to
reject a 15.1 server outright; these tests pin the 2016 set, the routing
between the two editions and the fail-closed behaviour on a dump that did not
come back.
"""
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest

from app.modules.exchange import rules as R
from app.modules.exchange.hardening import TEMPLATES

MB10 = "10 MB (10,485,760 bytes)"


def _dump(**sections):
    return "\n".join(f"===SECTION:{k}===\n{v}" for k, v in sections.items())


COMPLIANT = _dump(
    EX_VERSION=json.dumps({"AdminDisplayVersion": "Version 15.1 (Build 1591.10)"}),
    EX_SEND=json.dumps([{"Name": "Edge", "MaxMessageSize": MB10, "DNSRoutingEnabled": True,
                         "IgnoreStartTLS": False, "ProtocolLoggingLevel": "Verbose",
                         "DomainSecureEnabled": True}]),
    EX_TRANSPORT=json.dumps({"MaxReceiveSize": MB10, "MaxSendSize": MB10}),
    EX_SENDERID=json.dumps({"Enabled": True}),
    EX_SENDERFILTER=json.dumps({"Enabled": True}),
    EX_SENDERREP=json.dumps({"SenderBlockingEnabled": True, "OpenProxyDetectionEnabled": True}),
    EX_TSERVICE=json.dumps([{"Name": "EX1", "PickupDirectoryMaxRecipientsPerMessage": 5000,
                             "MessageTrackingLogEnabled": True, "ConnectivityLogEnabled": True}]),
    EX_POP=json.dumps([{"Name": "EX1", "LoginType": "SecureLogin"}]),
    EX_IMAP=json.dumps([{"Name": "EX1", "LoginType": "SecureLogin"}]),
    EX_RECEIVE=json.dumps([{"Name": "Default", "MaxMessageSize": MB10,
                            "ProtocolLoggingLevel": "Verbose"}]),
    EX_MAILBOXDB=json.dumps([{
        "Name": "MDB1",
        "IssueWarningQuota": f"1.9 MB ({1991680 * 1024:,} bytes)",
        "ProhibitSendReceiveQuota": f"2.3 MB ({2411520 * 1024:,} bytes)",
        "ProhibitSendQuota": f"2.0 MB ({2097152 * 1024:,} bytes)",
        "MailboxRetention": "30.00:00:00", "RetainDeletedItemsUntilBackup": True,
        "DeletedItemRetention": "14.00:00:00"}]),
    EX_MOBILE=json.dumps([{
        "Name": "Default", "AllowSimplePassword": False, "PasswordHistory": 4,
        "PasswordExpiration": "90.00:00:00", "MinPasswordLength": 4,
        "DevicePolicyRefreshInterval": "1.00:00:00", "AllowNonProvisionableDevices": False,
        "RequireDeviceEncryption": True, "MaxInactivityTimeLock": "00:15:00",
        "AlphanumericPasswordRequired": True, "MaxPasswordFailedAttempts": 10,
        "PasswordEnabled": True}]),
    EX_UM=json.dumps([{"Name": "EX1", "UMStartUpMode": "TLS"}]),
    EX_UMDIALPLAN=json.dumps([{"Name": "DP", "VoIPSecurity": "Secured"}]),
    EX_UMPOLICY=json.dumps([{"Name": "P", "AllowPinlessVoiceMailAccess": False}]),
    EX_RPCCLIENT=json.dumps([{"Server": "EX1", "EncryptionRequired": "True"}]),
    EX_AUDIT=json.dumps({"AdminAuditLogEnabled": True, "AdminAuditLogCmdlets": ["*"]}),
    EX_EXECPOLICY=json.dumps("RemoteSigned"),
    EX_REMOTEDOMAIN=json.dumps([{"Name": "Default", "AutoReplyEnabled": False,
                                 "NDREnabled": False, "AllowedOOFType": "None",
                                 "AutoForwardEnabled": False}]),
    EX_OWA=json.dumps([{"Name": "owa", "BasicAuthentication": False, "SMimeEnabled": True}]),
)

EMPTY = _dump(EX_VERSION=json.dumps({"AdminDisplayVersion": "Version 15.1 (Build 1591.10)"}))
NINETEEN = _dump(EX_VERSION=json.dumps({"AdminDisplayVersion": "Version 15.2 (Build 1544.4)"}))


def test_the_2016_set_is_the_documents_50_controls():
    rules = R.build_rules_2016()
    assert len(rules) == 50
    assert len({r.id for r in rules}) == 50
    assert all(r.id == f"EXCH16-{r.section}" for r in rules)
    sections = [r.section for r in rules]
    assert sections[0] == "1.1" and sections[-1] == "3.11"


@pytest.mark.parametrize("version,builder,count", [
    ("Version 15.1 (Build 1591.10)", R.build_rules_2016, 50),
    ("Version 15.2 (Build 1544.4)", R.build_rules, 55),
])
def test_the_version_selects_its_own_document(version, builder, count):
    rules = R.rules_for(_dump(EX_VERSION=json.dumps({"AdminDisplayVersion": version})))
    assert len(rules) == count
    assert [r.id for r in rules] == [r.id for r in builder()]


def test_the_session_names_the_edition_the_host_runs():
    assert "2016" in R.benchmark_for(COMPLIANT)
    assert "2019" in R.benchmark_for(NINETEEN)


def test_a_compliant_2016_server_passes_every_scored_control():
    failing = [(r.section, r.title) for r in R.build_rules_2016()
               if not r.manual and not r.check_fn(COMPLIANT)]
    assert failing == []


def test_a_dump_that_did_not_come_back_is_never_compliant():
    for rule in R.build_rules_2016():
        if rule.manual:
            continue
        assert rule.check_fn(EMPTY) is False, rule.id


def test_every_2016_control_has_a_remediation():
    for rule in R.build_rules_2016():
        assert rule.remediation and rule.id in TEMPLATES.templates, rule.id
        template = TEMPLATES.templates[rule.id]
        # The document calls one control manual; the rest are run as PowerShell. A template and
        # its rule agree on which is which, and a fix carries the statements that make the change.
        assert template.manual_only == rule.manual, rule.id
        if not template.manual_only:
            assert template.statements, rule.id


def test_the_2016_and_2019_ids_do_not_collide():
    ids = {r.id for r in R.all_rules()}
    assert len(ids) == len(R.build_rules()) + len(R.build_rules_2016())


def test_a_byte_quantified_size_is_read_in_either_power_shell_form():
    assert R._bytes("25 MB (26,214,400 bytes)") == 26214400
    assert R._bytes("26,214,400 bytes") == 26214400
    assert R._bytes("10240") == 10240
    assert R._bytes("") is None
