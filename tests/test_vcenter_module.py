"""The VMware vCenter module: its rules and its hardening coverage."""
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest

from app.modules.benchmark.rules import assemble, evaluate
from app.modules.vcenter import rules as R


def _future(years=5):
    return (datetime.now(timezone.utc) + timedelta(days=365 * years)).strftime("%Y-%m-%d")


def _past(years=1):
    return (datetime.now(timezone.utc) - timedelta(days=365 * years)).strftime("%Y-%m-%d")


def _good_dump(**overrides):
    sections = dict(
        VC_VERSION="version = 8.0.2.00100",
        VC_SSHD="PermitRootLogin prohibit-password\nPasswordAuthentication no\n",
        VC_NTP="server 10.0.0.5\n*10.0.0.5 .LOCL. 2 u 64 377 1.234\n",
        VC_SYSLOG="*.* @10.0.0.6:514\n",
        VC_VPXD="<?xml version=\"1.0\"?>\n<config><vpxd>...</vpxd></config>",
        VC_SERVICES="Running:\n  vmware-vpxd\n  vmafdd\n  vmdird\nStopped:\n  vmware-updatemgr\n",
        VC_CERT=f"###STORE:MACHINE_SSL_CERT\nAlias : __MACHINE_CERT\nIssuer : CN=Corp CA\nNot After : {_future()}\nEND",
        VC_FILES="/etc/vmware-vpx/vpxd.cfg|640|root|root\n/etc/ssh/sshd_config|600|root|root\n",
        VC_SSO="<session-timeout>15</session-timeout>",
        VC_VAMI="http_port=80",
        VC_SNMP="(no output)",
        VC_LOCKDOWN="(no output)",
        VC_SSO_ADMIN="admin\nvpxd-admin",
        VC_DB="1.2G\t/storage/db/vpostgres",
        VC_CRON="(no output)",
        VC_TLS="<ssl protocol=\"TLSv1.2,TLSv1.3\"/>",
    )
    sections.update(overrides)
    return assemble(sections)


def _findings(dump):
    report = evaluate(dump, R.build_rules(), R.JSON_SECTIONS)
    return {f["id"]: f for f in report["findings"]}


def test_a_compliant_appliance_passes_every_automatic_check():
    findings = _findings(_good_dump())
    failed = [fid for fid, f in findings.items() if not f["manual"] and not f["error"] and not f["compliant"]]
    assert not failed, failed


@pytest.mark.parametrize("section,value,rule", [
    ("VC_SSHD", "PermitRootLogin yes", "VC-2.1"),
    ("VC_SSHD", "PasswordAuthentication yes", "VC-2.2"),
    ("VC_NTP", "(no output)", "VC-3.1"),
    ("VC_SYSLOG", "(no output)", "VC-3.2"),
    ("VC_SERVICES", "Running:\n  vmafdd\nStopped:\n  vmware-vpxd\n", "VC-7.1"),
    ("VC_SSO", "<session-timeout>60</session-timeout>", "VC-4.3"),
])
def test_a_weak_setting_fails_its_check(section, value, rule):
    findings = _findings(_good_dump(**{section: value}))
    assert findings[rule]["compliant"] is False


@pytest.mark.parametrize("section,value,rule", [
    ("VC_TLS", '<ssl protocol="TLSv1,TLSv1.2"/>', "VC-6.3"),
    ("VC_SNMP", "community public", "VC-7.2"),
    ("VC_LOCKDOWN", "lockdown = false", "VC-8.5"),
    ("VC_SSO_ADMIN", "", "VC-4.5"),
    ("VC_FILES", "/etc/vmware-vpx/vpxd.cfg|640|nobody|nobody", "VC-4.4"),
])
def test_an_expanded_weak_setting_fails_its_check(section, value, rule):
    findings = _findings(_good_dump(**{section: value}))
    assert findings[rule]["compliant"] is False


def test_an_expired_certificate_is_flagged():
    dump = _good_dump(VC_CERT=f"Alias : __MACHINE_CERT\nIssuer : CN=Corp CA\nNot After : {_past()}")
    assert _findings(dump)["VC-6.1"]["compliant"] is False


def test_the_default_vmware_issuer_is_flagged():
    dump = _good_dump(VC_CERT=f"Alias : __MACHINE_CERT\nIssuer : CN=CA, O=VMware\nNot After : {_future()}")
    assert _findings(dump)["VC-6.2"]["compliant"] is False


def test_a_world_readable_vpxd_cfg_is_flagged():
    dump = _good_dump(VC_FILES="/etc/vmware-vpx/vpxd.cfg|644|root|root\n")
    assert _findings(dump)["VC-4.2"]["compliant"] is False


def test_a_rejected_command_is_not_scored():
    findings = _findings(_good_dump(VC_VPXD="CMD_ERROR: permission denied"))
    assert findings["VC-4.1"]["error"] is True


def test_the_description_names_the_release():
    assert R.describe(_good_dump()) == "VMware vCenter 8.0.2.00100"


def test_every_rule_has_a_hardening_state():
    from app.modules.vcenter.hardening import TEMPLATES

    for rule in R.build_rules():
        assert rule.id in TEMPLATES.templates, rule.id
