"""
IIS 10 module (CIS Microsoft IIS 10): rules on sample collector output of a
Windows Server 2022 web server (tests/iis_sample.py - built, not captured),
collection failures, the remediation templates and the audit -> fix flow
through the benchmark engine against a simulated host.
"""
import sys
from pathlib import Path

import pytest
from sqlalchemy.orm import Session

from app.core.database import engine as db_engine
from app.models import Asset, AuditResult, User
from app.models.asset_types import AssetType
from app.models.audit import CheckStatus, DeviceType
from app.modules.benchmark.audit_service import BenchmarkAuditService
from app.modules.benchmark.hardening_service import BenchmarkHardeningService
from app.modules.benchmark.rules import assemble, evaluate
from app.modules.iis import rules as R
from app.modules.iis.collect import iis_commands
from app.modules.iis.hardening import TEMPLATES
from app.modules.iis.spec import SPEC

sys.path.insert(0, str(Path(__file__).parent))
import iis_sample as S  # noqa: E402
from benchmark_fakes import FakeHost, install  # noqa: E402


def run(dump):
    report = evaluate(dump, R.rules_for(dump), R.JSON_SECTIONS)
    return report, {f["id"]: f["status"] for f in report["findings"]}


def evidence(dump, rid):
    report, _ = run(dump)
    return next(f["evidence"] for f in report["findings"] if f["id"] == rid)


class TestRules:
    def test_rule_set(self):
        rules = R.all_rules()
        assert len({r.id for r in rules}) == len(rules) == 62
        # 14 controls of v1.2.1 plus three of v1.8.0 that document marks Not Scored,
        # and four more (5.2, 7.12, 7.14A, 7.15A) the documents mark Not Scored: they
        # were scored as failures, which no fix could ever clear.
        assert sum(r.manual for r in rules) == 21
        assert all(r.source == "CIS" for r in rules)
        newest = R.build_rules()
        assert len(newest) == 55
        sections = [tuple(int(p) for p in r.section.split(".")) for r in newest]
        assert sections == sorted(sections)

    def test_collection_reads_no_content_or_secrets(self):
        text = " ".join(iis_commands().values())
        assert "Get-Content" not in text and "decryptionKey" not in text and "validationKey" not in text

    def test_saved_sample_matches(self):
        saved = (Path(__file__).parent / "mock_data" / "iis" / "web01_2022_dump.txt").read_text()
        assert saved == S.dump()

    @pytest.mark.parametrize("rid, expected", [
        ("IIS-1.1", "skipped"), ("IIS-1.2", "fail"), ("IIS-1.3", "fail"), ("IIS-1.4", "fail"), ("IIS-1.5", "fail"),
        ("IIS-1.6", "fail"), ("IIS-1.7", "pass"), ("IIS-2.1", "skipped"), ("IIS-2.2", "skipped"),
        ("IIS-2.3", "fail"), ("IIS-2.4", "fail"),
        ("IIS-2.5", "pass"), ("IIS-2.6", "pass"), ("IIS-2.7", "pass"), ("IIS-2.8", "pass"),
        ("IIS-3.1", "skipped"), ("IIS-3.2", "fail"), ("IIS-3.3", "pass"), ("IIS-3.4", "pass"),
        ("IIS-3.8", "pass"), ("IIS-3.9", "pass"), ("IIS-3.10", "fail"), ("IIS-3.11", "skipped"),
        ("IIS-3.12", "skipped"), ("IIS-4.1", "skipped"), ("IIS-4.4", "fail"), ("IIS-4.6", "skipped"),
        ("IIS-4.8", "skipped"), ("IIS-4.11", "skipped"), ("IIS-5.1", "fail"), ("IIS-5.2", "skipped"),
        ("IIS-5.3", "skipped"), ("IIS-6.1", "skipped"), ("IIS-6.2", "skipped"),
        ("IIS-7.1", "skipped"), ("IIS-7.2", "pass"), ("IIS-7.4", "fail"), ("IIS-7.5", "pass"), ("IIS-7.6", "pass"),
        ("IIS-7.8", "fail"), ("IIS-7.9", "pass"), ("IIS-7.10", "fail"), ("IIS-7.11", "pass"),
        ("IIS-7.12", "skipped"),
    ])
    def test_sample_verdicts(self, rid, expected):
        assert run(S.dump())[1][rid] == expected

    @pytest.mark.parametrize("rid, text", [
        ("IIS-1.1", "Default Web Site"),
        ("IIS-6.1", "FTP installed"),
        ("IIS-7.1", "HTTPS sites without HSTS"),
        ("IIS-4.8", "accessPolicy"),
        ("IIS-3.11", "XPoweredByHeader"),
    ])
    def test_a_manual_control_still_shows_what_was_measured(self, rid, text):
        assert text in evidence(S.dump(), rid)

    def test_site_override_is_seen(self):
        # Debug is off at the server, on in one site's web.config.
        assert "intranet" in evidence(S.dump(), "IIS-3.2") and "server" not in evidence(S.dump(), "IIS-3.2")

    def test_server_level_value_is_seen(self):
        srv = S.with_("IIS_SERVER", ErrorMode="Detailed")
        assert run(S.dump(IIS_SERVER=srv))[1]["IIS-3.4"] == "fail"

    def test_hsts_only_concerns_https_sites(self):
        sites = S.with_("IIS_SITES")
        for s in sites["Sites"]:
            if s["Name"] == "intranet":
                s["Hsts"] = "True"
        assert "HTTPS sites without HSTS: none" in evidence(S.dump(IIS_SITES=sites), "IIS-7.1")

    def test_installed_ftp_is_checked(self):
        host = S.with_("IIS_HOST")
        host["Features"] = dict(host["Features"], **{"Web-Ftp-Server": True})
        srv = S.with_("IIS_SERVER", FtpControlChannel="SslAllow", FtpDataChannel="SslRequire", FtpDenyByFailure="True")
        d = S.dump(IIS_HOST=host, IIS_SERVER=srv)
        assert "control = SslAllow" in evidence(d, "IIS-6.1")
        assert "denyByFailure = True" in evidence(d, "IIS-6.2")

    def test_basic_auth_without_ssl(self):
        _, st = run(S.dump(IIS_SERVER=S.with_("IIS_SERVER", BasicAuth="True", AccessSslFlags="")))
        assert st["IIS-2.6"] == "fail"
        _, st = run(S.dump(IIS_SERVER=S.with_("IIS_SERVER", BasicAuth="True", AccessSslFlags="Ssl, Ssl128")))
        assert st["IIS-2.6"] == "pass"

    def test_handler_write_and_script(self):
        d = S.dump(IIS_SERVER=S.with_("IIS_SERVER", HandlersAccessPolicy="Read, Write, Script"))
        assert "Read, Write, Script" in evidence(d, "IIS-4.8")

    def test_missing_section_is_error(self):
        # 3.12 is Manual in v1.2.1, so the test uses an Automated control whose
        # section the server did not return.
        _, st = run(S.dump(IIS_SERVER=S.with_("IIS_SERVER", MaxUrl="N/A")))
        assert st["IIS-4.2"] == "error"

    def test_tls_protocol_needs_both_values(self):
        sch = S.with_("SCHANNEL", **{"Protocols\\TLS 1.0\\Server": {"Enabled": 0}})
        assert run(S.dump(SCHANNEL=sch))[1]["IIS-7.4"] == "fail"
        sch = S.with_("SCHANNEL", **{"Protocols\\TLS 1.0\\Server": {"Enabled": 0, "DisabledByDefault": 1}})
        assert run(S.dump(SCHANNEL=sch))[1]["IIS-7.4"] == "pass"

    def test_failed_section_is_error(self):
        d = assemble(dict(S.sections(), SCHANNEL="PS_ERROR: Access is denied"))
        _, st = run(d)
        assert st["IIS-7.2"] == st["IIS-7.11"] == "error" and st["IIS-1.7"] == "pass"

    def test_host_without_iis_is_refused(self):
        d = assemble(dict(S.sections(), IIS_SERVER="PS_ERROR: The specified module 'WebAdministration' was not loaded"))
        with pytest.raises(ValueError, match="IIS is not installed"):
            R.rules_for(d)

    def test_describe(self):
        assert R.describe(S.dump()) == "IIS 10.0 on Windows Server 2022, 3 sites"


class TestEditions:
    """Each IIS document scores the host with its own numbering and status."""

    @pytest.mark.parametrize("version, edition", [
        ("7.0", "CIS Microsoft IIS 7 Benchmark v1.8.0"),
        ("7.5", "CIS Microsoft IIS 7 Benchmark v1.8.0"),
        ("8.0", "CIS Microsoft IIS 8 Benchmark v1.5.0"),
        ("8.5", "CIS Microsoft IIS 8 Benchmark v1.5.0"),
        ("10.0", "CIS Microsoft IIS 10 Benchmark v1.2.1"),
    ])
    def test_the_host_version_selects_the_document(self, version, edition):
        host = S.with_("IIS_HOST", IisVersion=version)
        assert R.benchmark_for(S.dump(IIS_HOST=host)) == edition

    def test_a_version_without_a_document_is_refused(self):
        host = S.with_("IIS_HOST", IisVersion="6.0")
        with pytest.raises(ValueError, match="IIS 7, 8 and 10"):
            R.rules_for(S.dump(IIS_HOST=host))

    @pytest.mark.parametrize("edition, count, scored", [
        ("CIS Microsoft IIS 7 Benchmark v1.8.0", 54, 41),
        ("CIS Microsoft IIS 8 Benchmark v1.5.0", 55, 42),
        ("CIS Microsoft IIS 10 Benchmark v1.2.1", 55, 39),
    ])
    def test_each_document_carries_its_own_controls_and_status(self, edition, count, scored):
        rules = R.build_rules(edition)
        assert len(rules) == count
        assert sum(not r.manual for r in rules) == scored
        assert len({r.section for r in rules}) == count

    def test_section_seven_is_numbered_differently_in_the_archives(self):
        seven = {r.id: r.section for r in R.build_rules("CIS Microsoft IIS 7 Benchmark v1.8.0")}
        eight = {r.id: r.section for r in R.build_rules("CIS Microsoft IIS 8 Benchmark v1.5.0")}
        ten = {r.id: r.section for r in R.build_rules("CIS Microsoft IIS 10 Benchmark v1.2.1")}
        assert seven["IIS-7.9"] == "7.10" and eight["IIS-7.9"] == "7.10" and ten["IIS-7.9"] == "7.9"   # RC4
        assert seven["IIS-7.10"] == "7.12" and ten["IIS-7.10"] == "7.10"                              # AES 128
        assert eight["IIS-7.12"] == "7.14" and ten["IIS-7.12"] == "7.12"    # ordering
        assert seven["IIS-7.14A"] == "7.14" and seven["IIS-7.15A"] == "7.15"  # ordering, per IIS 7.0/7.5
        assert seven["IIS-7.4E"] == "7.4" and "IIS-7.4E" not in ten          # TLS 1.0 enabled (7 only)
        assert "IIS-7.12" not in seven                                       # 7 numbers ordering 7.14/7.15

    def test_the_archive_documents_keep_controls_the_newest_one_dropped(self):
        ten = {r.id for r in R.build_rules("CIS Microsoft IIS 10 Benchmark v1.2.1")}
        for rid in ("IIS-7.9RC2", "IIS-7.11T3", "IIS-3.11enc", "IIS-7.4E", "IIS-7.5E"):
            assert rid not in ten, rid
        seven = {r.id for r in R.build_rules("CIS Microsoft IIS 7 Benchmark v1.8.0")}
        assert {"IIS-7.9RC2", "IIS-7.11T3", "IIS-3.11enc"} <= seven

    def test_every_cipher_of_a_group_is_switched_off(self):
        """7.9 and 7.9RC2 cover several ciphers each. Registering one template per
        cipher under the same id kept only the last one, so three of the four RC4
        ciphers stayed enabled while the fix reported that it had run."""
        from app.modules.iis.hardening import TEMPLATES

        rc4 = TEMPLATES.get("IIS-7.9")
        assert not rc4.manual_only
        assert len(rc4.statements) == 4 and len(rc4.verify_statements) == 4
        for cipher in ("RC4 40/128", "RC4 56/128", "RC4 64/128", "RC4 128/128"):
            assert any(f"Ciphers\\{cipher}" in s for s in rc4.statements), cipher
        rc2 = TEMPLATES.get("IIS-7.9RC2")
        assert len(rc2.statements) == 3

    def test_the_encryption_provider_control_reads_the_key_acl(self):
        ok = S.dump(IIS_CRYPTO=["BUILTIN\\Administrators", "NT AUTHORITY\\SYSTEM"])
        bad = S.dump(IIS_CRYPTO=["BUILTIN\\Administrators", "BUILTIN\\IIS_IUSRS"])
        seven = "CIS Microsoft IIS 7 Benchmark v1.8.0"
        rule = next(r for r in R.build_rules(seven) if r.id == "IIS-3.11enc")
        assert rule.check_fn(ok) is True and rule.check_fn(bad) is False
        assert "IIS_IUSRS" in rule.evidence_fn(bad)

    def test_every_control_of_every_document_has_a_remediation(self):
        for edition in R.EDITIONS:
            for rule in R.build_rules(edition):
                assert rule.id in TEMPLATES.templates, rule.id
                assert rule.remediation, rule.id


class TestTemplates:
    def test_every_rule_has_a_template(self):
        assert set(TEMPLATES.templates) == {r.id for r in R.all_rules()}
        automated = [c for c, t in TEMPLATES.templates.items() if t.statements]
        assert len(automated) == 58

    @pytest.mark.parametrize("rid", ["IIS-1.4", "IIS-1.7", "IIS-3.9", "IIS-4.4", "IIS-7.1", "IIS-7.4", "IIS-7.5", "IIS-7.10"])
    def test_breaking_changes_need_confirmation(self, rid):
        assert TEMPLATES.missing(rid, {}) == ["CONFIRM"]

    def test_safe_changes_apply_directly(self):
        assert TEMPLATES.missing("IIS-3.11", {}) == [] and TEMPLATES.missing("IIS-7.8", {}) == []

    def test_schannel_fixes_need_a_restart(self):
        assert all(TEMPLATES.templates[f"IIS-7.{n}"].requires_restart for n in range(2, 12))

    def test_verifications_are_valid_powershell_shapes(self):
        for cid, t in TEMPLATES.templates.items():
            for v in t.verify_statements:
                assert "-not ($v =" not in v, cid
                assert v.count("{") == v.count("}") and v.count("(") == v.count(")"), cid


@pytest.fixture
def ctx(monkeypatch):
    connection = db_engine.connect()
    trans = connection.begin()
    db = Session(bind=connection, join_transaction_mode="create_savepoint")
    u = User(username="iis-tester", email="iis-tester@example.com", hashed_password="x", role="admin")
    t = AssetType(type_name="Web Server (test)", category="server")
    db.add_all([u, t])
    db.flush()
    a = Asset(asset_name="WEB01", asset_type_id=t.id, ip_address="10.10.0.80", os_name="Windows Server 2022")
    db.add(a)
    db.flush()
    host = install(monkeypatch, FakeHost(iis_commands(), S.sections(), TEMPLATES, ip=a.ip_address))
    monkeypatch.setattr(SPEC, "save_software", None)
    try:
        yield db, u, a, host
    finally:
        db.close()
        trans.rollback()
        connection.close()


CREDS = {"windows_username": "CORP\\webaudit", "windows_password": "Corp-Pass-1", "winrm_port": 5985, "transport": "ntlm"}


CHECKS = [{"check_id": "IIS-3.11", "parameters": {}}, {"check_id": "IIS-1.3", "parameters": {}},
          {"check_id": "IIS-1.4", "parameters": {}}]


def test_iis_hardening_runs_behind_its_own_guard(ctx):
    """IIS has a guard now: IisGuard snapshots applicationHost.config, machine.config, the root
    web.config and the SCHANNEL keys. A run therefore does not need the operator to accept
    hardening without a rollback.
    """
    from app.modules.benchmark.hardening_service import GUARDED_FAMILIES

    assert SPEC.key in GUARDED_FAMILIES
    db, user, asset, _host = ctx
    session = BenchmarkAuditService(SPEC).execute(db, asset.id, user.id, dict(CREDS))
    out = BenchmarkHardeningService(SPEC).batch_execute_selected(
        db, session.id, asset.id, dict(CREDS), CHECKS)
    assert out["successful"] == 2 and out["failed"] == 1
    rows = {r.check_number: r.status for r in db.query(AuditResult).filter_by(session_id=session.id)}
    assert rows["IIS-3.11"] == rows["IIS-1.3"] == CheckStatus.PASS


def test_audit_then_fix(ctx):
    """With the missing rollback explicitly accepted, the fixes run and verify as before."""
    db, user, asset, host = ctx
    session = BenchmarkAuditService(SPEC).execute(db, asset.id, user.id, dict(CREDS))
    assert session.status == "completed" and session.device_type == DeviceType.IIS
    out = BenchmarkHardeningService(SPEC).batch_execute_selected(
        db, session.id, asset.id, dict(CREDS), CHECKS, allow_without_auto_revert=True)
    assert out["successful"] == 2 and out["failed"] == 1
    rows = {r.check_number: r.status for r in db.query(AuditResult).filter_by(session_id=session.id)}
    assert rows["IIS-3.11"] == rows["IIS-1.3"] == CheckStatus.PASS
    assert rows["IIS-1.4"] == CheckStatus.FAIL


def test_wrong_password_is_reported(ctx):
    db, user, asset, host = ctx
    with pytest.raises(Exception):
        BenchmarkAuditService(SPEC).execute(db, asset.id, user.id, dict(CREDS, windows_password="wrong"))


def test_integration_and_classification():
    from app.core.target_catalog import target_for_device_type
    from app.modules.hardening.harden_all.families import get_family
    from app.modules.scheduling.audit_dispatch import SUPPORTED_TECHNOLOGIES
    from app.utils.device_classification import family_matches, infer_device_family
    assert target_for_device_type("iis").icon == "web"
    assert get_family(DeviceType.IIS).capabilities.backup
    assert "iis" in SUPPORTED_TECHNOLOGIES

    def asset(name, os_name, type_name):
        return type("A", (), {"manufacturer": None, "os_name": os_name, "os_version": "", "model": None,
                              "asset_name": name, "asset_type": type("T", (), {"type_name": type_name})()})()
    assert infer_device_family(asset("WEB01", "Windows Server 2022", "IIS Web Server")) == "iis"
    assert infer_device_family(asset("web2", "Ubuntu 22.04", "Apache Web Server")) == "apache"
    assert family_matches("iis", "windows") and family_matches("windows", "iis")
