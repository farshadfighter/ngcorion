"""
Sophos Firewall module (Sophos's hardening guidance), through the XML API.

No Sophos Firewall is available to the test suite. tests/fake_sophos.py
serves a simulated XML API over real HTTPS (self-signed certificate) with
the request and answer formats of SFOS: the module's own client, TLS
pinning, collection, edits and verification run against it unchanged.
The configuration it serves (tests/sophos_sample.py, element names from
Sophos's API reference and SDK) was written here, not captured.
"""
import json
import sys
from pathlib import Path
from xml.etree import ElementTree as ET

import pytest
from sqlalchemy.orm import Session

from app.core import tls_pins
from app.core.database import engine as db_engine
from app.models import Asset, AuditResult, User
from app.models.asset_types import AssetType
from app.models.audit import CheckStatus, DeviceType
from app.modules.benchmark import connectors
from app.modules.benchmark.audit_service import BenchmarkAuditService
from app.modules.benchmark.hardening_service import BenchmarkHardeningService, run_template
from app.modules.benchmark.rules import evaluate, section
from app.modules.benchmark.templates import PLACEHOLDER_RE
from app.modules.sophos import rules as R
from app.modules.sophos.api import SophosAPI, SophosAPIError, parse_xml, sfos_version
from app.modules.sophos.collect import collect, redact, redact_element
from app.modules.sophos.edit import SophosConnection
from app.modules.sophos.hardening import TEMPLATES
from app.modules.sophos.spec import SPEC, collect_software

sys.path.insert(0, str(Path(__file__).parent))
import sophos_sample as S  # noqa: E402
from fake_sophos import FakeSophos  # noqa: E402

DUMP = (Path(__file__).parent / "mock_data" / "sophos" / "sfos20_fw01_sample_dump.txt").read_text()
PARAMS = {"CONFIRM": "yes", "LOCKOUT_ATTEMPTS": "5", "MIN_PASSWORD_LENGTH": "14",
          # A name the firewall does not already carry: a fix that renames it must
          # really send the change, not read the same value back as compliant.
          "HOSTNAME": "fw01.hardened.example.com", "IPS_POLICY": "WAN to DMZ",
          "ZERO_DAY_POLICY": "DefaultProtection"}


@pytest.fixture
def pins(tmp_path, monkeypatch):
    monkeypatch.setenv("SSL_PINS_FILE", str(tmp_path / "pins.json"))
    return tmp_path / "pins.json"


@pytest.fixture
def fw(pins):
    server = FakeSophos()
    yield server
    server.close()


def creds(fw, **kw):
    return {"sophos_username": S.USERNAME, "sophos_password": S.PASSWORD, "sophos_port": fw.port, **kw}


def run(d=DUMP):
    report = evaluate(d, R.rules_for(d))
    return report, {f["id"]: f["status"] for f in report["findings"]}


def evidence(d, rid):
    return next(f["evidence"] for f in run(d)[0]["findings"] if f["id"] == rid)


class TestRules:
    def test_rule_set(self):
        rules = R.all_rules()
        assert len({r.id for r in rules}) == len(rules) == 40
        assert sum(r.manual for r in rules) == 27
        assert {r.source for r in rules} == {"CIS"}

    def test_sample(self):
        report, _ = run()
        assert report["summary"]["error_checks"] == 0
        assert (report["summary"]["passed_scored"], report["summary"]["failed_scored"]) == (3, 10)
        assert R.describe(DUMP) == "SFOS 20.0 (API 2000.1), 3 zones, 5 firewall rules"

    @pytest.mark.parametrize("rid, expected", [
        ("1.1.1", "fail"), ("1.1.2", "fail"), ("1.1.3", "skipped"), ("1.1.4", "skipped"),
        ("1.1.5", "fail"), ("1.1.6", "fail"), ("1.1.7", "skipped"), ("1.1.8", "skipped"),
        ("1.1.9", "skipped"), ("1.1.10", "pass"), ("1.2.1", "fail"), ("1.2.2", "skipped"),
        ("2.1", "skipped"), ("2.2", "skipped"), ("3.1", "skipped"), ("3.2", "fail"),
        ("3.3", "pass"), ("3.4", "skipped"), ("3.5", "skipped"), ("3.6", "skipped"),
        ("3.7", "fail"), ("4.1", "pass"), ("4.2", "fail"), ("4.3", "skipped"),
        ("4.4", "skipped"), ("4.5", "skipped"), ("4.6", "skipped"), ("4.7", "skipped"),
        ("5.1", "skipped"), ("5.2", "skipped"), ("5.3", "skipped"), ("5.4", "fail"),
        ("5.5", "skipped"), ("5.6", "skipped"), ("5.7", "skipped"), ("5.8", "skipped"),
        ("5.9", "skipped"), ("5.10", "fail"), ("5.11", "skipped"), ("5.12", "skipped"),
    ])
    def test_verdicts(self, rid, expected):
        assert run()[1][f"SOPHOS-{rid}"] == expected

    def test_evidence(self):
        assert evidence(DUMP, "SOPHOS-1.1.6").startswith("administration reachable from WAN: web admin")
        assert "Allow SSH from WAN (vendor) (SSH from any host)" in evidence(DUMP, "SOPHOS-1.1.6")
        assert evidence(DUMP, "SOPHOS-1.1.5").startswith("complexity check off; minimum length 8")
        assert evidence(DUMP, "SOPHOS-3.7") == "3 allow rules; not logging: LAN to WAN, Any allow (temporary)"
        assert evidence(DUMP, "SOPHOS-5.10") == "any-to-any allow rules: Any allow (temporary)"
        assert evidence(DUMP, "SOPHOS-5.4") == "WAN allow rules without IPS: Web server inbound"
        assert evidence(DUMP, "SOPHOS-1.1.10") == "hostname = fw01.corp.example.com"
        assert evidence(DUMP, "SOPHOS-1.2.1").startswith("agent on; v1/v2c communities: monitoring")

    def test_api_did_not_answer(self):
        with pytest.raises(ValueError, match="did not answer"):
            R.rules_for("===SECTION:VERSION===\nAPI_ERROR: Sophos API login failed")

    def test_versions(self):
        assert [sfos_version(v) for v in ("1905.1", "2000.1", "2100.1", "2150.1", "x")] == \
            ["19.5", "20.0", "21.0", "21.5", "unknown"]


class TestPrivacy:
    def test_secrets_never_stored(self):
        for secret in ("Fw-Api-Pass-1", "Smtp-Secret-9", "public-ro-2019", "$sfos$7"):
            assert secret not in DUMP
        assert "<CommunityString>***</CommunityString>" in DUMP and "<Password>***</Password>" in DUMP
        # Settings about passwords are kept.
        assert "<MinimumPasswordLengthValue>8</MinimumPasswordLengthValue>" in DUMP

    def test_users_cut_down(self):
        user = section(DUMP, "User").split("</User>")[0]
        assert "<Username>admin</Username>" in user and "EmailID" not in user and "Password" not in user

    def test_redaction_rules(self):
        el = ET.fromstring("<X><EncryptionPassword hashform='mode1'>abc</EncryptionPassword><PresharedKey>k</PresharedKey>"
                           "<PasswordComplexityCheck>Enable</PasswordComplexityCheck><tokenAutoCreation>1</tokenAutoCreation></X>")
        out = ET.tostring(redact_element(el), encoding="unicode")
        assert "abc" not in out and ">k<" not in out and "hashform" not in out
        assert "<PasswordComplexityCheck>Enable" in out and "<tokenAutoCreation>1" in out
        assert redact("<SNMPv3User><AuthenticationPassword>p1</AuthenticationPassword></SNMPv3User>") == \
            "<SNMPv3User><AuthenticationPassword>***</AuthenticationPassword></SNMPv3User>"

    def test_xml_with_dtd_refused(self):
        with pytest.raises(SophosAPIError, match="DTD"):
            parse_xml('<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaa">]><Response>&a;</Response>')


# ── the API client against the simulated firewall ───────────────────────

class TestClient:
    def test_collection_matches_the_stored_sample(self, fw):
        with connectors.CONNECTORS["sophos_api"].open("127.0.0.1", creds(fw)) as conn:
            assert collect(conn) == DUMP
        # The password went in the POST body, never in a URL.
        assert all(path == "/webconsole/APIController" for path, _line in fw.requests)

    def test_wrong_password_and_api_access(self, fw):
        with pytest.raises(PermissionError, match="login failed"):
            with connectors.CONNECTORS["sophos_api"].open("127.0.0.1", creds(fw, sophos_password="nope")):
                pass
        for mode, text in (("api-disabled", "not allowed"), ("ip-not-allowed", "requester IP")):
            fw.mode = mode
            with pytest.raises(PermissionError, match=text):
                SophosAPI("127.0.0.1", fw.port, S.USERNAME, S.PASSWORD).login()

    def test_certificate_is_pinned(self, fw, pins):
        SophosAPI("127.0.0.1", fw.port, S.USERNAME, S.PASSWORD).login()
        pinned = tls_pins.pinned("127.0.0.1", fw.port)
        assert pinned.startswith("SHA256:") and oct(pins.stat().st_mode)[-3:] == "600"
        # A device on the same address that presents another certificate.
        other = FakeSophos()
        try:
            store = json.loads(pins.read_text())
            store[f"[127.0.0.1]:{other.port}"] = pinned
            pins.write_text(json.dumps(store))
            with pytest.raises(tls_pins.TLSPinMismatchError):
                SophosAPI("127.0.0.1", other.port, S.USERNAME, "secret-never-sent").login()
            assert other.requests == []          # nothing - no password - was sent
            assert tls_pins.forget("127.0.0.1", other.port)
            SophosAPI("127.0.0.1", other.port, S.USERNAME, S.PASSWORD).login()
        finally:
            other.close()

    def test_strict_mode_refuses_unknown_devices(self, fw, monkeypatch):
        from app.core.config import settings
        monkeypatch.setattr(settings, "SSH_HOST_KEY_POLICY", "strict")
        with pytest.raises(tls_pins.TLSPinUnknownError):
            SophosAPI("127.0.0.1", fw.port, S.USERNAME, S.PASSWORD).login()

    def test_no_records(self, fw):
        assert SophosAPI("127.0.0.1", fw.port, S.USERNAME, S.PASSWORD).get("SNMPv3User") == []


# ── fixes against the simulated firewall ────────────────────────────────

class TestFixes:
    def test_every_fix_applies_and_verifies(self, fw):
        with connectors.CONNECTORS["sophos_api"].open("127.0.0.1", creds(fw)) as conn:
            results = {cid: run_template(SPEC, conn, cid, PARAMS) for cid, t in TEMPLATES.templates.items()
                       if not t.manual_only}
            # 1.1.6 also requires the WAN local-service ACL exception to go, and that is a
            # hand step: the fix reports failure rather than claiming the control is met.
            assert sorted(k for k, r in results.items() if not r["success"]) == ["SOPHOS-1.1.6"]
            after = run(collect(conn))[1]
            assert all(after[cid] == "pass" for cid, r in results.items() if r["success"])
            assert sorted(k for k, v in after.items() if v == "fail") == [
                "SOPHOS-1.1.6", "SOPHOS-1.2.1", "SOPHOS-5.10"]

    def test_only_named_fields_change(self, fw):
        with connectors.CONNECTORS["sophos_api"].open("127.0.0.1", creds(fw)) as conn:
            run_template(SPEC, conn, "SOPHOS-1.1.6", PARAMS)
        wan = next(z for z in fw.state["Zone"] if z.findtext("Name") == "WAN")
        assert wan.findtext("ApplianceAccess/AdminServices/HTTPS") == "Disable"
        assert wan.findtext("ApplianceAccess/VPNServices/IPsec") == "Enable"      # untouched
        assert wan.findtext("ApplianceAccess/OtherServices/UserPortal") == "Disable"
        lan = next(z for z in fw.state["Zone"] if z.findtext("Name") == "LAN")
        assert lan.findtext("ApplianceAccess/AdminServices/HTTPS") == "Enable"    # other zones too
        # AdminSettings edits send only their section, as the web admin does.
        with connectors.CONNECTORS["sophos_api"].open("127.0.0.1", creds(fw)) as conn:
            run_template(SPEC, conn, "SOPHOS-1.1.1", PARAMS)
        sent = ET.fromstring(fw.sets[-1])
        assert [c.tag for c in sent] == ["LoginSecurity"]
        assert fw.state["AdminSettings"][0].findtext("WebAdminSettings/HTTPSport") == "4444"

    def test_fields_the_firmware_lacks_are_not_invented(self, fw):
        wan = next(z for z in fw.state["Zone"] if z.findtext("Name") == "WAN")
        other = wan.find("ApplianceAccess/OtherServices")
        other.remove(other.find("UserPortal"))      # an older firmware without the user portal
        with connectors.CONNECTORS["sophos_api"].open("127.0.0.1", creds(fw)) as conn:
            run_template(SPEC, conn, "SOPHOS-1.1.6", PARAMS)
        assert wan.find("ApplianceAccess/OtherServices/UserPortal") is None
        assert wan.findtext("ApplianceAccess/AdminServices/SSH") == "Disable"

    def test_refused_change_is_reported(self, fw):
        conn = SophosConnection(SophosAPI("127.0.0.1", fw.port, S.USERNAME, S.PASSWORD))
        with pytest.raises(SophosAPIError, match="refused: 500"):
            conn.execute("SFOS:set AdminSettings LoginSecurity NoSuchField=1")
        assert conn.run("SFOS:set Nothing - a=1") == "API_ERROR: Get Nothing: 541 Operation not supported."


class TestBenchmarkEditions:
    """The two documents number the same controls differently.

    v21 repeats the admin-settings controls as 3.1/3.2 and moves high
    availability to 4.x, threat feeds to 5.x and network protections to 6.x;
    v22 numbers them 2.1/2.2, 3.x, 4.x and 5.x. A host must be scored by the
    numbering of the document for its own release.
    """

    def test_the_v21_edition_carries_the_documents_numbering(self):
        from app.modules.benchmark.versions import apply_edition

        edition = next(e for e in R.EDITIONS if e.key == "21")
        sections = {r.section for r in apply_edition(edition, R.build_rules())}
        assert sections == set(R.SOPHOS_21_MAP)
        assert len(sections) == 36

    def test_the_v22_edition_carries_the_documents_numbering(self):
        from app.modules.benchmark.versions import apply_edition

        edition = next(e for e in R.EDITIONS if e.key == "22")
        sections = {r.section for r in apply_edition(edition, R.build_rules())}
        assert len(sections) == 40
        assert "6.10" not in sections and "3.1" in sections

    def test_a_v21_control_reads_the_v22_requirement_it_renumbers(self):
        from app.modules.benchmark.versions import apply_edition

        edition = next(e for e in R.EDITIONS if e.key == "21")
        v21 = {r.section: r for r in apply_edition(edition, R.build_rules())}
        v22 = {r.section: r for r in R.build_rules()}
        for v21_section, (v22_section, level, manual) in R.SOPHOS_21_MAP.items():
            assert v21[v21_section].title == v22[v22_section].title, v21_section
            assert v21[v21_section].level == level, v21_section
            assert v21[v21_section].manual is manual, v21_section

    def test_every_edition_control_can_be_fixed_under_its_own_number(self):
        from app.modules.benchmark.versions import apply_edition

        for edition in R.EDITIONS:
            for rule in apply_edition(edition, R.build_rules()):
                assert rule.id in TEMPLATES.templates, (edition.key, rule.id)


class TestTemplates:
    def test_every_rule_has_a_template(self):
        from app.modules.benchmark.versions import apply_edition

        expected = set()
        for edition in R.EDITIONS:
            expected |= {r.id for r in apply_edition(edition, R.build_rules())}
        assert set(TEMPLATES.templates) == expected
        v22 = [cid for cid, t in TEMPLATES.templates.items()
               if not t.manual_only and cid in {r.id for r in R.build_rules()}]
        assert len(v22) == 11
        assert all(TEMPLATES.templates[c].verify_statements == [f"SFOS:check {c}"] for c in v22)
        for rid in ("SOPHOS-1.1.8", "SOPHOS-1.2.1"):
            assert TEMPLATES.templates[rid].manual_only

    def test_the_rule_policies_take_their_name_from_the_operator(self):
        """4.2 and 5.4 are the same edit on two fields of the rule's
        NetworkPolicy; which policy a rule runs is the operator's choice."""
        assert TEMPLATES.missing("SOPHOS-5.4", {}) == ["IPS_POLICY"]
        assert TEMPLATES.missing("SOPHOS-4.2", {}) == ["ZERO_DAY_POLICY"]
        assert TEMPLATES.statements("SOPHOS-5.4", {"IPS_POLICY": "WAN to DMZ"}) == [
            "SFOS:allow-rules NetworkPolicy/IntrusionPrevention 'WAN to DMZ'"]

    def test_a_policy_field_a_fix_may_not_set_is_refused(self):
        from app.modules.sophos.api import SophosAPIError
        from app.modules.sophos.edit import SophosConnection
        conn = SophosConnection.__new__(SophosConnection)
        import pytest
        with pytest.raises(SophosAPIError):
            conn.allow_rules("NetworkPolicy/Action", "accept")

    def test_parameters(self):
        assert TEMPLATES.missing("SOPHOS-1.1.6", {}) == ["CONFIRM"]
        assert TEMPLATES.missing("SOPHOS-1.1.1", {}) == ["LOCKOUT_ATTEMPTS"]
        assert TEMPLATES.validate("SOPHOS-1.1.1", {"LOCKOUT_ATTEMPTS": "9"})
        assert TEMPLATES.validate("SOPHOS-1.1.5", {"MIN_PASSWORD_LENGTH": "8"})
        for cid, t in TEMPLATES.templates.items():
            leftovers = {m for s in t.statements + t.verify_statements for m in PLACEHOLDER_RE.findall(s)}
            assert leftovers <= {"{" + p + "}" for p in t.parameters}, cid


# ── through the engine and the database ─────────────────────────────────

@pytest.fixture
def ctx(fw, monkeypatch):
    connection = db_engine.connect()
    trans = connection.begin()
    db = Session(bind=connection, join_transaction_mode="create_savepoint")
    u = User(username="sophos-tester", email="sophos-tester@example.com", hashed_password="x", role="admin")
    t = AssetType(type_name="Sophos XGS (test)", category="network")
    db.add_all([u, t])
    db.flush()
    a = Asset(asset_name="FW01", asset_type_id=t.id, ip_address="127.0.0.1", os_name="SFOS 20.0")
    db.add(a)
    db.flush()
    monkeypatch.setattr(SPEC, "save_software", None)
    try:
        yield db, u, a
    finally:
        db.close()
        trans.rollback()
        connection.close()


def test_audit_then_fix(ctx, fw):
    db, user, asset = ctx
    c = creds(fw)
    session = BenchmarkAuditService(SPEC).execute(db, asset.id, user.id, dict(c))
    assert session.status == "completed" and session.device_type == DeviceType.SOPHOS
    assert session.passed_checks == 3 and session.failed_checks == 10
    out = BenchmarkHardeningService(SPEC).batch_execute_selected(db, session.id, asset.id, dict(c), [
        {"check_id": "SOPHOS-1.1.1", "parameters": {"LOCKOUT_ATTEMPTS": "5"}},
        {"check_id": "SOPHOS-1.1.6", "parameters": {"CONFIRM": "yes"}},
        {"check_id": "SOPHOS-1.1.5", "parameters": {"MIN_PASSWORD_LENGTH": "14"}},
        {"check_id": "SOPHOS-1.1.8", "parameters": {}}],
        allow_without_auto_revert=True)
    assert out["successful"] == 2 and out["failed"] == 2
    rows = {r.check_number: r.status for r in db.query(AuditResult).filter_by(session_id=session.id)}
    assert rows["SOPHOS-1.1.1"] == rows["SOPHOS-1.1.5"] == CheckStatus.PASS
    assert rows["SOPHOS-1.1.6"] == CheckStatus.FAIL
    assert rows["SOPHOS-1.1.8"] != CheckStatus.PASS   # manual: never scored as met


def test_software(fw):
    with connectors.CONNECTORS["sophos_api"].open("127.0.0.1", creds(fw)) as conn:
        item = collect_software(conn)
    assert (item["name"], item["version"], item["kind"]) == ("Sophos Firewall OS", "20.0", "firmware")


def test_integration_and_classification():
    from app.core.target_catalog import target_for_device_type
    from app.modules.benchmark.registry import spec_map
    from app.modules.hardening.harden_all.families import get_family
    from app.modules.scheduling.audit_dispatch import REQUIRED_PARAMS, SUPPORTED_TECHNOLOGIES
    from app.utils.device_classification import family_matches, infer_device_family
    assert spec_map()["sophos"] is SPEC
    t = target_for_device_type("sophos")
    assert t.category == "network" and t.icon == "firewall" and t.connects_via == "HTTPS API"
    assert {f.name for f in get_family(DeviceType.SOPHOS).credential_fields} == \
        {"sophos_username", "sophos_password", "sophos_port"}
    assert "sophos" in SUPPORTED_TECHNOLOGIES and REQUIRED_PARAMS["sophos"] == {"sophos_username", "sophos_password"}

    def asset(name, os_name, manufacturer=None, type_name="Firewall"):
        return type("A", (), {"manufacturer": manufacturer, "os_name": os_name, "os_version": "", "model": None,
                              "asset_name": name, "asset_type": type("T", (), {"type_name": type_name})()})()
    assert infer_device_family(asset("fw01", "SFOS 20.0", "Sophos")) == "sophos"
    assert infer_device_family(asset("fw02", "FortiOS 7.4", "Fortinet")) == "fortinet"
    assert not family_matches("fortinet", "sophos")
