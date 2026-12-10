"""SharePoint 2016 and 2019 are each scored against their own document.

The two editions number section 2 differently (2016 has a separate "prohibit
the transfer of unsanctioned content" control that 2019 dropped), so a rule is
keyed by control rather than by section number. These tests pin the two
inventories, the build-to-edition routing, the checks on a compliant and on a
default farm, and that every control has a remediation.
"""
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest

from app.modules.sharepoint import rules as R
from app.modules.sharepoint.hardening import TEMPLATES


def _dump(**sections):
    return "\n".join(f"===SECTION:{k}===\n{v}" for k, v in sections.items())


COMPLIANT = _dump(
    SP_FARM=json.dumps({"BuildVersion": "16.0.10337.12109",
                        "DefaultServiceAccount": {"Name": "CONTOSO\\svc_sp"}}),
    SP_WEBAPPS=json.dumps([{
        "Name": "SharePoint - 80", "Url": "https://sp.contoso.com", "Claims": True,
        "BrowserFileHandling": "Strict", "BlockedFileExtensions": [".exe", ".dll"],
        "FormDigestEnabled": True, "FormDigestExpiresMinutes": 15,
        "ScanOnUpload": True, "ScanOnDownload": True, "AttemptToClean": True,
        "IisSites": ["SharePoint - 80"]}]),
    SP_CA=json.dumps({"Url": "https://sp:5000", "Site": "SharePoint Central Administration v4",
                      "Bindings": ["https|*:5000:"], "IpRestrictions": ["10.0.0.0/8|True"]}),
    SP_SITES=json.dumps([{"Url": "https://sp.contoso.com", "Owner": "CONTOSO\\admin",
                          "SecondaryContact": "CONTOSO\\admin2"}]),
    SP_PROFILE=json.dumps([{"Name": "User Profile Service Application", "MySiteHostLocation": None}]),
    SP_LOCALGROUPS=json.dumps(["WSS_ADMIN_WPG", "WSS_WPG", "WSS_RESTRICTED_WPG"]),
    SP_IIS=json.dumps([{
        "Name": "SharePoint - 80", "State": "Started",
        "PhysicalPath": r"C:\inetpub\wwwroot\wss",
        "Bindings": ["https|*:443:", "http|*:80:"], "WindowsAuthEnabled": True,
        "Providers": "Negotiate", "AnonymousEnabled": False,
        "ConnectionTimeout": "00:02:00", "MaxBandwidth": 4294967295,
        "MaxConnections": 4294967295}]),
    SP_WEBCONFIG=json.dumps([{
        "Site": "SharePoint - 80", "CallStack": "false", "AllowPageLevelTrace": "false",
        "MaxZoneParts": "100", "PageParserPaths": [], "SafeControlCount": 120,
        "SafeControlsRemote": 0}]),
    SP_ADMINPORT="Central Administration is running on port 5000.\n",
    SP_ASMX=json.dumps([{"Identity": "CONTOSO\\svc_sp", "Rights": "Modify", "Type": "Allow"},
                        {"Identity": "NT AUTHORITY\\SYSTEM", "Rights": "FullControl", "Type": "Allow"}]),
    SP_LOGLEVEL=json.dumps([{"Name": "Warning", "Count": 40}]),
)

INSECURE = _dump(
    SP_FARM=json.dumps({"BuildVersion": "16.0.10337.12109"}),
    SP_WEBAPPS=json.dumps([{
        "Name": "SP", "Url": "http://sp", "Claims": False, "BrowserFileHandling": "Permissive",
        "BlockedFileExtensions": [], "FormDigestEnabled": False, "FormDigestExpiresMinutes": 60,
        "ScanOnUpload": False, "ScanOnDownload": False, "AttemptToClean": False,
        "IisSites": ["SP"]}]),
    SP_CA=json.dumps({"Url": "http://sp:5000", "Bindings": ["http|*:5000:"], "IpRestrictions": []}),
    SP_SITES=json.dumps([{"Url": "http://sp", "Owner": "a", "SecondaryContact": None}]),
    SP_PROFILE=json.dumps([{"Name": "UPS", "MySiteHostLocation": "https://my.contoso.com"}]),
    SP_LOCALGROUPS=json.dumps(["Administrators", "WSS_WPG"]),
    SP_IIS=json.dumps([{
        "Name": "SP", "Bindings": ["http|*:80:"], "WindowsAuthEnabled": True,
        "Providers": "Negotiate,NTLM", "AnonymousEnabled": True,
        "ConnectionTimeout": None, "MaxBandwidth": 0, "MaxConnections": 0}]),
    SP_WEBCONFIG=json.dumps([{
        "Site": "SP", "CallStack": "true", "AllowPageLevelTrace": "true", "MaxZoneParts": "0",
        "PageParserPaths": ["*|true|Always"], "SafeControlCount": 1, "SafeControlsRemote": 1}]),
    SP_ASMX=json.dumps([{"Identity": "Everyone", "Rights": "FullControl", "Type": "Allow"}]),
)


@pytest.mark.parametrize("gate,count", [("2016", 38), ("2019", 37)])
def test_each_edition_carries_its_own_control_count(gate, count):
    assert len(R.build_rules(gate)) == count


@pytest.mark.parametrize("gate", ["2016", "2019"])
def test_ids_and_sections_are_unique(gate):
    rules = R.build_rules(gate)
    assert len({r.id for r in rules}) == len(rules)
    assert len({r.section for r in rules}) == len(rules)
    assert all(r.id == f"SP-{gate}-{r.section}" for r in rules)


def test_section_two_is_numbered_differently_in_the_two_documents():
    a = {r.section: r.title for r in R.build_rules("2016")}
    b = {r.section: r.title for r in R.build_rules("2019")}
    assert "unsanctioned" in a["2.4"].lower()
    assert "sql server" in b["2.4"].lower()


@pytest.mark.parametrize("build,gate", [("16.0.4573.1000", "2016"),
                                        ("16.0.10337.12109", "2019"),
                                        ("16.0.10417.20000", "2019")])
def test_the_build_selects_the_document(build, gate):
    assert R._gate_for_build(build) == gate


def test_the_session_names_the_edition_the_host_runs():
    assert "2019" in R.benchmark_for(COMPLIANT)


@pytest.mark.parametrize("gate", ["2016", "2019"])
def test_a_compliant_farm_passes_every_scored_control(gate):
    failing = [(r.section, r.title) for r in R.build_rules(gate)
               if not r.manual and not r.check_fn(COMPLIANT)]
    assert failing == []


@pytest.mark.parametrize("gate", ["2016", "2019"])
def test_a_default_farm_fails_the_controls_it_should(gate):
    results = {r.section: r.check_fn(INSECURE) for r in R.build_rules(gate) if not r.manual}
    # 1.4 asks for the document's own expected value ("Negotiate,NTLM"), so the
    # default satisfies it; 4.3 is the control that rejects NTLM.
    assert not results["4.3"]
    for section in ("1.1", "1.2", "1.3", "2.2", "3.1", "3.5", "3.6", "4.2", "4.4",
                    "6.2", "6.3", "7.3", "7.4"):
        assert not results[section], section


def test_manual_controls_are_reported_never_scored():
    rules = R.build_rules("2019")
    manual = [r for r in rules if r.manual]
    assert manual
    assert all(r.check_fn(COMPLIANT) is False for r in manual)


def test_every_control_has_a_remediation():
    for rule in R.all_rules():
        assert rule.remediation and rule.remediation != "See the CIS benchmark.", rule.id


def test_every_control_has_a_hardening_entry():
    ids = {r.id for r in R.all_rules()}
    assert ids == set(TEMPLATES.templates)
    for template in TEMPLATES.templates.values():
        assert template.description, template.check_id
        # An entry is either a script that runs, or the benchmark's own text
        # saying the control is a screen an administrator has to work through.
        if not template.manual_only:
            assert template.statements, template.check_id
            assert template.verify_by_reaudit, template.check_id


def test_a_missing_section_is_not_read_as_compliant():
    empty = _dump(SP_FARM=json.dumps({"BuildVersion": "16.0.10337.12109"}))
    for rule in R.build_rules("2019"):
        if rule.manual:
            continue
        assert rule.check_fn(empty) is False, rule.id


# ── the fixes ────────────────────────────────────────────────────────────────

# control key -> a fragment the fix must carry because that is what the audit reads
_FIX_READS = {
    "1.1": "ISAPI\\SharePointEmailws.asmx",
    "1.2": "AddSslCertificate",
    "1.3": "system.webServer/security/ipSecurity",
    "1.4": "anonymousAuthentication",
    "2.2": "WSS_ADMIN_WPG",
    "3.7": "system.webServer/serverRuntime",
    "3.8": "MySiteHostLocation",
    "4.3": "windowsAuthentication/providers",
    "6.2": "AddSslCertificate",
    "6.3": "FormDigestSettings.Expires",
    "7.1": "MaxZoneParts",
    "7.3": "PageParserPaths",
    "7.4": "AllowPageLevelTrace",
}


def test_every_scored_control_the_dump_decides_has_a_fix():
    """A control the audit scores has to be fixable from the product. What stays
    manual is what needs a decision the dump cannot make.
    """
    from app.modules.sharepoint.hardening import TEMPLATES

    for rule in R.all_rules():
        if rule.manual:
            continue
        template = TEMPLATES.get(rule.id)
        assert not template.manual_only, rule.id
        assert template.verify_by_reaudit, rule.id


def test_a_fix_writes_the_setting_the_audit_reads():
    from app.modules.sharepoint.hardening import TEMPLATES

    params = {"CERT_THUMBPRINT": "A" * 40, "CA_ALLOWED_RANGES": "10.0.0.0/24",
              "CONNECTION_TIMEOUT_SECONDS": "120", "MAX_BANDWIDTH": "10485760",
              "MAX_CONNECTIONS": "1000"}
    for gate in ("2016", "2019"):
        for sec, fragment in _FIX_READS.items():
            check_id = f"SP-{gate}-{sec}"
            statements = TEMPLATES.statements(check_id, params)
            assert statements, check_id
            assert fragment in statements[0], (check_id, fragment)


def test_a_fix_that_needs_a_value_refuses_a_bad_one():
    from app.modules.sharepoint.hardening import TEMPLATES

    assert TEMPLATES.validate("SP-2019-6.2", {"CERT_THUMBPRINT": "not-a-thumbprint"})
    assert TEMPLATES.validate("SP-2019-6.2", {"CERT_THUMBPRINT": "A" * 40}) is None
    # A value that is not an address cannot become an IP restriction entry.
    assert TEMPLATES.validate("SP-2019-1.3", {"CA_ALLOWED_RANGES": "all"})
    assert TEMPLATES.validate("SP-2019-1.3", {"CA_ALLOWED_RANGES": "10.0.0.0/24,10.1.1.5"}) is None


def test_a_destructive_fix_says_what_it_costs():
    from app.modules.sharepoint.hardening import TEMPLATES

    for sec in ("1.1", "1.3", "4.3", "6.2", "7.1", "7.3"):
        assert TEMPLATES.get(f"SP-2019-{sec}").warning, sec
