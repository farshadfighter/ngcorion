"""Windows Server benchmarks are scored against the version the host actually runs.

The rule set used to be the 2025 set relabelled for 2016 and 2022, and 2019 was mapped
to the 2022 gate; a 2019 host was therefore scored against a document that is not its
own. These tests pin the version resolution, the per-version deltas and the template
lookup that follows them.
"""
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest

from app.modules.windows.audit import rules as R


def _sections(rules):
    return {r.section for r in rules}


def _dump(build: str) -> str:
    return f'===SECTION:OS_VERSION===\n{{"BuildNumber": "{build}"}}\n' 


def test_build_17763_resolves_to_2019_not_2022():
    """Build 17763 is Server 2019; it used to be mapped to the 2022 gate."""
    assert R._detect_gate(_dump("17763")) == "win_2019"


@pytest.mark.parametrize("build,gate", [("7601", "win_2008R2"), ("9200", "win_2012"),
                                        ("9600", "win_2012R2"), ("14393", "win_2016"),
                                        ("17763", "win_2019"), ("20348", "win_2022"),
                                        ("26100", "win_2025")])
def test_each_supported_build_has_its_own_gate(build, gate):
    assert R._detect_gate(_dump(build)) == gate


def test_an_unknown_build_is_not_silently_the_newest_version():
    """A build with no shipped benchmark must say which set was actually used instead of
    implying it was the host's own."""
    assert R._detect_gate(_dump("10240")) == "win_unknown"


@pytest.mark.parametrize("gate,prefix", [("win_2008R2", "WIN-2008R2-"),
                                         ("win_2012", "WIN-2012-"), ("win_2012R2", "WIN-2012R2-"),
                                         ("win_2016", "WIN-2016-"), ("win_2019", "WIN-2019-"),
                                         ("win_2022", "WIN-2022-"), ("win_2025", "WIN-2025-")])
def test_each_rule_set_carries_its_own_version_in_the_ids(gate, prefix):
    rules = R.build_windows_cis_rules_for_version(gate)
    assert rules, gate
    assert all(r.id.startswith(prefix) for r in rules), gate


def test_each_edition_carries_its_own_document_control_count():
    """One rule per control in that edition's PDF: 2022 v2.0.0, 2019 v4.0.0,
    2016 v4.0.0, 2025 v2.1.1, 2012 R2 v2.2.0."""
    assert len(R.build_win2022_cis_rules()) == 342
    assert len(R.build_win2019_cis_rules()) == 363
    assert len(R.build_win2016_cis_rules()) == 422
    assert len(R.build_win2025_cis_rules()) == 428
    assert len(R.build_win2012r2_cis_rules()) == 318
    assert len(R.build_win2008r2_cis_rules()) == 336


def test_2019_is_a_full_rule_set_not_a_relabel_of_2022():
    """Each set is built from its own document, so controls only one document has
    appear only in that set."""
    s2019, s2022 = _sections(R.build_win2019_cis_rules()), _sections(R.build_win2022_cis_rules())
    assert "18.4.7" in s2019 and "18.4.7" not in s2022      # WDigest, dropped in 2022
    assert "1.1.7" in s2022 and "1.1.7" not in s2019        # reversible encryption numbering


def test_a_dropped_control_is_absent_rather_than_scored_fail():
    """A setting the version cannot make must not sit in the set as a guaranteed failure."""
    s2016, s2025 = _sections(R.build_win2016_cis_rules()), _sections(R.build_win2025_cis_rules())
    assert "18.10.43.10.3" in s2016 and "18.10.43.10.3" not in s2025
    assert "18.10.18.1" in s2025 and "18.10.18.1" not in s2016


def test_each_version_names_its_own_benchmark():
    assert "2019" in R.benchmark_version_for("win_2019")
    assert "2016" in R.benchmark_version_for("win_2016")
    assert "2022" in R.benchmark_version_for("win_2022")
    assert "2025" in R.benchmark_version_for("win_2025")
    assert "2012 R2" in R.benchmark_version_for("win_2012R2")
    assert "2012" in R.benchmark_version_for("win_2012")


def test_an_unknown_gate_reports_the_benchmark_it_actually_used():
    """The fallback is the 2025 set; the label says so rather than naming an unknown host version."""
    label = R.benchmark_version_for("win_unknown")
    assert label == R.BENCHMARK_VERSIONS["2025"]


def test_a_versioned_check_finds_its_hardening_template():
    """Every edition's account-policy template is registered under its own id."""
    from app.modules.windows.hardening.command_templates import get_windows_hardening_template

    for year in ("2008R2", "2012", "2012R2", "2016", "2019", "2022", "2025"):
        t = get_windows_hardening_template(f"WIN-{year}-1.1.1")
        assert t is not None and not t.manual_only, year
        assert "net accounts /uniquepw:24" in t.statements[0]


def test_a_versioned_check_keeps_its_parameters():
    from app.modules.windows.hardening.parameter_metadata import WINDOWS_CHECK_PARAMETER_MAP

    assert WINDOWS_CHECK_PARAMETER_MAP["WIN-2025-1.1.2"] == ["MAX_PASSWORD_AGE"]
    assert WINDOWS_CHECK_PARAMETER_MAP["WIN-2019-1.1.2"] == ["MAX_PASSWORD_AGE"]


# ── the Stand-alone documents ────────────────────────────────────────────

def test_a_host_outside_a_domain_is_scored_against_the_stand_alone_document():
    standalone = '===SECTION:DOMAIN_ROLE===\n{"DomainRole": 0, "Domain": "", "PartOfDomain": false}'
    member = '===SECTION:DOMAIN_ROLE===\n{"DomainRole": 3, "Domain": "corp.example.com", "PartOfDomain": true}'
    assert R.is_stand_alone(standalone) is True
    assert R.is_stand_alone(member) is False
    assert R.gate_for_host("win_2019", True) == "win_2019_sa"
    assert R.gate_for_host("win_2025", True) == "win_2025_sa"
    assert R.gate_for_host("win_2019", False) == "win_2019"
    # A release with no Stand-alone document keeps the document it has.
    assert R.gate_for_host("win_2022", True) == "win_2022"


def test_the_stand_alone_sets_are_their_documents_own_controls():
    """2019 v4.0.0 Stand-alone: 349 controls; 2025 v2.0.0 Stand-alone: 344."""
    assert len(R.build_windows_cis_rules_for_version("win_2019_sa")) == 349
    assert len(R.build_windows_cis_rules_for_version("win_2025_sa")) == 344
    assert "Stand-alone" in R.benchmark_version_for("win_2019_sa")
    assert "Stand-alone" in R.benchmark_version_for("win_2025_sa")


def test_a_stand_alone_control_keeps_the_documents_number_and_check():
    rules = {r.section: r for r in R.build_windows_cis_rules_for_version("win_2019_sa")}
    # The password-history control is 1.1.1 in both documents and reads the same setting.
    assert rules["1.1.1"].id == "WIN-2019_sa-1.1.1"
    assert rules["1.1.1"].check_fn is not None
    # The Stand-alone document has no domain-controller controls.
    assert all(r.scope != "DC" for r in R.build_windows_cis_rules_for_version("win_2019_sa"))


@pytest.mark.parametrize("gate,count", [("win_2019_sa", 349), ("win_2025_sa", 344)])
def test_no_stand_alone_control_is_dropped_on_the_host_it_was_written_for(gate, count):
    """A Stand-alone host is never a domain controller, so the member-server filter
    must keep every control of the document — a control that the domain document
    scopes to DC only (Print Spooler, for one) still applies here."""
    rules = R.build_windows_cis_rules_for_version(gate)
    kept = R.filter_rules_by_scope(rules, is_dc=False)
    assert len(kept) == count == len(rules)
    assert all(r.scope in ("MS", "all") for r in rules)


def test_a_renumbered_stand_alone_control_gets_its_own_fix():
    """The 2025 Stand-alone document drops controls and shifts the rest: 2.3.7.6
    there is the password-expiry warning, while the domain document's 2.3.7.6 is
    the cached-logon count. The fix must follow the control, not the number."""
    from app.modules.windows.hardening.command_templates import get_windows_hardening_template

    sa = get_windows_hardening_template("WIN-2025_sa-2.3.7.6")
    dom = get_windows_hardening_template("WIN-2025-2.3.7.6")
    assert sa is not None and dom is not None
    assert "PasswordExpiryWarning" in sa.statements[0]
    assert "CachedLogonsCount" in dom.statements[0]


def test_every_stand_alone_control_has_a_hardening_state():
    from app.modules.windows.hardening.command_templates import get_windows_hardening_template

    for gate in ("win_2019_sa", "win_2025_sa"):
        for rule in R.build_windows_cis_rules_for_version(gate):
            assert get_windows_hardening_template(rule.id) is not None, rule.id


def test_the_administrator_rename_follows_each_documents_numbering():
    """It is 2.3.1.4 in 2016 (where 2.3.1.3 is the blank-password setting) and
    2.3.1.3 in 2019 and later."""
    from app.modules.windows.hardening.command_templates import get_windows_hardening_template
    from app.modules.windows.hardening.parameter_metadata import WINDOWS_CHECK_PARAMETER_MAP

    rename_2016 = get_windows_hardening_template("WIN-2016-2.3.1.4")
    blank_2016 = get_windows_hardening_template("WIN-2016-2.3.1.3")
    assert "Rename-LocalUser" in rename_2016.statements[0]
    assert "LimitBlankPasswordUse" in blank_2016.statements[0]
    assert WINDOWS_CHECK_PARAMETER_MAP["WIN-2016-2.3.1.4"] == ["NEW_ADMIN_NAME"]
    assert WINDOWS_CHECK_PARAMETER_MAP["WIN-2016-2.3.1.3"] == []
    assert "Rename-LocalUser" in get_windows_hardening_template("WIN-2025-2.3.1.3").statements[0]
