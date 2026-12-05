"""The Apache rule set against the benchmark document it names.

The uploaded CIS Apache HTTP Server 2.4 Benchmark v2.4.0 has 86 controls. An
earlier rule set was numbered from v2.0.0: it had no .git/.svn, Referrer-Policy
or Permissions-Policy controls, carried an extra 6.7 the document does not have,
and had the 5.11-5.16 block shifted by two.
"""
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.modules.apache.audit.rules import build_apache_cis_rules  # noqa: E402

# Read from CIS Apache HTTP Server 2.4 Benchmark v2.4.0, in document order.
DOCUMENT = [
    "1.1", "1.2", "1.3",
    "2.1", "2.2", "2.3", "2.4", "2.5", "2.6", "2.7", "2.8", "2.9",
    "3.1", "3.2", "3.3", "3.4", "3.5", "3.6", "3.7", "3.8", "3.9", "3.10",
    "3.11", "3.12", "3.13",
    "4.1", "4.2", "4.3", "4.4",
    "5.1", "5.2", "5.3", "5.4", "5.5", "5.6", "5.7", "5.8", "5.9", "5.10",
    "5.11", "5.12", "5.13", "5.14", "5.15", "5.16", "5.17", "5.18",
    "6.1", "6.2", "6.3", "6.4", "6.5", "6.6",
    "7.1", "7.2", "7.3", "7.4", "7.5", "7.6", "7.7", "7.8", "7.9", "7.10",
    "7.11", "7.12",
    "8.1", "8.2", "8.3", "8.4",
    "9.1", "9.2", "9.3", "9.4", "9.5", "9.6",
    "10.1", "10.2", "10.3", "10.4",
    "11.1", "11.2", "11.3", "11.4",
    "12.1", "12.2", "12.3",
]

# Level 2 controls read from the same document.
LEVEL_2 = {
    "5.2", "5.3", "5.5", "5.6", "5.7", "5.13", "5.14", "5.15", "5.16",
    "5.17", "5.18", "6.2", "6.6", "7.10", "7.11", "7.12", "8.3", "8.4",
    "10.1", "10.2", "10.3", "10.4", "11.1", "11.2", "11.3", "11.4",
    "12.1", "12.2", "12.3",
}


# Controls the document marks Manual (v2.4.0). The rule set used to score many of
# these automatically, which reported a pass/fail for a control CIS says needs a
# human decision on the site's own policy.
MANUAL = {
    "1.1", "1.2", "1.3", "2.1", "3.6", "3.7", "3.8", "3.9", "3.10", "3.11", "3.12", "3.13",
    "4.2", "5.4", "5.5", "5.6", "5.7", "5.11", "5.12", "5.13", "5.17", "5.18", "6.2", "6.3",
    "6.4", "6.5", "7.2", "7.3", "7.4", "7.5", "7.6", "7.7", "7.8", "7.9", "7.10", "7.11",
    "7.12", "8.3", "9.5", "9.6", "11.2", "11.4", "12.2",
}

def _rules():
    return build_apache_cis_rules()


def test_the_rule_set_is_the_documents_86_controls():
    assert [r.cis_section for r in _rules()] == DOCUMENT


def test_rule_ids_are_unique_and_carry_their_section():
    ids = [r.id for r in _rules()]
    assert len(ids) == len(set(ids))
    for rule in _rules():
        assert rule.id.endswith(rule.cis_section), rule.id


def test_each_control_keeps_the_documents_level():
    for rule in _rules():
        expected = "L2" if rule.cis_section in LEVEL_2 else "L1"
        assert rule.level == expected, rule.cis_section


def test_each_control_keeps_the_documents_assessment_status():
    for rule in _rules():
        assert rule.manual == (rule.cis_section in MANUAL), rule.cis_section


def test_the_new_controls_have_a_hardening_state():
    """The four controls this edition adds each carry a fix."""
    from app.modules.apache.hardening.command_templates import APACHE_HARDENING_TEMPLATES

    for section in ("5.11", "5.12", "5.17", "5.18"):
        rule = next(r for r in _rules() if r.cis_section == section)
        assert rule.id in APACHE_HARDENING_TEMPLATES, rule.id


def test_the_git_and_svn_controls_read_a_deny_rule():
    rules = {r.cis_section: r for r in _rules()}
    good = {"git_files_protection": 'FilesMatch "^\\.git"\n  Require all denied',
            "svn_files_protection": 'FilesMatch "^\\.svn"\n  Require all denied'}
    bad = {"git_files_protection": "(nothing)", "svn_files_protection": "(nothing)"}
    for section, key in (("5.11", "git_files_protection"), ("5.12", "svn_files_protection")):
        assert rules[section].check(good, {}) is True, section
        assert rules[section].check(bad, {}) is False, section


def test_the_policy_headers_are_read_from_the_configuration():
    rules = {r.cis_section: r for r in _rules()}
    good = {"referrer_policy_header": "Header always set Referrer-Policy strict-origin",
            "permissions_policy_header": "Header always set Permissions-Policy geolocation=()"}
    bad = {"referrer_policy_header": "(nothing)", "permissions_policy_header": "(nothing)"}
    for section, key in (("5.17", "referrer_policy_header"), ("5.18", "permissions_policy_header")):
        assert rules[section].check(good, {}) is True, section
        assert rules[section].check(bad, {}) is False, section


# ── the 2.2 document ─────────────────────────────────────────────────────

TWO_TWO = [
    "1.2", "1.3",
    "2.1", "2.2", "2.3", "2.4", "2.5", "2.6", "2.7", "2.8", "2.9",
    "3.1", "3.2", "3.3", "3.4", "3.5", "3.6", "3.7", "3.8", "3.9", "3.10",
    "3.11", "3.12", "3.13",
    "4.1", "4.2", "4.3", "4.4",
    "5.1", "5.2", "5.3", "5.4", "5.5", "5.6", "5.7", "5.8", "5.9", "5.10",
    "5.11", "5.12", "5.13", "5.14",
    "6.1", "6.2", "6.3", "6.4", "6.5", "6.6", "6.7",
    "7.1", "7.2", "7.3", "7.4", "7.5", "7.6", "7.7", "7.8", "7.9", "7.10",
    "7.11", "7.12",
    "8.1", "8.2", "8.3", "8.4",
    "9.1", "9.2", "9.3", "9.4", "9.5", "9.6",
    "10.1", "10.2", "10.3", "10.4",
    "11.1", "11.2", "11.3", "11.4",
    "12.1", "12.2", "12.3",
]


def test_the_2_2_rule_set_is_the_documents_82_controls():
    from app.modules.apache.audit.rules import build_apache_cis_rules

    rules = build_apache_cis_rules("2.2")
    assert [r.cis_section for r in rules] == TWO_TWO
    assert len({r.id for r in rules}) == len(rules)


def test_the_2_2_document_numbers_section_five_differently():
    from app.modules.apache.audit.rules import build_apache_cis_rules

    rules = {r.cis_section: r for r in build_apache_cis_rules("2.2")}
    assert rules["5.11"].title.lower().startswith("ensure access to inappropriate file extensions")
    assert rules["5.14"].title.lower().startswith("ensure browser framing")
    assert "5.15" not in rules and "5.17" not in rules and "5.18" not in rules
    assert rules["7.4"].title.lower().startswith("ensure weak ssl protocols")
    assert rules["7.10"].title.lower().startswith("ensure the tlsv1.0 and tlsv1.1")


def test_the_2_2_document_keeps_the_tighter_request_limits():
    from app.modules.apache.audit.rules import build_apache_cis_rules

    two_two = {r.cis_section: r for r in build_apache_cis_rules("2.2")}
    two_four = {r.cis_section: r for r in build_apache_cis_rules("2.4")}
    assert "512" in two_two["10.1"].title and "1024" in two_two["10.3"].title
    assert "8190" in two_four["10.1"].title and "8190" in two_four["10.3"].title
    assert two_two["10.1"].check({"request_limits": "LimitRequestLine 600"}, {}) is False
    assert two_four["10.1"].check({"request_limits": "LimitRequestLine 600"}, {}) is True


def test_the_2_2_document_marks_only_its_own_controls_manual():
    from app.modules.apache.audit.rules import build_apache_cis_rules

    manual = {r.cis_section for r in build_apache_cis_rules("2.2") if r.manual}
    assert manual == {"1.2", "1.3", "2.1", "3.13", "4.2", "11.4", "12.2"}


def test_the_2_2_crs_control_reads_the_rule_set():
    from app.modules.apache.audit.rules import build_apache_cis_rules

    crs = next(r for r in build_apache_cis_rules("2.2") if r.cis_section == "6.7")
    assert crs.check({"modsecurity_crs": "CRS: /usr/share/modsecurity-crs/crs-setup.conf"}, {}) is True
    assert crs.check({"modsecurity_crs": "not installed"}, {}) is False


def test_the_apache_release_selects_its_document():
    from app.modules.apache.audit.rules import BENCHMARK_VERSIONS, edition_for

    assert edition_for("Server version: Apache/2.2.34 (Unix)") == "2.2"
    assert edition_for("Server version: Apache/2.4.62 (Ubuntu)") == "2.4"
    assert edition_for("") == "2.4"
    assert BENCHMARK_VERSIONS["2.2"] == "CIS Apache HTTP Server 2.2 Benchmark v3.6.0"
    assert BENCHMARK_VERSIONS["2.4"] == "CIS Apache HTTP Server 2.4 Benchmark v2.4.0"
