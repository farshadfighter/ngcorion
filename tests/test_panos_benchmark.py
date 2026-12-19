"""The PAN-OS rule set against the two benchmark editions it covers.

The 10 document has 78 controls and the 11 document 79: the same numbering plus
5.8, with eight controls whose automated/manual designation changed and three
whose profile level changed. The edition mechanism has to reproduce both exactly,
because a host is scored against the document for its own release.
"""
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.modules.benchmark.versions import apply_edition, label_for, resolve
from app.modules.panos import rules as R


def _edition(key):
    return next(e for e in R.EDITIONS if e.key == key)


def _sections(edition, rules=None):
    return {r.section for r in apply_edition(edition, rules or R.build_rules())}


def _rule(edition, section):
    return next(r for r in apply_edition(edition, R.build_rules()) if r.section == section)


def test_the_10_edition_carries_the_benchmarks_78_controls():
    assert len(_sections(_edition("10"))) == 79  # 78 CIS controls plus the release gate
    assert "5.8" not in _sections(_edition("10"))


def test_the_11_edition_adds_exactly_one_control():
    ten, eleven = _sections(_edition("10")), _sections(_edition("11"))
    assert eleven - ten == {"5.8"}
    assert ten - eleven == set()


def test_the_11_edition_flips_the_designations_the_document_changed():
    """Read from the 11 document: six controls became manual (1.2.1, 1.2.2,
    1.2.4, 1.2.5, 6.24, 8.3) and two became automated (1.3.7, 3.3). Of the six,
    1.2.5 and 8.3 are certificate validity, which the configuration cannot
    decide, so this module reports them for manual review in both editions."""
    for section in ("1.2.1", "1.2.2", "1.2.4", "6.24"):
        assert _rule(_edition("10"), section).manual is False, section
        assert _rule(_edition("11"), section).manual is True, section
    for section in ("1.3.7", "3.3"):
        assert _rule(_edition("10"), section).manual is True, section
        assert _rule(_edition("11"), section).manual is False, section
    for section in ("1.2.5", "8.3"):
        assert _rule(_edition("10"), section).manual is True, section
        assert _rule(_edition("11"), section).manual is True, section


def test_the_11_edition_carries_the_three_level_changes():
    for section, level in (("1.6.3", "L2"), ("7.1", "L2"), ("8.3", "L2")):
        assert _rule(_edition("11"), section).level == level, section
        assert _rule(_edition("10"), section).level == "L1", section


def test_a_10_host_resolves_to_the_10_edition_and_an_11_host_to_the_11_edition():
    assert resolve(R.EDITIONS, R.release_of("10.2.4")).key == "10"
    assert resolve(R.EDITIONS, R.release_of("11.1.2")).key == "11"


def test_a_release_newer_than_both_editions_is_named_in_the_label():
    label = label_for(resolve(R.EDITIONS, R.release_of("12.0.0")), (12, 0, 0), "PAN-OS")
    assert "12.0" in label and "newer" in label


def test_every_control_has_a_hardening_state_in_both_editions():
    from app.modules.panos.hardening import TEMPLATES

    for edition in R.EDITIONS:
        for rule in apply_edition(edition, R.build_rules()):
            assert rule.id in TEMPLATES.templates, (edition.key, rule.id)
