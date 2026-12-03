"""Organisation-defined benchmarks: validation and the rules they become.

The rules are exercised over a dump built by hand; the database is not needed to
prove that a custom check is scored, filtered and reported like a standard one.
"""
import sys
from pathlib import Path
from types import SimpleNamespace

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest

from app.modules.benchmark.rules import assemble, evaluate
from app.modules.custom_benchmarks.service import CheckError, _rule, rules_for_device_type, validate_check


def _benchmark(**overrides):
    values = dict(id=7, name="National hardening", version="2.0", device_type="linux")
    values.update(overrides)
    return SimpleNamespace(**values, label=f"{values['name']} {values['version']}".strip())


def _check(**overrides):
    values = dict(check_id="1.1", title="SSH must be enabled", section="1.1", severity="high",
                  level="L1", section_name="SSHD", pattern=r"^\s*PermitRootLogin\s+no",
                  expectation="present", remediation=None, manual=False)
    values.update(overrides)
    return SimpleNamespace(**values)


def test_a_present_check_passes_when_the_pattern_matches():
    rule = _rule(_benchmark(), _check())
    dump = assemble({"SSHD": "PermitRootLogin no\nPasswordAuthentication yes"})
    assert rule.check_fn(dump) is True


def test_a_present_check_fails_when_the_pattern_is_missing():
    rule = _rule(_benchmark(), _check())
    assert rule.check_fn(assemble({"SSHD": "PermitRootLogin yes"})) is False


def test_an_absent_check_passes_when_the_pattern_is_missing():
    rule = _rule(_benchmark(), _check(expectation="absent", pattern=r"PasswordAuthentication\s+yes"))
    assert rule.check_fn(assemble({"SSHD": "PasswordAuthentication no"})) is True


def test_an_absent_check_fails_when_the_pattern_is_present():
    rule = _rule(_benchmark(), _check(expectation="absent", pattern=r"PasswordAuthentication\s+yes"))
    assert rule.check_fn(assemble({"SSHD": "PasswordAuthentication yes"})) is False


def test_a_missing_section_is_not_scored_as_compliant():
    rule = _rule(_benchmark(), _check())
    report = evaluate(assemble({"OTHER": "x"}), [rule], frozenset())
    finding = report["findings"][0]
    assert finding["error"] is True


def test_the_rule_id_and_source_name_the_organisation():
    rule = _rule(_benchmark(), _check())
    assert rule.id == "CBM7-1.1"
    assert rule.source == "Custom: National hardening 2.0"


def test_no_database_means_no_custom_rules():
    assert rules_for_device_type(None, "linux") == []


@pytest.mark.parametrize("overrides", [
    {"pattern": "([unclosed"},
    {"section_name": "lower_case"},
    {"expectation": "maybe"},
    {"severity": "urgent"},
    {"level": "L9"},
    {"pattern": "  "},
])
def test_an_invalid_check_is_refused_at_save_time(overrides):
    values = dict(section_name="SSHD", pattern="x", expectation="present", severity="medium", level="L1")
    values.update(overrides)
    with pytest.raises(CheckError):
        validate_check(**values)


def test_a_valid_check_is_accepted():
    validate_check(section_name="SSHD", pattern=r"^\s*PermitRootLogin\s+no", expectation="present",
                   severity="high", level="L2")
