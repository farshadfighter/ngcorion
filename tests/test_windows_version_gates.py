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


@pytest.mark.parametrize("build,gate", [("9200", "win_2012"), ("9600", "win_2012R2"),
                                        ("14393", "win_2016"), ("17763", "win_2019"),
                                        ("20348", "win_2022"), ("26100", "win_2025")])
def test_each_supported_build_has_its_own_gate(build, gate):
    assert R._detect_gate(_dump(build)) == gate


def test_an_unknown_build_is_not_silently_the_newest_version():
    """2008 R2 has no shipped benchmark; the session must say which one it actually used
    instead of implying it was the host's own."""
    assert R._detect_gate(_dump("7601")) == "win_unknown"


@pytest.mark.parametrize("gate,prefix", [("win_2012", "WIN-2012-"), ("win_2012R2", "WIN-2012R2-"),
                                         ("win_2016", "WIN-2016-"), ("win_2019", "WIN-2019-"),
                                         ("win_2022", "WIN-2022-"), ("win_2025", "WIN-2025-")])
def test_each_rule_set_carries_its_own_version_in_the_ids(gate, prefix):
    rules = R.build_windows_cis_rules_for_version(gate)
    assert rules, gate
    assert all(r.id.startswith(prefix) for r in rules), gate


def test_2019_is_a_full_rule_set_not_a_relabel_of_2022():
    """The 2019 set must differ from the 2022 set in the one control 2019 does not carry."""
    assert "1.2.3" in _sections(R.build_win2022_cis_rules())
    assert "1.2.3" not in _sections(R.build_win2019_cis_rules())
    assert "1.2.3" not in _sections(R.build_win2016_cis_rules())
    assert "1.2.3" not in _sections(R.build_win2012r2_cis_rules())
    assert "1.2.3" in _sections(R.build_win2025_cis_rules())


def test_a_dropped_control_is_absent_rather_than_scored_fail():
    """A setting the version cannot make must not sit in the set as a guaranteed failure."""
    for gate in ("win_2016", "win_2019"):
        rules = R.build_windows_cis_rules_for_version(gate)
        assert all(r.section != "1.2.3" for r in rules), gate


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


def test_a_versioned_check_finds_its_shared_hardening_template():
    """Templates are written against 2025 section numbers; 2016/2019/2022 resolve to them."""
    from app.modules.windows.hardening.command_templates import get_windows_hardening_template

    base = get_windows_hardening_template("WIN-2025-1.1.1")
    assert base is not None
    for year in ("2012", "2012R2", "2016", "2019", "2022"):
        assert get_windows_hardening_template(f"WIN-{year}-1.1.1") is base


def test_a_versioned_check_keeps_its_parameters():
    from app.modules.windows.hardening.parameter_metadata import WINDOWS_CHECK_PARAMETER_MAP

    assert WINDOWS_CHECK_PARAMETER_MAP["WIN-2025-1.1.2"] == ["MAX_PASSWORD_AGE"]
    assert WINDOWS_CHECK_PARAMETER_MAP["WIN-2019-1.1.2"] == ["MAX_PASSWORD_AGE"]
