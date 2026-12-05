"""The STIG benchmarks are their own documents, scored honestly.

RHEL is the only family with a CIS STIG document here. The two are separate
documents with their own numbering and their own control set — not a re-labelling
of the CIS benchmark — so the rules are a separate family gated to their own
profile, and the collector follows whichever document was selected.

A STIG control is scored only when the CIS benchmark of the same release defines
it identically (same title: the same check, not an interpretation of it). The
DISA-specific checks need collectors this engine does not have, so they are
review items — reported, never scored. The session label states that split.
"""
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest

from app.modules.linux.audit.engine import STIG_INVENTORIES, inventories_for
from app.modules.linux.audit.inventories import stig_rhel_8, stig_rhel_9


def test_the_stig_family_holds_only_the_documents_that_exist():
    assert set(STIG_INVENTORIES) == {"rhel_8", "rhel_9"}
    assert inventories_for("cis") is not STIG_INVENTORIES
    assert inventories_for("stig") is STIG_INVENTORIES


@pytest.mark.parametrize("module,count", [(stig_rhel_8, 556), (stig_rhel_9, 452)])
def test_each_stig_document_has_one_record_per_control(module, count):
    """Every control of the PDF, in the order the document lists it."""
    assert len(module.CONTROLS) == count
    assert len({c[0] for c in module.CONTROLS}) == count


def test_a_stig_record_carries_the_documents_own_identifier():
    """RHEL 8 is numbered 1.1.1.1 and prints the DISA id beside it; RHEL 9's
    document numbers its rules flat (1.1 … 1.452) and identifies them by id."""
    assert stig_rhel_8.STIG_IDS["1.1.1.1"] == "RHEL-08-040025"
    assert all(section.startswith("RHEL-09-") for section in stig_rhel_9.STIG_IDS)
    assert set(stig_rhel_9.STIG_IDS) == {c[0] for c in stig_rhel_9.CONTROLS}


def test_the_stig_ids_are_the_documents_own():
    """The 2025-era document splits one DISA rule into several CIS-style controls
    (RHEL-08-010800 covers the whole /home partition), so an identifier may be
    shared; the section never is. The RHEL 9 document numbers by identifier."""
    for module in (stig_rhel_8, stig_rhel_9):
        for section, identifier in module.STIG_IDS.items():
            assert identifier == section or identifier.startswith("RHEL-"), section
    assert len({v for v in stig_rhel_9.STIG_IDS.values()}) == len(stig_rhel_9.STIG_IDS)
    assert len({v for v in stig_rhel_8.STIG_IDS.values()}) < len(stig_rhel_8.STIG_IDS)


def test_the_rule_set_is_built_from_the_selected_family():
    from app.modules.linux.audit.rules import build_linux_rules_for_profile

    stig = build_linux_rules_for_profile("rhel_8", "stig")
    cis = build_linux_rules_for_profile("rhel_8", "cis")
    assert len(stig) == 556 and len(cis) == 322
    assert all(r.id.startswith("LNX-RHEL8STIG-") for r in stig)
    assert all(r.id.startswith("LNX-RHEL8-") for r in cis)


def test_a_shared_control_is_scored_through_the_cis_check():
    """Same title in both documents of the same release = the same control, so it
    must be the same mechanism and the same expectation, not a look-alike."""
    from app.modules.linux.audit.rules import build_linux_rules_for_profile

    stig = {r.cis_section: r for r in build_linux_rules_for_profile("rhel_8", "stig")}
    cis = {r.title: r for r in build_linux_rules_for_profile("rhel_8", "cis")}

    for section in ("1.1.1.1", "5.1.9", "1.1.2.1.2", "6.1.2"):
        control = stig[section]
        assert not control.manual, section
        assert cis[control.title].expected_value == control.expected_value, section


def test_a_control_the_cis_document_does_not_carry_is_not_scored():
    """Only an identical title proves the same check; a look-alike is not enough."""
    from app.modules.linux.audit.rules import build_linux_rules_for_profile

    stig = {r.cis_section: r for r in build_linux_rules_for_profile("rhel_8", "stig")}
    # /boot/efi and the NFS-import mounts are DISA-only recommendations.
    assert stig["1.1.2.9.1"].manual
    assert stig["1.1.2.10.2"].manual


def test_a_disa_specific_control_is_a_review_item_not_a_guess():
    """The firewall-cmd checks, fapolicyd, UEFI and the like have no collector
    here; they must be reported for review rather than scored on a guess."""
    from app.modules.linux.audit.rules import build_linux_rules_for_profile

    stig = {r.id: r for r in build_linux_rules_for_profile("rhel_9", "stig")}
    rule = stig["LNX-RHEL9STIG-RHEL-09-171011"]
    assert rule.manual and not rule.scored
    assert "RHEL-09-171011" in rule.evidence({}, "rhel_9")


@pytest.mark.parametrize("distro,expected", [("rhel_9", "rhel_9"), ("rocky_9", "rhel_9"),
                                             ("oracle_8", "rhel_8"), ("rhel_10", None),
                                             ("ubuntu_22", None)])
def test_a_host_is_scored_against_the_stig_of_its_own_release(distro, expected):
    from app.modules.linux.audit.rules import stig_profile_for

    assert stig_profile_for(distro) == expected


def test_the_collector_follows_the_selected_document():
    """Commands are derived from the rules, so a STIG run must not collect the
    CIS-only data and must still collect what its scored controls read."""
    from app.modules.linux.audit.audit_commands import get_linux_audit_commands

    cis = get_linux_audit_commands("rhel", "rhel_8", "cis")
    stig = get_linux_audit_commands("rhel", "rhel_8", "stig")
    assert stig and len(stig) < len(cis)
    keys = {c["key"] for c in stig}
    assert "cis:sshd" in keys and "cis:passwd" in keys
    assert keys <= {c["key"] for c in cis}


def test_the_label_says_how_much_of_the_document_is_automated():
    from app.modules.linux.audit.rules import build_linux_rules_for_profile, stig_label

    rules = build_linux_rules_for_profile("rhel_8", "stig")
    label = stig_label("rhel_8", rules)
    assert "STIG Benchmark v2.0.0" in label
    assert "200 of 556 controls automated" in label
    assert "356 listed for manual review" in label
