"""The Cisco module against the three benchmarks it covers.

The IOS 15 rule set is numbered by the CIS Cisco IOS 15 Benchmark v4.1.1. The
IOS XE documents renumber that checklist and add eleven controls, so a 16.x or
17.x device must not be scored by the IOS 15 numbering. These tests hold the
mapping to both documents and to the rule set the audit actually builds.
"""
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.modules.cisco.audit.cis_benchmark_map import (  # noqa: E402
    CIS_BENCHMARK_SECTIONS,
    CIS_BENCHMARK_SECTIONS_XE16,
    CIS_BENCHMARK_SECTIONS_XE17,
    XE_TO_IOS15,
    get_benchmark_catalog,
)
from app.modules.cisco.audit.rules import (  # noqa: E402
    IOS_XE_EDITIONS,
    build_cis_benchmark_rules,
    ios_xe_edition_for,
)

IOS15 = build_cis_benchmark_rules()
XE16 = build_cis_benchmark_rules("xe16")
XE17 = build_cis_benchmark_rules("xe17")


def test_each_edition_has_the_control_count_of_its_document():
    assert len(IOS15) == 82 == len(CIS_BENCHMARK_SECTIONS)
    assert len(XE16) == 85 == len(CIS_BENCHMARK_SECTIONS_XE16)
    assert len(XE17) == 84 == len(CIS_BENCHMARK_SECTIONS_XE17)


def test_every_catalog_row_names_a_rule_that_exists():
    for rows, rules, prefix in (
            (CIS_BENCHMARK_SECTIONS, IOS15, "CIS-"),
            (CIS_BENCHMARK_SECTIONS_XE16, XE16, "CIS-XE-"),
            (CIS_BENCHMARK_SECTIONS_XE17, XE17, "CIS-XE-")):
        ids = {r.id for r in rules}
        for row in rows:
            assert row["rule_id"] == prefix + row["section"], row["section"]
            assert row["rule_id"] in ids, row["section"]


def test_every_ios_xe_section_is_mapped_or_added():
    for edition, rows in (("xe16", CIS_BENCHMARK_SECTIONS_XE16),
                          ("xe17", CIS_BENCHMARK_SECTIONS_XE17)):
        sections = {r["section"] for r in rows}
        expected = set(XE_TO_IOS15) - ({"1.2.11"} if edition == "xe17" else set())
        assert sections == expected, edition
        new = {s for s, target in XE_TO_IOS15.items() if target is None}
        assert new == {"1.1.5", "1.2.3", "1.2.6", "1.2.7", "1.2.8", "1.2.9", "1.2.10",
                       "1.2.11", "1.3.4", "2.1.6", "2.2.8"}, edition


def test_a_mapped_control_keeps_its_check():
    """Renumbering must not swap two requirements: the XE rule for a mapped
    section is the IOS 15 rule with that section's requirement."""
    ios15 = {r.id: r for r in IOS15}
    xe = {r.id: r for r in XE16}
    for xe_section, ios15_section in XE_TO_IOS15.items():
        if ios15_section is None:
            continue
        assert xe[f"CIS-XE-{xe_section}"].title == ios15[f"CIS-{ios15_section}"].title, xe_section


def test_the_17_document_drops_only_the_http_idle_timeout():
    dropped = {r.id for r in XE16} - {r.id for r in XE17}
    assert dropped == {"CIS-XE-1.2.11"}
    assert not {r.id for r in XE17} - {r.id for r in XE16}


def test_the_ios15_only_controls_are_not_in_the_xe_set():
    """The console and tty login controls and the RIP ones exist only in the
    IOS 15 document; an IOS XE host is not scored on them."""
    used = {v for v in XE_TO_IOS15.values() if v}
    for section in ("1.1.4", "1.1.5", "2.1.5", "3.3.3.1", "3.3.3.2", "3.3.3.3",
                    "3.3.3.4", "3.3.3.5"):
        assert section not in used, section


def test_the_release_selects_the_document():
    assert ios_xe_edition_for("Cisco IOS XE Software, Version 17.09.04a") == "xe17"
    assert ios_xe_edition_for("Cisco IOS XE Software, Version 16.12.07") == "xe16"
    assert ios_xe_edition_for("Cisco IOS Software, Version 15.2(7)E7") is None
    assert ios_xe_edition_for("") is None
    assert set(IOS_XE_EDITIONS) == {"xe16", "xe17"}


def test_the_new_controls_read_the_configuration_they_name():
    """Each IOS XE-only control decides from a line the device prints."""
    xe = {r.id: r for r in XE16}
    checks = {
        "CIS-XE-1.1.5": ("ip http authentication aaa\n", "ip http server\n"),
        "CIS-XE-1.2.3": ("line aux 0\n no exec\n!\n", "line aux 0\n exec-timeout 10 0\n!\n"),
        "CIS-XE-1.2.6": ("line aux 0\n exec-timeout 5 0\n!\n", "line aux 0\n exec-timeout 30 0\n!\n"),
        "CIS-XE-1.2.7": ("line con 0\n exec-timeout 10 0\n!\n", "line con 0\n exec-timeout 30 0\n!\n"),
        "CIS-XE-1.2.8": ("line vty 0 4\n exec-timeout 10 0\n!\n", "line vty 0 4\n exec-timeout 0 0\n!\n"),
        "CIS-XE-1.2.9": ("line aux 0\n transport input none\n!\n", "line aux 0\n transport input all\n!\n"),
        "CIS-XE-1.2.10": ("ip http secure-server\nip http max-connections 2\n", "ip http secure-server\n"),
        "CIS-XE-1.2.11": ("ip http timeout-policy idle 600 life 86400 requests 100\n",
                          "ip http timeout-policy idle 1200 life 86400 requests 100\n"),
        "CIS-XE-1.3.4": ("ip admission auth-proxy-banner http Authorized\n", "ip admission name x\n"),
        "CIS-XE-2.1.6": ("service tcp-keepalives-out\n", "service tcp-keepalives-in\n"),
        "CIS-XE-2.2.8": ("login on-failure log\nlogin on-success log\n", "login on-failure log\n"),
    }
    for rule_id, (good, bad) in checks.items():
        rule = xe[rule_id]
        assert rule.check(good) is True, rule_id
        assert rule.check(bad) is False, rule_id
        assert rule.evidence(good), rule_id


def test_a_line_without_a_timeout_passes_because_ios_hides_the_default():
    """IOS suppresses exec-timeout 10 0 (the default), so its absence is not a finding."""
    rule = next(r for r in XE16 if r.id == "CIS-XE-1.2.8")
    assert rule.check("line vty 0 4\n transport input ssh\n!\n") is True


def test_the_catalog_reports_each_edition():
    assert get_benchmark_catalog("ios15")["total"] == 82
    assert get_benchmark_catalog("xe16")["total"] == 85
    assert get_benchmark_catalog("xe17")["total"] == 84
    assert "IOS XE 16" in get_benchmark_catalog("xe16")["version"]
    assert get_benchmark_catalog("unknown")["edition"] == "ios15"
