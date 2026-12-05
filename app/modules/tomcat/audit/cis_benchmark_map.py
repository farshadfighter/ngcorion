"""
CIS Apache Tomcat Benchmark - edition map

Exposes the controls of each Tomcat benchmark edition the platform carries,
derived from the rule registry so the two cannot drift apart.
"""

from typing import Any, Dict, List, Optional

from .rules import BENCHMARK_VERSIONS, INVENTORIES, build_rules


def editions() -> List[Dict[str, Any]]:
    """One entry per benchmark edition, with its control count and label."""
    return [
        {
            "gate": gate,
            "benchmark": BENCHMARK_VERSIONS[gate],
            "controls": len(INVENTORIES[gate].CONTROLS),
        }
        for gate in INVENTORIES
    ]


def get_benchmark_summary(gate: str = "10.1") -> Dict[str, Any]:
    rules = build_rules(gate)
    l1 = [r for r in rules if r.level == "L1"]
    l2 = [r for r in rules if r.level == "L2"]
    manual = [r for r in rules if r.manual]
    not_scored = [r for r in rules if not r.scored and not r.manual]
    sections: Dict[str, int] = {}
    for rule in rules:
        prefix = rule.cis_section.split(".")[0]
        sections[prefix] = sections.get(prefix, 0) + 1

    return {
        "gate": gate,
        "benchmark_version": BENCHMARK_VERSIONS[gate],
        "total_rules": len(rules),
        "level_1_rules": len(l1),
        "level_2_rules": len(l2),
        "manual_rules": len(manual),
        "not_scored_rules": len(not_scored),
        "automated_rules": len(rules) - len(manual),
        "sections": sections,
        "editions": editions(),
    }


def get_rule_id_by_section(section: str, gate: str = "10.1") -> Optional[str]:
    for rule in build_rules(gate):
        if rule.cis_section == section:
            return rule.id
    return None


def get_section_by_rule_id(rule_id: str, gate: str = "10.1") -> Optional[Dict[str, str]]:
    for rule in build_rules(gate):
        if rule.id == rule_id:
            return {
                "section": rule.cis_section,
                "recommendation": rule.title,
                "rule_id": rule.id,
                "level": rule.level,
                "type": rule.status_label,
            }
    return None
