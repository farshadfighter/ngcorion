"""
FortiGate CIS Benchmark Mapping

Authoritative mapping of the official CIS FortiGate Benchmark checklist sections
to the internal control IDs that back them (see rules.py). The "type" field is
the benchmark's own classification (Automated / Manual). Manual controls are
still scored like Automated ones; only NOT_APPLICABLE controls are left out of
the compliance percentage.

Two documents are mapped: the 7.0.x benchmark (56 sections) and the 7.4.x
benchmark (64 sections). Sections 3.1 and 3.3 are mapped by neither: they are
disabled at the client's request, so their controls do not run.
"""

from typing import List, Dict, Any, Optional

# CIS Benchmark version
CIS_BENCHMARK_VERSION = "CIS Fortinet FortiGate 7.0.x Benchmark v1.4.1"
CIS_BENCHMARK_VERSION_74 = "CIS Fortinet FortiGate 7.4.x Benchmark v1.0.1"

# The 7.0.x benchmark, one row per section the module implements.
CIS_BENCHMARK_SECTIONS: List[Dict[str, str]] = [
    {"section": "1.1", "recommendation": "Ensure DNS server is configured", "type": "Automated", "rule_id": "FG-BL-043"},
    {"section": "1.2", "recommendation": "Ensure intra-zone traffic is not always allowed", "type": "Manual", "rule_id": "FG-NET-001"},
    {"section": "1.3", "recommendation": "Disable all management related services on WAN port", "type": "Manual", "rule_id": "FG-NET-002"},
    {"section": "2.1.1", "recommendation": "Ensure 'Pre-Login Banner' is set", "type": "Automated", "rule_id": "FG-BL-092"},
    {"section": "2.1.2", "recommendation": "Ensure 'Post-Login-Banner' is set", "type": "Automated", "rule_id": "FG-SYS-001"},
    {"section": "2.1.3", "recommendation": "Ensure timezone is properly configured", "type": "Manual", "rule_id": "FG-SYS-002"},
    {"section": "2.1.4", "recommendation": "Ensure correct system time is configured through NTP", "type": "Automated", "rule_id": "FG-BL-040"},
    {"section": "2.1.5", "recommendation": "Ensure hostname is set", "type": "Automated", "rule_id": "FG-SYS-003"},
    {"section": "2.1.6", "recommendation": "Ensure the latest firmware is installed", "type": "Manual", "rule_id": "FG-SYS-007"},
    {"section": "2.1.7", "recommendation": "Disable USB Firmware and configuration installation", "type": "Automated", "rule_id": "FG-SYS-005"},
    {"section": "2.1.8", "recommendation": "Disable static keys for TLS", "type": "Automated", "rule_id": "FG-SYS-006"},
    {"section": "2.1.9", "recommendation": "Enable Global Strong Encryption", "type": "Automated", "rule_id": "FG-BL-090"},
    {"section": "2.1.10", "recommendation": "Ensure management GUI listens on secure TLS version", "type": "Manual", "rule_id": "FG-BL-005"},
    {"section": "2.1.11", "recommendation": "Ensure CDN is enabled for improved GUI performance", "type": "Manual", "rule_id": "FG-SYS-008"},
    {"section": "2.1.12", "recommendation": "Ensure single CPU core overloaded event is logged", "type": "Manual", "rule_id": "FG-SYS-009"},
    {"section": "2.2.1", "recommendation": "Ensure 'Password Policy' is enabled", "type": "Automated", "rule_id": "FG-BL-030"},
    {"section": "2.2.2", "recommendation": "Ensure administrator password retries and lockout time are configured", "type": "Automated", "rule_id": "FG-PW-001"},
    {"section": "2.3.1", "recommendation": "Ensure only SNMPv3 is enabled", "type": "Automated", "rule_id": "FG-BL-050"},
    {"section": "2.3.2", "recommendation": "Allow only trusted hosts in SNMPv3", "type": "Manual", "rule_id": "FG-SNMP-001"},
    {"section": "2.4.1", "recommendation": "Ensure default 'admin' password is changed", "type": "Manual", "rule_id": "FG-BL-021"},
    {"section": "2.4.2", "recommendation": "Ensure all the login accounts having specific trusted hosts enabled", "type": "Manual", "rule_id": "FG-BL-020"},
    {"section": "2.4.3", "recommendation": "Ensure admin accounts with different privileges have their correct profiles assigned", "type": "Manual", "rule_id": "FG-ADM-001"},
    {"section": "2.4.4", "recommendation": "Ensure idle timeout time is configured", "type": "Automated", "rule_id": "FG-BL-004"},
    {"section": "2.4.5", "recommendation": "Ensure only encrypted access channels are enabled", "type": "Automated", "rule_id": "FG-BL-002"},
    {"section": "2.4.6", "recommendation": "Apply Local-in Policies", "type": "Manual", "rule_id": "FG-LIP-001"},
    {"section": "2.4.7", "recommendation": "Ensure default Admin ports are changed", "type": "Manual", "rule_id": "FG-BL-007"},
    {"section": "2.4.8", "recommendation": "Virtual patching on the local-in management interface", "type": "Manual", "rule_id": "FG-LIP-002"},
    {"section": "2.5.1", "recommendation": "Ensure High Availability configuration is enabled", "type": "Automated", "rule_id": "FG-HA-004"},
    {"section": "2.5.2", "recommendation": "Ensure \"Monitor Interfaces\" for High Availability devices is enabled", "type": "Automated", "rule_id": "FG-HA-005"},
    {"section": "2.5.3", "recommendation": "Ensure HA Reserved Management Interface is configured", "type": "Manual", "rule_id": "FG-HA-006"},
    {"section": "3.2", "recommendation": "Ensure that policies do not use \"ALL\" as Service", "type": "Automated", "rule_id": "FG-BL-080"},
    {"section": "3.4", "recommendation": "Ensure logging is enabled on all firewall policies", "type": "Manual", "rule_id": "FG-BL-082"},
    {"section": "4.1.1", "recommendation": "Detect Botnet connections", "type": "Manual", "rule_id": "FG-IPS-001"},
    {"section": "4.1.2", "recommendation": "Apply IPS Security Profile to Policies", "type": "Manual", "rule_id": "FG-UTM-003"},
    {"section": "4.2.1", "recommendation": "Ensure Antivirus Definition Push Updates are Configured", "type": "Automated", "rule_id": "FG-AV-001"},
    {"section": "4.2.2", "recommendation": "Apply Antivirus Security Profile to Policies", "type": "Manual", "rule_id": "FG-UTM-002"},
    {"section": "4.2.3", "recommendation": "Enable Outbreak Prevention Database", "type": "Automated", "rule_id": "FG-AV-005"},
    {"section": "4.2.4", "recommendation": "Enable AI /heuristic based malware detection", "type": "Automated", "rule_id": "FG-AV-003"},
    {"section": "4.2.5", "recommendation": "Enable grayware detection on antivirus", "type": "Automated", "rule_id": "FG-AV-004"},
    {"section": "4.2.6", "recommendation": "Ensure inline scanning with FortiGuard AI-Based Sandbox Service is enabled", "type": "Manual", "rule_id": "FG-AV-006"},
    {"section": "4.3.1", "recommendation": "Enable Botnet C&C Domain Blocking DNS Filter", "type": "Automated", "rule_id": "FG-DNS-001"},
    {"section": "4.3.2", "recommendation": "Ensure DNS Filter logs all DNS queries and responses", "type": "Manual", "rule_id": "FG-DNS-002"},
    {"section": "4.3.3", "recommendation": "Apply DNS Filter Security Profile to Policies", "type": "Manual", "rule_id": "FG-DNS-003"},
    {"section": "4.4.1", "recommendation": "Block high risk categories on Application Control", "type": "Manual", "rule_id": "FG-APP-001"},
    {"section": "4.4.2", "recommendation": "Block applications running on non-default ports", "type": "Automated", "rule_id": "FG-APP-002"},
    {"section": "4.4.3", "recommendation": "Ensure all Application Control related traffic is logged", "type": "Manual", "rule_id": "FG-APP-003"},
    {"section": "4.4.4", "recommendation": "Apply Application Control Security Profile to Policies", "type": "Manual", "rule_id": "FG-APP-004"},
    {"section": "5.1.1", "recommendation": "Enable Compromised Host Quarantine", "type": "Automated", "rule_id": "FG-FAB-001"},
    {"section": "5.2.1.1", "recommendation": "Ensure Security Fabric is Configured", "type": "Automated", "rule_id": "FG-FAB-002"},
    {"section": "6.1.1", "recommendation": "Apply a Trusted Signed Certificate for VPN Portal", "type": "Manual", "rule_id": "FG-VPN-SSL-003"},
    {"section": "6.1.2", "recommendation": "Enable Limited TLS Versions for SSL VPN", "type": "Manual", "rule_id": "FG-VPN-SSL-001"},
    {"section": "7.1.1", "recommendation": "Enable Event Logging", "type": "Automated", "rule_id": "FG-LOG-001"},
    {"section": "7.2.1", "recommendation": "Encrypt Log Transmission to FortiAnalyzer / FortiManager", "type": "Automated", "rule_id": "FG-LOG-002"},
    {"section": "7.3.1", "recommendation": "Centralized Logging and Reporting", "type": "Automated", "rule_id": "FG-FAZ-001"},
]

# The 7.4.x benchmark: the same numbering with the controls that document adds,
# re-issues and drops (see EDITIONS in rules.py).
CIS_BENCHMARK_SECTIONS_74: List[Dict[str, str]] = [
    {"section": "1.1", "recommendation": "Ensure DNS server is configured", "type": "Automated", "rule_id": "FG-BL-043"},
    {"section": "1.2", "recommendation": "Ensure intra-zone traffic is not always allowed", "type": "Manual", "rule_id": "FG-NET-001"},
    {"section": "1.3", "recommendation": "Disable all management related services on WAN port", "type": "Manual", "rule_id": "FG-NET-002"},
    {"section": "2.1.1", "recommendation": "Ensure 'Pre-Login Banner' is set", "type": "Automated", "rule_id": "FG-BL-092"},
    {"section": "2.1.2", "recommendation": "Ensure 'Post-Login-Banner' is set", "type": "Automated", "rule_id": "FG-SYS-001"},
    {"section": "2.1.3", "recommendation": "Ensure timezone is properly configured", "type": "Automated", "rule_id": "FG-SYS-002"},
    {"section": "2.1.4", "recommendation": "Ensure correct system time is configured through NTP", "type": "Manual", "rule_id": "FG-BL-040"},
    {"section": "2.1.5", "recommendation": "Ensure hostname is set", "type": "Automated", "rule_id": "FG-SYS-003"},
    {"section": "2.1.6", "recommendation": "Ensure the latest firmware is installed", "type": "Manual", "rule_id": "FG-SYS-007"},
    {"section": "2.1.7", "recommendation": "Disable USB Firmware and configuration installation", "type": "Automated", "rule_id": "FG-SYS-005"},
    {"section": "2.1.8", "recommendation": "Disable static keys for TLS", "type": "Automated", "rule_id": "FG-SYS-006"},
    {"section": "2.1.9", "recommendation": "Enable Global Strong Encryption", "type": "Automated", "rule_id": "FG-BL-090"},
    {"section": "2.1.10", "recommendation": "Ensure management GUI listens on secure TLS version", "type": "Automated", "rule_id": "FG-BL-005"},
    {"section": "2.1.11", "recommendation": "Ensure CDN is enabled for improved GUI performance", "type": "Automated", "rule_id": "FG-SYS-008"},
    {"section": "2.1.12", "recommendation": "Ensure single CPU core overloaded event is logged", "type": "Automated", "rule_id": "FG-SYS-009"},
    {"section": "2.1.13", "recommendation": "Ensure Hostname is Not Displayed On Login GUI", "type": "Automated", "rule_id": "FG-SYS-010"},
    {"section": "2.2.1", "recommendation": "Ensure 'Password Policy' is enabled", "type": "Automated", "rule_id": "FG-BL-030"},
    {"section": "2.2.2", "recommendation": "Ensure administrator password retries and lockout time are configured", "type": "Automated", "rule_id": "FG-PW-001"},
    {"section": "2.3.1", "recommendation": "Ensure only SNMPv3 is enabled", "type": "Automated", "rule_id": "FG-BL-050"},
    {"section": "2.3.2", "recommendation": "Allow only trusted hosts in SNMPv3", "type": "Manual", "rule_id": "FG-SNMP-001"},
    {"section": "2.3.3", "recommendation": "Disable SNMPv3 Query Per User", "type": "Automated", "rule_id": "FG-SNMP-003"},
    {"section": "2.3.4", "recommendation": "Enabling SNMP trap for memory usage", "type": "Automated", "rule_id": "FG-SNMP-004"},
    {"section": "2.4.1", "recommendation": "Remove default admin user and create one with other name", "type": "Automated", "rule_id": "FG-BL-021"},
    {"section": "2.4.2", "recommendation": "Ensure all the login accounts having specific trusted hosts enabled", "type": "Manual", "rule_id": "FG-BL-020"},
    {"section": "2.4.3", "recommendation": "Ensure admin accounts with different privileges have their correct profiles assigned", "type": "Manual", "rule_id": "FG-ADM-001"},
    {"section": "2.4.4", "recommendation": "Ensure Admin idle timeout time is configured", "type": "Automated", "rule_id": "FG-BL-004"},
    {"section": "2.4.5", "recommendation": "Ensure only encrypted access channels are enabled", "type": "Automated", "rule_id": "FG-BL-002"},
    {"section": "2.4.6", "recommendation": "Apply Local-in Policies", "type": "Automated", "rule_id": "FG-LIP-001"},
    {"section": "2.4.7", "recommendation": "Ensure default Admin ports are changed", "type": "Automated", "rule_id": "FG-BL-007"},
    {"section": "2.4.8", "recommendation": "Virtual patching on the local-in management interface", "type": "Automated", "rule_id": "FG-LIP-002"},
    {"section": "2.5.1", "recommendation": "Ensure High Availability configuration is enabled", "type": "Automated", "rule_id": "FG-HA-004"},
    {"section": "2.5.2", "recommendation": "Ensure \"Monitor Interfaces\" for High Availability devices is enabled", "type": "Automated", "rule_id": "FG-HA-005"},
    {"section": "2.5.3", "recommendation": "Ensure HA Reserved Management Interface is configured", "type": "Automated", "rule_id": "FG-HA-006"},
    {"section": "2.5.4", "recommendation": "Ensure High Availability Group-ID is configured", "type": "Automated", "rule_id": "FG-HA-007"},
    {"section": "3.2", "recommendation": "Ensure that policies do not use \"ALL\" as Service", "type": "Automated", "rule_id": "FG-BL-080"},
    {"section": "3.4", "recommendation": "Ensure logging is enabled on all firewall policies", "type": "Automated", "rule_id": "FG-BL-082"},
    {"section": "4.1.1", "recommendation": "Detect Botnet connections", "type": "Automated", "rule_id": "FG-IPS-001"},
    {"section": "4.1.2", "recommendation": "Apply IPS Security Profile to Policies", "type": "Manual", "rule_id": "FG-UTM-003"},
    {"section": "4.2.1", "recommendation": "Ensure Antivirus Definition Push Updates are Configured", "type": "Automated", "rule_id": "FG-AV-001"},
    {"section": "4.2.2", "recommendation": "Apply Antivirus Security Profile to Policies", "type": "Manual", "rule_id": "FG-UTM-002"},
    {"section": "4.2.3", "recommendation": "Enable Outbreak Prevention Database", "type": "Automated", "rule_id": "FG-AV-005"},
    {"section": "4.2.4", "recommendation": "Enable AI /heuristic based malware detection", "type": "Automated", "rule_id": "FG-AV-003"},
    {"section": "4.2.5", "recommendation": "Enable grayware detection on antivirus", "type": "Automated", "rule_id": "FG-AV-004"},
    {"section": "4.2.6", "recommendation": "Ensure inline scanning with FortiGuard AI-Based Sandbox Service is enabled", "type": "Automated", "rule_id": "FG-AV-006"},
    {"section": "4.2.7", "recommendation": "Enable CDR for proxy mode on XLSB, OpenOffice, and RTF files", "type": "Automated", "rule_id": "FG-AV-007"},
    {"section": "4.3.1", "recommendation": "Enable Botnet C&C Domain Blocking DNS Filter", "type": "Automated", "rule_id": "FG-DNS-001"},
    {"section": "4.3.2", "recommendation": "Ensure DNS Filter logs all DNS queries and responses", "type": "Automated", "rule_id": "FG-DNS-002"},
    {"section": "4.3.3", "recommendation": "Apply DNS Filter Security Profile to Policies", "type": "Automated", "rule_id": "FG-DNS-003"},
    {"section": "4.4.1", "recommendation": "Create a Web Filtering Profile", "type": "Automated", "rule_id": "FG-WEB-001"},
    {"section": "4.5.1", "recommendation": "Block high risk categories on Application Control", "type": "Manual", "rule_id": "FG-APP-006"},
    {"section": "4.5.2", "recommendation": "Block applications running on non-default ports", "type": "Automated", "rule_id": "FG-APP-007"},
    {"section": "4.5.3", "recommendation": "Ensure all Application Control related traffic is logged", "type": "Manual", "rule_id": "FG-APP-008"},
    {"section": "4.5.4", "recommendation": "Apply Application Control Security Profile to Policies", "type": "Manual", "rule_id": "FG-APP-009"},
    {"section": "5.1.1", "recommendation": "Enable Compromised Host Quarantine", "type": "Automated", "rule_id": "FG-FAB-001"},
    {"section": "5.2.1.1", "recommendation": "Ensure Security Fabric is Configured", "type": "Manual", "rule_id": "FG-FAB-002"},
    {"section": "6.1.1", "recommendation": "Apply a Trusted Signed Certificate for VPN Portal", "type": "Automated", "rule_id": "FG-VPN-SSL-003"},
    {"section": "6.1.2", "recommendation": "Enable Limited TLS Versions for SSL VPN", "type": "Automated", "rule_id": "FG-VPN-SSL-001"},
    {"section": "7.1.1", "recommendation": "Enable Event Logging", "type": "Automated", "rule_id": "FG-LOG-001"},
    {"section": "7.2.1", "recommendation": "Centralized Logging and Reporting", "type": "Automated", "rule_id": "FG-FAZ-002"},
    {"section": "7.3.1", "recommendation": "Encrypt Log Transmission to FortiAnalyzer / FortiManager", "type": "Automated", "rule_id": "FG-LOG-003"},
    {"section": "7.3.2", "recommendation": "Encrypt Log Transmission to Syslog", "type": "Manual", "rule_id": "FG-LOG-004"},
    {"section": "7.3.3", "recommendation": "Encrypt Log Transmission to Syslog", "type": "Manual", "rule_id": "FG-LOG-005"},
]

BENCHMARKS = {
    "7.0": {"version": CIS_BENCHMARK_VERSION, "sections": CIS_BENCHMARK_SECTIONS},
    "7.4": {"version": CIS_BENCHMARK_VERSION_74, "sections": CIS_BENCHMARK_SECTIONS_74},
}


def _sections_for(edition: str) -> List[Dict[str, str]]:
    """The checklist of one edition, defaulting to the 7.0.x document."""
    return BENCHMARKS.get(edition, BENCHMARKS["7.0"])["sections"]


def get_all_sections(edition: str = "7.0") -> List[Dict[str, str]]:
    """Return all CIS benchmark sections of one edition."""
    return _sections_for(edition)


def get_section_by_id(section: str, edition: str = "7.0") -> Optional[Dict[str, str]]:
    """Return a specific benchmark section by its section number."""
    for s in _sections_for(edition):
        if s["section"] == section:
            return s
    return None


def get_rule_id_for_section(section: str, edition: str = "7.0") -> Optional[str]:
    """Return the backing control ID for a CIS section number."""
    sec = get_section_by_id(section, edition)
    return sec["rule_id"] if sec else None


def get_benchmark_summary(edition: str = "7.0") -> Dict[str, Any]:
    """Return coverage counts for the benchmark (by recommendation type)."""
    sections = _sections_for(edition)
    automated = sum(1 for s in sections if s["type"] == "Automated")
    manual = sum(1 for s in sections if s["type"] == "Manual")
    return {
        "version": BENCHMARKS.get(edition, BENCHMARKS["7.0"])["version"],
        "total_sections": len(sections),
        "automated": automated,
        "manual": manual,
    }


# Friendly labels for the per-control evaluation scope (see rules.py).
_SCOPE_LABELS: Dict[str, str] = {
    "global": "Global",
    "vdom": "Per-VDOM",
    "vdom_root": "Management VDOM",
}


def _section_sort_key(section: str) -> List[int]:
    """Numeric sort key so 2.1.10 sorts after 2.1.2."""
    return [int(p) for p in section.split(".")]


def get_benchmark_catalog(edition: str = "7.0") -> Dict[str, Any]:
    """
    Return the full CIS checklist joined with the backing control catalog.

    Each entry pairs a benchmark section (number / recommendation / type) with
    the control that implements it (id, scope, severity, command, remediation),
    so the whole 49-item checklist can be displayed without running an audit.
    """
    # Imported here to avoid any import-time coupling between the map and the catalog.
    from .rules import EDITIONS, controls_for_edition, get_fortinet_controls

    chosen = next((e for e in EDITIONS if e.key == edition), EDITIONS[0])
    controls = {c.cis_id: c for c in controls_for_edition(get_fortinet_controls(), chosen)}

    items: List[Dict[str, Any]] = []
    for section in sorted(_sections_for(edition), key=lambda s: _section_sort_key(s["section"])):
        control = controls.get(section["section"])
        items.append({
            "section": section["section"],
            "recommendation": section["recommendation"],
            "type": section["type"],
            "control_id": section["rule_id"],
            "section_group": control.cis_section if control else "",
            "scope": _SCOPE_LABELS.get(control.scope, control.scope) if control else "",
            "severity": control.severity if control else "",
            "command": control.rules[0].cmd if (control and control.rules) else "",
            "remediation": control.remediation if control else "",
        })

    summary = get_benchmark_summary(edition)
    return {
        "version": summary["version"],
        "edition": chosen.key,
        "total": summary["total_sections"],
        "automated": summary["automated"],
        "manual": summary["manual"],
        "controls": items,
    }
