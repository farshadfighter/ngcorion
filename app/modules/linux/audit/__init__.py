"""
Linux Audit Module

CIS compliance auditing for Linux distributions:
- Ubuntu 20.04 LTS, 22.04 LTS, 24.04 LTS, 26.04 LTS
- Red Hat Enterprise Linux 8, 9, 10
- Rocky Linux 8, 9, 10
- Oracle Linux 8, 9

Two benchmark families are encoded: the CIS benchmarks above, and the CIS STIG
benchmarks for RHEL 8 and RHEL 9 (selectable per audit).
"""
from .router import router
from .service import LinuxAuditService
from .rules import (
    build_linux_cis_rules,
    build_linux_stig_rules,
    stig_profile_for,
    filter_rules_by_profile,
    filter_rules_by_distro,
    evaluate_compliance,
    LinuxCISRule
)
from .audit_commands import get_linux_audit_commands

__all__ = [
    "router",
    "LinuxAuditService",
    "build_linux_cis_rules",
    "build_linux_stig_rules",
    "stig_profile_for",
    "filter_rules_by_profile",
    "filter_rules_by_distro",
    "evaluate_compliance",
    "LinuxCISRule",
    "get_linux_audit_commands",
]
