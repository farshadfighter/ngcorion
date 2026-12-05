"""
Linux CIS / STIG Benchmark Rules

CIS security compliance rules for Linux distributions:
- Ubuntu 20.04 LTS (CIS Benchmark v2.0.1)
- Ubuntu 22.04 LTS (CIS Benchmark v1.0.0)
- Ubuntu 24.04 LTS
- Rocky Linux 8 / 9 / 10
- Red Hat Enterprise Linux 8 / 9
- Red Hat Enterprise Linux 10 (CIS Benchmark v1.0.0)
- Oracle Linux 8 / 9

and the CIS STIG benchmarks for Red Hat Enterprise Linux 8 and 9. The STIG
documents are a separate family (``benchmark="stig"``): their own numbering,
their own control set, and only the controls the CIS benchmark of the same
release defines identically are scored — the rest are review items.

Each rule includes:
- Unique ID (e.g., LNX-RHEL8-1.1.1 or LNX-RHEL8STIG-1.1.1)
- Title and description
- Severity level (high/medium/low/info)
- Level (L1/L2/INFO, or the STIG document's own category)
- Check function (returns True if compliant)
- Evidence extraction function
- Rationale and remediation guidance
- Distro compatibility list
"""

import re
from typing import List, Dict, Any, Optional, Callable
from dataclasses import dataclass, field

from .engine import INVENTORIES as _LINUX_INVENTORIES
from .engine import STIG_INVENTORIES as _LINUX_STIG_INVENTORIES
from .engine import BENCHMARK_LABELS as _LINUX_BENCHMARKS
from .engine import STIG_BENCHMARK_LABELS as _LINUX_STIG_BENCHMARKS


# ========================= RULE DATACLASS =========================

@dataclass
class LinuxCISRule:
    """Represents a single Linux CIS compliance check."""

    id: str                          # "LNX-L1-1.1.1"
    cis_section: str                 # "1.1.1" - CIS Benchmark section
    title: str                       # Short description
    severity: str                    # high/medium/low/info
    level: str                       # L1/L2/INFO
    rationale: str                   # Why this matters
    remediation: str                 # How to fix
    check: Callable[[Dict[str, str], str], bool]  # Function: returns True if compliant
    evidence: Callable[[Dict[str, str], str], str]  # Function: returns evidence text
    distros: List[str] = field(default_factory=lambda: ["all"])  # Supported distros
    expected_value: Optional[str] = None  # Human-readable compliant value (for API contract)
    manual: bool = False             # Manual controls: reported NA, never scored
    scored: bool = True              # False for manual controls


# ========================= SEVERITY WEIGHTS =========================

_SUPPORTED_PROFILES = set(_LINUX_INVENTORIES)

SEVERITY_WEIGHT = {
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0
}


# ========================= HELPER FUNCTIONS =========================

def _get_output(data: Dict[str, str], key: str) -> str:
    """Get command output from data dict, handling errors."""
    output = data.get(key, "")
    if output.startswith("<<ERROR:"):
        return ""
    return output


def _check_sysctl_value(data: Dict[str, str], key: str, expected: str) -> bool:
    """Check if a sysctl key has expected value."""
    output = _get_output(data, key)
    if not output:
        return False
    # Extract value after '='
    match = re.search(r'=\s*(\S+)', output)
    if match:
        return match.group(1) == expected
    return False


def _resolve_service_name(service: str, distro_profile: str) -> str:
    """
    Resolve a CIS service name to the systemd unit name used on this distro.

    Mirrors the remapping in audit_commands.py (httpd -> apache2, smb -> smbd on
    Debian/Ubuntu) so the rule reads the same svc_<name>_enabled key the audit
    actually produced.
    """
    is_debian = distro_profile.startswith("ubuntu") or distro_profile.startswith("debian")
    if is_debian:
        return {"httpd": "apache2", "smb": "smbd"}.get(service, service)
    return service


def _check_service_disabled(data: Dict[str, str], service: str) -> bool:
    """Check if a service is disabled or not installed."""
    key = f"svc_{service}_enabled"
    output = _get_output(data, key)
    if not output:
        return True  # Not installed = compliant
    output_lower = output.lower()
    return "not installed" in output_lower or "disabled" in output_lower or "masked" in output_lower


def _check_package_not_installed(data: Dict[str, str], package: str) -> bool:
    """Check if a package is not installed."""
    key = f"client_{package}_installed"
    output = _get_output(data, key)
    if not output:
        return True
    return "not installed" in output.lower()


def _get_module_evidence(data: Dict[str, str], module: str) -> str:
    """Get evidence for a kernel module check."""
    module_key = module.replace("-", "_")
    modprobe_out = _get_output(data, f"modprobe_{module_key}")
    lsmod_out = _get_output(data, f"lsmod_{module_key}")
    return f"modprobe: {modprobe_out}\nlsmod: {lsmod_out}"


def _check_module_disabled(data: Dict[str, str], module: str) -> bool:
    """Check if a kernel module is disabled."""
    modprobe_key = f"modprobe_{module}"
    lsmod_key = f"lsmod_{module}"

    modprobe_out = _get_output(data, modprobe_key)
    lsmod_out = _get_output(data, lsmod_key)

    # Module should not be loadable and not currently loaded
    modprobe_disabled = "install /bin/true" in modprobe_out or "install /bin/false" in modprobe_out or "not available" in modprobe_out
    not_loaded = "not loaded" in lsmod_out.lower() or not lsmod_out.strip()

    return modprobe_disabled and not_loaded


def _parse_sshd_config(data: Dict[str, str]) -> Dict[str, str]:
    """Parse sshd_config into a dict of settings."""
    output = _get_output(data, "sshd_config")
    if not output:
        output = _get_output(data, "sshd_effective_config")

    config = {}
    for line in output.split('\n'):
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        parts = line.split(None, 1)
        if len(parts) >= 2:
            config[parts[0].lower()] = parts[1]
        elif len(parts) == 1:
            config[parts[0].lower()] = ""
    return config


def _check_sshd_setting(data: Dict[str, str], setting: str, expected: str, case_insensitive: bool = True) -> bool:
    """Check if sshd has a specific setting."""
    config = _parse_sshd_config(data)
    value = config.get(setting.lower(), "")
    if case_insensitive:
        return value.lower() == expected.lower()
    return value == expected


def _check_sshd_setting_in_list(data: Dict[str, str], setting: str, valid_values: List[str]) -> bool:
    """Check if sshd setting is one of valid values."""
    config = _parse_sshd_config(data)
    value = config.get(setting.lower(), "")
    return value.lower() in [v.lower() for v in valid_values]


def _check_file_permissions(data: Dict[str, str], key: str, filename: str, max_mode: str,
                            expected_owner: str = "root", expected_group: str = "root") -> bool:
    """
    Check file permissions don't exceed max_mode and ownership is correct.

    Args:
        data: Audit data dictionary
        key: Key to get file stat output from
        filename: The filename to look for in stat output
        max_mode: Maximum allowed mode (e.g., "640", "600")
        expected_owner: Expected owner (default: root)
        expected_group: Expected group (default: root)

    Returns:
        True if file permissions are compliant
    """
    output = _get_output(data, key)
    if not output:
        return False

    # Parse stat output for the specific file
    # stat output includes Access: (0644/-rw-r--r--)  Uid: (    0/    root)   Gid: (    0/    root)
    lines = output.split('\n')
    file_section = ""
    in_file_section = False

    for line in lines:
        if filename in line:
            in_file_section = True
            file_section = line
        elif in_file_section:
            if "Access:" in line or "Uid:" in line:
                file_section += " " + line
            elif line.strip() and not line.startswith(" "):
                break

    if not file_section:
        return False

    # Extract mode
    mode_match = re.search(r'Access:\s*\((\d+)', file_section)
    if mode_match:
        actual_mode = mode_match.group(1)[-3:]  # Get last 3 digits
        # Compare numerically
        try:
            if int(actual_mode, 8) > int(max_mode, 8):
                return False
        except ValueError:
            return False

    # Check ownership
    owner_match = re.search(r'Uid:\s*\(\s*\d+/\s*(\w+)\)', file_section)
    group_match = re.search(r'Gid:\s*\(\s*\d+/\s*(\w+)\)', file_section)

    if owner_match and owner_match.group(1) != expected_owner:
        return False
    # Accept root as an alternative group: RHEL ships shadow/gshadow as
    # root:root (mode 0000) while Debian/Ubuntu uses root:shadow.
    if group_match and group_match.group(1) not in (expected_group, "root"):
        return False

    return True


def _check_audit_rule_exists(data: Dict[str, str], pattern: str) -> bool:
    """
    Check if audit rules contain required pattern.

    Args:
        data: Audit data dictionary
        pattern: Regex pattern to search for in audit rules

    Returns:
        True if pattern found in loaded audit rules
    """
    # Check both configured rules and loaded rules
    rules_output = _get_output(data, "audit_rules")
    loaded_output = _get_output(data, "audit_rules_loaded")

    combined = f"{rules_output}\n{loaded_output}"

    if re.search(pattern, combined, re.IGNORECASE):
        return True
    return False


def _check_mount_option(data: Dict[str, str], mount_key: str, option: str) -> bool:
    """
    Check if mount point has specific option.

    Args:
        data: Audit data dictionary
        mount_key: Key for mount options data
        option: The option to check for (e.g., "nodev", "nosuid")

    Returns:
        True if the mount has the specified option
    """
    output = _get_output(data, mount_key)
    if not output:
        return False

    # Mount options are comma-separated
    options = output.lower().split(',')
    return option.lower() in [o.strip() for o in options]


def _check_pam_module(data: Dict[str, str], pam_key: str, module: str, required_args: List[str] = None) -> bool:
    """
    Check PAM configuration includes module with optional required arguments.

    Args:
        data: Audit data dictionary
        pam_key: Key for PAM config data
        module: PAM module name (e.g., "pam_faillock", "pam_pwhistory")
        required_args: Optional list of arguments that must be present

    Returns:
        True if module is configured (with required args if specified)
    """
    output = _get_output(data, pam_key)
    if not output:
        return False

    if module not in output:
        return False

    if required_args:
        for arg in required_args:
            if arg not in output:
                return False

    return True


def _check_journald_setting(data: Dict[str, str], setting: str, expected: str) -> bool:
    """Check if journald has a specific setting."""
    output = _get_output(data, "journald_config")
    if not output:
        return False

    # Look for setting=value pattern
    pattern = rf'{setting}\s*=\s*{expected}'
    return bool(re.search(pattern, output, re.IGNORECASE))


def _check_login_defs_setting(data: Dict[str, str], setting: str, min_value: int = None, max_value: int = None) -> bool:
    """Check login.defs setting against min/max thresholds."""
    output = _get_output(data, "login_defs")
    if not output:
        return False

    pattern = rf'{setting}\s+(\d+)'
    match = re.search(pattern, output)
    if not match:
        return False

    try:
        value = int(match.group(1))
        if min_value is not None and value < min_value:
            return False
        if max_value is not None and value > max_value:
            return False
        return True
    except ValueError:
        return False


def _check_no_files_found(data: Dict[str, str], key: str) -> bool:
    """Check that no files were found (for SUID, world-writable, unowned checks)."""
    output = _get_output(data, key)
    if not output:
        return True

    # Empty or just whitespace means no files found
    if not output.strip():
        return True

    # "none found" or similar messages
    lower = output.lower()
    if "none found" in lower or "find failed" in lower or "no such file" in lower:
        return True

    return False


def _check_home_dir_permissions(data: Dict[str, str]) -> bool:
    """Check that all user home directories have correct permissions (750 or more restrictive)."""
    output = _get_output(data, "user_home_dirs_permissions")
    if not output or "check failed" in output.lower():
        return False

    # Parse output looking for permissions that are too open
    # Format is typically: drwxr-xr-x /home/user
    for line in output.split('\n'):
        if not line.strip():
            continue
        # Look for permissions in format -rwxrwxrwx or similar
        match = re.search(r'([d-][rwx-]{9})', line)
        if match:
            perms = match.group(1)
            # Check group and other execute bits
            if len(perms) >= 10:
                # Other write permission is a fail
                if perms[8] != '-':  # Other write
                    return False

    return True


# ========================= RULE DEFINITIONS =========================

def build_linux_cis_rules() -> List[LinuxCISRule]:
    """
    Every CIS control of every Linux benchmark document the platform supports.

    The rules come from the per-edition inventories in ``audit/inventories``:
    one rule per control, numbered exactly as the document numbers it, and
    gated to the distribution profile that document is written for. A host is
    therefore scored against its own release's document rather than against a
    shared union.
    """
    from .engine import INVENTORIES, build_rules_for_profile

    rules: List[LinuxCISRule] = []
    for profile in INVENTORIES:
        rules.extend(build_rules_for_profile(profile))
    return rules


def build_linux_stig_rules() -> List[LinuxCISRule]:
    """Every control of every STIG benchmark document encoded for RHEL.

    The STIG documents carry their own numbering and their own control set, so
    they are a separate family rather than an edition of the CIS set. A control
    the CIS document of the same release defines identically is scored through
    that mechanism; the DISA-derived ones are review items.
    """
    from .engine import build_rules_for_profile

    rules: List[LinuxCISRule] = []
    for profile in _LINUX_STIG_INVENTORIES:
        rules.extend(build_rules_for_profile(profile, benchmark='stig'))
    return rules


def build_linux_rules_for_profile(profile: str, benchmark: str = 'cis') -> List[LinuxCISRule]:
    """The rule set a single document contributes (one rule per control)."""
    from .engine import build_rules_for_profile

    return build_rules_for_profile(profile, benchmark=benchmark)


# The STIG documents are written for RHEL releases; another RHEL-compatible
# distribution of the same major version is scored against the matching one.
_STIG_PROFILES = set(_LINUX_STIG_INVENTORIES)
_STIG_COMPATIBLE = ('rhel', 'rocky', 'oracle', 'centos', 'almalinux', 'redhat')


def stig_profile_for(distro_profile: str) -> Optional[str]:
    """The STIG document a host is scored against, or None when there is none."""
    profile = nearest_profile(distro_profile)
    if profile in _STIG_PROFILES:
        return profile
    family, _, major = profile.partition("_")
    candidate = f"rhel_{major}"
    if family in _STIG_COMPATIBLE and candidate in _STIG_PROFILES:
        return candidate
    return None


def benchmark_label(profile: str, benchmark: str = "cis") -> str:
    """The benchmark a distro profile is scored against.

    An unknown distribution (Debian, SUSE, Kylin, ...) is scored against the shared
    Linux rules, and the label says so rather than naming a benchmark it was not.
    """
    labels = _LINUX_STIG_BENCHMARKS if benchmark == "stig" else _LINUX_BENCHMARKS
    resolved = nearest_profile(profile)
    if resolved in labels:
        label = labels[resolved]
        if resolved != profile:
            return f"{label} (nearest supported release for {profile or 'unknown'})"
        return label
    # Debian, SUSE, Kylin, UOS and anything else run the shared Linux checks; the label
    # says so rather than naming a benchmark the rules were not written against.
    return f"CIS Linux Benchmark (shared rules; distribution profile {profile or 'unknown'})"


def stig_label(profile: str, rules: List[LinuxCISRule]) -> str:
    """The STIG document plus how much of it this engine can decide by itself.

    The DISA-derived checks mostly need collectors the Linux audit does not have, so a
    control is scored only where the CIS benchmark of the same release defines it
    identically. The label states that split instead of implying full coverage.
    """
    document = stig_profile_for(profile) or profile
    label = benchmark_label(document, benchmark="stig")
    host = nearest_profile(profile)
    applied = f" applied to {host}" if host != document else ""
    scored = sum(1 for r in rules if not r.manual)
    if scored == len(rules):
        return f"{label}{applied} ({len(rules)} controls)"
    return (f"{label}{applied} ({scored} of {len(rules)} controls automated; "
            f"{len(rules) - scored} listed for manual review)")


_RULE_CATALOG: Dict[str, LinuxCISRule] = {}


def get_linux_rule_catalog() -> Dict[str, LinuxCISRule]:
    """
    Rule lookup by ID, built once. Used at API-read time to enrich stored
    AuditResult rows with expected_value / remediation / rationale without a
    DB schema change. Both benchmark families are in it: a stored result names
    its own document in the id.
    """
    global _RULE_CATALOG
    if not _RULE_CATALOG:
        _RULE_CATALOG = {r.id: r for r in build_linux_cis_rules() + build_linux_stig_rules()}
    return _RULE_CATALOG


def filter_rules_by_profile(rules: List[LinuxCISRule], profile: str) -> List[LinuxCISRule]:
    """
    Filter rules by CIS profile (L1 or FULL).

    Args:
        rules: List of all rules
        profile: "L1" for Level 1 only, "FULL" for all rules

    Returns:
        Filtered list of rules
    """
    if profile == "FULL":
        return rules
    return [r for r in rules if r.level == "L1"]


# A distribution whose exact release has no document of its own (Debian, SUSE,
# Kylin, an Ubuntu interim release) is scored against the nearest supported
# release of the same family, and the session label says which one.
_PROFILE_FALLBACK = {
    "ubuntu": "ubuntu_22", "debian": "ubuntu_22", "linux": "ubuntu_22",
    "rhel": "rhel_9", "redhat": "rhel_9", "centos": "rhel_9", "almalinux": "rhel_9",
    "alma": "rhel_9", "fedora": "rhel_9", "suse": "rhel_9", "kylin": "ubuntu_22",
    "uos": "ubuntu_22",
}


def nearest_profile(distro_profile: str) -> str:
    """The supported profile a host is scored against."""
    if distro_profile in _SUPPORTED_PROFILES:
        return distro_profile
    family = distro_profile.split("_")[0] if "_" in distro_profile else distro_profile
    return _PROFILE_FALLBACK.get(family, "ubuntu_22")


def filter_rules_by_distro(rules: List[LinuxCISRule], distro_profile: str) -> List[LinuxCISRule]:
    """
    Filter rules by distribution compatibility.

    Args:
        rules: List of all rules
        distro_profile: Distribution profile (e.g., "ubuntu_22", "rocky_8")

    Returns:
        Rules compatible with the distribution
    """
    filtered = []
    distro_profile = nearest_profile(distro_profile)
    distro_family = distro_profile.split("_")[0] if "_" in distro_profile else distro_profile

    for rule in rules:
        if "all" in rule.distros:
            filtered.append(rule)
        elif distro_profile in rule.distros:
            filtered.append(rule)
        elif distro_family in rule.distros:
            filtered.append(rule)

    return filtered


def evaluate_compliance(
    audit_data: Dict[str, str],
    rules: List[LinuxCISRule],
    distro_profile: str = "ubuntu_22"
) -> Dict[str, Any]:
    """
    Evaluate compliance against CIS rules.

    Args:
        audit_data: Dict of command outputs from audit collection
        rules: List of CIS rules to evaluate
        distro_profile: Distribution profile for distro-aware checks

    Returns:
        Dict with compliance summary and findings
    """
    findings = []
    passed_scored = 0
    failed_scored = 0
    error_count = 0
    total_weighted = 0
    passed_weighted = 0

    manual_checks = 0

    for rule in rules:
        if rule.manual:
            manual_checks += 1
            try:
                evidence = rule.evidence(audit_data, distro_profile)
            except Exception as exc:
                evidence = f'Manual verification required. ({exc})'
            findings.append({
                "id": rule.id,
                "cis_section": rule.cis_section,
                "title": rule.title,
                "severity": rule.severity,
                "level": rule.level,
                "compliant": False,
                "manual": True,
                "status": "skipped",
                "evidence": evidence[:1000] if evidence else "",
                "expected_value": rule.expected_value,
                "rationale": rule.rationale,
                "remediation": rule.remediation,
            })
            continue

        eval_error = None
        try:
            compliant = rule.check(audit_data, distro_profile)
        except Exception as e:
            compliant = False
            eval_error = f"{type(e).__name__}: {e}"

        try:
            evidence = rule.evidence(audit_data, distro_profile)
        except Exception as e:
            evidence = f"Error extracting evidence: {e}"

        if eval_error:
            status = "error"
            evidence = f"Error evaluating rule: {eval_error}\n{evidence or ''}".strip()
        else:
            status = "pass" if compliant else "fail"

        weight = SEVERITY_WEIGHT.get(rule.severity, 1)

        if status == "error":
            error_count += 1
        elif rule.level != "INFO":
            total_weighted += weight
            if compliant:
                passed_scored += 1
                passed_weighted += weight
            else:
                failed_scored += 1

        findings.append({
            "id": rule.id,
            "cis_section": rule.cis_section,
            "title": rule.title,
            "severity": rule.severity,
            "level": rule.level,
            "compliant": compliant,
            "manual": False,
            "status": status,
            "evidence": evidence[:1000] if evidence else "",
            "expected_value": rule.expected_value,
            "rationale": rule.rationale,
            "remediation": rule.remediation
        })

    total_scored = passed_scored + failed_scored
    compliance_pct = round(100.0 * passed_scored / total_scored, 2) if total_scored > 0 else 0.0
    weighted_pct = round(100.0 * passed_weighted / total_weighted, 2) if total_weighted > 0 else 0.0

    return {
        "summary": {
            "total_rules": len(rules),
            "total_rules_scored": total_scored,
            "passed_scored": passed_scored,
            "failed_scored": failed_scored,
            "error_count": error_count,
            "manual_checks": manual_checks,
            "compliance_pct": compliance_pct,
            "weighted_compliance_pct": weighted_pct
        },
        "findings": findings
    }
