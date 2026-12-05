"""
Windows Server CIS Benchmark Rules — one rule per control, per document.

Each supported benchmark year has a data module generated from its own CIS PDF
(``cis_2016.py``, ``cis_2019.py``, ``cis_2022.py``, ``cis_2025.py``): one record
per control, in the document's own numbering, level and scope. The builders here
turn those records into checks, so a control the document adds, moves or drops
does the same here — nothing is hand-numbered.

Version gate keys (the equivalent of the Linux ``rhel_10`` profile / MSSQL
``mssql_2022``) select the document:

    win_2008R2 -> CIS Microsoft Windows Server 2008 R2 Benchmark v3.3.0 (336)
    win_2012R2 -> CIS Microsoft Windows Server 2012 R2 Benchmark v2.2.0 (318)
    win_2016  -> CIS Microsoft Windows Server 2016 Benchmark v4.0.0 (422 controls)
    win_2019  -> CIS Microsoft Windows Server 2019 Benchmark v4.0.0 (363)
    win_2022  -> CIS Microsoft Windows Server 2022 Benchmark v2.0.0 (342)
    win_2025  -> CIS Microsoft Windows Server 2025 Benchmark v2.1.1 (428)
    win_2019_sa -> CIS Microsoft Windows Server 2019 Stand-alone Benchmark v4.0.0 (349)
    win_2025_sa -> CIS Microsoft Windows Server 2025 Stand-alone Benchmark v2.0.0 (344)

A host outside a domain is scored against its release's Stand-alone document
where one is encoded (``gate_for_host``); those documents drop the
domain-controller controls and renumber what remains, so they are separate
inventories, not a scope filter on the domain set.

The gate key is resolved from the collected ``CurrentBuildNumber`` /
``OS_VERSION`` (``_detect_version`` / ``_detect_gate``) so callers never have to
know the build number. Windows Server 2012 (non-R2) has no encoded document of
its own and is scored against the 2012 R2 set; ``benchmark_version_for`` says
so.

Check IDs are stable, section-based slugs (``WIN-2025-1.1.1``) shared 1:1 with
the hardening templates. Registry-backed controls (the bulk of Sections 2.3 and
18, and Section 9 in the newer documents) carry their path, value name, expected
value and type in the data module, so the audit ``check_fn`` and the hardening
``Set-ItemProperty`` template are generated from the same record — eliminating
audit↔hardening drift.

All checks read the structured dump produced by
``WindowsWinRMClient.collect_audit_data`` using regex/JSON over the
``===SECTION:NAME===`` markers. Everything is read-only (WinRM PowerShell
``Get-*`` / ``secedit /export`` / ``auditpol /get``); the audit path never
writes. A control that is Manual in the document, or that reads a per-user (HKU)
hive the collector does not read, is reported for review and never scored.

Mechanisms by section:
  1.x   Account Policies (Password, Lockout)          — secedit [System Access]
  2.2   User Rights Assignment                        — secedit [Privilege Rights]
  2.3   Security Options                              — registry / secedit
  5.x   Services                                      — registry (service Start)
  9.x   Windows Defender Firewall                     — Get-NetFirewallProfile
  17.x  Advanced Audit Policy                         — auditpol /get
  18.x  Administrative Templates (Computer)           — registry
  19.x  Administrative Templates (User)               — per-user hive (review)
"""

import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional


# ============================================================ #
#  Rule dataclass                                              #
# ============================================================ #

@dataclass
class WindowsCISRule:
    """A single CIS Windows Server compliance check."""
    id: str                          # stable slug, e.g. "WIN-2025-2.3.11.7"
    section: str                     # CIS section number, e.g. "2.3.11.7"
    title: str
    severity: str                    # high / medium / low / info
    level: str                       # L1 / L2
    check_fn: Callable[[str], bool]  # True = compliant
    evidence_fn: Callable[[str], str]
    remediation: str
    description: str = ""
    manual: bool = False             # Manual controls: reported NA, never scored
    scored: bool = True              # False for manual/info controls
    scope: str = "all"               # all / MS (member server) / DC (domain controller)
    audit_key: str = ""              # data key the check reads (debug/evidence aid)
    versions: List[str] = field(default_factory=lambda: ["win_2025"])
    # Collection sections this check reads. When every one of them failed to
    # collect, the check is unevaluable and is reported ERROR instead of being
    # silently scored (a missing secedit export must never read as "No One").
    # Several entries mean "any one of these is enough" (USER_RIGHTS falls back
    # to SECURITY_POLICY).
    data_sections: List[str] = field(default_factory=list)


# ============================================================ #
#  Section extraction                                         #
# ============================================================ #

def _section(dump: str, name: str) -> str:
    """Extract the content of a named section from the audit dump."""
    pattern = re.compile(
        rf"===SECTION:{re.escape(name)}===\n(.*?)(?=\n===SECTION:|\Z)",
        re.S,
    )
    m = pattern.search(dump)
    return m.group(1).strip() if m else ""


def _ev_section(dump: str, section: str, max_chars: int = 400) -> str:
    content = _section(dump, section)
    return content[:max_chars] + ("..." if len(content) > max_chars else "")


def _parse_json(text: str) -> Any:
    """Safely parse JSON from a section, returning None on failure/error."""
    if not text or text.startswith(("PS_ERROR", "CMD_ERROR", "COLLECTION_ERROR",
                                    "(no output)", "(empty)", "SECEDIT_EXPORT_FAILED")):
        return None
    try:
        return json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return None


def _json_section(dump: str, name: str) -> Any:
    return _parse_json(_section(dump, name))


# ============================================================ #
#  Collection health                                          #
# ============================================================ #

# Markers emitted by the collector when a PowerShell command failed. A section
# carrying one of these holds no configuration data, so every rule that reads it
# is unevaluable — reporting it as compliant (or even as non-compliant) would be
# a guess.
_SECTION_FAILURE_PREFIXES = ("PS_ERROR", "CMD_ERROR", "COLLECTION_ERROR")
_SECTION_EMPTY_MARKERS = ("", "(no output)", "(empty)", "SECEDIT_EXPORT_FAILED")

# Sections whose payload must parse as JSON; anything else means the command
# produced an error page / partial output rather than data.
_JSON_SECTIONS = frozenset({
    "OS_VERSION", "DOMAIN_ROLE", "REGISTRY", "FIREWALL_PROFILES", "LOCAL_USERS",
})


def section_failure(dump: str, name: str) -> Optional[str]:
    """
    Return a short reason when a collection section is unusable, else None.

    Used by evaluate_compliance to mark dependent checks ERROR rather than
    scoring them: a failed ``secedit /export`` used to make every
    'set to No One' user-rights check read as compliant.
    """
    content = _section(dump, name).strip()
    if content in _SECTION_EMPTY_MARKERS:
        return f"{name} was not collected"
    if content.startswith(_SECTION_FAILURE_PREFIXES):
        return f"{name} collection failed: {content.splitlines()[0][:160]}"
    if "SECEDIT_EXPORT_FAILED" in content:
        return f"{name} collection failed: secedit /export returned no policy file"
    if name in _JSON_SECTIONS and _parse_json(content) is None:
        return f"{name} returned unparseable output: {content.splitlines()[0][:160]}"
    return None


def rule_data_failure(dump: str, rule: "WindowsCISRule") -> Optional[str]:
    """
    Return a reason when none of a rule's data sections could be collected.

    A rule listing several sections needs only one of them (USER_RIGHTS falls
    back to the full SECURITY_POLICY export), so this reports a failure only
    when every declared section is unusable.
    """
    if not rule.data_sections:
        return None
    reasons = []
    for name in rule.data_sections:
        reason = section_failure(dump, name)
        if reason is None:
            return None
        reasons.append(reason)
    return "; ".join(reasons)


# ============================================================ #
#  Version / role detection                                   #
# ============================================================ #

_BUILD_TO_GATE = {
    "7601": "win_2008R2",
    "9200": "win_2012",
    "9600": "win_2012R2",
    "14393": "win_2016",
    "17763": "win_2019",
    "20348": "win_2022",
    "26100": "win_2025",
}


# Longest token first: "Windows Server 2012 R2" must not read as 2012.
_CAPTION_ORDER = ("2025", "2022", "2019", "2016", "2012R2", "2008R2", "2012")


def _detect_version(dump: str) -> str:
    """Return the human version year ('2008R2' … '2025' / 'unknown')."""
    data = _json_section(dump, "OS_VERSION")
    if isinstance(data, dict):
        build = str(data.get("BuildNumber", ""))
        gate = _BUILD_TO_GATE.get(build)
        if gate:
            return gate.replace("win_", "")
        caption = str(data.get("Caption", ""))
        for year in _CAPTION_ORDER:
            if year in caption.replace(" ", ""):
                return year
    raw = _section(dump, "OS_VERSION").replace(" ", "")
    for year in _CAPTION_ORDER:
        if year in raw:
            return year
    return "unknown"


def _detect_gate(dump: str) -> str:
    """
    Resolve the collected OS dump to a version gate key.

    An unrecognised build returns "win_unknown" rather than quietly pretending to be
    the newest version: the caller still scores it (against the newest set, so nothing
    is left unscored) but records which benchmark it actually used, so a 2012 R2 host
    is not reported as having passed the 2025 benchmark.
    """
    data = _json_section(dump, "OS_VERSION")
    if isinstance(data, dict):
        gate = _BUILD_TO_GATE.get(str(data.get("BuildNumber", "")))
        if gate:
            return gate
    year = _detect_version(dump)
    return {"2008R2": "win_2008R2", "2012": "win_2012", "2012R2": "win_2012R2",
            "2016": "win_2016", "2019": "win_2019", "2022": "win_2022",
            "2025": "win_2025"}.get(year, "win_unknown")


def is_domain_controller(dump: str) -> bool:
    """
    True when the host is a domain controller (Win32_ComputerSystem.DomainRole
    >= 4). DomainRole: 0/1 standalone, 2/3 member server, 4/5 domain controller.
    """
    data = _json_section(dump, "DOMAIN_ROLE")
    role = None
    if isinstance(data, dict):
        role = data.get("DomainRole")
    elif isinstance(data, int):
        role = data
    try:
        return int(role) >= 4
    except (TypeError, ValueError):
        return False  # default to member-server rule set when unknown


# ============================================================ #
#  secedit (INF) parsing — [System Access] & [Privilege Rights]#
# ============================================================ #

def _secpol_value(dump: str, key: str) -> Optional[str]:
    section = _section(dump, "SECURITY_POLICY")
    pattern = re.compile(rf"^\s*{re.escape(key)}\s*=[^\S\n]*(.+)$", re.M | re.I)
    m = pattern.search(section)
    return m.group(1).strip() if m else None


def _secpol_int(dump: str, key: str) -> Optional[int]:
    val = _secpol_value(dump, key)
    if val is None:
        return None
    try:
        return int(val.split(",")[0].strip())
    except (ValueError, IndexError):
        return None


def _user_right_sids(dump: str, privilege: str) -> List[str]:
    """Extract the SID/account list for a [Privilege Rights] assignment."""
    section = _section(dump, "USER_RIGHTS")
    if not section or "SECEDIT_EXPORT_FAILED" in section:
        section = _section(dump, "SECURITY_POLICY")
    pattern = re.compile(rf"^\s*{re.escape(privilege)}\s*=[^\S\n]*(.*?)$", re.M | re.I)
    m = pattern.search(section)
    if m and m.group(1).strip():
        return [s.strip().lstrip("*").upper() for s in m.group(1).split(",") if s.strip()]
    return []


# Friendly principal name -> well-known SID (as they appear in secedit export)
_SID = {
    "No One": set(),
    "Administrators": {"S-1-5-32-544"},
    "Authenticated Users": {"S-1-5-11"},
    "ENTERPRISE DOMAIN CONTROLLERS": {"S-1-5-9"},
    "LOCAL SERVICE": {"S-1-5-19"},
    "NETWORK SERVICE": {"S-1-5-20"},
    "SERVICE": {"S-1-5-6"},
    "Guests": {"S-1-5-32-546"},
    "Local account": {"S-1-5-113"},
    "Local account and member of Administrators group": {"S-1-5-114"},
    "Remote Desktop Users": {"S-1-5-32-555"},
    "IIS_IUSRS": {"S-1-5-32-568"},
    "Window Manager\\Window Manager Group": {"S-1-5-90-0"},
    "NT SERVICE\\WdiServiceHost":
        {"S-1-5-80-3139157870-2983391045-3678747466-658725712-1809340420"},
    "NT VIRTUAL MACHINE\\Virtual Machines": {"S-1-5-83-0"},
}


def _expected_sids(names: List[str]) -> set:
    out = set()
    for n in names:
        out |= _SID.get(n, set())
    return out


def _rights_exact(dump: str, privilege: str, names: List[str]) -> bool:
    """Compliant when the assigned SID set exactly equals the expected set."""
    return set(_user_right_sids(dump, privilege)) == _expected_sids(names)


def _rights_empty(dump: str, privilege: str) -> bool:
    """Compliant when no principal holds the right ('No One')."""
    return len(_user_right_sids(dump, privilege)) == 0


def _rights_include(dump: str, privilege: str, names: List[str]) -> bool:
    """Compliant when every expected principal is present (subset)."""
    return _expected_sids(names).issubset(set(_user_right_sids(dump, privilege)))


# ============================================================ #
#  auditpol (CSV) parsing                                     #
# ============================================================ #

def _audit_policy_setting(dump: str, subcategory: str) -> str:
    """Return the 'Inclusion Setting' for an audit subcategory (exact match)."""
    section = _section(dump, "AUDIT_POLICY")
    target = subcategory.lower()
    fallback = ""
    for line in section.split("\n"):
        parts = line.split(",")
        if len(parts) < 5:
            continue
        row_subcat = parts[2].strip().lower()
        if row_subcat == target:
            return parts[4].strip()
        if not fallback and target in row_subcat:
            fallback = parts[4].strip()
    return fallback


def _audit_matches(dump: str, subcategory: str, expected: str) -> bool:
    """
    Compliant when the inclusion setting matches exactly. 'Success and Failure'
    must not be satisfied by a bare 'Success', so we compare normalised strings.
    """
    setting = _audit_policy_setting(dump, subcategory).strip().lower()
    want = expected.strip().lower()
    if not setting:
        return False
    if want == "success and failure":
        return "success" in setting and "failure" in setting
    if want == "success":
        return "success" in setting
    if want == "failure":
        return "failure" in setting
    return setting == want


# ============================================================ #
#  Registry parsing                                           #
# ============================================================ #

def _reg(dump: str, path: str, prop: str) -> Any:
    """
    Return a registry value collected under the REGISTRY section.

    The section is a dict of {full_path: {prop: value}}; values may be ints,
    strings or lists. Returns None when the path or property is absent.

    A path containing ``[USER SID]`` is a per-user (HKU) policy: every loaded
    user hive is collected under its real SID. The value is returned only when
    all of those hives agree; a conflicting per-user value returns a sentinel
    that fails every predicate, so a half-applied user policy is never scored
    compliant.
    """
    data = _json_section(dump, "REGISTRY")
    if not isinstance(data, dict):
        return None
    want = path.rstrip("\\").lower()
    if "[user sid]" in want:
        prefix, suffix = want.split("[user sid]", 1)
        values = []
        for path_key, props in data.items():
            key = path_key.rstrip("\\").lower()
            if not (key.startswith(prefix) and key.endswith(suffix)):
                continue
            middle = key[len(prefix):len(key) - len(suffix)] if suffix else key[len(prefix):]
            if "\\" in middle:          # the SID must be one path component
                continue
            if not isinstance(props, dict):
                continue
            values.append(props.get(prop))
        if not values:
            return None
        if all(v is None for v in values):
            return None
        first = values[0]
        if all(v == first for v in values[1:]):
            return first
        return _CONFLICTING_USER_VALUE
    for path_key, props in data.items():
        if path_key.rstrip("\\").lower() != want:
            continue
        if isinstance(props, str):
            try:
                props = json.loads(props)
            except (json.JSONDecodeError, ValueError):
                return None
        if isinstance(props, dict) and prop in props:
            return props[prop]
        return None
    return None


# A per-user value that differs between loaded hives. It is not None (so an
# ``absent`` check does not read it as compliant) and matches no predicate.
_CONFLICTING_USER_VALUE = object()


def _to_int(value: Any) -> Optional[int]:
    if value is None:
        return None
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    try:
        return int(str(value).strip())
    except (ValueError, TypeError):
        return None


def _pred(value: Any, op: str, target: Any) -> bool:
    """Evaluate a registry predicate. Fails closed on a missing/unparseable value."""
    if op == "absent":
        return value is None
    if op == "empty":
        if value is None:
            return True
        if isinstance(value, (list, tuple)):
            return len(value) == 0
        return str(value).strip() == ""
    if op == "eq_str":
        return value is not None and str(value).strip() == str(target)
    if op == "in_str":
        return value is not None and str(value).strip() in [str(t) for t in target]
    if op == "multi_eq":
        # A REG_MULTI_SZ list: compare as a set of paths, ignoring case and the
        # whitespace the PDF wraps introduce.
        if value is None:
            return False
        got = value if isinstance(value, (list, tuple)) else str(value).split(",")
        norm = lambda items: {re.sub(r"\s+", "", str(i)).lower() for i in items if str(i).strip()}
        return norm(got) == norm(target)
    if value is None:
        return False
    if op == "in":
        iv0 = _to_int(value)
        return iv0 is not None and iv0 in list(target)
    iv = _to_int(value)
    if iv is None:
        return False
    if op == "eq":
        return iv == target
    if op == "ne":
        return iv != target
    if op == "gte":
        return iv >= target
    if op == "lte":
        return iv <= target
    if op == "lte_nz":
        return 0 < iv <= target
    if op == "range":
        return target[0] <= iv <= target[1]
    return False


# ============================================================ #
#  Firewall parsing                                           #
# ============================================================ #

def _firewall_profile(dump: str, name: str) -> Optional[Dict]:
    data = _json_section(dump, "FIREWALL_PROFILES")
    if not data:
        return None
    profiles = data if isinstance(data, list) else [data]
    for p in profiles:
        if isinstance(p, dict) and str(p.get("Name", "")).lower() == name.lower():
            return p
    return None


# MSFT_NetFirewallProfile stores these flags as uint16 GpoBoolean enums, not
# booleans, and publishes no ValueMap. The collector now casts them to their
# member name ("True"/"False"/"NotConfigured") so the value is unambiguous; this
# map only interprets integers from dumps collected before that change.
# Unverified against a live host on purpose — anything not listed is treated as
# unknown and fails closed, rather than the old "non-zero means on", which read
# a disabled firewall as compliant.
_GPO_BOOL_INTS = {1: True, 2: False}

# LogMaxSizeKilobytes is a uint64 where MAXUINT64 means "Not Configured"
# (documented on MSFT_NetFirewallProfile) — not an enormous configured size.
_UINT64_MAX = 18446744073709551615


def _fw_bool(p: Optional[Dict], key: str, want: bool) -> bool:
    """Compliant when a firewall GpoBoolean equals ``want``.

    Anything indeterminate — NotConfigured, an unmapped integer, a missing key —
    is not compliant; this never guesses a verdict from an unrecognised value.
    """
    if not p or key not in p:
        return False
    v = p.get(key)
    if isinstance(v, bool):      # a real JSON boolean (hand-authored fixtures)
        return v == want
    if isinstance(v, int):       # legacy dumps: the raw enum integer
        state = _GPO_BOOL_INTS.get(v)
        return state is not None and state == want
    text = str(v).strip().lower()
    if text in ("true", "1"):
        return want is True
    if text in ("false", "0"):
        return want is False
    return False                 # NotConfigured / unrecognised


def _fw_enabled(dump: str, name: str) -> bool:
    return _fw_bool(_firewall_profile(dump, name), "Enabled", True)


def _fw_inbound_block(dump: str, name: str) -> bool:
    p = _firewall_profile(dump, name)
    if not p:
        return False
    action = p.get("DefaultInboundAction")
    if isinstance(action, int):
        # Legacy dumps carry the raw Action enum; the collector now sends the
        # member name instead (see audit_commands.FIREWALL_PROFILES).
        return action == 4          # NetSecurity Action enum: 4 = Block
    return str(action).strip().lower() == "block"


def _fw_int_gte(dump: str, name: str, key: str, target: int) -> bool:
    p = _firewall_profile(dump, name)
    if not p:
        return False
    iv = _to_int(p.get(key))
    if iv is None or iv == _UINT64_MAX:  # MAXUINT64 = Not Configured, not "huge"
        return False
    return iv >= target


def _fw_logname(dump: str, name: str, expected_file: str) -> bool:
    p = _firewall_profile(dump, name)
    if not p:
        return False
    return expected_file.lower() in str(p.get("LogFileName", "")).lower()


# ============================================================ #
#  Local users (Guest account status)                         #
# ============================================================ #

def _guest_disabled(dump: str) -> bool:
    data = _json_section(dump, "LOCAL_USERS")
    if not data:
        return False
    users = data if isinstance(data, list) else [data]
    for u in users:
        if isinstance(u, dict) and str(u.get("Name", "")).lower() == "guest":
            enabled = u.get("Enabled")
            if isinstance(enabled, bool):
                return not enabled
            return str(enabled).strip().lower() in ("false", "0")
    return True  # no Guest account present -> nothing enabled


# ============================================================ #
#  Edition inventories                                        #
# ============================================================ #
#
# Every supported benchmark year is a data module generated from its own CIS
# PDF (``cis_2025.py`` etc.): one record per control, in the document's own
# numbering, level and scope. The builders below turn those records into
# checks; nothing is hand-numbered any more, so a control that the document
# moves or drops moves or drops here too.

from . import (cis_2008r2, cis_2012r2, cis_2016, cis_2019, cis_2019_sa, cis_2022, cis_2025,
               cis_2025_sa)

INVENTORIES = {
    "win_2008R2": cis_2008r2,
    "win_2012R2": cis_2012r2,
    "win_2016": cis_2016,
    "win_2019": cis_2019,
    "win_2022": cis_2022,
    "win_2025": cis_2025,
    # The Stand-alone documents: a subset of the same release's controls, with
    # their own section numbers, for a host that is not joined to a domain.
    "win_2019_sa": cis_2019_sa,
    "win_2025_sa": cis_2025_sa,
}

# Releases whose Stand-alone document is encoded (the others have none).
STAND_ALONE_GATES = {"win_2019": "win_2019_sa", "win_2025": "win_2025_sa"}

# Gates with no encoded inventory of their own. Windows Server 2012 (non-R2)
# is scored against the 2012 R2 control set; the label says so rather than
# implying the host's own benchmark was used.
_FALLBACK_INVENTORY = cis_2016

BENCHMARK_VERSIONS = {year[len("win_"):]: mod.BENCHMARK_LABEL
                      for year, mod in INVENTORIES.items()}
BENCHMARK_VERSIONS["2012"] = (
    "CIS Microsoft Windows Server 2012 R2 Benchmark v2.2.0 "
    "(Windows Server 2012 has no encoded document; scored against 2012 R2)")


# ============================================================ #
#  Rule builders                                              #
# ============================================================ #

def _add(rules, id, section, title, severity, level, check_fn, evidence_fn,
         remediation, description="", manual=False, scope="all", audit_key="",
         versions=None, data_sections=None):
    rules.append(WindowsCISRule(
        id=id, section=section, title=title,
        description=description or title,
        severity=severity, level=level,
        check_fn=check_fn, evidence_fn=evidence_fn,
        remediation=remediation, manual=manual, scored=not manual,
        scope=scope, audit_key=audit_key,
        versions=versions or ["win_2025"],
        data_sections=list(data_sections or []),
    ))


# ---- registry -------------------------------------------------------- #

def _ps_path(path: str) -> str:
    """Registry path as PowerShell addresses it (``HKLM:\\...``)."""
    for root in ("HKLM", "HKCU", "HKU"):
        if path.startswith(root + "\\"):
            return root + ":\\" + path[len(root) + 1:]
    return path


def _reg_remediation(path, prop, op, target, rtype):
    """The PowerShell a hardening operator (or the hardening module) should apply."""
    ps_path = _ps_path(path)
    if op == "absent":
        return (f"Remove the '{prop}' value under '{ps_path}' (leave it Not Configured).")
    if op == "empty":
        return f"Clear the '{prop}' value under '{ps_path}'."
    if op == "multi_eq":
        joined = ",".join(target)
        return (f"Set the multi-string '{prop}' under '{ps_path}' to {joined}.")
    value = target[0] if isinstance(target, (list, tuple)) and op == "in" else target
    if rtype in ("sz", "expand_sz"):
        return f"Set-ItemProperty '{ps_path}' -Name '{prop}' -Value '{value}' -Type String -Force"
    return f"Set-ItemProperty '{ps_path}' -Name '{prop}' -Value {value} -Type DWord -Force"


def _fix_value(op, target):
    """The value a fix should write, or None when the control is not auto-fixable."""
    if op == "eq":
        return target
    if op == "in":
        return min(target)
    if op == "range":
        return max(target)
    if op in ("gte", "lte", "lte_nz"):
        return target
    if op == "eq_str":
        return target
    return None


def _build_registry_rule(year, section, level, scope, severity, title, spec):
    path, prop, op, target, rtype = spec
    path = _ps_path(path)
    return WindowsCISRule(
        id=f"WIN-{year}-{section}", section=section, title=title, description=title,
        severity=severity, level=level,
        check_fn=(lambda d, p=path, pr=prop, o=op, t=target: _pred(_reg(d, p, pr), o, t)),
        evidence_fn=(lambda d, p=path, pr=prop: f"{pr} = {_reg(d, p, pr)}"),
        remediation=_reg_remediation(path, prop, op, target, rtype),
        scope=scope, audit_key=f"{path}\\{prop}", versions=[f"win_{year}"],
        data_sections=["REGISTRY"],
    )


def registry_checks_for_version(version="win_2025"):
    """Registry-backed controls of one edition, in the shape the hardening module reads."""
    mod = INVENTORIES.get(version, _FALLBACK_INVENTORY)
    year = version[len("win_"):]
    out = []
    for section, level, scope, kind, severity, title, spec in mod.CONTROLS:
        if kind != "reg":
            continue
        path, prop, op, target, rtype = spec
        path = _ps_path(path)
        fix = _fix_value(op, target)
        out.append({
            "section": section, "title": title, "path": path, "prop": prop,
            "op": op, "target": target, "level": level, "scope": scope,
            "set": fix, "rtype": rtype, "restart": False,
            "fixable": fix is not None and rtype in ("dword", "sz", "expand_sz"),
            "severity": severity, "version": year,
        })
    return out


# The 2025 table, kept under its historical name for callers that expect the
# flat list (fixtures and the hardening generator).
REGISTRY_CHECKS: List[Dict[str, Any]] = registry_checks_for_version("win_2025")


def get_registry_properties() -> Dict[str, List[str]]:
    """
    ``{registry path: [property names]}`` the rule engine actually reads.

    The collector uses this to fetch named values only. Dumping whole keys used
    to sweep up neighbouring secrets — ``Winlogon`` is read for AutoAdminLogon
    and also holds ``DefaultPassword`` in cleartext when autologon is on.
    """
    wanted: Dict[str, set] = {}
    for version in list(INVENTORIES) + ["win_2012", "win_2012R2"]:
        for c in registry_checks_for_version(version):
            wanted.setdefault(c["path"], set()).add(c["prop"])
    return {path: sorted(props) for path, props in sorted(wanted.items())}


def get_registry_paths() -> List[str]:
    """Distinct registry paths the rules read."""
    return list(get_registry_properties())


# ---- secedit [System Access] ----------------------------------------- #

def _build_secpol_rule(year, section, level, scope, severity, title, spec):
    key, op, target = spec
    return WindowsCISRule(
        id=f"WIN-{year}-{section}", section=section, title=title, description=title,
        severity=severity, level=level,
        check_fn=(lambda d, k=key, o=op, t=target: _pred(_secpol_int(d, k), o, t)),
        evidence_fn=(lambda d, k=key: f"{k} = {_secpol_value(d, k)}"),
        remediation=f"Security Settings > Local Policies > set '{title}'.",
        scope=scope, audit_key=key, versions=[f"win_{year}"],
        data_sections=["SECURITY_POLICY"],
    )


# ---- secedit [Privilege Rights] -------------------------------------- #

def _mapped_and_unmapped(names):
    mapped, unmapped = set(), []
    for n in names:
        if n in _SID:
            mapped |= _SID[n]
        else:
            unmapped.append(n)
    return mapped, unmapped


def _right_check(privilege, mode, principals):
    """A predicate for one privilege/mode/principal-set combination."""
    mapped, unmapped = _mapped_and_unmapped(list(principals))
    if mode == "empty":
        return (lambda d, p=privilege: _rights_empty(d, p)), unmapped
    if mode == "include":
        # "to include" / "(when X is installed)" lists: the resolvable
        # principals must be present; an extra or conditional one is fine.
        return (lambda d, p=privilege, m=mapped:
                m.issubset(set(_user_right_sids(d, p)))), unmapped
    if unmapped:
        # A principal the SID table does not know (a service SID). Require the
        # same number of assignees plus every principal we can resolve; the
        # evidence prints the raw list so a reviewer can confirm the rest.
        return (lambda d, p=privilege, m=mapped, n=len(principals):
                len(_user_right_sids(d, p)) == n
                and m.issubset(set(_user_right_sids(d, p)))), unmapped
    return (lambda d, p=privilege, m=mapped:
            set(_user_right_sids(d, p)) == m), unmapped


def _build_right_rule(year, section, level, scope, severity, title, spec):
    privilege, mode, principals = spec

    if mode == "per_scope":
        # The 2012 R2 document states a different assignment for domain
        # controllers and member servers under one control number.
        by_scope = {}
        unmapped = []
        for role, (m, pr) in principals.items():
            by_scope[role], um = _right_check(privilege, m, pr)
            unmapped += um
        check = (lambda d, c=by_scope:
                 c["DC" if is_domain_controller(d) else "MS"](d))
    else:
        check, unmapped = _right_check(privilege, mode, principals)

    remediation = (
        f"User Rights Assignment > set '{title}'."
        + (f" Verify manually that {', '.join(unmapped)} holds it."
           if unmapped else ""))
    return WindowsCISRule(
        id=f"WIN-{year}-{section}", section=section, title=title, description=title,
        severity=severity, level=level,
        check_fn=check,
        evidence_fn=(lambda d, p=privilege: f"{p} = {_user_right_sids(d, p)}"),
        remediation=remediation,
        scope=scope, audit_key=privilege, versions=[f"win_{year}"],
        data_sections=["USER_RIGHTS", "SECURITY_POLICY"],
    )


# ---- auditpol -------------------------------------------------------- #

def _build_audit_rule(year, section, level, scope, severity, title, spec):
    subcategory, expected = spec
    return WindowsCISRule(
        id=f"WIN-{year}-{section}", section=section, title=title, description=title,
        severity=severity, level=level,
        check_fn=(lambda d, s=subcategory, e=expected: _audit_matches(d, s, e)),
        evidence_fn=(lambda d, s=subcategory: f"{s} = {_audit_policy_setting(d, s)}"),
        remediation=f"Advanced Audit Policy > set '{subcategory}' to '{expected}'.",
        scope=scope, audit_key=subcategory, versions=[f"win_{year}"],
        data_sections=["AUDIT_POLICY"],
    )


# ---- firewall (Get-NetFirewallProfile) -------------------------------- #

_FW_LOG_FILE = {"Domain": "domainfw.log", "Private": "privatefw.log", "Public": "publicfw.log"}


def _fw_outbound_allow(dump: str, name: str) -> bool:
    p = _firewall_profile(dump, name)
    if not p:
        return False
    action = p.get("DefaultOutboundAction")
    if isinstance(action, int):
        return action == 2          # NetSecurity Action enum: 2 = Allow
    return str(action).strip().lower() == "allow"


_FW_CHECKS = {
    "state": lambda d, p: _fw_enabled(d, p),
    "inbound": lambda d, p: _fw_inbound_block(d, p),
    "outbound": lambda d, p: _fw_outbound_allow(d, p),
    "notify": lambda d, p: _fw_bool(_firewall_profile(d, p), "NotifyOnListen", False),
    "local_rules": lambda d, p: _fw_bool(_firewall_profile(d, p), "AllowLocalFirewallRules", False),
    "local_ipsec": lambda d, p: _fw_bool(_firewall_profile(d, p), "AllowLocalIPSecRules", False),
    # The 2012 R2 document recommends leaving local rules merged ("Yes").
    "local_rules_yes": lambda d, p: _fw_bool(_firewall_profile(d, p), "AllowLocalFirewallRules", True),
    "local_ipsec_yes": lambda d, p: _fw_bool(_firewall_profile(d, p), "AllowLocalIPSecRules", True),
    "log_name": lambda d, p: _fw_logname(d, p, _FW_LOG_FILE.get(p, "")),
    "log_size": lambda d, p: _fw_int_gte(d, p, "LogMaxSizeKilobytes", 16384),
    "log_dropped": lambda d, p: _fw_bool(_firewall_profile(d, p), "LogBlocked", True),
    "log_success": lambda d, p: _fw_bool(_firewall_profile(d, p), "LogAllowed", True),
}


def _build_firewall_rule(year, section, level, scope, severity, title, spec):
    profile, setting = spec
    check = _FW_CHECKS[setting]
    return WindowsCISRule(
        id=f"WIN-{year}-{section}", section=section, title=title, description=title,
        severity=severity, level=level,
        check_fn=(lambda d, p=profile, f=check: f(d, p)),
        evidence_fn=(lambda d, p=profile: f"{p}: {_firewall_profile(d, p)}"),
        remediation=f"Set-NetFirewallProfile -Profile {profile} per '{title}'.",
        scope=scope, audit_key=f"firewall/{profile}/{setting}", versions=[f"win_{year}"],
        data_sections=["FIREWALL_PROFILES"],
    )


# ---- manual ---------------------------------------------------------- #

def _build_manual_rule(year, section, level, scope, severity, title, spec):
    hint = spec[0]
    return WindowsCISRule(
        id=f"WIN-{year}-{section}", section=section, title=title, description=title,
        severity=severity, level=level,
        check_fn=lambda d: False,
        evidence_fn=(lambda d, h=hint: h),
        remediation=hint, manual=True, scored=False,
        scope=scope, audit_key="", versions=[f"win_{year}"],
        data_sections=[],
    )


_BUILDERS = {
    "reg": _build_registry_rule,
    "secpol": _build_secpol_rule,
    "right": _build_right_rule,
    "audit": _build_audit_rule,
    "firewall": _build_firewall_rule,
    "manual": _build_manual_rule,
}


def _build_from_inventory(year: str, module) -> List[WindowsCISRule]:
    rules: List[WindowsCISRule] = []
    for section, level, scope, kind, severity, title, spec in module.CONTROLS:
        rules.append(_BUILDERS[kind](year, section, level, scope, severity, title, spec))
    return rules


def build_win2025_cis_rules() -> List[WindowsCISRule]:
    """CIS Microsoft Windows Server 2025 Benchmark v2.1.1 rule set."""
    return _build_from_inventory("2025", cis_2025)


def build_win2022_cis_rules() -> List[WindowsCISRule]:
    """CIS Microsoft Windows Server 2022 Benchmark v2.0.0 rule set."""
    return _build_from_inventory("2022", cis_2022)


def build_win2019_cis_rules() -> List[WindowsCISRule]:
    """CIS Microsoft Windows Server 2019 Benchmark v4.0.0 rule set."""
    return _build_from_inventory("2019", cis_2019)


def build_win2016_cis_rules() -> List[WindowsCISRule]:
    """CIS Microsoft Windows Server 2016 Benchmark v4.0.0 rule set."""
    return _build_from_inventory("2016", cis_2016)


def build_win2008r2_cis_rules() -> List[WindowsCISRule]:
    """CIS Microsoft Windows Server 2008 R2 Benchmark v3.3.0 rule set."""
    return _build_from_inventory("2008R2", cis_2008r2)


def build_win2012r2_cis_rules() -> List[WindowsCISRule]:
    """CIS Microsoft Windows Server 2012 R2 Benchmark v2.2.0 rule set."""
    return _build_from_inventory("2012R2", cis_2012r2)


def build_win2012_cis_rules() -> List[WindowsCISRule]:
    """Windows Server 2012: scored against the 2012 R2 control set."""
    return _build_from_inventory("2012", cis_2012r2)


_VERSION_BUILDERS = {
    "win_2008R2": build_win2008r2_cis_rules,
    "win_2012": build_win2012_cis_rules,
    "win_2012R2": build_win2012r2_cis_rules,
    "win_2016": build_win2016_cis_rules,
    "win_2019": build_win2019_cis_rules,
    "win_2022": build_win2022_cis_rules,
    "win_2025": build_win2025_cis_rules,
}


def benchmark_version_for(gate: str) -> str:
    """The CIS benchmark a gate is scored against, for the report and the audit trail."""
    year = gate[len("win_"):] if gate.startswith("win_") else gate.rsplit("_", 1)[-1]
    return BENCHMARK_VERSIONS.get(year, BENCHMARK_VERSIONS["2025"])


def gate_for_host(gate: str, stand_alone: bool) -> str:
    """The gate whose document covers this host: a host outside a domain is
    scored against its release's Stand-alone document where one is encoded."""
    return STAND_ALONE_GATES.get(gate, gate) if stand_alone else gate


def is_stand_alone(dump: str) -> bool:
    """True when Win32_ComputerSystem reports the host is not part of a domain."""
    data = _json_section(dump, "DOMAIN_ROLE")
    if isinstance(data, dict) and "PartOfDomain" in data:
        return str(data.get("PartOfDomain")).lower() in ("false", "0")
    role = data.get("DomainRole") if isinstance(data, dict) else data
    try:
        return int(role) in (0, 1)
    except (TypeError, ValueError):
        return False


def build_windows_cis_rules_for_version(gate: str) -> List[WindowsCISRule]:
    """The rule set for a resolved version gate key (a Stand-alone gate key
    such as "win_2019_sa" builds that document's set)."""
    if gate in _VERSION_BUILDERS:
        return _VERSION_BUILDERS[gate]()
    if gate in INVENTORIES:
        return _build_from_inventory(gate[len("win_"):], INVENTORIES[gate])
    return build_win2025_cis_rules()


# Public dispatcher name (parity with linux build_linux_cis_rules / mssql).
def build_windows_cis_rules(gate: str = "win_2025") -> List[WindowsCISRule]:
    """Dispatcher: build the CIS rule set for the given version gate key."""
    return build_windows_cis_rules_for_version(gate)


def build_all_windows_cis_rules() -> List[WindowsCISRule]:
    """Backward-compatible entry point — the newest (superset) rule set."""
    return build_win2025_cis_rules()


# ============================================================ #
#  Filtering                                                  #
# ============================================================ #

def filter_rules_by_profile(rules: List[WindowsCISRule], profile: str) -> List[WindowsCISRule]:
    """L1 returns only L1 rules (manual controls are L1); FULL returns all.

    The 2012 R2 document also marks a group of controls ``NG`` (Next Generation
    Windows Security). They are opt-in hardening, so they are scored only under
    FULL — never silently dropped into L1.
    """
    if profile == "L1":
        return [r for r in rules if r.level == "L1"]
    return rules


def filter_rules_by_scope(rules: List[WindowsCISRule], is_dc: bool) -> List[WindowsCISRule]:
    """
    Drop rules that do not apply to this host's role. DC-only rules are skipped
    on member servers and vice-versa; 'all' rules always apply.
    """
    want = "DC" if is_dc else "MS"
    return [r for r in rules if r.scope in ("all", want)]


# ============================================================ #
#  Compliance evaluation                                      #
# ============================================================ #

# Severity weights behind weighted_compliance_pct. Module-level so hardening can
# recompute the same score after it flips results, instead of leaving the audit's
# value frozen next to an updated compliance_pct.
SEVERITY_WEIGHTS = {"high": 3, "medium": 2, "low": 1, "info": 0}
DEFAULT_SEVERITY_WEIGHT = 1

def evaluate_compliance(dump: str, rules: List[WindowsCISRule]) -> Dict[str, Any]:
    """
    Evaluate all rules against the collected audit dump.

    Manual controls are reported (status "skipped", surfaced NOT_APPLICABLE by
    the service) but never scored. Checks whose data could not be collected are
    reported (status "error", surfaced ERROR by the service) and are likewise
    never scored — an absent secedit export must not read as "No One".
    Returns a summary + per-finding list.
    """
    findings = []
    passed_scored = 0
    failed_scored = 0
    manual_checks = 0
    error_checks = 0
    total_weight = 0
    passed_weight = 0

    for rule in rules:
        if rule.manual:
            manual_checks += 1
            try:
                evidence = rule.evidence_fn(dump)
            except Exception:
                evidence = "(evidence extraction failed)"
            findings.append({
                "id": rule.id, "title": rule.title, "description": rule.description,
                "section": rule.section, "severity": rule.severity, "level": rule.level,
                "compliant": False, "manual": True, "error": False, "status": "skipped",
                "evidence": (
                    f"SKIPPED — manual verification required. {rule.remediation}\n\n"
                    f"Collected evidence:\n{evidence}"
                )[:1000],
                "remediation": rule.remediation,
            })
            continue

        # Unevaluable: the section(s) this rule reads never made it back from
        # the host. Report ERROR rather than guessing a verdict.
        data_failure = rule_data_failure(dump, rule)
        if data_failure:
            error_checks += 1
            findings.append({
                "id": rule.id, "title": rule.title, "description": rule.description,
                "section": rule.section, "severity": rule.severity, "level": rule.level,
                "compliant": False, "manual": False, "error": True, "status": "error",
                "evidence": (
                    f"ERROR — not evaluated: {data_failure}. "
                    "Re-run the audit with an account that can read this data."
                )[:1000],
                "remediation": rule.remediation,
            })
            continue

        try:
            compliant = rule.check_fn(dump)
        except Exception:
            compliant = False
        try:
            evidence = rule.evidence_fn(dump)
        except Exception:
            evidence = "(evidence extraction failed)"

        weight = SEVERITY_WEIGHTS.get(rule.severity, DEFAULT_SEVERITY_WEIGHT)
        if rule.level != "INFO":
            total_weight += weight
            if compliant:
                passed_scored += 1
                passed_weight += weight
            else:
                failed_scored += 1

        findings.append({
            "id": rule.id, "title": rule.title, "description": rule.description,
            "section": rule.section, "severity": rule.severity, "level": rule.level,
            "compliant": compliant, "manual": False, "error": False,
            "status": "pass" if compliant else "fail",
            "evidence": evidence, "remediation": rule.remediation,
        })

    total_scored = passed_scored + failed_scored
    compliance_pct = round(100.0 * passed_scored / total_scored, 2) if total_scored else 0.0
    weighted_pct = round(100.0 * passed_weight / total_weight, 2) if total_weight else 0.0

    return {
        "summary": {
            "total_rules_scored": total_scored,
            "manual_checks": manual_checks,
            "error_checks": error_checks,
            "passed_scored": passed_scored,
            "failed_scored": failed_scored,
            "compliance_pct": compliance_pct,
            "weighted_compliance_pct": weighted_pct,
        },
        "findings": findings,
    }


# Backward-compatible alias (older callers imported the private name).
_detect_os_version = _detect_version
