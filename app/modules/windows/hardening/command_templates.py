"""
Windows Server Hardening Command Templates (PowerShell)

Remediation PowerShell for each CIS Windows Server 2025 check. Unlike the
SSH-based modules, Windows hardening runs PowerShell directly on the server via
WinRM.

Check IDs match the audit rule IDs 1:1 (``WIN-2025-<section>``). The large
Section 2.3 / Section 18 registry set is *generated* from the same
``REGISTRY_CHECKS`` table the audit engine uses, so a fix always writes exactly
the value the audit later verifies — no audit↔hardening drift. Account-policy,
firewall, audit-policy and account-rename fixes are declared explicitly.

Each template:
- statements:        PowerShell run in order ({PARAM} placeholders substituted)
- verify_statements: PowerShell that prints 'PASS' or 'FAIL'
- requires_restart:  True when a reboot is needed for the change to take effect
- manual_only:       True when automated remediation is not feasible (GPO/HKU)
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

from ..audit.rules import INVENTORIES, registry_checks_for_version
from app.core.hardening_param_security import ParameterSecurityError


@dataclass
class WindowsHardeningTemplate:
    """Template for hardening a specific CIS Windows Server check."""
    check_id: str
    description: str
    statements: List[str]
    verify_statements: List[str] = field(default_factory=list)
    requires_restart: bool = False
    manual_only: bool = False


WINDOWS_HARDENING_TEMPLATES: Dict[str, WindowsHardeningTemplate] = {}


def _register(t: WindowsHardeningTemplate) -> None:
    WINDOWS_HARDENING_TEMPLATES[t.check_id] = t


def _editions_with(section: str):
    """The benchmark years whose document carries this section.

    Each edition takes only the sections its own document contains. Windows
    Server 2012 (non-R2) has no inventory of its own and mirrors 2012 R2.
    """
    years = [v[len("win_"):] for v, mod in INVENTORIES.items()
             if not v.endswith("_sa")
             and any(rec[0] == section for rec in mod.CONTROLS)]
    if "2012R2" in years and "2012" not in years:
        years.append("2012")
    return years


def _register_all(section: str, description: str, statements, verify_statements,
                  requires_restart: bool = False) -> None:
    """Register one template under every edition that carries the section."""
    for year in _editions_with(section):
        _register(WindowsHardeningTemplate(
            check_id=f"WIN-{year}-{section}", description=description,
            statements=list(statements), verify_statements=list(verify_statements),
            requires_restart=requires_restart))


# ===================================================================
# GENERATED: Registry checks (Section 2.3 / 18) from REGISTRY_CHECKS
# ===================================================================

def _reg_set_statement(path: str, prop: str, set_value, rtype: str) -> str:
    kind = str(rtype).lower()
    if kind in ("string", "sz", "expand_sz"):
        value_expr = "'" + str(set_value).replace("'", "''") + "'"
        type_expr = "String"
    elif kind == "multi_sz":
        items = set_value if isinstance(set_value, (list, tuple)) else [set_value]
        value_expr = "@(" + ", ".join("'" + str(i).replace("'", "''") + "'" for i in items) + ")"
        type_expr = "MultiString"
    else:
        value_expr = str(int(set_value))
        type_expr = "DWord"
    if "[USER SID]" in path:
        # Per-user policy: apply to every loaded hive, not to a literal SID.
        return (
            "Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | "
            "ForEach-Object { "
            f"$p = '{path}'.Replace('[USER SID]', $_.PSChildName); "
            "if (-not (Test-Path -LiteralPath $p)) "
            "{ New-Item -Path $p -Force | Out-Null }; "
            f"Set-ItemProperty -LiteralPath $p -Name '{prop}' "
            f"-Value {value_expr} -Type {type_expr} -Force }}"
        )
    return (
        f"if (-not (Test-Path -LiteralPath '{path}')) "
        f"{{ New-Item -Path '{path}' -Force | Out-Null }}; "
        f"Set-ItemProperty -LiteralPath '{path}' -Name '{prop}' "
        f"-Value {value_expr} -Type {type_expr} -Force"
    )


def _reg_verify_statement(path: str, prop: str, set_value, rtype: str) -> str:
    kind = str(rtype).lower()
    if kind in ("string", "sz", "expand_sz"):
        cmp_expr = f"-eq '{str(set_value)}'"
    elif kind == "multi_sz":
        items = set_value if isinstance(set_value, (list, tuple)) else [set_value]
        wanted = ", ".join("'" + str(i).replace("'", "''") + "'" for i in items)
        if "[USER SID]" in path:
            return (
                "$bad = @(); "
                "Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | "
                "ForEach-Object { "
                f"$p = '{path}'.Replace('[USER SID]', $_.PSChildName); "
                f"$v = @((Get-ItemProperty -LiteralPath $p -Name '{prop}' "
                f"-ErrorAction SilentlyContinue).'{prop}' | Where-Object {{ $_ }}); "
                f"if (@(Compare-Object @($v) @({wanted}) -SyncWindow 0).Count -ne 0) "
                "{ $bad += $p } }; "
                "if ($bad.Count -eq 0) { 'PASS' } else { 'FAIL' }"
            )
        return (
            f"$v = @((Get-ItemProperty -LiteralPath '{path}' -Name '{prop}' "
            f"-ErrorAction SilentlyContinue).'{prop}' | Where-Object {{ $_ }}); "
            f"if (@(Compare-Object @($v) @({wanted}) -SyncWindow 0).Count -eq 0) "
            f"{{ 'PASS' }} else {{ 'FAIL' }}"
        )
    else:
        cmp_expr = f"-eq {int(set_value)}"
    if "[USER SID]" in path:
        return (
            "$bad = @(); "
            "Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | "
            "ForEach-Object { "
            f"$p = '{path}'.Replace('[USER SID]', $_.PSChildName); "
            f"if (-not ((Get-ItemProperty -LiteralPath $p -Name '{prop}' "
            f"-ErrorAction SilentlyContinue).'{prop}' {cmp_expr})) {{ $bad += $p }} }}; "
            "if ($bad.Count -eq 0) { 'PASS' } else { 'FAIL' }"
        )
    return (
        f"if ((Get-ItemProperty -LiteralPath '{path}' -Name '{prop}' "
        f"-ErrorAction SilentlyContinue).'{prop}' {cmp_expr}) "
        f"{{ 'PASS' }} else {{ 'FAIL' }}"
    )


for _version in INVENTORIES:
    _year = _version[len("win_"):]
    for _c in registry_checks_for_version(_version):
        if not _c.get("fixable"):
            continue
        _cid = f"WIN-{_year}-{_c['section']}"
        _register(WindowsHardeningTemplate(
            check_id=_cid,
            description=f"Set {_c['title']}",
            statements=[_reg_set_statement(_c["path"], _c["prop"], _c["set"], _c["rtype"])],
            verify_statements=[_reg_verify_statement(_c["path"], _c["prop"], _c["set"], _c["rtype"])],
            requires_restart=_c.get("restart", False),
        ))


# ===================================================================
# Account Policy (net accounts) — Section 1
# ===================================================================

_register_all(
    "1.1.1",
    description="Set 'Enforce password history' to 24 passwords",
    statements=["net accounts /uniquepw:24"],
    verify_statements=[
        "net accounts | Select-String 'password history' | "
        "ForEach-Object { if ($_ -match '(\\d+)') { if ([int]$Matches[1] -ge 24) { 'PASS' } else { 'FAIL' } } else { 'FAIL' } }",
    ],
)

_register_all(
    "1.1.2",
    description="Set 'Maximum password age' to {MAX_PASSWORD_AGE} days",
    statements=["net accounts /maxpwage:{MAX_PASSWORD_AGE}"],
    verify_statements=[
        "net accounts | Select-String 'Maximum password age' | "
        "ForEach-Object { if ($_ -match '(\\d+)') { if ([int]$Matches[1] -le 365 -and [int]$Matches[1] -gt 0) { 'PASS' } else { 'FAIL' } } else { 'FAIL' } }",
    ],
)

_register_all(
    "1.1.3",
    description="Set 'Minimum password age' to 1 day",
    statements=["net accounts /minpwage:1"],
    verify_statements=[
        "net accounts | Select-String 'Minimum password age' | "
        "ForEach-Object { if ($_ -match '(\\d+)') { if ([int]$Matches[1] -ge 1) { 'PASS' } else { 'FAIL' } } else { 'FAIL' } }",
    ],
)

_register_all(
    "1.1.4",
    description="Set 'Minimum password length' to 14 characters",
    statements=["net accounts /minpwlen:14"],
    verify_statements=[
        "net accounts | Select-String 'Minimum password length' | "
        "ForEach-Object { if ($_ -match '(\\d+)') { if ([int]$Matches[1] -ge 14) { 'PASS' } else { 'FAIL' } } else { 'FAIL' } }",
    ],
)

_register_all(
    "1.2.1",
    description="Set 'Account lockout duration' to {LOCKOUT_DURATION} minutes",
    statements=["net accounts /lockoutduration:{LOCKOUT_DURATION}"],
    verify_statements=[
        "net accounts | Select-String 'Lockout duration' | "
        "ForEach-Object { if ($_ -match '(\\d+)') { if ([int]$Matches[1] -ge 15) { 'PASS' } else { 'FAIL' } } else { 'FAIL' } }",
    ],
)

_register_all(
    "1.2.2",
    description="Set 'Account lockout threshold' to {LOCKOUT_THRESHOLD} attempts",
    statements=["net accounts /lockoutthreshold:{LOCKOUT_THRESHOLD}"],
    verify_statements=[
        "net accounts | Select-String 'Lockout threshold' | "
        "ForEach-Object { if ($_ -match '(\\d+)') { if ([int]$Matches[1] -le 5 -and [int]$Matches[1] -gt 0) { 'PASS' } else { 'FAIL' } } else { 'FAIL' } }",
    ],
)

_register_all(
    "1.2.4",
    description="Set 'Reset account lockout counter after' to {LOCKOUT_WINDOW} minutes",
    statements=["net accounts /lockoutwindow:{LOCKOUT_WINDOW}"],
    verify_statements=[
        "net accounts | Select-String 'Lockout observation' | "
        "ForEach-Object { if ($_ -match '(\\d+)') { if ([int]$Matches[1] -ge 15) { 'PASS' } else { 'FAIL' } } else { 'FAIL' } }",
    ],
)

# ===================================================================
# Accounts (2.3.1) — disable Guest + rename admin/guest
# ===================================================================

_register(WindowsHardeningTemplate(
    check_id="WIN-2025-2.3.1.1",
    description="Disable the built-in Guest account",
    statements=["Disable-LocalUser -Name Guest -ErrorAction SilentlyContinue"],
    verify_statements=[
        "if ((Get-LocalUser -Name Guest -ErrorAction SilentlyContinue).Enabled -eq $false) { 'PASS' } else { 'FAIL' }",
    ],
))

def _editions_with_title(fragment: str):
    """The (year, section) of every edition whose document names this control.

    Used where a section number is not shared between documents: the built-in
    administrator rename is 2.3.1.3 in 2019 and later but 2.3.1.4 in 2016 and
    2008 R2, and 2.3.1.3 there is the blank-password control.
    """
    found = []
    for version, mod in INVENTORIES.items():
        if version.endswith("_sa"):
            continue
        for rec in mod.CONTROLS:
            if fragment in rec[5]:
                found.append((version[len("win_"):], rec[0]))
                break
    years = [y for y, _ in found]
    if "2012R2" in years and "2012" not in years:
        found.append(("2012", dict(found)["2012R2"]))
    return found


for _year, _section in _editions_with_title("Rename administrator account"):
    _register(WindowsHardeningTemplate(
        check_id=f"WIN-{_year}-{_section}",
        description="Rename built-in Administrator account to {NEW_ADMIN_NAME}",
        statements=[
            "Rename-LocalUser -Name (Get-LocalUser | Where-Object { $_.SID -like '*-500' }).Name "
            "-NewName '{NEW_ADMIN_NAME}' -ErrorAction Stop",
        ],
        verify_statements=[
            "if ((Get-LocalUser | Where-Object { $_.SID -like '*-500' }).Name -ne 'Administrator') { 'PASS' } else { 'FAIL' }",
        ],
    ))

# ===================================================================
# GENERATED: Windows Defender Firewall — Section 9
# ===================================================================

_FW_LOG_FILE = {"Domain": "domainfw.log", "Private": "privatefw.log", "Public": "publicfw.log"}

# (Set-NetFirewallProfile switch, verification expression) per CIS setting
_FW_FIX = {
    "state": ("-Enabled True", "({p}).Enabled"),
    "inbound": ("-DefaultInboundAction Block", "({p}).DefaultInboundAction -eq 'Block'"),
    "outbound": ("-DefaultOutboundAction Allow", "({p}).DefaultOutboundAction -eq 'Allow'"),
    "notify": ("-NotifyOnListen False", "({p}).NotifyOnListen -eq $false"),
    "local_rules": ("-AllowLocalFirewallRules False", "({p}).AllowLocalFirewallRules -eq $false"),
    "local_ipsec": ("-AllowLocalIPsecRules False", "({p}).AllowLocalIPSecRules -eq $false"),
    "local_rules_yes": ("-AllowLocalFirewallRules True", "({p}).AllowLocalFirewallRules -eq $true"),
    "local_ipsec_yes": ("-AllowLocalIPsecRules True", "({p}).AllowLocalIPSecRules -eq $true"),
    "log_name": ("-LogFileName '%systemroot%\\system32\\logfiles\\firewall\\{f}'",
                 "({p}).LogFileName -like '*{f}'"),
    "log_size": ("-LogMaxSizeKilobytes 16384", "({p}).LogMaxSizeKilobytes -ge 16384"),
    "log_dropped": ("-LogBlocked True", "({p}).LogBlocked -eq $true"),
    "log_success": ("-LogAllowed True", "({p}).LogAllowed -eq $true"),
}


for _version in INVENTORIES:
    _year = _version[len("win_"):]
    for _section, _level, _scope, _kind, _sev, _title, _spec in INVENTORIES[_version].CONTROLS:
        if _kind != "firewall":
            continue
        _prof, _setting = _spec
        _set, _verify = _FW_FIX[_setting]
        _logfile = _FW_LOG_FILE.get(_prof, "")
        _get = f"Get-NetFirewallProfile -Profile {_prof}"
        _register(WindowsHardeningTemplate(
            check_id=f"WIN-{_year}-{_section}",
            description=f"Firewall {_prof}: {_setting.replace('_', ' ')}",
            statements=[f"Set-NetFirewallProfile -Profile {_prof} "
                        + _set.format(f=_logfile)],
            verify_statements=[
                "if (" + _verify.format(p=_get, f=_logfile) + ") { 'PASS' } else { 'FAIL' }"
            ],
        ))

# ===================================================================
# GENERATED: Advanced Audit Policy — Section 17 (auditpol)
# ===================================================================

for _version in INVENTORIES:
    _year = _version[len("win_"):]
    for _section, _level, _scope, _kind, _sev, _title, _spec in INVENTORIES[_version].CONTROLS:
        if _kind != "audit":
            continue
        _subcat, _setting = _spec
        _s = str(_setting).lower()
        _need_s = "success" in _s
        _need_f = "failure" in _s
        if _need_s and _need_f:
            _set = f"auditpol /set /subcategory:\"{_subcat}\" /success:enable /failure:enable"
            _vcond = "$s -match 'Success' -and $s -match 'Failure'"
        elif _need_s:
            _set = f"auditpol /set /subcategory:\"{_subcat}\" /success:enable /failure:disable"
            _vcond = "$s -match 'Success'"
        else:
            _set = f"auditpol /set /subcategory:\"{_subcat}\" /success:disable /failure:enable"
            _vcond = "$s -match 'Failure'"
        _register(WindowsHardeningTemplate(
            check_id=f"WIN-{_year}-{_section}",
            description=f"Set audit policy '{_subcat}' to '{_setting}'",
            statements=[_set],
            verify_statements=[
                f"$r = auditpol /get /subcategory:\"{_subcat}\" /r | ConvertFrom-Csv; "
                f"$s = $r.'Inclusion Setting'; if ({_vcond}) {{ 'PASS' }} else {{ 'FAIL' }}"
            ],
        ))

# ===================================================================
# DC settings that also apply to a member server
# ===================================================================

# These two are in the AD module's automated set; the Windows set had them only as
# manual gaps, so a domain controller and a member server disagreed about a setting
# that is the same registry value on both.

_LSA = r"HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"
_SRV = r"HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters"

_register(WindowsHardeningTemplate(
    check_id="WIN-2025-2.3.5.1",
    description="Disable 'Allow server operators to schedule tasks'",
    statements=[_reg_set_statement(_LSA, "SubmitControl", 0, "DWord")],
    verify_statements=[_reg_verify_statement(_LSA, "SubmitControl", 0, "DWord")],
))
_register(WindowsHardeningTemplate(
    check_id="WIN-2025-2.3.10.6",
    description="Limit anonymous named pipes to LSARPC, NETLOGON, SAMR",
    statements=[f"Set-ItemProperty -LiteralPath '{_SRV}' -Name 'NullSessionPipes' "
                "-Value @('LSARPC','NETLOGON','SAMR') -Type MultiString -Force"],
    verify_statements=[f"$p = @((Get-ItemProperty -LiteralPath '{_SRV}' -Name NullSessionPipes).NullSessionPipes | "
                       "Where-Object { $_ }); if (-not ($p | Where-Object { $_ -notin 'LSARPC','NETLOGON','SAMR','BROWSER' })) "
                       "{ 'PASS' } else { 'FAIL' }"],
))

# ===================================================================
# MANUAL ONLY — GPO / secedit-template / patch / HKU controls
# ===================================================================

_MANUAL_CHECKS = [
    ("WIN-2025-1.1.5", "Password must meet complexity requirements — requires secedit template / GPO"),
    ("WIN-2025-1.1.7", "Disable reversible encryption — requires secedit template / GPO"),
    ("WIN-2025-1.2.3", "Allow Administrator account lockout — requires secpol / GPO"),
    ("WIN-2025-2.3.10.7", "Named pipes accessible anonymously — clear multi-string value manually"),
    ("WIN-2025-2.3.10.12", "Anonymous shares — clear multi-string value manually"),
]

for _mid, _desc in _MANUAL_CHECKS:
    _register(WindowsHardeningTemplate(
        check_id=_mid, description=_desc, statements=[], manual_only=True,
    ))


# ===================================================================
# Helper functions
# ===================================================================

def _register_manual_gaps() -> None:
    """Give every audited check a defined state.

    A check with no template used to answer "No hardening template found", which reads
    like a bug rather than a decision. The remaining gap is almost entirely User Rights
    Assignment (2.2.x): rewriting the local security policy's privilege lists from code
    can lock an administrator out of the server, so those are recorded as manual with
    the check's own guidance instead of being automated. Every check is therefore either
    auto-fixable or explicitly manual - never unknown.
    """
    from ..audit.rules import build_windows_cis_rules_for_version

    for gate in INVENTORIES:
        for rule in build_windows_cis_rules_for_version(gate):
            if rule.id in WINDOWS_HARDENING_TEMPLATES:
                continue
            _register(WindowsHardeningTemplate(
                check_id=rule.id, description=rule.remediation or rule.title,
                statements=[], manual_only=True))


def _register_stand_alone_templates() -> None:
    """Re-key each Stand-alone document's templates from the control it names.

    The 2019 Stand-alone document numbers its controls exactly as the domain
    document does, but the 2025 one drops controls and shifts 61 of the
    remaining numbers, so a section number is not a shared key between the two.
    A template is therefore taken from the domain edition's control with the
    same title and registered under the section the Stand-alone document uses;
    without this, section 2.2.2 would carry the wrong fix.
    """
    for sa, dom in _STAND_ALONE_OF.items():
        sa_year, dom_year = sa[len("win_"):], dom[len("win_"):]
        by_title: Dict[str, List[str]] = {}
        for rec in INVENTORIES[dom].CONTROLS:
            by_title.setdefault(_title_key(rec[5]), []).append(rec[0])
        for rec in INVENTORIES[sa].CONTROLS:
            check_id = f"WIN-{sa_year}-{rec[0]}"
            if check_id in WINDOWS_HARDENING_TEMPLATES:
                continue
            for dom_section in by_title.get(_title_key(rec[5]), []):
                source = WINDOWS_HARDENING_TEMPLATES.get(f"WIN-{dom_year}-{dom_section}")
                if source is None:
                    continue
                _register(WindowsHardeningTemplate(
                    check_id=check_id, description=source.description,
                    statements=list(source.statements),
                    verify_statements=list(source.verify_statements),
                    requires_restart=source.requires_restart,
                    manual_only=source.manual_only))
                break


_STAND_ALONE_OF = {"win_2019_sa": "win_2019", "win_2025_sa": "win_2025"}


def _title_key(title: str) -> str:
    return " ".join(title.lower().split())


_register_stand_alone_templates()

_register_manual_gaps()


def get_windows_hardening_template(check_id: str) -> Optional[WindowsHardeningTemplate]:
    """Return the hardening template for the given check ID, or None.

    Registry and firewall fixes are registered for every edition under that
    edition's own section numbers. Account-policy and audit-policy fixes are
    written against the 2025 numbering and shared, because those sections are
    numbered identically across the supported documents.
    """
    template = WINDOWS_HARDENING_TEMPLATES.get(check_id)
    if template is not None:
        return template
    for year in ("2012", "2012R2", "2016", "2019", "2022"):
        prefix = f"WIN-{year}-"
        if check_id.startswith(prefix):
            return WINDOWS_HARDENING_TEMPLATES.get("WIN-2025-" + check_id[len(prefix):])
    return None


def get_all_supported_checks() -> Set[str]:
    """Return the set of all check IDs that have a hardening template."""
    return set(WINDOWS_HARDENING_TEMPLATES.keys())


def _validated_parameters(parameters: Dict[str, str]) -> Dict[str, str]:
    """
    Run the same parameter validation the real WinRM execution path uses
    (winrm_executor._validate_windows_parameters) before substitution, so a
    dangerous value is rejected here too — not just when a check actually
    runs. Without this, the preview/"get commands" endpoint (which calls
    this function directly, never through the executor) could return a
    malformed/unvalidated PowerShell statement, and any future caller that
    reuses this function for something other than display would inherit an
    unvalidated substitution path.

    Imported locally: winrm_executor.py imports this module at module load
    time, so a top-level import here would be circular.
    """
    from .winrm_executor import _validate_windows_parameters
    from .parameter_metadata import get_windows_parameter_metadata

    error = _validate_windows_parameters(parameters)
    if error:
        raise ParameterSecurityError(error)
    # Numbers are substituted in canonical form: int() also accepted
    # surrounding whitespace (a line break would reach the statement) and
    # non-ASCII digits.
    out = {}
    for name, value in parameters.items():
        meta = get_windows_parameter_metadata(name)
        if meta and meta.input_type in ("number", "select") and not meta.options:
            value = str(int(str(value)))
        out[name] = value
    return out


def get_windows_template_statements(
    check_id: str, parameters: Dict[str, str] = None
) -> List[str]:
    """Return PowerShell statements with {PARAM} placeholders substituted."""
    template = get_windows_hardening_template(check_id)
    if not template:
        return []
    parameters = _validated_parameters(parameters or {})
    result = []
    for stmt in template.statements:
        for name, value in parameters.items():
            stmt = stmt.replace(f"{{{name}}}", str(value))
        result.append(stmt)
    return result


def get_windows_verify_statements(
    check_id: str, parameters: Dict[str, str] = None
) -> List[str]:
    """Return verification PowerShell statements with placeholders substituted."""
    template = get_windows_hardening_template(check_id)
    if not template:
        return []
    parameters = _validated_parameters(parameters or {})
    result = []
    for stmt in template.verify_statements:
        for name, value in parameters.items():
            stmt = stmt.replace(f"{{{name}}}", str(value))
        result.append(stmt)
    return result
